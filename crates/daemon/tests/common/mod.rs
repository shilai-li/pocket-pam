//! Shared by tests/shell.rs and tests/ctl.rs: a simulated helper and phone
//! (real Noise initiator, fresh P-256 keys), a ctl client, and an IPC v3
//! client standing in for the shim. Every key is generated at run time.
#![allow(dead_code)]

use auth_core::noise_v2::{generate_keypair, Initiator, Transport};
use auth_core::wire_v2::{self, FieldValue, Message};
use daemon::admin::{decode_admin_frame, encode_admin_frame, AdminFrame, AdminType};
use daemon::ipc_v3::{decode_frame, encode_frame, Direction, Frame, FrameType};
use daemon::shell::ShellConfig;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

pub const TIMEOUT: Duration = Duration::from_secs(10);

pub fn current_user() -> (String, u32, u32) {
    // SAFETY: getpwuid returns a pointer into static storage, read at once.
    unsafe {
        let uid = libc::getuid();
        let pw = libc::getpwuid(uid);
        assert!(!pw.is_null(), "no passwd entry for the test user");
        let name = std::ffi::CStr::from_ptr((*pw).pw_name).to_string_lossy().into_owned();
        (name, uid, libc::getgid())
    }
}

pub fn connect(path: &Path) -> UnixStream {
    let start = Instant::now();
    loop {
        match UnixStream::connect(path) {
            Ok(s) => {
                s.set_read_timeout(Some(TIMEOUT)).unwrap();
                return s;
            }
            Err(_) if start.elapsed() < TIMEOUT => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("connect {path:?}: {e}"),
        }
    }
}

pub fn read_n(s: &mut UnixStream, n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    s.read_exact(&mut buf).expect("read");
    buf
}

// ----- helper socket (§9.1) -----

pub fn link_frame(t: u8, conn: u32, body: &[u8]) -> Vec<u8> {
    let mut v = vec![t];
    v.extend_from_slice(&conn.to_be_bytes());
    v.extend_from_slice(&(body.len() as u16).to_be_bytes());
    v.extend_from_slice(body);
    v
}

/// Reads daemon frames until one satisfies `want`; returns it.
pub fn link_until(s: &mut UnixStream, mut want: impl FnMut(u8, u32, &[u8]) -> bool) -> (u8, u32, Vec<u8>) {
    loop {
        let h = read_n(s, 7);
        let (t, conn, len) = (h[0], u32::from_be_bytes([h[1], h[2], h[3], h[4]]), u16::from_be_bytes([h[5], h[6]]));
        let body = read_n(s, usize::from(len));
        if want(t, conn, &body) {
            return (t, conn, body);
        }
    }
}

pub const SEND: u8 = 0x81;
pub const CLOSE: u8 = 0x82;
pub const READY: u8 = 0x83;
pub const WANT: u8 = 0x84;

// ----- admin socket (§7.2) -----

pub fn admin_frame(t: AdminType, account: Option<&str>, code: Option<&str>) -> Vec<u8> {
    encode_admin_frame(&AdminFrame {
        frame_type: t,
        account: account.map(str::to_string),
        code: code.map(str::to_string),
        qr: None,
        expires_in_s: None,
        device_label: None,
        value: None,
    })
    .unwrap()
}

pub fn admin_read(s: &mut UnixStream) -> AdminFrame {
    let h = read_n(s, 2);
    let len = usize::from(u16::from_be_bytes([h[0], h[1]]));
    let mut all = h;
    all.extend(read_n(s, len));
    decode_admin_frame(&all, false).expect("admin frame").0
}

// ----- the phone -----

pub fn msg(name: &str, fields: Vec<(&str, FieldValue)>) -> Vec<u8> {
    let m = Message { name: name.into(), fields: fields.into_iter().map(|(k, v)| (k.to_string(), v)).collect() };
    wire_v2::encode_message(&m).unwrap()
}

pub fn sign(key: &SigningKey, message: &[u8]) -> [u8; 64] {
    let sig: Signature = key.sign(message);
    sig.normalize_s().unwrap_or(sig).to_bytes().into()
}

pub fn approval_key() -> (SigningKey, Vec<u8>) {
    loop {
        let (seed, _) = generate_keypair().unwrap();
        if let Ok(key) = SigningKey::from_bytes(&seed.into()) {
            let mut spki: Vec<u8> = (0..26)
                .map(|i| u8::from_str_radix(&"3059301306072a8648ce3d020106082a8648ce3d030107034200"[2 * i..2 * i + 2], 16).unwrap())
                .collect();
            spki.extend_from_slice(key.verifying_key().to_encoded_point(false).as_bytes());
            return (key, spki);
        }
    }
}

pub fn bytes_of(m: &Message, k: &str) -> Vec<u8> {
    match m.fields.get(k) {
        Some(FieldValue::Bytes(b)) => b.clone(),
        other => panic!("{k}: {other:?}"),
    }
}

/// A Noise handshake relayed over the helper socket; returns the transport.
pub fn handshake(link: &mut UnixStream, conn: u32, keys: (&[u8; 32], &[u8; 32], &[u8; 32]), mode: u64, id: &[u8]) -> Transport {
    let (static_private, host_public, psk) = keys;
    let mut init = Initiator::new(static_private, host_public, psk).unwrap();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let hello = msg(
        "HELLO",
        vec![
            ("wire_version", FieldValue::Uint(2)),
            ("mode", FieldValue::Uint(mode)),
            ("id", FieldValue::Bytes(id.to_vec())),
            ("sent_at", FieldValue::Uint(now)),
        ],
    );
    let m1 = init.write_message1(&hello).unwrap();
    link.write_all(&link_frame(0x01, conn, &[1])).unwrap();
    link.write_all(&link_frame(0x02, conn, &m1)).unwrap();
    let (_, _, m2) = link_until(link, |t, c, _| t == SEND && c == conn);
    init.read_message2(&m2).expect("message 2").1
}

pub fn phone_send(link: &mut UnixStream, conn: u32, t: &mut Transport, plain: &[u8]) {
    let c = t.encrypt(plain).unwrap();
    link.write_all(&link_frame(0x02, conn, &c)).unwrap();
}

pub fn phone_recv(link: &mut UnixStream, conn: u32, t: &mut Transport) -> Message {
    let (_, _, c) = link_until(link, |ty, k, _| ty == SEND && k == conn);
    wire_v2::decode_message(&t.decrypt(&c).unwrap()).unwrap()
}

// ----- the shim -----

pub fn ipc(t: FrameType, id: [u8; 16], user: &str, service: &str) -> Vec<u8> {
    encode_frame(&Frame {
        frame_type: t,
        ipc_id: id,
        user: user.as_bytes().to_vec(),
        service: service.as_bytes().to_vec(),
        ruser: user.as_bytes().to_vec(),
        status: 0,
        reason: 0,
        msg: vec![],
    })
    .unwrap()
}

pub fn ipc_read(s: &mut UnixStream) -> Frame {
    let h = read_n(s, 26);
    let len = usize::from(u16::from_be_bytes([h[24], h[25]]));
    let mut all = h;
    all.extend(read_n(s, len));
    decode_frame(&all, Direction::DaemonToShim).expect("IPC frame").0
}


/// A daemon configuration in `dir`, admitting this process's UID everywhere.
pub fn test_config(dir: &Path) -> ShellConfig {
    let (_, uid, gid) = current_user();
    ShellConfig {
        runtime_dir: dir.join("run"),
        state_dir: dir.join("state"),
        host_label: "test-host".into(),
        helper_uid: uid,
        helper_gid: gid,
        peer_uid: uid,
    }
}

/// The host public key, once the daemon is serving.
pub fn host_public(cfg: &ShellConfig) -> [u8; 32] {
    let _ = connect(&cfg.runtime_dir.join("auth.sock"));
    let bytes = std::fs::read(cfg.state_dir.join("host_key")).unwrap();
    <[u8; 32]>::try_from(&bytes[32..]).unwrap()
}
