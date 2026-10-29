//! A synthetic phone for the disposable-VM product tests (tests/pam_vm_t14,
//! docs/protocol_v2.md §15 T14). Test-only: never install it.
//!
//! Started as root, it opens `admin.sock` and sends `ENROLL_START` for the
//! account, then drops to the helper account (`pocket-pam-transport`) and
//! plays both the transport helper and the phone on `transport.sock`: it
//! pairs (mode 2, with a fresh X25519 key and a fresh P-256 approval key),
//! then keeps a mode 1 session and answers each `REQUEST` as the first word
//! of the policy file says: `approve`, `deny`, `password`, `cannot`, or
//! `silent`. It reconnects when the session ends. Keys live in memory only.
//! It logs event kinds and outcomes, never keys, PSKs, or request fields.
//!
//! Usage: phone_sim <account> <policy-file> <log-file>

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use auth_core::noise_v2::{generate_keypair, Initiator, Transport};
use auth_core::wire_v2::{self, ApprovalInput, FieldValue, Message};
use daemon::admin::{decode_admin_frame, encode_admin_frame, AdminFrame, AdminType};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};

const RUN: &str = "/run/pocket-pam";
const HELPER_USER: &str = "pocket-pam-transport";

struct Log(std::fs::File);

impl Log {
    fn line(&mut self, text: &str) {
        let _ = writeln!(self.0, "{} {text}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs());
        let _ = self.0.flush();
    }
}

fn die(log: &mut Log, what: &str) -> ! {
    log.line(&format!("fatal {what}"));
    std::process::exit(1)
}

fn admin_frame(t: AdminType, account: Option<&str>, code: Option<&str>) -> Vec<u8> {
    encode_admin_frame(&AdminFrame {
        frame_type: t,
        account: account.map(str::to_string),
        code: code.map(str::to_string),
        qr: None,
        expires_in_s: None,
        device_label: None,
        value: None,
    })
    .expect("admin frame")
}

fn admin_read(s: &mut UnixStream) -> Option<AdminFrame> {
    let mut h = [0u8; 2];
    s.read_exact(&mut h).ok()?;
    let len = u16::from_be_bytes(h) as usize;
    let mut all = h.to_vec();
    all.resize(2 + len, 0);
    s.read_exact(&mut all[2..]).ok()?;
    decode_admin_frame(&all, false).ok().map(|f| f.0)
}

fn drop_to_helper() -> Result<(), String> {
    let name = std::ffi::CString::new(HELPER_USER).unwrap();
    // SAFETY: getpwnam returns static storage, read at once; plain syscalls.
    unsafe {
        let pw = libc::getpwnam(name.as_ptr());
        if pw.is_null() {
            return Err("no helper account".into());
        }
        let (uid, gid) = ((*pw).pw_uid, (*pw).pw_gid);
        if libc::setgroups(0, std::ptr::null()) != 0 || libc::setgid(gid) != 0 || libc::setuid(uid) != 0 {
            return Err("cannot drop privileges".into());
        }
        if libc::geteuid() == 0 {
            return Err("still root".into());
        }
    }
    Ok(())
}

struct Link {
    s: UnixStream,
}

impl Link {
    fn send(&mut self, t: u8, conn: u32, body: &[u8]) {
        let mut v = vec![t];
        v.extend_from_slice(&conn.to_be_bytes());
        v.extend_from_slice(&(body.len() as u16).to_be_bytes());
        v.extend_from_slice(body);
        let _ = self.s.write_all(&v);
    }

    /// The next daemon frame, or `None` on EOF or timeout.
    fn recv(&mut self) -> Option<(u8, u32, Vec<u8>)> {
        let mut h = [0u8; 7];
        self.s.read_exact(&mut h).ok()?;
        let len = u16::from_be_bytes([h[5], h[6]]) as usize;
        let mut body = vec![0u8; len];
        self.s.read_exact(&mut body).ok()?;
        Some((h[0], u32::from_be_bytes([h[1], h[2], h[3], h[4]]), body))
    }
}

fn msg(name: &str, fields: Vec<(&str, FieldValue)>) -> Vec<u8> {
    let m = Message { name: name.into(), fields: fields.into_iter().map(|(k, v)| (k.to_string(), v)).collect() };
    wire_v2::encode_message(&m).expect("encode")
}

fn sign(key: &SigningKey, message: &[u8]) -> [u8; 64] {
    let sig: Signature = key.sign(message);
    sig.normalize_s().unwrap_or(sig).to_bytes().into()
}

fn bytes(m: &Message, k: &str) -> Vec<u8> {
    match m.fields.get(k) {
        Some(FieldValue::Bytes(b)) => b.clone(),
        _ => Vec::new(),
    }
}

fn uint(m: &Message, k: &str) -> u64 {
    match m.fields.get(k) {
        Some(FieldValue::Uint(n)) => *n,
        _ => 0,
    }
}

struct Phone {
    static_private: [u8; 32],
    approval: SigningKey,
    approval_pub: Vec<u8>,
    host_public: [u8; 32],
    host_id: [u8; 32],
    account: String,
}

/// A session over `conn`: the handshake, then its transport.
fn handshake(link: &mut Link, conn: u32, phone: &Phone, psk: &[u8; 32], mode: u64, id: &[u8]) -> Option<Transport> {
    let mut init = Initiator::new(&phone.static_private, &phone.host_public, psk).ok()?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
    let hello = msg(
        "HELLO",
        vec![
            ("wire_version", FieldValue::Uint(2)),
            ("mode", FieldValue::Uint(mode)),
            ("id", FieldValue::Bytes(id.to_vec())),
            ("sent_at", FieldValue::Uint(now)),
        ],
    );
    let m1 = init.write_message1(&hello).ok()?;
    link.send(0x01, conn, &[1]);
    link.send(0x02, conn, &m1);
    loop {
        let (t, c, body) = link.recv()?;
        if c != conn {
            continue;
        }
        match t {
            0x81 => return init.read_message2(&body).ok().map(|x| x.1),
            0x82 => {
                link.send(0x03, conn, &[1]);
                return None;
            }
            _ => {}
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 4 {
        eprintln!("usage: phone_sim <account> <policy-file> <log-file>");
        std::process::exit(2);
    }
    let (account, policy_file, log_file) = (&args[1], &args[2], &args[3]);
    let mut log = Log(std::fs::OpenOptions::new().create(true).append(true).open(log_file).expect("log file"));

    // Pairing, started as root (§7.3).
    let mut admin = UnixStream::connect(format!("{RUN}/admin.sock")).unwrap_or_else(|_| die(&mut log, "admin.sock"));
    admin.set_read_timeout(Some(Duration::from_secs(60))).ok();
    admin.write_all(&admin_frame(AdminType::EnrollStart, Some(account), None)).ok();
    let inv = admin_read(&mut admin).unwrap_or_else(|| die(&mut log, "no INVITATION"));
    let qr = inv.qr.as_deref().and_then(|q| wire_v2::qr_decode(q).ok()).unwrap_or_else(|| die(&mut log, "bad INVITATION"));
    drop_to_helper().unwrap_or_else(|e| die(&mut log, &e));
    log.line("enroll started; privileges dropped");

    let mut link = Link { s: UnixStream::connect(format!("{RUN}/transport.sock")).unwrap_or_else(|_| die(&mut log, "transport.sock")) };
    link.s.set_read_timeout(Some(Duration::from_secs(60))).ok();
    let (static_private, _) = generate_keypair().expect("keypair");
    let approval = loop {
        let (seed, _) = generate_keypair().expect("random");
        if let Ok(k) = SigningKey::from_bytes(&seed.into()) {
            break k;
        }
    };
    let mut approval_pub = vec![
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce,
        0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    approval_pub.extend_from_slice(approval.verifying_key().to_encoded_point(false).as_bytes());
    let phone = Phone {
        static_private,
        approval,
        approval_pub,
        host_public: qr.host_static_pub,
        host_id: wire_v2::host_id(&qr.host_static_pub).expect("host id"),
        account: account.clone(),
    };

    let mut conn = 1u32;
    let mut t = handshake(&mut link, conn, &phone, &qr.invitation_secret, 2, &qr.invitation_id)
        .unwrap_or_else(|| die(&mut log, "mode 2 handshake"));
    let binding = t.channel_binding().expect("binding");
    let pop = wire_v2::pop_input(&phone.host_id, &qr.invitation_id, &binding, &phone.approval_pub).expect("pop");
    let offer = msg(
        "ENROLL_OFFER",
        vec![
            ("approval_pub", FieldValue::Bytes(phone.approval_pub.clone())),
            ("device_label", FieldValue::Text("phone_sim".into())),
            ("pop_sig", FieldValue::Bytes(sign(&phone.approval, &pop).to_vec())),
        ],
    );
    link.send(0x02, conn, &t.encrypt(&offer).expect("encrypt"));
    link.send(0x02, conn, &t.encrypt(&msg("ENROLL_CONFIRMED", vec![])).expect("encrypt"));
    let _ = admin_read(&mut admin); // CODE_NEEDED
    let code = wire_v2::sas_code(&binding).expect("code");
    admin.write_all(&admin_frame(AdminType::EnrollCode, None, Some(&code))).ok();
    let mut enrollment: Option<([u8; 16], [u8; 32])> = None;
    while let Some((ty, c, body)) = link.recv() {
        if c != conn || ty != 0x81 {
            if ty == 0x82 && c == conn {
                link.send(0x03, conn, &[1]);
                break;
            }
            continue;
        }
        let Some(m) = t.decrypt(&body).ok().and_then(|p| wire_v2::decode_message(&p).ok()) else { continue };
        match m.name.as_str() {
            "ENROLL_ACCEPT" => {
                let id: [u8; 16] = bytes(&m, "enrollment_id").try_into().unwrap_or([0; 16]);
                let psk: [u8; 32] = bytes(&m, "psk").try_into().unwrap_or([0; 32]);
                enrollment = Some((id, psk));
                let done = msg("ENROLL_DONE", vec![("enrollment_id", FieldValue::Bytes(id.to_vec()))]);
                link.send(0x02, conn, &t.encrypt(&done).expect("encrypt"));
            }
            "ENROLL_ACTIVE" => log.line("paired"),
            other => log.line(&format!("enroll message {other}")),
        }
    }
    let done = admin_read(&mut admin).map(|f| (f.frame_type, f.value));
    log.line(&format!("ctl final {done:?}"));
    drop(admin);
    let Some((id, psk)) = enrollment else { die(&mut log, "not paired") };

    // Mode 1 sessions until killed (§5.3).
    link.s.set_read_timeout(Some(Duration::from_secs(120))).ok();
    loop {
        conn += 1;
        let Some(mut t) = handshake(&mut link, conn, &phone, &psk, 1, &id) else {
            log.line("mode 1 handshake failed; retrying");
            std::thread::sleep(Duration::from_secs(1));
            continue;
        };
        let binding = t.channel_binding().expect("binding");
        link.send(0x02, conn, &t.encrypt(&msg("PING", vec![("seq", FieldValue::Uint(0))])).expect("encrypt"));
        log.line("session ready");
        let mut ping_seq = 1u64;
        let mut last_ping = Instant::now();
        loop {
            let Some((ty, c, body)) = link.recv() else { die(&mut log, "daemon link ended") };
            if c != conn {
                if ty == 0x82 {
                    link.send(0x03, c, &[1]);
                }
                continue;
            }
            if ty == 0x82 {
                link.send(0x03, conn, &[1]);
                log.line("session closed by the daemon");
                break;
            }
            if ty != 0x81 {
                continue;
            }
            let Some(m) = t.decrypt(&body).ok().and_then(|p| wire_v2::decode_message(&p).ok()) else {
                log.line("undecryptable message");
                continue;
            };
            match m.name.as_str() {
                "PING" => {
                    let pong = msg("PONG", vec![("seq", FieldValue::Uint(uint(&m, "seq")))]);
                    link.send(0x02, conn, &t.encrypt(&pong).expect("encrypt"));
                }
                "REQUEST" => {
                    let policy = std::fs::read_to_string(policy_file).unwrap_or_default();
                    let policy = policy.split_whitespace().next().unwrap_or("silent").to_string();
                    log.line(&format!("request policy {policy}"));
                    let rid: [u8; 16] = bytes(&m, "request_id").try_into().unwrap_or([0; 16]);
                    let decision = match policy.as_str() {
                        "approve" => {
                            let input = ApprovalInput {
                                host_id: phone.host_id,
                                enrollment_id: id,
                                channel_binding: binding,
                                request_id: rid,
                                nonce: bytes(&m, "nonce").try_into().unwrap_or([0; 32]),
                                account: &phone.account,
                                service: match m.fields.get("service") {
                                    Some(FieldValue::Text(s)) => s,
                                    _ => "",
                                },
                                deadline_s: uint(&m, "deadline_s"),
                                issued_at: uint(&m, "issued_at"),
                            };
                            let sig = sign(&phone.approval, &wire_v2::approval_input(&input).expect("input"));
                            wire_v2::encode_decision(&rid, 1, Some(&sig), None).ok()
                        }
                        "deny" => wire_v2::encode_decision(&rid, 2, None, None).ok(),
                        "password" => wire_v2::encode_decision(&rid, 3, None, None).ok(),
                        "cannot" => wire_v2::encode_decision(&rid, 4, None, Some(3)).ok(),
                        _ => None,
                    };
                    if let Some(d) = decision {
                        link.send(0x02, conn, &t.encrypt(&d).expect("encrypt"));
                    }
                }
                "CLOSE" => log.line(&format!("close outcome {}", uint(&m, "outcome"))),
                other => log.line(&format!("message {other}")),
            }
            if last_ping.elapsed() > Duration::from_secs(10) {
                last_ping = Instant::now();
                let ping = msg("PING", vec![("seq", FieldValue::Uint(ping_seq))]);
                ping_seq += 1;
                link.send(0x02, conn, &t.encrypt(&ping).expect("encrypt"));
            }
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}
