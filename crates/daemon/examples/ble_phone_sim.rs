//! A synthetic phone that is reached over Bluetooth LE, for the disposable-VM
//! tests with virtual controllers (tests/pam_vm_t14 tier `ble`, docs/protocol_v2.md
//! §9.3, §15 T16). Test-only: never install it.
//!
//! It is `phone_sim` (same pairing, Noise channel, and approval signatures; the
//! same policy file) with the phone's real transport instead of the helper
//! socket: it opens an insecure LE L2CAP server socket on a virtual controller,
//! advertises exactly what the Android app advertises (the service UUID in the
//! advertising data, the PSM in the scan response, nothing else), and writes
//! Noise message 1 as soon as a connection is accepted. The real helper finds it
//! through BlueZ, connects, and relays to the real daemon; nothing here talks to
//! the helper socket. `phone_sim` is left unchanged, as the accepted tool of the
//! TCP tiers.
//!
//! Started as root (it needs `admin.sock` to start the pairing, and `btmgmt` to
//! advertise). Keys live in memory only. It logs event kinds and outcomes, never
//! keys, PSKs, request fields, or Bluetooth addresses.
//!
//! Usage: ble_phone_sim <account> <policy-file> <log-file> <adapter-index> <adapter-address>
//!
//! The policy file's first word is `approve`, `deny`, `password`, `cannot`,
//! `silent`, or `drop` (close the connection, as a phone leaving range does).

use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use auth_core::noise_v2::{generate_keypair, Initiator, Transport};
use auth_core::wire_v2::{self, ApprovalInput, FieldValue, Message};
use daemon::admin::{decode_admin_frame, encode_admin_frame, AdminFrame, AdminType};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};

const RUN: &str = "/run/pocket-pam";

/// The service UUID of docs/protocol_v2.md §2, in the order the Bluetooth Core
/// Specification puts a 128-bit UUID on the air (tests/vectors/ble_v2.json).
const UUID_AIR: [u8; 16] = [
    0xe4, 0x68, 0x71, 0x42, 0xca, 0x91, 0x84, 0xaf, 0xcd, 0x46, 0x0a, 0x73, 0x1b, 0x57, 0x97, 0xf9,
];

// linux/bluetooth.h and linux/l2cap.h.
const BTPROTO_L2CAP: libc::c_int = 0;
const BT_SECURITY: libc::c_int = 4;
const BDADDR_LE_PUBLIC: u8 = 1;

#[repr(C)]
struct SockaddrL2 {
    family: libc::sa_family_t,
    psm: u16,
    bdaddr: [u8; 6],
    cid: u16,
    bdaddr_type: u8,
}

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

fn address_bytes(text: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let mut parts = text.split(':');
    for i in (0..6).rev() {
        out[i] = u8::from_str_radix(parts.next()?, 16).ok()?; // the kernel's order: least significant first
    }
    parts.next().is_none().then_some(out)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// An LE L2CAP server on the virtual controller with address `adapter`, and the
/// connection it accepted last.
struct Phone {
    server: OwnedFd,
    psm: u16,
    conn: Option<std::os::unix::net::UnixStream>,
}

impl Phone {
    fn listen(adapter: [u8; 6]) -> std::io::Result<Phone> {
        // SAFETY: plain syscalls with valid arguments; results are checked.
        unsafe {
            let fd = libc::socket(libc::AF_BLUETOOTH, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, BTPROTO_L2CAP);
            if fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let fd = OwnedFd::from_raw_fd(fd);
            // The lowest security level: no bonding (§9.3).
            let sec: [u8; 2] = [1, 0];
            if libc::setsockopt(fd.as_raw_fd(), libc::SOL_BLUETOOTH, BT_SECURITY, sec.as_ptr().cast(), 2) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let addr = SockaddrL2 { family: libc::AF_BLUETOOTH as libc::sa_family_t, psm: 0, bdaddr: adapter, cid: 0, bdaddr_type: BDADDR_LE_PUBLIC };
            let len = std::mem::size_of::<SockaddrL2>() as libc::socklen_t;
            if libc::bind(fd.as_raw_fd(), (&addr as *const SockaddrL2).cast(), len) < 0 || libc::listen(fd.as_raw_fd(), 1) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            // The kernel chose a dynamic PSM.
            let mut got: SockaddrL2 = std::mem::zeroed();
            let mut glen = len;
            if libc::getsockname(fd.as_raw_fd(), (&mut got as *mut SockaddrL2).cast(), &mut glen) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(Phone { server: fd, psm: got.psm, conn: None })
        }
    }

    /// Waits for the helper's connection; the phone writes message 1 right after.
    fn accept(&mut self) -> std::io::Result<()> {
        // SAFETY: a valid listening descriptor; the result is checked and owned at once.
        let raw = unsafe { libc::accept4(self.server.as_raw_fd(), std::ptr::null_mut(), std::ptr::null_mut(), libc::SOCK_CLOEXEC) };
        if raw < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // An L2CAP stream socket reads and writes like any other descriptor; the
        // Unix stream type is only a convenient owner of it (its reads and writes
        // are plain `read` and `write`).
        // SAFETY: `raw` is a connected stream socket owned by nobody else.
        let s = unsafe { std::os::unix::net::UnixStream::from_raw_fd(raw) };
        s.set_read_timeout(Some(Duration::from_secs(120))).ok();
        self.conn = Some(s);
        Ok(())
    }

    /// One §5.1 message from the helper, or `None` when the connection ended.
    fn read_message(&mut self) -> Option<Vec<u8>> {
        let s = self.conn.as_mut()?;
        let mut h = [0u8; 2];
        s.read_exact(&mut h).ok()?;
        let len = u16::from_be_bytes(h) as usize;
        let mut body = vec![0u8; len];
        s.read_exact(&mut body).ok()?;
        Some(body)
    }

    fn write_message(&mut self, body: &[u8]) {
        if let Some(s) = self.conn.as_mut() {
            let mut v = (body.len() as u16).to_be_bytes().to_vec();
            v.extend_from_slice(body);
            let _ = s.write_all(&v);
        }
    }

    fn close(&mut self) {
        if let Some(s) = self.conn.take() {
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
    }
}

/// What the helper side of `phone_sim`'s `Link` was: here a Bluetooth
/// connection. A frame from the daemon becomes a message from the helper; the
/// end of the connection is reported like the daemon's `CLOSE`.
struct Link {
    phone: Phone,
    conn: u32,
}

impl Link {
    fn send(&mut self, t: u8, _conn: u32, body: &[u8]) {
        match t {
            0x02 => self.phone.write_message(body),
            0x03 => self.phone.close(),
            _ => {} // OPENED: the helper reports it, not the phone
        }
    }

    /// The next message as `(0x81, conn, body)`; the end of the connection as
    /// `(0x82, conn, [])`; nothing once there is no connection.
    fn recv(&mut self) -> Option<(u8, u32, Vec<u8>)> {
        self.phone.conn.as_ref()?;
        match self.phone.read_message() {
            Some(body) => Some((0x81, self.conn, body)),
            None => {
                self.phone.close();
                Some((0x82, self.conn, Vec::new()))
            }
        }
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

struct Keys {
    static_private: [u8; 32],
    approval: SigningKey,
    approval_pub: Vec<u8>,
    host_public: [u8; 32],
    host_id: [u8; 32],
    account: String,
}

/// Waits for the helper's connection, then runs the handshake as the initiator:
/// message 1 goes out at once (§5.2), message 2 comes back.
fn handshake(link: &mut Link, log: &mut Log, keys: &Keys, psk: &[u8; 32], mode: u64, id: &[u8]) -> Option<Transport> {
    link.phone.accept().ok()?;
    link.conn += 1;
    log.line(&format!("connection accepted (mode {mode})"));
    let mut init = Initiator::new(&keys.static_private, &keys.host_public, psk).ok()?;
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
    let conn = link.conn;
    link.send(0x02, conn, &m1);
    loop {
        let (t, c, body) = link.recv()?;
        match t {
            0x81 => return init.read_message2(&body).ok().map(|x| x.1),
            0x82 => {
                let _ = c;
                return None;
            }
            _ => {}
        }
    }
}

/// Advertises as the app does (§9.3): connectable, the UUID in the advertising
/// data, the PSM in the scan response. `btmgmt` is BlueZ's own tool.
fn advertise(index: u32, psm: u16, log: &mut Log) {
    let mut adv = vec![0x11, 0x07];
    adv.extend_from_slice(&UUID_AIR);
    let mut rsp = vec![0x13, 0x21];
    rsp.extend_from_slice(&UUID_AIR);
    rsp.extend_from_slice(&psm.to_be_bytes());
    let status = Command::new("btmgmt")
        .args(["-i", &format!("hci{index}"), "add-adv", "-d", &hex(&adv), "-s", &hex(&rsp), "-c", "-g", "1"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .status();
    log.line(&format!("advertising {}", if status.map(|s| s.success()).unwrap_or(false) { "started" } else { "FAILED" }));
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 6 {
        eprintln!("usage: ble_phone_sim <account> <policy-file> <log-file> <adapter-index> <adapter-address>");
        std::process::exit(2);
    }
    let (account, policy_file, log_file) = (&args[1], &args[2], &args[3]);
    let index: u32 = args[4].parse().unwrap_or(1);
    let mut log = Log(std::fs::OpenOptions::new().create(true).append(true).open(log_file).expect("log file"));
    let adapter = address_bytes(&args[5]).unwrap_or_else(|| die(&mut log, "bad adapter address"));

    // Pairing, started as root (§7.3).
    let mut admin = UnixStream::connect(format!("{RUN}/admin.sock")).unwrap_or_else(|_| die(&mut log, "admin.sock"));
    admin.set_read_timeout(Some(Duration::from_secs(120))).ok();
    admin.write_all(&admin_frame(AdminType::EnrollStart, Some(account), None)).ok();
    let inv = admin_read(&mut admin).unwrap_or_else(|| die(&mut log, "no INVITATION"));
    let qr = inv.qr.as_deref().and_then(|q| wire_v2::qr_decode(q).ok()).unwrap_or_else(|| die(&mut log, "bad INVITATION"));
    log.line("enroll started");

    let phone = Phone::listen(adapter).unwrap_or_else(|e| die(&mut log, &format!("listen: {e}")));
    let psm = phone.psm;
    log.line(&format!("listening (psm in range: {})", (0x80..=0xFF).contains(&psm)));
    advertise(index, psm, &mut log);
    let mut link = Link { phone, conn: 0 };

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
    let keys = Keys {
        static_private,
        approval,
        approval_pub,
        host_public: qr.host_static_pub,
        host_id: wire_v2::host_id(&qr.host_static_pub).expect("host id"),
        account: account.clone(),
    };

    let mut t = handshake(&mut link, &mut log, &keys, &qr.invitation_secret, 2, &qr.invitation_id)
        .unwrap_or_else(|| die(&mut log, "mode 2 handshake"));
    let conn = link.conn;
    let binding = t.channel_binding().expect("binding");
    let pop = wire_v2::pop_input(&keys.host_id, &qr.invitation_id, &binding, &keys.approval_pub).expect("pop");
    let offer = msg(
        "ENROLL_OFFER",
        vec![
            ("approval_pub", FieldValue::Bytes(keys.approval_pub.clone())),
            ("device_label", FieldValue::Text("ble_phone_sim".into())),
            ("pop_sig", FieldValue::Bytes(sign(&keys.approval, &pop).to_vec())),
        ],
    );
    link.send(0x02, conn, &t.encrypt(&offer).expect("encrypt"));
    link.send(0x02, conn, &t.encrypt(&msg("ENROLL_CONFIRMED", vec![])).expect("encrypt"));
    let _ = admin_read(&mut admin); // CODE_NEEDED
    let code = wire_v2::sas_code(&binding).expect("code");
    admin.write_all(&admin_frame(AdminType::EnrollCode, None, Some(&code))).ok();
    let mut enrollment: Option<([u8; 16], [u8; 32])> = None;
    while let Some((ty, c, body)) = link.recv() {
        if ty == 0x82 && c == conn {
            break;
        }
        if ty != 0x81 {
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

    // Mode 1 sessions until killed (§5.3), one per Bluetooth connection.
    loop {
        let Some(mut t) = handshake(&mut link, &mut log, &keys, &psk, 1, &id) else {
            log.line("mode 1 handshake failed; waiting for the next connection");
            link.phone.close();
            continue;
        };
        let conn = link.conn;
        let binding = t.channel_binding().expect("binding");
        link.send(0x02, conn, &t.encrypt(&msg("PING", vec![("seq", FieldValue::Uint(0))])).expect("encrypt"));
        log.line("session ready");
        let mut ping_seq = 1u64;
        let mut last_ping = Instant::now();
        while let Some((ty, c, body)) = link.recv() {
            if ty == 0x82 && c == conn {
                log.line("connection closed");
                break;
            }
            if ty != 0x81 {
                continue;
            }
            let Some(m) = t.decrypt(&body).ok().and_then(|p| wire_v2::decode_message(&p).ok()) else {
                log.line("undecryptable message");
                continue;
            };
            let policy = std::fs::read_to_string(policy_file).unwrap_or_default();
            let policy = policy.split_whitespace().next().unwrap_or("silent").to_string();
            match m.name.as_str() {
                "PING" => {
                    if policy == "drop" {
                        // A phone that leaves range: the connection just ends.
                        log.line("dropping the connection");
                        link.phone.close();
                        break;
                    }
                    let pong = msg("PONG", vec![("seq", FieldValue::Uint(uint(&m, "seq")))]);
                    link.send(0x02, conn, &t.encrypt(&pong).expect("encrypt"));
                }
                "REQUEST" => {
                    log.line(&format!("request policy {policy}"));
                    let rid: [u8; 16] = bytes(&m, "request_id").try_into().unwrap_or([0; 16]);
                    let decision = match policy.as_str() {
                        "approve" => {
                            let input = ApprovalInput {
                                host_id: keys.host_id,
                                enrollment_id: id,
                                channel_binding: binding,
                                request_id: rid,
                                nonce: bytes(&m, "nonce").try_into().unwrap_or([0; 32]),
                                account: &keys.account,
                                service: match m.fields.get("service") {
                                    Some(FieldValue::Text(s)) => s,
                                    _ => "",
                                },
                                deadline_s: uint(&m, "deadline_s"),
                                issued_at: uint(&m, "issued_at"),
                            };
                            let sig = sign(&keys.approval, &wire_v2::approval_input(&input).expect("input"));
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
        link.phone.close();
    }
}
