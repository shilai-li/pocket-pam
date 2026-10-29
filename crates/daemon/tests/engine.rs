//! The daemon engine end to end, without sockets: a simulated shim, a
//! simulated phone (the real Noise initiator and fresh P-256 keys), and ctl
//! frames drive enrollment (§7.3), approval (§4), denial, fallback, and
//! revocation (§8) through one `Engine`. Every key is generated at run time.

use auth_core::noise_v2::{generate_keypair, Initiator, Transport};
use auth_core::wire_v2::{self, ApprovalInput, FieldValue, Message};
use daemon::admin::{AdminFrame, AdminType};
use daemon::engine::{
    format_audit_record, AuditRecord, Engine, EngineConfig, EngineEvent, EngineIo, LinkCommand, LookupFor,
};
use daemon::enrollment::{EnrollOut, Record, RecordState};
use daemon::ipc_v3::{decode_frame, Direction, FrameType};
use daemon::request_actor::{status, DecisionKind, PhoneDecision, PhoneOut, ShimEvent};
use daemon::router::Lookup;
use daemon::sessions::{EnrollmentView, InvitationView, Message1Check};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use std::collections::{BTreeMap, HashMap};

const UNIX: u64 = 1_790_000_000;
const ACCOUNT: &str = "alice";
const UID: u32 = 1000;

// ---------- the I/O the engine sees ----------

#[derive(Debug, Clone, PartialEq, Eq)]
enum Ipc {
    Notice,
    Prepared,
    Result(u8, u8),
    Close,
}

#[derive(Default)]
struct Io {
    ipc: HashMap<u64, Vec<Ipc>>,
    lookups: Vec<(LookupFor, String)>,
    link: Vec<LinkCommand>,
    admin: Vec<AdminFrame>,
    admin_closed: usize,
    disk: BTreeMap<String, Record>,
    storage_ops: Vec<String>,
    counter: u64,
    /// The helper-socket task's command queue is full for SENDs.
    refuse_sends: bool,
    /// The helper-socket task's command queue is full for CLOSE/READY/MODE.
    refuse_control: bool,
    audits: Vec<AuditRecord>,
    repairing: Vec<(String, [u8; 16])>,
    link_resets: usize,
}

impl EngineIo for Io {
    fn ipc_write(&mut self, attempt: u64, frame: &[u8]) -> bool {
        let (f, _) = decode_frame(frame, Direction::DaemonToShim).expect("the engine wrote a valid frame");
        assert_eq!(f.ipc_id, [attempt as u8; 16], "a frame for attempt {attempt} carries another connection's ipc_id");
        let e = match f.frame_type {
            FrameType::Notice => Ipc::Notice,
            FrameType::Prepared => Ipc::Prepared,
            FrameType::Result => Ipc::Result(f.status, f.reason),
            other => panic!("unexpected {other:?}"),
        };
        self.ipc.entry(attempt).or_default().push(e);
        true
    }
    fn ipc_close(&mut self, attempt: u64) {
        self.ipc.entry(attempt).or_default().push(Ipc::Close);
    }
    fn submit_lookup(&mut self, lookup: LookupFor, account: &str) -> bool {
        self.lookups.push((lookup, account.to_string()));
        true
    }
    fn link(&mut self, command: LinkCommand) -> bool {
        if self.refuse_sends && matches!(command, LinkCommand::Send { .. }) {
            return false;
        }
        if self.refuse_control
            && matches!(command, LinkCommand::Close { .. } | LinkCommand::Ready { .. } | LinkCommand::Mode { .. })
        {
            return false;
        }
        self.link.push(command);
        true
    }
    fn admin_write(&mut self, _admin: u64, frame: &[u8]) -> bool {
        let (f, _) = daemon::admin::decode_admin_frame(frame, false).expect("a valid admin frame");
        self.admin.push(f);
        true
    }
    fn admin_close(&mut self, _admin: u64) {
        self.admin_closed += 1;
    }
    fn write_and_rename(&mut self, record: &Record) -> bool {
        self.storage_ops.push(format!("write {:?}", record.state));
        self.disk.insert(record.account.clone(), record.clone());
        true
    }
    fn unlink(&mut self, account: &str) -> bool {
        self.storage_ops.push("unlink".into());
        self.disk.remove(account);
        true
    }
    fn fsync_dir(&mut self) -> bool {
        self.storage_ops.push("fsync".into());
        true
    }
    fn read_record(&mut self, account: &str) -> Option<Record> {
        self.disk.get(account).cloned()
    }
    fn random(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            self.counter += 1;
            let v = self.counter.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
            chunk.copy_from_slice(&v.to_le_bytes()[..chunk.len()]);
        }
    }
    fn unix_now_s(&mut self) -> u64 {
        UNIX
    }
    fn audit(&mut self, record: &AuditRecord) {
        self.audits.push(record.clone());
    }
    fn log_needs_repairing(&mut self, account: &str, enrollment_id: &[u8; 16]) {
        self.repairing.push((account.to_string(), *enrollment_id));
    }
    fn link_reset(&mut self) {
        self.link_resets += 1;
    }
}

// ---------- a phone ----------

/// A fresh P-256 approval key and its 91-byte SPKI (§6.3).
fn approval_key() -> (SigningKey, Vec<u8>) {
    loop {
        let (seed, _) = generate_keypair().expect("random bytes");
        if let Ok(key) = SigningKey::from_bytes(&seed.into()) {
            let point = key.verifying_key().to_encoded_point(false);
            let mut spki = hex("3059301306072a8648ce3d020106082a8648ce3d030107034200");
            spki.extend_from_slice(point.as_bytes());
            return (key, spki);
        }
    }
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// Raw low-S `r || s` (§6.3).
fn sign(key: &SigningKey, message: &[u8]) -> [u8; 64] {
    let sig: Signature = key.sign(message);
    let sig = sig.normalize_s().unwrap_or(sig);
    sig.to_bytes().into()
}

fn msg(name: &str, fields: Vec<(&str, FieldValue)>) -> Vec<u8> {
    let m = Message { name: name.into(), fields: fields.into_iter().map(|(k, v)| (k.to_string(), v)).collect() };
    wire_v2::encode_message(&m).expect("encode")
}

struct Phone {
    static_private: [u8; 32],
    approval: SigningKey,
    approval_pub: Vec<u8>,
    host_public: [u8; 32],
    transport: Option<Transport>,
    binding: [u8; 32],
    conn: u64,
}

impl Phone {
    fn new(host_public: [u8; 32]) -> Phone {
        let (static_private, _) = generate_keypair().expect("keypair");
        let (approval, approval_pub) = approval_key();
        Phone { static_private, approval, approval_pub, host_public, transport: None, binding: [0; 32], conn: 0 }
    }

    fn decrypt(&mut self, cipher: &[u8]) -> Message {
        let plain = self.transport.as_mut().expect("transport").decrypt(cipher).expect("decrypt");
        wire_v2::decode_message(&plain).expect("a valid message")
    }

    fn encrypt(&mut self, plain: &[u8]) -> Vec<u8> {
        self.transport.as_mut().expect("transport").encrypt(plain).expect("encrypt")
    }
}

// ---------- the harness ----------

struct H {
    engine: Engine,
    io: Io,
    now: u64,
    host_public: [u8; 32],
    link_seen: usize,
    next_conn: u64,
    /// How long before its processing the link reports queuing each SEND.
    queued_delay: u64,
}

impl H {
    fn new(records: Vec<Record>, host: ([u8; 32], [u8; 32])) -> H {
        let cfg = EngineConfig::new("workstation", host.0, host.1);
        H {
            engine: Engine::new(cfg, records).expect("engine"),
            io: Io::default(),
            now: 1_000_000,
            host_public: host.1,
            link_seen: 0,
            next_conn: 1,
            queued_delay: 0,
        }
    }

    fn ev(&mut self, dt: u64, e: EngineEvent) {
        self.now += dt;
        self.engine.step(self.now, e, &mut self.io).expect("step");
    }

    /// New link commands since the last call; every SEND is reported queued,
    /// as the helper link does (§9.1).
    fn link(&mut self) -> Vec<LinkCommand> {
        let mut all = Vec::new();
        loop {
            let new: Vec<LinkCommand> = self.io.link[self.link_seen..].to_vec();
            self.link_seen = self.io.link.len();
            if new.is_empty() {
                return all;
            }
            for c in &new {
                if let LinkCommand::Send { conn, .. } = c {
                    let conn = *conn;
                    let at_ms = self.now - self.queued_delay;
                    self.ev(0, EngineEvent::LinkQueued { conn, at_ms });
                }
            }
            all.extend(new);
        }
    }

    fn sends(&mut self, conn: u64) -> Vec<Vec<u8>> {
        self.link()
            .into_iter()
            .filter_map(|c| match c {
                LinkCommand::Send { conn: k, message } if k == conn => Some(message),
                _ => None,
            })
            .collect()
    }

    fn data(&mut self, conn: u64, message: Vec<u8>) {
        self.ev(1, EngineEvent::LinkData { conn, message });
    }

    /// A phone handshake of `mode` for `id` with `psk`; returns HELLO_ACK.
    fn handshake(&mut self, phone: &mut Phone, mode: u64, id: [u8; 16], psk: [u8; 32]) -> Message {
        self.handshake_kind(phone, mode, 1, id, psk)
    }

    fn handshake_kind(&mut self, phone: &mut Phone, mode: u64, kind: u8, id: [u8; 16], psk: [u8; 32]) -> Message {
        let conn = self.next_conn;
        self.next_conn += 1;
        phone.conn = conn;
        let mut init = Initiator::new(&phone.static_private, &phone.host_public, &psk).expect("initiator");
        let hello = msg(
            "HELLO",
            vec![
                ("wire_version", FieldValue::Uint(2)),
                ("mode", FieldValue::Uint(mode)),
                ("id", FieldValue::Bytes(id.to_vec())),
                ("sent_at", FieldValue::Uint(UNIX)),
            ],
        );
        let m1 = init.write_message1(&hello).expect("message 1");
        self.ev(1, EngineEvent::LinkOpened { conn, kind, at_ms: self.now + 1 });
        self.data(conn, m1);
        let link = self.link();
        assert!(link.contains(&LinkCommand::Mode { conn, mode: mode as u8 }), "{link:?}");
        let m2 = link
            .into_iter()
            .find_map(|c| match c {
                LinkCommand::Send { conn: k, message } if k == conn => Some(message),
                _ => None,
            })
            .expect("message 2");
        let (payload, transport) = init.read_message2(&m2).expect("message 2 decrypts");
        phone.binding = transport.channel_binding().expect("binding");
        phone.transport = Some(transport);
        wire_v2::decode_message(&payload).expect("HELLO_ACK")
    }

    fn admin(&mut self, frame_type: AdminType, account: Option<&str>, code: Option<&str>) {
        self.admin_on(1, frame_type, account, code);
    }

    fn admin_on(&mut self, admin: u64, frame_type: AdminType, account: Option<&str>, code: Option<&str>) {
        let frame = AdminFrame {
            frame_type,
            account: account.map(str::to_string),
            code: code.map(str::to_string),
            qr: None,
            expires_in_s: None,
            device_label: None,
            value: None,
        };
        self.ev(1, EngineEvent::AdminFrame { admin, frame });
    }

    fn begin(&mut self, attempt: u64) {
        let e = self.now + 1 + 2_000;
        self.ev(
            1,
            EngineEvent::Begin {
                attempt,
                ipc_id: [attempt as u8; 16],
                user: ACCOUNT.into(),
                service: "sudo".into(),
                ruser: ACCOUNT.into(),
                e_deadline_ms: e,
            },
        );
        let (lookup, account) = self.io.lookups.pop().expect("a lookup");
        assert_eq!((lookup, account.as_str()), (LookupFor::Attempt(attempt), ACCOUNT));
        self.ev(1, EngineEvent::LookupDone { lookup, result: Lookup::Found { uid: UID } });
    }

    fn ipc(&self, attempt: u64) -> Vec<Ipc> {
        self.io.ipc.get(&attempt).cloned().unwrap_or_default()
    }
}

/// Enrolls a new phone through ctl and a mode 2 session; returns the phone,
/// its enrollment ID, and PSK.
fn enroll(h: &mut H) -> (Phone, [u8; 16], [u8; 32]) {
    h.ev(0, EngineEvent::AdminConnected { admin: 1 });
    h.admin(AdminType::EnrollStart, Some(ACCOUNT), None);
    let (lookup, _) = h.io.lookups.pop().expect("admin lookup");
    h.ev(1, EngineEvent::LookupDone { lookup, result: Lookup::Found { uid: UID } });
    let inv = h.io.admin.last().expect("INVITATION").clone();
    assert_eq!(inv.frame_type, AdminType::Invitation);
    assert_eq!(inv.expires_in_s, Some(120));
    let qr = wire_v2::qr_decode(inv.qr.as_deref().expect("qr")).expect("a valid QR payload");
    assert_eq!((qr.host_static_pub, qr.account.as_str(), qr.host_label.as_str()), (h.host_public, ACCOUNT, "workstation"));
    assert!(h.link().contains(&LinkCommand::Want(true)), "an open invitation sets WANT");

    let mut phone = Phone::new(h.host_public);
    let ack = h.handshake(&mut phone, 2, qr.invitation_id, qr.invitation_secret);
    assert_eq!(ack.fields.get("host_label"), Some(&FieldValue::Text("workstation".into())));
    let host_id = wire_v2::host_id(&h.host_public).unwrap();
    let pop = wire_v2::pop_input(&host_id, &qr.invitation_id, &phone.binding, &phone.approval_pub).unwrap();
    let pop_sig = sign(&phone.approval, &pop);
    let offer = msg(
        "ENROLL_OFFER",
        vec![
            ("approval_pub", FieldValue::Bytes(phone.approval_pub.clone())),
            ("device_label", FieldValue::Text("Test phone".into())),
            ("pop_sig", FieldValue::Bytes(pop_sig.to_vec())),
        ],
    );
    let conn = phone.conn;
    let c = phone.encrypt(&offer);
    h.data(conn, c);
    assert!(h.link().contains(&LinkCommand::Ready { conn }));
    assert_eq!(h.io.admin.last().map(|f| (f.frame_type, f.device_label.clone())), Some((AdminType::CodeNeeded, Some("Test phone".into()))));

    let c = phone.encrypt(&msg("ENROLL_CONFIRMED", vec![]));
    h.data(conn, c);
    let code = wire_v2::sas_code(&phone.binding).unwrap();
    h.admin(AdminType::EnrollCode, None, Some(&code));
    let sends = h.sends(conn);
    assert_eq!(sends.len(), 1, "ENROLL_ACCEPT");
    let accept = phone.decrypt(&sends[0]);
    assert_eq!(accept.name, "ENROLL_ACCEPT");
    let id: [u8; 16] = match accept.fields.get("enrollment_id") {
        Some(FieldValue::Bytes(b)) => b.as_slice().try_into().unwrap(),
        other => panic!("{other:?}"),
    };
    let psk: [u8; 32] = match accept.fields.get("psk") {
        Some(FieldValue::Bytes(b)) => b.as_slice().try_into().unwrap(),
        other => panic!("{other:?}"),
    };
    assert_eq!(h.io.disk[ACCOUNT].state, RecordState::Pending, "ENROLL_ACCEPT only after the pending record");

    let c = phone.encrypt(&msg("ENROLL_DONE", vec![("enrollment_id", FieldValue::Bytes(id.to_vec()))]));
    h.data(conn, c);
    let link = h.link();
    let active = link.iter().find_map(|c| match c {
        LinkCommand::Send { conn: k, message } if *k == conn => Some(message.clone()),
        _ => None,
    });
    assert_eq!(phone.decrypt(&active.expect("ENROLL_ACTIVE")).name, "ENROLL_ACTIVE");
    assert!(link.contains(&LinkCommand::Close { conn }), "the enrollment session closes");
    assert_eq!(h.io.admin.last().map(|f| (f.frame_type, f.value)), Some((AdminType::Done, Some(1))));
    assert_eq!(h.io.disk[ACCOUNT].state, RecordState::Active);
    assert_eq!(h.engine.enrolled_accounts(), vec![ACCOUNT.to_string()]);
    h.ev(0, EngineEvent::AdminEof { admin: 1 });
    (phone, id, psk)
}

/// A mode 1 session made ready with PING seq 0 (answered with PONG seq 0).
fn connect(h: &mut H, phone: &mut Phone, id: [u8; 16], psk: [u8; 32]) {
    h.handshake(phone, 1, id, psk);
    let conn = phone.conn;
    let c = phone.encrypt(&msg("PING", vec![("seq", FieldValue::Uint(0))]));
    h.data(conn, c);
    let sends = h.sends(conn);
    assert_eq!(sends.len(), 1, "PONG");
    let pong = phone.decrypt(&sends[0]);
    assert_eq!((pong.name.as_str(), pong.fields.get("seq")), ("PONG", Some(&FieldValue::Uint(0))));
}

/// The phone's REQUEST for the attempt just dispatched.
fn request(h: &mut H, phone: &mut Phone) -> Message {
    let sends = h.sends(phone.conn);
    assert_eq!(sends.len(), 1, "one REQUEST");
    let req = phone.decrypt(&sends[0]);
    assert_eq!(req.name, "REQUEST");
    req
}

fn approve(h: &mut H, phone: &mut Phone, req: &Message, id: [u8; 16]) {
    let f = |k: &str| req.fields.get(k).cloned().unwrap();
    let (FieldValue::Bytes(rid), FieldValue::Bytes(nonce), FieldValue::Uint(deadline_s), FieldValue::Uint(issued_at)) =
        (f("request_id"), f("nonce"), f("deadline_s"), f("issued_at"))
    else {
        panic!("REQUEST fields")
    };
    let rid: [u8; 16] = rid.as_slice().try_into().unwrap();
    let input = ApprovalInput {
        host_id: wire_v2::host_id(&h.host_public).unwrap(),
        enrollment_id: id,
        channel_binding: phone.binding,
        request_id: rid,
        nonce: nonce.as_slice().try_into().unwrap(),
        account: ACCOUNT,
        service: "sudo",
        deadline_s,
        issued_at,
    };
    let sig = sign(&phone.approval, &wire_v2::approval_input(&input).unwrap());
    let d = wire_v2::encode_decision(&rid, 1, Some(&sig), None).unwrap();
    let conn = phone.conn;
    let c = phone.encrypt(&d);
    h.data(conn, c);
}

fn fresh_host() -> ([u8; 32], [u8; 32]) {
    generate_keypair().expect("host keypair")
}

#[test]
fn enroll_then_approve_sudo() {
    let mut h = H::new(vec![], fresh_host());
    let (mut phone, id, psk) = enroll(&mut h);
    assert_eq!(h.io.storage_ops, vec!["write Pending", "fsync", "write Active", "fsync"]);

    connect(&mut h, &mut phone, id, psk);
    h.begin(1);
    assert_eq!(h.ipc(1), vec![Ipc::Notice], "NOTICE before REQUEST (I1)");
    let req = request(&mut h, &mut phone);
    approve(&mut h, &mut phone, &req, id);
    assert_eq!(h.ipc(1), vec![Ipc::Notice, Ipc::Prepared]);
    h.ev(1, EngineEvent::Shim { attempt: 1, event: ShimEvent::Commit });
    assert_eq!(h.ipc(1), vec![Ipc::Notice, Ipc::Prepared, Ipc::Result(status::APPROVED, 0), Ipc::Close]);
    let sends = h.sends(phone.conn);
    let close = phone.decrypt(&sends[0]);
    assert_eq!((close.name.as_str(), close.fields.get("outcome")), ("CLOSE", Some(&FieldValue::Uint(1))), "approved_used");
}

#[test]
fn deny_then_deny_window() {
    let mut h = H::new(vec![], fresh_host());
    let (mut phone, id, psk) = enroll(&mut h);
    connect(&mut h, &mut phone, id, psk);
    h.begin(1);
    let req = request(&mut h, &mut phone);
    let rid: [u8; 16] = match req.fields.get("request_id") {
        Some(FieldValue::Bytes(b)) => b.as_slice().try_into().unwrap(),
        _ => panic!(),
    };
    let conn = phone.conn;
    let c = phone.encrypt(&wire_v2::encode_decision(&rid, 2, None, None).unwrap());
    h.data(conn, c);
    assert_eq!(h.ipc(1), vec![Ipc::Notice, Ipc::Result(status::DENIED, 1), Ipc::Close]);
    // The next attempt within W is refused at once (DENIED(2), ADR 0009).
    h.begin(2);
    assert_eq!(h.ipc(2), vec![Ipc::Result(status::DENIED, 2), Ipc::Close]);
}

/// ADR 0015: decision 6 over a real session chooses the password like decision
/// 3, and the next attempt is dispatched to the phone instead of the password.
#[test]
fn use_password_without_window_dispatches_the_next_attempt() {
    let mut h = H::new(vec![], fresh_host());
    let (mut phone, id, psk) = enroll(&mut h);
    connect(&mut h, &mut phone, id, psk);
    h.begin(1);
    let req = request(&mut h, &mut phone);
    let rid: [u8; 16] = match req.fields.get("request_id") {
        Some(FieldValue::Bytes(b)) => b.as_slice().try_into().unwrap(),
        _ => panic!(),
    };
    let conn = phone.conn;
    let c = phone.encrypt(&wire_v2::encode_decision(&rid, 6, None, None).unwrap());
    h.data(conn, c);
    assert_eq!(h.ipc(1), vec![Ipc::Notice, Ipc::Result(status::USER_CHOSE_PASSWORD, 0), Ipc::Close]);
    let close = phone.decrypt(&h.sends(conn).pop().expect("CLOSE for the request"));
    assert_eq!((close.name.as_str(), close.fields.get("outcome")), ("CLOSE", Some(&FieldValue::Uint(4))));
    h.begin(2);
    let next = request(&mut h, &mut phone);
    assert_eq!(next.name, "REQUEST");
    assert_eq!(h.ipc(2), vec![Ipc::Notice]);
}

/// ADR 0013: decision 5 over a real session denies like decision 2, and the
/// next attempt is dispatched to the phone instead of refused.
#[test]
fn deny_without_window_dispatches_the_next_attempt() {
    let mut h = H::new(vec![], fresh_host());
    let (mut phone, id, psk) = enroll(&mut h);
    connect(&mut h, &mut phone, id, psk);
    h.begin(1);
    let req = request(&mut h, &mut phone);
    let rid: [u8; 16] = match req.fields.get("request_id") {
        Some(FieldValue::Bytes(b)) => b.as_slice().try_into().unwrap(),
        _ => panic!(),
    };
    let conn = phone.conn;
    let c = phone.encrypt(&wire_v2::encode_decision(&rid, 5, None, None).unwrap());
    h.data(conn, c);
    assert_eq!(h.ipc(1), vec![Ipc::Notice, Ipc::Result(status::DENIED, 1), Ipc::Close]);
    let close = phone.decrypt(&h.sends(conn).pop().expect("CLOSE for the denied request"));
    assert_eq!((close.name.as_str(), close.fields.get("outcome")), ("CLOSE", Some(&FieldValue::Uint(3))));
    h.begin(2);
    let next = request(&mut h, &mut phone);
    assert_eq!(next.name, "REQUEST");
    assert_eq!(h.ipc(2), vec![Ipc::Notice]);
}

#[test]
fn no_session_falls_back_and_unknown_accounts_are_refused() {
    let mut h = H::new(vec![], fresh_host());
    let (_phone, _id, _psk) = enroll(&mut h);
    // The enrollment session closed: no fresh ready session.
    h.begin(1);
    assert_eq!(h.ipc(1), vec![Ipc::Result(status::NOT_DISPATCHED, 1), Ipc::Close]);
    // An account without an enrollment: row 5 via the registry.
    h.ev(1, EngineEvent::Begin { attempt: 2, ipc_id: [2; 16], user: "bob".into(), service: "sudo".into(), ruser: "bob".into(), e_deadline_ms: h.now + 2_000 });
    let (lookup, _) = h.io.lookups.pop().unwrap();
    h.ev(1, EngineEvent::LookupDone { lookup, result: Lookup::Found { uid: 1001 } });
    assert_eq!(h.ipc(2), vec![Ipc::Result(status::NO_ENROLLMENT, 1), Ipc::Close]);
}

#[test]
fn restart_loads_the_record_and_approves() {
    let host = fresh_host();
    let mut h = H::new(vec![], host);
    let (mut phone, id, psk) = enroll(&mut h);
    let record = h.io.disk[ACCOUNT].clone();
    // A new daemon with the stored record (§7.4 Restart).
    let mut h = H::new(vec![record], host);
    connect(&mut h, &mut phone, id, psk);
    h.begin(1);
    let req = request(&mut h, &mut phone);
    approve(&mut h, &mut phone, &req, id);
    h.ev(1, EngineEvent::Shim { attempt: 1, event: ShimEvent::Commit });
    assert_eq!(h.ipc(1).last(), Some(&Ipc::Close));
    assert!(h.ipc(1).contains(&Ipc::Result(status::APPROVED, 0)));
}

#[test]
fn wrong_psk_or_unknown_enrollment_gets_no_message_2() {
    let mut h = H::new(vec![], fresh_host());
    let (mut phone, id, psk) = enroll(&mut h);
    for (id, psk) in [(id, [9u8; 32]), ([7u8; 16], psk)] {
        let conn = h.next_conn;
        h.next_conn += 1;
        let mut init = Initiator::new(&phone.static_private, &phone.host_public, &psk).unwrap();
        let hello = msg(
            "HELLO",
            vec![("wire_version", FieldValue::Uint(2)), ("mode", FieldValue::Uint(1)), ("id", FieldValue::Bytes(id.to_vec())), ("sent_at", FieldValue::Uint(UNIX))],
        );
        let m1 = init.write_message1(&hello).unwrap();
        h.ev(1, EngineEvent::LinkOpened { conn, kind: 1, at_ms: h.now + 1 });
        h.data(conn, m1);
        let link = h.link();
        // A wrong PSK is only detected by the phone: message 2 then fails to decrypt.
        if let Some(m2) = link.iter().find_map(|c| match c {
            LinkCommand::Send { conn: k, message } if *k == conn => Some(message.clone()),
            _ => None,
        }) {
            assert!(init.read_message2(&m2).is_err(), "message 2 must not decrypt with the wrong PSK");
        } else {
            assert!(link.contains(&LinkCommand::Close { conn }), "unknown enrollment closed: {link:?}");
        }
    }
    // The real phone still connects.
    connect(&mut h, &mut phone, id, psk);
}

#[test]
fn revoke_ends_the_request_and_refuses_later_ones() {
    let mut h = H::new(vec![], fresh_host());
    let (mut phone, id, psk) = enroll(&mut h);
    connect(&mut h, &mut phone, id, psk);
    h.begin(1);
    let _req = request(&mut h, &mut phone);
    h.ev(0, EngineEvent::AdminConnected { admin: 2 });
    let frame = AdminFrame {
        frame_type: AdminType::Revoke,
        account: Some(ACCOUNT.into()),
        code: None,
        qr: None,
        expires_in_s: None,
        device_label: None,
        value: None,
    };
    h.ev(1, EngineEvent::AdminFrame { admin: 2, frame });
    assert_eq!(h.io.admin.last().map(|f| (f.frame_type, f.value)), Some((AdminType::Done, Some(2))));
    assert_eq!(h.ipc(1), vec![Ipc::Notice, Ipc::Result(status::FAILED_AFTER_DISPATCH, 6), Ipc::Close]);
    assert!(!h.io.disk.contains_key(ACCOUNT), "record deleted");
    assert!(h.engine.enrolled_accounts().is_empty());
    // The phone's session is closed and a new handshake is refused.
    assert!(h.link().contains(&LinkCommand::Close { conn: phone.conn }));
    let conn = h.next_conn;
    let mut init = Initiator::new(&phone.static_private, &phone.host_public, &psk).unwrap();
    let hello = msg(
        "HELLO",
        vec![("wire_version", FieldValue::Uint(2)), ("mode", FieldValue::Uint(1)), ("id", FieldValue::Bytes(id.to_vec())), ("sent_at", FieldValue::Uint(UNIX))],
    );
    let m1 = init.write_message1(&hello).unwrap();
    h.ev(1, EngineEvent::LinkOpened { conn, kind: 1, at_ms: h.now + 1 });
    h.data(conn, m1);
    assert!(h.link().contains(&LinkCommand::Close { conn }), "no message 2 after revocation");
    h.begin(2);
    assert_eq!(h.ipc(2), vec![Ipc::Result(status::NO_ENROLLMENT, 1), Ipc::Close]);
}

#[test]
fn leftover_pending_record_is_deleted_before_a_new_invitation() {
    let mut h = H::new(vec![], fresh_host());
    let mut stale = Record {
        account: ACCOUNT.into(),
        uid: UID,
        enrollment_id: [1; 16],
        phone_static: [2; 32],
        approval_pub: vec![4; 91],
        psk: [3; 32],
        device_label: "old".into(),
        created_unix: UNIX,
        state: RecordState::Pending,
    };
    h.io.disk.insert(ACCOUNT.into(), stale.clone());
    h.ev(0, EngineEvent::AdminConnected { admin: 1 });
    h.admin(AdminType::EnrollStart, Some(ACCOUNT), None);
    let (lookup, _) = h.io.lookups.pop().unwrap();
    h.ev(1, EngineEvent::LookupDone { lookup, result: Lookup::Found { uid: UID } });
    assert_eq!(h.io.storage_ops, vec!["unlink", "fsync"]);
    assert_eq!(h.io.admin.last().map(|f| f.frame_type), Some(AdminType::Invitation));
    // An active record on disk refuses ENROLL_START with FAILED(2) and touches nothing.
    let mut h = H::new(vec![], fresh_host());
    stale.state = RecordState::Active;
    h.io.disk.insert(ACCOUNT.into(), stale);
    h.ev(0, EngineEvent::AdminConnected { admin: 1 });
    h.admin(AdminType::EnrollStart, Some(ACCOUNT), None);
    let (lookup, _) = h.io.lookups.pop().unwrap();
    h.ev(1, EngineEvent::LookupDone { lookup, result: Lookup::Found { uid: UID } });
    assert!(h.io.storage_ops.is_empty());
    assert_eq!(h.io.admin.last().map(|f| (f.frame_type, f.value)), Some((AdminType::Failed, Some(2))));
}

fn sends_to(link: &[LinkCommand], conn: u64) -> usize {
    link.iter().filter(|c| matches!(c, LinkCommand::Send { conn: k, .. } | LinkCommand::Ready { conn: k } if *k == conn)).count()
}

/// A mode-1 session that was pending when its enrollment was
/// revoked is closed then, and after re-enrollment it reaches nothing.
#[test]
fn revocation_closes_pending_sessions() {
    let mut h = H::new(vec![], fresh_host());
    let (mut old_phone, id, psk) = enroll(&mut h);
    h.handshake(&mut old_phone, 1, id, psk); // message 2 sent, not yet ready
    let pending = old_phone.conn;
    h.ev(0, EngineEvent::AdminConnected { admin: 2 });
    h.admin_on(2, AdminType::Revoke, Some(ACCOUNT), None);
    assert_eq!(h.io.admin.last().map(|f| (f.frame_type, f.value)), Some((AdminType::Done, Some(2))));
    assert!(h.link().contains(&LinkCommand::Close { conn: pending }), "the pending session is closed at revocation");
    // The account is paired again, with a new phone.
    let (_new_phone, _, _) = enroll(&mut h);
    let c = old_phone.encrypt(&msg("PING", vec![("seq", FieldValue::Uint(0))]));
    h.data(pending, c);
    assert_eq!(sends_to(&h.link(), pending), 0, "no READY or PONG for the old session");
    h.begin(1);
    assert_eq!(h.ipc(1), vec![Ipc::Result(status::NOT_DISPATCHED, 1), Ipc::Close], "the new enrollment has no session");
}

/// A session for a cancelled invitation is closed when the
/// transaction ends and never reaches the next transaction.
#[test]
fn cancelled_invitation_sessions_reach_nothing() {
    let mut h = H::new(vec![], fresh_host());
    h.ev(0, EngineEvent::AdminConnected { admin: 1 });
    h.admin(AdminType::EnrollStart, Some(ACCOUNT), None);
    let (lookup, _) = h.io.lookups.pop().unwrap();
    h.ev(1, EngineEvent::LookupDone { lookup, result: Lookup::Found { uid: UID } });
    let qr = wire_v2::qr_decode(h.io.admin.last().unwrap().qr.as_deref().unwrap()).unwrap();
    let mut phone = Phone::new(h.host_public);
    h.handshake(&mut phone, 2, qr.invitation_id, qr.invitation_secret);
    let conn = phone.conn;
    h.admin(AdminType::Cancel, None, None);
    assert_eq!(h.io.admin.last().map(|f| (f.frame_type, f.value)), Some((AdminType::Done, Some(6))));
    assert!(h.link().contains(&LinkCommand::Close { conn }), "the invitation's session is closed");
    // A second transaction for the account.
    h.ev(0, EngineEvent::AdminConnected { admin: 2 });
    h.admin_on(2, AdminType::EnrollStart, Some(ACCOUNT), None);
    let (lookup, _) = h.io.lookups.pop().unwrap();
    h.ev(1, EngineEvent::LookupDone { lookup, result: Lookup::Found { uid: UID } });
    assert_eq!(h.io.admin.last().map(|f| f.frame_type), Some(AdminType::Invitation));
    // The old session offers, authenticated for the first invitation.
    let host_id = wire_v2::host_id(&h.host_public).unwrap();
    let pop = wire_v2::pop_input(&host_id, &qr.invitation_id, &phone.binding, &phone.approval_pub).unwrap();
    let offer = msg(
        "ENROLL_OFFER",
        vec![
            ("approval_pub", FieldValue::Bytes(phone.approval_pub.clone())),
            ("device_label", FieldValue::Text("old".into())),
            ("pop_sig", FieldValue::Bytes(sign(&phone.approval, &pop).to_vec())),
        ],
    );
    let c = phone.encrypt(&offer);
    h.data(conn, c);
    assert_eq!(h.io.admin.last().map(|f| f.frame_type), Some(AdminType::Invitation), "no CODE_NEEDED from the old session");
    assert_eq!(sends_to(&h.link(), conn), 0);
}

/// The message-1 and readiness waits run from the times the
/// link reports (OPENED processed, message 2 queued), not from when the
/// engine sees them.
#[test]
fn link_waits_run_from_the_reported_times() {
    let mut h = H::new(vec![], fresh_host());
    let (mut phone, id, psk) = enroll(&mut h);
    let conn = 100;
    let mut init = Initiator::new(&phone.static_private, &phone.host_public, &psk).unwrap();
    let hello = msg(
        "HELLO",
        vec![("wire_version", FieldValue::Uint(2)), ("mode", FieldValue::Uint(1)), ("id", FieldValue::Bytes(id.to_vec())), ("sent_at", FieldValue::Uint(UNIX))],
    );
    let m1 = init.write_message1(&hello).unwrap();
    let at_ms = h.now - 9_990;
    h.ev(0, EngineEvent::LinkOpened { conn, kind: 1, at_ms });
    h.ev(10, EngineEvent::LinkData { conn, message: m1 });
    let link = h.link();
    assert!(link.contains(&LinkCommand::Close { conn }) && !link.contains(&LinkCommand::Mode { conn, mode: 1 }), "{link:?}");

    // Message 2 reported queued 9.99 s before the engine processed it.
    h.queued_delay = 9_990;
    h.handshake(&mut phone, 1, id, psk);
    h.queued_delay = 0;
    let conn = phone.conn;
    let c = phone.encrypt(&msg("PING", vec![("seq", FieldValue::Uint(0))]));
    h.ev(10, EngineEvent::LinkData { conn, message: c });
    let link = h.link();
    assert!(link.contains(&LinkCommand::Close { conn }) && sends_to(&link, conn) == 0, "{link:?}");
}

/// A REQUEST the helper-socket task cannot take drops the session (I10):
/// the dispatched attempt ends as session lost.
#[test]
fn a_refused_send_drops_the_session() {
    let mut h = H::new(vec![], fresh_host());
    let (mut phone, id, psk) = enroll(&mut h);
    connect(&mut h, &mut phone, id, psk);
    h.io.refuse_sends = true;
    h.begin(1);
    assert_eq!(h.ipc(1), vec![Ipc::Notice, Ipc::Result(status::FAILED_AFTER_DISPATCH, 2), Ipc::Close]);
    assert!(h.link().contains(&LinkCommand::Close { conn: phone.conn }));
}

/// When the helper-socket command channel cannot accept a control command
/// (`Mode`, `Ready`, or `Close`), the engine requests a link reset rather than
/// silently desynchronizing connection slots with `HelperLink`.
#[test]
fn link_command_failure_requests_link_reset() {
    let mut h = H::new(vec![], fresh_host());
    let (mut phone, id, psk) = enroll(&mut h);
    connect(&mut h, &mut phone, id, psk);
    h.io.refuse_control = true;
    // Closing the connection on an invalid transport message triggers Close -> link_reset().
    h.data(phone.conn, vec![0u8; 32]);
    assert!(h.io.link_resets >= 1, "expected link_reset on refused Close");

    // Refused Mode during message 1 handling also triggers link_reset().
    let mut h = H::new(vec![], fresh_host());
    let (phone, id, psk) = enroll(&mut h);
    h.io.refuse_control = true;
    let conn = h.next_conn;
    h.next_conn += 1;
    let mut init = Initiator::new(&phone.static_private, &phone.host_public, &psk).unwrap();
    let hello = msg(
        "HELLO",
        vec![
            ("wire_version", FieldValue::Uint(2)),
            ("mode", FieldValue::Uint(1)),
            ("id", FieldValue::Bytes(id.to_vec())),
            ("sent_at", FieldValue::Uint(UNIX)),
        ],
    );
    let m1 = init.write_message1(&hello).unwrap();
    h.ev(1, EngineEvent::LinkOpened { conn, kind: 1, at_ms: h.now + 1 });
    h.data(conn, m1);
    assert!(h.io.link_resets >= 1, "expected link_reset on refused Mode");
}

/// §11 audit log records outcomes, transport carrier (TCP vs BLE), enrollment ID,
/// and `needs re-pairing` warnings without leaking secret material.
#[test]
fn audit_records_cover_outcomes_carriers_and_redact_secrets() {
    let mut h = H::new(vec![], fresh_host());
    // 1. Router/actor refusal before enrollment -> not dispatched, no carrier.
    h.begin(1);
    assert_eq!(h.ipc(1), vec![Ipc::Result(status::NO_ENROLLMENT, 1), Ipc::Close]);
    assert_eq!(h.io.audits.len(), 1);
    let a0 = &h.io.audits[0];
    assert_eq!(a0.account, ACCOUNT);
    assert_eq!(a0.service, "sudo");
    assert_eq!(a0.final_status, Some((status::NO_ENROLLMENT, 1)));
    assert_eq!(a0.enrollment_id, None);
    assert_eq!(a0.transport_kind, None);
    assert!(!a0.dispatched);
    let line0 = format_audit_record(a0);
    assert!(line0.contains("status=no_enrollment reason=1 enrollment=none transport=none dispatched=false"), "{line0}");

    // 2. TCP (kind 1) dispatch + approve.
    let (mut phone, id, psk) = enroll(&mut h);
    connect(&mut h, &mut phone, id, psk);
    h.begin(2);
    let req = request(&mut h, &mut phone);
    approve(&mut h, &mut phone, &req, id);
    h.ev(1, EngineEvent::Shim { attempt: 2, event: ShimEvent::Commit });
    assert_eq!(h.ipc(2), vec![Ipc::Notice, Ipc::Prepared, Ipc::Result(status::APPROVED, 0), Ipc::Close]);
    let a1 = h.io.audits.last().unwrap();
    assert_eq!(a1.final_status, Some((status::APPROVED, 0)));
    assert_eq!(a1.enrollment_id, Some(id));
    assert_eq!(a1.transport_kind, Some(1));
    assert!(a1.dispatched);
    let line1 = format_audit_record(a1);
    assert!(line1.contains("status=approved reason=0") && line1.contains("transport=tcp dispatched=true"), "{line1}");

    // 3. BLE (kind 2) dispatch + cannot_approve(reason = 1) -> logs needs re-pairing.
    h.ev(1, EngineEvent::LinkClosed { conn: phone.conn });
    h.handshake_kind(&mut phone, 1, 2, id, psk);
    let ping = phone.encrypt(&msg("PING", vec![("seq", FieldValue::Uint(0))]));
    h.data(phone.conn, ping);
    let sends = h.sends(phone.conn);
    assert_eq!(phone.decrypt(&sends[0]).name, "PONG");
    h.begin(3);
    let req = request(&mut h, &mut phone);
    let FieldValue::Bytes(rid) = req.fields.get("request_id").cloned().unwrap() else {
        panic!("request_id");
    };
    let rid: [u8; 16] = rid.as_slice().try_into().unwrap();
    let dec = wire_v2::encode_decision(&rid, 4, None, Some(1)).unwrap();
    let c = phone.encrypt(&dec);
    h.data(phone.conn, c);
    assert_eq!(h.ipc(3), vec![Ipc::Notice, Ipc::Result(status::FAILED_AFTER_DISPATCH, 3), Ipc::Close]);
    assert_eq!(h.io.repairing, vec![(ACCOUNT.to_string(), id)]);
    let a2 = h.io.audits.last().unwrap();
    assert_eq!(a2.transport_kind, Some(2));
    let line2 = format_audit_record(a2);
    assert!(line2.contains("status=failed_after_dispatch reason=3") && line2.contains("transport=ble dispatched=true"), "{line2}");

    // 4. Escaping prevents log injection on weird account/service strings.
    let weird = AuditRecord {
        time_unix_s: UNIX,
        account: "al\"ice\nfake=1".into(),
        service: "su\\do".into(),
        final_status: None,
        enrollment_id: None,
        transport_kind: None,
        dispatched: true,
    };
    let line = format_audit_record(&weird);
    assert!(!line.contains('\n'), "newline escaped: {line:?}");
    assert!(line.contains("account=\"al\\\"ice"), "quote escaped: {line}");
    assert!(line.contains("status=aborted reason=0"), "{line}");
}

/// Secret-bearing structs redact key/PSK/code/QR/nonce/sig material in `Debug`.
#[test]
fn debug_representations_redact_secrets() {
    let cfg = EngineConfig::new("host", [0xab; 32], [0x11; 32]);
    let s = format!("{cfg:?}");
    assert!(s.contains("<redacted>") && !s.contains("171"), "EngineConfig leaked private key: {s}");

    let rec = Record {
        account: "alice".into(),
        uid: 1000,
        enrollment_id: [1; 16],
        phone_static: [2; 32],
        approval_pub: vec![3; 91],
        psk: [0xcd; 32],
        device_label: "Phone".into(),
        created_unix: UNIX,
        state: RecordState::Active,
    };
    let s = format!("{rec:?}");
    assert!(s.contains("<redacted>") && !s.contains("205"), "Record leaked psk: {s}");

    let acc = EnrollOut::Accept {
        enrollment_id: [1; 16],
        psk: [0xef; 32],
        account: "alice".into(),
        host_label: "workstation".into(),
    };
    let s = format!("{acc:?}");
    assert!(s.contains("<redacted>") && !s.contains("239"), "EnrollOut leaked psk: {s}");

    let af = AdminFrame {
        frame_type: AdminType::Invitation,
        account: Some("alice".into()),
        code: Some("654321".into()),
        qr: Some("pocketpam://v2/secret-payload".into()),
        expires_in_s: Some(120),
        device_label: None,
        value: None,
    };
    let s = format!("{af:?}");
    assert!(
        s.contains("<redacted>") && !s.contains("654321") && !s.contains("secret-payload"),
        "AdminFrame leaked code or qr: {s}"
    );

    let ev = EnrollmentView { active: true, phone_static: [2; 32], psk: [0xde; 32] };
    assert!(!format!("{ev:?}").contains("222"), "EnrollmentView leaked psk");
    let iv = InvitationView { expires_ms: 1, used: false, secret: [0xde; 32] };
    assert!(!format!("{iv:?}").contains("222"), "InvitationView leaked secret");
    let m1c = Message1Check::Accept { mode: 1, id: [1; 16], psk: [0xde; 32] };
    assert!(!format!("{m1c:?}").contains("222"), "Message1Check leaked psk");

    let pd = PhoneDecision {
        request_id: [1; 16],
        kind: DecisionKind::Approve,
        sig: Some([0xfa; 64]),
        reason: None,
    };
    assert!(!format!("{pd:?}").contains("250"), "PhoneDecision leaked sig");

    let po = PhoneOut::Request {
        request_id: [1; 16],
        nonce: [0xfb; 32],
        account: "alice".into(),
        service: "sudo".into(),
        issued_at: UNIX,
        deadline_s: 30,
    };
    assert!(!format!("{po:?}").contains("251"), "PhoneOut leaked nonce");
}
