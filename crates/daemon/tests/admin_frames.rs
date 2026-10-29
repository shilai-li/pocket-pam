//! Admin protocol frames and sequences, docs/protocol_v2.md §15 T12 (§7.2):
//! frame bounds, strict CBOR, unknown and wrong-direction types, field
//! bounds, and wrong sequences, driven by tests/vectors/admin_v2.json.
//! The last test drives an enrollment transaction with decoded frames.

use daemon::admin::{decode_admin_frame, encode_admin_frame, AdminFrame, AdminSequence, AdminType, SeqVerdict};
use serde_json::Value;
use std::path::PathBuf;

fn vectors() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/vectors/admin_v2.json");
    serde_json::from_str(&std::fs::read_to_string(path).expect("admin_v2.json")).expect("json")
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn admin_type(name: &str) -> AdminType {
    match name {
        "ENROLL_START" => AdminType::EnrollStart,
        "ENROLL_CODE" => AdminType::EnrollCode,
        "CANCEL" => AdminType::Cancel,
        "REVOKE" => AdminType::Revoke,
        "STATUS" => AdminType::Status,
        "INVITATION" => AdminType::Invitation,
        "CODE_NEEDED" => AdminType::CodeNeeded,
        "DONE" => AdminType::Done,
        "FAILED" => AdminType::Failed,
        other => panic!("unknown admin type {other}"),
    }
}

fn expected(c: &Value) -> AdminFrame {
    let f = &c["fields"];
    let s = |k: &str| f.get(k).and_then(Value::as_str).map(String::from);
    let n = |k: &str| f.get(k).and_then(Value::as_u64);
    AdminFrame {
        frame_type: admin_type(c["type"].as_str().unwrap()),
        account: s("account"),
        code: s("code"),
        qr: s("qr"),
        expires_in_s: n("expires_in_s"),
        device_label: s("device_label"),
        value: n("outcome").or(n("code")),
    }
}

#[test]
fn t12_admin_frames_valid() {
    let v = vectors();
    for c in v["frames_valid"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let bytes = hex(c["bytes"].as_str().unwrap());
        let want = expected(c);
        let (got, used) = decode_admin_frame(&bytes, c["from_ctl"].as_bool().unwrap()).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!((got, used), (want.clone(), bytes.len()), "{name}");
        assert_eq!(encode_admin_frame(&want).unwrap_or_else(|e| panic!("{name}: {e:?}")), bytes, "{name}: encoding");
        // A second frame right behind it is left for the next call.
        let two = [bytes.clone(), bytes.clone()].concat();
        let (_, used) = decode_admin_frame(&two, c["from_ctl"].as_bool().unwrap()).expect(name);
        assert_eq!(used, bytes.len(), "{name}: consumed more than one frame");
    }
}

#[test]
fn t12_admin_frames_invalid() {
    let v = vectors();
    for c in v["frames_invalid"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let got = decode_admin_frame(&hex(c["bytes"].as_str().unwrap()), c["from_ctl"].as_bool().unwrap());
        match got {
            Ok(f) => panic!("{name}: accepted {f:?}"),
            Err(e) => assert_eq!(e.code(), c["error"].as_str().unwrap(), "{name}"),
        }
    }
}

#[test]
fn t12_admin_sequences() {
    let v = vectors();
    for s in v["sequences"].as_array().unwrap() {
        let name = s["name"].as_str().unwrap();
        let mut seq = AdminSequence::new();
        for (i, step) in s["steps"].as_array().unwrap().iter().enumerate() {
            let t = admin_type(step["type"].as_str().unwrap());
            if step["from"] == "ctl" {
                let want = match step["expect"].as_str().unwrap() {
                    "accept" => SeqVerdict::Accept,
                    "admin_error" => SeqVerdict::AdminError,
                    "closed" => SeqVerdict::Closed,
                    other => panic!("unknown verdict {other}"),
                };
                assert_eq!(seq.ctl(t).unwrap_or_else(|e| panic!("{name}: {e:?}")), want, "{name} step {i}");
            } else {
                seq.daemon(t).unwrap_or_else(|e| panic!("{name}: {e:?}"));
            }
        }
    }
}

// ---------- decoder → sequence → transaction ----------

use daemon::enrollment::{
    failed, reject, AdminOut, EnrollIo, EnrollOut, Offer, OfferCheck, Record, SessionId, Transaction, TxConfig, TxEvent,
};

#[derive(Default)]
struct Io {
    admin: Vec<AdminOut>,
    phone: Vec<EnrollOut>,
}

impl EnrollIo for Io {
    fn phone_send(&mut self, _s: SessionId, msg: EnrollOut) -> bool {
        self.phone.push(msg);
        true
    }
    fn phone_close(&mut self, _s: SessionId) {}
    fn admin_send(&mut self, msg: AdminOut) -> bool {
        self.admin.push(msg);
        true
    }
    fn admin_close(&mut self) {}
    fn write_and_rename(&mut self, _r: &Record) -> bool {
        true
    }
    fn unlink(&mut self, _a: &str) -> bool {
        true
    }
    fn fsync_dir(&mut self) -> bool {
        true
    }
    fn random(&mut self, out: &mut [u8]) {
        out.iter_mut().enumerate().for_each(|(i, b)| *b = i as u8 | 0x40);
    }
    fn mark_revoking(&mut self, _a: &str) {}
    fn remove_handle(&mut self, _a: &str) {}
}

/// The admin connection's glue as §7.2 and §7.4 describe it: decode a ctl
/// frame, ask the sequence, and pass the transaction `Code`, `Cancel`, or
/// `AdminError`; after `Closed` nothing reaches the transaction.
fn feed_ctl(bytes: &[u8], seq: &mut AdminSequence, tx: &mut Transaction, io: &mut Io, now: u64) -> SeqVerdict {
    let (frame, _) = decode_admin_frame(bytes, true).expect("decode");
    let verdict = seq.ctl(frame.frame_type).expect("sequence");
    let event = match verdict {
        SeqVerdict::Closed => return verdict,
        SeqVerdict::AdminError => TxEvent::AdminError,
        SeqVerdict::Accept => match frame.frame_type {
            AdminType::EnrollCode => TxEvent::Code { code: frame.code.clone().unwrap() },
            AdminType::Cancel => TxEvent::Cancel,
            other => panic!("unexpected accepted frame {other:?}"),
        },
    };
    tx.step(now, event, io).expect("step");
    verdict
}

fn code_frame(code: &str) -> Vec<u8> {
    let mut body = vec![0xa2, 0x00, 0x02, 0x01, 0x60 | code.len() as u8];
    body.extend(code.as_bytes());
    [vec![0x00, body.len() as u8], body].concat()
}

#[test]
fn t12_admin_frames_drive_the_transaction() {
    let sas = {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/vectors/approval_v2.json");
        let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        v["sas"].as_array().unwrap().iter().find(|c| c["name"] == "vector_binding").unwrap().clone()
    };
    let cb: [u8; 32] = hex(sas["channel_binding"].as_str().unwrap()).try_into().unwrap();
    let code = sas["expected"].as_str().unwrap();
    let mut io = Io::default();
    let mut seq = AdminSequence::new();
    let t0 = 1_000_000;
    // ENROLL_START was accepted; the daemon created the transaction and sent INVITATION.
    assert_eq!(seq.ctl(AdminType::EnrollStart).expect("seq"), SeqVerdict::Accept);
    let mut tx = Transaction::new(TxConfig::default(), t0, "alice", 1000, "workstation", 1_790_000_000).expect("tx");
    seq.daemon(AdminType::Invitation).expect("seq");
    let offer = Offer { phone_static: [0x11; 32], approval_pub: vec![0x04; 91], device_label: "Pixel".into() };
    tx.step(t0 + 1, TxEvent::SessionReady { session: 1, channel_binding: cb, offer: OfferCheck::Valid(offer) }, &mut io)
        .expect("ready");
    assert_eq!(io.admin, vec![AdminOut::CodeNeeded { device_label: "Pixel".into() }]);
    seq.daemon(AdminType::CodeNeeded).expect("seq");
    assert_eq!(feed_ctl(&code_frame(code), &mut seq, &mut tx, &mut io, t0 + 2), SeqVerdict::Accept);
    tx.step(t0 + 3, TxEvent::EnrollConfirmed { session: 1 }, &mut io).expect("confirm");
    assert!(matches!(io.phone.last(), Some(EnrollOut::Accept { .. })), "{:?}", io.phone);
    // A second ENROLL_CODE is an admin error: FAILED(8), and the phone gets REJECT(2).
    assert_eq!(feed_ctl(&code_frame(code), &mut seq, &mut tx, &mut io, t0 + 4), SeqVerdict::AdminError);
    assert_eq!(io.admin.last(), Some(&AdminOut::Failed(failed::INVALID_ADMIN)));
    assert_eq!(io.phone.last(), Some(&EnrollOut::Reject(reject::CANCELLED_OR_COMPETING)));
    seq.daemon(AdminType::Failed).expect("seq");
    // Anything after that reaches nothing and produces no reply.
    let admin_before = io.admin.len();
    let cancel = [0x00, 0x03, 0xa1, 0x00, 0x03];
    assert_eq!(feed_ctl(&cancel, &mut seq, &mut tx, &mut io, t0 + 5), SeqVerdict::Closed);
    assert_eq!(io.admin.len(), admin_before);
}
