//! Decision validation with real P-256 signatures, docs/protocol_v2.md §15 T10
//! (§6.3-§6.4): the keyed signatures of tests/vectors/approval_v2.json over the
//! "basic" approval input, and every one of its nine fields bound into the
//! signature.

use auth_core::wire_v2::{verify_approval, ApprovalInput};
use serde_json::Value;
use std::path::PathBuf;

fn vectors() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/vectors/approval_v2.json");
    serde_json::from_str(&std::fs::read_to_string(path).expect("approval_v2.json")).expect("json")
}

fn hex(v: &Value) -> Vec<u8> {
    let s = v.as_str().expect("hex");
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn arr<const N: usize>(v: &Value) -> [u8; N] {
    hex(v).try_into().expect("length")
}

struct Basic {
    host_id: [u8; 32],
    enrollment_id: [u8; 16],
    channel_binding: [u8; 32],
    request_id: [u8; 16],
    nonce: [u8; 32],
    account: String,
    service: String,
    deadline_s: u64,
    issued_at: u64,
}

impl Basic {
    fn input(&self) -> ApprovalInput<'_> {
        ApprovalInput {
            host_id: self.host_id,
            enrollment_id: self.enrollment_id,
            channel_binding: self.channel_binding,
            request_id: self.request_id,
            nonce: self.nonce,
            account: &self.account,
            service: &self.service,
            deadline_s: self.deadline_s,
            issued_at: self.issued_at,
        }
    }
}

fn basic(v: &Value) -> Basic {
    let c = v["approval_input"].as_array().unwrap().iter().find(|c| c["name"] == "basic").expect("basic");
    let i = &c["input"];
    Basic {
        host_id: arr(&i["host_id"]),
        enrollment_id: arr(&i["enrollment_id"]),
        channel_binding: arr(&i["channel_binding"]),
        request_id: arr(&i["request_id"]),
        nonce: arr(&i["nonce"]),
        account: i["account"].as_str().unwrap().into(),
        service: i["service"].as_str().unwrap().into(),
        deadline_s: i["deadline_s"].as_u64().unwrap(),
        issued_at: i["issued_at"].as_u64().unwrap(),
    }
}

fn verify(key: &[u8], input: &ApprovalInput<'_>, sig: &[u8; 64], what: &str) -> bool {
    verify_approval(key, input, sig).unwrap_or_else(|e| panic!("{what}: {e:?}"))
}

/// The 64-byte keyed cases over the basic input (the 63- and 65-byte ones are
/// excluded by the type: `DECISION` key 3 is exactly 64 bytes, §6.2, tested in
/// the wire vectors).
#[test]
fn t10_keyed_signatures() {
    let v = vectors();
    let b = basic(&v);
    let key = hex(&v["keyed"]["approval_pub"]);
    for c in v["keyed"]["signatures"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let sig = hex(&c["sig"]);
        if name.starts_with("pop") || sig.len() != 64 {
            continue;
        }
        let sig: [u8; 64] = sig.try_into().unwrap();
        let k = c.get("approval_pub").filter(|x| !x.is_null()).map(hex).unwrap_or_else(|| key.clone());
        let mut input = b.input();
        if name == "tampered_message" {
            // The last byte of approval_input is issued_at's low byte.
            input.issued_at ^= 1;
        }
        assert_eq!(verify(&k, &input, &sig, name), c["expected"].as_bool().unwrap(), "{name}");
    }
}

/// Every field of §6.3 is bound: the valid signature fails if any one changes.
#[test]
fn t10_every_field_bound() {
    let v = vectors();
    let b = basic(&v);
    let key = hex(&v["keyed"]["approval_pub"]);
    let good = v["keyed"]["signatures"].as_array().unwrap().iter().find(|c| c["name"] == "valid_low_s").unwrap();
    let sig: [u8; 64] = hex(&good["sig"]).try_into().unwrap();
    assert!(verify(&key, &b.input(), &sig, "valid"), "the valid signature must verify");
    let other_account = "alicf".to_string();
    let other_service = "sudp".to_string();
    type Change = Box<dyn Fn(&mut ApprovalInput<'_>)>;
    let changes: Vec<(&str, Change)> = vec![
        ("host_id", Box::new(|i| i.host_id[0] ^= 1)),
        ("enrollment_id", Box::new(|i| i.enrollment_id[15] ^= 1)),
        ("channel_binding", Box::new(|i| i.channel_binding[7] ^= 1)),
        ("request_id", Box::new(|i| i.request_id[0] ^= 1)),
        ("nonce", Box::new(|i| i.nonce[31] ^= 1)),
        ("deadline_s", Box::new(|i| i.deadline_s += 1)),
        ("issued_at", Box::new(|i| i.issued_at -= 1)),
    ];
    for (name, change) in changes {
        let mut input = b.input();
        change(&mut input);
        assert!(!verify(&key, &input, &sig, name), "{name} is not bound");
    }
    let mut input = b.input();
    input.account = &other_account;
    assert!(!verify(&key, &input, &sig, "account"), "account is not bound");
    let mut input = b.input();
    input.service = &other_service;
    assert!(!verify(&key, &input, &sig, "service"), "service is not bound");
}
