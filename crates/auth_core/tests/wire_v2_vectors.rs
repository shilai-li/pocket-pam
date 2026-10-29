//! Protocol v2 wire and approval vectors (docs/protocol_v2.md §6-§7, §15).
//! Runs by default now that `auth_core::wire_v2` is implemented.

use auth_core::wire_v2::*;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::PathBuf;

fn load(name: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/vectors")
        .join(name);
    serde_json::from_str(&std::fs::read_to_string(&path).expect("vector file")).expect("json")
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn arr<const N: usize>(s: &str) -> [u8; N] {
    hex(s).try_into().expect("fixed-length field")
}

/// Unsigned integers from 2^53 up are decimal strings in the vectors.
fn uint(v: &Value) -> u64 {
    v.as_u64()
        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        .expect("unsigned integer")
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

struct Tally {
    checks: usize,
    failures: Vec<String>,
}

impl Tally {
    fn new() -> Self {
        Tally {
            checks: 0,
            failures: Vec::new(),
        }
    }
    fn check(&mut self, ok: bool, what: String) {
        self.checks += 1;
        if !ok {
            self.failures.push(what);
        }
    }
    fn finish(self, label: &str) {
        assert!(
            self.failures.is_empty(),
            "RED: {} of {} {label} checks failed; first: {:?}",
            self.failures.len(),
            self.checks,
            &self.failures[..self.failures.len().min(3)]
        );
    }
}

fn err_code<T>(r: &Result<T, WireError>) -> String {
    match r {
        Ok(_) => "ok".into(),
        Err(e) => e.code().to_string(),
    }
}

/// Field kinds of §6.2, needed because JSON writes byte and text strings alike.
fn field_value(name: &str, v: &Value) -> FieldValue {
    match name {
        "id" | "request_id" | "nonce" | "sig" | "pad" | "enrollment_id" | "psk"
        | "approval_pub" | "pop_sig" => FieldValue::Bytes(hex(v.as_str().unwrap())),
        "attestation" => FieldValue::BytesList(
            v.as_array()
                .unwrap()
                .iter()
                .map(|x| hex(x.as_str().unwrap()))
                .collect(),
        ),
        "host_label" | "account" | "service" | "device_label" | "detail" => {
            FieldValue::Text(v.as_str().unwrap().into())
        }
        _ => FieldValue::Uint(uint(v)),
    }
}

#[test]
fn approval_v2_vectors() {
    let v = load("approval_v2.json");
    let mut t = Tally::new();
    for c in v["host_id"].as_array().unwrap() {
        let got = host_id(&arr(c["host_static_pub"].as_str().unwrap()));
        t.check(
            got.as_ref().map(|h| to_hex(h)).ok().as_deref()
                == Some(c["expected"].as_str().expect("expected hex string")),
            format!("host_id/{}: {}", c["name"], err_code(&got)),
        );
    }
    for c in v["approval_input"].as_array().unwrap() {
        let i = &c["input"];
        let input = ApprovalInput {
            host_id: arr(i["host_id"].as_str().unwrap()),
            enrollment_id: arr(i["enrollment_id"].as_str().unwrap()),
            channel_binding: arr(i["channel_binding"].as_str().unwrap()),
            request_id: arr(i["request_id"].as_str().unwrap()),
            nonce: arr(i["nonce"].as_str().unwrap()),
            account: i["account"].as_str().unwrap(),
            service: i["service"].as_str().unwrap(),
            deadline_s: uint(&i["deadline_s"]),
            issued_at: uint(&i["issued_at"]),
        };
        let got = approval_input(&input);
        t.check(
            got.as_ref().map(|b| to_hex(b)).ok().as_deref()
                == Some(c["expected"].as_str().expect("expected hex string")),
            format!("approval_input/{}: {}", c["name"], err_code(&got)),
        );
    }
    for c in v["pop_input"].as_array().unwrap() {
        let i = &c["input"];
        let got = pop_input(
            &arr(i["host_id"].as_str().unwrap()),
            &arr(i["invitation_id"].as_str().unwrap()),
            &arr(i["channel_binding"].as_str().unwrap()),
            &hex(i["approval_pub"].as_str().unwrap()),
        );
        t.check(
            got.as_ref().map(|b| to_hex(b)).ok().as_deref()
                == Some(c["expected"].as_str().expect("expected hex string")),
            format!("pop_input/{}: {}", c["name"], err_code(&got)),
        );
    }
    for c in v["sas"].as_array().unwrap() {
        let got = sas_code(&arr(c["channel_binding"].as_str().unwrap()));
        t.check(
            got.as_deref().ok() == Some(c["expected"].as_str().expect("expected code string")),
            format!("sas/{}: {}", c["name"], err_code(&got)),
        );
    }
    for c in v["decision"].as_array().unwrap() {
        let i = &c["input"];
        let sig: Option<[u8; 64]> = i["sig"].as_str().map(arr);
        let got = encode_decision(
            &arr(i["request_id"].as_str().unwrap()),
            i["decision"].as_u64().unwrap(),
            sig.as_ref(),
            i["reason"].as_u64(),
        );
        t.check(
            got.as_ref().map(|b| to_hex(b)).ok().as_deref()
                == Some(c["expected"].as_str().expect("expected hex string")),
            format!("decision/{}: {}", c["name"], err_code(&got)),
        );
    }
    for c in v["approval_pub"].as_array().unwrap() {
        let got = validate_approval_pub(&hex(c["approval_pub"].as_str().unwrap()));
        let want = if c["error"].is_null() {
            "ok"
        } else {
            c["error"].as_str().expect("error class")
        };
        t.check(
            err_code(&got) == want,
            format!("approval_pub/{}: {}", c["name"], err_code(&got)),
        );
    }
    let keyed = &v["keyed"];
    for c in keyed["signatures"].as_array().unwrap() {
        let pub_hex = c["approval_pub"]
            .as_str()
            .unwrap_or_else(|| keyed["approval_pub"].as_str().unwrap());
        let got = verify_signature(
            &hex(pub_hex),
            &hex(c["message"].as_str().unwrap()),
            &hex(c["sig"].as_str().unwrap()),
        );
        t.check(
            got.as_ref().ok() == Some(&c["expected"].as_bool().expect("bool verdict")),
            format!("signature/{}: {}", c["name"], err_code(&got)),
        );
    }
    for c in v["qr"].as_array().unwrap() {
        if !c["expected"].is_null() {
            let expected = c["expected"].as_str().expect("expected QR string");
            let i = &c["input"];
            let q = QrInvitation {
                host_static_pub: arr(i["host_static_pub"].as_str().unwrap()),
                invitation_id: arr(i["invitation_id"].as_str().unwrap()),
                invitation_secret: arr(i["invitation_secret"].as_str().unwrap()),
                host_label: i["host_label"].as_str().unwrap().into(),
                account: i["account"].as_str().unwrap().into(),
                expires_at: uint(&i["expires_at"]),
            };
            let got = qr_encode(&q);
            t.check(
                got.as_deref().ok() == Some(expected),
                format!("qr/{}: {}", c["name"], err_code(&got)),
            );
            let back = qr_decode(expected);
            t.check(
                back.as_ref().ok() == Some(&q),
                format!("qr/{} decode: {}", c["name"], err_code(&back)),
            );
        } else {
            let got = qr_decode(c["qr"].as_str().unwrap());
            t.check(
                err_code(&got) == c["error"].as_str().unwrap(),
                format!("qr/{}: {}", c["name"], err_code(&got)),
            );
        }
    }
    t.finish("approval_v2");
}

#[test]
fn wire_v2_vectors() {
    let v = load("wire_v2.json");
    let mut t = Tally::new();
    for c in v["cbor_rejections"].as_array().unwrap() {
        let got = cbor_check_strict(&hex(c["bytes"].as_str().unwrap()));
        t.check(
            err_code(&got) == c["error"].as_str().unwrap(),
            format!("cbor/{}: {}", c["name"], err_code(&got)),
        );
    }
    for c in v["text_accepts"].as_array().unwrap() {
        let got = cbor_check_strict(&hex(c["bytes"].as_str().unwrap()));
        t.check(
            got.is_ok(),
            format!("text/{}: {}", c["name"], err_code(&got)),
        );
    }
    for c in v["messages_valid"].as_array().unwrap() {
        let bytes = hex(c["bytes"].as_str().unwrap());
        let fields: BTreeMap<String, FieldValue> = c["fields"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, x)| (k.clone(), field_value(k, x)))
            .collect();
        let want = Message {
            name: c["message"].as_str().unwrap().into(),
            fields,
        };
        let got = decode_message(&bytes);
        t.check(
            got.as_ref().ok() == Some(&want),
            format!("decode/{}: {}", c["name"], err_code(&got)),
        );
        let enc = encode_message(&want);
        t.check(
            enc.as_ref().ok() == Some(&bytes),
            format!("encode/{}: {}", c["name"], err_code(&enc)),
        );
    }
    for c in v["messages_invalid"].as_array().unwrap() {
        let got = decode_message(&hex(c["bytes"].as_str().unwrap()));
        t.check(
            err_code(&got) == c["error"].as_str().unwrap(),
            format!("invalid/{}: {}", c["name"], err_code(&got)),
        );
    }
    for c in v["display_escape"].as_array().unwrap() {
        let text = String::from_utf8(hex(c["text_utf8"].as_str().unwrap())).expect("utf-8");
        let got = escape_display(&text);
        t.check(
            got.as_deref().ok() == c["escaped"].as_str(),
            format!("escape/{}: {}", c["name"], err_code(&got)),
        );
    }
    t.finish("wire_v2");
}
