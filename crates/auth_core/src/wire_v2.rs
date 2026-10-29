//! Protocol v2 wire encoding, signing inputs, enrollment code, keys, and QR
//! payload (docs/protocol_v2.md §6-§7).
//!
//! Checked against `tests/vectors/approval_v2.json` and
//! `tests/vectors/wire_v2.json` by `tests/wire_v2_vectors.rs` and
//! `tests/approval_verify.rs`. The reference model is
//! `tools/reference/protocol_v2_reference.py`.

use std::collections::BTreeMap;
use std::fmt;

use hkdf::Hkdf;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::elliptic_curve::sec1::FromEncodedPoint;
use p256::{AffinePoint, EncodedPoint};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

/// A decoded message field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldValue {
    Uint(u64),
    Bytes(Vec<u8>),
    Text(String),
    BytesList(Vec<Vec<u8>>),
}

/// A decoded wire message: its §6.2 name and its named fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub name: String,
    pub fields: BTreeMap<String, FieldValue>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    NotImplemented,
    /// Error class from the vectors, for example "bad_text", "bad_value",
    /// "not_on_curve", "bad_base64", or "bad_cbor:trailing_bytes".
    Invalid(String),
}

impl WireError {
    pub fn code(&self) -> &str {
        match self {
            WireError::NotImplemented => "not_implemented",
            WireError::Invalid(code) => code,
        }
    }
}

fn invalid<T>(code: &str) -> Result<T, WireError> {
    Err(WireError::Invalid(code.to_string()))
}

/// Inputs of `approval_input` (§6.3).
#[derive(Debug, Clone)]
pub struct ApprovalInput<'a> {
    pub host_id: [u8; 32],
    pub enrollment_id: [u8; 16],
    pub channel_binding: [u8; 32],
    pub request_id: [u8; 16],
    pub nonce: [u8; 32],
    pub account: &'a str,
    pub service: &'a str,
    pub deadline_s: u64,
    pub issued_at: u64,
}

/// Contents of the enrollment QR code (§7.3).
#[derive(Clone, PartialEq, Eq)]
pub struct QrInvitation {
    pub host_static_pub: [u8; 32],
    pub invitation_id: [u8; 16],
    pub invitation_secret: [u8; 32],
    pub host_label: String,
    pub account: String,
    pub expires_at: u64,
}

impl fmt::Debug for QrInvitation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QrInvitation")
            .field("host_static_pub", &self.host_static_pub)
            .field("invitation_id", &"<redacted>")
            .field("invitation_secret", &"<redacted>")
            .field("host_label", &self.host_label)
            .field("account", &self.account)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl Drop for QrInvitation {
    fn drop(&mut self) {
        self.invitation_secret.zeroize();
        self.invitation_id.zeroize();
    }
}

// ---------------------------------------------------------------------------
// Strict canonical CBOR (§6.1)
// ---------------------------------------------------------------------------

/// A decoded CBOR item of the kinds v2 admits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cbor {
    Uint(u64),
    /// A negative integer, stored as its argument (the value is -1 - arg).
    Neg(u64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Cbor>),
    /// Keys in encoding order (strictly ascending, so sorted).
    Map(Vec<(u64, Cbor)>),
}

impl Cbor {
    fn map_get(&self, key: u64) -> Option<&Cbor> {
        match self {
            Cbor::Map(entries) => entries.iter().find(|(k, _)| *k == key).map(|(_, v)| v),
            _ => None,
        }
    }
}

/// §6.1 text fields: no C0, DEL, C1, bidi controls, or U+FFFD.
fn text_ok(text: &str) -> bool {
    text.chars().all(|c| {
        let cp = c as u32;
        !(cp < 0x20
            || cp == 0x7F
            || (0x80..=0x9F).contains(&cp)
            || (0x202A..0x202F).contains(&cp)
            || (0x2066..0x206A).contains(&cp)
            || cp == 0xFFFD)
    })
}

struct Decoder<'a> {
    data: &'a [u8],
    pos: usize,
    max_depth: usize,
}

impl Decoder<'_> {
    fn read_arg(&mut self, info: u8) -> Result<u64, WireError> {
        if info < 24 {
            return Ok(u64::from(info));
        }
        let n = match info {
            24 => 1,
            25 => 2,
            26 => 4,
            27 => 8,
            31 => return invalid("indefinite_length"),
            _ => return invalid("reserved_additional_info"),
        };
        if self.pos + n > self.data.len() {
            return invalid("truncated");
        }
        let mut value = 0u64;
        for &b in &self.data[self.pos..self.pos + n] {
            value = (value << 8) | u64::from(b);
        }
        self.pos += n;
        let minimum = match n {
            1 => 24,
            2 => 0x100,
            4 => 0x1_0000,
            _ => 0x1_0000_0000,
        };
        if value < minimum {
            return invalid("non_shortest");
        }
        Ok(value)
    }

    fn take(&mut self, len: u64) -> Result<&[u8], WireError> {
        let len = usize::try_from(len).map_err(|_| WireError::Invalid("truncated".into()))?;
        if len > self.data.len() - self.pos {
            return invalid("truncated");
        }
        let out = &self.data[self.pos..self.pos + len];
        self.pos += len;
        Ok(out)
    }

    fn item(&mut self, depth: usize) -> Result<Cbor, WireError> {
        if self.pos >= self.data.len() {
            return invalid("truncated");
        }
        let ib = self.data[self.pos];
        self.pos += 1;
        let (major, info) = (ib >> 5, ib & 0x1F);
        if major == 7 {
            return invalid("float_or_simple");
        }
        if major == 6 {
            return invalid("tag");
        }
        let arg = self.read_arg(info)?;
        match major {
            0 => Ok(Cbor::Uint(arg)),
            1 => Ok(Cbor::Neg(arg)),
            2 => Ok(Cbor::Bytes(self.take(arg)?.to_vec())),
            3 => {
                let raw = self.take(arg)?;
                let text = std::str::from_utf8(raw).map_err(|_| WireError::Invalid("invalid_utf8".into()))?;
                if !text_ok(text) {
                    return invalid("bad_text");
                }
                Ok(Cbor::Text(text.to_string()))
            }
            _ => {
                if depth + 1 > self.max_depth {
                    return invalid("too_deep");
                }
                if major == 4 {
                    let mut items = Vec::new();
                    for _ in 0..arg {
                        items.push(self.item(depth + 1)?);
                    }
                    return Ok(Cbor::Array(items));
                }
                let mut entries: Vec<(u64, Cbor)> = Vec::new();
                for _ in 0..arg {
                    if self.pos >= self.data.len() {
                        return invalid("truncated");
                    }
                    if self.data[self.pos] >> 5 != 0 {
                        return invalid("bad_key_type");
                    }
                    let key = match self.item(depth + 1)? {
                        Cbor::Uint(k) => k,
                        _ => return invalid("bad_key_type"),
                    };
                    if entries.binary_search_by_key(&key, |(k, _)| *k).is_ok() {
                        return invalid("duplicate_key");
                    }
                    if let Some((last, _)) = entries.last() {
                        if key < *last {
                            return invalid("unsorted_keys");
                        }
                    }
                    let value = self.item(depth + 1)?;
                    entries.push((key, value));
                }
                Ok(Cbor::Map(entries))
            }
        }
    }
}

/// Decodes exactly one item. A map at the top is depth 1; an array or map
/// inside it is depth 2; anything deeper is rejected.
pub fn cbor_decode_strict(data: &[u8], max_depth: usize) -> Result<Cbor, WireError> {
    let mut d = Decoder { data, pos: 0, max_depth };
    let item = d.item(0)?;
    if d.pos != data.len() {
        return invalid("trailing_bytes");
    }
    Ok(item)
}

fn head(out: &mut Vec<u8>, major: u8, value: u64) {
    let m = major << 5;
    if value < 24 {
        out.push(m | value as u8);
    } else if value < 0x100 {
        out.extend_from_slice(&[m | 24, value as u8]);
    } else if value < 0x1_0000 {
        out.push(m | 25);
        out.extend_from_slice(&(value as u16).to_be_bytes());
    } else if value < 0x1_0000_0000 {
        out.push(m | 26);
        out.extend_from_slice(&(value as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&value.to_be_bytes());
    }
}

/// Canonical encoding (map keys sorted).
pub fn cbor_encode(item: &Cbor, out: &mut Vec<u8>) {
    match item {
        Cbor::Uint(v) => head(out, 0, *v),
        Cbor::Neg(v) => head(out, 1, *v),
        Cbor::Bytes(b) => {
            head(out, 2, b.len() as u64);
            out.extend_from_slice(b);
        }
        Cbor::Text(t) => {
            head(out, 3, t.len() as u64);
            out.extend_from_slice(t.as_bytes());
        }
        Cbor::Array(items) => {
            head(out, 4, items.len() as u64);
            for i in items {
                cbor_encode(i, out);
            }
        }
        Cbor::Map(entries) => {
            let mut sorted: Vec<&(u64, Cbor)> = entries.iter().collect();
            sorted.sort_by_key(|(k, _)| *k);
            head(out, 5, sorted.len() as u64);
            for (k, v) in sorted {
                head(out, 0, *k);
                cbor_encode(v, out);
            }
        }
    }
}

fn encoded(item: &Cbor) -> Vec<u8> {
    let mut out = Vec::new();
    cbor_encode(item, &mut out);
    out
}

/// Strict canonical CBOR check alone (§6.1), with no message schema.
pub fn cbor_check_strict(bytes: &[u8]) -> Result<(), WireError> {
    cbor_decode_strict(bytes, 2).map(|_| ())
}

// ---------------------------------------------------------------------------
// Wire messages (§6.2)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum Kind {
    Uint(u64, u64),
    Bstr(usize, usize),
    Tstr(usize, usize),
    ArrayBstr(usize, usize),
}

struct FieldSpec {
    key: u64,
    name: &'static str,
    kind: Kind,
    required: bool,
}

const fn f(key: u64, name: &'static str, kind: Kind, required: bool) -> FieldSpec {
    FieldSpec { key, name, kind, required }
}

const U64: Kind = Kind::Uint(0, u64::MAX);

struct MessageSpec {
    name: &'static str,
    code: u64,
    fields: &'static [FieldSpec],
}

static MESSAGES: &[MessageSpec] = &[
    MessageSpec {
        name: "HELLO",
        code: 0x20,
        fields: &[
            f(1, "wire_version", Kind::Uint(2, 2), true),
            f(2, "mode", Kind::Uint(1, 2), true),
            f(3, "id", Kind::Bstr(16, 16), true),
            f(4, "sent_at", U64, true),
        ],
    },
    MessageSpec {
        name: "HELLO_ACK",
        code: 0x21,
        fields: &[f(1, "wire_version", Kind::Uint(2, 2), true), f(2, "host_label", Kind::Tstr(0, 64), true)],
    },
    MessageSpec {
        name: "REQUEST",
        code: 0x01,
        fields: &[
            f(1, "request_id", Kind::Bstr(16, 16), true),
            f(2, "nonce", Kind::Bstr(32, 32), true),
            f(3, "account", Kind::Tstr(1, 256), true),
            f(4, "service", Kind::Tstr(1, 64), true),
            f(5, "deadline_s", Kind::Uint(1, 120), true),
            f(6, "issued_at", U64, true),
        ],
    },
    MessageSpec { name: "RECEIVED", code: 0x02, fields: &[f(1, "request_id", Kind::Bstr(16, 16), true)] },
    MessageSpec {
        name: "DECISION",
        code: 0x03,
        fields: &[
            f(1, "request_id", Kind::Bstr(16, 16), true),
            f(2, "decision", Kind::Uint(1, 6), true),
            f(3, "sig", Kind::Bstr(64, 64), false),
            f(4, "reason", Kind::Uint(1, 3), false),
            f(5, "pad", Kind::Bstr(0, 144), true),
        ],
    },
    MessageSpec {
        name: "CLOSE",
        code: 0x04,
        fields: &[f(1, "request_id", Kind::Bstr(16, 16), true), f(2, "outcome", Kind::Uint(1, 7), true)],
    },
    MessageSpec { name: "PING", code: 0x05, fields: &[f(1, "seq", U64, true)] },
    MessageSpec { name: "PONG", code: 0x06, fields: &[f(1, "seq", U64, true)] },
    MessageSpec {
        name: "ERROR",
        code: 0x07,
        fields: &[f(1, "code", Kind::Uint(1, 4), true), f(2, "detail", Kind::Tstr(0, 128), false)],
    },
    MessageSpec {
        name: "ENROLL_OFFER",
        code: 0x10,
        fields: &[
            f(1, "approval_pub", Kind::Bstr(91, 91), true),
            f(2, "device_label", Kind::Tstr(0, 64), true),
            f(3, "pop_sig", Kind::Bstr(64, 64), true),
            f(4, "attestation", Kind::ArrayBstr(3, 4096), false),
        ],
    },
    MessageSpec { name: "ENROLL_CONFIRMED", code: 0x11, fields: &[] },
    MessageSpec {
        name: "ENROLL_ACCEPT",
        code: 0x12,
        fields: &[
            f(1, "enrollment_id", Kind::Bstr(16, 16), true),
            f(2, "psk", Kind::Bstr(32, 32), true),
            f(3, "account", Kind::Tstr(1, 256), true),
            f(4, "host_label", Kind::Tstr(0, 64), true),
        ],
    },
    MessageSpec { name: "ENROLL_DONE", code: 0x13, fields: &[f(1, "enrollment_id", Kind::Bstr(16, 16), true)] },
    MessageSpec { name: "ENROLL_REJECT", code: 0x14, fields: &[f(1, "reason", Kind::Uint(1, 5), true)] },
    MessageSpec { name: "ENROLL_ACTIVE", code: 0x15, fields: &[f(1, "enrollment_id", Kind::Bstr(16, 16), true)] },
];

const DECISION_APPROVE: u64 = 1;
const DECISION_CANNOT_APPROVE: u64 = 4;
pub const DECISION_LEN: usize = 144;
pub const PLAINTEXT_CAP: usize = 2048;
pub const ENROLL_OFFER_CAP: usize = 16384;

fn check_value(kind: Kind, value: &Cbor) -> Result<FieldValue, WireError> {
    let v = match (kind, value) {
        (Kind::Uint(lo, hi), Cbor::Uint(n)) if (lo..=hi).contains(n) => FieldValue::Uint(*n),
        (Kind::Bstr(lo, hi), Cbor::Bytes(b)) if (lo..=hi).contains(&b.len()) => FieldValue::Bytes(b.clone()),
        (Kind::Tstr(lo, hi), Cbor::Text(t)) if (lo..=hi).contains(&t.len()) => FieldValue::Text(t.clone()),
        (Kind::ArrayBstr(max_items, max_len), Cbor::Array(items)) if items.len() <= max_items => {
            let mut list = Vec::new();
            for item in items {
                match item {
                    Cbor::Bytes(b) if b.len() <= max_len => list.push(b.clone()),
                    _ => return invalid("bad_value"),
                }
            }
            FieldValue::BytesList(list)
        }
        _ => return invalid("bad_value"),
    };
    Ok(v)
}

fn validate_message(obj: &Cbor, raw_len: usize) -> Result<Message, WireError> {
    let entries = match obj {
        Cbor::Map(e) if obj.map_get(0).is_some() => e,
        _ => return invalid("not_a_map"),
    };
    let spec = match obj.map_get(0) {
        Some(Cbor::Uint(code)) => MESSAGES.iter().find(|m| m.code == *code),
        _ => None,
    };
    let spec = match spec {
        Some(s) => s,
        None => return invalid("unknown_type"),
    };
    for (key, _) in entries {
        if *key != 0 && !spec.fields.iter().any(|fs| fs.key == *key) {
            return invalid("unknown_key");
        }
    }
    let mut fields = BTreeMap::new();
    for fs in spec.fields {
        match obj.map_get(fs.key) {
            None if fs.required => return invalid("missing_key"),
            None => {}
            Some(v) => {
                fields.insert(fs.name.to_string(), check_value(fs.kind, v)?);
            }
        }
    }
    if spec.name == "DECISION" {
        let kind = match fields.get("decision") {
            Some(FieldValue::Uint(k)) => *k,
            _ => return invalid("bad_value"),
        };
        if fields.contains_key("sig") != (kind == DECISION_APPROVE) {
            return invalid("bad_value");
        }
        if fields.contains_key("reason") != (kind == DECISION_CANNOT_APPROVE) {
            return invalid("bad_value");
        }
        if let Some(FieldValue::Bytes(pad)) = fields.get("pad") {
            if pad.iter().any(|&b| b != 0) {
                return invalid("bad_value");
            }
        }
        if raw_len != DECISION_LEN {
            return invalid("decision_length");
        }
    }
    Ok(Message { name: spec.name.to_string(), fields })
}

/// Plaintext cap, strict CBOR, then the §6.2 schema.
pub fn decode_message(bytes: &[u8]) -> Result<Message, WireError> {
    if bytes.len() > ENROLL_OFFER_CAP {
        return invalid("too_large");
    }
    let obj = cbor_decode_strict(bytes, 2)?;
    let msg = validate_message(&obj, bytes.len())?;
    if msg.name != "ENROLL_OFFER" && bytes.len() > PLAINTEXT_CAP {
        return invalid("too_large");
    }
    Ok(msg)
}

fn field_to_cbor(v: &FieldValue) -> Cbor {
    match v {
        FieldValue::Uint(n) => Cbor::Uint(*n),
        FieldValue::Bytes(b) => Cbor::Bytes(b.clone()),
        FieldValue::Text(t) => Cbor::Text(t.clone()),
        FieldValue::BytesList(l) => Cbor::Array(l.iter().map(|b| Cbor::Bytes(b.clone())).collect()),
    }
}

/// Encodes named fields for a §6.2 message (the result is not validated).
pub fn encode_message(message: &Message) -> Result<Vec<u8>, WireError> {
    let spec = match MESSAGES.iter().find(|m| m.name == message.name) {
        Some(s) => s,
        None => return invalid("unknown_type"),
    };
    let mut entries = vec![(0u64, Cbor::Uint(spec.code))];
    for (name, value) in &message.fields {
        let fs = match spec.fields.iter().find(|fs| fs.name == name) {
            Some(fs) => fs,
            None => return invalid("unknown_key"),
        };
        entries.push((fs.key, field_to_cbor(value)));
    }
    Ok(encoded(&Cbor::Map(entries)))
}

/// DECISION padded to exactly 144 bytes.
pub fn encode_decision(
    request_id: &[u8; 16],
    decision: u64,
    sig: Option<&[u8; 64]>,
    reason: Option<u64>,
) -> Result<Vec<u8>, WireError> {
    let mut fields = BTreeMap::new();
    fields.insert("request_id".to_string(), FieldValue::Bytes(request_id.to_vec()));
    fields.insert("decision".to_string(), FieldValue::Uint(decision));
    if let Some(s) = sig {
        fields.insert("sig".to_string(), FieldValue::Bytes(s.to_vec()));
    }
    if let Some(r) = reason {
        fields.insert("reason".to_string(), FieldValue::Uint(r));
    }
    for pad_len in 0..DECISION_LEN {
        fields.insert("pad".to_string(), FieldValue::Bytes(vec![0; pad_len]));
        let out = encode_message(&Message { name: "DECISION".into(), fields: fields.clone() })?;
        if out.len() == DECISION_LEN {
            return Ok(out);
        }
        if out.len() > DECISION_LEN {
            break;
        }
    }
    invalid("decision_length")
}

/// §6.1 (revision 21): how ctl and logs show phone-supplied text. Printable
/// ASCII stays, a backslash is doubled, and every other character becomes
/// `\u{X}` (upper-case hex code point, no leading zeros).
pub fn escape_display(text: &str) -> Result<String, WireError> {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            ' '..='~' => out.push(c),
            _ => out.push_str(&format!("\\u{{{:X}}}", c as u32)),
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Signing inputs, SAS, keys, signatures (§6.3, §7.3)
// ---------------------------------------------------------------------------

const APPROVAL_PREFIX: &[u8] = b"PocketPAM-approval-v2\0";
const POP_PREFIX: &[u8] = b"PocketPAM-enroll-pop-v2\0";
const SAS_INFO: &[u8] = b"PocketPAM-enroll-sas-v2";
const WIRE_VERSION: u64 = 2;
/// SubjectPublicKeyInfo prefix for an uncompressed P-256 key.
const SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48,
    0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
/// The P-256 field prime, big-endian.
const P256_P: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];

/// SHA-256 of the 32-byte X25519 host static public key.
pub fn host_id(host_static_pub: &[u8; 32]) -> Result<[u8; 32], WireError> {
    Ok(Sha256::digest(host_static_pub).into())
}

pub fn approval_input(input: &ApprovalInput<'_>) -> Result<Vec<u8>, WireError> {
    let body = Cbor::Map(vec![
        (1, Cbor::Uint(WIRE_VERSION)),
        (2, Cbor::Bytes(input.host_id.to_vec())),
        (3, Cbor::Bytes(input.enrollment_id.to_vec())),
        (4, Cbor::Bytes(input.channel_binding.to_vec())),
        (5, Cbor::Bytes(input.request_id.to_vec())),
        (6, Cbor::Bytes(input.nonce.to_vec())),
        (7, Cbor::Text(input.account.to_string())),
        (8, Cbor::Text(input.service.to_string())),
        (9, Cbor::Uint(input.deadline_s)),
        (10, Cbor::Uint(input.issued_at)),
    ]);
    let mut out = APPROVAL_PREFIX.to_vec();
    cbor_encode(&body, &mut out);
    Ok(out)
}

pub fn pop_input(
    host_id: &[u8; 32],
    invitation_id: &[u8; 16],
    channel_binding: &[u8; 32],
    approval_pub: &[u8],
) -> Result<Vec<u8>, WireError> {
    let body = Cbor::Map(vec![
        (1, Cbor::Uint(WIRE_VERSION)),
        (2, Cbor::Bytes(host_id.to_vec())),
        (3, Cbor::Bytes(invitation_id.to_vec())),
        (4, Cbor::Bytes(channel_binding.to_vec())),
        (5, Cbor::Bytes(approval_pub.to_vec())),
    ]);
    let mut out = POP_PREFIX.to_vec();
    cbor_encode(&body, &mut out);
    Ok(out)
}

/// Six-digit enrollment code (§7.3 step 5): the first 4 bytes of
/// HKDF-SHA256(channel_binding, empty salt, info), big-endian, mod 10^6.
pub fn sas_code(channel_binding: &[u8; 32]) -> Result<String, WireError> {
    let hk = Hkdf::<Sha256>::new(None, channel_binding);
    let mut first4 = [0u8; 4];
    hk.expand(SAS_INFO, &mut first4).map_err(|_| WireError::Invalid("hkdf".into()))?;
    Ok(format!("{:06}", u32::from_be_bytes(first4) % 1_000_000))
}

/// §6.3 approval public key rules: exact prefix, uncompressed point,
/// coordinates below p, on the curve. Returns the point.
fn parse_approval_pub(spki: &[u8]) -> Result<AffinePoint, WireError> {
    if spki.len() != 91 {
        return invalid("bad_length");
    }
    if spki[..26] != SPKI_PREFIX {
        return invalid("bad_prefix");
    }
    if spki[26] != 0x04 {
        return invalid("bad_point_format");
    }
    // Big-endian byte strings of equal length compare like the numbers.
    if spki[27..59] >= P256_P[..] || spki[59..91] >= P256_P[..] {
        return invalid("coordinate_out_of_range");
    }
    let encoded = EncodedPoint::from_bytes(&spki[26..]).map_err(|_| WireError::Invalid("bad_point_format".into()))?;
    Option::from(AffinePoint::from_encoded_point(&encoded)).ok_or_else(|| WireError::Invalid("not_on_curve".into()))
}

pub fn validate_approval_pub(spki: &[u8]) -> Result<(), WireError> {
    parse_approval_pub(spki).map(|_| ())
}

/// Daemon rule: raw 64-byte `r || s`, low-S, ECDSA P-256 over SHA-256.
///
/// Returns `Ok(false)` for every signature that is malformed or does not
/// verify (wrong length, `r` or `s` out of range, high-S, wrong key or
/// message, or an invalid key); `Err` is reserved for failures that are not a
/// verdict.
pub fn verify_signature(approval_pub: &[u8], message: &[u8], sig: &[u8]) -> Result<bool, WireError> {
    if sig.len() != 64 {
        return Ok(false);
    }
    let point = match parse_approval_pub(approval_pub) {
        Ok(p) => p,
        Err(_) => return Ok(false),
    };
    // Rejects r or s equal to 0 or at least n.
    let signature = match Signature::from_slice(sig) {
        Ok(s) => s,
        Err(_) => return Ok(false),
    };
    // Low-S: s <= n/2. normalize_s returns Some only for a high s.
    if signature.normalize_s().is_some() {
        return Ok(false);
    }
    let key = match VerifyingKey::from_affine(point) {
        Ok(k) => k,
        Err(_) => return Ok(false),
    };
    Ok(key.verify(message, &signature).is_ok())
}

/// §6.3-§6.4 for one approval: builds `approval_input` from `input` and
/// verifies `sig` (raw `r || s`, rejected if s > n/2) with `approval_pub`.
/// `Ok(false)` for any signature or key that does not verify.
pub fn verify_approval(approval_pub: &[u8], input: &ApprovalInput<'_>, sig: &[u8; 64]) -> Result<bool, WireError> {
    let message = approval_input(input)?;
    verify_signature(approval_pub, &message, sig)
}

// ---------------------------------------------------------------------------
// Enrollment QR payload (§7.3)
// ---------------------------------------------------------------------------

const QR_PREFIX: &str = "PPAM2:";
const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64url_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        let chars = chunk.len() + 1;
        for i in 0..chars {
            out.push(B64[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

/// Canonical unpadded base64url: the alphabet only, no length of 1 mod 4,
/// and zero unused bits (checked by re-encoding).
fn b64url_decode(text: &str) -> Option<Vec<u8>> {
    if text.is_empty() || text.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in text.bytes() {
        let v = B64.iter().position(|&x| x == c)? as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    if b64url_encode(&out) != text {
        return None;
    }
    Some(out)
}

pub fn qr_encode(invitation: &QrInvitation) -> Result<String, WireError> {
    let body = Cbor::Map(vec![
        (1, Cbor::Uint(WIRE_VERSION)),
        (2, Cbor::Bytes(invitation.host_static_pub.to_vec())),
        (3, Cbor::Bytes(invitation.invitation_id.to_vec())),
        (4, Cbor::Bytes(invitation.invitation_secret.to_vec())),
        (5, Cbor::Text(invitation.host_label.clone())),
        (6, Cbor::Text(invitation.account.clone())),
        (7, Cbor::Uint(invitation.expires_at)),
    ]);
    Ok(format!("{QR_PREFIX}{}", b64url_encode(&encoded(&body))))
}

/// Strict: prefix, unpadded canonical base64url, strict CBOR at depth 1, the
/// exact key set, then each field.
pub fn qr_decode(text: &str) -> Result<QrInvitation, WireError> {
    let b64 = match text.strip_prefix(QR_PREFIX) {
        Some(rest) => rest,
        None => return invalid("bad_prefix"),
    };
    let raw = match b64url_decode(b64) {
        Some(r) => r,
        None => return invalid("bad_base64"),
    };
    let obj = cbor_decode_strict(&raw, 1).map_err(|e| WireError::Invalid(format!("bad_cbor:{}", e.code())))?;
    let entries = match &obj {
        Cbor::Map(e) => e,
        _ => return invalid("bad_fields"),
    };
    let keys: Vec<u64> = entries.iter().map(|(k, _)| *k).collect();
    if keys != [1, 2, 3, 4, 5, 6, 7] {
        return invalid("bad_fields");
    }
    let bad = || WireError::Invalid("bad_fields".into());
    let bytes = |key: u64, len: usize| -> Result<Vec<u8>, WireError> {
        match obj.map_get(key) {
            Some(Cbor::Bytes(b)) if b.len() == len => Ok(b.clone()),
            _ => Err(bad()),
        }
    };
    let text_field = |key: u64, lo: usize, hi: usize| -> Result<String, WireError> {
        match obj.map_get(key) {
            Some(Cbor::Text(t)) if (lo..=hi).contains(&t.len()) => Ok(t.clone()),
            _ => Err(bad()),
        }
    };
    if obj.map_get(1) != Some(&Cbor::Uint(WIRE_VERSION)) {
        return Err(bad());
    }
    let host_static_pub = bytes(2, 32)?.try_into().map_err(|_| bad())?;
    let invitation_id = bytes(3, 16)?.try_into().map_err(|_| bad())?;
    let invitation_secret = bytes(4, 32)?.try_into().map_err(|_| bad())?;
    let host_label = text_field(5, 0, 64)?;
    let account = text_field(6, 1, 256)?;
    let expires_at = match obj.map_get(7) {
        Some(Cbor::Uint(v)) => *v,
        _ => return Err(bad()),
    };
    Ok(QrInvitation { host_static_pub, invitation_id, invitation_secret, host_label, account, expires_at })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qr_invitation_debug_redacts_secrets() {
        let inv = QrInvitation {
            host_static_pub: [0x11; 32],
            invitation_id: [0xaa; 16],
            invitation_secret: [0xbb; 32],
            host_label: "host".into(),
            account: "alice".into(),
            expires_at: 123,
        };
        let dbg = format!("{inv:?}");
        assert!(dbg.contains("<redacted>"), "{dbg}");
        assert!(!dbg.contains("187"), "invitation_secret leaked in Debug: {dbg}");
        assert!(!dbg.contains("170"), "invitation_id leaked in Debug: {dbg}");
    }
}
