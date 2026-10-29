//! Admin-side enrollment checks (docs/protocol_v2.md §7.1-§7.3), without I/O.
//!
//! Step 1 of §7.3 (`tests/admin.rs`, §15 T8), ctl's `--other-account` rule
//! (§7.1), and the admin frame codec and sequence filter (§7.2,
//! `tests/admin_frames.rs` with `tests/vectors/admin_v2.json`). The
//! enrollment transaction itself (§7.4) is in `enrollment.rs`.

use std::fmt;

use crate::ipc_v3::validate_identity;
use crate::router::Lookup;
use auth_core::wire_v2::{cbor_decode_strict, cbor_encode, Cbor};
use zeroize::Zeroize;

/// `FAILED` codes of the admin protocol (§7.2).
pub mod failed {
    pub const ACCOUNT_INVALID_OR_ROOT: u8 = 1;
    pub const ALREADY_ENROLLED: u8 = 2;
    pub const BUSY: u8 = 6;
    pub const INTERNAL: u8 = 7;
}

/// What the daemon knows about the account when `ENROLL_START` arrives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AccountState {
    pub active_record: bool,
    pub transaction_open: bool,
    pub revoking: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartCheck {
    /// Go on to step 2 for this UID.
    Proceed { uid: u32 },
    /// Reply `FAILED(code)` and close.
    Failed(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminError {
    NotImplemented,
}

/// Step 1 of §7.3, in the order revision 17 fixes: account name (1-256 bytes
/// of §3.3 text), NSS result (unknown → 1, UID 0 → 1, lookup error → 7), active
/// record (2), open transaction or revocation (6). `account` is the raw
/// `ENROLL_START` key 1 after strict CBOR decoding (a text string, §6.1).
pub fn check_enroll_start(account: &str, lookup: Lookup, state: AccountState) -> Result<StartCheck, AdminError> {
    if validate_identity(account.as_bytes(), 1, 256).is_err() {
        return Ok(StartCheck::Failed(failed::ACCOUNT_INVALID_OR_ROOT));
    }
    let uid = match lookup {
        Lookup::NotFound => return Ok(StartCheck::Failed(failed::ACCOUNT_INVALID_OR_ROOT)),
        Lookup::Error => return Ok(StartCheck::Failed(failed::INTERNAL)),
        Lookup::Found { uid: 0 } => return Ok(StartCheck::Failed(failed::ACCOUNT_INVALID_OR_ROOT)),
        Lookup::Found { uid } => uid,
    };
    if state.active_record {
        return Ok(StartCheck::Failed(failed::ALREADY_ENROLLED));
    }
    if state.transaction_open || state.revoking {
        return Ok(StartCheck::Failed(failed::BUSY));
    }
    Ok(StartCheck::Proceed { uid })
}

/// What `pocket-pam-ctl enroll` decides before contacting the daemon (§7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CtlCheck {
    /// Send `ENROLL_START`.
    Proceed,
    /// The account differs from the invoking user (or there is none) and
    /// `--other-account` was not given.
    NeedsOtherAccount,
}

/// §7.1: `account` must equal `sudo_user` byte for byte unless
/// `other_account` is set; with no `SUDO_USER` every account needs it. The
/// daemon still refuses UID 0 (`FAILED(1)`); ctl does not decide that.
pub fn ctl_enroll_check(account: &str, sudo_user: Option<&str>, other_account: bool) -> Result<CtlCheck, AdminError> {
    if other_account || sudo_user.is_some_and(|u| u.as_bytes() == account.as_bytes()) {
        Ok(CtlCheck::Proceed)
    } else {
        Ok(CtlCheck::NeedsOtherAccount)
    }
}

/// Admin frame types (§7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminType {
    EnrollStart,
    EnrollCode,
    Cancel,
    Revoke,
    Status,
    Invitation,
    CodeNeeded,
    Done,
    Failed,
}

/// A decoded admin frame; fields a type does not carry are `None`.
#[derive(Clone, PartialEq, Eq)]
pub struct AdminFrame {
    pub frame_type: AdminType,
    pub account: Option<String>,
    pub code: Option<String>,
    pub qr: Option<String>,
    pub expires_in_s: Option<u64>,
    pub device_label: Option<String>,
    /// DONE outcome or FAILED code.
    pub value: Option<u64>,
}

impl fmt::Debug for AdminFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminFrame")
            .field("frame_type", &self.frame_type)
            .field("account", &self.account)
            .field("code", &self.code.as_ref().map(|_| "<redacted>"))
            .field("qr", &self.qr.as_ref().map(|_| "<redacted>"))
            .field("expires_in_s", &self.expires_in_s)
            .field("device_label", &self.device_label)
            .field("value", &self.value)
            .finish()
    }
}

impl Drop for AdminFrame {
    fn drop(&mut self) {
        if let Some(code) = &mut self.code {
            code.zeroize();
        }
        if let Some(qr) = &mut self.qr {
            qr.zeroize();
        }
    }
}

/// Why an admin frame was refused; `code()` is the vectors' error class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminCodecError {
    /// `truncated`, `bad_length`, `too_large`, a CBOR class, `not_a_map`,
    /// `unknown_type`, `wrong_direction`, `missing_key`, `unknown_key`,
    /// `bad_value`.
    Invalid(&'static str),
    NotImplemented,
}

impl AdminCodecError {
    pub fn code(&self) -> &str {
        match self {
            AdminCodecError::Invalid(c) => c,
            AdminCodecError::NotImplemented => "not_implemented",
        }
    }
}

const ADMIN_MAX: usize = 2048;

impl AdminType {
    fn code(self) -> u64 {
        match self {
            AdminType::EnrollStart => 0x01,
            AdminType::EnrollCode => 0x02,
            AdminType::Cancel => 0x03,
            AdminType::Revoke => 0x04,
            AdminType::Status => 0x05,
            AdminType::Invitation => 0x81,
            AdminType::CodeNeeded => 0x82,
            AdminType::Done => 0x83,
            AdminType::Failed => 0x84,
        }
    }

    fn from_code(code: u64) -> Option<AdminType> {
        Some(match code {
            0x01 => AdminType::EnrollStart,
            0x02 => AdminType::EnrollCode,
            0x03 => AdminType::Cancel,
            0x04 => AdminType::Revoke,
            0x05 => AdminType::Status,
            0x81 => AdminType::Invitation,
            0x82 => AdminType::CodeNeeded,
            0x83 => AdminType::Done,
            0x84 => AdminType::Failed,
            _ => return None,
        })
    }

    fn is_from_ctl(self) -> bool {
        self.code() < 0x80
    }
}

/// The value rules of the §7.2 table.
#[derive(Clone, Copy)]
enum AdminKind {
    /// Text of 1-256 bytes (§6.1 text rules already applied by the CBOR decoder).
    Account,
    /// Exactly six ASCII digits.
    Code6,
    /// Printable ASCII, at most 1024 bytes.
    Qr,
    Uint(u64, u64),
    /// Text of 0-64 bytes.
    Label,
}

/// (key, kind) for each type, all required.
fn admin_schema(t: AdminType) -> &'static [(u64, AdminKind)] {
    match t {
        AdminType::EnrollStart | AdminType::Revoke | AdminType::Status => &[(1, AdminKind::Account)],
        AdminType::EnrollCode => &[(1, AdminKind::Code6)],
        AdminType::Cancel => &[],
        AdminType::Invitation => &[(1, AdminKind::Qr), (2, AdminKind::Uint(1, 120))],
        AdminType::CodeNeeded => &[(1, AdminKind::Label)],
        AdminType::Done => &[(1, AdminKind::Uint(1, 7))],
        AdminType::Failed => &[(1, AdminKind::Uint(1, 10))],
    }
}

fn check_admin_value(kind: AdminKind, value: &Cbor) -> Result<(), AdminCodecError> {
    let ok = match (kind, value) {
        (AdminKind::Account, Cbor::Text(t)) => (1..=256).contains(&t.len()),
        (AdminKind::Code6, Cbor::Text(t)) => t.len() == 6 && t.bytes().all(|b| b.is_ascii_digit()),
        (AdminKind::Qr, Cbor::Text(t)) => t.len() <= 1024 && t.bytes().all(|b| (0x20..=0x7E).contains(&b)),
        (AdminKind::Uint(lo, hi), Cbor::Uint(n)) => (lo..=hi).contains(n),
        (AdminKind::Label, Cbor::Text(t)) => t.len() <= 64,
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        Err(AdminCodecError::Invalid("bad_value"))
    }
}

fn cbor_class(code: &str) -> &'static str {
    // The strict decoder's classes, as 'static strings.
    const CLASSES: &[&str] = &[
        "truncated",
        "trailing_bytes",
        "non_shortest",
        "indefinite_length",
        "tag",
        "float_or_simple",
        "invalid_utf8",
        "bad_text",
        "bad_key_type",
        "duplicate_key",
        "unsorted_keys",
        "too_deep",
        "reserved_additional_info",
    ];
    CLASSES.iter().copied().find(|c| *c == code).unwrap_or("bad_cbor")
}

/// Decodes one admin frame from the start of `buf` (§7.2): `len:u16`
/// (1-2048, big-endian) and one canonical CBOR map (§6.1). `from_ctl` says
/// which side sent it. Checks, in order: a 2-byte header, `len` of 1-2048
/// (`bad_length` for 0, `too_large` above, before the body is read), the body
/// present, strict CBOR, a map with a type, a known type, the direction,
/// then keys and values. Returns the frame and the bytes it used.
pub fn decode_admin_frame(buf: &[u8], from_ctl: bool) -> Result<(AdminFrame, usize), AdminCodecError> {
    if buf.len() < 2 {
        return Err(AdminCodecError::Invalid("truncated"));
    }
    let len = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
    if len == 0 {
        return Err(AdminCodecError::Invalid("bad_length"));
    }
    if len > ADMIN_MAX {
        return Err(AdminCodecError::Invalid("too_large"));
    }
    if buf.len() < 2 + len {
        return Err(AdminCodecError::Invalid("truncated"));
    }
    let obj = cbor_decode_strict(&buf[2..2 + len], 2).map_err(|e| AdminCodecError::Invalid(cbor_class(e.code())))?;
    let entries = match &obj {
        Cbor::Map(e) if e.iter().any(|(k, _)| *k == 0) => e,
        _ => return Err(AdminCodecError::Invalid("not_a_map")),
    };
    let get = |key: u64| entries.iter().find(|(k, _)| *k == key).map(|(_, v)| v);
    let frame_type = match get(0) {
        Some(Cbor::Uint(code)) => AdminType::from_code(*code),
        _ => None,
    }
    .ok_or(AdminCodecError::Invalid("unknown_type"))?;
    if frame_type.is_from_ctl() != from_ctl {
        return Err(AdminCodecError::Invalid("wrong_direction"));
    }
    let schema = admin_schema(frame_type);
    if entries.iter().any(|(k, _)| *k != 0 && !schema.iter().any(|(sk, _)| sk == k)) {
        return Err(AdminCodecError::Invalid("unknown_key"));
    }
    let mut frame = AdminFrame {
        frame_type,
        account: None,
        code: None,
        qr: None,
        expires_in_s: None,
        device_label: None,
        value: None,
    };
    for (key, kind) in schema {
        let value = get(*key).ok_or(AdminCodecError::Invalid("missing_key"))?;
        check_admin_value(*kind, value)?;
        let text = || match value {
            Cbor::Text(t) => Some(t.clone()),
            _ => None,
        };
        let number = || match value {
            Cbor::Uint(n) => Some(*n),
            _ => None,
        };
        match (frame_type, key) {
            (AdminType::EnrollStart | AdminType::Revoke | AdminType::Status, 1) => frame.account = text(),
            (AdminType::EnrollCode, 1) => frame.code = text(),
            (AdminType::Invitation, 1) => frame.qr = text(),
            (AdminType::Invitation, 2) => frame.expires_in_s = number(),
            (AdminType::CodeNeeded, 1) => frame.device_label = text(),
            (AdminType::Done | AdminType::Failed, 1) => frame.value = number(),
            _ => {}
        }
    }
    Ok((frame, 2 + len))
}

/// Encodes one admin frame; refuses a frame the decoder would refuse.
pub fn encode_admin_frame(frame: &AdminFrame) -> Result<Vec<u8>, AdminCodecError> {
    let mut entries = vec![(0u64, Cbor::Uint(frame.frame_type.code()))];
    let text = |v: &Option<String>| v.clone().map(Cbor::Text).ok_or(AdminCodecError::Invalid("missing_key"));
    let number = |v: Option<u64>| v.map(Cbor::Uint).ok_or(AdminCodecError::Invalid("missing_key"));
    match frame.frame_type {
        AdminType::EnrollStart | AdminType::Revoke | AdminType::Status => entries.push((1, text(&frame.account)?)),
        AdminType::EnrollCode => entries.push((1, text(&frame.code)?)),
        AdminType::Cancel => {}
        AdminType::Invitation => {
            entries.push((1, text(&frame.qr)?));
            entries.push((2, number(frame.expires_in_s)?));
        }
        AdminType::CodeNeeded => entries.push((1, text(&frame.device_label)?)),
        AdminType::Done | AdminType::Failed => entries.push((1, number(frame.value)?)),
    }
    let mut body = Vec::new();
    cbor_encode(&Cbor::Map(entries), &mut body);
    if body.is_empty() || body.len() > ADMIN_MAX {
        return Err(AdminCodecError::Invalid("too_large"));
    }
    let mut out = (body.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&body);
    decode_admin_frame(&out, frame.frame_type.is_from_ctl())?;
    Ok(out)
}
/// What the daemon does with the next ctl frame on a connection (§7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeqVerdict {
    Accept,
    /// Answer `FAILED(8)` and end the connection's operation.
    AdminError,
    /// The final frame was sent: nothing more is processed.
    Closed,
}

/// The daemon's view of one admin connection's sequence (§7.2), for ctl frame
/// positions only; the daemon's own frames come from the transaction.
#[derive(Debug, Default)]
pub struct AdminSequence {
    op: Option<AdminType>,
    code_needed: bool,
    code_seen: bool,
    closed: bool,
}

impl AdminSequence {
    pub fn new() -> Self {
        AdminSequence::default()
    }

    /// A frame of `t` arrived from ctl.
    pub fn ctl(&mut self, t: AdminType) -> Result<SeqVerdict, AdminCodecError> {
        if self.closed {
            return Ok(SeqVerdict::Closed);
        }
        match self.op {
            None if matches!(t, AdminType::EnrollStart | AdminType::Revoke | AdminType::Status) => {
                self.op = Some(t);
                return Ok(SeqVerdict::Accept);
            }
            Some(AdminType::EnrollStart) if t == AdminType::Cancel => return Ok(SeqVerdict::Accept),
            Some(AdminType::EnrollStart) if t == AdminType::EnrollCode && self.code_needed && !self.code_seen => {
                self.code_seen = true;
                return Ok(SeqVerdict::Accept);
            }
            _ => {}
        }
        self.closed = true;
        Ok(SeqVerdict::AdminError)
    }

    /// The daemon sent a frame of `t`.
    pub fn daemon(&mut self, t: AdminType) -> Result<(), AdminCodecError> {
        match t {
            AdminType::CodeNeeded => self.code_needed = true,
            AdminType::Done | AdminType::Failed => self.closed = true,
            _ => {}
        }
        Ok(())
    }
}
