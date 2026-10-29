//! The daemon's serialized core (docs/protocol_v2.md §4.1), without I/O.
//!
//! One [`Engine`] owns every piece of decision state: the router, each
//! account's request actor and enrollment transaction, the session table
//! with each connection's Noise state, invitations, and the admin operation.
//! The I/O layer delivers [`EngineEvent`]s one at a time, in arrival order,
//! with the current `CLOCK_BOOTTIME` time in milliseconds; every effect goes
//! through [`EngineIo`], whose calls never block on a peer.
//!
//! Processing every event in one loop serializes each account's actor, as
//! §4.1 requires, and also serializes the actors with each other; the router
//! hands an attempt to an actor within the same step, so an actor's ingress
//! can never be full (`Forward::Full` does not occur). The IPC admission
//! limit, the lookup pool, the helper link, and the admin socket bound what
//! reaches the engine.
//!
//! Connections are the helper's numbers (§9.1). Each accepted Noise session
//! gets an engine-wide session ID that is never reused, so a request's
//! carrying session can never be confused with a later session on a reused
//! connection number.

use std::collections::{BTreeMap, HashMap};
use std::fmt;

use auth_core::noise_v2::{Responder, Transport};
use auth_core::wire_v2::{self, escape_display, FieldValue, Message, QrInvitation};
use zeroize::Zeroize;

use crate::admin::{check_enroll_start, AccountState, AdminFrame, AdminSequence, AdminType, SeqVerdict, StartCheck};
use crate::enrollment::{
    clear_leftover_pending, done as tx_done, failed as tx_failed, revoke, AdminOut, EnrollIo, EnrollOut, Offer,
    OfferCheck, Record, RecordState, RevokeProgress, Transaction, TxConfig, TxEvent, TxState,
};
use crate::ipc_v3::{encode_frame, validate_identity, Frame, FrameType};
use crate::limits::MessageRate;
use crate::request_actor::{
    status, ActorConfig, ActorIo, AttemptId, DecisionKind, EcdsaApprovalVerifier, Event, IpcOut, PhoneDecision,
    PhoneOut, RequestActor, SessionId, ShimEvent,
};
use crate::router::{Forward, Lookup, Router, RouterConfig, RouterEvent, RouterIo};
use crate::sessions::{
    check_message1, EnrollmentView, FirstMessage, Hello, InvitationView, Message1, Message1Check, SessionConfig,
    SessionEvent, SessionOut, SessionTable,
};

/// Timing and identity of the daemon. Times in milliseconds.
#[derive(Clone)]
pub struct EngineConfig {
    /// Shown in `HELLO_ACK` and the enrollment QR code (§7.3).
    pub host_label: String,
    /// The host's Noise static private key (never logged).
    pub host_static_private: [u8; 32],
    pub host_static_public: [u8; 32],
    pub enabled_service: String,
    pub decision_ms: u64,
    pub commit_ms: u64,
    pub window_ms: u64,
    pub freshness_ms: u64,
    pub tx: TxConfig,
    pub session: SessionConfig,
    pub ping_ms: u64,
    pub idle_ms: u64,
    /// Messages handed to the helper link and not yet queued there (§2).
    pub send_queue: usize,
    pub message_rate: (usize, u64),
}

impl fmt::Debug for EngineConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EngineConfig")
            .field("host_label", &self.host_label)
            .field("host_static_private", &"<redacted>")
            .field("host_static_public", &self.host_static_public)
            .field("enabled_service", &self.enabled_service)
            .field("decision_ms", &self.decision_ms)
            .field("commit_ms", &self.commit_ms)
            .field("window_ms", &self.window_ms)
            .field("freshness_ms", &self.freshness_ms)
            .field("tx", &self.tx)
            .field("session", &self.session)
            .field("ping_ms", &self.ping_ms)
            .field("idle_ms", &self.idle_ms)
            .field("send_queue", &self.send_queue)
            .field("message_rate", &self.message_rate)
            .finish()
    }
}

impl Drop for EngineConfig {
    fn drop(&mut self) {
        self.host_static_private.zeroize();
    }
}

impl EngineConfig {
    /// §2 values for the given host keys and label.
    pub fn new(host_label: &str, host_static_private: [u8; 32], host_static_public: [u8; 32]) -> Self {
        EngineConfig {
            host_label: host_label.to_string(),
            host_static_private,
            host_static_public,
            enabled_service: "sudo".to_string(),
            decision_ms: 30_000,
            commit_ms: 5_000,
            window_ms: 60_000,
            freshness_ms: 20_000,
            tx: TxConfig::default(),
            session: SessionConfig::default(),
            ping_ms: 15_000,
            idle_ms: 45_000,
            send_queue: 8,
            message_rate: (20, 1_000),
        }
    }
}

/// Which request an account lookup answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookupFor {
    Attempt(AttemptId),
    /// `ENROLL_START` on admin connection `admin`.
    Admin(u64),
}

/// A command to the task that owns the helper socket (§9.1). A connection
/// ID is the helper connection's generation in the high 32 bits and the
/// helper's connection number in the low 32 bits, so a command or event from
/// before a helper reconnect can never reach a reused number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkCommand {
    Send { conn: u64, message: Vec<u8> },
    Close { conn: u64 },
    Ready { conn: u64 },
    Mode { conn: u64, mode: u8 },
    Want(bool),
}

/// §11 audit record emitted once per completed IPC authentication attempt.
/// Never carries `request_id`, `nonce`, signatures, keys, PSKs, or raw text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    pub time_unix_s: u64,
    pub account: String,
    pub service: String,
    /// Final `RESULT` `(status, reason)`, or `None` when closed without a
    /// `RESULT` frame (shim EOF/ABORT or a failed write).
    pub final_status: Option<(u8, u8)>,
    pub enrollment_id: Option<[u8; 16]>,
    /// `1` TCP (LAN or tailnet), `2` Bluetooth LE, or `None` if not dispatched.
    pub transport_kind: Option<u8>,
    pub dispatched: bool,
}

fn hex16(id: &[u8; 16]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

fn status_name(st: u8) -> &'static str {
    match st {
        status::APPROVED => "approved",
        status::DENIED => "denied",
        status::NOT_DISPATCHED => "not_dispatched",
        status::NO_ENROLLMENT => "no_enrollment",
        status::INTERNAL_ERROR => "internal_error",
        status::FAILED_AFTER_DISPATCH => "failed_after_dispatch",
        status::USER_CHOSE_PASSWORD => "user_chose_password",
        _ => "unknown",
    }
}

/// Formats one §11 audit record as printable ASCII (escaping account and
/// service per §6.1).
pub fn format_audit_record(r: &AuditRecord) -> String {
    let account = escape_display(&r.account)
        .unwrap_or_default()
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    let service = escape_display(&r.service)
        .unwrap_or_default()
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    let (status_str, reason) = match r.final_status {
        Some((st, reason)) => (status_name(st), reason),
        None => ("aborted", 0),
    };
    let enrollment = r.enrollment_id.as_ref().map_or_else(|| "none".to_string(), hex16);
    let transport = match r.transport_kind {
        Some(1) => "tcp",
        Some(2) => "ble",
        _ => "none",
    };
    format!(
        "pocket-pam-daemon: audit time={} account=\"{}\" service=\"{}\" status={} reason={} enrollment={} transport={} dispatched={}",
        r.time_unix_s, account, service, status_str, reason, enrollment, transport, r.dispatched
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineEvent {
    /// A complete, valid `BEGIN` (§3.3). `e_deadline_ms` is `E`, armed when
    /// the `BEGIN` became complete.
    Begin { attempt: AttemptId, ipc_id: [u8; 16], user: String, service: String, ruser: String, e_deadline_ms: u64 },
    /// A shim event after `BEGIN`, from the connection's `ShimStream`.
    Shim { attempt: AttemptId, event: ShimEvent },
    LookupDone { lookup: LookupFor, result: Lookup },
    /// The helper link reported a new connection (`OPENED`, with transport
    /// `kind` 1 = TCP or 2 = BLE) at `at_ms`, when the message-1 wait starts (§9.1).
    LinkOpened { conn: u64, kind: u8, at_ms: u64 },
    /// One Noise message from a connection (`DATA`, within its cap).
    LinkData { conn: u64, message: Vec<u8> },
    /// A connection ended on the helper's side (not one the engine closed).
    LinkClosed { conn: u64 },
    /// The link queued a `SEND` for the connection at `at_ms` (the first
    /// after message 1 is message 2, which starts the readiness wait, §9.1).
    LinkQueued { conn: u64, at_ms: u64 },
    /// An admin client connected (the socket task already refused a second).
    AdminConnected { admin: u64 },
    AdminFrame { admin: u64, frame: AdminFrame },
    /// The admin codec refused the client's input (§7.2: `FAILED(8)`).
    AdminInvalid { admin: u64 },
    AdminEof { admin: u64 },
    Tick,
}

/// The engine's effects. None may block on a peer.
pub trait EngineIo {
    /// Writes one IPC frame in full; false if partial, would block, or failed.
    fn ipc_write(&mut self, attempt: AttemptId, frame: &[u8]) -> bool;
    fn ipc_close(&mut self, attempt: AttemptId);
    /// Queues an NSS lookup; false if the lookup queue is full.
    fn submit_lookup(&mut self, lookup: LookupFor, account: &str) -> bool;
    /// Hands a command to the helper-socket task; false if its queue is full.
    fn link(&mut self, command: LinkCommand) -> bool;
    /// Called when a critical helper command (`Close`, `Ready`, `Mode`) could
    /// not be queued so the helper connection is torn down instead of leaking
    /// desynchronized connection slots.
    fn link_reset(&mut self) {}
    fn admin_write(&mut self, admin: u64, frame: &[u8]) -> bool;
    fn admin_close(&mut self, admin: u64);
    /// §7.4 durable sub-operations on `/var/lib/pocket-pam/`.
    fn write_and_rename(&mut self, record: &Record) -> bool;
    fn unlink(&mut self, account: &str) -> bool;
    fn fsync_dir(&mut self) -> bool;
    /// The account's record file, if it exists and parses.
    fn read_record(&mut self, account: &str) -> Option<Record>;
    fn random(&mut self, out: &mut [u8]);
    /// `CLOCK_REALTIME` in whole seconds (HELLO window, QR expiry, records).
    fn unix_now_s(&mut self) -> u64;
    /// §11 audit record per completed IPC authentication attempt.
    fn audit(&mut self, _record: &AuditRecord) {}
    /// §8: phone reported `cannot_approve` reason 1 ("needs re-pairing").
    fn log_needs_repairing(&mut self, _account: &str, _enrollment_id: &[u8; 16]) {}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineError {
    /// A state machine reported an internal error (none currently does).
    Internal,
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Account {
    /// The active record, if any (loaded at startup or committed by a transaction).
    record: Option<Record>,
    actor: Option<RequestActor>,
    tx: Option<Transaction>,
    /// The invitation the open transaction was created with.
    tx_invitation: Option<[u8; 16]>,
    revoke: RevokeProgress,
}

struct Invitation {
    account: String,
    secret: [u8; 32],
    expires_ms: u64,
    /// A session for it became ready (single use, §2).
    used: bool,
}

impl Drop for Invitation {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

/// An accepted Noise session on a helper connection.
struct Conn {
    session: SessionId,
    /// Transport kind from `OPENED` (1 = TCP, 2 = BLE).
    kind: u8,
    transport: Transport,
    channel_binding: [u8; 32],
    mode: u8,
    /// Enrollment ID (mode 1) or invitation ID (mode 2).
    id: [u8; 16],
    account: String,
    phone_static: [u8; 32],
    rate: MessageRate,
    /// Messages handed to the link and not yet reported queued.
    in_flight: usize,
    /// Message 2 handed to the link and not yet reported queued.
    message2_outstanding: bool,
    ready: bool,
    /// The table closed it; its state goes once this step's outputs are handled.
    closing: bool,
    last_valid_ms: u64,
    last_ping_ms: u64,
    ping_seq: u64,
    /// The checked `ENROLL_OFFER` of a mode 2 session, for its readiness.
    offer: Option<OfferCheck>,
}

/// A message 1 that passed §5.2 steps 2-3, awaiting the table's verdict.
struct Accepted {
    responder: Responder,
    mode: u8,
    id: [u8; 16],
    psk: zeroize::Zeroizing<[u8; 32]>,
    phone_static: [u8; 32],
    account: String,
}

enum Owner {
    Router,
    Actor(String),
}

struct Attempt {
    ipc_id: [u8; 16],
    user: String,
    service: String,
    owner: Owner,
    dispatched: bool,
    enrollment_id: Option<[u8; 16]>,
    transport_kind: Option<u8>,
    final_status: Option<(u8, u8)>,
}

enum AdminOp {
    Idle,
    AwaitLookup(String),
    Enroll(String),
    Finished,
}

struct AdminConn {
    id: u64,
    seq: AdminSequence,
    op: AdminOp,
}

/// Everything a state machine's I/O adapter may touch besides the engine's
/// state machines themselves.
struct Shared<'a> {
    io: &'a mut dyn EngineIo,
    conns: &'a mut BTreeMap<u64, Conn>,
    sessions: &'a HashMap<SessionId, u64>,
    attempts: &'a mut BTreeMap<AttemptId, Attempt>,
    admin: &'a mut Option<AdminConn>,
    send_queue: usize,
    /// Sessions a state machine closed; handled after its step.
    closed: Vec<SessionId>,
    /// A record the transaction wrote as active (its commit point).
    activated: Option<Record>,
    remove_handle: Vec<String>,
    mark_revoking: bool,
    /// Context for §11 audit metadata while stepping an account's actor.
    active_enrollment: Option<[u8; 16]>,
    last_dispatched: Option<AttemptId>,
}

impl Shared<'_> {
    fn ipc_frame(&mut self, attempt: AttemptId, frame_type: FrameType, status: u8, reason: u8, msg: &str) -> bool {
        let Some(a) = self.attempts.get(&attempt) else { return false };
        let frame = Frame {
            frame_type,
            ipc_id: a.ipc_id,
            user: Vec::new(),
            service: Vec::new(),
            ruser: Vec::new(),
            status,
            reason,
            msg: msg.as_bytes().to_vec(),
        };
        let ok = match encode_frame(&frame) {
            Ok(bytes) => self.io.ipc_write(attempt, &bytes),
            Err(_) => false,
        };
        if let Some(a) = self.attempts.get_mut(&attempt) {
            if a.enrollment_id.is_none() {
                a.enrollment_id = self.active_enrollment;
            }
            if frame_type == FrameType::Notice && ok {
                a.dispatched = true;
                self.last_dispatched = Some(attempt);
            } else if frame_type == FrameType::Result {
                a.final_status = Some((status, reason));
            }
        }
        ok
    }

    fn ipc_close(&mut self, attempt: AttemptId) {
        if let Some(a) = self.attempts.remove(&attempt) {
            self.io.ipc_close(attempt);
            let time_unix_s = self.io.unix_now_s();
            self.io.audit(&AuditRecord {
                time_unix_s,
                account: a.user,
                service: a.service,
                final_status: a.final_status,
                enrollment_id: a.enrollment_id,
                transport_kind: a.transport_kind,
                dispatched: a.dispatched,
            });
        }
    }

    /// Encrypts and hands one message to the link; false if the session is
    /// gone, its send queue is full, or the link refused it (I10).
    fn phone_send(&mut self, session: SessionId, message: &Message) -> bool {
        let Some(&conn) = self.sessions.get(&session) else { return false };
        let Some(c) = self.conns.get_mut(&conn) else { return false };
        if c.closing || c.in_flight >= self.send_queue {
            return false;
        }
        let Ok(mut plain) = wire_v2::encode_message(message) else { return false };
        let cipher = c.transport.encrypt(&plain);
        plain.zeroize();
        let Ok(cipher) = cipher else { return false };
        if !self.io.link(LinkCommand::Send { conn, message: cipher }) {
            return false;
        }
        c.in_flight += 1;
        true
    }

    fn admin_send(&mut self, out: AdminOut) -> bool {
        let Some(a) = self.admin.as_mut() else { return false };
        let frame = admin_out_frame(&out);
        let _ = a.seq.daemon(frame.frame_type);
        match crate::admin::encode_admin_frame(&frame) {
            Ok(bytes) => self.io.admin_write(a.id, &bytes),
            Err(_) => false,
        }
    }

    fn admin_close(&mut self) {
        if let Some(a) = self.admin.take() {
            self.io.admin_close(a.id);
        }
    }
}

impl ActorIo for Shared<'_> {
    fn ipc_write(&mut self, attempt: AttemptId, frame: IpcOut) -> bool {
        match frame {
            IpcOut::Notice => self.ipc_frame(attempt, FrameType::Notice, 0, 0, NOTICE_TEXT),
            IpcOut::Prepared => self.ipc_frame(attempt, FrameType::Prepared, 0, 0, ""),
            IpcOut::Result { status, reason } => {
                self.ipc_frame(attempt, FrameType::Result, status, reason, result_text(status, reason))
            }
        }
    }
    fn ipc_close(&mut self, attempt: AttemptId) {
        Shared::ipc_close(self, attempt);
    }
    fn phone_send(&mut self, session: SessionId, msg: PhoneOut) -> bool {
        if let PhoneOut::Request { .. } = &msg {
            let kind = self.sessions.get(&session).and_then(|c| self.conns.get(c)).map(|c| c.kind);
            if let Some(id) = self.last_dispatched.take() {
                if let Some(a) = self.attempts.get_mut(&id) {
                    a.transport_kind = kind;
                }
            }
        }
        Shared::phone_send(self, session, &phone_out_message(&msg))
    }
    fn phone_close(&mut self, session: SessionId) {
        self.closed.push(session);
    }
    fn random(&mut self, out: &mut [u8]) {
        self.io.random(out);
    }
    fn log_needs_repairing(&mut self, account: &str, enrollment_id: &[u8; 16]) {
        self.io.log_needs_repairing(account, enrollment_id);
    }
}

impl EnrollIo for Shared<'_> {
    fn phone_send(&mut self, session: SessionId, msg: EnrollOut) -> bool {
        Shared::phone_send(self, session, &enroll_out_message(&msg))
    }
    fn phone_close(&mut self, session: SessionId) {
        self.closed.push(session);
    }
    fn admin_send(&mut self, msg: AdminOut) -> bool {
        Shared::admin_send(self, msg)
    }
    fn admin_close(&mut self) {
        Shared::admin_close(self);
    }
    fn write_and_rename(&mut self, record: &Record) -> bool {
        let ok = self.io.write_and_rename(record);
        if ok && record.state == RecordState::Active {
            self.activated = Some(record.clone());
        }
        ok
    }
    fn unlink(&mut self, account: &str) -> bool {
        self.io.unlink(account)
    }
    fn fsync_dir(&mut self) -> bool {
        self.io.fsync_dir()
    }
    fn random(&mut self, out: &mut [u8]) {
        self.io.random(out);
    }
    fn mark_revoking(&mut self, _account: &str) {
        self.mark_revoking = true;
    }
    fn remove_handle(&mut self, account: &str) {
        self.remove_handle.push(account.to_string());
    }
}

/// The router's adapter: forwards are delivered to actors after its step.
struct RouterShared<'a, 'b> {
    shared: &'a mut Shared<'b>,
    accounts: &'a BTreeMap<String, Account>,
    forwards: Vec<(String, AttemptId, u32, String, u64)>,
}

impl RouterIo for RouterShared<'_, '_> {
    fn submit_lookup(&mut self, attempt: AttemptId, account: &str) -> bool {
        self.shared.io.submit_lookup(LookupFor::Attempt(attempt), account)
    }
    fn forward(&mut self, account: &str, attempt: AttemptId, uid: u32, service: &str, e_deadline_ms: u64) -> Forward {
        // Row 5 via the registry: only an account with an active record has
        // an actor; a transaction alone is "still in a transaction" (row 5).
        if !self.accounts.get(account).is_some_and(|a| a.actor.is_some()) {
            return Forward::NoActor;
        }
        if let Some(a) = self.shared.attempts.get_mut(&attempt) {
            a.owner = Owner::Actor(account.to_string());
        }
        self.forwards.push((account.to_string(), attempt, uid, service.to_string(), e_deadline_ms));
        Forward::Accepted
    }
    fn ipc_result(&mut self, attempt: AttemptId, st: u8, reason: u8) -> bool {
        self.shared.ipc_frame(attempt, FrameType::Result, st, reason, result_text(st, reason))
    }
    fn ipc_close(&mut self, attempt: AttemptId) {
        self.shared.ipc_close(attempt);
    }
}

// ---------------------------------------------------------------------------
// Texts and message encoding
// ---------------------------------------------------------------------------

/// `NOTICE` (display only, §3.6 rule 5).
const NOTICE_TEXT: &str = "PocketPAM: confirm this request on your phone, or wait for the password prompt.";

/// `RESULT` text (display only). Fallbacks are silent: the password prompt
/// follows at once.
fn result_text(st: u8, reason: u8) -> &'static str {
    match (st, reason) {
        (status::APPROVED, _) => "Approved on phone.",
        // Shown even under PAM_SILENT (revision 36, ADR 0012), just before
        // sudo's own "PAM authentication error" lines.
        (status::DENIED, 1) => "PocketPAM: denied on your phone.",
        (status::DENIED, _) => "PocketPAM: denied on your phone in the last minute; try again later.",
        (status::INTERNAL_ERROR, _) => "PocketPAM internal error.",
        (status::FAILED_AFTER_DISPATCH, 1) => "No answer from phone.",
        (status::FAILED_AFTER_DISPATCH, 2) => "Phone disconnected.",
        (status::FAILED_AFTER_DISPATCH, 3) => "Phone cannot approve.",
        (status::FAILED_AFTER_DISPATCH, 4) => "Approval was not used in time.",
        (status::FAILED_AFTER_DISPATCH, 5) => "Invalid answer from phone.",
        (status::FAILED_AFTER_DISPATCH, 6) => "Phone pairing revoked.",
        (status::USER_CHOSE_PASSWORD, _) => "Password requested on phone.",
        _ => "",
    }
}

fn message(name: &str, fields: Vec<(&str, FieldValue)>) -> Message {
    Message { name: name.to_string(), fields: fields.into_iter().map(|(k, v)| (k.to_string(), v)).collect() }
}

fn phone_out_message(msg: &PhoneOut) -> Message {
    match msg {
        PhoneOut::Request { request_id, nonce, account, service, deadline_s, issued_at } => message(
            "REQUEST",
            vec![
                ("request_id", FieldValue::Bytes(request_id.to_vec())),
                ("nonce", FieldValue::Bytes(nonce.to_vec())),
                ("account", FieldValue::Text(account.clone())),
                ("service", FieldValue::Text(service.clone())),
                ("deadline_s", FieldValue::Uint(*deadline_s)),
                ("issued_at", FieldValue::Uint(*issued_at)),
            ],
        ),
        PhoneOut::Close { request_id, outcome } => message(
            "CLOSE",
            vec![("request_id", FieldValue::Bytes(request_id.to_vec())), ("outcome", FieldValue::Uint(u64::from(*outcome)))],
        ),
        PhoneOut::Error { code } => message("ERROR", vec![("code", FieldValue::Uint(u64::from(*code)))]),
    }
}

fn enroll_out_message(msg: &EnrollOut) -> Message {
    match msg {
        EnrollOut::Accept { enrollment_id, psk, account, host_label } => message(
            "ENROLL_ACCEPT",
            vec![
                ("enrollment_id", FieldValue::Bytes(enrollment_id.to_vec())),
                ("psk", FieldValue::Bytes(psk.to_vec())),
                ("account", FieldValue::Text(account.clone())),
                ("host_label", FieldValue::Text(host_label.clone())),
            ],
        ),
        EnrollOut::Reject(reason) => message("ENROLL_REJECT", vec![("reason", FieldValue::Uint(u64::from(*reason)))]),
        EnrollOut::Active { enrollment_id } => {
            message("ENROLL_ACTIVE", vec![("enrollment_id", FieldValue::Bytes(enrollment_id.to_vec()))])
        }
    }
}

fn admin_out_frame(out: &AdminOut) -> AdminFrame {
    let blank = |t| AdminFrame {
        frame_type: t,
        account: None,
        code: None,
        qr: None,
        expires_in_s: None,
        device_label: None,
        value: None,
    };
    match out {
        AdminOut::CodeNeeded { device_label } => {
            let mut f = blank(AdminType::CodeNeeded);
            f.device_label = Some(device_label.clone());
            f
        }
        AdminOut::Done(v) => {
            let mut f = blank(AdminType::Done);
            f.value = Some(u64::from(*v));
            f
        }
        AdminOut::Failed(v) => {
            let mut f = blank(AdminType::Failed);
            f.value = Some(u64::from(*v));
            f
        }
    }
}

fn bytes_field<const N: usize>(m: &Message, key: &str) -> Option<[u8; N]> {
    match m.fields.get(key) {
        Some(FieldValue::Bytes(b)) => b.as_slice().try_into().ok(),
        _ => None,
    }
}

fn uint_field(m: &Message, key: &str) -> Option<u64> {
    match m.fields.get(key) {
        Some(FieldValue::Uint(n)) => Some(*n),
        _ => None,
    }
}

fn text_field(m: &Message, key: &str) -> Option<String> {
    match m.fields.get(key) {
        Some(FieldValue::Text(t)) => Some(t.clone()),
        _ => None,
    }
}

/// A strictly parsed `DECISION` as the actor takes it (§6.4 happens there).
fn decision(m: &Message) -> Option<PhoneDecision> {
    let kind = match uint_field(m, "decision")? {
        1 => DecisionKind::Approve,
        2 => DecisionKind::Deny,
        3 => DecisionKind::UsePassword,
        4 => DecisionKind::CannotApprove,
        5 => DecisionKind::DenyWithoutWindow,
        6 => DecisionKind::UsePasswordWithoutWindow,
        _ => return None,
    };
    Some(PhoneDecision {
        request_id: bytes_field::<16>(m, "request_id")?,
        kind,
        sig: bytes_field::<64>(m, "sig"),
        reason: uint_field(m, "reason"),
    })
}

// ---------------------------------------------------------------------------
// The engine
// ---------------------------------------------------------------------------

/// An adapter over the engine's shared state, built from disjoint fields so
/// that a state machine held in another field can be stepped with it.
macro_rules! shared {
    ($engine:ident, $io:expr) => {
        Shared {
            io: $io,
            conns: &mut $engine.conns,
            sessions: &$engine.sessions,
            attempts: &mut $engine.attempts,
            admin: &mut $engine.admin,
            send_queue: $engine.cfg.send_queue,
            closed: Vec::new(),
            activated: None,
            remove_handle: Vec::new(),
            mark_revoking: false,
            active_enrollment: None,
            last_dispatched: None,
        }
    };
}

pub struct Engine {
    cfg: EngineConfig,
    host_id: [u8; 32],
    router: Router,
    accounts: BTreeMap<String, Account>,
    /// Enrollment ID → account, for `mode = 1` handshakes.
    enrollments: HashMap<[u8; 16], String>,
    invitations: HashMap<[u8; 16], Invitation>,
    table: SessionTable,
    /// Transport kind from `OPENED` (1 TCP, 2 BLE) for live helper connections.
    conn_kinds: HashMap<u64, u8>,
    conns: BTreeMap<u64, Conn>,
    sessions: HashMap<SessionId, u64>,
    next_session: SessionId,
    attempts: BTreeMap<AttemptId, Attempt>,
    admin: Option<AdminConn>,
    /// The `WANT` last sent to the link.
    want: Option<bool>,
}

impl Engine {
    /// `records` are the active records `enrollment::startup` chose to load.
    pub fn new(cfg: EngineConfig, records: Vec<Record>) -> Result<Self, EngineError> {
        let host_id = wire_v2::host_id(&cfg.host_static_public).map_err(|_| EngineError::Internal)?;
        let mut engine = Engine {
            router: Router::new(RouterConfig { enabled_service: cfg.enabled_service.clone() }),
            table: SessionTable::new(cfg.session.clone()),
            cfg,
            host_id,
            accounts: BTreeMap::new(),
            enrollments: HashMap::new(),
            invitations: HashMap::new(),
            conn_kinds: HashMap::new(),
            conns: BTreeMap::new(),
            sessions: HashMap::new(),
            next_session: 1,
            attempts: BTreeMap::new(),
            admin: None,
            want: None,
        };
        for record in records {
            engine.install(record);
        }
        Ok(engine)
    }

    /// Accounts with a loaded active record.
    pub fn enrolled_accounts(&self) -> Vec<String> {
        self.accounts.iter().filter(|(_, a)| a.record.is_some()).map(|(k, _)| k.clone()).collect()
    }

    fn actor_config(&self, record: &Record) -> ActorConfig {
        ActorConfig {
            enrolled_uid: record.uid,
            enrollment_id: record.enrollment_id,
            account: record.account.clone(),
            approval_pub: record.approval_pub.clone(),
            host_id: self.host_id,
            decision_ms: self.cfg.decision_ms,
            commit_ms: self.cfg.commit_ms,
            window_ms: self.cfg.window_ms,
            freshness_ms: self.cfg.freshness_ms,
        }
    }

    /// Registers an active record and its actor.
    fn install(&mut self, record: Record) {
        let actor = RequestActor::new(self.actor_config(&record), Box::new(EcdsaApprovalVerifier));
        self.enrollments.insert(record.enrollment_id, record.account.clone());
        let account = self.accounts.entry(record.account.clone()).or_default();
        account.actor = Some(actor);
        account.record = Some(record);
    }

    pub fn step(&mut self, now_ms: u64, event: EngineEvent, io: &mut dyn EngineIo) -> Result<(), EngineError> {
        match event {
            EngineEvent::Begin { attempt, ipc_id, user, service, ruser, e_deadline_ms } => {
                self.attempts.insert(
                    attempt,
                    Attempt {
                        ipc_id,
                        user: user.clone(),
                        service: service.clone(),
                        owner: Owner::Router,
                        dispatched: false,
                        enrollment_id: None,
                        transport_kind: None,
                        final_status: None,
                    },
                );
                self.router_step(now_ms, RouterEvent::Begin { attempt, user, service, ruser, e_deadline_ms }, io);
            }
            EngineEvent::Shim { attempt, event } => match self.attempts.get(&attempt).map(|a| &a.owner) {
                Some(Owner::Router) => self.router_step(now_ms, RouterEvent::ShimClosed { attempt }, io),
                Some(Owner::Actor(account)) => {
                    let account = account.clone();
                    self.actor_step(now_ms, &account, Event::Shim { attempt, event }, io);
                }
                None => {}
            },
            EngineEvent::LookupDone { lookup: LookupFor::Attempt(attempt), result } => {
                self.router_step(now_ms, RouterEvent::LookupDone { attempt, result }, io);
            }
            EngineEvent::LookupDone { lookup: LookupFor::Admin(admin), result } => {
                self.admin_lookup_done(now_ms, admin, result, io);
            }
            EngineEvent::LinkOpened { conn, kind, at_ms } => {
                self.conn_kinds.insert(conn, kind);
                // The wait is anchored where the link processed OPENED.
                let outs = self.table_step(at_ms.min(now_ms), SessionEvent::Opened { conn });
                self.apply_session_outs(now_ms, outs, io);
            }
            EngineEvent::LinkData { conn, message } => self.link_data(now_ms, conn, message, io),
            EngineEvent::LinkClosed { conn } => {
                let outs = self.table_step(now_ms, SessionEvent::Closed { conn });
                self.apply_session_outs(now_ms, outs, io);
                self.drop_conn(conn);
            }
            EngineEvent::LinkQueued { conn, at_ms } => {
                let mut sent = false;
                if let Some(c) = self.conns.get_mut(&conn) {
                    if c.message2_outstanding {
                        c.message2_outstanding = false;
                        sent = true;
                    } else {
                        c.in_flight = c.in_flight.saturating_sub(1);
                    }
                }
                if sent {
                    let outs = self.table_step(at_ms.min(now_ms), SessionEvent::Message2Sent { conn });
                    self.apply_session_outs(now_ms, outs, io);
                }
            }
            EngineEvent::AdminConnected { admin } => {
                if self.admin.is_some() {
                    // One client at a time (§7.2): FAILED(6) and close.
                    if let Ok(bytes) = crate::admin::encode_admin_frame(&admin_out_frame(&AdminOut::Failed(tx_failed::BUSY))) {
                        io.admin_write(admin, &bytes);
                    }
                    io.admin_close(admin);
                } else {
                    self.admin = Some(AdminConn { id: admin, seq: AdminSequence::new(), op: AdminOp::Idle });
                }
            }
            EngineEvent::AdminFrame { admin, frame } => self.admin_frame(now_ms, admin, frame, io),
            EngineEvent::AdminInvalid { admin } => self.admin_invalid(now_ms, admin, io),
            EngineEvent::AdminEof { admin } => self.admin_eof(now_ms, admin, io),
            EngineEvent::Tick => self.tick(now_ms, io),
        }
        self.update_want(now_ms, io);
        Ok(())
    }

    // ----- router and actors -----

    fn router_step(&mut self, now: u64, event: RouterEvent, io: &mut dyn EngineIo) {
        let forwards = {
            let mut shared = shared!(self, io);
            let mut rs = RouterShared { shared: &mut shared, accounts: &self.accounts, forwards: Vec::new() };
            let _ = self.router.step(now, event, &mut rs);
            rs.forwards
        };
        for (account, attempt, uid, service, e_deadline_ms) in forwards {
            // The attempt's issued_at is display only (REQUEST key 6).
            let issued_at = io.unix_now_s();
            let begin = Event::Begin { attempt, uid, service, e_deadline_ms, issued_at };
            self.actor_step(now, &account, begin, io);
        }
    }

    fn shared<'a>(&'a mut self, io: &'a mut dyn EngineIo) -> Shared<'a> {
        shared!(self, io)
    }

    fn actor_step(&mut self, now: u64, account: &str, event: Event, io: &mut dyn EngineIo) {
        let closed = {
            let (enrollment_id, actor) = match self.accounts.get_mut(account) {
                Some(a) => (a.record.as_ref().map(|r| r.enrollment_id), a.actor.as_mut()),
                None => (None, None),
            };
            let Some(actor) = actor else {
                // No actor any more (revoked in between): a BEGIN still owned
                // for it is answered as row 5.
                if let Event::Begin { attempt, .. } = event {
                    let mut shared = shared!(self, io);
                    ActorIo::ipc_write(&mut shared, attempt, IpcOut::Result { status: status::NO_ENROLLMENT, reason: 1 });
                    Shared::ipc_close(&mut shared, attempt);
                }
                return;
            };
            let mut shared = shared!(self, io);
            shared.active_enrollment = enrollment_id;
            let _ = actor.step(now, event, &mut shared);
            shared.closed
        };
        for session in closed {
            self.close_session(now, session, io);
        }
    }

    fn tx_step(&mut self, now: u64, account: &str, event: TxEvent, io: &mut dyn EngineIo) {
        let (closed, activated, removed) = {
            let Some(tx) = self.accounts.get_mut(account).and_then(|a| a.tx.as_mut()) else { return };
            let mut shared = shared!(self, io);
            let _ = tx.step(now, event, &mut shared);
            (shared.closed, shared.activated, shared.remove_handle)
        };
        let state = self.accounts.get(account).and_then(|a| a.tx.as_ref()).and_then(|t| t.state().ok());
        match state {
            Some(TxState::Active) => {
                self.end_transaction(now, account, io);
                if let Some(record) = activated {
                    self.install(record);
                }
            }
            Some(TxState::Ended) => {
                self.end_transaction(now, account, io);
                for a in removed {
                    if self.accounts.get(&a).is_some_and(|x| x.record.is_none() && x.tx.is_none()) {
                        self.accounts.remove(&a);
                    }
                }
            }
            _ => {}
        }
        for session in closed {
            self.close_session(now, session, io);
        }
    }

    /// The transaction committed or ended: it and its invitation are gone
    /// (a late session for the invitation is refused at message 1).
    fn end_transaction(&mut self, now: u64, account: &str, io: &mut dyn EngineIo) {
        let invitation = self.accounts.get_mut(account).and_then(|a| {
            a.tx = None;
            a.tx_invitation.take()
        });
        self.invitations.retain(|_, inv| inv.account != account);
        if let Some(id) = invitation {
            // Late sessions for the consumed invitation reach nothing (ENG-002).
            self.close_sessions(now, account, 2, Some(id), io);
        }
        if let Some(a) = self.admin.as_mut() {
            if matches!(&a.op, AdminOp::Enroll(x) if x == account) {
                a.op = AdminOp::Finished;
            }
        }
    }

    // ----- sessions -----

    /// Whether an accepted session still belongs to what it authenticated
    /// for: mode 1, the account's current active, non-revoking enrollment with
    /// the same ID and phone key; mode 2, the open invitation of the account's
    /// current transaction.
    fn conn_current(&self, conn: u64) -> bool {
        let Some(c) = self.conns.get(&conn) else { return false };
        let Some(a) = self.accounts.get(&c.account) else { return false };
        match c.mode {
            1 => {
                !a.revoke.revoking
                    && a.record.as_ref().is_some_and(|r| {
                        r.state == RecordState::Active && r.enrollment_id == c.id && r.phone_static == c.phone_static
                    })
            }
            _ => a.tx.is_some() && a.tx_invitation == Some(c.id) && self.invitations.contains_key(&c.id),
        }
    }

    /// Closes every accepted session of `mode` for `account` (all of them for
    /// mode 1 at revocation; mode 2 for one invitation when its transaction ends).
    fn close_sessions(&mut self, now: u64, account: &str, mode: u8, id: Option<[u8; 16]>, io: &mut dyn EngineIo) {
        let doomed: Vec<u64> = self
            .conns
            .iter()
            .filter(|(_, c)| c.account == account && c.mode == mode && id.is_none_or(|i| c.id == i))
            .map(|(&k, _)| k)
            .collect();
        for conn in doomed {
            self.close_conn(now, conn, io);
        }
    }

    fn table_step(&mut self, now: u64, event: SessionEvent) -> Vec<SessionOut> {
        self.table.step(now, event).unwrap_or_default()
    }

    fn drop_conn(&mut self, conn: u64) {
        self.conn_kinds.remove(&conn);
        if let Some(c) = self.conns.remove(&conn) {
            self.sessions.remove(&c.session);
        }
    }

    /// A state machine closed its session: close the connection and report
    /// the loss (a machine that closed it ignores the report).
    fn close_session(&mut self, now: u64, session: SessionId, io: &mut dyn EngineIo) {
        let Some(&conn) = self.sessions.get(&session) else { return };
        self.close_conn(now, conn, io);
    }

    fn close_conn(&mut self, now: u64, conn: u64, io: &mut dyn EngineIo) {
        if !io.link(LinkCommand::Close { conn }) {
            io.link_reset();
        }
        let outs = self.table_step(now, SessionEvent::Closed { conn });
        self.apply_session_outs(now, outs, io);
        self.drop_conn(conn);
    }

    /// A transport failure on an accepted session (§5.3): close and report.
    fn fail_conn(&mut self, now: u64, conn: u64, io: &mut dyn EngineIo) {
        let outs = self.table_step(now, SessionEvent::TransportFailed { conn });
        self.apply_session_outs(now, outs, io);
        self.drop_conn(conn);
    }

    fn apply_session_outs(&mut self, now: u64, outs: Vec<SessionOut>, io: &mut dyn EngineIo) {
        for out in outs {
            match out {
                SessionOut::Decrypt(_) | SessionOut::SendMessage2(_) => {} // handled where message 1 is read
                SessionOut::Close(conn) => {
                    if !io.link(LinkCommand::Close { conn }) {
                        io.link_reset();
                    }
                    self.conn_kinds.remove(&conn);
                    if let Some(c) = self.conns.get_mut(&conn) {
                        c.closing = true;
                    }
                }
                SessionOut::Ready { conn, mode, id } => self.session_ready(now, conn, mode, id, io),
                SessionOut::Lost { conn } => {
                    if let Some(c) = self.conns.get(&conn) {
                        let (session, account, mode) = (c.session, c.account.clone(), c.mode);
                        self.drop_conn(conn);
                        if mode == 1 {
                            self.actor_step(now, &account, Event::SessionLost { session }, io);
                        } else {
                            self.tx_step(now, &account, TxEvent::SessionLost { session }, io);
                        }
                    }
                }
            }
        }
        let closing: Vec<u64> = self.conns.iter().filter(|(_, c)| c.closing).map(|(&k, _)| k).collect();
        for conn in closing {
            self.drop_conn(conn);
        }
    }

    fn session_ready(&mut self, now: u64, conn: u64, mode: u8, id: [u8; 16], io: &mut dyn EngineIo) {
        if !self.conn_current(conn) {
            self.close_conn(now, conn, io);
            return;
        }
        let Some(c) = self.conns.get_mut(&conn) else { return };
        c.ready = true;
        c.last_valid_ms = now;
        c.last_ping_ms = now;
        let (session, binding, account) = (c.session, c.channel_binding, c.account.clone());
        let offer = c.offer.take();
        if !io.link(LinkCommand::Ready { conn }) {
            io.link_reset();
        }
        if mode == 1 {
            self.actor_step(now, &account, Event::SessionReady { session, channel_binding: binding }, io);
            // Readiness was PING seq 0: answer it (session maintenance, §5.3).
            let pong = message("PONG", vec![("seq", FieldValue::Uint(0))]);
            let mut shared = self.shared(io);
            if !shared.phone_send(session, &pong) {
                shared.closed.push(session);
            }
            let closed = shared.closed;
            for s in closed {
                self.close_session(now, s, io);
            }
        } else {
            if let Some(inv) = self.invitations.get_mut(&id) {
                inv.used = true;
            }
            let offer = offer.unwrap_or(OfferCheck::Invalid);
            self.tx_step(now, &account, TxEvent::SessionReady { session, channel_binding: binding, offer }, io);
        }
    }

    fn link_data(&mut self, now: u64, conn: u64, message: Vec<u8>, io: &mut dyn EngineIo) {
        let Some(c) = self.conns.get(&conn) else {
            // Not accepted yet: this can only be message 1.
            let outs = self.table_step(now, SessionEvent::Message1Arrived { conn });
            let decrypt = outs.contains(&SessionOut::Decrypt(conn));
            self.apply_session_outs(now, outs, io);
            if decrypt {
                self.message1(now, conn, &message, io);
            }
            return;
        };
        if c.message2_outstanding {
            // Nothing can come before message 2 was even queued.
            self.fail_conn(now, conn, io);
        } else if c.ready {
            self.transport_message(now, conn, &message, io);
        } else {
            self.first_message(now, conn, &message, io);
        }
    }

    /// §5.2 steps 2-4 for an allowed message 1.
    fn message1(&mut self, now: u64, conn: u64, msg: &[u8], io: &mut dyn EngineIo) {
        let mut ephemeral = [0u8; 32];
        if msg.len() >= 32 {
            ephemeral.copy_from_slice(&msg[..32]);
        }
        let mut accepted: Option<Accepted> = None;
        let result = match Responder::new(&self.cfg.host_static_private) {
            Err(_) => Message1::DecryptFailed,
            Ok(mut responder) => match responder.read_message1(msg) {
                Err(_) => Message1::DecryptFailed,
                Ok(m1) => {
                    let checked = wire_v2::decode_message(&m1.payload).ok().filter(|m| m.name == "HELLO").and_then(|m| {
                        let hello = Hello {
                            mode: uint_field(&m, "mode")? as u8,
                            id: bytes_field::<16>(&m, "id")?,
                            sent_at: uint_field(&m, "sent_at")?,
                        };
                        let (enrollment, invitation, account) = self.views(&hello);
                        let unix = io.unix_now_s();
                        match check_message1(now, unix, hello, m1.phone_static, enrollment, invitation) {
                            Ok(Message1Check::Accept { mode, id, psk }) => Some((mode, id, psk, account?)),
                            _ => None,
                        }
                    });
                    match checked {
                        Some((mode, id, psk, account)) => {
                            accepted = Some(Accepted { responder, mode, id, psk: zeroize::Zeroizing::new(psk), phone_static: m1.phone_static, account });
                            Message1::Accepted { mode, id }
                        }
                        None => Message1::Rejected,
                    }
                }
            },
        };
        let outs = self.table_step(now, SessionEvent::Message1Result { conn, ephemeral, result });
        let send2 = outs.contains(&SessionOut::SendMessage2(conn));
        self.apply_session_outs(now, outs, io);
        let Some(Accepted { responder, mode, id, psk, phone_static, account }) = accepted.filter(|_| send2) else {
            return;
        };
        let ack = message(
            "HELLO_ACK",
            vec![("wire_version", FieldValue::Uint(2)), ("host_label", FieldValue::Text(self.cfg.host_label.clone()))],
        );
        let written = wire_v2::encode_message(&ack).ok().and_then(|p| responder.write_message2(&psk, &p).ok());
        let Some((message2, transport)) = written else {
            self.fail_conn(now, conn, io);
            return;
        };
        let Ok(channel_binding) = transport.channel_binding() else {
            self.fail_conn(now, conn, io);
            return;
        };
        let session = self.next_session;
        self.next_session += 1;
        let kind = self.conn_kinds.get(&conn).copied().unwrap_or(1);
        self.sessions.insert(session, conn);
        self.conns.insert(
            conn,
            Conn {
                session,
                kind,
                transport,
                channel_binding,
                mode,
                id,
                account,
                phone_static,
                rate: MessageRate::new(self.cfg.message_rate.0, self.cfg.message_rate.1),
                in_flight: 0,
                message2_outstanding: true,
                ready: false,
                closing: false,
                last_valid_ms: now,
                last_ping_ms: now,
                ping_seq: 1,
                offer: None,
            },
        );
        // The cap first, so the phone's first transport message finds it.
        if !io.link(LinkCommand::Mode { conn, mode }) {
            io.link_reset();
            self.fail_conn(now, conn, io);
        } else if !io.link(LinkCommand::Send { conn, message: message2 }) {
            self.fail_conn(now, conn, io);
        }
    }

    /// What the daemon holds for a HELLO's ID, and the account it belongs to.
    fn views(&self, hello: &Hello) -> (Option<EnrollmentView>, Option<InvitationView>, Option<String>) {
        match hello.mode {
            1 => {
                let Some(account) = self.enrollments.get(&hello.id) else { return (None, None, None) };
                let a = self.accounts.get(account);
                let view = a.and_then(|a| a.record.as_ref().map(|r| (r, a.revoke.revoking))).map(|(r, revoking)| {
                    EnrollmentView { active: r.state == RecordState::Active && !revoking, phone_static: r.phone_static, psk: r.psk }
                });
                (view, None, Some(account.clone()))
            }
            2 => {
                let Some(inv) = self.invitations.get(&hello.id) else { return (None, None, None) };
                let view = InvitationView { expires_ms: inv.expires_ms, used: inv.used, secret: inv.secret };
                (None, Some(view), Some(inv.account.clone()))
            }
            _ => (None, None, None),
        }
    }

    /// The first transport message after message 2 (§5.2 readiness).
    fn first_message(&mut self, now: u64, conn: u64, msg: &[u8], io: &mut dyn EngineIo) {
        let host_id = self.host_id;
        let Some(c) = self.conns.get_mut(&conn) else { return };
        let parsed = c.transport.decrypt(msg).ok().and_then(|p| wire_v2::decode_message(&p).ok());
        let first = match (&parsed, c.mode) {
            (None, _) => FirstMessage::Invalid,
            (Some(m), 1) if m.name == "PING" && uint_field(m, "seq") == Some(0) => FirstMessage::PingSeqZero,
            (Some(m), 2) if m.name == "ENROLL_OFFER" => {
                c.offer = Some(offer_check(m, &host_id, &c.id, &c.channel_binding, c.phone_static));
                FirstMessage::EnrollOffer
            }
            _ => FirstMessage::Other,
        };
        let outs = self.table_step(now, SessionEvent::FirstTransport { conn, message: first });
        self.apply_session_outs(now, outs, io);
    }

    /// A message on a ready session.
    fn transport_message(&mut self, now: u64, conn: u64, msg: &[u8], io: &mut dyn EngineIo) {
        let Some(c) = self.conns.get_mut(&conn) else { return };
        // §2: the 21st message in any second closes the session, before the actor.
        if !c.rate.on_message(now).unwrap_or(false) {
            self.fail_conn(now, conn, io);
            return;
        }
        let Some(m) = c.transport.decrypt(msg).ok().and_then(|p| wire_v2::decode_message(&p).ok()) else {
            self.fail_conn(now, conn, io);
            return;
        };
        c.last_valid_ms = now;
        let (session, account, mode) = (c.session, c.account.clone(), c.mode);
        if !self.conn_current(conn) {
            self.close_conn(now, conn, io);
            return;
        }
        // PING and PONG are session maintenance in every state (§5.3, §7.4).
        if m.name == "PING" {
            let pong = message("PONG", vec![("seq", FieldValue::Uint(uint_field(&m, "seq").unwrap_or(0)))]);
            let ok = self.shared(io).phone_send(session, &pong);
            if !ok {
                self.close_conn(now, conn, io);
                return;
            }
        }
        if m.name == "ERROR" {
            // The phone closes after ERROR; so does the daemon.
            self.fail_conn(now, conn, io);
            return;
        }
        if mode == 1 {
            let event = match m.name.as_str() {
                "PING" | "PONG" | "RECEIVED" => Some(Event::PhoneMessage { session }),
                "DECISION" => decision(&m).map(|decision| Event::Decision { session, decision }),
                _ => None,
            };
            match event {
                Some(e) => self.actor_step(now, &account, e, io),
                None => {
                    // A strictly parsed message the session does not accept:
                    // it still counts for F, then ERROR(BAD_MESSAGE) and close.
                    self.actor_step(now, &account, Event::PhoneMessage { session }, io);
                    let err = phone_out_message(&PhoneOut::Error { code: crate::request_actor::ERROR_BAD_MESSAGE });
                    let _ = self.shared(io).phone_send(session, &err);
                    self.close_conn(now, conn, io);
                }
            }
        } else {
            let event = match m.name.as_str() {
                "PING" | "PONG" => None,
                "ENROLL_CONFIRMED" => Some(TxEvent::EnrollConfirmed { session }),
                "ENROLL_DONE" => match bytes_field::<16>(&m, "enrollment_id") {
                    Some(enrollment_id) => Some(TxEvent::EnrollDone { session, enrollment_id }),
                    None => Some(TxEvent::PhoneOther { session }),
                },
                _ => Some(TxEvent::PhoneOther { session }),
            };
            if let Some(e) = event {
                self.tx_step(now, &account, e, io);
            }
        }
    }

    // ----- timers -----

    fn tick(&mut self, now: u64, io: &mut dyn EngineIo) {
        self.router_step(now, RouterEvent::Tick, io);
        let accounts: Vec<String> = self.accounts.keys().cloned().collect();
        for account in &accounts {
            self.actor_step(now, account, Event::Tick, io);
            self.tx_step(now, account, TxEvent::Tick, io);
        }
        let outs = self.table_step(now, SessionEvent::Tick);
        self.apply_session_outs(now, outs, io);
        // §5.3: PING every 15 s; close after 45 s without a valid message.
        let ready: Vec<u64> = self.conns.iter().filter(|(_, c)| c.ready).map(|(&k, _)| k).collect();
        for conn in ready {
            let Some(c) = self.conns.get_mut(&conn) else { continue };
            if now >= c.last_valid_ms.saturating_add(self.cfg.idle_ms) {
                self.fail_conn(now, conn, io);
            } else if now >= c.last_ping_ms.saturating_add(self.cfg.ping_ms) {
                c.last_ping_ms = now;
                let seq = c.ping_seq;
                c.ping_seq += 1;
                let session = c.session;
                let ping = message("PING", vec![("seq", FieldValue::Uint(seq))]);
                if !self.shared(io).phone_send(session, &ping) {
                    self.close_conn(now, conn, io);
                }
            }
        }
        // Expired invitations no longer make WANT true (the transaction ends them).
    }

    /// §9.1 WANT: an active enrollment without a fresh ready session, or an
    /// open invitation.
    fn update_want(&mut self, now: u64, io: &mut dyn EngineIo) {
        let enrollment = self.accounts.values().any(|a| {
            a.record.is_some() && !a.revoke.revoking && a.actor.as_ref().is_some_and(|x| !x.has_fresh_session(now))
        });
        let invitation = self.invitations.values().any(|i| !i.used && now < i.expires_ms);
        let want = enrollment || invitation;
        if self.want != Some(want) && io.link(LinkCommand::Want(want)) {
            self.want = Some(want);
        }
    }

    // ----- admin (§7.2, §7.3, §8) -----

    fn admin_reply(&mut self, io: &mut dyn EngineIo, out: AdminOut) {
        let mut shared = self.shared(io);
        shared.admin_send(out);
        shared.admin_close();
    }

    fn admin_frame(&mut self, now: u64, admin: u64, mut frame: AdminFrame, io: &mut dyn EngineIo) {
        let Some(a) = self.admin.as_mut().filter(|a| a.id == admin) else { return };
        let verdict = a.seq.ctl(frame.frame_type).unwrap_or(SeqVerdict::AdminError);
        match verdict {
            SeqVerdict::Closed => {}
            SeqVerdict::AdminError => self.admin_invalid(now, admin, io),
            SeqVerdict::Accept => match frame.frame_type {
                AdminType::EnrollStart => {
                    let account = frame.account.take().unwrap_or_default();
                    if validate_identity(account.as_bytes(), 1, 256).is_err() {
                        return self.admin_reply(io, AdminOut::Failed(crate::admin::failed::ACCOUNT_INVALID_OR_ROOT));
                    }
                    if io.submit_lookup(LookupFor::Admin(admin), &account) {
                        a.op = AdminOp::AwaitLookup(account);
                    } else {
                        self.admin_reply(io, AdminOut::Failed(tx_failed::STORAGE));
                    }
                }
                AdminType::EnrollCode => {
                    if let AdminOp::Enroll(account) = &a.op {
                        let account = account.clone();
                        let code = frame.code.take().unwrap_or_default();
                        self.tx_step(now, &account, TxEvent::Code { code }, io);
                    }
                }
                AdminType::Cancel => match &a.op {
                    AdminOp::Enroll(account) => {
                        let account = account.clone();
                        self.tx_step(now, &account, TxEvent::Cancel, io);
                    }
                    _ => self.admin_reply(io, AdminOut::Done(tx_done::CANCELLED)),
                },
                AdminType::Revoke => {
                    let account = frame.account.take().unwrap_or_default();
                    a.op = AdminOp::Finished;
                    self.admin_revoke(now, &account, io);
                }
                AdminType::Status => {
                    let account = frame.account.take().unwrap_or_default();
                    a.op = AdminOp::Finished;
                    let entry = self.accounts.get(&account);
                    let outcome = if entry.is_some_and(|x| x.record.is_some()) {
                        3
                    } else if entry.is_some_and(|x| x.tx.is_some()) {
                        5
                    } else if io.read_record(&account).is_some_and(|r| r.state == RecordState::Active) {
                        3
                    } else {
                        tx_done::NO_ENROLLMENT
                    };
                    self.admin_reply(io, AdminOut::Done(outcome));
                }
                _ => self.admin_invalid(now, admin, io),
            },
        }
    }

    /// `FAILED(8)`; an open transaction ends with `ENROLL_REJECT(2)` (§7.2).
    fn admin_invalid(&mut self, now: u64, admin: u64, io: &mut dyn EngineIo) {
        let Some(a) = self.admin.as_mut().filter(|a| a.id == admin) else { return };
        match &a.op {
            AdminOp::Enroll(account) => {
                let account = account.clone();
                self.tx_step(now, &account, TxEvent::AdminError, io);
                // The transaction may already have ended (then nothing answered).
                if self.admin.as_ref().is_some_and(|a| a.id == admin) {
                    self.admin_reply(io, AdminOut::Failed(tx_failed::INVALID_ADMIN));
                }
            }
            _ => self.admin_reply(io, AdminOut::Failed(tx_failed::INVALID_ADMIN)),
        }
    }

    fn admin_eof(&mut self, now: u64, admin: u64, io: &mut dyn EngineIo) {
        let Some(a) = self.admin.as_ref().filter(|a| a.id == admin) else { return };
        if let AdminOp::Enroll(account) = &a.op {
            let account = account.clone();
            self.tx_step(now, &account, TxEvent::AdminEof, io);
        }
        if self.admin.as_ref().is_some_and(|a| a.id == admin) {
            self.admin = None;
            io.admin_close(admin);
        }
    }

    /// §7.3 steps 1-2 once the account lookup returned.
    fn admin_lookup_done(&mut self, now: u64, admin: u64, result: Lookup, io: &mut dyn EngineIo) {
        let account = match self.admin.as_ref().filter(|a| a.id == admin).map(|a| &a.op) {
            Some(AdminOp::AwaitLookup(account)) => account.clone(),
            _ => return, // ctl went away or cancelled meanwhile
        };
        let entry = self.accounts.get(&account);
        let state = AccountState {
            active_record: entry.is_some_and(|x| x.record.is_some())
                || io.read_record(&account).is_some_and(|r| r.state == RecordState::Active),
            transaction_open: entry.is_some_and(|x| x.tx.is_some()),
            revoking: entry.is_some_and(|x| x.revoke.revoking),
        };
        let uid = match check_enroll_start(&account, result, state) {
            Ok(StartCheck::Proceed { uid }) => uid,
            Ok(StartCheck::Failed(code)) => return self.admin_reply(io, AdminOut::Failed(code)),
            Err(_) => return self.admin_reply(io, AdminOut::Failed(tx_failed::STORAGE)),
        };
        // A pending record left by an earlier End whose delete failed is
        // deleted first (§7.4 End); an active one was refused above.
        let leftover = if io.read_record(&account).is_some_and(|r| r.state != RecordState::Active) {
            let mut shared = self.shared(io);
            clear_leftover_pending(&account, &mut shared).unwrap_or(Some(tx_failed::STORAGE))
        } else {
            None
        };
        if let Some(code) = leftover {
            return self.admin_reply(io, AdminOut::Failed(code));
        }
        let mut invitation_id = [0u8; 16];
        let mut secret = [0u8; 32];
        io.random(&mut invitation_id);
        io.random(&mut secret);
        let unix = io.unix_now_s();
        let lifetime_s = self.cfg.tx.invitation_ms / 1000;
        let qr = wire_v2::qr_encode(&QrInvitation {
            host_static_pub: self.cfg.host_static_public,
            invitation_id,
            invitation_secret: secret,
            host_label: self.cfg.host_label.clone(),
            account: account.clone(),
            expires_at: unix + lifetime_s,
        });
        let Ok(mut qr) = qr else { return self.admin_reply(io, AdminOut::Failed(tx_failed::STORAGE)) };
        let Ok(tx) = Transaction::new(self.cfg.tx.clone(), now, &account, uid, &self.cfg.host_label, unix) else {
            qr.zeroize();
            return self.admin_reply(io, AdminOut::Failed(tx_failed::STORAGE));
        };
        let entry = self.accounts.entry(account.clone()).or_default();
        entry.tx = Some(tx);
        entry.tx_invitation = Some(invitation_id);
        self.invitations.insert(
            invitation_id,
            Invitation {
                account: account.clone(),
                secret,
                expires_ms: now.saturating_add(self.cfg.tx.invitation_ms),
                used: false,
            },
        );
        secret.zeroize();
        if let Some(a) = self.admin.as_mut() {
            a.op = AdminOp::Enroll(account);
            let frame = AdminFrame {
                frame_type: AdminType::Invitation,
                account: None,
                code: None,
                qr: Some(qr),
                expires_in_s: Some(lifetime_s),
                device_label: None,
                value: None,
            };
            let _ = a.seq.daemon(AdminType::Invitation);
            if let Ok(mut bytes) = crate::admin::encode_admin_frame(&frame) {
                io.admin_write(a.id, &bytes);
                bytes.zeroize();
            }
        } else {
            qr.zeroize();
        }
    }

    /// §8: the revocation, then the in-memory effects it asked for.
    fn admin_revoke(&mut self, now: u64, account: &str, io: &mut dyn EngineIo) {
        let on_disk = io.read_record(account);
        let entry = self.accounts.entry(account.to_string()).or_default();
        let in_memory = entry.record.clone();
        let transaction_open = entry.tx.is_some();
        let mut progress = entry.revoke;
        let (out, marked, removed) = {
            let mut shared = shared!(self, io);
            let out = revoke(account, in_memory.as_ref(), on_disk.as_ref(), transaction_open, &mut progress, &mut shared)
                .unwrap_or(AdminOut::Failed(tx_failed::STORAGE));
            (out, shared.mark_revoking, !shared.remove_handle.is_empty())
        };
        if let Some(entry) = self.accounts.get_mut(account) {
            entry.revoke = progress;
        }
        if marked {
            // Row 5 from now on; fail the current request; close the session.
            self.actor_step(now, account, Event::Revoke, io);
        }
        if marked || removed {
            // Every session of the enrollment, ready or not.
            self.close_sessions(now, account, 1, None, io);
        }
        if removed {
            if let Some(entry) = self.accounts.remove(account) {
                if let Some(r) = entry.record {
                    self.enrollments.remove(&r.enrollment_id);
                }
            }
        } else if self.accounts.get(account).is_some_and(|a| a.record.is_none() && a.tx.is_none() && !a.revoke.revoking) {
            self.accounts.remove(account);
        }
        self.admin_reply(io, out);
    }
}

/// §6.3 checks of an `ENROLL_OFFER` for the §7.4 table.
fn offer_check(m: &Message, host_id: &[u8; 32], invitation_id: &[u8; 16], binding: &[u8; 32], phone_static: [u8; 32]) -> OfferCheck {
    let approval_pub = match m.fields.get("approval_pub") {
        Some(FieldValue::Bytes(b)) => b.clone(),
        _ => return OfferCheck::Invalid,
    };
    let Some(pop_sig) = bytes_field::<64>(m, "pop_sig") else { return OfferCheck::Invalid };
    let device_label = text_field(m, "device_label").unwrap_or_default();
    if wire_v2::validate_approval_pub(&approval_pub).is_err() {
        return OfferCheck::Invalid;
    }
    let Ok(input) = wire_v2::pop_input(host_id, invitation_id, binding, &approval_pub) else {
        return OfferCheck::Invalid;
    };
    if !matches!(wire_v2::verify_signature(&approval_pub, &input, &pop_sig), Ok(true)) {
        return OfferCheck::Invalid;
    }
    OfferCheck::Valid(Offer { phone_static, approval_pub, device_label })
}
