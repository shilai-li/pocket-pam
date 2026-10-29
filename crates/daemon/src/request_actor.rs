//! The per-enrollment request actor (docs/protocol_v2.md §4.1-§4.6), without I/O.
//! Tested by `tests/request_actor.rs` (§15 T3-T7, T10).
//!
//! The actor is a deterministic state machine. Each call to `step` is one
//! serialized actor step: it takes the current `CLOCK_BOOTTIME` time in
//! milliseconds and one event, checks every deadline against that time first
//! (§4.1, "Timers check absolute deadlines whenever events are processed"),
//! and performs all of that step's writes through [`ActorIo`]. The IPC task,
//! router, Noise session, and timers live outside and only deliver events, in
//! the order they occurred on each stream. Router rows 1-4 of §4.2 also live
//! outside: a `Begin` event has passed them. Everything §6.4 decides is done
//! here, from the actor's own state (§6.3): session binding, `D`, the keys for
//! the decision kind, and the approval signature, which the actor checks
//! through its [`ApprovalVerifier`] over fields it rebuilds itself (the
//! enrollment record, its pending request, and the carrying session's
//! channel binding), never from phone-supplied values.
//!
//! The session task, not the actor, sends `PING`, answers `PONG`, and closes
//! an idle session after 45 s (§5.3); it then reports `SessionLost`. The actor
//! closes a session only on revocation, `ERROR`, a full send queue, or a
//! session becoming ready while revoking.

use std::collections::VecDeque;
use std::fmt;

use crate::ipc_v3::{self, Direction, FrameType, HEADER_LEN};

/// Rate limit (§2): dispatches per account in each sliding window. A dispatch
/// counts while the clock is before its time plus the window. Raised from 5 and
/// 20 in revision 41 (ADR 0016).
const RATE_LIMITS: [(u64, usize); 2] = [(60_000, 20), (3_600_000, 200)];
/// Tombstones per enrollment (§2), oldest evicted. The rate limit allows at
/// most 200 dispatches in any 600 s (20 a minute for 10 minutes, and 200 an
/// hour), so the cap never evicts a tombstone younger than the required 600 s.
const TOMBSTONE_CAP: usize = 256;

/// Identifies one `auth.sock` connection (one attempt, §3.1).
pub type AttemptId = u64;
/// Identifies one Noise session.
pub type SessionId = u64;
pub type RequestId = [u8; 16];

/// `RESULT` statuses (§3.5).
pub mod status {
    pub const APPROVED: u8 = 0x00;
    pub const DENIED: u8 = 0x01;
    pub const NOT_DISPATCHED: u8 = 0x02;
    pub const NO_ENROLLMENT: u8 = 0x03;
    pub const INTERNAL_ERROR: u8 = 0x04;
    pub const FAILED_AFTER_DISPATCH: u8 = 0x05;
    pub const USER_CHOSE_PASSWORD: u8 = 0x06;
}

/// `CLOSE` outcomes (§6.2).
pub mod outcome {
    pub const APPROVED_USED: u8 = 1;
    pub const APPROVED_NOT_USED: u8 = 2;
    pub const DENIED: u8 = 3;
    pub const PASSWORD_CHOSEN: u8 = 4;
    pub const EXPIRED: u8 = 5;
    pub const CANCELLED_BY_HOST: u8 = 6;
    pub const REJECTED: u8 = 7;
}

/// Wire error codes (§10).
pub const ERROR_BAD_MESSAGE: u8 = 1;

/// Timing and identity for one enrollment (§2). All times in milliseconds.
#[derive(Debug, Clone)]
pub struct ActorConfig {
    /// The UID recorded in the enrollment (§4.2 row 5).
    pub enrolled_uid: u32,
    /// From the enrollment record (§6.3).
    pub enrollment_id: [u8; 16],
    pub account: String,
    pub approval_pub: Vec<u8>,
    /// SHA-256 of the host static public key (§6.3).
    pub host_id: [u8; 32],
    /// Phone decision deadline `D`, from dispatch.
    pub decision_ms: u64,
    /// Commit window `C`, from the `PREPARED` write.
    pub commit_ms: u64,
    /// Password and deny window `W`.
    pub window_ms: u64,
    /// Session freshness `F`.
    pub freshness_ms: u64,
}

impl Default for ActorConfig {
    fn default() -> Self {
        ActorConfig {
            enrolled_uid: 1000,
            enrollment_id: [0xe1; 16],
            account: "alice".to_string(),
            approval_pub: vec![0x04; 91],
            host_id: [0x4a; 32],
            decision_ms: 30_000,
            commit_ms: 5_000,
            window_ms: 60_000,
            freshness_ms: 20_000,
        }
    }
}

/// A shim frame or EOF after `BEGIN`, in stream order (§3.1, §4.3, §4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShimEvent {
    Commit,
    Abort,
    /// `read()` returned 0 after every earlier byte was parsed (§3.1).
    Eof,
    /// A second `BEGIN`, a daemon-to-shim type, or a malformed frame.
    Other,
}

/// `DECISION` key 2 (§6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionKind {
    Approve,
    Deny,
    /// Decision 5 (ADR 0013): a Deny that starts no deny window.
    DenyWithoutWindow,
    UsePassword,
    /// Decision 6 (ADR 0015): "Use password" that starts no password window.
    UsePasswordWithoutWindow,
    CannotApprove,
}

/// A strictly parsed `DECISION` (§6.1-§6.2: canonical CBOR, 144 bytes, known
/// keys), not yet validated against any request (§6.4 happens in the actor).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PhoneDecision {
    pub request_id: RequestId,
    pub kind: DecisionKind,
    /// Key 3, present only for approve if the keys match the kind.
    pub sig: Option<[u8; 64]>,
    /// Key 4, present only for cannot_approve if the keys match the kind.
    /// When present it is 1-3: the strict parser rejects any other value as
    /// `BAD_MESSAGE` (§6.1-§6.2, tested under T11), like an unknown kind.
    pub reason: Option<u64>,
}

impl fmt::Debug for PhoneDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PhoneDecision")
            .field("request_id", &"<redacted>")
            .field("kind", &self.kind)
            .field("sig", &self.sig.as_ref().map(|_| "<redacted>"))
            .field("reason", &self.reason)
            .finish()
    }
}

/// The §6.3 `approval_input` fields, rebuilt by the actor from its own state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalFields {
    pub host_id: [u8; 32],
    pub enrollment_id: [u8; 16],
    pub channel_binding: [u8; 32],
    pub request_id: RequestId,
    pub nonce: [u8; 32],
    pub account: String,
    pub service: String,
    pub deadline_s: u64,
    pub issued_at: u64,
}

/// Checks an approval signature (§6.3: ECDSA P-256 over SHA-256 of
/// `approval_input`, raw `r || s`, rejected if s > n/2). The product verifier
/// uses `auth_core::wire_v2`; tests inject a fake.
pub trait ApprovalVerifier: Send {
    fn verify(&self, approval_pub: &[u8], fields: &ApprovalFields, sig: &[u8; 64]) -> bool;
}

/// The product verifier: `auth_core::wire_v2::verify_approval` over the
/// actor's own fields. Any error (a malformed stored key) counts as a failed
/// verification, so it can never approve.
pub struct EcdsaApprovalVerifier;

impl ApprovalVerifier for EcdsaApprovalVerifier {
    fn verify(&self, approval_pub: &[u8], fields: &ApprovalFields, sig: &[u8; 64]) -> bool {
        let input = auth_core::wire_v2::ApprovalInput {
            host_id: fields.host_id,
            enrollment_id: fields.enrollment_id,
            channel_binding: fields.channel_binding,
            request_id: fields.request_id,
            nonce: fields.nonce,
            account: &fields.account,
            service: &fields.service,
            deadline_s: fields.deadline_s,
            issued_at: fields.issued_at,
        };
        matches!(auth_core::wire_v2::verify_approval(approval_pub, &input, sig), Ok(true))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A complete, valid `BEGIN` that passed router rows 1-4. `uid` is the
    /// router's lookup of the account; `e_deadline_ms` is when `E` expires;
    /// `issued_at` is the Unix time for `REQUEST` key 6 (display only).
    Begin { attempt: AttemptId, uid: u32, service: String, e_deadline_ms: u64, issued_at: u64 },
    Shim { attempt: AttemptId, event: ShimEvent },
    /// A `mode = 1` session became ready (a ready session replaces the old
    /// one, §5.3) with its §5.2 channel binding.
    SessionReady { session: SessionId, channel_binding: [u8; 32] },
    /// Any valid phone message other than a `DECISION` (`RECEIVED`, `PONG`,
    /// ...). It and every `Decision` from the current session refresh `F`
    /// (§2, revision 15), as does `SessionReady`.
    PhoneMessage { session: SessionId },
    Decision { session: SessionId, decision: PhoneDecision },
    SessionLost { session: SessionId },
    /// Admin `REVOKE`: the in-memory step of §8 (mark revoking, fail the
    /// current request, close the session).
    Revoke,
    /// A timer fired; the actor re-checks its deadlines.
    Tick,
}

/// A frame the actor writes to one attempt's IPC connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpcOut {
    Notice,
    Prepared,
    Result { status: u8, reason: u8 },
}

/// A message the actor enqueues on a session.
#[derive(Clone, PartialEq, Eq)]
pub enum PhoneOut {
    Request {
        request_id: RequestId,
        nonce: [u8; 32],
        account: String,
        service: String,
        deadline_s: u64,
        issued_at: u64,
    },
    Close { request_id: RequestId, outcome: u8 },
    Error { code: u8 },
}

impl fmt::Debug for PhoneOut {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PhoneOut::Request { account, service, deadline_s, issued_at, .. } => f
                .debug_struct("Request")
                .field("request_id", &"<redacted>")
                .field("nonce", &"<redacted>")
                .field("account", account)
                .field("service", service)
                .field("deadline_s", deadline_s)
                .field("issued_at", issued_at)
                .finish(),
            PhoneOut::Close { outcome, .. } => {
                f.debug_struct("Close").field("request_id", &"<redacted>").field("outcome", outcome).finish()
            }
            PhoneOut::Error { code } => f.debug_struct("Error").field("code", code).finish(),
        }
    }
}

/// The actor's only effects. Implementations never block (I10).
pub trait ActorIo {
    /// Writes one frame in full; false if the write was partial, would block,
    /// or failed (§4.2: the daemon then closes that connection).
    fn ipc_write(&mut self, attempt: AttemptId, frame: IpcOut) -> bool;
    fn ipc_close(&mut self, attempt: AttemptId);
    /// Enqueues on the session's bounded send queue; false if it is full
    /// (the actor then drops the session, I10).
    fn phone_send(&mut self, session: SessionId, msg: PhoneOut) -> bool;
    fn phone_close(&mut self, session: SessionId);
    /// Fills `out` from the CSPRNG (request IDs and nonces, §6.2). For each
    /// dispatch the actor draws the request ID's 16 bytes and then the
    /// nonce's 32 bytes, in that order, in one or more calls.
    fn random(&mut self, out: &mut [u8]);
    /// §8: called when the phone reports `cannot_approve` reason 1 (key stale
    /// or invalidated) so the daemon logs "needs re-pairing" and nothing more.
    fn log_needs_repairing(&mut self, _account: &str, _enrollment_id: &[u8; 16]) {}
}

/// The password and deny windows (I8), as end times in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Windows {
    pub password_until: Option<u64>,
    pub deny_until: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActorError {
    /// Reserved: no step currently fails; every error is a protocol outcome.
    Internal,
}

/// The enrollment's current ready session (§5.3).
#[derive(Debug, Clone)]
struct Session {
    id: SessionId,
    channel_binding: [u8; 32],
    /// When the last valid message (or readiness) was processed, for `F`.
    last_valid_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Dispatched,
    /// Verified approval, `PREPARED` written; `COMMIT` must arrive before this.
    Candidate { commit_deadline_ms: u64 },
}

/// The one `DISPATCHED` or `CANDIDATE` request (I7).
#[derive(Debug, Clone)]
struct Current {
    attempt: AttemptId,
    request_id: RequestId,
    nonce: [u8; 32],
    service: String,
    issued_at: u64,
    deadline_s: u64,
    /// The session that carried `REQUEST` and its binding (I5).
    session: SessionId,
    channel_binding: [u8; 32],
    decision_deadline_ms: u64,
    phase: Phase,
}

/// How a request ends: the `RESULT` written (none for EOF, `ABORT`, or a
/// failed `PREPARED` write), the `CLOSE` outcome sent on the carrying session
/// if it is still current, the tombstone outcome, and the window it starts.
struct End {
    result: Option<(u8, u8)>,
    close: Option<u8>,
    tombstone: u8,
    window: Window,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Window {
    None,
    Password,
    Deny,
}

impl End {
    fn new(result: Option<(u8, u8)>, close: u8, window: Window) -> End {
        End { result, close: Some(close), tombstone: close, window }
    }
}

/// One enrollment's actor (§4.1).
pub struct RequestActor {
    config: ActorConfig,
    verifier: Box<dyn ApprovalVerifier>,
    session: Option<Session>,
    /// Admin `REVOKE` was processed (§8): every later `BEGIN` is row 5.
    revoking: bool,
    current: Option<Current>,
    /// Dispatch times still inside the longest rate window.
    dispatches: VecDeque<u64>,
    /// Request ID and recorded `CLOSE` outcome, oldest first (I6).
    tombstones: VecDeque<(RequestId, u8)>,
    password_until: Option<u64>,
    deny_until: Option<u64>,
}

impl RequestActor {
    pub fn new(config: ActorConfig, verifier: Box<dyn ApprovalVerifier>) -> Self {
        RequestActor {
            config,
            verifier,
            session: None,
            revoking: false,
            current: None,
            dispatches: VecDeque::new(),
            tombstones: VecDeque::new(),
            password_until: None,
            deny_until: None,
        }
    }

    pub fn verifier(&self) -> &dyn ApprovalVerifier {
        self.verifier.as_ref()
    }

    pub fn config(&self) -> &ActorConfig {
        &self.config
    }

    /// Processes one event at `now_ms` as one actor step. Deadlines are
    /// checked first, so any event processed at or after `D` or `C` takes the
    /// deadline row (§4.3, §4.4).
    pub fn step(&mut self, now_ms: u64, event: Event, io: &mut dyn ActorIo) -> Result<(), ActorError> {
        let expired = self.check_deadlines(now_ms, io);
        match event {
            Event::Begin { attempt, uid, service, e_deadline_ms, issued_at } => {
                self.begin(now_ms, attempt, uid, service, e_deadline_ms, issued_at, io)
            }
            Event::Shim { attempt, event } => self.shim(now_ms, attempt, event, io),
            Event::SessionReady { session, channel_binding } => {
                if self.revoking {
                    io.phone_close(session);
                    return Ok(());
                }
                // A ready session replaces the old one (§5.3); the session
                // task closes the old one. A DISPATCHED request loses its
                // carrying session; a CANDIDATE one does not need it.
                self.session = Some(Session { id: session, channel_binding, last_valid_ms: now_ms });
                self.fail_if_dispatched_lost(now_ms, io);
            }
            Event::PhoneMessage { session } => {
                self.refresh(session, now_ms);
            }
            Event::Decision { session, decision } => {
                // A decision for the request its own deadline just ended took
                // that deadline row; it gets no second reply.
                if self.refresh(session, now_ms) && expired != Some(decision.request_id) {
                    self.decision(now_ms, session, decision, io);
                }
            }
            Event::SessionLost { session } => {
                if self.session.as_ref().is_some_and(|s| s.id == session) {
                    self.session = None;
                    self.fail_if_dispatched_lost(now_ms, io);
                }
            }
            Event::Revoke => {
                self.revoking = true;
                if let Some(cur) = &self.current {
                    let close = match cur.phase {
                        Phase::Dispatched => outcome::CANCELLED_BY_HOST,
                        Phase::Candidate { .. } => outcome::APPROVED_NOT_USED,
                    };
                    let end = End::new(Some((status::FAILED_AFTER_DISPATCH, 6)), close, Window::None);
                    self.finish(now_ms, end, io);
                }
                self.drop_session(now_ms, io);
            }
            Event::Tick => {}
        }
        Ok(())
    }

    /// The earliest pending request deadline (`D` while `DISPATCHED`, `C`
    /// while `CANDIDATE`), for the timer that delivers `Tick`. The windows
    /// need no timer: they are checked when a `BEGIN` is processed.
    pub fn next_deadline_ms(&self) -> Result<Option<u64>, ActorError> {
        Ok(self.current.as_ref().map(|c| match c.phase {
            Phase::Dispatched => c.decision_deadline_ms,
            Phase::Candidate { commit_deadline_ms } => commit_deadline_ms,
        }))
    }

    /// The windows active at `now_ms` (I8): when each ends, if active.
    pub fn windows(&self, now_ms: u64) -> Result<Windows, ActorError> {
        let active = |until: Option<u64>| until.filter(|&u| now_ms < u);
        Ok(Windows { password_until: active(self.password_until), deny_until: active(self.deny_until) })
    }

    /// Whether a ready session exists and is fresh at `now_ms` (row 6); the
    /// daemon's `WANT` (§9.1) is set while an active enrollment has none.
    pub fn has_fresh_session(&self, now_ms: u64) -> bool {
        self.fresh(now_ms)
    }

    /// The recorded `CLOSE` outcome of a dispatched request (I6), if any.
    pub fn tombstone(&self, request_id: &RequestId) -> Result<Option<u8>, ActorError> {
        Ok(self.tombstones.iter().find(|(id, _)| id == request_id).map(|&(_, o)| o))
    }

    /// Applies `D` or `C` if reached; returns the request it ended.
    fn check_deadlines(&mut self, now: u64, io: &mut dyn ActorIo) -> Option<RequestId> {
        let cur = self.current.as_ref()?;
        let request_id = cur.request_id;
        let end = match cur.phase {
            Phase::Dispatched if now >= cur.decision_deadline_ms => {
                End::new(Some((status::FAILED_AFTER_DISPATCH, 1)), outcome::EXPIRED, Window::Password)
            }
            Phase::Candidate { commit_deadline_ms } if now >= commit_deadline_ms => {
                End::new(Some((status::FAILED_AFTER_DISPATCH, 4)), outcome::APPROVED_NOT_USED, Window::None)
            }
            _ => return None,
        };
        self.finish(now, end, io);
        Some(request_id)
    }

    /// Refreshes `F` for a message from the current session; false (ignore
    /// the event) for any other session (§4.5).
    fn refresh(&mut self, session: SessionId, now: u64) -> bool {
        match &mut self.session {
            Some(s) if s.id == session => {
                s.last_valid_ms = now;
                true
            }
            _ => false,
        }
    }

    fn fresh(&self, now: u64) -> bool {
        self.session.as_ref().is_some_and(|s| now.saturating_sub(s.last_valid_ms) <= self.config.freshness_ms)
    }

    fn rate_limited(&mut self, now: u64) -> bool {
        let longest = RATE_LIMITS.iter().map(|&(w, _)| w).max().unwrap_or(0);
        while self.dispatches.front().is_some_and(|&t| now >= t.saturating_add(longest)) {
            self.dispatches.pop_front();
        }
        RATE_LIMITS
            .iter()
            .any(|&(w, max)| self.dispatches.iter().filter(|&&t| now < t.saturating_add(w)).count() >= max)
    }

    fn answer(io: &mut dyn ActorIo, attempt: AttemptId, status: u8, reason: u8) {
        io.ipc_write(attempt, IpcOut::Result { status, reason });
        io.ipc_close(attempt);
    }

    /// §4.2 rows 5-11, after `E` (revision 16: `E` takes precedence).
    #[allow(clippy::too_many_arguments)]
    fn begin(
        &mut self,
        now: u64,
        attempt: AttemptId,
        uid: u32,
        service: String,
        e_deadline_ms: u64,
        issued_at: u64,
        io: &mut dyn ActorIo,
    ) {
        let active = |until: Option<u64>| until.is_some_and(|u| now < u);
        let refusal = if now >= e_deadline_ms {
            Some((status::NOT_DISPATCHED, 5))
        } else if self.revoking {
            Some((status::NO_ENROLLMENT, 1))
        } else if uid != self.config.enrolled_uid {
            Some((status::NO_ENROLLMENT, 4))
        } else if !self.fresh(now) {
            Some((status::NOT_DISPATCHED, 1))
        } else if active(self.deny_until) {
            Some((status::DENIED, 2))
        } else if active(self.password_until) {
            Some((status::NOT_DISPATCHED, 4))
        } else if self.rate_limited(now) {
            Some((status::NOT_DISPATCHED, 3))
        } else if self.current.is_some() {
            Some((status::NOT_DISPATCHED, 2))
        } else {
            None
        };
        if let Some((status, reason)) = refusal {
            Self::answer(io, attempt, status, reason);
            return;
        }

        // Row 11: request ID, then nonce, from the CSPRNG; NOTICE in full
        // before REQUEST is enqueued (I1).
        let mut request_id = [0u8; 16];
        let mut nonce = [0u8; 32];
        io.random(&mut request_id);
        io.random(&mut nonce);
        if !io.ipc_write(attempt, IpcOut::Notice) {
            io.ipc_close(attempt); // ABORTED: nothing sent, no count, no window
            return;
        }
        self.dispatches.push_back(now);
        let session = self.session.clone().expect("a fresh session exists");
        let deadline_s = self.config.decision_ms / 1000;
        self.current = Some(Current {
            attempt,
            request_id,
            nonce,
            service: service.clone(),
            issued_at,
            deadline_s,
            session: session.id,
            channel_binding: session.channel_binding,
            decision_deadline_ms: now.saturating_add(self.config.decision_ms),
            phase: Phase::Dispatched,
        });
        let request = PhoneOut::Request {
            request_id,
            nonce,
            account: self.config.account.clone(),
            service,
            deadline_s,
            issued_at,
        };
        if !io.phone_send(session.id, request) {
            // A full queue drops the session (I10); the request, already
            // dispatched, ends as session lost.
            self.drop_session(now, io);
        }
    }

    fn shim(&mut self, now: u64, attempt: AttemptId, event: ShimEvent, io: &mut dyn ActorIo) {
        let Some(cur) = self.current.as_ref().filter(|c| c.attempt == attempt) else {
            return; // an attempt already answered and closed
        };
        let end = match (cur.phase, event) {
            (Phase::Dispatched, ShimEvent::Eof | ShimEvent::Abort) => {
                End::new(None, outcome::CANCELLED_BY_HOST, Window::None)
            }
            (Phase::Dispatched, ShimEvent::Commit | ShimEvent::Other) => {
                End::new(Some((status::INTERNAL_ERROR, 0)), outcome::CANCELLED_BY_HOST, Window::None)
            }
            // I3: consumed here, in the same step as RESULT(APPROVED).
            (Phase::Candidate { .. }, ShimEvent::Commit) => {
                End::new(Some((status::APPROVED, 0)), outcome::APPROVED_USED, Window::None)
            }
            // I4: EOF or ABORT before COMMIT discards the approval.
            (Phase::Candidate { .. }, ShimEvent::Eof | ShimEvent::Abort) => {
                End::new(None, outcome::APPROVED_NOT_USED, Window::None)
            }
            (Phase::Candidate { .. }, ShimEvent::Other) => {
                End::new(Some((status::INTERNAL_ERROR, 0)), outcome::APPROVED_NOT_USED, Window::None)
            }
        };
        self.finish(now, end, io);
    }

    /// A `DECISION` from the current session, which has already refreshed `F`.
    fn decision(&mut self, now: u64, session: SessionId, d: PhoneDecision, io: &mut dyn ActorIo) {
        let is_current = self.current.as_ref().is_some_and(|c| c.request_id == d.request_id);
        if !is_current {
            if let Some(recorded) = self.tombstone(&d.request_id).unwrap_or(None) {
                // §4.5: answered with the recorded outcome; nothing else changes.
                if !io.phone_send(session, PhoneOut::Close { request_id: d.request_id, outcome: recorded }) {
                    self.drop_session(now, io);
                }
            } else {
                // §4.5: a protocol violation.
                io.phone_send(session, PhoneOut::Error { code: ERROR_BAD_MESSAGE });
                self.drop_session(now, io);
            }
            return;
        }
        let cur = self.current.as_ref().expect("current request");
        if cur.phase != Phase::Dispatched || cur.session != session {
            return; // CANDIDATE ignores decisions (§4.4); I5 binds to the carrying session
        }
        let keys_ok = match d.kind {
            DecisionKind::Approve => d.sig.is_some() && d.reason.is_none(),
            DecisionKind::Deny
            | DecisionKind::DenyWithoutWindow
            | DecisionKind::UsePassword
            | DecisionKind::UsePasswordWithoutWindow => d.sig.is_none() && d.reason.is_none(),
            DecisionKind::CannotApprove => d.sig.is_none() && d.reason.is_some(),
        };
        let end = match d.kind {
            _ if !keys_ok => {
                End::new(Some((status::FAILED_AFTER_DISPATCH, 5)), outcome::REJECTED, Window::None)
            }
            DecisionKind::Approve => {
                let sig = d.sig.expect("checked above");
                if !self.verifier.verify(&self.config.approval_pub, &self.approval_fields(cur), &sig) {
                    End::new(Some((status::FAILED_AFTER_DISPATCH, 5)), outcome::REJECTED, Window::None)
                } else if io.ipc_write(cur.attempt, IpcOut::Prepared) {
                    let commit_deadline_ms = now.saturating_add(self.config.commit_ms);
                    if let Some(c) = &mut self.current {
                        c.phase = Phase::Candidate { commit_deadline_ms };
                    }
                    return;
                } else {
                    // The shim cannot receive PREPARED: the approval is discarded.
                    End::new(None, outcome::APPROVED_NOT_USED, Window::None)
                }
            }
            DecisionKind::Deny => End::new(Some((status::DENIED, 1)), outcome::DENIED, Window::Deny),
            DecisionKind::DenyWithoutWindow => End::new(Some((status::DENIED, 1)), outcome::DENIED, Window::None),
            DecisionKind::UsePassword => {
                End::new(Some((status::USER_CHOSE_PASSWORD, 0)), outcome::PASSWORD_CHOSEN, Window::Password)
            }
            DecisionKind::UsePasswordWithoutWindow => {
                End::new(Some((status::USER_CHOSE_PASSWORD, 0)), outcome::PASSWORD_CHOSEN, Window::None)
            }
            DecisionKind::CannotApprove => {
                if d.reason == Some(1) {
                    io.log_needs_repairing(&self.config.account, &self.config.enrollment_id);
                }
                End::new(Some((status::FAILED_AFTER_DISPATCH, 3)), outcome::CANCELLED_BY_HOST, Window::Password)
            }
        };
        self.finish(now, end, io);
    }

    /// The §6.3 fields, from the enrollment record, the pending request, and
    /// the carrying session's channel binding; never from the phone.
    fn approval_fields(&self, cur: &Current) -> ApprovalFields {
        ApprovalFields {
            host_id: self.config.host_id,
            enrollment_id: self.config.enrollment_id,
            channel_binding: cur.channel_binding,
            request_id: cur.request_id,
            nonce: cur.nonce,
            account: self.config.account.clone(),
            service: cur.service.clone(),
            deadline_s: cur.deadline_s,
            issued_at: cur.issued_at,
        }
    }

    /// Closes the current session (revocation, `ERROR`, or a full queue);
    /// a `DISPATCHED` request then ends as session lost.
    fn drop_session(&mut self, now: u64, io: &mut dyn ActorIo) {
        if let Some(s) = self.session.take() {
            io.phone_close(s.id);
        }
        self.fail_if_dispatched_lost(now, io);
    }

    /// §4.3 session lost: a `DISPATCHED` request whose carrying session is no
    /// longer current fails; no `CLOSE` can be sent.
    fn fail_if_dispatched_lost(&mut self, now: u64, io: &mut dyn ActorIo) {
        let lost = self.current.as_ref().is_some_and(|c| {
            c.phase == Phase::Dispatched && self.session.as_ref().is_none_or(|s| s.id != c.session)
        });
        if lost {
            let end = End {
                result: Some((status::FAILED_AFTER_DISPATCH, 2)),
                close: None,
                tombstone: outcome::CANCELLED_BY_HOST,
                window: Window::Password,
            };
            self.finish(now, end, io);
        }
    }

    /// Ends the current request: `RESULT` (if any) and close the connection,
    /// record the tombstone, start the window, and send `CLOSE` on the
    /// carrying session only if it is still current.
    fn finish(&mut self, now: u64, end: End, io: &mut dyn ActorIo) {
        let Some(cur) = self.current.take() else { return };
        if let Some((status, reason)) = end.result {
            io.ipc_write(cur.attempt, IpcOut::Result { status, reason });
        }
        io.ipc_close(cur.attempt);
        if self.tombstones.len() >= TOMBSTONE_CAP {
            self.tombstones.pop_front();
        }
        self.tombstones.push_back((cur.request_id, end.tombstone));
        let until = Some(now.saturating_add(self.config.window_ms));
        match end.window {
            Window::Password => self.password_until = until,
            Window::Deny => self.deny_until = until,
            Window::None => {}
        }
        let carrying = self.session.as_ref().filter(|s| s.id == cur.session).map(|s| s.id);
        if let (Some(close), Some(session)) = (end.close, carrying) {
            if !io.phone_send(session, PhoneOut::Close { request_id: cur.request_id, outcome: close }) {
                self.session = None;
                io.phone_close(session);
            }
        }
    }
}

/// Turns the bytes an IPC connection delivers after `BEGIN` into
/// [`ShimEvent`]s in stream order (§3.1 EOF, §3.2-§3.3 checks).
///
/// Bytes are consumed incrementally into a fixed buffer of one frame
/// (608 bytes): each header is checked, with the connection's `ipc_id`, as
/// soon as its 26th byte arrives and before any body byte is taken, and
/// nothing after an `Other` or EOF is looked at. Memory does not depend on
/// how much one `push` delivers; the events returned are at most one per 26
/// input bytes.
#[derive(Debug)]
pub struct ShimStream {
    ipc_id: [u8; 16],
    buf: [u8; ipc_v3::MAX_FRAME],
    len: usize,
    /// The current frame's full length, once its header has been checked.
    need: Option<usize>,
    ended: bool,
}

impl ShimStream {
    /// `ipc_id` is the connection's, from its `BEGIN`.
    pub fn new(ipc_id: [u8; 16]) -> Self {
        ShimStream { ipc_id, buf: [0; ipc_v3::MAX_FRAME], len: 0, need: None, ended: false }
    }

    pub fn ipc_id(&self) -> [u8; 16] {
        self.ipc_id
    }

    /// Bytes from one `read()`; returns every event they complete, in order.
    /// After an `Other`, the stream yields nothing more.
    pub fn push(&mut self, mut bytes: &[u8]) -> Result<Vec<ShimEvent>, ActorError> {
        let mut events = Vec::new();
        while !self.ended && !bytes.is_empty() {
            let want = self.need.unwrap_or(HEADER_LEN);
            let take = (want - self.len).min(bytes.len());
            self.buf[self.len..self.len + take].copy_from_slice(&bytes[..take]);
            self.len += take;
            bytes = &bytes[take..];
            if self.len < want {
                break;
            }
            match self.need {
                None => {
                    // Header first (§3.3, with the connection's ipc_id), then the body.
                    match ipc_v3::decode_header(&self.buf[..HEADER_LEN], Direction::ShimToDaemon, Some(&self.ipc_id)) {
                        Ok((_, 0)) => self.complete(&mut events),
                        Ok((_, body_len)) => self.need = Some(HEADER_LEN + body_len),
                        Err(_) => self.other(&mut events),
                    }
                }
                Some(_) => self.complete(&mut events),
            }
        }
        Ok(events)
    }

    /// `read()` returned 0: yields `Eof` (a pending partial frame counts as
    /// EOF, §3.1), unless the stream already ended.
    pub fn eof(&mut self) -> Result<Vec<ShimEvent>, ActorError> {
        if self.ended {
            return Ok(Vec::new());
        }
        self.ended = true;
        Ok(vec![ShimEvent::Eof])
    }

    /// A whole frame is buffered: decode it strictly.
    fn complete(&mut self, events: &mut Vec<ShimEvent>) {
        let event = match ipc_v3::decode_frame(&self.buf[..self.len], Direction::ShimToDaemon) {
            Ok((f, _)) if f.frame_type == FrameType::Commit => ShimEvent::Commit,
            Ok((f, _)) if f.frame_type == FrameType::Abort => ShimEvent::Abort,
            _ => return self.other(events), // a second BEGIN or a malformed frame
        };
        events.push(event);
        self.len = 0;
        self.need = None;
    }

    fn other(&mut self, events: &mut Vec<ShimEvent>) {
        self.ended = true;
        events.push(ShimEvent::Other);
    }
}
