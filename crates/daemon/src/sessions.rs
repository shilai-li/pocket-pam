//! Phone session admission and readiness (docs/protocol_v2.md §2 connection
//! limits, §5.2 readiness, §5.3), without I/O.
//! Tested by `tests/sessions.rs` (§15 T9).
//!
//! The table sees each transport connection from accept to close. It decides
//! whether message 1 may be decrypted at all (connection and decryption
//! limits), which non-ready session an accepted message 1 replaces, when a
//! session becomes ready (its first transport message, §5.2), and when a
//! non-ready session times out. Only a ready session reaches the enrollment's
//! actor (`Event::SessionReady`); a non-ready one has no effect on any state.
//! A connection the table closes (`SessionOut::Close`) is retired at once and
//! frees its place; a later `Closed` event for it does nothing.
//!
//! The table also keeps the replay cache (§5.2 step 2, revision 20): a message
//! 1 that decrypts and whose ephemeral key matches one that decrypted less
//! than 300 s ago is closed without message 2. Only messages that decrypt
//! enter the cache, so a corrupted copy of a genuine frame cannot poison it.
//!
//! [`check_message1`] is §5.2 steps 2-3 on a decrypted message 1: it produces
//! the `Message1Result` the table receives and the PSK for message 2.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;

/// Identifies one transport connection.
pub type ConnId = u64;

/// Timing and bounds (§2), in milliseconds.
#[derive(Debug, Clone)]
pub struct SessionConfig {
    /// Message 1 must arrive within this long after the connection opens.
    pub message1_wait_ms: u64,
    /// The first transport message must arrive within this long after message 2.
    pub readiness_wait_ms: u64,
    pub max_connections: usize,
    /// Per enrollment (or invitation); a newer one replaces the oldest.
    pub max_non_ready: usize,
    /// Message-1 decryptions allowed in any 1 s.
    pub max_message1_per_s: usize,
    /// How long a successfully decrypted message 1's ephemeral key is
    /// remembered (§5.2 step 2, revision 20).
    pub replay_cache_ms: u64,
}

impl Default for SessionConfig {
    fn default() -> Self {
        SessionConfig {
            message1_wait_ms: 10_000,
            readiness_wait_ms: 10_000,
            max_connections: 16,
            max_non_ready: 2,
            max_message1_per_s: 20,
            replay_cache_ms: 300_000,
        }
    }
}

/// What the handshake layer found in a decrypted message 1 (§5.2 steps 2-3,
/// apart from the ready-session rule for invitations, which the table applies).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Message1 {
    /// `HELLO` parsed; `mode = 1` with an active enrollment and its enrolled
    /// phone key, or `mode = 2` with an open, unexpired invitation. `id` is
    /// the enrollment or invitation ID.
    Accepted { mode: u8, id: [u8; 16] },
    /// Decrypted, but `HELLO` parsing, the clock window, or the key or ID
    /// check failed.
    Rejected,
    /// Message 1 did not decrypt (it never enters the replay cache).
    DecryptFailed,
}

/// The session's first transport message after message 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirstMessage {
    PingSeqZero,
    EnrollOffer,
    /// Any other valid message.
    Other,
    /// Decryption, framing, or strict parsing failed.
    Invalid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEvent {
    Opened { conn: ConnId },
    /// A complete message 1 frame arrived; the table allows or refuses its
    /// decryption (connection and decryption limits).
    Message1Arrived { conn: ConnId },
    /// The result of decrypting an allowed message 1. `ephemeral` is its
    /// first 32 bytes, the replay-cache key; the cache is checked and filled
    /// in this same step, and only when decryption succeeded.
    Message1Result { conn: ConnId, ephemeral: [u8; 32], result: Message1 },
    /// Message 2 was written in full.
    Message2Sent { conn: ConnId },
    FirstTransport { conn: ConnId, message: FirstMessage },
    /// A later transport message failed decryption, framing, or strict parsing
    /// (§5.3): the session must close.
    TransportFailed { conn: ConnId },
    /// The transport connection ended.
    Closed { conn: ConnId },
    Tick,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionOut {
    /// Decrypt this connection's message 1.
    Decrypt(ConnId),
    /// Write message 2 on this connection.
    SendMessage2(ConnId),
    /// Close this connection (nothing more is sent on it).
    Close(ConnId),
    /// The session is ready. Mode 1: hand it to the actor
    /// (`Event::SessionReady`); an older ready session of the enrollment was
    /// replaced and closed (`Close` in the same output) and gets no `Lost`:
    /// the consumer treats this `Ready` as that session's loss, as the actor
    /// does (§5.3). Mode 2: hand it to the transaction (`TxEvent::SessionReady`);
    /// nothing is replaced, and a second ready session for the invitation is
    /// a competitor the transaction closes (§7.4).
    Ready { conn: ConnId, mode: u8, id: [u8; 16] },
    /// A ready session ended: tell the actor (`Event::SessionLost`).
    Lost { conn: ConnId },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionError {
    /// Reserved: no step currently fails.
    Internal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Waiting for message 1 until the deadline.
    Waiting { deadline_ms: u64 },
    /// Message 1 handed to the handshake layer for decryption.
    Decrypting,
    /// Message 1 accepted; not ready. `order` ranks non-ready sessions of one
    /// ID by acceptance, for replacement. The deadline is 10 s after
    /// acceptance until message 2 is written, then 10 s after that.
    NonReady { mode: u8, id: [u8; 16], order: u64, message2_sent: bool, deadline_ms: u64 },
    /// `order` ranks ready sessions of one invitation (the first is the one
    /// the transaction is bound to).
    Ready { mode: u8, id: [u8; 16], order: u64 },
}

pub struct SessionTable {
    config: SessionConfig,
    conns: BTreeMap<ConnId, State>,
    /// Message-1 decryption times inside the last second.
    decryptions: VecDeque<u64>,
    /// Ephemerals of message 1s that decrypted, with first sight, in order.
    replay: HashMap<[u8; 32], u64>,
    replay_order: VecDeque<([u8; 32], u64)>,
    next_order: u64,
}

impl SessionTable {
    pub fn new(config: SessionConfig) -> Self {
        SessionTable {
            config,
            conns: BTreeMap::new(),
            decryptions: VecDeque::new(),
            replay: HashMap::new(),
            replay_order: VecDeque::new(),
            next_order: 0,
        }
    }

    pub fn config(&self) -> &SessionConfig {
        &self.config
    }

    /// Processes one event at `now_ms`; deadlines are checked first.
    pub fn step(&mut self, now_ms: u64, event: SessionEvent) -> Result<Vec<SessionOut>, SessionError> {
        let mut out = Vec::new();
        self.check_deadlines(now_ms, &mut out);
        match event {
            SessionEvent::Opened { conn } => {
                if self.conns.len() >= self.config.max_connections || self.conns.contains_key(&conn) {
                    out.push(SessionOut::Close(conn));
                } else {
                    let deadline_ms = now_ms.saturating_add(self.config.message1_wait_ms);
                    self.conns.insert(conn, State::Waiting { deadline_ms });
                }
            }
            SessionEvent::Message1Arrived { conn } => {
                if let Some(State::Waiting { .. }) = self.conns.get(&conn) {
                    if self.decryption_allowed(now_ms) {
                        self.decryptions.push_back(now_ms);
                        self.conns.insert(conn, State::Decrypting);
                        out.push(SessionOut::Decrypt(conn));
                    } else {
                        self.close(conn, &mut out);
                    }
                }
            }
            SessionEvent::Message1Result { conn, ephemeral, result } => {
                if let Some(State::Decrypting) = self.conns.get(&conn) {
                    self.message1_result(now_ms, conn, ephemeral, result, &mut out);
                }
            }
            SessionEvent::Message2Sent { conn } => {
                if let Some(State::NonReady { message2_sent, deadline_ms, .. }) = self.conns.get_mut(&conn) {
                    if !*message2_sent {
                        *message2_sent = true;
                        *deadline_ms = now_ms.saturating_add(self.config.readiness_wait_ms);
                    }
                }
            }
            SessionEvent::FirstTransport { conn, message } => {
                if let Some(&State::NonReady { mode, id, message2_sent: true, .. }) = self.conns.get(&conn) {
                    let right = matches!(
                        (mode, message),
                        (1, FirstMessage::PingSeqZero) | (2, FirstMessage::EnrollOffer)
                    );
                    if right {
                        // One ready session per enrollment: the newer replaces
                        // the older (§5.3). An invitation's first ready session
                        // is kept: a second one is competing, and the
                        // transaction bound to the first ends it (§7.4).
                        if mode == 1 {
                            if let Some(old) = self.ready(&id)? {
                                self.close(old, &mut out);
                            }
                        }
                        let order = self.next_order;
                        self.next_order += 1;
                        self.conns.insert(conn, State::Ready { mode, id, order });
                        out.push(SessionOut::Ready { conn, mode, id });
                    } else {
                        self.close(conn, &mut out);
                    }
                }
            }
            SessionEvent::TransportFailed { conn } => {
                if let Some(state) = self.conns.remove(&conn) {
                    out.push(SessionOut::Close(conn));
                    if matches!(state, State::Ready { .. }) {
                        out.push(SessionOut::Lost { conn });
                    }
                }
            }
            SessionEvent::Closed { conn } => {
                if let Some(State::Ready { .. }) = self.conns.remove(&conn) {
                    out.push(SessionOut::Lost { conn });
                }
            }
            SessionEvent::Tick => {}
        }
        Ok(out)
    }

    /// The ready connection of an enrollment or invitation, if any (for an
    /// invitation with a competing session, the first to become ready).
    pub fn ready(&self, id: &[u8; 16]) -> Result<Option<ConnId>, SessionError> {
        Ok(self
            .conns
            .iter()
            .filter_map(|(&c, s)| match s {
                State::Ready { id: i, order, .. } if i == id => Some((*order, c)),
                _ => None,
            })
            .min()
            .map(|(_, c)| c))
    }

    /// Closes (and retires) a connection the table no longer wants.
    fn close(&mut self, conn: ConnId, out: &mut Vec<SessionOut>) {
        self.conns.remove(&conn);
        out.push(SessionOut::Close(conn));
    }

    fn check_deadlines(&mut self, now: u64, out: &mut Vec<SessionOut>) {
        let due: Vec<ConnId> = self
            .conns
            .iter()
            .filter(|(_, s)| match s {
                State::Waiting { deadline_ms } | State::NonReady { deadline_ms, .. } => now >= *deadline_ms,
                _ => false,
            })
            .map(|(&c, _)| c)
            .collect();
        for conn in due {
            self.close(conn, out);
        }
        while self.decryptions.front().is_some_and(|&t| now >= t.saturating_add(1_000)) {
            self.decryptions.pop_front();
        }
        while let Some(&(key, first)) = self.replay_order.front() {
            if now < first.saturating_add(self.config.replay_cache_ms) {
                break;
            }
            self.replay_order.pop_front();
            self.replay.remove(&key);
        }
    }

    /// ≤ `max_message1_per_s` decryptions in any 1 s (sliding, §2).
    fn decryption_allowed(&self, now: u64) -> bool {
        self.decryptions.iter().filter(|&&t| now < t.saturating_add(1_000)).count() < self.config.max_message1_per_s
    }

    fn message1_result(
        &mut self,
        now: u64,
        conn: ConnId,
        ephemeral: [u8; 32],
        result: Message1,
        out: &mut Vec<SessionOut>,
    ) {
        if result == Message1::DecryptFailed {
            self.close(conn, out); // never enters the replay cache
            return;
        }
        // §5.2 step 2: remembered from first sight; a replay does not refresh it.
        if self.replay.contains_key(&ephemeral) {
            self.close(conn, out);
            return;
        }
        self.replay.insert(ephemeral, now);
        self.replay_order.push_back((ephemeral, now));
        let Message1::Accepted { mode, id } = result else {
            self.close(conn, out);
            return;
        };
        // §5.2 step 3: an invitation with a ready session is not reusable.
        if mode == 2 && self.ready(&id).ok().flatten().is_some() {
            self.close(conn, out);
            return;
        }
        // A newer non-ready session replaces the oldest non-ready one of this ID.
        let mut non_ready: Vec<(u64, ConnId)> = self
            .conns
            .iter()
            .filter_map(|(&c, s)| match s {
                State::NonReady { id: i, order, .. } if *i == id => Some((*order, c)),
                _ => None,
            })
            .collect();
        non_ready.sort_unstable();
        let excess = (non_ready.len() + 1).saturating_sub(self.config.max_non_ready);
        for &(_, old) in non_ready.iter().take(excess) {
            self.close(old, out);
        }
        let order = self.next_order;
        self.next_order += 1;
        let deadline_ms = now.saturating_add(self.config.readiness_wait_ms);
        self.conns.insert(conn, State::NonReady { mode, id, order, message2_sent: false, deadline_ms });
        out.push(SessionOut::SendMessage2(conn));
    }
}

/// `HELLO` after strict parsing (§6; `wire_version` = 2 already checked).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hello {
    pub mode: u8,
    /// Enrollment ID (mode 1) or invitation ID (mode 2).
    pub id: [u8; 16],
    /// The phone's Unix time in seconds (revision 20).
    pub sent_at: u64,
}

/// `sent_at` is accepted if and only if it is within this many seconds of the
/// daemon's wall clock (§5.2 step 2).
pub const CLOCK_WINDOW_S: u64 = 120;

/// What the daemon holds for a `mode = 1` HELLO's enrollment ID.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct EnrollmentView {
    /// Active (not pending, not revoking, §7.4, §8).
    pub active: bool,
    pub phone_static: [u8; 32],
    pub psk: [u8; 32],
}

impl fmt::Debug for EnrollmentView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnrollmentView")
            .field("active", &self.active)
            .field("phone_static", &self.phone_static)
            .field("psk", &"<redacted>")
            .finish()
    }
}

/// What the daemon holds for a `mode = 2` HELLO's invitation ID.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct InvitationView {
    /// When it expires (it has expired once the clock reaches this).
    pub expires_ms: u64,
    /// Already consumed by a ready session (single use, §2).
    pub used: bool,
    pub secret: [u8; 32],
}

impl fmt::Debug for InvitationView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InvitationView")
            .field("expires_ms", &self.expires_ms)
            .field("used", &self.used)
            .field("secret", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Message1Check {
    /// Pass `Message1::Accepted { mode, id }` to the table; message 2 uses `psk`.
    Accept { mode: u8, id: [u8; 16], psk: [u8; 32] },
    /// Close without message 2 (`Message1::Rejected`).
    Reject,
}

impl fmt::Debug for Message1Check {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Message1Check::Accept { mode, id, .. } => {
                f.debug_struct("Accept").field("mode", mode).field("id", id).field("psk", &"<redacted>").finish()
            }
            Message1Check::Reject => f.write_str("Reject"),
        }
    }
}

/// §5.2 steps 2 (the `sent_at` window, against `now_unix_s` from
/// `CLOCK_REALTIME`) and 3. `now_ms` is `CLOCK_BOOTTIME` for the invitation's
/// expiry. `enrollment` and `invitation` are the daemon's records for
/// `hello.id` (the one that matches `hello.mode` is used).
pub fn check_message1(
    now_ms: u64,
    now_unix_s: u64,
    hello: Hello,
    phone_static: [u8; 32],
    enrollment: Option<EnrollmentView>,
    invitation: Option<InvitationView>,
) -> Result<Message1Check, SessionError> {
    if now_unix_s.abs_diff(hello.sent_at) > CLOCK_WINDOW_S {
        return Ok(Message1Check::Reject);
    }
    let check = match hello.mode {
        1 => enrollment
            .filter(|e| e.active && e.phone_static == phone_static)
            .map(|e| Message1Check::Accept { mode: 1, id: hello.id, psk: e.psk }),
        2 => invitation
            .filter(|i| !i.used && now_ms < i.expires_ms)
            .map(|i| Message1Check::Accept { mode: 2, id: hello.id, psk: i.secret }),
        _ => None,
    };
    Ok(check.unwrap_or(Message1Check::Reject))
}
