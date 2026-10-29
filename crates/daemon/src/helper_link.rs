//! The daemon's end of the transport helper socket, docs/protocol_v2.md §9.1,
//! without I/O.
//! Tested by `tests/helper_link.rs` (§15 T15).
//!
//! The socket task decodes frames with `transport_v2`, asks [`HelperLink::data_cap`]
//! before reading a `DATA` body, and feeds everything else to
//! [`HelperLink::step`]. The session layer sends its commands through `step`
//! too. Every effect goes through [`LinkIo`].

use std::collections::BTreeMap;

use crate::transport_v2::{encode_transport_frame, TransportFrame, TransportType};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkError {
    /// Reserved: no step currently fails; a faulty helper is a fatal event.
    Internal,
}

/// §9.1 bounds.
pub const MAX_CONNECTIONS: usize = 16;
pub const CLOSED_DEADLINE_MS: u64 = 5_000;
pub const OUTPUT_LIMIT: usize = 1 << 20;
pub const WRITE_PROGRESS_MS: u64 = 5_000;
/// The §5.1 cap on message 1, before the session's mode is known.
pub const MESSAGE1_CAP: u16 = 256;

/// What the daemon's helper-socket task and the session layer report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkEvent {
    /// A helper connection was accepted (its UID already checked). Only
    /// when [`HelperLink::has_helper`] is false; otherwise the socket task
    /// closes the new connection at once, and this event changes nothing.
    Connected,
    /// A complete frame the codec accepted.
    Frame(TransportFrame),
    /// A `DATA` header whose `len` exceeded [`HelperLink::data_cap`]; the task
    /// read its body into the discard buffer.
    OverCap { conn: u32 },
    /// The codec refused the input.
    Invalid,
    /// The helper connection reached EOF or failed.
    Eof,
    /// Bytes of queued output written to the socket.
    Written(usize),
    /// Session layer: send one Noise message.
    Send { conn: u32, message: Vec<u8> },
    /// Session layer: close a connection.
    Close { conn: u32 },
    /// Session layer: the connection now carries a ready session.
    Ready { conn: u32 },
    /// Session layer: message 1 was accepted in this mode (1 or 2), which
    /// fixes the connection's transport cap (2064 or 16400).
    Mode { conn: u32, mode: u8 },
    /// The daemon's `WANT` state.
    Want(bool),
    /// Timer check.
    Tick,
}

/// Effects of [`HelperLink::step`].
pub trait LinkIo {
    /// Appends one encoded frame to the output buffer.
    fn write(&mut self, bytes: &[u8]);
    /// Closes the helper connection.
    fn close_helper(&mut self);
    /// Session layer: a connection opened; the message-1 wait starts at `at_ms`.
    fn opened(&mut self, conn: u32, at_ms: u64);
    /// Session layer: as [`LinkIo::opened`], also carrying the `OPENED`
    /// transport kind (`1` TCP, `2` Bluetooth LE) for §11 audit records.
    fn opened_kind(&mut self, conn: u32, kind: u8, at_ms: u64) {
        let _ = kind;
        self.opened(conn, at_ms);
    }
    /// Session layer: one Noise message arrived.
    fn data(&mut self, conn: u32, message: &[u8]);
    /// Session layer: the connection is gone (session lost).
    fn closed(&mut self, conn: u32);
    /// Session layer: a `SEND` was queued at `at_ms` (for message 2, the
    /// readiness wait starts then). Not called for a dropped `SEND`.
    fn queued(&mut self, conn: u32, at_ms: u64);
}

/// The `DATA` caps after message 1 (§5.1), by session mode.
const MODE1_CAP: u16 = 2064;
const MODE2_CAP: u16 = 16400;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnState {
    Open { cap: u16, ready_sent: bool },
    /// `CLOSE` sent; `CLOSED` is due by the deadline.
    Closing { deadline_ms: u64 },
}

/// One helper connection: its live transport connections and output queue.
#[derive(Debug)]
struct Helper {
    /// The highest connection number opened (0: none yet).
    highest: u32,
    conns: BTreeMap<u32, ConnState>,
    /// Bytes handed to [`LinkIo::write`] and not yet reported written.
    queued: usize,
    /// When the output last made progress, or became non-empty.
    progress_ms: u64,
}

/// The daemon's view of the helper connection.
pub struct HelperLink {
    helper: Option<Helper>,
    want: bool,
}

impl Default for HelperLink {
    fn default() -> Self {
        Self::new()
    }
}

impl HelperLink {
    /// No helper connected.
    pub fn new() -> Self {
        HelperLink { helper: None, want: false }
    }

    /// The largest `DATA` body the task may read for `conn` now: 256 before
    /// the mode is known, then 2064 or 16400. `None` if `conn` is not open
    /// (closing, forgotten, or never opened): the task then reads the body
    /// under the codec's 16400-byte bound into its fixed buffer and passes the
    /// frame to [`HelperLink::step`], which discards it (closing) or treats it
    /// as fatal.
    ///
    /// Effects of `step`: a fatal event calls [`LinkIo::close_helper`] and
    /// [`LinkIo::closed`] for every open connection (not closing ones, which
    /// are already gone for the session layer); a close the link starts
    /// itself (over the cap) calls [`LinkIo::closed`]; a close the session
    /// layer asked for does not.
    pub fn data_cap(&self, conn: u32) -> Result<Option<u16>, LinkError> {
        Ok(match self.helper.as_ref().and_then(|h| h.conns.get(&conn)) {
            Some(ConnState::Open { cap, .. }) => Some(*cap),
            _ => None,
        })
    }

    pub fn step(&mut self, now_ms: u64, event: LinkEvent, io: &mut dyn LinkIo) -> Result<(), LinkError> {
        // Deadlines first, for every event: a CLOSED overdue, or queued
        // output without progress, ends the current helper connection.
        if let Some(h) = self.helper.as_ref() {
            let overdue =
                h.conns.values().any(|c| matches!(c, ConnState::Closing { deadline_ms } if now_ms >= *deadline_ms));
            let stalled = h.queued > 0 && now_ms >= h.progress_ms.saturating_add(WRITE_PROGRESS_MS);
            if overdue || stalled {
                self.fatal(io);
            }
        }
        if let LinkEvent::Connected = event {
            // One helper connection at a time: a second one changes nothing
            // here, and the socket task closes it at once (§9.1).
            if self.helper.is_none() {
                // A new helper connection starts from nothing (§9.1 Lifetime).
                self.helper = Some(Helper { highest: 0, conns: BTreeMap::new(), queued: 0, progress_ms: now_ms });
                let want = self.want;
                self.enqueue(now_ms, TransportType::Want, 0, vec![u8::from(want)], io);
            }
            return Ok(());
        }
        if let LinkEvent::Want(want) = event {
            let changed = want != self.want;
            self.want = want;
            if changed && self.helper.is_some() {
                self.enqueue(now_ms, TransportType::Want, 0, vec![u8::from(want)], io);
            }
            return Ok(());
        }
        let Some(h) = self.helper.as_mut() else {
            return Ok(()); // no helper: nothing to read, nothing written
        };
        match event {
            LinkEvent::Frame(frame) => self.frame(now_ms, frame, io),
            LinkEvent::OverCap { conn } => match h.conns.get(&conn) {
                Some(ConnState::Open { .. }) => {
                    self.start_close(now_ms, conn, io);
                    io.closed(conn);
                }
                Some(ConnState::Closing { .. }) => {}
                None => self.fatal(io),
            },
            LinkEvent::Invalid | LinkEvent::Eof => self.fatal(io),
            LinkEvent::Written(n) => {
                h.queued = h.queued.saturating_sub(n);
                if n > 0 {
                    h.progress_ms = now_ms;
                }
            }
            LinkEvent::Send { conn, message } => {
                if matches!(h.conns.get(&conn), Some(ConnState::Open { .. }))
                    && self.enqueue(now_ms, TransportType::Send, conn, message, io)
                {
                    io.queued(conn, now_ms);
                }
            }
            LinkEvent::Close { conn } => {
                if matches!(h.conns.get(&conn), Some(ConnState::Open { .. })) {
                    self.start_close(now_ms, conn, io);
                }
            }
            LinkEvent::Ready { conn } => {
                if let Some(ConnState::Open { ready_sent: sent @ false, .. }) = h.conns.get_mut(&conn) {
                    *sent = true;
                    self.enqueue(now_ms, TransportType::Ready, conn, Vec::new(), io);
                }
            }
            LinkEvent::Mode { conn, mode } => {
                if let Some(ConnState::Open { cap, .. }) = h.conns.get_mut(&conn) {
                    *cap = if mode == 1 { MODE1_CAP } else { MODE2_CAP };
                }
            }
            LinkEvent::Connected | LinkEvent::Want(_) | LinkEvent::Tick => {}
        }
        Ok(())
    }

    /// Whether a helper connection is current. The socket task closes a
    /// second connection at once, without passing it here (§9.1).
    pub fn has_helper(&self) -> bool {
        self.helper.is_some()
    }

    /// Connections open or closing.
    pub fn connections(&self) -> Result<usize, LinkError> {
        Ok(self.helper.as_ref().map_or(0, |h| h.conns.len()))
    }

    /// A frame from the helper (the codec already checked its direction,
    /// `conn` rule, length, and value).
    fn frame(&mut self, now_ms: u64, frame: TransportFrame, io: &mut dyn LinkIo) {
        let Some(h) = self.helper.as_mut() else { return };
        let conn = frame.conn;
        match frame.frame_type {
            TransportType::Opened => {
                let next = h.highest.checked_add(1);
                if Some(conn) != next || h.conns.len() >= MAX_CONNECTIONS {
                    self.fatal(io);
                    return;
                }
                h.highest = conn;
                h.conns.insert(conn, ConnState::Open { cap: MESSAGE1_CAP, ready_sent: false });
                io.opened_kind(conn, frame.body[0], now_ms);
            }
            TransportType::Data => match h.conns.get(&conn) {
                Some(ConnState::Open { cap, .. }) => {
                    if frame.body.len() > usize::from(*cap) {
                        // The task should have used data_cap; treat it as over the cap.
                        self.start_close(now_ms, conn, io);
                        io.closed(conn);
                    } else {
                        io.data(conn, &frame.body);
                    }
                }
                Some(ConnState::Closing { .. }) => {} // in flight across our CLOSE
                None => self.fatal(io),               // forgotten or never opened
            },
            TransportType::Closed => match h.conns.remove(&conn) {
                Some(ConnState::Open { .. }) => io.closed(conn),
                Some(ConnState::Closing { .. }) => {}
                None => self.fatal(io),
            },
            // Daemon-to-helper types never come from the helper.
            TransportType::Send | TransportType::Close | TransportType::Ready | TransportType::Want => self.fatal(io),
        }
    }

    fn start_close(&mut self, now_ms: u64, conn: u32, io: &mut dyn LinkIo) {
        if let Some(h) = self.helper.as_mut() {
            h.conns.insert(conn, ConnState::Closing { deadline_ms: now_ms.saturating_add(CLOSED_DEADLINE_MS) });
        }
        self.enqueue(now_ms, TransportType::Close, conn, Vec::new(), io);
    }

    /// Queues one frame; a frame that does not fit in the 1 MiB output
    /// buffer is fatal. Returns whether it was queued.
    fn enqueue(&mut self, now_ms: u64, frame_type: TransportType, conn: u32, body: Vec<u8>, io: &mut dyn LinkIo) -> bool {
        let Some(h) = self.helper.as_mut() else { return false };
        let Ok(bytes) = encode_transport_frame(&TransportFrame { frame_type, conn, body }) else {
            return false; // not a valid frame (an empty or oversized message): dropped
        };
        if h.queued + bytes.len() > OUTPUT_LIMIT {
            self.fatal(io);
            return false;
        }
        if h.queued == 0 {
            h.progress_ms = now_ms;
        }
        h.queued += bytes.len();
        io.write(&bytes);
        true
    }

    /// Ends the helper connection: every open connection is lost.
    fn fatal(&mut self, io: &mut dyn LinkIo) {
        if let Some(h) = self.helper.take() {
            io.close_helper();
            for (conn, state) in h.conns {
                if matches!(state, ConnState::Open { .. }) {
                    io.closed(conn);
                }
            }
        }
    }
}
