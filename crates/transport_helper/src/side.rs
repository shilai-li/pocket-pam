//! The helper's end of the helper socket (§9.1).

use std::collections::{BTreeMap, BTreeSet};

use crate::HelperError;
use transport_codec::transport_v2::{encode_transport_frame, TransportFrame, TransportType};

const MAX_CONNECTIONS: usize = 16;
/// Per peer, each direction (§9.1).
const PEER_BUFFER: usize = 64 * 1024;
/// Toward the daemon (§9.1).
const DAEMON_QUEUE: usize = 1 << 20;
/// A `DATA` frame carrying a 16400-byte message.
const MAX_DATA_FRAME: usize = 7 + 16400;
const OPENED_FRAME: usize = 7 + 1;
/// `OPENED` kinds (§9.1).
pub const KIND_TCP: u8 = 1;
pub const KIND_BLE: u8 = 2;
/// `CLOSED` reasons (§9.1).
const CLOSED_DONE: u8 = 1;
const CLOSED_BUFFER_FULL: u8 = 3;
const CLOSED_OVER_CAP: u8 = 4;

/// What the helper's I/O reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelperEvent {
    /// Connected to `transport.sock`.
    DaemonConnected,
    /// A complete frame from the daemon that the codec accepted.
    DaemonFrame(TransportFrame),
    /// The codec refused the daemon's input.
    DaemonInvalid,
    /// The daemon connection ended.
    DaemonEof,
    /// One complete §5.1 message from a peer.
    PeerMessage { conn: u32, message: Vec<u8> },
    /// A peer's §5.1 `len` was 0 or above 16400 (nothing of it buffered).
    PeerOverCap { conn: u32 },
    /// A peer connection ended: reason 1 peer closed, 2 I/O error, 3 buffer full.
    PeerEnded { conn: u32, reason: u8 },
    /// Bytes of a peer's queued output written to its socket.
    PeerWritten { conn: u32, bytes: usize },
    /// Bytes of the queued output toward the daemon written.
    DaemonWritten(usize),
}

/// Effects.
pub trait HelperIo {
    /// Appends one encoded frame for the daemon.
    fn to_daemon(&mut self, bytes: &[u8]);
    /// Closes the daemon connection (a fatal error).
    fn close_daemon(&mut self);
    /// Writes to a peer (already §5.1-framed).
    fn peer_write(&mut self, conn: u32, bytes: &[u8]);
    /// Closes a peer at once, discarding what was queued for it.
    fn peer_close(&mut self, conn: u32);
    /// The daemon's `CLOSE`: write what earlier `SEND`s queued for the peer
    /// (for at most 2 s), read nothing more, then close the socket and report
    /// it with `PeerEnded` (revision 35).
    fn peer_close_after_writes(&mut self, conn: u32);
    /// Closes every peer connection and pending dial, discarding queued bytes.
    fn close_all_peers(&mut self);
    /// `READY` arrived: remember this connection's endpoint as the last good one.
    fn good_endpoint(&mut self, conn: u32);
    /// The daemon's `WANT`.
    fn want(&mut self, want: bool);
}

/// One daemon connection: numbering, live peers, and the queue toward it.
#[derive(Debug)]
struct Daemon {
    /// The next connection number (u64 so that exhaustion is visible).
    next: u64,
    /// Live peers and the bytes queued toward each.
    peers: BTreeMap<u32, usize>,
    /// Peers the daemon sent `CLOSE` for, until they are closed and reported.
    closing: BTreeSet<u32>,
    queued: usize,
}

pub struct HelperSide {
    daemon: Option<Daemon>,
}

impl Default for HelperSide {
    fn default() -> Self {
        Self::new()
    }
}

impl HelperSide {
    pub fn new() -> Self {
        HelperSide { daemon: None }
    }

    /// Whether a new peer connection may be opened now: a daemon connection
    /// exists, fewer than 16 connections are open or not yet reported
    /// `CLOSED`, and its `OPENED` fits in the queue (§9.1: the helper opens
    /// no connection it cannot report).
    pub fn can_open(&self) -> Result<bool, HelperError> {
        Ok(self
            .daemon
            .as_ref()
            .is_some_and(|d| d.peers.len() < MAX_CONNECTIONS && d.queued + OPENED_FRAME <= DAEMON_QUEUE))
    }

    /// A dial connected: numbers it (1, 2, 3, … per daemon connection), sends
    /// `OPENED`, and returns the number; `None` if [`HelperSide::can_open`] is false.
    /// With no number left the helper closes the daemon connection and
    /// starts again (§9.1).
    pub fn peer_connected(&mut self, io: &mut dyn HelperIo) -> Result<Option<u32>, HelperError> {
        self.peer_connected_kind(KIND_TCP, io)
    }

    /// As [`HelperSide::peer_connected`], for a connection of the given
    /// `OPENED` kind ([`KIND_TCP`] or [`KIND_BLE`]). The numbering is shared.
    pub fn peer_connected_kind(&mut self, kind: u8, io: &mut dyn HelperIo) -> Result<Option<u32>, HelperError> {
        if !self.can_open()? {
            return Ok(None);
        }
        let Some(d) = self.daemon.as_mut() else { return Ok(None) };
        let Ok(conn) = u32::try_from(d.next) else {
            self.fatal(io);
            return Ok(None);
        };
        d.next += 1;
        d.peers.insert(conn, 0);
        if !self.queue_for_daemon(TransportType::Opened, conn, vec![kind], io) {
            return Ok(None);
        }
        Ok(Some(conn))
    }

    pub fn step(&mut self, event: HelperEvent, io: &mut dyn HelperIo) -> Result<(), HelperError> {
        match event {
            HelperEvent::DaemonConnected => {
                if self.daemon.is_some() {
                    self.fatal(io);
                }
                self.daemon = Some(Daemon { next: 1, peers: BTreeMap::new(), closing: BTreeSet::new(), queued: 0 });
            }
            HelperEvent::DaemonFrame(frame) => self.daemon_frame(frame, io),
            HelperEvent::DaemonInvalid | HelperEvent::DaemonEof => self.fatal(io),
            HelperEvent::PeerMessage { conn, message } => {
                if self.live(conn) {
                    self.queue_for_daemon(TransportType::Data, conn, message, io);
                }
            }
            // A connection closing after CLOSE is reported CLOSED(1) however it
            // ends (revision 35).
            HelperEvent::PeerOverCap { conn } => {
                if self.live(conn) {
                    io.peer_close(conn);
                    let reason = if self.closing(conn) { CLOSED_DONE } else { CLOSED_OVER_CAP };
                    self.ended(conn, reason, io);
                }
            }
            HelperEvent::PeerEnded { conn, reason } => {
                if self.live(conn) {
                    let reason = if self.closing(conn) { CLOSED_DONE } else { reason };
                    self.ended(conn, reason, io);
                }
            }
            HelperEvent::PeerWritten { conn, bytes } => {
                if let Some(q) = self.daemon.as_mut().and_then(|d| d.peers.get_mut(&conn)) {
                    *q = q.saturating_sub(bytes);
                }
            }
            HelperEvent::DaemonWritten(n) => {
                if let Some(d) = self.daemon.as_mut() {
                    d.queued = d.queued.saturating_sub(n);
                }
            }
        }
        Ok(())
    }

    /// Whether the helper may read from peers now: a maximal `DATA` frame
    /// (16 407 bytes) still fits in the 1 MiB queue toward the daemon.
    pub fn read_peers(&self) -> Result<bool, HelperError> {
        Ok(self.daemon.as_ref().is_some_and(|d| d.queued + MAX_DATA_FRAME <= DAEMON_QUEUE))
    }

    /// Test hook: continue numbering at `next` within the current daemon
    /// connection, so number exhaustion can be tested.
    #[doc(hidden)]
    pub fn skip_numbers_for_test(&mut self, next: u32) -> Result<(), HelperError> {
        if let Some(d) = self.daemon.as_mut() {
            d.next = u64::from(next);
        }
        Ok(())
    }

    fn live(&self, conn: u32) -> bool {
        self.daemon.as_ref().is_some_and(|d| d.peers.contains_key(&conn))
    }

    fn closing(&self, conn: u32) -> bool {
        self.daemon.as_ref().is_some_and(|d| d.closing.contains(&conn))
    }

    /// A `conn` never numbered on this daemon connection (0 included).
    fn never_opened(&self, conn: u32) -> bool {
        self.daemon.as_ref().is_some_and(|d| conn == 0 || u64::from(conn) >= d.next)
    }

    fn daemon_frame(&mut self, frame: TransportFrame, io: &mut dyn HelperIo) {
        if self.daemon.is_none() {
            return;
        }
        let conn = frame.conn;
        match frame.frame_type {
            TransportType::Want => io.want(frame.body.first() == Some(&1)),
            TransportType::Send | TransportType::Close | TransportType::Ready if !self.live(conn) => {
                // Forgotten: a race with our CLOSED, ignored. Never opened: fatal.
                if self.never_opened(conn) {
                    self.fatal(io);
                }
            }
            // Closing after CLOSE: the daemon has nothing more for it.
            TransportType::Send | TransportType::Close | TransportType::Ready if self.closing(conn) => {}
            TransportType::Send => {
                let mut framed = Vec::with_capacity(2 + frame.body.len());
                framed.extend_from_slice(&(frame.body.len() as u16).to_be_bytes());
                framed.extend_from_slice(&frame.body);
                let Some(q) = self.daemon.as_mut().and_then(|d| d.peers.get_mut(&conn)) else { return };
                if *q + framed.len() > PEER_BUFFER {
                    io.peer_close(conn);
                    self.ended(conn, CLOSED_BUFFER_FULL, io);
                } else {
                    *q += framed.len();
                    io.peer_write(conn, &framed);
                }
            }
            // Revision 35: the daemon's last SENDs are written first (an
            // ENROLL_ACTIVE or ERROR must arrive); CLOSED(1) follows once the
            // socket is closed (`PeerEnded`).
            TransportType::Close => {
                io.peer_close_after_writes(conn);
                if let Some(d) = self.daemon.as_mut() {
                    d.closing.insert(conn);
                }
            }
            TransportType::Ready => io.good_endpoint(conn),
            // Helper-to-daemon types never come from the daemon.
            TransportType::Opened | TransportType::Data | TransportType::Closed => self.fatal(io),
        }
    }

    /// A peer connection is gone: report `CLOSED` and forget it.
    fn ended(&mut self, conn: u32, reason: u8, io: &mut dyn HelperIo) {
        if let Some(d) = self.daemon.as_mut() {
            d.peers.remove(&conn);
            d.closing.remove(&conn);
        }
        self.queue_for_daemon(TransportType::Closed, conn, vec![reason], io);
    }

    /// Queues one frame toward the daemon. A frame that does not fit in the
    /// 1 MiB queue is fatal (reading stops before a `DATA` frame could fail
    /// to fit; see [`HelperSide::read_peers`]). Returns whether it was queued.
    fn queue_for_daemon(&mut self, frame_type: TransportType, conn: u32, body: Vec<u8>, io: &mut dyn HelperIo) -> bool {
        let Some(d) = self.daemon.as_mut() else { return false };
        let Ok(bytes) = encode_transport_frame(&TransportFrame { frame_type, conn, body }) else {
            return false;
        };
        if d.queued + bytes.len() > DAEMON_QUEUE {
            self.fatal(io);
            return false;
        }
        d.queued += bytes.len();
        io.to_daemon(&bytes);
        true
    }

    /// Ends the daemon connection: every peer and pending dial is closed and
    /// the next daemon connection starts from nothing.
    fn fatal(&mut self, io: &mut dyn HelperIo) {
        if self.daemon.take().is_some() {
            io.close_daemon();
            io.close_all_peers();
        }
    }
}
