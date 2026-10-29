//! The daemon's end of the helper socket, docs/protocol_v2.md §15 T15
//! (§9.1): WANT, connection numbering and limits, DATA caps by state,
//! closing state and its deadline, output bounds, READY once, and teardown.
//! Expected frames are built by hand here, not with the codec under test.

use daemon::helper_link::{HelperLink, LinkEvent, LinkIo};
use daemon::transport_v2::{TransportFrame, TransportType};

#[derive(Default)]
struct Io {
    out: Vec<u8>,
    helper_closed: usize,
    opened: Vec<(u32, u64)>,
    data: Vec<(u32, Vec<u8>)>,
    closed: Vec<u32>,
    queued: Vec<(u32, u64)>,
}

impl LinkIo for Io {
    fn write(&mut self, bytes: &[u8]) {
        self.out.extend_from_slice(bytes);
    }
    fn close_helper(&mut self) {
        self.helper_closed += 1;
    }
    fn opened(&mut self, conn: u32, at_ms: u64) {
        self.opened.push((conn, at_ms));
    }
    fn data(&mut self, conn: u32, message: &[u8]) {
        self.data.push((conn, message.to_vec()));
    }
    fn closed(&mut self, conn: u32) {
        self.closed.push(conn);
    }
    fn queued(&mut self, conn: u32, at_ms: u64) {
        self.queued.push((conn, at_ms));
    }
}

impl Io {
    fn take_out(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.out)
    }
}

fn frame(t: u8, conn: u32, body: &[u8]) -> Vec<u8> {
    let mut v = vec![t];
    v.extend_from_slice(&conn.to_be_bytes());
    v.extend_from_slice(&(body.len() as u16).to_be_bytes());
    v.extend_from_slice(body);
    v
}
const WANT: u8 = 0x84;
const SEND: u8 = 0x81;
const CLOSE: u8 = 0x82;
const READY: u8 = 0x83;
/// §9.1's output bound, written out rather than taken from the code under test.
const ONE_MIB: usize = 1 << 20;

fn from_helper(frame_type: TransportType, conn: u32, body: &[u8]) -> LinkEvent {
    LinkEvent::Frame(TransportFrame { frame_type, conn, body: body.to_vec() })
}
fn opened(conn: u32) -> LinkEvent {
    from_helper(TransportType::Opened, conn, &[1])
}
fn data(conn: u32, msg: &[u8]) -> LinkEvent {
    from_helper(TransportType::Data, conn, msg)
}
fn closed(conn: u32, reason: u8) -> LinkEvent {
    from_helper(TransportType::Closed, conn, &[reason])
}

fn step(l: &mut HelperLink, now: u64, ev: LinkEvent, io: &mut Io) {
    l.step(now, ev, io).unwrap_or_else(|e| panic!("step at {now}: {e:?}"));
}

/// A link with a helper connected and connections 1..=n opened; the output
/// so far (the initial WANT) has been written, so nothing is queued.
fn connected(n: u32) -> (HelperLink, Io) {
    let mut l = HelperLink::new();
    let mut io = Io::default();
    step(&mut l, 0, LinkEvent::Connected, &mut io);
    for c in 1..=n {
        step(&mut l, 0, opened(c), &mut io);
    }
    let written = io.take_out().len();
    step(&mut l, 0, LinkEvent::Written(written), &mut io);
    (l, io)
}

/// A fatal event closes the helper connection and reports every open
/// connection closed (closing ones were already gone for the session layer).
fn assert_fatal(io: &Io, open: &[u32], what: &str) {
    assert_eq!(io.helper_closed, 1, "{what}: helper connection not closed");
    let mut lost = io.closed.clone();
    lost.sort();
    assert_eq!(lost, open, "{what}: sessions lost");
}

#[test]
fn t15_want_on_connect_and_on_change() {
    let mut l = HelperLink::new();
    let mut io = Io::default();
    // No helper yet: remembered, not written.
    step(&mut l, 0, LinkEvent::Want(true), &mut io);
    assert!(io.out.is_empty());
    step(&mut l, 1, LinkEvent::Connected, &mut io);
    assert_eq!(io.take_out(), frame(WANT, 0, &[1]), "WANT right after connect, with conn 0");
    // A repeated state may or may not be resent (§9.1 requires every change).
    step(&mut l, 2, LinkEvent::Want(true), &mut io);
    io.take_out();
    step(&mut l, 3, LinkEvent::Want(false), &mut io);
    assert!(io.take_out().ends_with(&frame(WANT, 0, &[0])), "WANT 0 on the change");
    // A new helper connection gets the current state.
    step(&mut l, 4, LinkEvent::Eof, &mut io);
    step(&mut l, 5, LinkEvent::Connected, &mut io);
    assert_eq!(io.take_out(), frame(WANT, 0, &[0]));
}

#[test]
fn t15_opened_numbering_and_message1_anchor() {
    let (mut l, mut io) = connected(0);
    step(&mut l, 1_000, opened(1), &mut io);
    step(&mut l, 1_500, opened(2), &mut io);
    assert_eq!(io.opened, vec![(1, 1_000), (2, 1_500)], "message-1 wait anchored at processing OPENED");
    assert_eq!(l.connections(), Ok(2));

    for (bad, what) in [(4, "a skipped number"), (2, "a repeated number"), (1, "an old number")] {
        let (mut l, mut io) = connected(2);
        step(&mut l, 0, opened(bad), &mut io);
        assert_fatal(&io, &[1, 2], what);
        assert_eq!(l.connections(), Ok(0), "{what}");
    }
}

#[test]
fn t15_sixteen_connections_including_closing() {
    let (mut l, mut io) = connected(16);
    assert_eq!(l.connections(), Ok(16));
    step(&mut l, 0, opened(17), &mut io);
    assert_fatal(&io, &(1..=16).collect::<Vec<_>>(), "17th OPENED");

    // A closing connection still counts until its CLOSED arrives.
    let (mut l, mut io) = connected(16);
    step(&mut l, 0, LinkEvent::Close { conn: 1 }, &mut io);
    assert_eq!(io.take_out(), frame(CLOSE, 1, &[]));
    assert_eq!(l.connections(), Ok(16));
    step(&mut l, 0, opened(17), &mut io);
    assert_eq!(io.helper_closed, 1, "17th OPENED while one is closing");

    let (mut l, mut io) = connected(16);
    step(&mut l, 0, LinkEvent::Close { conn: 1 }, &mut io);
    step(&mut l, 1, closed(1, 1), &mut io);
    assert_eq!(l.connections(), Ok(15));
    step(&mut l, 2, opened(17), &mut io);
    assert_eq!(io.helper_closed, 0, "room again after CLOSED");
    assert_eq!(l.connections(), Ok(16));
}

#[test]
fn t15_data_caps_by_state() {
    let (mut l, mut io) = connected(2);
    assert_eq!(l.data_cap(1), Ok(Some(256)), "message 1 cap before the mode is known");
    step(&mut l, 0, LinkEvent::Mode { conn: 1, mode: 1 }, &mut io);
    step(&mut l, 0, LinkEvent::Mode { conn: 2, mode: 2 }, &mut io);
    assert_eq!(l.data_cap(1), Ok(Some(2064)));
    assert_eq!(l.data_cap(2), Ok(Some(16400)));
    assert_eq!(l.data_cap(3), Ok(None), "never opened");

    step(&mut l, 0, data(1, b"m1"), &mut io);
    assert_eq!(io.data, vec![(1, b"m1".to_vec())]);

    // Over the cap: the body was discarded by the task; CLOSE, session lost.
    step(&mut l, 0, LinkEvent::OverCap { conn: 2 }, &mut io);
    assert_eq!(io.take_out(), frame(CLOSE, 2, &[]));
    assert_eq!(io.closed, vec![2]);
    assert_eq!(l.data_cap(2), Ok(None), "closing: no more DATA is read for it");
    assert_eq!(io.helper_closed, 0);
}

#[test]
fn t15_data_and_closed_for_unknown_conn_are_fatal() {
    let cases: Vec<(&str, Vec<LinkEvent>)> = vec![
        ("DATA never opened", vec![data(3, b"x")]),
        ("CLOSED never opened", vec![closed(3, 1)]),
        ("DATA after CLOSED", vec![closed(1, 1), data(1, b"x")]),
        ("CLOSED twice", vec![closed(1, 1), closed(1, 1)]),
    ];
    for (what, events) in cases {
        let (mut l, mut io) = connected(2);
        for ev in events {
            step(&mut l, 0, ev, &mut io);
        }
        assert_eq!(io.helper_closed, 1, "{what}");
        assert!(io.closed.contains(&2), "{what}: other sessions lost");
    }
    // The helper's own CLOSED loses that session only.
    let (mut l, mut io) = connected(2);
    step(&mut l, 0, closed(1, 3), &mut io);
    assert_eq!((io.helper_closed, io.closed.clone()), (0, vec![1]));
}

#[test]
fn t15_close_crossing_and_deadline() {
    let (mut l, mut io) = connected(2);
    step(&mut l, 1_000, LinkEvent::Close { conn: 1 }, &mut io);
    assert_eq!(io.take_out(), frame(CLOSE, 1, &[]));
    // DATA still in flight from the helper is discarded.
    step(&mut l, 1_100, data(1, b"late"), &mut io);
    assert!(io.data.is_empty() && io.helper_closed == 0, "DATA after CLOSE discarded");
    // Commands for a closing connection write nothing.
    step(&mut l, 1_200, LinkEvent::Send { conn: 1, message: b"x".to_vec() }, &mut io);
    step(&mut l, 1_200, LinkEvent::Ready { conn: 1 }, &mut io);
    assert!(io.out.is_empty());
    step(&mut l, 1_300, closed(1, 1), &mut io);
    assert_eq!(l.connections(), Ok(1));
    assert!(io.closed.is_empty(), "the session layer asked for this close itself");

    // No CLOSED 5 s after CLOSE: fatal once the deadline is reached.
    let (mut l, mut io) = connected(2);
    step(&mut l, 1_000, LinkEvent::Close { conn: 1 }, &mut io);
    step(&mut l, 1_000, LinkEvent::Written(7), &mut io); // no output stall involved
    step(&mut l, 5_999, LinkEvent::Tick, &mut io);
    assert_eq!(io.helper_closed, 0, "before the deadline");
    step(&mut l, 6_000, LinkEvent::Tick, &mut io);
    // Connection 1 was already gone for the session layer (it asked for the
    // close); only the open connection is reported lost.
    assert_fatal(&io, &[2], "CLOSED deadline");
}

#[test]
fn t15_send_ready_once() {
    let (mut l, mut io) = connected(1);
    step(&mut l, 0, LinkEvent::Send { conn: 1, message: vec![7; 40] }, &mut io);
    assert_eq!(io.take_out(), frame(SEND, 1, &[7; 40]));
    step(&mut l, 0, LinkEvent::Written(47), &mut io);
    step(&mut l, 0, LinkEvent::Ready { conn: 1 }, &mut io);
    step(&mut l, 0, LinkEvent::Ready { conn: 1 }, &mut io);
    assert_eq!(io.take_out(), frame(READY, 1, &[]), "READY once");
    // Nothing is written without a helper, or for a connection never opened.
    step(&mut l, 0, LinkEvent::Send { conn: 9, message: vec![1] }, &mut io);
    assert!(io.out.is_empty());
    let mut l = HelperLink::new();
    let mut io = Io::default();
    step(&mut l, 0, LinkEvent::Send { conn: 1, message: vec![1] }, &mut io);
    assert!(io.out.is_empty());
}

#[test]
fn t15_output_limit_and_write_progress() {
    // 1 MiB of queued frames: the frame that would exceed it is fatal.
    let (mut l, mut io) = connected(1);
    step(&mut l, 0, LinkEvent::Mode { conn: 1, mode: 2 }, &mut io);
    let msg = vec![0u8; 16_000];
    let per = 7 + msg.len();
    let fit = ONE_MIB / per; // 65 frames of 16007 bytes
    for _ in 0..fit {
        step(&mut l, 0, LinkEvent::Send { conn: 1, message: msg.clone() }, &mut io);
    }
    assert_eq!(io.helper_closed, 0, "{fit} frames fit");
    step(&mut l, 0, LinkEvent::Send { conn: 1, message: msg.clone() }, &mut io);
    assert_fatal(&io, &[1], "output over 1 MiB");

    // Written bytes make room.
    let (mut l, mut io) = connected(1);
    step(&mut l, 0, LinkEvent::Mode { conn: 1, mode: 2 }, &mut io);
    for _ in 0..fit {
        step(&mut l, 0, LinkEvent::Send { conn: 1, message: msg.clone() }, &mut io);
    }
    step(&mut l, 1, LinkEvent::Written(per), &mut io);
    step(&mut l, 1, LinkEvent::Send { conn: 1, message: msg.clone() }, &mut io);
    assert_eq!(io.helper_closed, 0);

    // 5 s with queued bytes and no progress is fatal; progress restarts it.
    let (mut l, mut io) = connected(1);
    step(&mut l, 0, LinkEvent::Send { conn: 1, message: vec![1; 10] }, &mut io);
    step(&mut l, 3_000, LinkEvent::Written(5), &mut io);
    step(&mut l, 7_999, LinkEvent::Tick, &mut io);
    assert_eq!(io.helper_closed, 0, "4.999 s after the last progress");
    step(&mut l, 8_000, LinkEvent::Tick, &mut io);
    assert_fatal(&io, &[1], "no write progress for 5 s");

    // Nothing queued: no deadline.
    let (mut l, mut io) = connected(1);
    step(&mut l, 0, LinkEvent::Send { conn: 1, message: vec![1; 10] }, &mut io);
    step(&mut l, 1, LinkEvent::Written(17), &mut io);
    step(&mut l, 60_000, LinkEvent::Tick, &mut io);
    assert_eq!(io.helper_closed, 0);
}

#[test]
fn t15_helper_end_loses_everything_and_numbering_restarts() {
    for (what, ev) in [("EOF", LinkEvent::Eof), ("invalid input", LinkEvent::Invalid)] {
        let (mut l, mut io) = connected(3);
        step(&mut l, 0, ev, &mut io);
        let mut lost = io.closed.clone();
        lost.sort();
        assert_eq!(lost, vec![1, 2, 3], "{what}");
        assert_eq!(l.connections(), Ok(0), "{what}");
        if what == "invalid input" {
            assert_eq!(io.helper_closed, 1);
        }
        // A new helper connection numbers from 1 again.
        step(&mut l, 1, LinkEvent::Connected, &mut io);
        step(&mut l, 1, opened(1), &mut io);
        assert_eq!(io.opened.last(), Some(&(1, 1)), "{what}: numbering restarts");
    }
}

#[test]
fn t15_queued_send_is_reported_for_the_readiness_anchor() {
    let (mut l, mut io) = connected(2);
    step(&mut l, 2_000, LinkEvent::Send { conn: 1, message: vec![1; 48] }, &mut io);
    assert_eq!(io.queued, vec![(1, 2_000)], "readiness wait anchored at queuing message 2");
    step(&mut l, 2_100, LinkEvent::Close { conn: 2 }, &mut io);
    step(&mut l, 2_200, LinkEvent::Send { conn: 2, message: vec![1] }, &mut io);
    step(&mut l, 2_200, LinkEvent::Send { conn: 7, message: vec![1] }, &mut io);
    assert_eq!(io.queued, vec![(1, 2_000)], "dropped SENDs are not reported");
    let mut l = HelperLink::new();
    let mut io = Io::default();
    step(&mut l, 0, LinkEvent::Send { conn: 1, message: vec![1] }, &mut io);
    assert!(io.queued.is_empty(), "no helper connection");
}

#[test]
fn t15_connection_churn_keeps_state_bounded() {
    let (mut l, mut io) = connected(0);
    for c in 1..=5_000u32 {
        step(&mut l, u64::from(c), opened(c), &mut io);
        step(&mut l, u64::from(c), data(c, b"m"), &mut io);
        step(&mut l, u64::from(c), closed(c, 1), &mut io);
    }
    assert_eq!(l.connections(), Ok(0));
    assert_eq!(io.helper_closed, 0);
    step(&mut l, 6_000, opened(5_001), &mut io);
    assert_eq!(io.helper_closed, 0, "numbering continues");
    step(&mut l, 6_001, data(4_000, b"x"), &mut io);
    assert_eq!(io.helper_closed, 1, "a long-forgotten number is still refused");
}

/// §9.1: one helper connection at a time; a second is closed at once and
/// the first keeps its state.
#[test]
fn t15_second_helper_connection_leaves_the_first_alone() {
    let (mut l, mut io) = connected(2);
    assert!(l.has_helper());
    step(&mut l, 10, LinkEvent::Connected, &mut io);
    assert_eq!((io.helper_closed, io.closed.clone(), io.out.clone()), (0, vec![], vec![]), "first helper untouched");
    assert_eq!(l.connections(), Ok(2));
    step(&mut l, 11, opened(3), &mut io);
    assert_eq!(io.opened.last(), Some(&(3, 11)), "numbering continues on the first helper");
}

/// Deadlines come first for every event, WANT included.
#[test]
fn t15_deadlines_before_want() {
    // Stalled output: a changed WANT at exactly 5 s is fatal and writes nothing.
    let (mut l, mut io) = connected(1);
    step(&mut l, 0, LinkEvent::Send { conn: 1, message: vec![1; 10] }, &mut io);
    io.take_out();
    step(&mut l, 5_000, LinkEvent::Want(true), &mut io);
    assert_fatal(&io, &[1], "stalled output at a WANT");
    assert!(io.out.is_empty(), "nothing queued after the fatal deadline");
    // An overdue CLOSED: an unchanged WANT at exactly 5 s is fatal.
    let (mut l, mut io) = connected(2);
    step(&mut l, 0, LinkEvent::Close { conn: 1 }, &mut io);
    step(&mut l, 0, LinkEvent::Written(7), &mut io);
    step(&mut l, 5_000, LinkEvent::Want(false), &mut io);
    assert_fatal(&io, &[2], "overdue CLOSED at a WANT");
}
