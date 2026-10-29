//! The helper's end of the helper socket, docs/protocol_v2.md §15 T15
//! (§9.1): numbering, the 16-connection limit, DATA and CLOSED toward the
//! daemon, SEND/CLOSE/READY/WANT from it, races on forgotten connections,
//! and teardown. Expected frames are built by hand here.

use transport_codec::transport_v2::{TransportFrame, TransportType};
use transport_helper::side::{HelperEvent, HelperIo, HelperSide};

#[derive(Default)]
struct Io {
    daemon: Vec<u8>,
    daemon_closed: usize,
    peer_writes: Vec<(u32, Vec<u8>)>,
    peer_closes: Vec<u32>,
    peer_finishes: Vec<u32>,
    all_closed: usize,
    good: Vec<u32>,
    want: Vec<bool>,
}

impl HelperIo for Io {
    fn to_daemon(&mut self, bytes: &[u8]) {
        self.daemon.extend_from_slice(bytes);
    }
    fn close_daemon(&mut self) {
        self.daemon_closed += 1;
    }
    fn peer_write(&mut self, conn: u32, bytes: &[u8]) {
        self.peer_writes.push((conn, bytes.to_vec()));
    }
    fn peer_close(&mut self, conn: u32) {
        self.peer_closes.push(conn);
    }
    fn peer_close_after_writes(&mut self, conn: u32) {
        self.peer_finishes.push(conn);
    }
    fn close_all_peers(&mut self) {
        self.all_closed += 1;
    }
    fn good_endpoint(&mut self, conn: u32) {
        self.good.push(conn);
    }
    fn want(&mut self, want: bool) {
        self.want.push(want);
    }
}

fn frame(t: u8, conn: u32, body: &[u8]) -> Vec<u8> {
    let mut v = vec![t];
    v.extend_from_slice(&conn.to_be_bytes());
    v.extend_from_slice(&(body.len() as u16).to_be_bytes());
    v.extend_from_slice(body);
    v
}

fn from_daemon(frame_type: TransportType, conn: u32, body: &[u8]) -> HelperEvent {
    HelperEvent::DaemonFrame(TransportFrame { frame_type, conn, body: body.to_vec() })
}

fn step(h: &mut HelperSide, ev: HelperEvent, io: &mut Io) {
    h.step(ev, io).unwrap_or_else(|e| panic!("{e:?}"));
}

/// Connected to the daemon, with `n` peers connected (numbers 1..=n) and
/// their `OPENED` frames written.
fn with_peers(n: u32) -> (HelperSide, Io) {
    let mut h = HelperSide::new();
    let mut io = Io::default();
    step(&mut h, HelperEvent::DaemonConnected, &mut io);
    for want in 1..=n {
        assert_eq!(h.peer_connected(&mut io), Ok(Some(want)));
    }
    // The OPENED frames have been written: nothing is queued toward the daemon.
    let written = io.daemon.len();
    step(&mut h, HelperEvent::DaemonWritten(written), &mut io);
    io.daemon.clear();
    (h, io)
}

#[test]
fn t15_helper_numbering_and_opened() {
    let mut h = HelperSide::new();
    let mut io = Io::default();
    assert_eq!(h.can_open(), Ok(false), "no daemon connection yet");
    assert_eq!(h.peer_connected(&mut io), Ok(None));
    step(&mut h, HelperEvent::DaemonConnected, &mut io);
    assert_eq!(h.peer_connected(&mut io), Ok(Some(1)));
    assert_eq!(h.peer_connected(&mut io), Ok(Some(2)));
    let mut want = frame(0x01, 1, &[1]);
    want.extend(frame(0x01, 2, &[1]));
    assert_eq!(io.daemon, want, "OPENED with kind 1, numbered in order");
}

#[test]
fn t15_helper_sixteen_until_closed() {
    let (mut h, mut io) = with_peers(16);
    assert_eq!(h.can_open(), Ok(false));
    assert_eq!(h.peer_connected(&mut io), Ok(None), "a 17th is never opened");
    step(&mut h, HelperEvent::PeerEnded { conn: 3, reason: 1 }, &mut io);
    assert_eq!(io.daemon, frame(0x03, 3, &[1]), "CLOSED(1) for a peer that closed");
    assert_eq!(h.can_open(), Ok(true));
    assert_eq!(h.peer_connected(&mut io), Ok(Some(17)), "numbers are never reused");
}

#[test]
fn t15_helper_peer_traffic() {
    let (mut h, mut io) = with_peers(2);
    step(&mut h, HelperEvent::PeerMessage { conn: 1, message: vec![9; 100] }, &mut io);
    assert_eq!(io.daemon, frame(0x02, 1, &[9; 100]), "one DATA per Noise message");
    io.daemon.clear();
    step(&mut h, HelperEvent::PeerOverCap { conn: 2 }, &mut io);
    assert_eq!(io.peer_closes, vec![2]);
    assert_eq!(io.daemon, frame(0x03, 2, &[4]), "CLOSED(4) over the §5.1 caps");
    io.daemon.clear();
    step(&mut h, HelperEvent::PeerEnded { conn: 1, reason: 3 }, &mut io);
    assert_eq!(io.daemon, frame(0x03, 1, &[3]), "CLOSED(3) buffer full");
    assert_eq!(io.daemon_closed, 0);
}

#[test]
fn t15_helper_daemon_commands() {
    let (mut h, mut io) = with_peers(2);
    step(&mut h, from_daemon(TransportType::Send, 1, &[5; 48]), &mut io);
    let mut framed = vec![0, 48];
    framed.extend([5; 48]);
    assert_eq!(io.peer_writes, vec![(1, framed)], "SEND gets the 2-byte §5.1 length");
    step(&mut h, from_daemon(TransportType::Ready, 1, &[]), &mut io);
    assert_eq!(io.good, vec![1]);
    step(&mut h, from_daemon(TransportType::Want, 0, &[1]), &mut io);
    step(&mut h, from_daemon(TransportType::Want, 0, &[0]), &mut io);
    assert_eq!(io.want, vec![true, false]);
    // Revision 35: CLOSE first writes what earlier SENDs queued (the
    // daemon's last message must arrive), and CLOSED(1) follows only once the
    // socket is closed, whatever ended the writing.
    step(&mut h, from_daemon(TransportType::Close, 2, &[]), &mut io);
    assert_eq!(io.peer_finishes, vec![2]);
    assert!(io.peer_closes.is_empty() && io.daemon.is_empty(), "no CLOSED while the socket is open");
    step(&mut h, HelperEvent::PeerEnded { conn: 2, reason: 2 }, &mut io);
    assert_eq!(io.daemon, frame(0x03, 2, &[1]), "CLOSE answered with CLOSED(1)");
    assert_eq!(h.can_open(), Ok(true));
}

/// Revision 35: a connection closing after CLOSE still counts toward the
/// 16 until its CLOSED; the daemon's later SEND, READY, or CLOSE for it are
/// ignored; and whatever ends it is reported as CLOSED(1), once.
#[test]
fn t15_helper_closing_connection() {
    let (mut h, mut io) = with_peers(16);
    step(&mut h, from_daemon(TransportType::Close, 5, &[]), &mut io);
    assert_eq!(h.can_open(), Ok(false), "still open until CLOSED");
    for (t, body) in [(TransportType::Send, vec![1]), (TransportType::Ready, vec![]), (TransportType::Close, vec![])] {
        step(&mut h, from_daemon(t, 5, &body), &mut io);
    }
    assert!(io.peer_writes.is_empty() && io.good.is_empty() && io.daemon_closed == 0);
    assert_eq!(io.peer_finishes, vec![5], "one finish only");
    step(&mut h, HelperEvent::PeerOverCap { conn: 5 }, &mut io);
    assert_eq!(io.daemon, frame(0x03, 5, &[1]));
    step(&mut h, HelperEvent::PeerEnded { conn: 5, reason: 1 }, &mut io);
    assert_eq!(io.daemon, frame(0x03, 5, &[1]), "no second CLOSED");
    assert_eq!(h.can_open(), Ok(true));
}

#[test]
fn t15_helper_races_and_never_opened() {
    // Forgotten connection: the daemon's frames crossed our CLOSED.
    let (mut h, mut io) = with_peers(2);
    step(&mut h, HelperEvent::PeerEnded { conn: 1, reason: 1 }, &mut io);
    for (t, body) in [(TransportType::Send, vec![1]), (TransportType::Ready, vec![]), (TransportType::Close, vec![])] {
        step(&mut h, from_daemon(t, 1, &body), &mut io);
    }
    assert!(io.peer_writes.is_empty() && io.good.is_empty() && io.daemon_closed == 0, "races ignored");
    assert_eq!(io.daemon, frame(0x03, 1, &[1]), "no second CLOSED for a forgotten connection");

    // Never opened: fatal.
    for t in [TransportType::Send, TransportType::Ready, TransportType::Close] {
        let (mut h, mut io) = with_peers(2);
        let body = if t == TransportType::Send { vec![1] } else { vec![] };
        step(&mut h, from_daemon(t, 3, &body), &mut io);
        assert_eq!((io.daemon_closed, io.all_closed), (1, 1), "{t:?} for a never-opened connection");
    }
}

#[test]
fn t15_helper_teardown_and_fresh_start() {
    for (what, ev) in [("EOF", HelperEvent::DaemonEof), ("invalid", HelperEvent::DaemonInvalid)] {
        let (mut h, mut io) = with_peers(3);
        step(&mut h, ev, &mut io);
        assert_eq!(io.all_closed, 1, "{what}: every peer closed");
        if what == "invalid" {
            assert_eq!(io.daemon_closed, 1, "invalid input closes the daemon connection");
        }
        assert_eq!(h.can_open(), Ok(false), "{what}: nothing until the daemon is back");
        step(&mut h, HelperEvent::DaemonConnected, &mut io);
        assert_eq!(h.peer_connected(&mut io), Ok(Some(1)), "{what}: numbering restarts at 1");
    }
}

#[test]
fn t15_helper_peer_output_bounded_at_64_kib() {
    let (mut h, mut io) = with_peers(1);
    // 4 SENDs of 16400 bytes: 4 x 16402 = 65608 > 65536, so the fourth overflows.
    for i in 0..3 {
        step(&mut h, from_daemon(TransportType::Send, 1, &vec![0; 16400]), &mut io);
        assert!(io.peer_closes.is_empty(), "SEND {i} fits");
    }
    step(&mut h, from_daemon(TransportType::Send, 1, &vec![0; 16400]), &mut io);
    assert_eq!(io.peer_closes, vec![1], "over 64 KiB for one peer");
    assert_eq!(io.daemon, frame(0x03, 1, &[3]), "CLOSED(3)");

    // Written bytes make room.
    let (mut h, mut io) = with_peers(1);
    for _ in 0..3 {
        step(&mut h, from_daemon(TransportType::Send, 1, &vec![0; 16400]), &mut io);
    }
    step(&mut h, HelperEvent::PeerWritten { conn: 1, bytes: 16402 }, &mut io);
    step(&mut h, from_daemon(TransportType::Send, 1, &vec![0; 16400]), &mut io);
    assert!(io.peer_closes.is_empty());
}

#[test]
fn t15_helper_stops_reading_peers_when_the_daemon_queue_fills() {
    let (mut h, mut io) = with_peers(1);
    assert_eq!(h.read_peers(), Ok(true));
    // Each DATA of 16400 bytes queues 16407; 63 fit with room for another
    // (63 x 16407 = 1033641; + 16407 = 1050048 > 1048576).
    for _ in 0..62 {
        step(&mut h, HelperEvent::PeerMessage { conn: 1, message: vec![0; 16400] }, &mut io);
    }
    assert_eq!(h.read_peers(), Ok(true), "62 queued: another fits");
    step(&mut h, HelperEvent::PeerMessage { conn: 1, message: vec![0; 16400] }, &mut io);
    assert_eq!(h.read_peers(), Ok(false), "63 queued: a maximal frame no longer fits");
    step(&mut h, HelperEvent::DaemonWritten(16407), &mut io);
    assert_eq!(h.read_peers(), Ok(true), "drained");
}

#[test]
fn t15_helper_number_exhaustion_restarts() {
    let (mut h, mut io) = with_peers(1);
    h.skip_numbers_for_test(0xFFFF_FFFF).unwrap();
    assert_eq!(h.peer_connected(&mut io), Ok(Some(0xFFFF_FFFF)));
    assert_eq!(h.peer_connected(&mut io), Ok(None), "no number left");
    assert_eq!((io.daemon_closed, io.all_closed), (1, 1), "closes and starts again");
    step(&mut h, HelperEvent::DaemonConnected, &mut io);
    assert_eq!(h.peer_connected(&mut io), Ok(Some(1)));
}

#[test]
fn t15_helper_peer_output_counts_the_length_prefix() {
    // 4 SENDs of 16382 bytes are 4 x 16384 = 65536 framed bytes: exactly 64 KiB.
    let (mut h, mut io) = with_peers(1);
    for _ in 0..4 {
        step(&mut h, from_daemon(TransportType::Send, 1, &vec![0; 16382]), &mut io);
    }
    assert!(io.peer_closes.is_empty(), "exactly 64 KiB fits");
    // One more byte (3 framed bytes) exceeds it; counting only the messages
    // (65528 + 1) would not.
    step(&mut h, from_daemon(TransportType::Send, 1, &[0]), &mut io);
    assert_eq!(io.peer_closes, vec![1], "the 2-byte length counts");
}

#[test]
fn t16_opened_names_the_carrier_and_the_numbering_is_shared() {
    use transport_helper::side::{KIND_BLE, KIND_TCP};
    let mut h = HelperSide::new();
    let mut io = Io::default();
    step(&mut h, HelperEvent::DaemonConnected, &mut io);
    assert_eq!(h.peer_connected(&mut io), Ok(Some(1)));
    assert_eq!(h.peer_connected_kind(KIND_BLE, &mut io), Ok(Some(2)));
    assert_eq!(h.peer_connected_kind(KIND_TCP, &mut io), Ok(Some(3)));
    let mut expect = frame(0x01, 1, &[1]);
    expect.extend(frame(0x01, 2, &[2]));
    expect.extend(frame(0x01, 3, &[1]));
    assert_eq!(io.daemon, expect, "OPENED: kind 1 for TCP, 2 for Bluetooth LE (§9.1)");
}

#[test]
fn t16_a_bluetooth_connection_closed_by_the_helper_is_reported_closed_1() {
    // The helper's own decision (a TCP session became ready, §9.3): it drops the
    // socket and the side reports it like any connection that ended.
    use transport_helper::side::KIND_BLE;
    let mut h = HelperSide::new();
    let mut io = Io::default();
    step(&mut h, HelperEvent::DaemonConnected, &mut io);
    assert_eq!(h.peer_connected_kind(KIND_BLE, &mut io), Ok(Some(1)));
    io.daemon.clear();
    step(&mut h, HelperEvent::PeerEnded { conn: 1, reason: 1 }, &mut io);
    assert_eq!(io.daemon, frame(0x03, 1, &[1]));
}
