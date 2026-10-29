//! The helper's Bluetooth LE path end to end with a fake BlueZ (§9.3, §15 T16):
//! a fake daemon on a Unix socket, a fake back end that reports sightings and
//! hands out one end of a socket pair for each connection, and (where the test
//! needs it) a fake TCP phone on 127.0.0.1. The real BlueZ is exercised in the
//! disposable VM with virtual controllers, not here.
//!
//! The helper uses the real clock, so Bluetooth's first chance (up to 10 s,
//! §9.3, revision 44) shows in the run time of these tests.

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::OwnedFd;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener, UnixStream};
use tokio::sync::mpsc;
use transport_helper::ble::{AddrType, DeviceKey, Target};
use transport_helper::ble_io::{BleBackend, BleEvent, BleLink, BleSession, ConnectFuture};
use transport_helper::endpoints::Endpoint;
use transport_helper::runtime::{run, HelperConfig, TailnetPeers};

macro_rules! t {
    ($e:expr) => {
        tokio::time::timeout(Duration::from_secs(15), $e).await.expect("timed out")
    };
}

fn frame(t: u8, conn: u32, body: &[u8]) -> Vec<u8> {
    let mut v = vec![t];
    v.extend_from_slice(&conn.to_be_bytes());
    v.extend_from_slice(&(body.len() as u16).to_be_bytes());
    v.extend_from_slice(body);
    v
}

async fn read_frame(s: &mut UnixStream) -> (u8, u32, Vec<u8>) {
    let mut h = [0u8; 7];
    s.read_exact(&mut h).await.unwrap();
    let len = u16::from_be_bytes([h[5], h[6]]) as usize;
    let mut body = vec![0u8; len];
    s.read_exact(&mut body).await.unwrap();
    (h[0], u32::from_be_bytes([h[1], h[2], h[3], h[4]]), body)
}

fn target(n: u8, psm: u16) -> Target {
    Target {
        key: DeviceKey(format!("/org/bluez/hci0/dev_AA_BB_CC_DD_EE_{n:02X}")),
        addr: [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, n],
        addr_type: AddrType::Public,
        psm,
    }
}

// ------------------------------------------------------------------ fake BlueZ

#[derive(Debug, Default)]
struct FakeState {
    /// Every `discovery(on)` call, in order.
    discovery: Mutex<Vec<bool>>,
    /// Every connect the helper asked for.
    connects: Mutex<Vec<Target>>,
    /// The next this many connects fail.
    fail_connects: AtomicUsize,
    /// A back end that cannot reach BlueZ: it answers every window start
    /// with `Unavailable`.
    dead: std::sync::atomic::AtomicBool,
    /// The test's end of each connection made.
    peers: Mutex<VecDeque<std::os::unix::net::UnixStream>>,
    events: Mutex<Option<mpsc::UnboundedSender<BleEvent>>>,
}

#[derive(Debug, Clone, Default)]
struct FakeBle(Arc<FakeState>);

impl FakeBle {
    fn sight(&self, t: Target) {
        let tx = self.0.events.lock().unwrap();
        tx.as_ref().expect("the helper opened the back end").send(BleEvent::Sighting(t)).unwrap();
    }
    fn discovery_log(&self) -> Vec<bool> {
        self.0.discovery.lock().unwrap().clone()
    }
    async fn wait_discovery(&self, calls: usize) {
        let start = Instant::now();
        while self.discovery_log().len() < calls {
            assert!(start.elapsed() < Duration::from_secs(15), "no discovery call #{calls}: {:?}", self.discovery_log());
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    async fn next_peer(&self) -> UnixStream {
        let start = Instant::now();
        loop {
            if let Some(s) = self.0.peers.lock().unwrap().pop_front() {
                s.set_nonblocking(true).unwrap();
                return UnixStream::from_std(s).unwrap();
            }
            assert!(start.elapsed() < Duration::from_secs(15), "no connection was made");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

struct FakeLink(Arc<FakeState>);

impl BleLink for FakeLink {
    fn discovery(&self, on: bool) {
        self.0.discovery.lock().unwrap().push(on);
        if on && self.0.dead.load(Ordering::SeqCst) {
            if let Some(tx) = self.0.events.lock().unwrap().as_ref() {
                let _ = tx.send(BleEvent::Unavailable);
            }
        }
    }
    fn connect(&self, target: Target) -> ConnectFuture {
        let st = Arc::clone(&self.0);
        Box::pin(async move {
            st.connects.lock().unwrap().push(target);
            if st.fail_connects.load(Ordering::SeqCst) > 0 {
                st.fail_connects.fetch_sub(1, Ordering::SeqCst);
                return Err(io::Error::from(io::ErrorKind::ConnectionRefused));
            }
            let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
            a.set_nonblocking(true).unwrap();
            st.peers.lock().unwrap().push_back(b);
            Ok(OwnedFd::from(a))
        }) as Pin<Box<dyn Future<Output = io::Result<OwnedFd>> + Send>>
    }
}

impl BleBackend for FakeBle {
    fn open(&self) -> BleSession {
        let (tx, rx) = mpsc::unbounded_channel();
        *self.0.events.lock().unwrap() = Some(tx);
        BleSession { link: Arc::new(FakeLink(Arc::clone(&self.0))), events: rx }
    }
}

fn config(sock: std::path::PathBuf, ble: &FakeBle, tcp: Vec<Endpoint>) -> HelperConfig {
    HelperConfig { daemon_socket: sock, mdns: false, static_endpoints: tcp, ble: Some(Arc::new(ble.clone())), tailnet: TailnetPeers::None }
}

// ----------------------------------------------------------------------- tests

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t16_ble_relays_between_daemon_and_phone() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("transport.sock");
    let daemon = UnixListener::bind(&sock).unwrap();
    let ble = FakeBle::default();
    let helper = tokio::spawn(run(config(sock, &ble, vec![])));

    let (mut d, _) = t!(daemon.accept()).unwrap();
    d.write_all(&frame(0x84, 0, &[1])).await.unwrap();
    let wanted = Instant::now();
    // Bluetooth goes first: the first window opens at once (§9.3, revision 44).
    ble.wait_discovery(1).await;
    assert!(wanted.elapsed() < Duration::from_millis(1000), "opened after {:?}", wanted.elapsed());
    assert_eq!(ble.discovery_log(), vec![true]);

    ble.sight(target(1, 0x85));
    // OPENED names Bluetooth LE.
    assert_eq!(t!(read_frame(&mut d)), (0x01, 1, vec![2]));
    let mut p = ble.next_peer().await;
    assert_eq!(ble.0.connects.lock().unwrap().as_slice(), &[target(1, 0x85)]);
    // Discovery stops once a connection is established.
    ble.wait_discovery(2).await;
    assert_eq!(ble.discovery_log(), vec![true, false]);

    // Phone → daemon: one §5.1 message is one DATA; the phone may split writes.
    p.write_all(&[0, 3, 7]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    p.write_all(&[8, 9]).await.unwrap();
    assert_eq!(t!(read_frame(&mut d)), (0x02, 1, vec![7, 8, 9]));
    // Daemon → phone: SEND gets the 2-byte length.
    d.write_all(&frame(0x81, 1, &[5, 6])).await.unwrap();
    let mut got = [0u8; 4];
    t!(p.read_exact(&mut got)).unwrap();
    assert_eq!(got, [0, 2, 5, 6]);
    // CLOSE: the phone sees the end of the stream; the daemon gets CLOSED(1).
    d.write_all(&frame(0x82, 1, &[])).await.unwrap();
    assert_eq!(t!(read_frame(&mut d)), (0x03, 1, vec![1]));
    assert_eq!(t!(p.read(&mut [0u8; 1])).unwrap(), 0);
    helper.abort();
}

/// Revision 44: Bluetooth goes first. A window opens as soon as the daemon
/// wants a session, and a phone listening on TCP is dialled only when that
/// window has ended without a Bluetooth connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t16_tcp_waits_for_the_first_bluetooth_window() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("transport.sock");
    let daemon = UnixListener::bind(&sock).unwrap();
    let phone = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = phone.local_addr().unwrap().port();
    let ble = FakeBle::default();
    let ep = Endpoint { addr: IpAddr::V4(Ipv4Addr::LOCALHOST), port, ifindex: 1 };
    let helper = tokio::spawn(run(config(sock, &ble, vec![ep])));

    let (mut d, _) = t!(daemon.accept()).unwrap();
    d.write_all(&frame(0x84, 0, &[1])).await.unwrap();
    let start = Instant::now();
    tokio::time::timeout(Duration::from_secs(1), ble.wait_discovery(1)).await.expect("the window opens at once");
    let (_p, _) = t!(phone.accept()).unwrap();
    assert!(start.elapsed() >= Duration::from_millis(9_500), "TCP dialled after {:?}", start.elapsed());
    assert_eq!(t!(read_frame(&mut d)), (0x01, 1, vec![1]));
    assert_eq!(ble.discovery_log(), vec![true, false]);
    helper.abort();
}

/// With the phone on both, Bluetooth wins: TCP is never dialled before the
/// Bluetooth session is ready and the daemon stops wanting one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t16_a_phone_on_bluetooth_and_tcp_is_reached_over_bluetooth() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("transport.sock");
    let daemon = UnixListener::bind(&sock).unwrap();
    let phone = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = phone.local_addr().unwrap().port();
    let ble = FakeBle::default();
    let ep = Endpoint { addr: IpAddr::V4(Ipv4Addr::LOCALHOST), port, ifindex: 1 };
    let helper = tokio::spawn(run(config(sock, &ble, vec![ep])));

    let (mut d, _) = t!(daemon.accept()).unwrap();
    d.write_all(&frame(0x84, 0, &[1])).await.unwrap();
    ble.wait_discovery(1).await;
    ble.sight(target(1, 0x85));
    assert_eq!(t!(read_frame(&mut d)), (0x01, 1, vec![2]), "OPENED over Bluetooth");
    tokio::time::sleep(Duration::from_millis(1_000)).await;
    d.write_all(&frame(0x83, 1, &[])).await.unwrap();
    d.write_all(&frame(0x84, 0, &[0])).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(1_500), phone.accept()).await.is_err(),
        "TCP was dialled while Bluetooth had its first chance"
    );
    helper.abort();
}

/// A Bluetooth connection that never becomes ready holds TCP for at most
/// 15 s from the start of the first window (§9.3, revision 44).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t16_the_first_chance_ends_after_fifteen_seconds() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("transport.sock");
    let daemon = UnixListener::bind(&sock).unwrap();
    let (phone, ep) = bound_phone().await;
    let ble = FakeBle::default();
    let helper = tokio::spawn(run(config(sock, &ble, vec![ep])));

    let (mut d, _) = t!(daemon.accept()).unwrap();
    d.write_all(&frame(0x84, 0, &[1])).await.unwrap();
    ble.wait_discovery(1).await;
    let opened = Instant::now();
    ble.sight(target(1, 0x85));
    assert_eq!(t!(read_frame(&mut d)), (0x01, 1, vec![2]));
    // The daemon never says READY for the Bluetooth connection.
    let (_tcp, _) = tokio::time::timeout(Duration::from_secs(20), phone.accept()).await.expect("TCP never dialled").unwrap();
    let held = opened.elapsed();
    assert!(held >= Duration::from_millis(14_500) && held < Duration::from_millis(16_500), "TCP held for {held:?}");
    helper.abort();
}

/// Bluetooth reported unavailable (D-Bus or BlueZ missing) does not hold TCP.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t16_unavailable_bluetooth_does_not_delay_tcp() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("transport.sock");
    let daemon = UnixListener::bind(&sock).unwrap();
    let phone = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = phone.local_addr().unwrap().port();
    let ble = FakeBle::default();
    let ep = Endpoint { addr: IpAddr::V4(Ipv4Addr::LOCALHOST), port, ifindex: 1 };
    let helper = tokio::spawn(run(config(sock, &ble, vec![ep])));

    let (mut d, _) = t!(daemon.accept()).unwrap();
    while ble.0.events.lock().unwrap().is_none() {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    d.write_all(&frame(0x84, 0, &[1])).await.unwrap();
    ble.wait_discovery(1).await;
    let start = Instant::now();
    ble.0.events.lock().unwrap().as_ref().unwrap().send(BleEvent::Unavailable).unwrap();
    let (_p, _) = t!(phone.accept()).unwrap();
    assert!(start.elapsed() < Duration::from_secs(2), "TCP waited {:?}", start.elapsed());
    helper.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t16_want_zero_stops_discovery_but_closes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("transport.sock");
    let daemon = UnixListener::bind(&sock).unwrap();
    let ble = FakeBle::default();
    let helper = tokio::spawn(run(config(sock, &ble, vec![])));

    let (mut d, _) = t!(daemon.accept()).unwrap();
    d.write_all(&frame(0x84, 0, &[1])).await.unwrap();
    ble.wait_discovery(1).await;
    d.write_all(&frame(0x84, 0, &[0])).await.unwrap();
    ble.wait_discovery(2).await;
    assert_eq!(ble.discovery_log(), vec![true, false]);
    // A sighting after the window is ignored: nothing is dialled.
    ble.sight(target(1, 0x85));
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(ble.0.connects.lock().unwrap().is_empty());
    helper.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t16_a_failed_connect_is_retried_after_one_second() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("transport.sock");
    let daemon = UnixListener::bind(&sock).unwrap();
    let ble = FakeBle::default();
    ble.0.fail_connects.store(1, Ordering::SeqCst);
    let helper = tokio::spawn(run(config(sock, &ble, vec![])));

    let (mut d, _) = t!(daemon.accept()).unwrap();
    d.write_all(&frame(0x84, 0, &[1])).await.unwrap();
    ble.wait_discovery(1).await;
    ble.sight(target(1, 0x85));
    let first = Instant::now();
    assert_eq!(t!(read_frame(&mut d)), (0x01, 1, vec![2]));
    assert_eq!(ble.0.connects.lock().unwrap().len(), 2, "one refused, one made");
    assert!(first.elapsed() >= Duration::from_millis(900), "the retry waited {:?}", first.elapsed());
    helper.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t16_a_psm_outside_the_range_is_never_dialled() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("transport.sock");
    let daemon = UnixListener::bind(&sock).unwrap();
    let ble = FakeBle::default();
    let helper = tokio::spawn(run(config(sock, &ble, vec![])));

    let (mut d, _) = t!(daemon.accept()).unwrap();
    d.write_all(&frame(0x84, 0, &[1])).await.unwrap();
    ble.wait_discovery(1).await;
    ble.sight(target(1, 0x0040));
    ble.sight(target(2, 0x0100));
    ble.sight(target(3, 0));
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(ble.0.connects.lock().unwrap().is_empty(), "{:?}", ble.0.connects.lock().unwrap());
    // A good one is still dialled.
    ble.sight(target(4, 0x00FF));
    assert_eq!(t!(read_frame(&mut d)), (0x01, 1, vec![2]));
    assert_eq!(ble.0.connects.lock().unwrap().len(), 1);
    helper.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t16_an_unavailable_back_end_is_harmless() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("transport.sock");
    let daemon = UnixListener::bind(&sock).unwrap();
    let phone = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = phone.local_addr().unwrap().port();
    let ble = FakeBle::default();
    let ep = Endpoint { addr: IpAddr::V4(Ipv4Addr::LOCALHOST), port, ifindex: 1 };
    let helper = tokio::spawn(run(config(sock, &ble, vec![ep])));

    let (mut d, _) = t!(daemon.accept()).unwrap();
    // BlueZ is missing: the back end answers the window with Unavailable, and
    // the helper goes on with TCP at once (review BTF-02).
    ble.0.dead.store(true, Ordering::SeqCst);
    d.write_all(&frame(0x84, 0, &[1])).await.unwrap();
    let asked = Instant::now();
    let (_p, _) = t!(phone.accept()).unwrap();
    assert!(asked.elapsed() < Duration::from_secs(2), "TCP waited {:?}", asked.elapsed());
    assert_eq!(t!(read_frame(&mut d)), (0x01, 1, vec![1]));
    helper.abort();
}

/// Opens a Bluetooth connection (conn 1) in the first window, then ends the
/// first chance with WANT 0 and 1 inside the 20 s pause, so the helper dials
/// TCP while the Bluetooth connection is still open: conn 2 over TCP.
async fn bluetooth_then_tcp(
    d: &mut UnixStream,
    ble: &FakeBle,
    phone: &TcpListener,
    bt_ready: bool,
) -> (UnixStream, tokio::net::TcpStream) {
    d.write_all(&frame(0x84, 0, &[1])).await.unwrap();
    ble.wait_discovery(1).await;
    ble.sight(target(1, 0x85));
    assert_eq!(t!(read_frame(d)), (0x01, 1, vec![2]));
    let p = ble.next_peer().await;
    if bt_ready {
        d.write_all(&frame(0x83, 1, &[])).await.unwrap();
    }
    // Two separate reads: WANT 0 and 1 in one read would count as one change
    // (review BTF-01).
    d.write_all(&frame(0x84, 0, &[0])).await.unwrap();
    tokio::time::sleep(Duration::from_millis(400)).await;
    d.write_all(&frame(0x84, 0, &[1])).await.unwrap();
    let asked = Instant::now();
    let (tcp, _) = t!(phone.accept()).unwrap();
    assert!(asked.elapsed() < Duration::from_secs(2), "TCP dialled after {:?}: the first chance was not over", asked.elapsed());
    assert_eq!(t!(read_frame(d)), (0x01, 2, vec![1]));
    (p, tcp)
}

async fn bound_phone() -> (TcpListener, Endpoint) {
    let phone = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = phone.local_addr().unwrap().port();
    (phone, Endpoint { addr: IpAddr::V4(Ipv4Addr::LOCALHOST), port, ifindex: 1 })
}

/// A TCP session that becomes ready closes a Bluetooth connection not yet
/// ready (§9.3): the helper reports CLOSED(1) and closes its socket.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t16_a_ready_tcp_session_closes_the_bluetooth_connection() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("transport.sock");
    let daemon = UnixListener::bind(&sock).unwrap();
    let (phone, ep) = bound_phone().await;
    let ble = FakeBle::default();
    let helper = tokio::spawn(run(config(sock, &ble, vec![ep])));

    let (mut d, _) = t!(daemon.accept()).unwrap();
    let (mut p, _tcp) = bluetooth_then_tcp(&mut d, &ble, &phone, false).await;
    d.write_all(&frame(0x83, 2, &[])).await.unwrap();
    assert_eq!(t!(read_frame(&mut d)), (0x03, 1, vec![1]), "Bluetooth connection 1 closed by the helper");
    assert_eq!(t!(p.read(&mut [0u8; 1])).unwrap(), 0, "and its socket is closed");
    helper.abort();
}

/// Revision 44: a TCP READY keeps a ready Bluetooth connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t16_a_ready_tcp_session_keeps_a_ready_bluetooth_connection() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("transport.sock");
    let daemon = UnixListener::bind(&sock).unwrap();
    let (phone, ep) = bound_phone().await;
    let ble = FakeBle::default();
    let helper = tokio::spawn(run(config(sock, &ble, vec![ep])));

    let (mut d, _) = t!(daemon.accept()).unwrap();
    let (mut p, _tcp) = bluetooth_then_tcp(&mut d, &ble, &phone, true).await;
    d.write_all(&frame(0x83, 2, &[])).await.unwrap();
    tokio::time::sleep(Duration::from_millis(600)).await;
    d.write_all(&frame(0x81, 1, &[7])).await.unwrap();
    let mut got = [0u8; 3];
    t!(p.read_exact(&mut got)).unwrap();
    assert_eq!(got, [0, 1, 7], "the Bluetooth connection still carries the daemon's frames");
    helper.abort();
}

/// Revision 44: a Bluetooth READY closes a TCP connection not yet ready.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t16_a_ready_bluetooth_session_closes_tcp_connections_not_yet_ready() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("transport.sock");
    let daemon = UnixListener::bind(&sock).unwrap();
    let (phone, ep) = bound_phone().await;
    let ble = FakeBle::default();
    let helper = tokio::spawn(run(config(sock, &ble, vec![ep])));

    let (mut d, _) = t!(daemon.accept()).unwrap();
    let (_p, mut tcp) = bluetooth_then_tcp(&mut d, &ble, &phone, false).await;
    d.write_all(&frame(0x83, 1, &[])).await.unwrap();
    assert_eq!(t!(read_frame(&mut d)), (0x03, 2, vec![1]), "TCP connection 2 closed by the helper");
    assert_eq!(t!(tcp.read(&mut [0u8; 1])).unwrap(), 0, "and its socket is closed");
    helper.abort();
}

/// A Bluetooth session that becomes ready with no TCP connection closes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t16_a_ready_bluetooth_session_closes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("transport.sock");
    let daemon = UnixListener::bind(&sock).unwrap();
    let ble = FakeBle::default();
    let helper = tokio::spawn(run(config(sock, &ble, vec![])));

    let (mut d, _) = t!(daemon.accept()).unwrap();
    d.write_all(&frame(0x84, 0, &[1])).await.unwrap();
    ble.wait_discovery(1).await;
    ble.sight(target(1, 0x85));
    assert_eq!(t!(read_frame(&mut d)), (0x01, 1, vec![2]));
    let mut p = ble.next_peer().await;
    d.write_all(&frame(0x83, 1, &[])).await.unwrap();
    tokio::time::sleep(Duration::from_millis(600)).await;
    // Still open: a write from the daemon still reaches the phone.
    d.write_all(&frame(0x81, 1, &[1])).await.unwrap();
    let mut got = [0u8; 3];
    t!(p.read_exact(&mut got)).unwrap();
    assert_eq!(got, [0, 1, 1]);
    helper.abort();
}
