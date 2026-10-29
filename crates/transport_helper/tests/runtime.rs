//! The helper's I/O end to end (§9.1): a fake daemon on a Unix socket and a
//! fake phone on 127.0.0.1 (a static endpoint, the only way to dial
//! loopback). OPENED, DATA both ways with §5.1 framing, CLOSE answered with
//! CLOSED(1), and a fresh start after the daemon connection ends.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener, UnixStream};
use transport_helper::endpoints::Endpoint;
use transport_helper::runtime::{run, HelperConfig, TailnetPeers};

macro_rules! t {
    ($e:expr) => {
        tokio::time::timeout(Duration::from_secs(10), $e).await.expect("timed out")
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relays_between_daemon_and_phone() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("transport.sock");
    let daemon = UnixListener::bind(&sock).unwrap();
    let phone = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = phone.local_addr().unwrap().port();
    let cfg = HelperConfig {
        daemon_socket: sock.clone(),
        mdns: false,
        static_endpoints: vec![Endpoint { addr: IpAddr::V4(Ipv4Addr::LOCALHOST), port, ifindex: 1 }],
        ble: None,
        tailnet: TailnetPeers::None,
    };
    let helper = tokio::spawn(run(cfg));

    let (mut d, _) = t!(daemon.accept()).unwrap();
    // WANT = 1: the helper dials the phone and reports OPENED(1, TCP).
    d.write_all(&frame(0x84, 0, &[1])).await.unwrap();
    let (mut p, _) = t!(phone.accept()).unwrap();
    assert_eq!(t!(read_frame(&mut d)), (0x01, 1, vec![1]));
    // Phone → daemon: one §5.1 message becomes one DATA.
    p.write_all(&[0, 3, 7, 8, 9]).await.unwrap();
    assert_eq!(t!(read_frame(&mut d)), (0x02, 1, vec![7, 8, 9]));
    // Daemon → phone: SEND gets the 2-byte length.
    d.write_all(&frame(0x81, 1, &[5, 6])).await.unwrap();
    let mut got = [0u8; 4];
    t!(p.read_exact(&mut got)).unwrap();
    assert_eq!(got, [0, 2, 5, 6]);
    // CLOSE: the phone sees EOF; the daemon gets CLOSED(1).
    d.write_all(&frame(0x82, 1, &[])).await.unwrap();
    assert_eq!(t!(read_frame(&mut d)), (0x03, 1, vec![1]));
    let mut rest = [0u8; 1];
    assert_eq!(t!(p.read(&mut rest)).unwrap(), 0);

    // A length over 16400 from a phone: CLOSED(4).
    let (mut p2, _) = t!(phone.accept()).unwrap();
    assert_eq!(t!(read_frame(&mut d)), (0x01, 2, vec![1]));
    p2.write_all(&16401u16.to_be_bytes()).await.unwrap();
    assert_eq!(t!(read_frame(&mut d)), (0x03, 2, vec![4]));

    // The daemon connection ends: the helper drops its peers and comes back
    // with numbering from 1.
    drop(d);
    let (mut d, _) = t!(daemon.accept()).unwrap();
    d.write_all(&frame(0x84, 0, &[1])).await.unwrap();
    let (_p3, _) = t!(phone.accept()).unwrap();
    assert_eq!(t!(read_frame(&mut d)), (0x01, 1, vec![1]));
    helper.abort();
}

/// Whether the helper's TCP socket from `local` to `remote` (ports on
/// 127.0.0.1) is still ESTABLISHED, from /proc/net/tcp.
fn established(local: u16, remote: u16) -> bool {
    std::fs::read_to_string("/proc/net/tcp").unwrap().lines().skip(1).any(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        f[1].ends_with(&format!(":{local:04X}")) && f[2].ends_with(&format!(":{remote:04X}")) && f[3] == "01"
    })
}

/// A phone listener whose accepted sockets have a tiny receive buffer, so a
/// phone that does not read fills the helper's output quickly.
fn slow_phone() -> TcpListener {
    use std::os::fd::AsRawFd;
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let size: libc::c_int = 1024;
    // SAFETY: a valid socket and option value.
    let rc = unsafe {
        libc::setsockopt(l.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVBUF, (&size as *const libc::c_int).cast(), 4)
    };
    assert_eq!(rc, 0);
    l.set_nonblocking(true).unwrap();
    TcpListener::from_std(l).unwrap()
}

/// §9.1: CLOSED means the socket is closed and its queued
/// bytes are gone. A phone that stops reading fills its 64 KiB output: the
/// helper reports CLOSED(3) and its socket is no longer ESTABLISHED. When the
/// daemon connection ends, every peer socket closes the same way at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closed_means_closed() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("transport.sock");
    let daemon = UnixListener::bind(&sock).unwrap();
    let phone = slow_phone();
    let port = phone.local_addr().unwrap().port();
    let ep = Endpoint { addr: IpAddr::V4(Ipv4Addr::LOCALHOST), port, ifindex: 1 };
    let helper = tokio::spawn(run(HelperConfig { daemon_socket: sock, mdns: false, static_endpoints: vec![ep], ble: None, tailnet: TailnetPeers::None }));

    let (d, _) = t!(daemon.accept()).unwrap();
    let (mut rd, mut wr) = d.into_split();
    wr.write_all(&frame(0x84, 0, &[1])).await.unwrap();
    let (_p1, helper1) = t!(phone.accept()).unwrap();
    let mut h = [0u8; 7];
    t!(rd.read_exact(&mut h)).unwrap();
    assert_eq!((h[0], &h[1..5]), (0x01, &1u32.to_be_bytes()[..]));
    rd.read_exact(&mut [0u8; 1]).await.unwrap();

    // Fill conn 1's output until the helper gives up on it.
    let send = frame(0x81, 1, &vec![42; 16400]);
    let closed = async {
        loop {
            let mut h = [0u8; 7];
            rd.read_exact(&mut h).await.unwrap();
            let mut body = vec![0u8; u16::from_be_bytes([h[5], h[6]]) as usize];
            rd.read_exact(&mut body).await.unwrap();
            if h[0] == 0x03 {
                return (u32::from_be_bytes([h[1], h[2], h[3], h[4]]), body);
            }
        }
    };
    let flood = async {
        for _ in 0..2000 {
            wr.write_all(&send).await.unwrap();
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        panic!("the 64 KiB output cap was never reached");
    };
    let got = t!(async { tokio::select! { c = closed => c, _ = flood => unreachable!() } });
    assert_eq!(got, (1, vec![3]));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!established(helper1.port(), port), "CLOSED(3) reported but the socket is still open");

    // The next dial (after the 1 s backoff): fill some output, then end the
    // daemon connection; that socket closes too, without draining.
    let (_p2, helper2) = t!(phone.accept()).unwrap();
    wr.write_all(&frame(0x81, 2, &vec![42; 16400])).await.unwrap();
    wr.write_all(&frame(0x81, 2, &vec![42; 16400])).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(established(helper2.port(), port));
    drop(rd);
    drop(wr);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!established(helper2.port(), port), "the daemon connection ended but a peer socket stayed open");
    helper.abort();
}

/// §9.1: with a daemon that stops reading, a flooding phone
/// is paused (the helper stops reading it), not allowed to overflow the
/// 1 MiB queue and reset the whole session. When the daemon reads again the
/// frames are intact.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_daemon_pauses_the_phone() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("transport.sock");
    let daemon = UnixListener::bind(&sock).unwrap();
    let phone = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = phone.local_addr().unwrap().port();
    let ep = Endpoint { addr: IpAddr::V4(Ipv4Addr::LOCALHOST), port, ifindex: 1 };
    let helper = tokio::spawn(run(HelperConfig { daemon_socket: sock, mdns: false, static_endpoints: vec![ep], ble: None, tailnet: TailnetPeers::None }));

    let (mut d, _) = t!(daemon.accept()).unwrap();
    d.write_all(&frame(0x84, 0, &[1])).await.unwrap();
    let (mut p, _) = t!(phone.accept()).unwrap();
    assert_eq!(t!(read_frame(&mut d)).0, 0x01);

    // The daemon stops reading; the phone writes maximal messages.
    let mut msg = 16400u16.to_be_bytes().to_vec();
    msg.extend(vec![42u8; 16400]);
    let flood = tokio::spawn(async move {
        for _ in 0..10_000 {
            if p.write_all(&msg).await.is_err() {
                break;
            }
        }
    });
    assert!(
        tokio::time::timeout(Duration::from_secs(3), daemon.accept()).await.is_err(),
        "the helper dropped the daemon connection instead of pausing the phone",
    );
    // Reading again: every frame is a whole DATA(1) of 16400 bytes.
    for _ in 0..100 {
        assert_eq!(t!(read_frame(&mut d)), (0x02, 1, vec![42u8; 16400]));
    }
    flood.abort();
    helper.abort();
}

/// Revision 35 (found on the test phone, where the daemon's ENROLL_ACTIVE
/// was lost): CLOSE first writes what earlier SENDs queued, so the daemon's
/// last message arrives; then the socket closes, and only then CLOSED(1).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn close_delivers_the_last_message_first() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("transport.sock");
    let daemon = UnixListener::bind(&sock).unwrap();
    let phone = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = phone.local_addr().unwrap().port();
    let ep = Endpoint { addr: IpAddr::V4(Ipv4Addr::LOCALHOST), port, ifindex: 1 };
    let helper = tokio::spawn(run(HelperConfig { daemon_socket: sock, mdns: false, static_endpoints: vec![ep], ble: None, tailnet: TailnetPeers::None }));

    let (mut d, _) = t!(daemon.accept()).unwrap();
    d.write_all(&frame(0x84, 0, &[1])).await.unwrap();
    let (mut p, helper_end) = t!(phone.accept()).unwrap();
    assert_eq!(t!(read_frame(&mut d)).0, 0x01);
    // The last message and CLOSE in one write, as the daemon ends a pairing.
    let mut both = frame(0x81, 1, &vec![9u8; 12_000]);
    both.extend(frame(0x82, 1, &[]));
    d.write_all(&both).await.unwrap();
    let mut got = Vec::new();
    t!(p.read_to_end(&mut got)).unwrap();
    let mut want = 12_000u16.to_be_bytes().to_vec();
    want.extend(vec![9u8; 12_000]);
    assert_eq!(got, want, "the message arrives whole before EOF");
    assert_eq!(t!(read_frame(&mut d)), (0x03, 1, vec![1]));
    assert!(!established(helper_end.port(), port), "CLOSED(1) only once the socket is closed");
    helper.abort();
}
