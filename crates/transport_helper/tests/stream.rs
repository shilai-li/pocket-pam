//! The helper's carrier-agnostic peer stream and the LE L2CAP socket address,
//! docs/protocol_v2.md §9.1 and §9.3. A stream socket pair stands in for the
//! L2CAP channel (no Bluetooth is needed); the real channel is tested in the
//! VM with virtual controllers.

use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::time::Duration;

use transport_helper::ble::{AddrType, Target, DeviceKey};
use transport_helper::l2cap::{le_type, sockaddr};
use transport_helper::stream::PeerStream;

fn pair() -> (PeerStream, UnixStream) {
    let (a, b) = UnixStream::pair().unwrap();
    a.set_nonblocking(true).unwrap();
    (PeerStream::from_fd(OwnedFd::from(a)).unwrap(), b)
}

#[tokio::test]
async fn t16_a_fd_stream_reads_what_the_peer_wrote() {
    use std::io::Write;
    let (s, mut peer) = pair();
    peer.write_all(b"hello").unwrap();
    s.readable().await.unwrap();
    let mut buf = [0u8; 16];
    let n = s.try_read(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"hello");
}

#[tokio::test]
async fn t16_a_fd_stream_would_block_and_wakes_when_data_arrives() {
    use std::io::Write;
    let (s, mut peer) = pair();
    let mut buf = [0u8; 8];
    assert_eq!(s.try_read(&mut buf).unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
    let writer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        peer.write_all(b"x").unwrap();
        peer
    });
    tokio::time::timeout(Duration::from_secs(2), s.readable()).await.expect("woken by the write").unwrap();
    assert_eq!(s.try_read(&mut buf).unwrap(), 1);
    drop(writer.join().unwrap());
    // The peer closed: end of stream is a read of 0.
    tokio::time::timeout(Duration::from_secs(2), s.readable()).await.unwrap().unwrap();
    assert_eq!(s.try_read(&mut buf).unwrap(), 0);
}

#[tokio::test]
async fn t16_a_fd_stream_writes_and_a_full_buffer_is_would_block() {
    use std::io::Read;
    let (s, mut peer) = pair();
    s.writable().await.unwrap();
    assert_eq!(s.try_write(b"abc").unwrap(), 3);
    let mut got = [0u8; 3];
    peer.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"abc");
    // Fill the socket buffer: a write must end in WouldBlock, never block.
    let chunk = [0u8; 65536];
    let mut total = 0usize;
    loop {
        match s.try_write(&chunk) {
            Ok(n) => total += n,
            Err(e) => {
                assert_eq!(e.kind(), std::io::ErrorKind::WouldBlock);
                break;
            }
        }
        assert!(total < 64 << 20, "the buffer never filled");
    }
}

#[tokio::test]
async fn t16_close_now_ends_the_stream_for_the_peer() {
    use std::io::Read;
    let (s, mut peer) = pair();
    s.close_now();
    let mut buf = [0u8; 1];
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    assert_eq!(peer.read(&mut buf).unwrap(), 0, "the peer sees the end of the stream at once");
}

#[test]
fn t16_the_l2cap_address_is_little_endian_and_reversed() {
    let a = sockaddr([0x00, 0xAA, 0x01, 0x01, 0x00, 0x01], AddrType::Public, 0x0085);
    assert_eq!(a.family, libc::AF_BLUETOOTH as libc::sa_family_t);
    assert_eq!(a.psm, 0x0085u16.to_le());
    assert_eq!(a.bdaddr, [0x01, 0x00, 0x01, 0x01, 0xAA, 0x00], "least significant byte first");
    assert_eq!(a.cid, 0, "a PSM connection, not a fixed channel");
    assert_eq!(a.bdaddr_type, 1);
    assert_eq!(le_type(AddrType::Random), 2);
    assert_eq!(std::mem::size_of_val(&a), 14, "the kernel's struct sockaddr_l2");
}

#[test]
fn t16_a_target_keeps_the_printed_address_order() {
    let t = Target { key: DeviceKey("k".into()), addr: [1, 2, 3, 4, 5, 6], addr_type: AddrType::Random, psm: 0x80 };
    assert_eq!(sockaddr(t.addr, t.addr_type, t.psm).bdaddr, [6, 5, 4, 3, 2, 1]);
}

/// LE L2CAP channels take one write as one SDU, and a write over the channel's
/// outgoing MTU fails with EMSGSIZE (the phone side already writes within its
/// socket's reported size, §2): the helper writes at most that much at a time.
#[tokio::test]
async fn t16_a_capped_fd_stream_writes_at_most_the_cap_at_a_time() {
    use std::io::Read;
    let (a, mut peer) = UnixStream::pair().unwrap();
    a.set_nonblocking(true).unwrap();
    let s = PeerStream::from_fd_capped(OwnedFd::from(a), 5).unwrap();
    s.writable().await.unwrap();
    assert_eq!(s.try_write(b"0123456789").unwrap(), 5, "only the cap, the caller keeps the rest");
    assert_eq!(s.try_write(b"abc").unwrap(), 3, "less than the cap goes whole");
    let mut got = [0u8; 8];
    peer.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"01234abc");
    assert_eq!(s.try_write(b"").unwrap(), 0);
}

#[tokio::test]
async fn t16_an_uncapped_fd_stream_writes_everything_it_can() {
    let (s, _peer) = pair();
    s.writable().await.unwrap();
    assert_eq!(s.try_write(&[7u8; 4000]).unwrap(), 4000);
}
