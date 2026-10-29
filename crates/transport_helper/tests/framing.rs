//! §5.1 framing of a peer's byte stream in the helper, docs/protocol_v2.md
//! §15 T15 (§9.1): messages split and joined across reads, and a length of 0
//! or above 16400 refused before any of the message is buffered.

use transport_helper::framing::{FramingError, PeerFramer};

fn framed(msg: &[u8]) -> Vec<u8> {
    let mut v = (msg.len() as u16).to_be_bytes().to_vec();
    v.extend_from_slice(msg);
    v
}

#[test]
fn t15_framing_split_and_joined() {
    let mut f = PeerFramer::new();
    let a = framed(&[1; 96]);
    let b = framed(&[2; 16400]);
    let mut stream = a.clone();
    stream.extend(&b);
    // Byte by byte, then everything at once: the same messages.
    let mut got = vec![];
    for byte in &stream {
        got.extend(f.push(std::slice::from_ref(byte)).unwrap());
        assert!(f.buffered().unwrap() <= 2 + 16400);
    }
    assert_eq!(got, vec![vec![1; 96], vec![2; 16400]]);
    assert_eq!(f.buffered(), Ok(0));
    let mut g = PeerFramer::new();
    assert_eq!(g.push(&stream), Ok(vec![vec![1; 96], vec![2; 16400]]));
}

#[test]
fn t15_framing_refuses_bad_lengths_before_buffering() {
    for len in [0u16, 16401, 0xFFFF] {
        let mut f = PeerFramer::new();
        assert_eq!(f.push(&len.to_be_bytes()[..1]), Ok(vec![]), "len {len}: one byte is not yet a length");
        assert_eq!(f.push(&len.to_be_bytes()[1..]), Err(FramingError::OverCap), "len {len}");
    }
    // A bad length after a good message: the good one was already returned.
    let mut f = PeerFramer::new();
    assert_eq!(f.push(&framed(&[7; 10])), Ok(vec![vec![7; 10]]));
    let mut bad = 16401u16.to_be_bytes().to_vec();
    bad.extend(vec![0; 100]);
    assert_eq!(f.push(&bad), Err(FramingError::OverCap));
}

/// Whatever a permitted read holds, the messages it completes
/// stay within the peer's 64 KiB input budget, counting the per-message
/// overhead; tiny messages are the worst case. A partly buffered maximal
/// message can still complete, and a full budget allows no read.
#[test]
fn reads_fit_the_input_budget() {
    use transport_helper::framing::{message_charge, read_limit, PeerFramer, PEER_INPUT};
    for charged in [0usize, 10_000, 40_000, 60_000] {
        let limit = read_limit(charged, 0);
        let tiny: Vec<u8> = [0u8, 1, 42].into_iter().cycle().take(limit).collect();
        let cost: usize = PeerFramer::new().push(&tiny).unwrap().iter().map(|m| message_charge(m.len())).sum();
        assert!(charged + cost <= PEER_INPUT, "charged {charged}: a read of {limit} bytes costs {cost}");
    }
    // A maximal message with all but 3 bytes buffered still completes.
    let mut f = PeerFramer::new();
    let mut frame = 16400u16.to_be_bytes().to_vec();
    frame.extend(vec![7u8; 16400]);
    assert!(f.push(&frame[..frame.len() - 3]).unwrap().is_empty());
    let buffered = f.buffered().unwrap();
    assert!(read_limit(0, buffered) >= 3);
    let done = f.push(&frame[frame.len() - 3..]).unwrap();
    assert!(message_charge(done[0].len()) <= PEER_INPUT);
    assert_eq!(read_limit(PEER_INPUT, 0), 0);
    assert_eq!(read_limit(PEER_INPUT - 64, 0), 0, "room for one message's overhead only");
}
