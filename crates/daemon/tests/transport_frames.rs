//! Transport helper socket frames, docs/protocol_v2.md §15 T15 (§9.1), driven
//! by tests/vectors/transport_v2.json.

use daemon::transport_v2::{decode_transport_frame, encode_transport_frame, TransportCodecError, TransportFrame, TransportType};
use serde_json::Value;
use std::path::PathBuf;

fn vectors() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/vectors/transport_v2.json");
    serde_json::from_str(&std::fs::read_to_string(path).expect("transport_v2.json")).expect("json")
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn transport_type(name: &str) -> TransportType {
    match name {
        "OPENED" => TransportType::Opened,
        "DATA" => TransportType::Data,
        "CLOSED" => TransportType::Closed,
        "SEND" => TransportType::Send,
        "CLOSE" => TransportType::Close,
        "READY" => TransportType::Ready,
        "WANT" => TransportType::Want,
        other => panic!("unknown transport type {other}"),
    }
}

#[test]
fn t15_transport_frames_valid() {
    let v = vectors();
    for c in v["frames_valid"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let bytes = hex(c["bytes"].as_str().unwrap());
        let from_helper = c["from_helper"].as_bool().unwrap();
        let want = TransportFrame {
            frame_type: transport_type(c["type"].as_str().unwrap()),
            conn: c["conn"].as_u64().unwrap() as u32,
            body: hex(c["body"].as_str().unwrap()),
        };
        let got = decode_transport_frame(&bytes, from_helper).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(got, (want.clone(), bytes.len()), "{name}");
        assert_eq!(encode_transport_frame(&want).unwrap_or_else(|e| panic!("{name}: {e:?}")), bytes, "{name}: encoding");

        // A second frame behind it is left for the next call.
        let mut two = bytes.clone();
        two.extend_from_slice(&bytes);
        assert_eq!(decode_transport_frame(&two, from_helper).map(|(_, used)| used), Ok(bytes.len()), "{name}: two frames");

        // The same frame seen from the other side is the wrong direction.
        assert_eq!(decode_transport_frame(&bytes, !from_helper).map(|(_, used)| used), Err(TransportCodecError::BadType), "{name}: other direction");

        // Every proper prefix is incomplete, never an error or a frame.
        for cut in 0..bytes.len() {
            let r = decode_transport_frame(&bytes[..cut], from_helper).map(|(_, used)| used);
            assert_eq!(r, Err(TransportCodecError::Incomplete), "{name}: prefix of {cut} bytes");
        }
    }
}

#[test]
fn t15_transport_frames_invalid() {
    let v = vectors();
    for c in v["frames_invalid"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let bytes = hex(c["bytes"].as_str().unwrap());
        let got = decode_transport_frame(&bytes, c["from_helper"].as_bool().unwrap()).map(|(_, used)| used);
        assert_eq!(got.map_err(|e| e.class()), Err(c["error"].as_str().unwrap()), "{name}");
    }
}

#[test]
fn t15_transport_encoder_refuses_invalid_frames() {
    let refuse = [
        (TransportFrame { frame_type: TransportType::Data, conn: 0, body: vec![1] }, TransportCodecError::BadConn),
        (TransportFrame { frame_type: TransportType::Want, conn: 1, body: vec![1] }, TransportCodecError::BadConn),
        (TransportFrame { frame_type: TransportType::Data, conn: 1, body: vec![] }, TransportCodecError::BadLength),
        (TransportFrame { frame_type: TransportType::Send, conn: 1, body: vec![0; 16401] }, TransportCodecError::BadLength),
        (TransportFrame { frame_type: TransportType::Ready, conn: 1, body: vec![0] }, TransportCodecError::BadLength),
        (TransportFrame { frame_type: TransportType::Opened, conn: 1, body: vec![3] }, TransportCodecError::BadValue), // 2 is Bluetooth LE (revision 38)
        (TransportFrame { frame_type: TransportType::Closed, conn: 1, body: vec![5] }, TransportCodecError::BadValue),
        (TransportFrame { frame_type: TransportType::Want, conn: 0, body: vec![2] }, TransportCodecError::BadValue),
    ];
    for (frame, err) in refuse {
        assert_eq!(encode_transport_frame(&frame), Err(err), "{frame:?}");
    }
}
