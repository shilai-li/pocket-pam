//! IPC v3 vectors, daemon side (docs/protocol_v2.md §3, §15).
//! Runs by default now that `daemon::ipc_v3` is implemented.

use daemon::ipc_v3::{decode_frame, encode_frame, Direction, Frame, FrameType};
use serde_json::Value;
use std::path::PathBuf;

fn load(name: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/vectors")
        .join(name);
    serde_json::from_str(&std::fs::read_to_string(&path).expect("vector file")).expect("json")
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn frame_type(name: &str) -> FrameType {
    match name {
        "BEGIN" => FrameType::Begin,
        "NOTICE" => FrameType::Notice,
        "PREPARED" => FrameType::Prepared,
        "COMMIT" => FrameType::Commit,
        "ABORT" => FrameType::Abort,
        "RESULT" => FrameType::Result,
        "GREETING" => FrameType::Greeting,
        other => panic!("unknown frame type {other}"),
    }
}

fn direction(name: &str) -> Direction {
    if name == "daemon_to_shim" {
        Direction::DaemonToShim
    } else {
        Direction::ShimToDaemon
    }
}

fn expected_frame(v: &Value) -> Frame {
    let f = &v["frame"];
    let bytes = |key: &str| {
        f.get(key)
            .and_then(Value::as_str)
            .map(hex)
            .unwrap_or_default()
    };
    let mut ipc_id = [0u8; 16];
    ipc_id.copy_from_slice(&hex(f["ipc_id"].as_str().unwrap()));
    Frame {
        frame_type: frame_type(f["type"].as_str().unwrap()),
        ipc_id,
        user: bytes("user"),
        service: bytes("service"),
        ruser: bytes("ruser"),
        status: f.get("status").and_then(Value::as_u64).unwrap_or(0) as u8,
        reason: f.get("reason").and_then(Value::as_u64).unwrap_or(0) as u8,
        msg: bytes("msg"),
    }
}

#[test]
fn ipc_v3_frame_vectors() {
    let vectors = load("ipc_v3.json");
    let mut failures = Vec::new();
    let mut checks = 0;
    for v in vectors["frames"].as_array().unwrap() {
        let name = v["name"].as_str().unwrap();
        let bytes = hex(v["bytes"].as_str().unwrap());
        let want = expected_frame(v);
        checks += 2;
        match decode_frame(&bytes, direction(v["direction"].as_str().unwrap())) {
            Ok((got, used)) if got == want && used == bytes.len() => {}
            Ok(_) => failures.push(format!("{name}: decoded fields differ")),
            Err(e) => failures.push(format!("{name}: decode {}", e.code())),
        }
        match encode_frame(&want) {
            Ok(got) if got == bytes => {}
            Ok(_) => failures.push(format!("{name}: encoded bytes differ")),
            Err(e) => failures.push(format!("{name}: encode {}", e.code())),
        }
    }
    let invalid = vectors["invalid_frames"]
        .as_array()
        .unwrap()
        .iter()
        .chain(vectors["precedence_frames"].as_array().unwrap().iter());
    for v in invalid {
        let name = v["name"].as_str().unwrap();
        let want = v["error"].as_str().unwrap();
        checks += 1;
        match decode_frame(
            &hex(v["bytes"].as_str().unwrap()),
            direction(v["direction"].as_str().unwrap()),
        ) {
            Ok(_) => failures.push(format!("{name}: invalid frame accepted")),
            Err(e) if e.code() == want => {}
            Err(e) => failures.push(format!("{name}: got {}, want {want}", e.code())),
        }
    }
    assert!(
        failures.is_empty(),
        "RED: {} of {checks} IPC v3 checks failed; first: {:?}",
        failures.len(),
        &failures[..failures.len().min(3)]
    );
}
