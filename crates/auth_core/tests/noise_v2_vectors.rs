//! Noise channel vectors, docs/protocol_v2.md §5 and §15 T9 (revision 18):
//! the handshake both ways, channel binding, transport, framing caps, wrong
//! PSK, wrong host key, an unknown phone key, tampering, truncation, transport
//! replay/reorder/reflection, and a replayed message 1.
//! Runs by default now that `auth_core::noise_v2` is implemented.
//! The vectors themselves are checked against
//! `snow` by tests/noise_v2_snow.rs.

use auth_core::noise_v2::{check_frame_len, frame, FrameKind, Initiator, NoiseError, Responder, Transport};
use serde_json::Value;
use std::path::PathBuf;

fn vectors() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/vectors/noise_v2.json");
    serde_json::from_str(&std::fs::read_to_string(path).expect("noise_v2.json")).expect("json")
}

fn hex(v: &Value) -> Vec<u8> {
    let s = v.as_str().expect("hex string");
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn k32(v: &Value) -> [u8; 32] {
    hex(v).try_into().expect("32 bytes")
}

fn key(v: &Value, name: &str) -> [u8; 32] {
    k32(&v["keys"][name])
}

/// A real failure, not a stub: anything but NotImplemented.
fn failed<T>(r: Result<T, NoiseError>, what: &str) -> NoiseError {
    match r {
        Ok(_) => panic!("{what}: accepted"),
        Err(NoiseError::NotImplemented) => panic!("{what}: NotImplemented"),
        Err(e) => e,
    }
}

/// The vectors' error class.
fn class(v: &Value) -> NoiseError {
    match v.as_str().expect("error class") {
        "too_short" => NoiseError::TooShort,
        "too_long" => NoiseError::TooLong,
        "decrypt" => NoiseError::Decrypt,
        "dh" => NoiseError::Dh,
        other => panic!("unknown error class {other}"),
    }
}

fn responder(v: &Value, e: &Value) -> Responder {
    Responder::with_ephemeral_for_tests(&key(v, "host_static_private"), &k32(e)).expect("responder")
}

fn initiator(v: &Value, host_pub: &[u8; 32], psk: &[u8; 32]) -> Initiator {
    Initiator::with_ephemeral_for_tests(&key(v, "phone_static_private"), host_pub, psk, &key(v, "initiator_ephemeral_private"))
        .expect("initiator")
}

/// Runs the session handshake of `h` both ways and returns (phone, host).
fn session(v: &Value, h: &Value) -> (Transport, Transport) {
    let psk = k32(&h["psk"]);
    let mut ini = initiator(v, &key(v, "host_static_public"), &psk);
    let mut res = responder(v, &v["keys"]["responder_ephemeral_private"]);
    let m1 = ini.write_message1(&hex(&h["message1_payload"])).expect("write message 1");
    assert_eq!(m1, hex(&h["message1"]));
    let got = res.read_message1(&m1).expect("read message 1");
    assert_eq!(got.phone_static.to_vec(), hex(&h["phone_static_public"]));
    assert_eq!(got.payload, hex(&h["message1_payload"]));
    let (m2, host) = res.write_message2(&psk, &hex(&h["message2_payload"])).expect("write message 2");
    assert_eq!(m2, hex(&h["message2"]));
    let (p2, phone) = ini.read_message2(&m2).expect("read message 2");
    assert_eq!(p2, hex(&h["message2_payload"]));
    (phone, host)
}

#[test]
fn t9_handshakes_and_transport() {
    let v = vectors();
    for h in v["handshakes"].as_array().unwrap() {
        let name = h["name"].as_str().unwrap();
        let (mut phone, mut host) = session(&v, h);
        let cb = hex(&h["channel_binding"]);
        assert_eq!(phone.channel_binding().expect("binding").to_vec(), cb, "{name}");
        assert_eq!(host.channel_binding().expect("binding").to_vec(), cb, "{name}");
        for t in h["transport"].as_array().unwrap() {
            let (tx, rx) = if t["direction"] == "phone_to_host" { (&mut phone, &mut host) } else { (&mut host, &mut phone) };
            assert_eq!(tx.encrypt(&hex(&t["plaintext"])).expect("encrypt"), hex(&t["ciphertext"]), "{name}");
            assert_eq!(rx.decrypt(&hex(&t["ciphertext"])).expect("decrypt"), hex(&t["plaintext"]), "{name}");
        }
    }
}

#[test]
fn t9_framing_and_caps() {
    let v = vectors();
    for h in v["handshakes"].as_array().unwrap() {
        assert_eq!(frame(&hex(&h["message1"])).expect("frame"), hex(&h["message1_frame"]));
        assert_eq!(frame(&hex(&h["message2"])).expect("frame"), hex(&h["message2_frame"]));
    }
    let caps = [
        (FrameKind::Message1, 256u16),
        (FrameKind::Message2, 128),
        (FrameKind::Transport { mode: 1 }, 2048 + 16),
        (FrameKind::Transport { mode: 2 }, 16384 + 16),
    ];
    for (kind, cap) in caps {
        assert_eq!(check_frame_len(kind, cap), Ok(()), "{kind:?} at its cap");
        assert_eq!(check_frame_len(kind, cap + 1), Err(NoiseError::TooLong), "{kind:?} over its cap");
    }
}

#[test]
fn t9_handshake_negatives() {
    let v = vectors();
    let session_h = &v["handshakes"][0];
    let psk = k32(&session_h["psk"]);
    let p1 = hex(&session_h["message1_payload"]);
    for c in v["handshake_negatives"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let m1 = hex(&c["message1"]);
        match c["fails_at"].as_str().unwrap() {
            "responder_read_message1" => {
                let mut res = responder(&v, &v["keys"]["responder_ephemeral_private"]);
                assert_eq!(failed(res.read_message1(&m1), name), class(&c["error"]), "{name}");
            }
            "responder_check_phone_key" => {
                // Decrypts; the daemon must then refuse the unknown key (§5.2 step 3).
                let mut res = responder(&v, &v["keys"]["responder_ephemeral_private"]);
                let got = res.read_message1(&m1).expect(name);
                assert_eq!(got.phone_static.to_vec(), hex(&c["phone_static_public"]), "{name}");
                assert_ne!(got.phone_static, key(&v, "phone_static_public"), "{name}");
            }
            "initiator_read_message2" => {
                let ini_psk = c.get("initiator_psk").map(k32).unwrap_or(psk);
                let mut ini = initiator(&v, &key(&v, "host_static_public"), &ini_psk);
                assert_eq!(ini.write_message1(&p1).expect(name), m1, "{name}: message 1");
                let m2 = hex(&c["message2"]);
                assert_eq!(failed(ini.read_message2(&m2), name), class(&c["error"]), "{name}");
            }
            other => panic!("{name}: unknown step {other}"),
        }
        if let Some(rpsk) = c.get("responder_psk") {
            let mut res = responder(&v, &v["keys"]["responder_ephemeral_private"]);
            res.read_message1(&m1).expect(name);
            let (m2, _) = res.write_message2(&k32(rpsk), &hex(&session_h["message2_payload"])).expect(name);
            assert_eq!(m2, hex(&c["message2"]), "{name}");
        }
        if name == "wrong_host_key" {
            let mut ini = initiator(&v, &key(&v, "other_host_static_public"), &psk);
            assert_eq!(ini.write_message1(&p1).expect(name), m1, "{name}");
        }
    }
}

/// The phone refuses a small-order host static key before writing message 1.
#[test]
fn t9_initiator_negatives() {
    let v = vectors();
    let psk = k32(&v["handshakes"][0]["psk"]);
    for c in v["initiator_negatives"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let host = k32(&c["host_static_public"]);
        let r = Initiator::with_ephemeral_for_tests(&key(&v, "phone_static_private"), &host, &psk, &key(&v, "initiator_ephemeral_private"))
            .and_then(|mut ini| ini.write_message1(&hex(&c["message1_payload"])));
        assert_eq!(failed(r, name), class(&c["error"]), "{name}");
    }
}

#[test]
fn t9_transport_negatives() {
    let v = vectors();
    for c in v["transport_negatives"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let (_, mut host) = session(&v, &v["handshakes"][0]);
        let fail_at = c["fails_at_index"].as_u64().unwrap() as usize;
        for (i, m) in c["host_receives"].as_array().unwrap().iter().enumerate() {
            let r = host.decrypt(&hex(m));
            if i == fail_at {
                assert_eq!(failed(r, name), NoiseError::Decrypt, "{name}");
                break;
            }
            r.unwrap_or_else(|e| panic!("{name}: message {i}: {e:?}"));
        }
    }
    // `Transport` is the pair of Noise CipherStates: a failed decryption does not
    // advance the nonce (Noise §5.1), so the genuine message still decrypts.
    // Closing the session on any failure (§5.3) is the session layer's job.
    let (_, mut host) = session(&v, &v["handshakes"][0]);
    let t = &v["handshakes"][0]["transport"][0];
    let mut bad = hex(&t["ciphertext"]);
    bad[0] ^= 1;
    assert_eq!(failed(host.decrypt(&bad), "tampered"), NoiseError::Decrypt);
    assert_eq!(host.decrypt(&hex(&t["ciphertext"])).expect("genuine after tampered"), hex(&t["plaintext"]));
}

/// IK message 1 is replayable: the daemon's handshake layer accepts it again
/// (only readiness, in the session table, stops it).
#[test]
fn t9_replayed_message1() {
    let v = vectors();
    let rp = &v["replay"];
    let h = &v["handshakes"][0];
    let mut res = responder(&v, &rp["responder_ephemeral_private"]);
    let got = res.read_message1(&hex(&rp["message1"])).expect("replayed message 1");
    assert_eq!(got.phone_static.to_vec(), hex(&rp["phone_static_public"]));
    let (m2, host) = res.write_message2(&k32(&h["psk"]), &hex(&h["message2_payload"])).expect("message 2");
    assert_eq!(m2, hex(&rp["message2"]));
    assert_eq!(host.channel_binding().expect("binding").to_vec(), hex(&rp["channel_binding"]));
    assert_ne!(rp["channel_binding"], h["channel_binding"]);
}

/// Production constructors draw fresh ephemerals: a new handshake completes,
/// its binding differs from the vectors', and a transport message recorded
/// from the vectors' session does not decrypt in it (old traffic replayed
/// into a new session).
#[test]
fn t9_fresh_handshake() {
    let v = vectors();
    let h = &v["handshakes"][0];
    let psk = k32(&h["psk"]);
    let mut bindings = Vec::new();
    for _ in 0..2 {
        let mut ini = Initiator::new(&key(&v, "phone_static_private"), &key(&v, "host_static_public"), &psk).expect("initiator");
        let mut res = Responder::new(&key(&v, "host_static_private")).expect("responder");
        let m1 = ini.write_message1(&hex(&h["message1_payload"])).expect("message 1");
        assert_ne!(m1, hex(&h["message1"]), "fixed ephemeral in production");
        res.read_message1(&m1).expect("read message 1");
        let (m2, mut host) = res.write_message2(&psk, &hex(&h["message2_payload"])).expect("message 2");
        let (_, phone) = ini.read_message2(&m2).expect("read message 2");
        let cb = phone.channel_binding().expect("binding");
        assert_eq!(cb, host.channel_binding().expect("binding"));
        assert_ne!(cb.to_vec(), hex(&h["channel_binding"]));
        let old = hex(&h["transport"][0]["ciphertext"]);
        assert_eq!(failed(host.decrypt(&old), "old transport in a new session"), NoiseError::Decrypt);
        bindings.push(cb);
    }
    assert_ne!(bindings[0], bindings[1], "two handshakes with the same ephemerals");

    // Each endpoint draws its own ephemeral: a fresh initiator
    // against the fixed-ephemeral responder, and the reverse.
    let mut ini = Initiator::new(&key(&v, "phone_static_private"), &key(&v, "host_static_public"), &psk).expect("initiator");
    let m1 = ini.write_message1(&hex(&h["message1_payload"])).expect("message 1");
    assert_ne!(m1[..32], hex(&h["message1"])[..32], "fresh initiator reused the vectors' ephemeral");
    let mut ini = initiator(&v, &key(&v, "host_static_public"), &psk);
    let m1 = ini.write_message1(&hex(&h["message1_payload"])).expect("message 1");
    let mut res = Responder::new(&key(&v, "host_static_private")).expect("responder");
    res.read_message1(&m1).expect("read message 1");
    let (m2, _) = res.write_message2(&psk, &hex(&h["message2_payload"])).expect("message 2");
    assert_ne!(m2[..32], hex(&h["message2"])[..32], "fresh responder reused the vectors' ephemeral");
}
