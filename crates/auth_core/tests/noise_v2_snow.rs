//! Cross-checks tests/vectors/noise_v2.json against Rust `snow` 0.9.6, an
//! implementation independent of the Python reference that wrote it
//! (docs/protocol_v2.md §5, §15 T9). This test is expected to PASS: it
//! validates the vectors, not PocketPAM code.

use serde_json::Value;
use snow::{Builder, HandshakeState};
use std::path::PathBuf;

fn vectors() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/vectors/noise_v2.json");
    serde_json::from_str(&std::fs::read_to_string(path).expect("noise_v2.json")).expect("json")
}

fn hex(v: &Value) -> Vec<u8> {
    let s = v.as_str().expect("hex string");
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

struct Keys {
    prologue: Vec<u8>,
    host_s: Vec<u8>,
    host_pub: Vec<u8>,
    phone_s: Vec<u8>,
    e_i: Vec<u8>,
    e_r: Vec<u8>,
}

fn keys(v: &Value) -> Keys {
    let k = &v["keys"];
    Keys {
        prologue: hex(&v["prologue"]),
        host_s: hex(&k["host_static_private"]),
        host_pub: hex(&k["host_static_public"]),
        phone_s: hex(&k["phone_static_private"]),
        e_i: hex(&k["initiator_ephemeral_private"]),
        e_r: hex(&k["responder_ephemeral_private"]),
    }
}

const PARAMS: &str = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";

fn initiator(k: &Keys, phone_s: &[u8], host_pub: &[u8], psk: &[u8]) -> HandshakeState {
    Builder::new(PARAMS.parse().unwrap())
        .local_private_key(phone_s)
        .remote_public_key(host_pub)
        .psk(2, psk)
        .prologue(&k.prologue)
        .fixed_ephemeral_key_for_testing_only(&k.e_i)
        .build_initiator()
        .expect("initiator")
}

fn responder(k: &Keys, e: &[u8]) -> HandshakeState {
    Builder::new(PARAMS.parse().unwrap())
        .local_private_key(&k.host_s)
        .prologue(&k.prologue)
        .fixed_ephemeral_key_for_testing_only(e)
        .build_responder()
        .expect("responder")
}

#[test]
fn noise_vectors_match_snow() {
    let v = vectors();
    assert_eq!(v["protocol_name"], PARAMS);
    assert_eq!(v["prologue"], "506f636b657450414d2d776972652d7632"); // "PocketPAM-wire-v2"
    let k = keys(&v);
    let mut buf = vec![0u8; 65535];
    for h in v["handshakes"].as_array().unwrap() {
        let name = h["name"].as_str().unwrap();
        let psk = hex(&h["psk"]);
        let mut ini = initiator(&k, &k.phone_s, &k.host_pub, &psk);
        let mut res = responder(&k, &k.e_r);
        let n = ini.write_message(&hex(&h["message1_payload"]), &mut buf).unwrap();
        assert_eq!(buf[..n], hex(&h["message1"])[..], "{name}: message 1");
        let n = res.read_message(&hex(&h["message1"]), &mut buf).unwrap();
        assert_eq!(buf[..n], hex(&h["message1_payload"])[..], "{name}: message 1 payload");
        assert_eq!(res.get_remote_static().unwrap(), &hex(&h["phone_static_public"])[..], "{name}: phone key");
        res.set_psk(2, &psk).unwrap(); // chosen after message 1 (§5.2 step 4)
        let n = res.write_message(&hex(&h["message2_payload"]), &mut buf).unwrap();
        assert_eq!(buf[..n], hex(&h["message2"])[..], "{name}: message 2");
        let n = ini.read_message(&hex(&h["message2"]), &mut buf).unwrap();
        assert_eq!(buf[..n], hex(&h["message2_payload"])[..], "{name}: message 2 payload");
        assert_eq!(ini.get_handshake_hash(), &hex(&h["channel_binding"])[..], "{name}: binding (phone)");
        assert_eq!(res.get_handshake_hash(), &hex(&h["channel_binding"])[..], "{name}: binding (host)");
        let mut phone = ini.into_transport_mode().unwrap();
        let mut host = res.into_transport_mode().unwrap();
        for t in h["transport"].as_array().unwrap() {
            let (tx, rx) = if t["direction"] == "phone_to_host" { (&mut phone, &mut host) } else { (&mut host, &mut phone) };
            let n = tx.write_message(&hex(&t["plaintext"]), &mut buf).unwrap();
            assert_eq!(buf[..n], hex(&t["ciphertext"])[..], "{name}: transport ciphertext");
            let n = rx.read_message(&hex(&t["ciphertext"]), &mut buf).unwrap();
            assert_eq!(buf[..n], hex(&t["plaintext"])[..], "{name}: transport plaintext");
        }
    }
}

#[test]
fn noise_negatives_fail_in_snow() {
    let v = vectors();
    let k = keys(&v);
    let mut buf = vec![0u8; 65535];
    let session = &v["handshakes"][0];
    let psk = hex(&session["psk"]);
    let p1 = hex(&session["message1_payload"]);
    for c in v["handshake_negatives"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let m1 = hex(&c["message1"]);
        let low_order = c["error"] == "dh";
        match c["fails_at"].as_str().unwrap() {
            // snow 0.9.6 does not reject an all-zero X25519 result, so it accepts
            // these: that proves they are otherwise correctly authenticated, and
            // that PocketPAM must add the check itself (§5.2, revision 19).
            "responder_read_message1" if low_order => {
                let n = responder(&k, &k.e_r).read_message(&m1, &mut buf).expect(name);
                assert_eq!(buf[..n], p1[..], "{name}: payload");
            }
            "initiator_read_message2" if low_order => {
                let mut ini = initiator(&k, &k.phone_s, &k.host_pub, &psk);
                ini.write_message(&p1, &mut buf).unwrap();
                let n = ini.read_message(&hex(&c["message2"]), &mut buf).expect(name);
                assert_eq!(buf[..n], hex(&session["message2_payload"])[..], "{name}: payload");
            }
            "responder_read_message1" => {
                if m1.len() <= 256 {
                    assert!(responder(&k, &k.e_r).read_message(&m1, &mut buf).is_err(), "{name}");
                } // longer: rejected by the §5.1 cap before snow sees it
            }
            "responder_check_phone_key" => {
                let mut res = responder(&k, &k.e_r);
                res.read_message(&m1, &mut buf).expect(name);
                assert_eq!(res.get_remote_static().unwrap(), &hex(&c["phone_static_public"])[..], "{name}");
                assert_ne!(res.get_remote_static().unwrap(), &hex(&v["keys"]["phone_static_public"])[..], "{name}");
            }
            "initiator_read_message2" => {
                let ini_psk = c.get("initiator_psk").map(hex).unwrap_or_else(|| psk.clone());
                let mut ini = initiator(&k, &k.phone_s, &k.host_pub, &ini_psk);
                let n = ini.write_message(&p1, &mut buf).unwrap();
                assert_eq!(buf[..n], m1[..], "{name}: message 1");
                let m2 = hex(&c["message2"]);
                if m2.len() <= 128 {
                    assert!(ini.read_message(&m2, &mut buf).is_err(), "{name}");
                }
            }
            other => panic!("{name}: unknown step {other}"),
        }
        // Where the case says the responder used another PSK, snow must produce that message 2.
        if let Some(rpsk) = c.get("responder_psk") {
            let mut res = responder(&k, &k.e_r);
            res.read_message(&m1, &mut buf).unwrap();
            res.set_psk(2, &hex(rpsk)).unwrap();
            let n = res.write_message(&hex(&session["message2_payload"]), &mut buf).unwrap();
            assert_eq!(buf[..n], hex(&c["message2"])[..], "{name}: message 2 with the wrong PSK");
        }
        if name == "wrong_host_key" {
            let other = hex(&v["keys"]["other_host_static_public"]);
            let mut ini = initiator(&k, &k.phone_s, &other, &psk);
            let n = ini.write_message(&p1, &mut buf).unwrap();
            assert_eq!(buf[..n], m1[..], "{name}: message 1 to the other host");
        }
    }
    // Transport negatives, on the host side of the session handshake.
    for c in v["transport_negatives"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let mut ini = initiator(&k, &k.phone_s, &k.host_pub, &psk);
        let mut res = responder(&k, &k.e_r);
        let n = ini.write_message(&p1, &mut buf).unwrap();
        let m1 = buf[..n].to_vec();
        res.read_message(&m1, &mut buf).unwrap();
        res.set_psk(2, &psk).unwrap();
        let n = res.write_message(&hex(&session["message2_payload"]), &mut buf).unwrap();
        let m2 = buf[..n].to_vec();
        ini.read_message(&m2, &mut buf).unwrap();
        let mut host = res.into_transport_mode().unwrap();
        let fail_at = c["fails_at_index"].as_u64().unwrap() as usize;
        for (i, m) in c["host_receives"].as_array().unwrap().iter().enumerate() {
            let r = host.read_message(&hex(m), &mut buf);
            if i == fail_at {
                assert!(r.is_err(), "{name}: message {i} accepted");
                break;
            }
            r.unwrap_or_else(|e| panic!("{name}: message {i}: {e:?}"));
        }
    }
    // snow also writes message 1 to a small-order host key (no check): the
    // phone must refuse (revision 19). This only confirms the vectors' inputs.
    for c in v["initiator_negatives"].as_array().unwrap() {
        let host = hex(&c["host_static_public"]);
        let mut ini = initiator(&k, &k.phone_s, &host, &psk);
        ini.write_message(&hex(&c["message1_payload"]), &mut buf).expect("snow writes it");
    }
    // Replay: snow's responder also accepts message 1 again and makes the recorded message 2.
    let rp = &v["replay"];
    let mut res = responder(&k, &hex(&rp["responder_ephemeral_private"]));
    res.read_message(&hex(&rp["message1"]), &mut buf).unwrap();
    res.set_psk(2, &psk).unwrap();
    let n = res.write_message(&hex(&session["message2_payload"]), &mut buf).unwrap();
    assert_eq!(buf[..n], hex(&rp["message2"])[..], "replayed message 2");
    assert_eq!(res.get_handshake_hash(), &hex(&rp["channel_binding"])[..]);
    assert_ne!(rp["channel_binding"], session["channel_binding"]);
}
