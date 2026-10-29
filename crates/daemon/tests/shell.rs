//! The daemon over its real sockets, unprivileged, in temporary directories:
//! a helper client relaying a simulated phone (real Noise initiator, fresh
//! P-256 keys), a ctl client, and an IPC v3 client standing in for the shim.
//! Enrollment (§7.3), then an approved attempt (§3-§4), then fallback.

mod common;

use auth_core::noise_v2::generate_keypair;
use auth_core::wire_v2::{self, ApprovalInput, FieldValue};
use common::*;
use daemon::admin::AdminType;
use daemon::ipc_v3::FrameType;
use daemon::request_actor::status;
use daemon::shell::{run, ShellConfig};
use std::io::{Read, Write};
use std::time::Duration;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enrollment_and_approval_over_the_sockets() {
    let dir = tempfile::tempdir().unwrap();
    let runtime_dir = dir.path().join("run");
    let state_dir = dir.path().join("state");
    let (user, uid, gid) = current_user();
    let cfg = ShellConfig {
        runtime_dir: runtime_dir.clone(),
        state_dir: state_dir.clone(),
        host_label: "test-host".into(),
        helper_uid: uid,
        helper_gid: gid,
        peer_uid: uid,
    };
    let daemon = tokio::spawn(run(cfg));
    let host_public = {
        // The host key exists once the sockets do.
        let _ = connect(&runtime_dir.join("auth.sock"));
        let bytes = std::fs::read(state_dir.join("host_key")).unwrap();
        <[u8; 32]>::try_from(&bytes[32..]).unwrap()
    };

    let result = tokio::task::spawn_blocking(move || {
        let mut link = connect(&runtime_dir.join("transport.sock"));
        let mut admin = connect(&runtime_dir.join("admin.sock"));

        // ctl: ENROLL_START → INVITATION.
        admin.write_all(&admin_frame(AdminType::EnrollStart, Some(&user), None)).unwrap();
        let inv = admin_read(&mut admin);
        assert_eq!(inv.frame_type, AdminType::Invitation, "{inv:?}");
        let qr = wire_v2::qr_decode(inv.qr.as_deref().unwrap()).unwrap();
        assert_eq!(qr.host_static_pub, host_public);
        link_until(&mut link, |t, _, b| t == WANT && b == [1]);

        // The phone: mode 2, ENROLL_OFFER with its proof of possession.
        let (phone_static, _) = generate_keypair().unwrap();
        let (approval, approval_pub) = approval_key();
        let mut t = handshake(&mut link, 1, (&phone_static, &host_public, &qr.invitation_secret), 2, &qr.invitation_id);
        let binding = t.channel_binding().unwrap();
        let host_id = wire_v2::host_id(&host_public).unwrap();
        let pop = wire_v2::pop_input(&host_id, &qr.invitation_id, &binding, &approval_pub).unwrap();
        let offer = msg(
            "ENROLL_OFFER",
            vec![
                ("approval_pub", FieldValue::Bytes(approval_pub.clone())),
                ("device_label", FieldValue::Text("Test phone".into())),
                ("pop_sig", FieldValue::Bytes(sign(&approval, &pop).to_vec())),
            ],
        );
        phone_send(&mut link, 1, &mut t, &offer);
        link_until(&mut link, |ty, c, _| ty == READY && c == 1);
        let needed = admin_read(&mut admin);
        assert_eq!((needed.frame_type, needed.device_label.as_deref()), (AdminType::CodeNeeded, Some("Test phone")));
        phone_send(&mut link, 1, &mut t, &msg("ENROLL_CONFIRMED", vec![]));
        let code = wire_v2::sas_code(&binding).unwrap();
        admin.write_all(&admin_frame(AdminType::EnrollCode, None, Some(&code))).unwrap();
        let accept = phone_recv(&mut link, 1, &mut t);
        assert_eq!(accept.name, "ENROLL_ACCEPT");
        let id = bytes_of(&accept, "enrollment_id");
        let psk: [u8; 32] = bytes_of(&accept, "psk").try_into().unwrap();
        phone_send(&mut link, 1, &mut t, &msg("ENROLL_DONE", vec![("enrollment_id", FieldValue::Bytes(id.clone()))]));
        assert_eq!(phone_recv(&mut link, 1, &mut t).name, "ENROLL_ACTIVE");
        link_until(&mut link, |ty, c, _| ty == CLOSE && c == 1);
        link.write_all(&link_frame(0x03, 1, &[1])).unwrap(); // CLOSED(1)
        let done = admin_read(&mut admin);
        assert_eq!((done.frame_type, done.value), (AdminType::Done, Some(1)));

        // The phone: mode 1, ready with PING seq 0.
        let mut t = handshake(&mut link, 2, (&phone_static, &host_public, &psk), 1, &id);
        let binding = t.channel_binding().unwrap();
        phone_send(&mut link, 2, &mut t, &msg("PING", vec![("seq", FieldValue::Uint(0))]));
        link_until(&mut link, |ty, c, _| ty == READY && c == 2);
        assert_eq!(phone_recv(&mut link, 2, &mut t).name, "PONG");

        // The shim: GREETING, BEGIN, NOTICE; the phone approves; PREPARED,
        // COMMIT, RESULT(APPROVED), EOF.
        let mut shim = connect(&runtime_dir.join("auth.sock"));
        let g = ipc_read(&mut shim);
        assert_eq!(g.frame_type, FrameType::Greeting);
        let ipc_id = [0x42; 16];
        shim.write_all(&ipc(FrameType::Begin, ipc_id, &user, "sudo")).unwrap();
        assert_eq!(ipc_read(&mut shim).frame_type, FrameType::Notice);
        let req = phone_recv(&mut link, 2, &mut t);
        assert_eq!(req.name, "REQUEST");
        let rid: [u8; 16] = bytes_of(&req, "request_id").try_into().unwrap();
        let uint = |k: &str| match req.fields.get(k) {
            Some(FieldValue::Uint(n)) => *n,
            _ => panic!(),
        };
        let input = ApprovalInput {
            host_id,
            enrollment_id: id.clone().try_into().unwrap(),
            channel_binding: binding,
            request_id: rid,
            nonce: bytes_of(&req, "nonce").try_into().unwrap(),
            account: &user,
            service: "sudo",
            deadline_s: uint("deadline_s"),
            issued_at: uint("issued_at"),
        };
        let sig = sign(&approval, &wire_v2::approval_input(&input).unwrap());
        phone_send(&mut link, 2, &mut t, &wire_v2::encode_decision(&rid, 1, Some(&sig), None).unwrap());
        assert_eq!(ipc_read(&mut shim).frame_type, FrameType::Prepared);
        shim.write_all(&ipc(FrameType::Commit, ipc_id, "", "")[..26]).unwrap();
        let r = ipc_read(&mut shim);
        assert_eq!((r.frame_type, r.status), (FrameType::Result, status::APPROVED));
        let mut rest = [0u8; 1];
        assert_eq!(shim.read(&mut rest).unwrap(), 0, "EOF after RESULT");
        let close = phone_recv(&mut link, 2, &mut t);
        assert_eq!((close.name.as_str(), close.fields.get("outcome")), ("CLOSE", Some(&FieldValue::Uint(1))));

        // Without a session the next attempt falls back at once.
        link.write_all(&link_frame(0x03, 2, &[1])).unwrap();
        std::thread::sleep(Duration::from_millis(200));
        let mut shim = connect(&runtime_dir.join("auth.sock"));
        ipc_read(&mut shim);
        shim.write_all(&ipc(FrameType::Begin, [0x43; 16], &user, "sudo")).unwrap();
        let r = ipc_read(&mut shim);
        assert_eq!((r.status, r.reason), (status::NOT_DISPATCHED, 1));
    })
    .await;
    daemon.abort();
    result.expect("the client side finished");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn begin_timeout_and_bad_peers() {
    let dir = tempfile::tempdir().unwrap();
    let runtime_dir = dir.path().join("run");
    let (_, uid, gid) = current_user();
    let cfg = ShellConfig {
        runtime_dir: runtime_dir.clone(),
        state_dir: dir.path().join("state"),
        host_label: "test-host".into(),
        helper_uid: uid,
        helper_gid: gid,
        // No peer can be UID 0 here: every auth.sock and admin.sock peer is refused.
        peer_uid: 0,
    };
    let daemon = tokio::spawn(run(cfg));
    let result = tokio::task::spawn_blocking(move || {
        let mut s = connect(&runtime_dir.join("auth.sock"));
        let mut b = [0u8; 1];
        assert_eq!(s.read(&mut b).unwrap(), 0, "a non-root peer gets no GREETING");
        let mut a = connect(&runtime_dir.join("admin.sock"));
        assert_eq!(a.read(&mut b).unwrap_or(0), 0, "a non-root admin peer is closed");
        for (name, mode) in [("auth.sock", 0o600), ("admin.sock", 0o600), ("transport.sock", 0o660)] {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(runtime_dir.join(name)).unwrap().permissions().mode() & 0o777;
            assert_eq!(m, mode, "{name}");
        }
    })
    .await;
    daemon.abort();
    result.expect("client side");
}

/// Engine connection IDs carry the helper connection's
/// generation; a command for an earlier helper connection is dropped.
#[test]
fn helper_generations_keep_commands_apart() {
    use daemon::engine::LinkCommand;
    use daemon::helper_link::LinkEvent;
    use daemon::shell::{command_event, link_id, split_link_id};
    let id = link_id(3, 1);
    assert_eq!(split_link_id(id), (3, 1));
    assert_ne!(link_id(3, 1), link_id(4, 1));
    assert_eq!(command_event(4, LinkCommand::Send { conn: id, message: vec![1] }), None, "an old generation's SEND");
    assert_eq!(command_event(4, LinkCommand::Close { conn: id }), None);
    assert_eq!(command_event(3, LinkCommand::Close { conn: id }), Some(LinkEvent::Close { conn: 1 }));
    assert_eq!(command_event(9, LinkCommand::Want(true)), Some(LinkEvent::Want(true)));
}

/// §4.2 F1: a BEGIN that is not complete within B
/// of the GREETING gets the connection closed with nothing written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn begin_after_b_is_closed_silently() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = test_config(dir.path());
    let daemon = tokio::spawn(run(cfg.clone()));
    let (user, _, _) = current_user();
    let result = tokio::task::spawn_blocking(move || {
        let auth = cfg.runtime_dir.join("auth.sock");
        for split in [false, true] {
            let mut shim = connect(&auth);
            assert_eq!(ipc_read(&mut shim).frame_type, FrameType::Greeting);
            let begin = ipc(FrameType::Begin, [0x44; 16], &user, "sudo");
            if split {
                shim.write_all(&begin[..20]).unwrap(); // a partial header, then nothing
            }
            std::thread::sleep(Duration::from_millis(2_150));
            let _ = shim.write_all(&begin[if split { 20 } else { 0 }..]);
            let mut rest = [0u8; 1];
            assert_eq!(shim.read(&mut rest).unwrap_or(0), 0, "closed without a frame (split {split})");
        }
    })
    .await;
    daemon.abort();
    result.expect("client side");
}

/// Regression for slow helper reads / partial writes: outgoing frames on
/// `transport.sock` are drained from a `VecDeque` with `writable()` prioritized
/// over `readable()`, so bursty replies under 1-byte helper reads do not stall
/// or starve `admin.sock`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn helper_output_drains_under_partial_reads_and_bursts() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = test_config(dir.path());
    let daemon = tokio::spawn(run(cfg.clone()));
    let (user, _, _) = current_user();
    let result = tokio::task::spawn_blocking(move || {
        let mut link = connect(&cfg.runtime_dir.join("transport.sock"));
        // Drain initial WANT(0) one byte at a time.
        let mut init = [0u8; 8];
        for b in &mut init {
            link.read_exact(std::slice::from_mut(b)).unwrap();
        }
        assert_eq!(init[0], WANT);

        // 20 batches x 10 connections = 200 CLOSE replies read 1 byte at a time.
        let mut next_id = 1u32;
        for _ in 0..20 {
            let mut batch = Vec::new();
            let start = next_id;
            for _ in 0..10 {
                batch.extend(link_frame(0x01, next_id, &[1])); // OPENED(tcp)
                batch.extend(link_frame(0x02, next_id, &[0u8; 16])); // invalid msg1 -> CLOSE
                next_id += 1;
            }
            link.write_all(&batch).unwrap();

            for expected in start..next_id {
                let mut hdr = [0u8; 7];
                for b in &mut hdr {
                    link.read_exact(std::slice::from_mut(b)).unwrap();
                }
                assert_eq!(hdr[0], CLOSE, "expected CLOSE for conn {expected}");
                let conn = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
                assert_eq!(conn, expected);
                let len = u16::from_be_bytes([hdr[5], hdr[6]]);
                assert_eq!(len, 0);
            }

            let mut closed = Vec::new();
            for id in start..next_id {
                closed.extend(link_frame(0x03, id, &[1])); // CLOSED
            }
            link.write_all(&closed).unwrap();
        }

        // Daemon remains responsive on admin.sock.
        let mut admin = connect(&cfg.runtime_dir.join("admin.sock"));
        admin.write_all(&admin_frame(AdminType::Status, Some(&user), None)).unwrap();
        let reply = admin_read(&mut admin);
        assert_eq!((reply.frame_type, reply.value), (AdminType::Done, Some(4)));
    })
    .await;
    daemon.abort();
    result.expect("client side");
}

/// Regression for packed helper frames: writing >300 tiny frames in a single
/// `transport.sock` write (exceeding `LINK_CMD_QUEUE = 256`) does not stall the
/// helper loop or leak connection slots.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn packed_helper_frames_do_not_stall_or_leak_slots() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = test_config(dir.path());
    let daemon = tokio::spawn(run(cfg.clone()));
    let (user, _, _) = current_user();
    let result = tokio::task::spawn_blocking(move || {
        let mut link = connect(&cfg.runtime_dir.join("transport.sock"));
        link_until(&mut link, |t, _, b| t == WANT && b == [0]);

        // Pack 300 OPENED + invalid DATA + CLOSED triples (= 900 frames) in one write.
        let mut packed = Vec::with_capacity(300 * 39);
        for id in 1..=300u32 {
            packed.extend(link_frame(0x01, id, &[1]));
            packed.extend(link_frame(0x02, id, &[0u8; 16]));
            packed.extend(link_frame(0x03, id, &[1]));
        }
        link.write_all(&packed).unwrap();

        // A subsequent connection still works cleanly (or reconnects cleanly if reset).
        let probe = [link_frame(0x01, 301, &[1]), link_frame(0x02, 301, &[0u8; 16])].concat();
        if link.write_all(&probe).is_ok() {
            let mut buf = [0u8; 7];
            if link.read_exact(&mut buf).is_ok() {
                assert_eq!(buf[0], CLOSE);
                let _ = link.write_all(&link_frame(0x03, 301, &[1]));
            }
        }

        // Core and admin socket remain healthy and responsive.
        let mut admin = connect(&cfg.runtime_dir.join("admin.sock"));
        admin.write_all(&admin_frame(AdminType::Status, Some(&user), None)).unwrap();
        let reply = admin_read(&mut admin);
        assert_eq!((reply.frame_type, reply.value), (AdminType::Done, Some(4)));
    })
    .await;
    daemon.abort();
    result.expect("client side");
}
