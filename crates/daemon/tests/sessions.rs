//! Session readiness and replacement, docs/protocol_v2.md §15 T9 (revision 18):
//! a session is ready only after its first transport message (PING seq 0 for
//! mode 1, ENROLL_OFFER for mode 2) within 10 s of message 2; a non-ready
//! session (for example from a replayed message 1) never replaces a ready one;
//! at most 2 non-ready per enrollment, a newer one replacing the oldest;
//! message 1 within 10 s of open; ≤ 16 connections; ≤ 20 message-1
//! decryptions per second; an invitation with a ready session is not reusable.

use daemon::sessions::{
    check_message1, ConnId, EnrollmentView, FirstMessage, Hello, InvitationView, Message1, Message1Check, SessionConfig,
    SessionEvent, SessionOut, SessionTable,
};

const ENR: [u8; 16] = [0xE0; 16];
const OTHER: [u8; 16] = [0xE1; 16];
const INV: [u8; 16] = [0xA0; 16];
const T0: u64 = 100_000;
const UNIX: u64 = 1_790_000_000;

/// A distinct message-1 ephemeral key per connection.
fn eph(conn: ConnId) -> [u8; 32] {
    let mut e = [0x5e; 32];
    e[..8].copy_from_slice(&conn.to_le_bytes());
    e
}

struct H {
    t: SessionTable,
    now: u64,
}

impl H {
    fn new() -> H {
        H { t: SessionTable::new(SessionConfig::default()), now: T0 }
    }

    fn ev(&mut self, dt: u64, e: SessionEvent) -> Vec<SessionOut> {
        self.now += dt;
        self.t.step(self.now, e.clone()).unwrap_or_else(|err| panic!("step {e:?}: {err:?}"))
    }

    /// Open → message 1 accepted → message 2 sent; returns the outputs of the
    /// message-1 result step.
    fn handshake(&mut self, conn: ConnId, mode: u8, id: [u8; 16]) -> Vec<SessionOut> {
        assert_eq!(self.ev(0, SessionEvent::Opened { conn }), vec![], "open {conn}");
        assert_eq!(self.ev(0, SessionEvent::Message1Arrived { conn }), vec![SessionOut::Decrypt(conn)], "decrypt {conn}");
        let out = self.ev(0, SessionEvent::Message1Result { conn, ephemeral: eph(conn), result: Message1::Accepted { mode, id } });
        assert!(out.contains(&SessionOut::SendMessage2(conn)), "message 2 for {conn}: {out:?}");
        assert_eq!(self.ev(0, SessionEvent::Message2Sent { conn }), vec![]);
        out
    }

    fn make_ready(&mut self, conn: ConnId, mode: u8, id: [u8; 16]) -> Vec<SessionOut> {
        self.handshake(conn, mode, id);
        let first = if mode == 1 { FirstMessage::PingSeqZero } else { FirstMessage::EnrollOffer };
        self.ev(1, SessionEvent::FirstTransport { conn, message: first })
    }
}

fn same(got: &[SessionOut], want: &[SessionOut]) {
    let key = |v: &[SessionOut]| {
        let mut k: Vec<String> = v.iter().map(|o| format!("{o:?}")).collect();
        k.sort();
        k
    };
    assert_eq!(key(got), key(want), "got {got:?}");
}

#[test]
fn t9_ready_only_after_first_transport_message() {
    let mut h = H::new();
    h.handshake(1, 1, ENR);
    assert_eq!(h.t.ready(&ENR).expect("ready"), None, "ready before the first transport message");
    let out = h.ev(5, SessionEvent::FirstTransport { conn: 1, message: FirstMessage::PingSeqZero });
    same(&out, &[SessionOut::Ready { conn: 1, mode: 1, id: ENR }]);
    assert_eq!(h.t.ready(&ENR).expect("ready"), Some(1));
    // Mode 2 becomes ready on ENROLL_OFFER.
    let mut h = H::new();
    h.handshake(1, 2, INV);
    same(&h.ev(5, SessionEvent::FirstTransport { conn: 1, message: FirstMessage::EnrollOffer }), &[SessionOut::Ready {
        conn: 1,
        mode: 2,
        id: INV,
    }]);
}

#[test]
fn t9_wrong_first_message_closes() {
    for (mode, id, first) in [
        (1, ENR, FirstMessage::EnrollOffer),
        (1, ENR, FirstMessage::Other),
        (1, ENR, FirstMessage::Invalid),
        (2, INV, FirstMessage::PingSeqZero),
        (2, INV, FirstMessage::Other),
        (2, INV, FirstMessage::Invalid),
    ] {
        let mut h = H::new();
        h.handshake(1, mode, id);
        same(&h.ev(1, SessionEvent::FirstTransport { conn: 1, message: first }), &[SessionOut::Close(1)]);
        assert_eq!(h.t.ready(&id).expect("ready"), None, "mode {mode} {first:?}");
    }
}

/// Readiness within 10 s of message 2: at 10 s - 1 ms still possible, at
/// exactly 10 s the session is closed.
#[test]
fn t9_readiness_deadline() {
    let mut h = H::new();
    h.handshake(1, 1, ENR);
    assert_eq!(h.ev(9_999, SessionEvent::Tick), vec![]);
    same(&h.ev(1, SessionEvent::Tick), &[SessionOut::Close(1)]);
    assert_eq!(h.ev(1, SessionEvent::FirstTransport { conn: 1, message: FirstMessage::PingSeqZero }), vec![]);
    let mut h = H::new();
    h.handshake(1, 1, ENR);
    same(&h.ev(9_999, SessionEvent::FirstTransport { conn: 1, message: FirstMessage::PingSeqZero }), &[SessionOut::Ready {
        conn: 1,
        mode: 1,
        id: ENR,
    }]);
    // A late first message is refused even without a timer (deadlines first).
    let mut h = H::new();
    h.handshake(1, 1, ENR);
    same(&h.ev(10_000, SessionEvent::FirstTransport { conn: 1, message: FirstMessage::PingSeqZero }), &[SessionOut::Close(1)]);
}

/// Message 1 within 10 s of open.
#[test]
fn t9_message1_deadline() {
    let mut h = H::new();
    h.ev(0, SessionEvent::Opened { conn: 1 });
    assert_eq!(h.ev(9_999, SessionEvent::Tick), vec![]);
    same(&h.ev(1, SessionEvent::Tick), &[SessionOut::Close(1)]);
    let mut h = H::new();
    h.ev(0, SessionEvent::Opened { conn: 1 });
    same(&h.ev(10_000, SessionEvent::Message1Arrived { conn: 1 }), &[SessionOut::Close(1)]);
}

/// A replayed message 1 makes a non-ready session that never replaces the
/// ready one, and that closes at its readiness deadline (the replayer cannot
/// send a transport message).
#[test]
fn t9_non_ready_never_replaces_ready() {
    let mut h = H::new();
    h.make_ready(1, 1, ENR);
    let out = h.handshake(2, 1, ENR);
    assert!(!out.contains(&SessionOut::Close(1)) && !out.iter().any(|o| matches!(o, SessionOut::Lost { .. })), "{out:?}");
    assert_eq!(h.t.ready(&ENR).expect("ready"), Some(1));
    same(&h.ev(10_000, SessionEvent::Tick), &[SessionOut::Close(2)]);
    assert_eq!(h.t.ready(&ENR).expect("ready"), Some(1), "the ready session survived");
    // A replay that sends garbage as its first message is closed, ready one untouched.
    h.handshake(3, 1, ENR);
    same(&h.ev(1, SessionEvent::FirstTransport { conn: 3, message: FirstMessage::Invalid }), &[SessionOut::Close(3)]);
    assert_eq!(h.t.ready(&ENR).expect("ready"), Some(1));
}

/// A newer ready session replaces the older ready one (§5.3).
#[test]
fn t9_ready_replaces_ready() {
    let mut h = H::new();
    h.make_ready(1, 1, ENR);
    let out = h.make_ready(2, 1, ENR);
    same(&out, &[SessionOut::Close(1), SessionOut::Ready { conn: 2, mode: 1, id: ENR }]);
    assert_eq!(h.t.ready(&ENR).expect("ready"), Some(2));
    // Another enrollment's sessions are independent.
    h.make_ready(3, 1, OTHER);
    assert_eq!(h.t.ready(&ENR).expect("ready"), Some(2));
    assert_eq!(h.t.ready(&OTHER).expect("ready"), Some(3));
}

/// At most 2 non-ready sessions per enrollment; a third replaces the oldest
/// non-ready one (revision 18).
#[test]
fn t9_non_ready_limit() {
    let mut h = H::new();
    h.make_ready(1, 1, ENR);
    assert!(!h.handshake(2, 1, ENR).contains(&SessionOut::Close(2)));
    let out = h.handshake(3, 1, ENR);
    assert!(!out.iter().any(|o| matches!(o, SessionOut::Close(_))), "{out:?}");
    let out = h.handshake(4, 1, ENR);
    assert!(out.contains(&SessionOut::Close(2)) && !out.contains(&SessionOut::Close(1)) && !out.contains(&SessionOut::Close(3)), "{out:?}");
    // Either survivor can still become ready.
    same(&h.ev(1, SessionEvent::FirstTransport { conn: 4, message: FirstMessage::PingSeqZero }), &[
        SessionOut::Close(1),
        SessionOut::Ready { conn: 4, mode: 1, id: ENR },
    ]);
}

/// §5.2 step 3 for mode 2: an invitation that already has a ready session
/// cannot be used again; a rejected message 1 closes the connection.
#[test]
fn t9_invitation_with_ready_session_and_rejections() {
    let mut h = H::new();
    h.make_ready(1, 2, INV);
    h.ev(0, SessionEvent::Opened { conn: 2 });
    h.ev(0, SessionEvent::Message1Arrived { conn: 2 });
    same(&h.ev(0, SessionEvent::Message1Result { conn: 2, ephemeral: eph(2), result: Message1::Accepted { mode: 2, id: INV } }), &[
        SessionOut::Close(2),
    ]);
    assert_eq!(h.t.ready(&INV).expect("ready"), Some(1));
    let mut h = H::new();
    h.ev(0, SessionEvent::Opened { conn: 1 });
    h.ev(0, SessionEvent::Message1Arrived { conn: 1 });
    same(&h.ev(0, SessionEvent::Message1Result { conn: 1, ephemeral: eph(1), result: Message1::Rejected }), &[SessionOut::Close(1)]);
}

/// A ready session closing is reported to the actor; a non-ready one is not.
#[test]
fn t9_closing() {
    let mut h = H::new();
    h.make_ready(1, 1, ENR);
    h.handshake(2, 1, ENR);
    assert_eq!(h.ev(1, SessionEvent::Closed { conn: 2 }), vec![]);
    same(&h.ev(1, SessionEvent::Closed { conn: 1 }), &[SessionOut::Lost { conn: 1 }]);
    assert_eq!(h.t.ready(&ENR).expect("ready"), None);
    assert_eq!(h.ev(1, SessionEvent::Closed { conn: 1 }), vec![], "closed twice");
}

/// ≤ 16 transport connections; ≤ 20 message-1 decryptions in any 1 s.
#[test]
fn t9_connection_and_decryption_limits() {
    let mut h = H::new();
    for c in 1..=16 {
        assert_eq!(h.ev(0, SessionEvent::Opened { conn: c }), vec![], "conn {c}");
    }
    same(&h.ev(0, SessionEvent::Opened { conn: 17 }), &[SessionOut::Close(17)]);
    h.ev(0, SessionEvent::Closed { conn: 1 });
    assert_eq!(h.ev(0, SessionEvent::Opened { conn: 18 }), vec![]);

    let mut h = H::new();
    for c in 1..=16 {
        h.ev(0, SessionEvent::Opened { conn: c });
    }
    for c in 1..=16 {
        assert_eq!(h.ev(0, SessionEvent::Message1Arrived { conn: c }), vec![SessionOut::Decrypt(c)]);
        same(&h.ev(0, SessionEvent::Message1Result { conn: c, ephemeral: eph(c), result: Message1::Rejected }), &[SessionOut::Close(c)]);
        // Retired at once: the transport's own close notice changes nothing.
        assert_eq!(h.ev(0, SessionEvent::Closed { conn: c }), vec![]);
    }
    for c in 17..=21 {
        h.ev(0, SessionEvent::Opened { conn: c });
    }
    for c in 17..=20 {
        assert_eq!(h.ev(0, SessionEvent::Message1Arrived { conn: c }), vec![SessionOut::Decrypt(c)], "decryption {c}");
    }
    same(&h.ev(999, SessionEvent::Message1Arrived { conn: 21 }), &[SessionOut::Close(21)]);
    // One second after the first 20, room again.
    h.ev(0, SessionEvent::Opened { conn: 22 });
    assert_eq!(h.ev(1, SessionEvent::Message1Arrived { conn: 22 }), vec![SessionOut::Decrypt(22)]);
}


/// Readiness is timed from message 2, not from the open: with
/// message 1 at open + 2 s and message 2 at open + 5 s, a table timing
/// readiness from the open would close at open + 10 s.
#[test]
fn t9_deadline_origins() {
    let mut h = H::new();
    h.ev(0, SessionEvent::Opened { conn: 1 });
    assert_eq!(h.ev(2_000, SessionEvent::Message1Arrived { conn: 1 }), vec![SessionOut::Decrypt(1)]);
    let out = h.ev(0, SessionEvent::Message1Result { conn: 1, ephemeral: eph(1), result: Message1::Accepted { mode: 1, id: ENR } });
    assert!(out.contains(&SessionOut::SendMessage2(1)), "{out:?}");
    assert_eq!(h.ev(3_000, SessionEvent::Message2Sent { conn: 1 }), vec![]);
    let msg2_at = h.now;
    assert_eq!(h.ev(msg2_at + 9_999 - h.now, SessionEvent::Tick), vec![], "closed before message 2 + 10 s");
    same(&h.ev(0, SessionEvent::FirstTransport { conn: 1, message: FirstMessage::PingSeqZero }), &[SessionOut::Ready {
        conn: 1,
        mode: 1,
        id: ENR,
    }]);
}

/// The decryption limit is a sliding window, not a counter reset each second.
#[test]
fn t9_decryption_limit_sliding() {
    let mut h = H::new();
    for c in 1..=16 {
        h.ev(0, SessionEvent::Opened { conn: c });
    }
    assert_eq!(h.ev(0, SessionEvent::Message1Arrived { conn: 1 }), vec![SessionOut::Decrypt(1)]);
    h.ev(0, SessionEvent::Message1Result { conn: 1, ephemeral: eph(1), result: Message1::Rejected });
    h.ev(500, SessionEvent::Tick);
    for c in 2..=16 {
        assert_eq!(h.ev(0, SessionEvent::Message1Arrived { conn: c }), vec![SessionOut::Decrypt(c)]);
        h.ev(0, SessionEvent::Message1Result { conn: c, ephemeral: eph(c), result: Message1::Rejected });
    }
    for c in 17..=22 {
        h.ev(0, SessionEvent::Opened { conn: c });
    }
    for c in 17..=20 {
        assert_eq!(h.ev(0, SessionEvent::Message1Arrived { conn: c }), vec![SessionOut::Decrypt(c)]);
        h.ev(0, SessionEvent::Message1Result { conn: c, ephemeral: eph(c), result: Message1::Rejected });
    }
    // 20 in the window (1 at T0, 19 at T0 + 500). At T0 + 1000 the first ages out.
    assert_eq!(h.ev(500, SessionEvent::Message1Arrived { conn: 21 }), vec![SessionOut::Decrypt(21)]);
    h.ev(0, SessionEvent::Message1Result { conn: 21, ephemeral: eph(21), result: Message1::Rejected });
    same(&h.ev(1, SessionEvent::Message1Arrived { conn: 22 }), &[SessionOut::Close(22)]);
}

/// The non-ready limit applies to invitations too.
#[test]
fn t9_non_ready_limit_mode2() {
    let mut h = H::new();
    h.handshake(1, 2, INV);
    h.handshake(2, 2, INV);
    let out = h.handshake(3, 2, INV);
    assert!(out.contains(&SessionOut::Close(1)) && !out.contains(&SessionOut::Close(2)), "{out:?}");
}

/// §5.2 step 3 on a decrypted message 1 (key validation is
/// tested, not injected).
#[test]
fn t9_check_message1() {
    let phone = [0x11; 32];
    let other = [0x22; 32];
    let psk = [0x33; 32];
    let secret = [0x44; 32];
    let active = EnrollmentView { active: true, phone_static: phone, psk };
    let invite = InvitationView { expires_ms: T0 + 120_000, used: false, secret };
    let h1 = Hello { mode: 1, id: ENR, sent_at: UNIX };
    let h2 = Hello { mode: 2, id: INV, sent_at: UNIX };
    let check = |now: u64, hello: Hello, key: [u8; 32], e: Option<EnrollmentView>, i: Option<InvitationView>| {
        check_message1(now, UNIX, hello, key, e, i).expect("check")
    };
    assert_eq!(check(T0, h1, phone, Some(active), None), Message1Check::Accept { mode: 1, id: ENR, psk });
    assert_eq!(check(T0, h1, other, Some(active), None), Message1Check::Reject, "phone key not the enrolled one");
    assert_eq!(check(T0, h1, phone, Some(EnrollmentView { active: false, ..active }), None), Message1Check::Reject, "not active");
    assert_eq!(check(T0, h1, phone, None, None), Message1Check::Reject, "unknown enrollment");
    assert_eq!(check(T0, h1, phone, None, Some(invite)), Message1Check::Reject, "mode 1 with only an invitation");
    // Mode 2: any new phone key; the invitation must be open and unexpired.
    assert_eq!(check(T0, h2, other, None, Some(invite)), Message1Check::Accept { mode: 2, id: INV, psk: secret });
    assert_eq!(check(T0 + 119_999, h2, other, None, Some(invite)), Message1Check::Accept { mode: 2, id: INV, psk: secret });
    assert_eq!(check(T0 + 120_000, h2, other, None, Some(invite)), Message1Check::Reject, "expired at exactly its end");
    assert_eq!(check(T0, h2, other, None, Some(InvitationView { used: true, ..invite })), Message1Check::Reject, "used");
    assert_eq!(check(T0, h2, other, Some(active), None), Message1Check::Reject, "mode 2 with only an enrollment");
    assert_eq!(check(T0, Hello { mode: 3, id: ENR, sent_at: UNIX }, phone, Some(active), Some(invite)), Message1Check::Reject, "mode 3");
}

/// Revision 20: `sent_at` within ±120 s of the daemon's wall clock, inclusive,
/// for both modes; out of the window is rejected whatever else holds.
#[test]
fn t9_hello_clock_window() {
    let phone = [0x11; 32];
    let psk = [0x33; 32];
    let secret = [0x44; 32];
    let active = EnrollmentView { active: true, phone_static: phone, psk };
    let invite = InvitationView { expires_ms: T0 + 120_000, used: false, secret };
    for (sent_at, ok) in [
        (UNIX, true),
        (UNIX - 120, true),
        (UNIX + 120, true),
        (UNIX - 121, false),
        (UNIX + 121, false),
        (0, false),
        (u64::MAX, false),
    ] {
        let one = check_message1(T0, UNIX, Hello { mode: 1, id: ENR, sent_at }, phone, Some(active), None).expect("check");
        let two = check_message1(T0, UNIX, Hello { mode: 2, id: INV, sent_at }, [0x22; 32], None, Some(invite)).expect("check");
        if ok {
            assert_eq!(one, Message1Check::Accept { mode: 1, id: ENR, psk }, "mode 1 sent_at {sent_at}");
            assert_eq!(two, Message1Check::Accept { mode: 2, id: INV, psk: secret }, "mode 2 sent_at {sent_at}");
        } else {
            assert_eq!(one, Message1Check::Reject, "mode 1 sent_at {sent_at}");
            assert_eq!(two, Message1Check::Reject, "mode 2 sent_at {sent_at}");
        }
    }
}

/// Revision 20 replay cache: a message 1 that decrypts with an ephemeral
/// that decrypted less than 300 s ago (from first sight, not refreshed by
/// replays) is closed without message 2 and never evicts a waiting handshake.
/// Only messages that decrypt enter the cache (no poisoning).
#[test]
fn t9_replay_cache() {
    let replay = |h: &mut H, conn: ConnId, e: [u8; 32], dt: u64| {
        h.ev(dt, SessionEvent::Opened { conn });
        assert_eq!(h.ev(0, SessionEvent::Message1Arrived { conn }), vec![SessionOut::Decrypt(conn)]);
        h.ev(0, SessionEvent::Message1Result { conn, ephemeral: e, result: Message1::Accepted { mode: 1, id: ENR } })
    };
    // Replay attack: a captured message 1 (conn 1's) replayed while
    // a legitimate handshake (conn 2) is waiting for readiness.
    let mut h = H::new();
    h.make_ready(1, 1, ENR);
    h.ev(0, SessionEvent::Closed { conn: 1 });
    h.handshake(2, 1, ENR);
    for c in 3..=6 {
        same(&replay(&mut h, c, eph(1), 1), &[SessionOut::Close(c)]);
    }
    same(&h.ev(1, SessionEvent::FirstTransport { conn: 2, message: FirstMessage::PingSeqZero }), &[SessionOut::Ready {
        conn: 2,
        mode: 1,
        id: ENR,
    }]);

    // The 300 s boundary, from first sight; replays do not refresh it.
    let mut h = H::new();
    same(&replay(&mut h, 1, eph(1), 0), &[SessionOut::SendMessage2(1)]);
    h.ev(0, SessionEvent::Closed { conn: 1 });
    same(&replay(&mut h, 2, eph(1), 200_000), &[SessionOut::Close(2)]);
    same(&replay(&mut h, 3, eph(1), 99_999), &[SessionOut::Close(3)]);
    let out = replay(&mut h, 4, eph(1), 1);
    assert!(out.contains(&SessionOut::SendMessage2(4)), "forgotten at exactly first sight + 300 s: {out:?}");

    // No poisoning: a copy that fails to decrypt is not remembered, so the
    // genuine message with the same ephemeral still gets message 2.
    let mut h = H::new();
    h.ev(0, SessionEvent::Opened { conn: 1 });
    h.ev(0, SessionEvent::Message1Arrived { conn: 1 });
    same(&h.ev(0, SessionEvent::Message1Result { conn: 1, ephemeral: eph(9), result: Message1::DecryptFailed }), &[
        SessionOut::Close(1),
    ]);
    let out = replay(&mut h, 2, eph(9), 1);
    assert!(out.contains(&SessionOut::SendMessage2(2)), "{out:?}");
    // A message that decrypts but is rejected (clock, key) is remembered.
    let mut h = H::new();
    h.ev(0, SessionEvent::Opened { conn: 1 });
    h.ev(0, SessionEvent::Message1Arrived { conn: 1 });
    h.ev(0, SessionEvent::Message1Result { conn: 1, ephemeral: eph(8), result: Message1::Rejected });
    same(&replay(&mut h, 2, eph(8), 1), &[SessionOut::Close(2)]);
}

/// A full cache is not evicted early: at 20 decryptions per second for
/// 300 s, 6000 entries, and the first is still remembered at 299.999 s.
#[test]
fn t9_replay_cache_saturation() {
    let mut h = H::new();
    let mut conn: ConnId = 0;
    // Keys differ in their first and last 8 bytes, so a cache keyed on a
    // truncated ephemeral fails.
    let key = |n: u64| {
        let mut e = [0x7a; 32];
        e[..8].copy_from_slice(&n.to_le_bytes());
        e[24..].copy_from_slice(&(!n).to_be_bytes());
        e
    };
    for second in 0..300u64 {
        for i in 0..20u64 {
            conn += 1;
            h.ev(0, SessionEvent::Opened { conn });
            assert_eq!(h.ev(0, SessionEvent::Message1Arrived { conn }), vec![SessionOut::Decrypt(conn)], "{second}.{i}");
            h.ev(0, SessionEvent::Message1Result { conn, ephemeral: key(second * 20 + i), result: Message1::Rejected });
        }
        h.ev(1_000, SessionEvent::Tick);
    }
    // Now at T0 + 300 000: the first second's entries are forgotten exactly now,
    // the second second's are not.
    // A key equal to a remembered one except in its middle bytes is new.
    conn += 1;
    h.ev(0, SessionEvent::Opened { conn });
    h.ev(0, SessionEvent::Message1Arrived { conn });
    let mut near = key(20);
    near[16] ^= 1;
    let out = h.ev(0, SessionEvent::Message1Result { conn, ephemeral: near, result: Message1::Accepted { mode: 1, id: ENR } });
    assert!(out.contains(&SessionOut::SendMessage2(conn)), "a middle-byte difference was ignored: {out:?}");
    h.ev(0, SessionEvent::Closed { conn });
    for (n, remembered) in [(0u64, false), (20, true), (5_999, true)] {
        conn += 1;
        h.ev(0, SessionEvent::Opened { conn });
        h.ev(0, SessionEvent::Message1Arrived { conn });
        let out = h.ev(0, SessionEvent::Message1Result { conn, ephemeral: key(n), result: Message1::Accepted { mode: 1, id: ENR } });
        assert_eq!(out.contains(&SessionOut::SendMessage2(conn)), !remembered, "entry {n}: {out:?}");
        if !remembered {
            h.ev(0, SessionEvent::Closed { conn });
        }
    }
}

/// §5.3: a transport failure after readiness closes the session and is
/// reported as lost; before readiness it is just closed.
#[test]
fn t9_transport_failure_closes() {
    let mut h = H::new();
    h.make_ready(1, 1, ENR);
    same(&h.ev(1, SessionEvent::TransportFailed { conn: 1 }), &[SessionOut::Close(1), SessionOut::Lost { conn: 1 }]);
    assert_eq!(h.t.ready(&ENR).expect("ready"), None);
    assert_eq!(h.ev(1, SessionEvent::TransportFailed { conn: 1 }), vec![]);
}

/// Two mode-2 sessions admitted before either was ready: the second's
/// readiness is reported but replaces nothing, so the transaction bound to
/// the first can still send it ENROLL_REJECT(2) (§7.4).
#[test]
fn t9_competing_invitation_sessions() {
    let mut h = H::new();
    h.handshake(1, 2, INV);
    h.handshake(2, 2, INV);
    same(&h.ev(1, SessionEvent::FirstTransport { conn: 1, message: FirstMessage::EnrollOffer }), &[SessionOut::Ready {
        conn: 1,
        mode: 2,
        id: INV,
    }]);
    same(&h.ev(1, SessionEvent::FirstTransport { conn: 2, message: FirstMessage::EnrollOffer }), &[SessionOut::Ready {
        conn: 2,
        mode: 2,
        id: INV,
    }]);
    assert_eq!(h.t.ready(&INV).expect("ready"), Some(1), "the first ready session stays the invitation's");
}

/// The same, composed with the transaction: the competitor is closed, the
/// bound session gets ENROLL_REJECT(2) before it closes, and ctl FAILED(10).
#[test]
fn t9_competing_invitation_ends_the_transaction() {
    use daemon::enrollment::{
        failed, reject, AdminOut, EnrollIo, EnrollOut, Offer, OfferCheck, Record, Transaction, TxConfig, TxEvent,
    };
    #[derive(Default)]
    struct Io(Vec<String>);
    impl EnrollIo for Io {
        fn phone_send(&mut self, session: u64, msg: EnrollOut) -> bool {
            self.0.push(format!("send {session} {msg:?}"));
            true
        }
        fn phone_close(&mut self, session: u64) {
            self.0.push(format!("close {session}"));
        }
        fn admin_send(&mut self, msg: AdminOut) -> bool {
            self.0.push(format!("admin {msg:?}"));
            true
        }
        fn admin_close(&mut self) {}
        fn write_and_rename(&mut self, _: &Record) -> bool {
            true
        }
        fn unlink(&mut self, _: &str) -> bool {
            true
        }
        fn fsync_dir(&mut self) -> bool {
            true
        }
        fn random(&mut self, out: &mut [u8]) {
            out.fill(7);
        }
        fn mark_revoking(&mut self, _: &str) {}
        fn remove_handle(&mut self, _: &str) {}
    }
    let offer = Offer { phone_static: [0x11; 32], approval_pub: vec![0x04; 91], device_label: "Pixel".into() };
    let mut h = H::new();
    let mut tx = Transaction::new(TxConfig::default(), T0, "alice", 1000, "workstation", UNIX).expect("tx");
    let mut io = Io::default();
    h.handshake(1, 2, INV);
    h.handshake(2, 2, INV);
    let mut table_closed = Vec::new();
    for conn in [1, 2] {
        let out = h.ev(1, SessionEvent::FirstTransport { conn, message: FirstMessage::EnrollOffer });
        for o in out {
            match o {
                SessionOut::Ready { conn, .. } => {
                    let e = TxEvent::SessionReady { session: conn, channel_binding: [conn as u8; 32], offer: OfferCheck::Valid(offer.clone()) };
                    tx.step(h.now, e, &mut io).expect("tx step");
                }
                SessionOut::Close(c) => table_closed.push(c),
                other => panic!("unexpected {other:?}"),
            }
        }
    }
    assert!(table_closed.is_empty(), "the table closed a session itself: {table_closed:?}");
    let reject = format!("send 1 {:?}", EnrollOut::Reject(reject::CANCELLED_OR_COMPETING));
    let at = |s: &str| io.0.iter().position(|x| x == s).unwrap_or_else(|| panic!("no {s}: {:?}", io.0));
    assert!(at(&reject) < at("close 1"), "{:?}", io.0);
    at("close 2");
    at(&format!("admin {:?}", AdminOut::Failed(failed::COMPETING_SESSION)));
}
