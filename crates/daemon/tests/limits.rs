//! Resource bounds and supervision, docs/protocol_v2.md §15 T7 (revision 16):
//! IPC admission, the lookup pool (a timed-out lookup keeps its worker), actor
//! ingress with its health slot, the phone message rate, the session send
//! queue, stall detection, and a phone message flood that must not cause a
//! false stall.

use daemon::limits::{AdmissionGate, Item, LookupPool, Mailbox, MessageRate, SendQueue, Submitted};
use daemon::supervisor::Supervisor;

const H: u64 = 2_000;
const S: u64 = 10_000;

// ---------- IPC admission ----------

/// 32 connections are admitted; the 33rd is refused (closed before GREETING);
/// closing one admits the next. Admission knows nothing of accounts, so no
/// deny window on any account can change it (§13 accepted risk).
#[test]
fn t7_admission_limit() {
    let gate = AdmissionGate::new(32);
    let mut held: Vec<_> = (0..32).map(|i| gate.try_admit().expect("admit").unwrap_or_else(|| panic!("#{i} refused"))).collect();
    assert_eq!(gate.held().expect("held"), 32);
    assert!(gate.try_admit().expect("admit").is_none(), "33rd admitted");
    assert!(gate.try_admit().expect("admit").is_none(), "34th admitted");
    held.pop();
    assert_eq!(gate.held().expect("held"), 31);
    let again = gate.try_admit().expect("admit");
    assert!(again.is_some(), "not admitted after a close");
    assert!(gate.try_admit().expect("admit").is_none());
    drop(held);
    drop(again);
    assert_eq!(gate.held().expect("held"), 0);
}

// ---------- lookup pool ----------

#[test]
fn t7_lookup_pool_bounds_and_order() {
    let mut pool = LookupPool::new(4, 32);
    for t in 0..4 {
        assert_eq!(pool.submit(t).expect("submit"), Some(Submitted::Started), "token {t}");
    }
    for t in 4..36 {
        assert_eq!(pool.submit(t).expect("submit"), Some(Submitted::Queued), "token {t}");
    }
    assert_eq!(pool.submit(36).expect("submit"), None, "37th lookup accepted");
    assert_eq!(pool.load().expect("load"), (4, 32));
    // Completion starts the oldest queued lookup.
    assert_eq!(pool.complete(2).expect("complete"), Some(4));
    assert_eq!(pool.complete(0).expect("complete"), Some(5));
    // Completing a lookup that is not running (unknown, still queued, or
    // already completed) changes nothing.
    for bogus in [999, 20, 2] {
        assert_eq!(pool.complete(bogus).expect("complete"), None, "token {bogus}");
    }
    assert_eq!(pool.load().expect("load"), (4, 30));
    assert_eq!(pool.submit(36).expect("submit"), Some(Submitted::Queued));
    assert_eq!(pool.submit(37).expect("submit"), Some(Submitted::Queued));
    assert_eq!(pool.submit(38).expect("submit"), None);
}

/// A lookup the router gave up on (after E) keeps its worker until it
/// returns and is never replaced: stuck NSS only reduces capacity, and the
/// excess gets NOT_DISPATCHED(5) through a refused submit (no restart).
#[test]
fn t7_lookup_pool_stuck_workers() {
    let mut pool = LookupPool::new(4, 32);
    for t in 0..4 {
        pool.submit(t).expect("submit");
    }
    // All four workers stuck; the queue fills and then refuses.
    for t in 4..36 {
        assert_eq!(pool.submit(t).expect("submit"), Some(Submitted::Queued));
    }
    assert_eq!(pool.submit(99).expect("submit"), None);
    assert_eq!(pool.load().expect("load"), (4, 32), "a stuck worker was replaced");
    // One stuck lookup finally returns: exactly one queued lookup starts.
    assert_eq!(pool.complete(3).expect("complete"), Some(4));
    assert_eq!(pool.load().expect("load"), (4, 31));
}

// ---------- actor ingress and health slot ----------

#[test]
fn t7_mailbox_bound_and_health_priority() {
    let mut mb: Mailbox<u32> = Mailbox::new(32);
    for i in 0..32 {
        assert_eq!(mb.push(i).expect("push"), Ok(()), "event {i}");
    }
    assert_eq!(mb.push(32).expect("push"), Err(32), "33rd event accepted");
    // Health is taken before any queued event, and only once however often raised.
    mb.raise_health().expect("raise");
    mb.raise_health().expect("raise");
    assert_eq!(mb.next().expect("next"), Some(Item::Health));
    assert_eq!(mb.next().expect("next"), Some(Item::Event(0)));
    mb.raise_health().expect("raise");
    assert_eq!(mb.next().expect("next"), Some(Item::Health));
    assert_eq!(mb.next().expect("next"), Some(Item::Event(1)));
    // The health slot never takes an ingress place.
    assert_eq!(mb.push(99).expect("push"), Ok(()));
    assert_eq!(mb.push(100).expect("push"), Ok(()));
    assert_eq!(mb.push(101).expect("push"), Err(101));
    for i in 2..32 {
        assert_eq!(mb.next().expect("next"), Some(Item::Event(i)));
    }
    assert_eq!(mb.next().expect("next"), Some(Item::Event(99)));
    assert_eq!(mb.next().expect("next"), Some(Item::Event(100)));
    assert_eq!(mb.next().expect("next"), None);
}

// ---------- phone message rate ----------

#[test]
fn t7_phone_message_rate() {
    let mut rate = MessageRate::new(20, 1_000);
    for i in 0..20 {
        assert!(rate.on_message(10_000 + i).expect("rate"), "message {i}");
    }
    assert!(!rate.on_message(10_999).expect("rate"), "21st within 1 s accepted");
    // A fresh session's counter, at the boundary: a message counts while the
    // clock is before its arrival + 1 s (revision 16).
    let mut rate = MessageRate::new(20, 1_000);
    for _ in 0..20 {
        assert!(rate.on_message(10_000).expect("rate"));
    }
    assert!(!rate.on_message(10_999).expect("rate"));
    let mut rate = MessageRate::new(20, 1_000);
    for _ in 0..20 {
        rate.on_message(10_000).expect("rate");
    }
    assert!(rate.on_message(11_000).expect("rate"), "old messages still counted at +1 s");
    // Sliding, not reset every second: 1 message at t, 19 at
    // t + 500 ms. At t + 1 s the first ages out (accepted, 20 counted); 1 ms
    // later the 21st is refused, though a counter reset at t + 1 s would allow it.
    let mut rate = MessageRate::new(20, 1_000);
    assert!(rate.on_message(10_000).expect("rate"));
    for _ in 0..19 {
        assert!(rate.on_message(10_500).expect("rate"));
    }
    assert!(rate.on_message(11_000).expect("rate"), "the aged-out message still counted");
    assert!(!rate.on_message(11_001).expect("rate"), "a reset counter, not a sliding window");
    // A steady 20 per second never trips it.
    let mut rate = MessageRate::new(20, 1_000);
    for i in 0..400 {
        assert!(rate.on_message(20_000 + i * 50).expect("rate"), "steady message {i}");
    }
}

// ---------- session send queue (blocked writer) ----------

#[test]
fn t7_send_queue_blocked_writer() {
    let mut q: SendQueue<u32> = SendQueue::new(8);
    for i in 0..8 {
        assert!(q.push(i).expect("push"), "message {i}");
    }
    // The transport writer is blocked: the 9th is refused, which makes the
    // actor drop the session (I10, tested in request_actor.rs).
    assert!(!q.push(8).expect("push"));
    assert_eq!(q.pop().expect("pop"), Some(0));
    assert!(q.push(8).expect("push"));
    assert!(!q.push(9).expect("push"));
    for i in 1..9 {
        assert_eq!(q.pop().expect("pop"), Some(i));
    }
    assert_eq!(q.pop().expect("pop"), None);
}

// ---------- supervision ----------

#[test]
fn t7_supervisor_feeds_while_all_answer() {
    let mut sup = Supervisor::new(3, 0, S);
    for k in 1..=30 {
        let now = k * H;
        let out = sup.tick(now).expect("tick");
        assert_eq!(out.raise, vec![0, 1, 2]);
        assert!(out.feed_watchdog && out.stalled.is_empty(), "tick {k}: {out:?}");
        for c in 0..3 {
            sup.answered(c, now + 5).expect("answer");
        }
    }
}

/// Stalled once the clock reaches the last answer + S; detected within S + H.
#[test]
fn t7_supervisor_stall_boundary() {
    let mut sup = Supervisor::new(2, 0, S);
    sup.answered(0, 1_000).expect("answer");
    sup.answered(1, 1_000).expect("answer");
    // Component 1 goes silent after 1000; component 0 keeps answering.
    let mut first_stall = None;
    for k in 1..=10 {
        let now = k * H;
        let out = sup.tick(now).expect("tick");
        sup.answered(0, now).expect("answer");
        let stalled = now >= 1_000 + S;
        assert_eq!(out.raise, vec![0, 1], "a stalled component still gets its health flag");
        assert_eq!(out.stalled, if stalled { vec![1] } else { vec![] }, "tick at {now}");
        assert_eq!(out.feed_watchdog, !stalled, "tick at {now}");
        if stalled && first_stall.is_none() {
            first_stall = Some(now);
        }
    }
    assert!(first_stall.is_some_and(|t| t <= 1_000 + S + H));
    // Exactly at the boundary, with a tick placed there.
    let mut sup = Supervisor::new(1, 0, S);
    sup.answered(0, 500).expect("answer");
    assert!(sup.tick(500 + S - 1).expect("tick").feed_watchdog);
    assert!(!sup.tick(500 + S).expect("tick").feed_watchdog);
    // A component that never answers is measured from its start.
    let mut sup = Supervisor::new(1, 7_000, S);
    assert!(sup.tick(7_000 + S - 1).expect("tick").feed_watchdog);
    assert!(!sup.tick(7_000 + S).expect("tick").feed_watchdog);
}

/// Mailbox saturation, not an end-to-end flood: a real session task closes
/// the session at its 21st message in a second (see `t7_phone_message_rate`),
/// and the wiring between session task, actor, and supervisor is checked
/// later, with the v3 server (T14).
///
/// A phone message flood keeps the actor's ingress full, and each event takes
/// 400 ms to process (32 × 400 ms = 12.8 s, more than S). Because the health
/// slot is taken before the next event, the actor still answers every tick
/// within one event's processing, and the watchdog is always fed. A FIFO
/// health event would stall it.
#[test]
fn t7_flood_does_not_cause_false_stall() {
    const EVENT_MS: u64 = 400;
    let mut mb: Mailbox<u64> = Mailbox::new(32);
    let mut sup = Supervisor::new(1, 0, S);
    let mut now = 0u64;
    let mut next_tick = H;
    let mut next_msg = 0u64;
    let mut dropped = 0;
    while now < 120_000 {
        // The flood: the session task offers messages far faster than the actor
        // can take them; overflow is refused (and would close the session).
        while next_msg <= now {
            if mb.push(next_msg).expect("push").is_err() {
                dropped += 1;
            }
            next_msg += 10;
        }
        while next_tick <= now {
            let out = sup.tick(next_tick).expect("tick");
            assert!(out.feed_watchdog, "false stall at {next_tick}: {out:?}");
            mb.raise_health().expect("raise");
            next_tick += H;
        }
        match mb.next().expect("next") {
            Some(Item::Health) => sup.answered(0, now).expect("answer"),
            Some(Item::Event(_)) => now += EVENT_MS,
            None => now += 1,
        }
    }
    assert!(dropped > 0, "the flood never filled the ingress");
}

/// Liveness supervision uses `CLOCK_MONOTONIC` (`mono_ms`), which never runs
/// backward and does not count suspend jumps as a false stall.
#[test]
fn mono_ms_advances_monotonically_for_supervisor() {
    let t0 = daemon::shell::mono_ms();
    let mut sup = Supervisor::new(1, t0, S);
    std::thread::sleep(std::time::Duration::from_millis(15));
    let t1 = daemon::shell::mono_ms();
    assert!(t1 >= t0, "CLOCK_MONOTONIC went backward: {t0} -> {t1}");
    sup.answered(0, t1).expect("answer");
    assert!(sup.tick(t1 + S - 1).expect("tick").feed_watchdog);
    assert!(!sup.tick(t1 + S).expect("tick").feed_watchdog);
}
