//! Router behaviour, docs/protocol_v2.md §15 T7 (revision 16): §4.2 rows 1-4
//! and their order, `E` overrun including a lookup that returns after `E`
//! (never forwarded), a lookup error, a full lookup queue, a full actor
//! ingress, no actor handle, and EOF before forwarding.
//! Runs by default now that `daemon::router` is implemented.

use daemon::request_actor::{status, AttemptId};
use daemon::router::{Forward, Lookup, Router, RouterConfig, RouterEvent, RouterIo};
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Out {
    Submit(AttemptId, String),
    Forward { account: String, attempt: AttemptId, uid: u32, service: String, e_deadline_ms: u64 },
    Result(AttemptId, u8, u8),
    Close(AttemptId),
}

#[derive(Default)]
struct Rec {
    log: Vec<Out>,
    lookup_queue_full: bool,
    /// Forward answer per account (default Accepted).
    forward: HashMap<String, Forward>,
}

impl RouterIo for Rec {
    fn submit_lookup(&mut self, attempt: AttemptId, account: &str) -> bool {
        self.log.push(Out::Submit(attempt, account.to_string()));
        !self.lookup_queue_full
    }
    fn forward(&mut self, account: &str, attempt: AttemptId, uid: u32, service: &str, e_deadline_ms: u64) -> Forward {
        self.log.push(Out::Forward {
            account: account.to_string(),
            attempt,
            uid,
            service: service.to_string(),
            e_deadline_ms,
        });
        self.forward.get(account).copied().unwrap_or(Forward::Accepted)
    }
    fn ipc_result(&mut self, attempt: AttemptId, status: u8, reason: u8) -> bool {
        self.log.push(Out::Result(attempt, status, reason));
        true
    }
    fn ipc_close(&mut self, attempt: AttemptId) {
        self.log.push(Out::Close(attempt));
    }
}

const E: u64 = 2_000;
const T0: u64 = 10_000;

struct H {
    router: Router,
    io: Rec,
    now: u64,
}

impl H {
    fn new() -> H {
        H { router: Router::new(RouterConfig::default()), io: Rec::default(), now: T0 }
    }

    fn ev(&mut self, dt: u64, event: RouterEvent) -> Vec<Out> {
        self.now += dt;
        let start = self.io.log.len();
        self.router.step(self.now, event.clone(), &mut self.io).unwrap_or_else(|e| panic!("step {event:?}: {e:?}"));
        self.io.log[start..].to_vec()
    }

    /// A BEGIN delivered as soon as it completed: E = now + 2 s.
    fn begin(&mut self, attempt: AttemptId, user: &str, service: &str, ruser: &str) -> Vec<Out> {
        let e = self.now + E;
        self.ev(0, begin_event(attempt, user, service, ruser, e))
    }

    fn done(&mut self, dt: u64, attempt: AttemptId, result: Lookup) -> Vec<Out> {
        self.ev(dt, RouterEvent::LookupDone { attempt, result })
    }
}

fn begin_event(attempt: AttemptId, user: &str, service: &str, ruser: &str, e_deadline_ms: u64) -> RouterEvent {
    RouterEvent::Begin { attempt, user: user.into(), service: service.into(), ruser: ruser.into(), e_deadline_ms }
}

/// Same outputs as a multiset, with each attempt's own outputs in order
/// (the order across attempts within one step is not specified).
fn assert_same(got: &[Out], want: &[Out]) {
    let attempt_of = |o: &Out| match o {
        Out::Submit(a, _) | Out::Result(a, _, _) | Out::Close(a) => *a,
        Out::Forward { attempt, .. } => *attempt,
    };
    let mut attempts: Vec<AttemptId> = got.iter().chain(want).map(attempt_of).collect();
    attempts.sort();
    attempts.dedup();
    for a in attempts {
        let g: Vec<&Out> = got.iter().filter(|o| attempt_of(o) == a).collect();
        let w: Vec<&Out> = want.iter().filter(|o| attempt_of(o) == a).collect();
        assert_eq!(g, w, "attempt {a}: got {got:?}");
    }
}

fn answered(attempt: AttemptId, st: u8, reason: u8) -> Vec<Out> {
    vec![Out::Result(attempt, st, reason), Out::Close(attempt)]
}

fn forwarded(attempt: AttemptId, uid: u32, e_deadline_ms: u64) -> Out {
    Out::Forward { account: "alice".into(), attempt, uid, service: "sudo".into(), e_deadline_ms }
}

/// Rows 1-4 in order; a BEGIN that passes them is forwarded with its `E`.
#[test]
fn t7_router_rows_and_order() {
    let cases: Vec<(&str, &str, &str, Lookup, Vec<Out>)> = vec![
        ("sudo", "alice", "row1_unknown", Lookup::NotFound, answered(1, status::NO_ENROLLMENT, 4)),
        ("sudo", "alice", "row2_root", Lookup::Found { uid: 0 }, answered(1, status::NO_ENROLLMENT, 5)),
        ("sudo", "", "row3_ruser_empty", Lookup::Found { uid: 1000 }, answered(1, status::NO_ENROLLMENT, 2)),
        ("sudo", "bob", "row3_ruser_other", Lookup::Found { uid: 1000 }, answered(1, status::NO_ENROLLMENT, 2)),
        ("sudo", "root", "row3_ruser_root", Lookup::Found { uid: 1000 }, answered(1, status::NO_ENROLLMENT, 2)),
        ("su", "alice", "row4_service", Lookup::Found { uid: 1000 }, answered(1, status::NO_ENROLLMENT, 3)),
        ("su", "bob", "row1_before_3_and_4", Lookup::NotFound, answered(1, status::NO_ENROLLMENT, 4)),
        ("su", "bob", "row2_before_3_and_4", Lookup::Found { uid: 0 }, answered(1, status::NO_ENROLLMENT, 5)),
        ("su", "bob", "row3_before_4", Lookup::Found { uid: 1000 }, answered(1, status::NO_ENROLLMENT, 2)),
        ("sudo", "alice", "lookup_error", Lookup::Error, answered(1, status::NOT_DISPATCHED, 5)),
        ("sudo", "alice", "pass", Lookup::Found { uid: 1000 }, vec![forwarded(1, 1000, T0 + E)]),
    ];
    for (service, ruser, name, lookup, want) in cases {
        let mut h = H::new();
        // Rows 1-2 need the lookup, so nothing is answered before it returns.
        assert_eq!(h.begin(1, "alice", service, ruser), vec![Out::Submit(1, "alice".into())], "{name}");
        assert_eq!(h.done(100, 1, lookup), want, "{name}");
        assert_eq!(h.router.owned().expect("owned"), 0, "{name}");
    }
}

#[test]
fn t7_router_no_actor_or_full_ingress() {
    for (forward, want) in [
        (Forward::NoActor, (status::NO_ENROLLMENT, 1)),
        (Forward::Full, (status::NOT_DISPATCHED, 5)),
    ] {
        let mut h = H::new();
        h.io.forward.insert("alice".into(), forward);
        h.begin(1, "alice", "sudo", "alice");
        let out = h.done(1, 1, Lookup::Found { uid: 1000 });
        let mut expected = vec![forwarded(1, 1000, T0 + E)];
        expected.extend(answered(1, want.0, want.1));
        assert_eq!(out, expected, "{forward:?}");
    }
}

/// A full lookup queue answers NOT_DISPATCHED(5) at once, in the BEGIN's step.
#[test]
fn t7_router_lookup_queue_full() {
    let mut h = H::new();
    h.io.lookup_queue_full = true;
    let out = h.begin(1, "alice", "sudo", "alice");
    let mut want = vec![Out::Submit(1, "alice".into())];
    want.extend(answered(1, status::NOT_DISPATCHED, 5));
    assert_eq!(out, want);
    assert_eq!(h.router.owned().expect("owned"), 0);
    assert_eq!(h.done(1, 1, Lookup::Found { uid: 1000 }), vec![], "a lookup that was never queued");
}

/// E overrun: a slow lookup gives NOT_DISPATCHED(5) at exactly E, and its
/// late result is discarded (never forwarded).
#[test]
fn t7_router_e_overrun() {
    let mut h = H::new();
    h.begin(1, "alice", "sudo", "alice");
    assert_eq!(h.router.next_deadline_ms().expect("deadline"), Some(T0 + E));
    assert_eq!(h.ev(E - 1, RouterEvent::Tick), vec![]);
    assert_eq!(h.ev(1, RouterEvent::Tick), answered(1, status::NOT_DISPATCHED, 5));
    assert_eq!(h.router.next_deadline_ms().expect("deadline"), None);
    assert_eq!(h.done(5_000, 1, Lookup::Found { uid: 1000 }), vec![], "late lookup must be discarded");
}

/// A lookup returning exactly at E loses to E (revision 16), without a timer.
#[test]
fn t7_router_lookup_at_e() {
    let mut h = H::new();
    h.begin(1, "alice", "sudo", "alice");
    assert_eq!(h.done(E, 1, Lookup::Found { uid: 1000 }), answered(1, status::NOT_DISPATCHED, 5));
    let mut h = H::new();
    h.begin(1, "alice", "sudo", "alice");
    assert_eq!(h.done(E - 1, 1, Lookup::Found { uid: 1000 }), vec![forwarded(1, 1000, T0 + E)]);
    // Deadlines are checked whenever an event is processed, so another event
    // at E also ends attempt 1.
    let mut h = H::new();
    h.begin(1, "alice", "sudo", "alice");
    h.now += E;
    let e2 = h.now + E;
    let out = h.ev(0, begin_event(2, "alice", "sudo", "alice", e2));
    let mut want = answered(1, status::NOT_DISPATCHED, 5);
    want.push(Out::Submit(2, "alice".into()));
    assert_same(&out, &want);
}

/// E runs from when the BEGIN became complete, not from when the router
/// takes it: a BEGIN that waited in a queue gets no extra time.
#[test]
fn t7_router_delayed_begin() {
    // Delivered exactly at its E: answered at once, no lookup submitted.
    let mut h = H::new();
    let out = h.ev(0, begin_event(1, "alice", "sudo", "alice", T0));
    assert_eq!(out, answered(1, status::NOT_DISPATCHED, 5));
    // Delivered after its E.
    let mut h = H::new();
    let out = h.ev(0, begin_event(1, "alice", "sudo", "alice", T0 - 500));
    assert_eq!(out, answered(1, status::NOT_DISPATCHED, 5));
    // Delivered 1.5 s late: only 0.5 s remain for the lookup.
    let mut h = H::new();
    assert_eq!(h.ev(0, begin_event(1, "alice", "sudo", "alice", T0 + 500)), vec![Out::Submit(1, "alice".into())]);
    assert_eq!(h.router.next_deadline_ms().expect("deadline"), Some(T0 + 500));
    assert_eq!(h.done(500, 1, Lookup::Found { uid: 1000 }), answered(1, status::NOT_DISPATCHED, 5));
    // And the E handed to the actor is the original one.
    let mut h = H::new();
    h.ev(0, begin_event(1, "alice", "sudo", "alice", T0 + 500));
    assert_eq!(h.done(499, 1, Lookup::Found { uid: 1000 }), vec![forwarded(1, 1000, T0 + 500)]);
}

/// EOF before forwarding: the connection is closed and nothing is written;
/// after forwarding, the router no longer owns the attempt.
#[test]
fn t7_router_shim_closed() {
    let mut h = H::new();
    h.begin(1, "alice", "sudo", "alice");
    assert_eq!(h.ev(10, RouterEvent::ShimClosed { attempt: 1 }), vec![Out::Close(1)]);
    assert_eq!(h.done(10, 1, Lookup::Found { uid: 1000 }), vec![]);
    assert_eq!(h.ev(E, RouterEvent::Tick), vec![]);
    let mut h = H::new();
    h.begin(1, "alice", "sudo", "alice");
    h.done(10, 1, Lookup::Found { uid: 1000 });
    assert_eq!(h.ev(10, RouterEvent::ShimClosed { attempt: 1 }), vec![], "the actor owns it now");
}

/// Attempts are independent: each has its own E and lookup.
#[test]
fn t7_router_concurrent_attempts() {
    let mut h = H::new();
    h.begin(1, "alice", "sudo", "alice");
    h.now += 1_000;
    h.begin(2, "alice", "sudo", "alice");
    assert_eq!(h.router.owned().expect("owned"), 2);
    assert_eq!(h.router.next_deadline_ms().expect("deadline"), Some(T0 + E));
    assert_eq!(h.done(0, 2, Lookup::Found { uid: 1000 }), vec![forwarded(2, 1000, T0 + 1_000 + E)]);
    assert_eq!(h.ev(E - 1_000, RouterEvent::Tick), answered(1, status::NOT_DISPATCHED, 5));
    assert_eq!(h.router.owned().expect("owned"), 0);
}

/// T8: the requester (`ruser`) must equal the account byte for byte, and
/// root is refused by UID whatever the name or requester (revision 17).
#[test]
fn t8_requester_rules() {
    let alice = Lookup::Found { uid: 1000 };
    let root = Lookup::Found { uid: 0 };
    let cases: Vec<(&str, &str, &str, Lookup, Vec<Out>)> = vec![
        ("unset", "alice", "", alice, answered(1, status::NO_ENROLLMENT, 2)),
        ("other_user", "alice", "bob", alice, answered(1, status::NO_ENROLLMENT, 2)),
        ("root_requester", "alice", "root", alice, answered(1, status::NO_ENROLLMENT, 2)),
        ("case_differs", "alice", "Alice", alice, answered(1, status::NO_ENROLLMENT, 2)),
        ("prefix", "alice", "alic", alice, answered(1, status::NO_ENROLLMENT, 2)),
        ("longer", "alice", "alice2", alice, answered(1, status::NO_ENROLLMENT, 2)),
        ("trailing_space", "alice", "alice ", alice, answered(1, status::NO_ENROLLMENT, 2)),
        // "josé" precomposed (U+00E9) versus decomposed (e + U+0301): not equal.
        ("unicode_not_normalized", "jos\u{e9}", "jose\u{301}", alice, answered(1, status::NO_ENROLLMENT, 2)),
        ("same_bytes_non_ascii", "jos\u{e9}", "jos\u{e9}", alice, vec![Out::Forward {
            account: "jos\u{e9}".into(),
            attempt: 1,
            uid: 1000,
            service: "sudo".into(),
            e_deadline_ms: T0 + E,
        }]),
        // Root, even asking for itself, and a UID 0 alias: row 2 before row 3.
        ("root_self", "root", "root", root, answered(1, status::NO_ENROLLMENT, 5)),
        ("uid0_alias", "toor", "toor", root, answered(1, status::NO_ENROLLMENT, 5)),
        ("uid0_alias_other_requester", "toor", "alice", root, answered(1, status::NO_ENROLLMENT, 5)),
        // The name "root" with a non-zero UID is an ordinary user (root is by UID).
        ("root_name_nonzero_uid", "root", "root", alice, vec![Out::Forward {
            account: "root".into(),
            attempt: 1,
            uid: 1000,
            service: "sudo".into(),
            e_deadline_ms: T0 + E,
        }]),
        // A user whose name is "root"-like but UID is not 0 is an ordinary user.
        ("rootish_name", "rooty", "rooty", alice, vec![Out::Forward {
            account: "rooty".into(),
            attempt: 1,
            uid: 1000,
            service: "sudo".into(),
            e_deadline_ms: T0 + E,
        }]),
    ];
    for (name, user, ruser, lookup, want) in cases {
        let mut h = H::new();
        // BEGIN only submits the lookup for the account: nothing
        // is forwarded or answered before rows 1-2 can be decided.
        assert_eq!(h.begin(1, user, "sudo", ruser), vec![Out::Submit(1, user.into())], "{name}");
        assert_eq!(h.done(100, 1, lookup), want, "{name}");
        assert_eq!(h.router.owned().expect("owned"), 0, "{name}");
        assert_eq!(h.done(1, 1, lookup), vec![], "{name}: a repeated lookup result must do nothing");
        assert_eq!(h.router.owned().expect("owned"), 0, "{name}: ownership after a repeated result");
    }
}
