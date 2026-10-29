//! Request actor behaviour, docs/protocol_v2.md §15 T3-T6 (revision 15):
//! T3 COMMIT versus EOF/ABORT order in `CANDIDATE` and EOF defined in-stream;
//! T4 seeded interleavings, two or more attempts per account included,
//! checked by an oracle for I1-I7 and for the cause of every terminal
//! transition; T5 duplicate, late, and premature `COMMIT`, revocation, session
//! loss and replacement, signature and key checks, and §4.5 replies; T6 the
//! password and deny windows (I8), which the T4 oracle also predicts.

use daemon::request_actor::{
    outcome, status, ActorConfig, ActorIo, ApprovalFields, ApprovalVerifier, AttemptId, DecisionKind, Event,
    IpcOut, PhoneDecision, PhoneOut, RequestActor, RequestId, SessionId, ShimEvent, ShimStream, Windows,
    ERROR_BAD_MESSAGE,
};
use serde_json::Value;
use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::path::PathBuf;

// ---------- recording I/O and a fake verifier ----------

#[derive(Debug, Clone, PartialEq, Eq)]
enum Out {
    /// An IPC write attempt and whether it succeeded.
    Ipc(AttemptId, IpcOut, bool),
    IpcClose(AttemptId),
    /// A session enqueue and whether the queue accepted it.
    Phone(SessionId, PhoneOut, bool),
    PhoneClose(SessionId),
}

/// xorshift64*: a fixed, dependency-free generator so every seed replays.
#[derive(Clone)]
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Rng {
        Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

#[derive(Default)]
struct Rec {
    log: Vec<Out>,
    fail_notice: HashSet<AttemptId>,
    fail_prepared: HashSet<AttemptId>,
    /// RESULT writes fail (the shim already closed).
    fail_result: HashSet<AttemptId>,
    /// The next session enqueue finds the queue full.
    fail_next_send: bool,
    /// Random full-queue injection: (generator, percent).
    send_faults: Option<(Rng, u64)>,
    /// T10: serve these bytes, in order and however the draws are split
    /// (`ActorIo::random`: request ID, then nonce); running out is a failure.
    fixed_random: Option<Vec<u8>>,
    counter: u64,
}

impl ActorIo for Rec {
    fn ipc_write(&mut self, attempt: AttemptId, frame: IpcOut) -> bool {
        let ok = match frame {
            IpcOut::Notice => !self.fail_notice.contains(&attempt),
            IpcOut::Prepared => !self.fail_prepared.contains(&attempt),
            IpcOut::Result { .. } => !self.fail_result.contains(&attempt),
        };
        self.log.push(Out::Ipc(attempt, frame, ok));
        ok
    }
    fn ipc_close(&mut self, attempt: AttemptId) {
        self.log.push(Out::IpcClose(attempt));
    }
    fn phone_send(&mut self, session: SessionId, msg: PhoneOut) -> bool {
        let mut ok = !std::mem::take(&mut self.fail_next_send);
        if let Some((rng, pct)) = &mut self.send_faults {
            ok &= rng.below(100) >= *pct;
        }
        self.log.push(Out::Phone(session, msg, ok));
        ok
    }
    fn phone_close(&mut self, session: SessionId) {
        self.log.push(Out::PhoneClose(session));
    }
    fn random(&mut self, out: &mut [u8]) {
        if let Some(stream) = &mut self.fixed_random {
            assert!(stream.len() >= out.len(), "the actor drew more than one request ID and nonce");
            out.copy_from_slice(&stream[..out.len()]);
            stream.drain(..out.len());
            return;
        }
        // Distinct, non-zero, deterministic bytes.
        for chunk in out.chunks_mut(8) {
            self.counter += 1;
            let v = self.counter.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
            chunk.copy_from_slice(&v.to_le_bytes()[..chunk.len()]);
        }
    }
}

/// A deterministic stand-in for ECDSA: the signature is a keyed digest of
/// every §6.3 field, so a signature made for other fields never verifies.
fn fake_sig(approval_pub: &[u8], f: &ApprovalFields) -> [u8; 64] {
    let mut sig = [0u8; 64];
    for (i, chunk) in sig.chunks_mut(8).enumerate() {
        let mut h = DefaultHasher::new();
        (i, approval_pub, f.host_id, f.enrollment_id, f.channel_binding, f.request_id, f.nonce).hash(&mut h);
        (&f.account, &f.service, f.deadline_s, f.issued_at).hash(&mut h);
        chunk.copy_from_slice(&h.finish().to_le_bytes());
    }
    sig
}

struct FakeVerifier;

impl ApprovalVerifier for FakeVerifier {
    fn verify(&self, approval_pub: &[u8], fields: &ApprovalFields, sig: &[u8; 64]) -> bool {
        *sig == fake_sig(approval_pub, fields)
    }
}

// ---------- harness ----------

const D: u64 = 30_000;
const C: u64 = 5_000;
const F: u64 = 20_000;
const W: u64 = 60_000;
/// Rate limit and tombstone cap (§2, revision 41).
const PER_MINUTE: u64 = 20;
const PER_HOUR: u64 = 200;
const TOMBSTONE_CAP: u64 = 256;
const S1: SessionId = 1;
const S2: SessionId = 2;
const A1: AttemptId = 1;
const A2: AttemptId = 2;
const ISSUED_AT: u64 = 1_790_000_000;

fn cb(session: SessionId) -> [u8; 32] {
    [0xc0 ^ session as u8; 32]
}

/// What the phone received in a REQUEST, and on which session.
#[derive(Debug, Clone)]
struct Req {
    session: SessionId,
    request_id: RequestId,
    nonce: [u8; 32],
    account: String,
    service: String,
    deadline_s: u64,
    issued_at: u64,
}

fn req_in(out: &[Out]) -> Option<Req> {
    out.iter().find_map(|o| match o {
        Out::Phone(s, PhoneOut::Request { request_id, nonce, account, service, deadline_s, issued_at }, _) => {
            Some(Req {
                session: *s,
                request_id: *request_id,
                nonce: *nonce,
                account: account.clone(),
                service: service.clone(),
                deadline_s: *deadline_s,
                issued_at: *issued_at,
            })
        }
        _ => None,
    })
}

fn fields(cfg: &ActorConfig, r: &Req, session: SessionId) -> ApprovalFields {
    ApprovalFields {
        host_id: cfg.host_id,
        enrollment_id: cfg.enrollment_id,
        channel_binding: cb(session),
        request_id: r.request_id,
        nonce: r.nonce,
        account: r.account.clone(),
        service: r.service.clone(),
        deadline_s: r.deadline_s,
        issued_at: r.issued_at,
    }
}

/// A correctly signed approval for r on the session that carried it.
fn approval(cfg: &ActorConfig, r: &Req) -> PhoneDecision {
    PhoneDecision {
        request_id: r.request_id,
        kind: DecisionKind::Approve,
        sig: Some(fake_sig(&cfg.approval_pub, &fields(cfg, r, r.session))),
        reason: None,
    }
}

fn plain(rid: RequestId, kind: DecisionKind) -> PhoneDecision {
    let reason = if kind == DecisionKind::CannotApprove { Some(2) } else { None };
    PhoneDecision { request_id: rid, kind, sig: None, reason }
}

struct H {
    actor: RequestActor,
    cfg: ActorConfig,
    io: Rec,
    now: u64,
}

impl H {
    /// An actor with a fresh ready session S1 at t = 1000 ms.
    fn ready() -> H {
        let cfg = ActorConfig::default();
        let mut h = H {
            actor: RequestActor::new(cfg.clone(), Box::new(FakeVerifier)),
            cfg,
            io: Rec::default(),
            now: 1_000,
        };
        h.ev(0, Event::SessionReady { session: S1, channel_binding: cb(S1) });
        h.ev(0, Event::PhoneMessage { session: S1 });
        h
    }

    /// Advances the clock by dt ms, runs one step, returns its outputs.
    fn ev(&mut self, dt: u64, event: Event) -> Vec<Out> {
        self.now += dt;
        let start = self.io.log.len();
        self.actor.step(self.now, event.clone(), &mut self.io).unwrap_or_else(|e| panic!("step {event:?}: {e:?}"));
        self.io.log[start..].to_vec()
    }

    fn begin(&mut self, dt: u64, attempt: AttemptId) -> Vec<Out> {
        let e = self.now + dt + 2_000;
        self.ev(
            dt,
            Event::Begin { attempt, uid: 1000, service: "sudo".into(), e_deadline_ms: e, issued_at: ISSUED_AT },
        )
    }

    /// BEGIN that must dispatch on S1.
    fn dispatch(&mut self, attempt: AttemptId) -> Req {
        let out = self.begin(0, attempt);
        let r = req_in(&out).unwrap_or_else(|| panic!("no REQUEST dispatched: {out:?}"));
        let n = out.iter().position(|o| *o == Out::Ipc(attempt, IpcOut::Notice, true));
        let q = out.iter().position(|o| matches!(o, Out::Phone(S1, PhoneOut::Request { .. }, true)));
        assert!(n.is_some() && q.is_some() && n < q, "I1: NOTICE written before REQUEST: {out:?}");
        assert_eq!((r.account.as_str(), r.service.as_str(), r.deadline_s, r.issued_at), ("alice", "sudo", 30, ISSUED_AT));
        r
    }

    /// BEGIN that must dispatch on the given session.
    fn dispatch_on(&mut self, attempt: AttemptId, session: SessionId) -> Req {
        let out = self.begin(0, attempt);
        let r = req_in(&out).unwrap_or_else(|| panic!("no REQUEST dispatched: {out:?}"));
        assert_eq!(r.session, session, "{out:?}");
        r
    }

    fn decide(&mut self, dt: u64, session: SessionId, decision: PhoneDecision) -> Vec<Out> {
        self.ev(dt, Event::Decision { session, decision })
    }

    fn approve(&mut self, dt: u64, r: &Req) -> Vec<Out> {
        let d = approval(&self.cfg, r);
        self.decide(dt, S1, d)
    }

    fn shim(&mut self, dt: u64, attempt: AttemptId, event: ShimEvent) -> Vec<Out> {
        self.ev(dt, Event::Shim { attempt, event })
    }

    /// Dispatch and a valid approval: the attempt is CANDIDATE.
    fn candidate(&mut self, attempt: AttemptId) -> Req {
        let r = self.dispatch(attempt);
        let out = self.approve(0, &r);
        assert_same(&out, &[Out::Ipc(attempt, IpcOut::Prepared, true)]);
        r
    }

    fn tombstone(&self, rid: &RequestId) -> Option<u8> {
        self.actor.tombstone(rid).expect("tombstone")
    }
}

fn result(attempt: AttemptId, status: u8, reason: u8) -> Out {
    Out::Ipc(attempt, IpcOut::Result { status, reason }, true)
}

fn close(rid: RequestId, outcome: u8) -> Out {
    Out::Phone(S1, PhoneOut::Close { request_id: rid, outcome }, true)
}

/// Same outputs as a multiset, plus the orders the spec requires: nothing
/// written to a connection or session after it is closed.
fn assert_same(got: &[Out], want: &[Out]) {
    let key = |v: &[Out]| {
        let mut k: Vec<String> = v.iter().map(|o| format!("{o:?}")).collect();
        k.sort();
        k
    };
    assert_eq!(key(got), key(want), "outputs differ: got {got:?}");
    assert_close_order(got);
}

fn assert_close_order(got: &[Out]) {
    for (i, o) in got.iter().enumerate() {
        match o {
            Out::IpcClose(a) => assert!(
                !got[i..].iter().any(|x| matches!(x, Out::Ipc(b, _, _) if b == a)),
                "write after the connection closed: {got:?}"
            ),
            Out::PhoneClose(s) => assert!(
                !got[i..].iter().any(|x| matches!(x, Out::Phone(t, _, _) if t == s)),
                "send after the session closed: {got:?}"
            ),
            _ => {}
        }
    }
}

/// The IPC outputs only, for cases where session housekeeping is not fixed.
fn ipc_only(out: &[Out]) -> Vec<Out> {
    out.iter().filter(|o| matches!(o, Out::Ipc(..) | Out::IpcClose(_))).cloned().collect()
}

// ---------- T3: COMMIT versus EOF/ABORT in CANDIDATE ----------

#[test]
fn t3_commit_then_eof_consumes_once() {
    let mut h = H::ready();
    let r = h.candidate(A1);
    let out = h.shim(0, A1, ShimEvent::Commit);
    assert_same(&out, &[result(A1, status::APPROVED, 0), Out::IpcClose(A1), close(r.request_id, outcome::APPROVED_USED)]);
    assert_same(&h.shim(0, A1, ShimEvent::Eof), &[]);
    assert_eq!(h.tombstone(&r.request_id), Some(outcome::APPROVED_USED));
}

#[test]
fn t3_eof_then_commit_never_consumes() {
    let mut h = H::ready();
    let r = h.candidate(A1);
    let out = h.shim(0, A1, ShimEvent::Eof);
    assert_same(&out, &[Out::IpcClose(A1), close(r.request_id, outcome::APPROVED_NOT_USED)]);
    assert_same(&h.shim(0, A1, ShimEvent::Commit), &[]);
    assert_eq!(h.tombstone(&r.request_id), Some(outcome::APPROVED_NOT_USED));
}

#[test]
fn t3_abort_then_commit_never_consumes() {
    let mut h = H::ready();
    let r = h.candidate(A1);
    let out = h.shim(0, A1, ShimEvent::Abort);
    assert_same(&out, &[Out::IpcClose(A1), close(r.request_id, outcome::APPROVED_NOT_USED)]);
    assert_same(&h.shim(0, A1, ShimEvent::Commit), &[]);
    assert_eq!(h.tombstone(&r.request_id), Some(outcome::APPROVED_NOT_USED));
}

/// I4's accepted limit: COMMIT processed first consumes the approval even
/// if the shim is gone before RESULT can be written.
#[test]
fn t3_commit_then_dead_shim_still_consumed() {
    let mut h = H::ready();
    let r = h.candidate(A1);
    h.io.fail_result.insert(A1);
    let out = h.shim(0, A1, ShimEvent::Commit);
    assert_same(
        &out,
        &[
            Out::Ipc(A1, IpcOut::Result { status: status::APPROVED, reason: 0 }, false),
            Out::IpcClose(A1),
            close(r.request_id, outcome::APPROVED_USED),
        ],
    );
    assert_eq!(h.tombstone(&r.request_id), Some(outcome::APPROVED_USED));
}

/// EOF while DISPATCHED: nothing to consume, the phone is told.
#[test]
fn t3_eof_while_dispatched() {
    let mut h = H::ready();
    let r = h.dispatch(A1);
    let rid = r.request_id;
    assert_same(&h.shim(0, A1, ShimEvent::Eof), &[Out::IpcClose(A1), close(rid, outcome::CANCELLED_BY_HOST)]);
    // A later approval for it is answered from the tombstone and grants nothing.
    assert_same(&h.approve(0, &r), &[close(rid, outcome::CANCELLED_BY_HOST)]);
}

// ---------- T3: EOF defined in-stream (ShimStream) ----------

fn vectors() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/vectors/ipc_v3.json");
    serde_json::from_str(&std::fs::read_to_string(path).expect("ipc_v3.json")).expect("json")
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn frame(v: &Value, list: &str, name: &str) -> Vec<u8> {
    let f = v[list].as_array().unwrap().iter().find(|f| f["name"] == name);
    hex(f.unwrap_or_else(|| panic!("no vector {name}"))["bytes"].as_str().unwrap())
}

const IID: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];

fn stream(chunks: &[&[u8]], eof: bool) -> Vec<ShimEvent> {
    let mut s = ShimStream::new(IID);
    let mut events = Vec::new();
    for c in chunks {
        events.extend(s.push(c).expect("push"));
    }
    if eof {
        events.extend(s.eof().expect("eof"));
    }
    events
}

#[test]
fn t3_stream_order() {
    use ShimEvent::*;
    let v = vectors();
    let commit = frame(&v, "frames", "commit");
    let abort = frame(&v, "frames", "abort");
    let both = [commit.clone(), abort.clone()].concat();
    let mut other_id = commit.clone();
    other_id[8] ^= 0xff;
    let partial_abort = [commit.clone(), abort[..5].to_vec()].concat();
    type StreamCase<'a> = (&'a str, Vec<&'a [u8]>, bool, Vec<ShimEvent>);
    let cases: Vec<StreamCase<'_>> = vec![
        ("eof_only", vec![], true, vec![Eof]),
        ("commit_then_eof", vec![&commit], true, vec![Commit, Eof]),
        ("commit_and_abort_one_read", vec![&both], false, vec![Commit, Abort]),
        ("abort_then_commit", vec![&abort, &commit], false, vec![Abort, Commit]),
        ("commit_split_across_reads", vec![&commit[..10], &commit[10..]], false, vec![Commit]),
        ("commit_bytewise_no_early_event", vec![&commit[..25]], false, vec![]),
        ("partial_frame_then_eof_is_eof", vec![&partial_abort], true, vec![Commit, Eof]),
        ("half_header_then_eof", vec![&commit[..3]], true, vec![Eof]),
        ("other_ipc_id", vec![&other_id], false, vec![Other]),
    ];
    for (name, chunks, eof, want) in cases {
        assert_eq!(stream(&chunks, eof), want, "{name}");
    }
    // Bytewise delivery yields the event only on the last byte.
    let mut s = ShimStream::new(IID);
    for (i, b) in commit.iter().enumerate() {
        let got = s.push(std::slice::from_ref(b)).expect("push");
        assert_eq!(got, if i + 1 == commit.len() { vec![Commit] } else { vec![] }, "byte {i}");
    }
    // A malformed or wrong-direction frame ends the stream.
    for name in ["begin_basic", "prepared", "notice_basic"] {
        let f = frame(&v, "frames", name);
        assert_eq!(stream(&[&f, &commit], true), vec![Other], "{name} then COMMIT and EOF");
    }
    let bad = frame(&v, "invalid_frames", "commit_body");
    assert_eq!(stream(&[&bad, &commit], true), vec![Other], "commit_body");
}

// ---------- T5: duplicate, late, and premature COMMIT ----------

#[test]
fn t5_premature_commit_while_dispatched() {
    let mut h = H::ready();
    let r = h.dispatch(A1);
    let rid = r.request_id;
    let out = h.shim(10, A1, ShimEvent::Commit);
    assert_same(&out, &[result(A1, status::INTERNAL_ERROR, 0), Out::IpcClose(A1), close(rid, outcome::CANCELLED_BY_HOST)]);
    assert_same(&h.approve(10, &r), &[close(rid, outcome::CANCELLED_BY_HOST)]);
    assert_eq!(h.tombstone(&rid), Some(outcome::CANCELLED_BY_HOST));
}

#[test]
fn t5_duplicate_commit() {
    let mut h = H::ready();
    let r = h.candidate(A1);
    h.shim(0, A1, ShimEvent::Commit);
    assert_same(&h.shim(0, A1, ShimEvent::Commit), &[]);
    assert_same(&h.shim(1, A1, ShimEvent::Commit), &[]);
    let approvals = h.io.log.iter().filter(|o| matches!(o, Out::Ipc(_, IpcOut::Result { status: 0, .. }, _))).count();
    assert_eq!(approvals, 1);
    assert_eq!(h.tombstone(&r.request_id), Some(outcome::APPROVED_USED));
}

#[test]
fn t5_commit_just_inside_window() {
    let mut h = H::ready();
    let r = h.candidate(A1);
    let out = h.shim(C - 1, A1, ShimEvent::Commit);
    assert_same(&out, &[result(A1, status::APPROVED, 0), Out::IpcClose(A1), close(r.request_id, outcome::APPROVED_USED)]);
}

/// Revision 13: the commit window has passed once the clock reaches it.
#[test]
fn t5_commit_exactly_at_window_end() {
    let mut h = H::ready();
    let r = h.candidate(A1);
    let out = h.shim(C, A1, ShimEvent::Commit);
    assert_same(
        &out,
        &[result(A1, status::FAILED_AFTER_DISPATCH, 4), Out::IpcClose(A1), close(r.request_id, outcome::APPROVED_NOT_USED)],
    );
    assert_eq!(h.tombstone(&r.request_id), Some(outcome::APPROVED_NOT_USED));
}

#[test]
fn t5_window_timer_then_late_commit() {
    let mut h = H::ready();
    let r = h.candidate(A1);
    let deadline = h.actor.next_deadline_ms().expect("deadline");
    assert!(deadline.is_some_and(|d| d <= h.now + C), "C must be pending: {deadline:?}");
    let out = h.ev(C + 1, Event::Tick);
    assert_same(
        &out,
        &[result(A1, status::FAILED_AFTER_DISPATCH, 4), Out::IpcClose(A1), close(r.request_id, outcome::APPROVED_NOT_USED)],
    );
    assert_same(&h.shim(1, A1, ShimEvent::Commit), &[]);
}

/// D does not apply in CANDIDATE: an approval made just before D can still be committed.
#[test]
fn t5_commit_after_d_within_window() {
    let mut h = H::ready();
    let r = h.dispatch(A1);
    h.ev(15_000, Event::PhoneMessage { session: S1 });
    assert_same(&h.approve(D - 15_001, &r), &[Out::Ipc(A1, IpcOut::Prepared, true)]);
    let out = h.shim(100, A1, ShimEvent::Commit);
    assert_same(&out, &[result(A1, status::APPROVED, 0), Out::IpcClose(A1), close(r.request_id, outcome::APPROVED_USED)]);
}

/// A decision processed exactly at D takes the deadline row: no PREPARED.
#[test]
fn t5_approve_exactly_at_d() {
    let mut h = H::ready();
    let r = h.dispatch(A1);
    h.ev(15_000, Event::PhoneMessage { session: S1 });
    let out = h.approve(D - 15_000, &r);
    assert_same(&out, &[result(A1, status::FAILED_AFTER_DISPATCH, 1), Out::IpcClose(A1), close(r.request_id, outcome::EXPIRED)]);
    assert_same(&h.shim(0, A1, ShimEvent::Commit), &[]);
}

// ---------- T5: signatures and keys (§6.4, checked inside the actor) ----------

type MakeDecision = Box<dyn Fn(&ActorConfig, &Req) -> PhoneDecision>;

#[test]
fn t5_approval_signed_for_other_fields_rejected() {
    let resign = |change: fn(&mut Req)| -> MakeDecision {
        Box::new(move |cfg, r| {
            let mut r2 = r.clone();
            change(&mut r2);
            PhoneDecision { sig: approval(cfg, &r2).sig, ..approval(cfg, r) }
        })
    };
    let cases: Vec<(&str, MakeDecision)> = vec![
        ("other_nonce", resign(|r| r.nonce[0] ^= 1)),
        ("other_channel_binding", resign(|r| r.session = S2)),
        ("other_service", resign(|r| r.service = "su".into())),
        ("other_deadline", resign(|r| r.deadline_s += 1)),
        ("missing_sig", Box::new(|cfg, r| PhoneDecision { sig: None, ..approval(cfg, r) })),
        ("approve_with_reason", Box::new(|cfg, r| PhoneDecision { reason: Some(1), ..approval(cfg, r) })),
        ("deny_with_sig", Box::new(|cfg, r| PhoneDecision { kind: DecisionKind::Deny, ..approval(cfg, r) })),
        ("deny_with_reason", Box::new(|_, r| PhoneDecision { reason: Some(1), ..plain(r.request_id, DecisionKind::Deny) })),
        (
            "deny_without_window_with_sig",
            Box::new(|cfg, r| PhoneDecision { kind: DecisionKind::DenyWithoutWindow, ..approval(cfg, r) }),
        ),
        (
            "deny_without_window_with_reason",
            Box::new(|_, r| PhoneDecision { reason: Some(1), ..plain(r.request_id, DecisionKind::DenyWithoutWindow) }),
        ),
        (
            "use_password_with_sig",
            Box::new(|cfg, r| PhoneDecision { kind: DecisionKind::UsePassword, ..approval(cfg, r) }),
        ),
        (
            "use_password_without_window_with_sig",
            Box::new(|cfg, r| PhoneDecision { kind: DecisionKind::UsePasswordWithoutWindow, ..approval(cfg, r) }),
        ),
        (
            "use_password_without_window_with_reason",
            Box::new(|_, r| PhoneDecision { reason: Some(1), ..plain(r.request_id, DecisionKind::UsePasswordWithoutWindow) }),
        ),
        (
            "cannot_approve_without_reason",
            Box::new(|_, r| PhoneDecision { request_id: r.request_id, kind: DecisionKind::CannotApprove, sig: None, reason: None }),
        ),
    ];
    for (name, make) in cases {
        let mut h = H::ready();
        let r = h.dispatch(A1);
        let d = make(&h.cfg, &r);
        let out = h.decide(0, S1, d);
        let want = [result(A1, status::FAILED_AFTER_DISPATCH, 5), Out::IpcClose(A1), close(r.request_id, outcome::REJECTED)];
        assert_same(&out, &want);
        assert_eq!(h.tombstone(&r.request_id), Some(outcome::REJECTED), "{name}");
    }
}

#[test]
fn t5_other_decisions_while_dispatched() {
    let cases = [
        (DecisionKind::Deny, status::DENIED, 1, outcome::DENIED),
        (DecisionKind::DenyWithoutWindow, status::DENIED, 1, outcome::DENIED),
        (DecisionKind::UsePassword, status::USER_CHOSE_PASSWORD, 0, outcome::PASSWORD_CHOSEN),
        (DecisionKind::UsePasswordWithoutWindow, status::USER_CHOSE_PASSWORD, 0, outcome::PASSWORD_CHOSEN),
        (DecisionKind::CannotApprove, status::FAILED_AFTER_DISPATCH, 3, outcome::CANCELLED_BY_HOST),
    ];
    for (kind, st, reason, oc) in cases {
        let mut h = H::ready();
        let r = h.dispatch(A1);
        let out = h.decide(0, S1, plain(r.request_id, kind));
        assert_same(&out, &[result(A1, st, reason), Out::IpcClose(A1), close(r.request_id, oc)]);
        // §4.5: a later decision for it is answered from the tombstone.
        assert_same(&h.approve(1, &r), &[close(r.request_id, oc)]);
    }
}

/// §4.5: tombstoned requests are answered with their recorded outcome, on
/// whichever session is current, including after a replacement.
#[test]
fn t5_tombstone_replies() {
    // approved_used, replayed on the same session.
    let mut h = H::ready();
    let r = h.candidate(A1);
    h.shim(0, A1, ShimEvent::Commit);
    assert_same(&h.approve(1, &r), &[close(r.request_id, outcome::APPROVED_USED)]);
    // cancelled_by_host after EOF, replayed on a replacement session S2.
    let mut h = H::ready();
    let r = h.dispatch(A1);
    h.shim(0, A1, ShimEvent::Eof);
    h.ev(10, Event::SessionReady { session: S2, channel_binding: cb(S2) });
    let out = h.decide(10, S2, plain(r.request_id, DecisionKind::Deny));
    let want = Out::Phone(S2, PhoneOut::Close { request_id: r.request_id, outcome: outcome::CANCELLED_BY_HOST }, true);
    assert_same(&out, &[want]);
    // Session loss records cancelled_by_host (revision 14), replayed on S2.
    let mut h = H::ready();
    let r = h.dispatch(A1);
    h.ev(10, Event::SessionLost { session: S1 });
    h.ev(10, Event::SessionReady { session: S2, channel_binding: cb(S2) });
    let out = h.decide(10, S2, plain(r.request_id, DecisionKind::Deny));
    let want = Out::Phone(S2, PhoneOut::Close { request_id: r.request_id, outcome: outcome::CANCELLED_BY_HOST }, true);
    assert_same(&out, &[want]);
}

/// Tombstones: at most TOMBSTONE_CAP, oldest evicted first, each outcome kept.
/// TOMBSTONE_CAP + 6 requests one every 180 s stay within the
/// rate limit (20 in any 3600 s), so every tombstone is far older than the 600 s
/// minimum when it is evicted. An evicted ID is then unknown: ERROR and the
/// session closes.
#[test]
fn t5_tombstone_eviction() {
    let mut h = H::ready();
    let mut ids = Vec::new();
    for i in 0..TOMBSTONE_CAP + 6 {
        let attempt = 100 + i;
        let out = h.retry(if i == 0 { 0 } else { 180_000 }, S1, attempt);
        let r = req_in(&out).unwrap_or_else(|| panic!("request {i} not dispatched: {out:?}"));
        // Alternate ends so the recorded outcomes differ.
        let want = if i % 2 == 0 {
            h.shim(1, attempt, ShimEvent::Eof);
            outcome::CANCELLED_BY_HOST
        } else {
            h.decide(1, S1, plain(r.request_id, DecisionKind::Deny));
            outcome::DENIED
        };
        ids.push((r.request_id, want));
    }
    for (i, (rid, want)) in ids.iter().enumerate() {
        let kept = h.tombstone(rid);
        if i < 6 {
            assert_eq!(kept, None, "request {i} should have been evicted (6 over the cap)");
        } else {
            assert_eq!(kept, Some(*want), "request {i}");
        }
    }
    // The oldest kept one is answered with its outcome.
    let (kept, oc) = ids[6];
    assert_same(&h.decide(1, S1, plain(kept, DecisionKind::Deny)), &[close(kept, oc)]);
    // An evicted one is no longer known: ERROR(BAD_MESSAGE), session closed.
    let (gone, _) = ids[0];
    assert_same(
        &h.decide(1, S1, plain(gone, DecisionKind::Deny)),
        &[Out::Phone(S1, PhoneOut::Error { code: ERROR_BAD_MESSAGE }, true), Out::PhoneClose(S1)],
    );
}

// ---------- T5: sessions (§4.3, §4.5, §5.3, I10) ----------

#[test]
fn t5_session_replaced_while_dispatched() {
    let mut h = H::ready();
    let r = h.dispatch(A1);
    let out = h.ev(10, Event::SessionReady { session: S2, channel_binding: cb(S2) });
    assert_eq!(ipc_only(&out), vec![result(A1, status::FAILED_AFTER_DISPATCH, 2), Out::IpcClose(A1)]);
    assert!(!out.iter().any(|o| matches!(o, Out::Phone(..))), "no CLOSE to any session: {out:?}");
    // The old session's late approval is ignored (revision 14).
    assert_same(&h.approve(10, &r), &[]);
    assert_eq!(h.tombstone(&r.request_id), Some(outcome::CANCELLED_BY_HOST));
}

#[test]
fn t5_session_lost_while_dispatched() {
    let mut h = H::ready();
    let r = h.dispatch(A1);
    let out = h.ev(10, Event::SessionLost { session: S1 });
    assert_same(&out, &[result(A1, status::FAILED_AFTER_DISPATCH, 2), Out::IpcClose(A1)]);
    assert_eq!(h.tombstone(&r.request_id), Some(outcome::CANCELLED_BY_HOST));
    assert_same(&h.shim(10, A1, ShimEvent::Commit), &[]);
}

/// A verified approval does not need the link (§4.4, §5.3).
#[test]
fn t5_candidate_survives_replacement_and_loss() {
    for lose in [false, true] {
        let mut h = H::ready();
        h.candidate(A1);
        let e = if lose {
            Event::SessionLost { session: S1 }
        } else {
            Event::SessionReady { session: S2, channel_binding: cb(S2) }
        };
        assert_eq!(ipc_only(&h.ev(10, e)), vec![]);
        let out = h.shim(10, A1, ShimEvent::Commit);
        assert_eq!(ipc_only(&out), vec![result(A1, status::APPROVED, 0), Out::IpcClose(A1)]);
        assert!(!out.iter().any(|o| matches!(o, Out::Phone(S2, _, _))), "CLOSE on the new session: {out:?}");
    }
}

#[test]
fn t5_prepared_write_fails() {
    let mut h = H::ready();
    let r = h.dispatch(A1);
    h.io.fail_prepared.insert(A1);
    let out = h.approve(0, &r);
    assert_same(
        &out,
        &[Out::Ipc(A1, IpcOut::Prepared, false), Out::IpcClose(A1), close(r.request_id, outcome::APPROVED_NOT_USED)],
    );
    assert_same(&h.shim(0, A1, ShimEvent::Commit), &[]);
    assert_eq!(h.tombstone(&r.request_id), Some(outcome::APPROVED_NOT_USED));
}

/// I10: the full queue refused the REQUEST; it still counts as dispatched.
#[test]
fn t5_request_refused_by_full_queue() {
    let mut h = H::ready();
    h.io.fail_next_send = true;
    let out = h.begin(0, A1);
    let r = req_in(&out).expect("REQUEST attempted");
    assert!(out.contains(&Out::PhoneClose(S1)), "session dropped: {out:?}");
    assert_eq!(
        ipc_only(&out),
        vec![Out::Ipc(A1, IpcOut::Notice, true), result(A1, status::FAILED_AFTER_DISPATCH, 2), Out::IpcClose(A1)]
    );
    assert_close_order(&out);
    assert_eq!(h.tombstone(&r.request_id), Some(outcome::CANCELLED_BY_HOST));
}

#[test]
fn t5_unknown_request_id() {
    let unknown = PhoneDecision { request_id: [0x77; 16], kind: DecisionKind::Deny, sig: None, reason: None };
    // While DISPATCHED: ERROR, the session closes, the request ends as session lost.
    let mut h = H::ready();
    let r = h.dispatch(A1);
    let out = h.decide(0, S1, unknown);
    assert_same(
        &out,
        &[
            Out::Phone(S1, PhoneOut::Error { code: ERROR_BAD_MESSAGE }, true),
            Out::PhoneClose(S1),
            result(A1, status::FAILED_AFTER_DISPATCH, 2),
            Out::IpcClose(A1),
        ],
    );
    assert_eq!(h.tombstone(&r.request_id), Some(outcome::CANCELLED_BY_HOST));
    // While CANDIDATE: the session closes, the approval stays usable.
    let mut h = H::ready();
    h.candidate(A1);
    let out = h.decide(0, S1, unknown);
    assert_same(&out, &[Out::Phone(S1, PhoneOut::Error { code: ERROR_BAD_MESSAGE }, true), Out::PhoneClose(S1)]);
    assert_eq!(ipc_only(&h.shim(0, A1, ShimEvent::Commit)), vec![result(A1, status::APPROVED, 0), Out::IpcClose(A1)]);
}

/// Revision 14: events from a session that is not current do nothing.
#[test]
fn t5_stale_session_events_ignored() {
    let mut h = H::ready();
    h.ev(10, Event::SessionReady { session: S2, channel_binding: cb(S2) });
    h.ev(0, Event::PhoneMessage { session: S2 });
    let r = h.dispatch_on(A1, S2);
    // S1 is stale: its decision, even for the live request ID, does nothing.
    let stale = plain(r.request_id, DecisionKind::Deny);
    assert_same(&h.decide(0, S1, stale), &[]);
    assert_eq!(ipc_only(&h.shim(0, A1, ShimEvent::Eof)), vec![Out::IpcClose(A1)]);
    // Nor do stale keep-alives keep S2 fresh: F (inclusive) after S2's last
    // message, with only S1 traffic since, nothing is dispatched.
    h.ev(F, Event::PhoneMessage { session: S1 });
    assert_same(&h.begin(1, A2), &[result(A2, status::NOT_DISPATCHED, 1), Out::IpcClose(A2)]);
}

// ---------- T5: revocation ----------

#[test]
fn t5_revoke_while_dispatched() {
    let mut h = H::ready();
    let r = h.dispatch(A1);
    let out = h.ev(10, Event::Revoke);
    assert_same(
        &out,
        &[
            result(A1, status::FAILED_AFTER_DISPATCH, 6),
            Out::IpcClose(A1),
            close(r.request_id, outcome::CANCELLED_BY_HOST),
            Out::PhoneClose(S1),
        ],
    );
    // Revoking: new attempts get NO_ENROLLMENT(1); a new session is closed at once.
    assert_same(&h.begin(10, A2), &[result(A2, status::NO_ENROLLMENT, 1), Out::IpcClose(A2)]);
    assert_same(&h.ev(10, Event::SessionReady { session: S2, channel_binding: cb(S2) }), &[Out::PhoneClose(S2)]);
    let late = h.approve(10, &r);
    assert!(!late.iter().any(|o| matches!(o, Out::Ipc(..))), "late approval reached a shim: {late:?}");
}

#[test]
fn t5_revoke_while_candidate() {
    let mut h = H::ready();
    let r = h.candidate(A1);
    let out = h.ev(10, Event::Revoke);
    assert_same(
        &out,
        &[
            result(A1, status::FAILED_AFTER_DISPATCH, 6),
            Out::IpcClose(A1),
            close(r.request_id, outcome::APPROVED_NOT_USED),
            Out::PhoneClose(S1),
        ],
    );
    assert_same(&h.shim(0, A1, ShimEvent::Commit), &[]);
    assert_eq!(h.tombstone(&r.request_id), Some(outcome::APPROVED_NOT_USED));
}

/// COMMIT processed before REVOKE wins; REVOKE then only closes the session.
#[test]
fn t5_commit_then_revoke() {
    let mut h = H::ready();
    let r = h.candidate(A1);
    h.shim(0, A1, ShimEvent::Commit);
    assert_same(&h.ev(0, Event::Revoke), &[Out::PhoneClose(S1)]);
    assert_eq!(h.tombstone(&r.request_id), Some(outcome::APPROVED_USED));
}

/// A second attempt while one is in flight falls back before dispatch (row 10).
#[test]
fn t5_second_attempt_while_candidate() {
    let mut h = H::ready();
    h.candidate(A1);
    assert_same(&h.begin(0, A2), &[result(A2, status::NOT_DISPATCHED, 2), Out::IpcClose(A2)]);
}

// ---------- T6: password and deny windows (I8, revision 15) ----------

impl H {
    /// A keep-alive on `session`, then BEGIN, both dt ms from now.
    fn retry(&mut self, dt: u64, session: SessionId, attempt: AttemptId) -> Vec<Out> {
        self.ev(dt, Event::PhoneMessage { session });
        self.begin(0, attempt)
    }
}

fn answered(attempt: AttemptId, status: u8, reason: u8) -> Vec<Out> {
    vec![result(attempt, status, reason), Out::IpcClose(attempt)]
}

fn dispatched(out: &[Out], attempt: AttemptId) -> bool {
    out.contains(&Out::Ipc(attempt, IpcOut::Notice, true)) && req_in(out).is_some()
}

/// Each way into the password window, then retries at +1 ms, at W - 1 ms
/// (still NOT_DISPATCHED(4)), and at exactly W (dispatched).
#[test]
fn t6_password_window() {
    type Opener = fn(&mut H) -> SessionId;
    let openers: Vec<(&str, Opener)> = vec![
        ("no_answer_by_d", |h| {
            h.dispatch(A1);
            assert_eq!(ipc_only(&h.ev(D, Event::Tick)), answered(A1, status::FAILED_AFTER_DISPATCH, 1));
            S1
        }),
        ("session_lost", |h| {
            h.dispatch(A1);
            assert_same(&h.ev(10, Event::SessionLost { session: S1 }), &answered(A1, status::FAILED_AFTER_DISPATCH, 2));
            h.ev(0, Event::SessionReady { session: S2, channel_binding: cb(S2) });
            S2
        }),
        ("request_refused_by_full_queue", |h| {
            h.io.fail_next_send = true;
            let out = h.begin(0, A1);
            assert!(ipc_only(&out).contains(&result(A1, status::FAILED_AFTER_DISPATCH, 2)), "{out:?}");
            h.ev(0, Event::SessionReady { session: S2, channel_binding: cb(S2) });
            S2
        }),
        ("cannot_approve", |h| {
            let r = h.dispatch(A1);
            let out = h.decide(10, S1, plain(r.request_id, DecisionKind::CannotApprove));
            assert_eq!(ipc_only(&out), answered(A1, status::FAILED_AFTER_DISPATCH, 3));
            S1
        }),
        ("use_password", |h| {
            let r = h.dispatch(A1);
            let out = h.decide(10, S1, plain(r.request_id, DecisionKind::UsePassword));
            assert_eq!(ipc_only(&out), answered(A1, status::USER_CHOSE_PASSWORD, 0));
            S1
        }),
    ];
    for (name, open) in openers {
        let mut h = H::ready();
        let s = open(&mut h);
        let t0 = h.now;
        assert_same(&h.retry(1, s, 2), &answered(2, status::NOT_DISPATCHED, 4));
        assert_same(&h.retry(W / 2 - 1, s, 3), &answered(3, status::NOT_DISPATCHED, 4));
        assert_same(&h.retry(t0 + W - 1 - h.now, s, 4), &answered(4, status::NOT_DISPATCHED, 4));
        let out = h.retry(1, s, 5);
        assert!(dispatched(&out, 5), "{name}: not dispatched when the window ended at exactly W: {out:?}");
    }
}

/// Deny window while connected: DENIED(2) until exactly W, not extended by hits.
#[test]
fn t6_deny_window_connected() {
    let mut h = H::ready();
    let r = h.dispatch(A1);
    assert_eq!(ipc_only(&h.decide(10, S1, plain(r.request_id, DecisionKind::Deny))), answered(A1, status::DENIED, 1));
    let t0 = h.now;
    assert_same(&h.retry(1, S1, 2), &answered(2, status::DENIED, 2));
    assert_same(&h.retry(W / 2, S1, 3), &answered(3, status::DENIED, 2));
    assert_same(&h.retry(t0 + W - 1 - h.now, S1, 4), &answered(4, status::DENIED, 2));
    let out = h.retry(1, S1, 5);
    assert!(dispatched(&out, 5), "not dispatched when the deny window ended at exactly W: {out:?}");
}

/// A Deny sent as decision 5 (ADR 0013) ends the attempt exactly like a Deny
/// but starts no window: the next attempt is dispatched at once.
#[test]
fn t6_deny_without_window() {
    let mut h = H::ready();
    let r = h.dispatch(A1);
    let out = h.decide(10, S1, plain(r.request_id, DecisionKind::DenyWithoutWindow));
    assert_same(&out, &[result(A1, status::DENIED, 1), Out::IpcClose(A1), close(r.request_id, outcome::DENIED)]);
    assert_eq!(h.tombstone(&r.request_id), Some(outcome::DENIED));
    assert_eq!(h.actor.windows(h.now).expect("windows"), Windows { password_until: None, deny_until: None });
    let out = h.retry(1, S1, 2);
    assert!(dispatched(&out, 2), "a retry after decision 5 was not dispatched: {out:?}");
}

/// "Use password" sent as decision 6 (ADR 0015) ends the attempt exactly like
/// decision 3 but starts no password window: the next attempt is dispatched at once.
#[test]
fn t6_use_password_without_window() {
    let mut h = H::ready();
    let r = h.dispatch(A1);
    let out = h.decide(10, S1, plain(r.request_id, DecisionKind::UsePasswordWithoutWindow));
    assert_same(&out, &[result(A1, status::USER_CHOSE_PASSWORD, 0), Out::IpcClose(A1), close(r.request_id, outcome::PASSWORD_CHOSEN)]);
    assert_eq!(h.tombstone(&r.request_id), Some(outcome::PASSWORD_CHOSEN));
    assert_eq!(h.actor.windows(h.now).expect("windows"), Windows { password_until: None, deny_until: None });
    let out = h.retry(1, S1, 2);
    assert!(dispatched(&out, 2), "a retry after decision 6 was not dispatched: {out:?}");
}

/// Deny window only while a fresh ready session exists (ADR 0009): without one
/// the retry falls back to the password; a new session within W is denied again.
#[test]
fn t6_deny_window_disconnected_or_stale() {
    let mut h = H::ready();
    let r = h.dispatch(A1);
    h.decide(10, S1, plain(r.request_id, DecisionKind::Deny));
    let t0 = h.now;
    h.ev(1, Event::SessionLost { session: S1 });
    assert_same(&h.begin(1, 2), &answered(2, status::NOT_DISPATCHED, 1));
    // Reconnected within W: the window is per account, not per session.
    h.ev(10_000, Event::SessionReady { session: S2, channel_binding: cb(S2) });
    assert_same(&h.begin(0, 3), &answered(3, status::DENIED, 2));
    // Connected but stale (no valid message for more than F): password.
    assert_same(&h.begin(F + 1, 4), &answered(4, status::NOT_DISPATCHED, 1));
    assert!(h.now < t0 + W);
    assert_same(&h.retry(t0 + W - 1 - h.now, S2, 5), &answered(5, status::DENIED, 2));
    let out = h.retry(1, S2, 6);
    assert!(dispatched(&out, 6), "not dispatched at exactly W: {out:?}");
}

/// No other end starts a window: the next attempt is dispatched at once.
#[test]
fn t6_no_window_after_other_ends() {
    type Ender = fn(&mut H);
    let enders: Vec<(&str, Ender)> = vec![
        ("eof_while_dispatched", |h| {
            h.dispatch(A1);
            h.shim(1, A1, ShimEvent::Eof);
        }),
        ("abort_while_candidate", |h| {
            h.candidate(A1);
            h.shim(1, A1, ShimEvent::Abort);
        }),
        ("approved", |h| {
            h.candidate(A1);
            h.shim(1, A1, ShimEvent::Commit);
        }),
        ("commit_window_expired", |h| {
            h.candidate(A1);
            assert_eq!(ipc_only(&h.ev(C, Event::Tick)), answered(A1, status::FAILED_AFTER_DISPATCH, 4));
        }),
        ("invalid_decision", |h| {
            let r = h.dispatch(A1);
            let out = h.decide(1, S1, PhoneDecision { sig: None, ..approval(&h.cfg, &r) });
            assert_eq!(ipc_only(&out), answered(A1, status::FAILED_AFTER_DISPATCH, 5));
        }),
        ("premature_commit", |h| {
            h.dispatch(A1);
            assert_eq!(ipc_only(&h.shim(1, A1, ShimEvent::Commit)), answered(A1, status::INTERNAL_ERROR, 0));
        }),
        ("prepared_write_failed", |h| {
            let r = h.dispatch(A1);
            h.io.fail_prepared.insert(A1);
            h.approve(1, &r);
        }),
        ("notice_write_failed", |h| {
            h.io.fail_notice.insert(A1);
            assert_same(&h.begin(1, A1), &[Out::Ipc(A1, IpcOut::Notice, false), Out::IpcClose(A1)]);
        }),
    ];
    for (name, end) in enders {
        let mut h = H::ready();
        end(&mut h);
        let out = h.retry(1, S1, 2);
        assert!(dispatched(&out, 2), "{name}: retry not dispatched: {out:?}");
    }
}

/// Revision 15: every valid message on the current session refreshes F,
/// including a DECISION (here a tombstone replay), and readiness.
#[test]
fn t6_any_valid_message_refreshes_freshness() {
    let mut h = H::ready();
    let r = h.dispatch(A1);
    h.shim(0, A1, ShimEvent::Eof);
    h.ev(15_000, Event::Tick);
    assert_same(&h.approve(0, &r), &[close(r.request_id, outcome::CANCELLED_BY_HOST)]);
    // 25 s after the last keep-alive, 10 s after the DECISION: fresh.
    let out = h.begin(10_000, 2);
    assert!(dispatched(&out, 2), "a DECISION did not refresh F: {out:?}");
    // Readiness alone is fresh too.
    let mut h = H::ready();
    h.ev(F + 1, Event::SessionReady { session: S2, channel_binding: cb(S2) });
    let out = h.begin(0, A1);
    assert!(dispatched(&out, A1), "a newly ready session was not fresh: {out:?}");
}

/// Revocation (reason 6) opens no window; checked through the actor's state
/// because row 5 answers every later BEGIN.
#[test]
fn t6_no_window_after_revocation() {
    for candidate in [false, true] {
        let mut h = H::ready();
        if candidate {
            h.candidate(A1);
        } else {
            h.dispatch(A1);
        }
        h.ev(1, Event::Revoke);
        let w = h.actor.windows(h.now).expect("windows");
        assert_eq!(w, Windows { password_until: None, deny_until: None }, "candidate: {candidate}");
    }
    // The accessor itself reports an open window.
    let mut h = H::ready();
    let r = h.dispatch(A1);
    h.decide(1, S1, plain(r.request_id, DecisionKind::UsePassword));
    let w = h.actor.windows(h.now).expect("windows");
    assert_eq!(w, Windows { password_until: Some(h.now + W), deny_until: None });
    assert_eq!(h.actor.windows(h.now + W - 1).expect("windows").password_until, Some(h.now + W));
    assert_eq!(h.actor.windows(h.now + W).expect("windows"), Windows { password_until: None, deny_until: None });
    // And a deny window.
    let mut h = H::ready();
    let r = h.dispatch(A1);
    h.decide(1, S1, plain(r.request_id, DecisionKind::Deny));
    assert_eq!(h.actor.windows(h.now).expect("windows"), Windows { password_until: None, deny_until: Some(h.now + W) });
    assert_eq!(h.actor.windows(h.now + W).expect("windows"), Windows { password_until: None, deny_until: None });
}

/// Windows belong to one account's actor: a deny on alice's does not touch bob's.
#[test]
fn t6_windows_per_account() {
    let mut alice = H::ready();
    let bob_cfg = ActorConfig {
        account: "bob".into(),
        enrolled_uid: 1001,
        enrollment_id: [0xb0; 16],
        ..ActorConfig::default()
    };
    let mut bob = H { actor: RequestActor::new(bob_cfg.clone(), Box::new(FakeVerifier)), cfg: bob_cfg, io: Rec::default(), now: 1_000 };
    bob.ev(0, Event::SessionReady { session: S2, channel_binding: cb(S2) });
    let r = alice.dispatch(A1);
    alice.decide(1, S1, plain(r.request_id, DecisionKind::Deny));
    assert_same(&alice.retry(1, S1, 2), &answered(2, status::DENIED, 2));
    bob.now = alice.now;
    let out = bob.ev(0, Event::Begin { attempt: 3, uid: 1001, service: "sudo".into(), e_deadline_ms: bob.now + 2_000, issued_at: ISSUED_AT });
    assert!(dispatched(&out, 3), "bob's attempt affected by alice's deny window: {out:?}");
}

/// Regression for the T4 oracle: a BEGIN whose own REQUEST is
/// refused by a full queue is dispatched (then session lost), and only later
/// attempts see the password window it opens.
#[test]
fn t4_oracle_begin_with_refused_request() {
    let mut w = World::new(0, Mode::Commit);
    w.h.io.fail_next_send = true;
    let e = w.begin_event(1, 0);
    w.step(0, e);
    assert_eq!(w.att[1].result, Some((status::FAILED_AFTER_DISPATCH, 2)));
    let e = w.new_session();
    w.step(1, e);
    let e = w.begin_event(2, 1);
    w.step(1, e);
    assert_eq!(w.att[2].result, Some((status::NOT_DISPATCHED, 4)));
}

/// The cap covers the fastest rate the limit allows (§2): requests one every
/// 3 s, PER_MINUTE a minute, until the hour limit; all of them fall within
/// 600 s, so none may be evicted.
#[test]
fn t5_tombstones_outlast_the_fastest_dispatch_rate() {
    let mut h = H::ready();
    let t0 = h.now;
    let mut ids = Vec::new();
    for i in 0..PER_HOUR {
        let attempt = 100 + i;
        let out = h.retry(if i == 0 { 0 } else { 60_000 / PER_MINUTE }, S1, attempt);
        let r = req_in(&out).unwrap_or_else(|| panic!("request {i} not dispatched: {out:?}"));
        h.shim(1, attempt, ShimEvent::Eof);
        ids.push(r.request_id);
    }
    assert!(h.now - t0 < 600_000, "the requests took {} ms", h.now - t0);
    for (i, rid) in ids.iter().enumerate() {
        assert_eq!(h.tombstone(rid), Some(outcome::CANCELLED_BY_HOST), "request {i} evicted before 600 s");
    }
}

// ---------- T7: rate limit, E, UID, busy, full send queue (revision 16) ----------

impl H {
    /// Dispatches `attempt` after a keep-alive and ends it at once with EOF
    /// (no window), so only the rate limit can stop the next one.
    fn dispatch_and_drop(&mut self, dt: u64, attempt: AttemptId) {
        let out = self.retry(dt, S1, attempt);
        assert!(dispatched(&out, attempt), "attempt {attempt} not dispatched at {}: {out:?}", self.now);
        self.shim(0, attempt, ShimEvent::Eof);
    }
}

/// ≤ PER_MINUTE dispatches per 60 s: a dispatch counts while the clock is
/// before its time + 60 s.
#[test]
fn t7_rate_limit_per_minute() {
    let mut h = H::ready();
    let t0 = h.now;
    for a in 1..=PER_MINUTE {
        h.dispatch_and_drop(if a == 1 { 0 } else { 1 }, a);
    }
    let n = PER_MINUTE;
    assert_same(&h.retry(1, S1, n + 1), &answered(n + 1, status::NOT_DISPATCHED, 3));
    assert_same(&h.retry(t0 + 60_000 - 1 - h.now, S1, n + 2), &answered(n + 2, status::NOT_DISPATCHED, 3));
    // At exactly t0 + 60 s the first dispatch no longer counts.
    let out = h.retry(1, S1, n + 3);
    assert!(dispatched(&out, n + 3), "{out:?}");
}

/// ≤ PER_HOUR dispatches per 3600 s, here one every 12 s (5 a minute).
#[test]
fn t7_rate_limit_per_hour() {
    let mut h = H::ready();
    let t0 = h.now;
    for a in 1..=PER_HOUR {
        h.dispatch_and_drop(if a == 1 { 0 } else { 12_000 }, a);
    }
    let n = PER_HOUR;
    assert_same(&h.retry(12_000, S1, n + 1), &answered(n + 1, status::NOT_DISPATCHED, 3));
    assert_same(&h.retry(t0 + 3_600_000 - 1 - h.now, S1, n + 2), &answered(n + 2, status::NOT_DISPATCHED, 3));
    let out = h.retry(1, S1, n + 3);
    assert!(dispatched(&out, n + 3), "the first dispatch still counted at t0 + 3600 s: {out:?}");
}

/// The limits are sliding windows, not counters reset every 60 s or 3600 s:
/// only the dispatch that has aged out frees a place.
#[test]
fn t7_rate_limit_sliding_windows() {
    // Minute: 1 dispatch at t0, PER_MINUTE - 1 at t0 + 40 s. At t0 + 60 s the
    // first ages out: dispatched. 1 ms later PER_MINUTE are counted again:
    // refused, though a counter reset at t0 + 60 s would allow it. The next
    // place frees only when the t0 + 40 s dispatches age out.
    let mut h = H::ready();
    let t0 = h.now;
    h.dispatch_and_drop(0, 1);
    for a in 2..=PER_MINUTE {
        h.dispatch_and_drop(if a == 2 { 40_000 } else { 1 }, a);
    }
    let n = PER_MINUTE;
    h.dispatch_and_drop(t0 + 60_000 - h.now, n + 1);
    assert_same(&h.retry(1, S1, n + 2), &answered(n + 2, status::NOT_DISPATCHED, 3));
    assert_same(&h.retry(t0 + 100_000 - 1 - h.now, S1, n + 3), &answered(n + 3, status::NOT_DISPATCHED, 3));
    h.dispatch_and_drop(1, n + 4);

    // Hour: 1 dispatch at t0, PER_HOUR - 1 from t0 + 1800 s every 6 s (10 a
    // minute). At t0 + 3600 s the first ages out: dispatched; 12 s later
    // PER_HOUR are counted: refused.
    let mut h = H::ready();
    let t0 = h.now;
    h.dispatch_and_drop(0, 1);
    for a in 2..=PER_HOUR {
        h.dispatch_and_drop(if a == 2 { 1_800_000 } else { 6_000 }, a);
    }
    let n = PER_HOUR;
    h.dispatch_and_drop(t0 + 3_600_000 - h.now, n + 1);
    assert_same(&h.retry(12_000, S1, n + 2), &answered(n + 2, status::NOT_DISPATCHED, 3));
    // The t0 + 1800 s dispatch ages out at t0 + 5400 s.
    assert_same(&h.retry(t0 + 5_400_000 - 1 - h.now, S1, n + 3), &answered(n + 3, status::NOT_DISPATCHED, 3));
    h.dispatch_and_drop(1, n + 4);
}

/// What counts: a failed NOTICE write and an answered attempt do not; a
/// REQUEST refused by a full queue does (I1).
#[test]
fn t7_rate_limit_counts_dispatches_only() {
    let mut h = H::ready();
    let failed = PER_MINUTE + 1;
    for a in 1..=failed {
        h.io.fail_notice.insert(a);
        h.retry(1, S1, a);
    }
    let cand = failed + 1;
    h.candidate(cand);
    for a in cand + 1..=cand + 6 {
        assert_same(&h.begin(1, a), &answered(a, status::NOT_DISPATCHED, 2));
    }
    h.shim(1, cand, ShimEvent::Abort);
    let next = cand + 7 + (PER_MINUTE - 1);
    for a in cand + 7..next {
        h.dispatch_and_drop(1, a);
    }
    // PER_MINUTE dispatches so far (the candidate and the dropped ones): the next is refused.
    assert_same(&h.retry(1, S1, next), &answered(next, status::NOT_DISPATCHED, 3));

    // A REQUEST refused by a full queue still counts. It also opens a password
    // window as long as the minute limit, so it is observed through the hour
    // limit: PER_HOUR - 1 dispatches, then the refused one, then (after the
    // window) one more that the hour limit must refuse.
    let mut h = H::ready();
    for a in 1..PER_HOUR {
        h.dispatch_and_drop(if a == 1 { 0 } else { 12_000 }, a);
    }
    h.ev(12_000, Event::PhoneMessage { session: S1 });
    h.io.fail_next_send = true;
    let out = h.begin(0, PER_HOUR);
    assert!(out.contains(&Out::Ipc(PER_HOUR, IpcOut::Notice, true)), "{out:?}");
    h.ev(W, Event::SessionReady { session: S2, channel_binding: cb(S2) });
    assert_same(&h.begin(0, PER_HOUR + 1), &answered(PER_HOUR + 1, status::NOT_DISPATCHED, 3));
}

/// Row 9 comes after rows 6-8 and before row 10.
#[test]
fn t7_rate_limit_precedence() {
    let mut h = H::ready();
    let n = PER_MINUTE;
    for a in 1..n {
        h.dispatch_and_drop(1, a);
    }
    h.candidate(n);
    // Rate limit (row 9) before busy (row 10).
    assert_same(&h.retry(1, S1, n + 1), &answered(n + 1, status::NOT_DISPATCHED, 3));
    // Stale session (row 6) before the rate limit (all PER_MINUTE dispatches still count).
    h.shim(0, n, ShimEvent::Abort);
    assert_same(&h.begin(F + 1, n + 2), &answered(n + 2, status::NOT_DISPATCHED, 1));
}

/// E takes precedence over every row (revision 16): at or after E, NOT_DISPATCHED(5).
#[test]
fn t7_e_expired_in_actor_ingress() {
    let begin = |h: &mut H, attempt: AttemptId, e: u64| {
        h.ev(0, Event::Begin { attempt, uid: 1000, service: "sudo".into(), e_deadline_ms: e, issued_at: ISSUED_AT })
    };
    let mut h = H::ready();
    let now = h.now;
    assert_same(&begin(&mut h, 1, now), &answered(1, status::NOT_DISPATCHED, 5));
    assert_same(&begin(&mut h, 2, now - 1), &answered(2, status::NOT_DISPATCHED, 5));
    let out = begin(&mut h, 3, now + 1);
    assert!(dispatched(&out, 3), "{out:?}");
    // Even when another row would match: busy, then no session, then revoking.
    assert_same(&begin(&mut h, 4, now), &answered(4, status::NOT_DISPATCHED, 5));
    h.ev(0, Event::SessionLost { session: S1 });
    let now = h.now;
    assert_same(&begin(&mut h, 5, now), &answered(5, status::NOT_DISPATCHED, 5));
    h.ev(0, Event::Revoke);
    let now = h.now;
    assert_same(&begin(&mut h, 6, now), &answered(6, status::NOT_DISPATCHED, 5));
}

/// Row 5: the account's current UID differs from the record's.
#[test]
fn t7_uid_changed() {
    let mut h = H::ready();
    let e = h.now + 2_000;
    let out = h.ev(0, Event::Begin { attempt: A1, uid: 1001, service: "sudo".into(), e_deadline_ms: e, issued_at: ISSUED_AT });
    assert_same(&out, &answered(A1, status::NO_ENROLLMENT, 4));
}

/// Busy (row 10) while DISPATCHED as well as CANDIDATE, and the new attempt
/// never disturbs the one in flight.
#[test]
fn t7_busy_while_dispatched() {
    let mut h = H::ready();
    let r = h.dispatch(A1);
    assert_same(&h.begin(1, A2), &answered(A2, status::NOT_DISPATCHED, 2));
    assert_same(&h.approve(1, &r), &[Out::Ipc(A1, IpcOut::Prepared, true)]);
}

/// A blocked transport writer: a tombstone reply that finds the send queue
/// full drops the session (I10), and the next attempt sees no session.
#[test]
fn t7_full_queue_on_reply_drops_session() {
    let mut h = H::ready();
    let r = h.dispatch(A1);
    h.shim(0, A1, ShimEvent::Eof);
    h.io.fail_next_send = true;
    let out = h.approve(1, &r);
    assert_same(
        &out,
        &[
            Out::Phone(S1, PhoneOut::Close { request_id: r.request_id, outcome: outcome::CANCELLED_BY_HOST }, false),
            Out::PhoneClose(S1),
        ],
    );
    assert_same(&h.begin(1, A2), &answered(A2, status::NOT_DISPATCHED, 1));
}

// ---------- T10: the real verifier inside the actor ----------

fn approval_vectors() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/vectors/approval_v2.json");
    serde_json::from_str(&std::fs::read_to_string(path).expect("approval_v2.json")).expect("json")
}

/// The actor with `EcdsaApprovalVerifier`, set up so that its request is the
/// "basic" approval input of tests/vectors/approval_v2.json; decisions carry
/// that file's real P-256 signatures.
#[test]
fn t10_real_signatures_in_the_actor() {
    let v = approval_vectors();
    let basic = v["approval_input"].as_array().unwrap().iter().find(|c| c["name"] == "basic").unwrap()["input"].clone();
    let b = |k: &str| hex(basic[k].as_str().unwrap());
    let sig = |name: &str| -> [u8; 64] {
        let c = v["keyed"]["signatures"].as_array().unwrap().iter().find(|c| c["name"] == name).unwrap();
        hex(c["sig"].as_str().unwrap()).try_into().unwrap()
    };
    let cases = [
        ("valid_low_s", true),
        ("normalized_from_high_s", true),
        ("high_s_rejected", false),
        ("r_zero", false),
        ("s_zero", false),
        ("r_equals_n", false),
    ];
    for (name, approves) in cases {
        let cfg = ActorConfig {
            host_id: b("host_id").try_into().unwrap(),
            enrollment_id: b("enrollment_id").try_into().unwrap(),
            approval_pub: hex(v["keyed"]["approval_pub"].as_str().unwrap()),
            account: basic["account"].as_str().unwrap().into(),
            ..ActorConfig::default()
        };
        let mut h = H {
            actor: RequestActor::new(cfg.clone(), Box::new(daemon::request_actor::EcdsaApprovalVerifier)),
            cfg,
            io: Rec::default(),
            now: 1_000,
        };
        h.io.fixed_random = Some([b("request_id"), b("nonce")].concat());
        h.ev(0, Event::SessionReady { session: S1, channel_binding: b("channel_binding").try_into().unwrap() });
        let r = h.dispatch(A1);
        assert_eq!(r.request_id.to_vec(), b("request_id"), "{name}: request ID");
        assert_eq!(r.issued_at, basic["issued_at"].as_u64().unwrap(), "{name}: issued_at");
        let d = PhoneDecision { request_id: r.request_id, kind: DecisionKind::Approve, sig: Some(sig(name)), reason: None };
        let out = h.decide(0, S1, d);
        if approves {
            assert_same(&out, &[Out::Ipc(A1, IpcOut::Prepared, true)]);
        } else {
            assert_same(&out, &[result(A1, status::FAILED_AFTER_DISPATCH, 5), Out::IpcClose(A1), close(r.request_id, outcome::REJECTED)]);
        }
    }
}

/// Every presence pattern of key 3 (sig) and key 4 (reason) for every kind:
/// only approve with a signature and no reason, deny and use password with
/// neither, and cannot approve with a reason and no signature are well formed
/// (§6.2, §6.4); every other pattern is an invalid decision.
#[test]
fn t10_kind_and_key_matrix() {
    let kinds = [
        DecisionKind::Approve,
        DecisionKind::Deny,
        DecisionKind::DenyWithoutWindow,
        DecisionKind::UsePassword,
        DecisionKind::UsePasswordWithoutWindow,
        DecisionKind::CannotApprove,
    ];
    for kind in kinds {
        for (with_sig, with_reason) in [(false, false), (true, false), (false, true), (true, true)] {
            let mut h = H::ready();
            let r = h.dispatch(A1);
            let good_sig = approval(&h.cfg, &r).sig;
            let d = PhoneDecision {
                request_id: r.request_id,
                kind,
                sig: if with_sig { good_sig } else { None },
                reason: if with_reason { Some(1) } else { None },
            };
            let well_formed = match kind {
                DecisionKind::Approve => with_sig && !with_reason,
                DecisionKind::Deny
                | DecisionKind::DenyWithoutWindow
                | DecisionKind::UsePassword
                | DecisionKind::UsePasswordWithoutWindow => !with_sig && !with_reason,
                DecisionKind::CannotApprove => !with_sig && with_reason,
            };
            let out = h.decide(0, S1, d);
            let what = format!("{kind:?} sig={with_sig} reason={with_reason}");
            let rid = r.request_id;
            let (want, tomb): (Vec<Out>, Option<u8>) = if !well_formed {
                let mut w = answered(A1, status::FAILED_AFTER_DISPATCH, 5);
                w.push(close(rid, outcome::REJECTED));
                (w, Some(outcome::REJECTED))
            } else {
                match kind {
                    DecisionKind::Approve => (vec![Out::Ipc(A1, IpcOut::Prepared, true)], None),
                    DecisionKind::Deny | DecisionKind::DenyWithoutWindow => {
                        let mut w = answered(A1, status::DENIED, 1);
                        w.push(close(rid, outcome::DENIED));
                        (w, Some(outcome::DENIED))
                    }
                    DecisionKind::UsePassword | DecisionKind::UsePasswordWithoutWindow => {
                        let mut w = answered(A1, status::USER_CHOSE_PASSWORD, 0);
                        w.push(close(rid, outcome::PASSWORD_CHOSEN));
                        (w, Some(outcome::PASSWORD_CHOSEN))
                    }
                    DecisionKind::CannotApprove => {
                        let mut w = answered(A1, status::FAILED_AFTER_DISPATCH, 3);
                        w.push(close(rid, outcome::CANCELLED_BY_HOST));
                        (w, Some(outcome::CANCELLED_BY_HOST))
                    }
                }
            };
            assert_same(&out, &want);
            assert_eq!(h.tombstone(&rid), tomb, "{what}");
        }
    }
}

/// A valid approval strictly after D, not only exactly at it.
#[test]
fn t10_approve_after_d() {
    let mut h = H::ready();
    let r = h.dispatch(A1);
    h.ev(15_000, Event::PhoneMessage { session: S1 });
    let out = h.approve(D - 15_000 + 1, &r);
    assert_same(&out, &[result(A1, status::FAILED_AFTER_DISPATCH, 1), Out::IpcClose(A1), close(r.request_id, outcome::EXPIRED)]);
    // An invalid decision after D also takes the deadline row (§4.3), not
    // the invalid-decision row.
    let mut h = H::ready();
    let r = h.dispatch(A1);
    h.ev(15_000, Event::PhoneMessage { session: S1 });
    let bad = PhoneDecision { sig: None, ..approval(&h.cfg, &r) };
    let out = h.decide(D - 15_000 + 1, S1, bad);
    assert_same(&out, &[result(A1, status::FAILED_AFTER_DISPATCH, 1), Out::IpcClose(A1), close(r.request_id, outcome::EXPIRED)]);
}

/// The product adapter itself: every field reaches the
/// verification, another valid key fails, a malformed key fails closed.
#[test]
fn t10_ecdsa_adapter() {
    use daemon::request_actor::EcdsaApprovalVerifier;
    let v = approval_vectors();
    let basic = v["approval_input"].as_array().unwrap().iter().find(|c| c["name"] == "basic").unwrap()["input"].clone();
    let b = |k: &str| hex(basic[k].as_str().unwrap());
    let sigs = v["keyed"]["signatures"].as_array().unwrap();
    let find = |name: &str| sigs.iter().find(|c| c["name"] == name).unwrap();
    let sig: [u8; 64] = hex(find("valid_low_s")["sig"].as_str().unwrap()).try_into().unwrap();
    let key = hex(v["keyed"]["approval_pub"].as_str().unwrap());
    let other_key = hex(find("wrong_key")["approval_pub"].as_str().unwrap());
    let fields = ApprovalFields {
        host_id: b("host_id").try_into().unwrap(),
        enrollment_id: b("enrollment_id").try_into().unwrap(),
        channel_binding: b("channel_binding").try_into().unwrap(),
        request_id: b("request_id").try_into().unwrap(),
        nonce: b("nonce").try_into().unwrap(),
        account: basic["account"].as_str().unwrap().into(),
        service: basic["service"].as_str().unwrap().into(),
        deadline_s: basic["deadline_s"].as_u64().unwrap(),
        issued_at: basic["issued_at"].as_u64().unwrap(),
    };
    let ver = EcdsaApprovalVerifier;
    assert!(ver.verify(&key, &fields, &sig), "the valid signature must verify through the adapter");
    type Change = fn(&mut ApprovalFields);
    let changes: [(&str, Change); 9] = [
        ("host_id", |f| f.host_id[0] ^= 1),
        ("enrollment_id", |f| f.enrollment_id[0] ^= 1),
        ("channel_binding", |f| f.channel_binding[0] ^= 1),
        ("request_id", |f| f.request_id[0] ^= 1),
        ("nonce", |f| f.nonce[0] ^= 1),
        ("account", |f| f.account.push('x')),
        ("service", |f| f.service.push('x')),
        ("deadline_s", |f| f.deadline_s += 1),
        ("issued_at", |f| f.issued_at += 1),
    ];
    for (name, change) in changes {
        let mut f = fields.clone();
        change(&mut f);
        assert!(!ver.verify(&key, &f, &sig), "{name} not passed through");
    }
    assert!(!ver.verify(&other_key, &fields, &sig), "another valid key");
    assert!(!ver.verify(&key[..90], &fields, &sig), "malformed key must fail closed");
    let mut bad = key.clone();
    bad[0] ^= 1;
    assert!(!ver.verify(&bad, &fields, &sig), "wrong key prefix must fail closed");
}

// ---------- T4: seeded interleavings with an oracle ----------

#[derive(Default, Clone)]
struct Att {
    begun: bool,
    closed: bool,
    notice_ok: bool,
    notice_failed: bool,
    result: Option<(u8, u8)>,
    req: Option<Req>,
    dispatched_at: u64,
    prepared_at: Option<u64>,
    prepared_failed: bool,
    shim_ended: bool,
}

const ATTEMPTS: usize = 4;
/// Tombstones are kept at least this long (§2); later they may be evicted.
const TOMBSTONE_MIN_MS: u64 = 600_000;

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// Skeleton: dispatch, valid approval, COMMIT; competitors cannot stop it.
    Commit,
    /// Skeleton: dispatch, valid approval, ABORT.
    Abort,
    /// Guided random schedule with injected write and queue failures.
    Random,
}

/// The oracle's view of one actor, updated from observed outputs only.
struct World {
    seed: u64,
    rng: Rng,
    h: H,
    att: Vec<Att>,
    live: Option<SessionId>,
    next_session: SessionId,
    revoked: bool,
    last_msg: HashMap<SessionId, u64>,
    /// Tombstone outcome and end time of every finished dispatched request.
    recorded: HashMap<RequestId, (u8, u64)>,
    request_ids: HashSet<RequestId>,
    nonces: HashSet<[u8; 32]>,
    approved: HashSet<RequestId>,
    /// Password and deny windows: when each ends (I8, revision 15).
    password_until: Option<u64>,
    deny_until: Option<u64>,
}

impl World {
    fn new(seed: u64, mode: Mode) -> World {
        let mut h = H::ready();
        if mode == Mode::Random {
            h.io.send_faults = Some((Rng::new(seed ^ 0x5eed), 3));
        }
        let mut last_msg = HashMap::new();
        last_msg.insert(S1, h.now);
        World {
            seed,
            rng: Rng::new(seed),
            h,
            att: vec![Att::default(); ATTEMPTS + 1],
            live: Some(S1),
            next_session: S1 + 1,
            revoked: false,
            last_msg,
            recorded: HashMap::new(),
            request_ids: HashSet::new(),
            nonces: HashSet::new(),
            approved: HashSet::new(),
            password_until: None,
            deny_until: None,
        }
    }

    fn open_dispatched(&self) -> Option<usize> {
        (1..=ATTEMPTS).find(|&a| self.att[a].notice_ok && !self.att[a].closed)
    }

    fn unbegun(&self) -> Option<usize> {
        (1..=ATTEMPTS).find(|&a| !self.att[a].begun)
    }

    fn begin_event(&mut self, a: usize, dt: u64) -> Event {
        Event::Begin {
            attempt: a as AttemptId,
            uid: 1000,
            service: "sudo".into(),
            e_deadline_ms: self.h.now + dt + 2_000,
            issued_at: ISSUED_AT,
        }
    }

    /// A decision of a random kind for r, on the session that carried it.
    fn random_decision(&mut self, r: &Req) -> Event {
        let cfg = &self.h.cfg;
        let d = match self.rng.below(12) {
            0..=4 => approval(cfg, r),
            5 => plain(r.request_id, DecisionKind::Deny),
            6 => plain(r.request_id, DecisionKind::UsePassword),
            7 => plain(r.request_id, DecisionKind::CannotApprove),
            9 => plain(r.request_id, DecisionKind::DenyWithoutWindow),
            10 => plain(r.request_id, DecisionKind::UsePasswordWithoutWindow),
            8 => {
                let mut r2 = r.clone();
                r2.nonce[1] ^= 1;
                PhoneDecision { sig: approval(cfg, &r2).sig, ..approval(cfg, r) }
            }
            _ => PhoneDecision { sig: None, ..approval(cfg, r) },
        };
        Event::Decision { session: r.session, decision: d }
    }

    fn unknown_decision(&mut self) -> Event {
        let mut rid = [0u8; 16];
        rid[..8].copy_from_slice(&self.rng.next().to_le_bytes());
        let session = self.live.unwrap_or(S1);
        Event::Decision { session, decision: plain(rid, DecisionKind::Deny) }
    }

    fn new_session(&mut self) -> Event {
        let s = self.next_session;
        self.next_session += 1;
        Event::SessionReady { session: s, channel_binding: cb(s) }
    }

    /// Runs one step and checks everything it did.
    fn step(&mut self, dt: u64, event: Event) {
        if let Event::Shim { attempt, .. } = event {
            if !self.att[attempt as usize].begun {
                return;
            }
        }
        let pre = self.att.clone();
        let live_before = self.live;
        let revoked_before = self.revoked;
        // Freshness as the actor sees it when the step starts (before this
        // event's own refresh; a BEGIN refreshes nothing).
        let fresh_before = live_before.is_some_and(|s| self.last_msg.get(&s).is_some_and(|t| self.h.now + dt - t <= F));
        let out = self.h.ev(dt, event.clone());
        let now = self.h.now;
        let seed = self.seed;
        let what = |msg: &str| format!("seed {seed}, {event:?} at {now}: {msg}; outputs {out:?}");
        assert_close_order(&out);

        if let Event::Begin { attempt, .. } = event {
            self.att[attempt as usize].begun = true;
        }
        match &event {
            Event::Revoke => self.revoked = true,
            Event::SessionReady { session, .. } => {
                self.live = Some(*session);
                self.last_msg.insert(*session, now);
            }
            Event::SessionLost { session } if self.live == Some(*session) => self.live = None,
            Event::PhoneMessage { session } | Event::Decision { session, .. } if live_before == Some(*session) => {
                self.last_msg.insert(*session, now);
            }
            _ => {}
        }

        let mut results: HashMap<AttemptId, (u8, u8)> = HashMap::new();
        let mut closed: HashSet<AttemptId> = HashSet::new();
        let mut closes: Vec<(SessionId, RequestId, u8)> = Vec::new();
        let mut errors = 0;
        let mut phone_closed: HashSet<SessionId> = HashSet::new();
        let mut refused: HashSet<SessionId> = HashSet::new();
        for (i, o) in out.iter().enumerate() {
            match o {
                Out::Ipc(a, frame, ok) => {
                    let st = &mut self.att[*a as usize];
                    assert!(st.begun && !st.closed && !closed.contains(a), "{}", what("write to a closed or unknown attempt"));
                    match frame {
                        IpcOut::Notice => {
                            assert!(matches!(event, Event::Begin { attempt, .. } if attempt == *a), "{}", what("NOTICE outside its BEGIN"));
                            assert!(!revoked_before, "{}", what("NOTICE while revoking"));
                            let s = live_before.unwrap_or_else(|| panic!("{}", what("NOTICE without a ready session")));
                            assert!(now - self.last_msg[&s] <= F, "{}", what("NOTICE on a stale session (F)"));
                            assert!(st.req.is_none() && !st.notice_ok && !st.notice_failed, "{}", what("second NOTICE"));
                            if *ok {
                                st.notice_ok = true;
                                st.dispatched_at = now;
                            } else {
                                st.notice_failed = true;
                            }
                        }
                        IpcOut::Prepared => {
                            let r = st.req.clone().unwrap_or_else(|| panic!("{}", what("PREPARED before REQUEST")));
                            let good = approval(&self.h.cfg, &r);
                            let bound = matches!(&event, Event::Decision { session, decision }
                                if *session == r.session && *decision == good);
                            assert!(bound && live_before == Some(r.session), "{}", what("PREPARED without a valid approval on the live carrying session"));
                            assert!(st.prepared_at.is_none() && !st.shim_ended, "{}", what("second PREPARED or after the shim ended"));
                            assert!(now < st.dispatched_at + D, "{}", what("PREPARED at or after D"));
                            st.prepared_at = Some(now);
                            st.prepared_failed = !*ok;
                        }
                        IpcOut::Result { status: s, reason } => {
                            assert!(results.insert(*a, (*s, *reason)).is_none() && st.result.is_none(), "{}", what("second RESULT"));
                            st.result = Some((*s, *reason));
                            assert!(out[i..].contains(&Out::IpcClose(*a)), "{}", what("RESULT without closing in the same step"));
                        }
                    }
                }
                Out::IpcClose(a) => {
                    assert!(closed.insert(*a) && !self.att[*a as usize].closed, "{}", what("connection closed twice"));
                }
                Out::Phone(s, PhoneOut::Request { request_id, nonce, account, service, deadline_s, issued_at }, ok) => {
                    let a = out[..i]
                        .iter()
                        .find_map(|x| match x {
                            Out::Ipc(a, IpcOut::Notice, true) => Some(*a),
                            _ => None,
                        })
                        .unwrap_or_else(|| panic!("{}", what("I1: REQUEST without a NOTICE written first")));
                    assert!(Some(*s) == live_before, "{}", what("REQUEST not on the live session"));
                    assert!(self.request_ids.insert(*request_id) && self.nonces.insert(*nonce), "{}", what("request_id or nonce reused"));
                    assert!(*request_id != [0; 16] && *deadline_s == D / 1000, "{}", what("zero request_id or wrong deadline_s"));
                    assert!(account == "alice" && service == "sudo" && *issued_at == ISSUED_AT, "{}", what("REQUEST fields"));
                    let st = &mut self.att[a as usize];
                    assert!(st.req.is_none(), "{}", what("second REQUEST for one attempt"));
                    st.req = req_in(&out[i..=i]);
                    if !*ok {
                        refused.insert(*s);
                    }
                }
                Out::Phone(s, PhoneOut::Close { request_id, outcome }, ok) => {
                    closes.push((*s, *request_id, *outcome));
                    if !*ok {
                        refused.insert(*s);
                    }
                }
                Out::Phone(s, PhoneOut::Error { code }, ok) => {
                    assert!(*code == ERROR_BAD_MESSAGE, "{}", what("unexpected ERROR code"));
                    errors += 1;
                    if !*ok {
                        refused.insert(*s);
                    }
                }
                Out::PhoneClose(s) => {
                    phone_closed.insert(*s);
                }
            }
        }
        if let Event::Shim { attempt, event: ShimEvent::Eof | ShimEvent::Abort | ShimEvent::Other } = event {
            self.att[attempt as usize].shim_ended = true;
        }
        // A successful NOTICE is followed by its REQUEST in the same step (I1).
        for (att, prev) in self.att[1..=ATTEMPTS].iter().zip(&pre[1..=ATTEMPTS]) {
            if att.notice_ok && !prev.notice_ok {
                assert!(att.req.is_some(), "{}", what("NOTICE written without enqueuing REQUEST"));
            }
        }
        // I10: a full queue drops that session in the same step.
        for s in &refused {
            assert!(phone_closed.contains(s), "{}", what("full send queue without dropping the session"));
        }
        // And the actor closes a session for nothing else: revocation, ERROR,
        // a full queue, or readiness while revoking (the oracle
        // derives the live session from these closes, so it must not accept
        // one the event does not justify).
        for s in &phone_closed {
            let revoke = matches!(event, Event::Revoke) && live_before == Some(*s);
            let error = errors > 0 && live_before == Some(*s);
            let ready_while_revoking =
                revoked_before && matches!(&event, Event::SessionReady { session, .. } if session == s);
            assert!(
                refused.contains(s) || revoke || error || ready_while_revoking,
                "{}",
                what(&format!("session {s} closed without a cause"))
            );
        }
        if let Some(s) = self.live {
            if phone_closed.contains(&s) {
                self.live = None;
            }
        }
        let live_after = self.live;
        // Revocation closes the live session; revoking refuses new ones.
        if let (Event::Revoke, Some(s)) = (&event, live_before) {
            assert!(phone_closed.contains(&s), "{}", what("REVOKE left the session open"));
        }
        if let (true, Event::SessionReady { session, .. }) = (revoked_before, &event) {
            assert!(phone_closed.contains(session), "{}", what("session became ready while revoking"));
        }

        // §4.5: which decisions get ERROR.
        let current: Vec<RequestId> = (1..=ATTEMPTS)
            .filter(|&a| pre[a].notice_ok && !pre[a].closed)
            .filter_map(|a| pre[a].req.as_ref().map(|r| r.request_id))
            .collect();
        // A tombstone older than TOMBSTONE_MIN_MS may have been evicted, so
        // either its CLOSE reply or ERROR is correct.
        let tomb = |rid: &RequestId| self.recorded.get(rid).copied();
        let aged = |rid: &RequestId| tomb(rid).is_some_and(|(_, t)| now - t >= TOMBSTONE_MIN_MS);
        let unknown_live = matches!(&event, Event::Decision { session, decision }
            if live_before == Some(*session) && !current.contains(&decision.request_id));
        let (expect_error, either) = match &event {
            Event::Decision { decision, .. } if unknown_live => {
                (tomb(&decision.request_id).is_none(), aged(&decision.request_id))
            }
            _ => (false, false),
        };
        // The session may already have been dropped in this step by a full
        // queue (for example a deadline's CLOSE), before the decision is read.
        let dropped_first = live_before.is_some_and(|s| refused.contains(&s));
        assert!(
            (errors > 0) == expect_error || either || (expect_error && dropped_first),
            "{}",
            what("ERROR(BAD_MESSAGE) iff a live-session decision for an unknown ID")
        );
        if errors > 0 {
            assert!(phone_closed.contains(&live_before.unwrap()), "{}", what("ERROR without closing the session"));
        }

        // Every attempt that ended this step: was the cause allowed, and was the phone told?
        let mut expected_closes: Vec<(SessionId, RequestId, u8)> = Vec::new();
        let mut deferred_password = false;
        let mut ended_now: HashSet<RequestId> = HashSet::new();
        for (a, st) in self.att.iter().enumerate().skip(1) {
            let aid = a as AttemptId;
            if !closed.contains(&aid) {
                continue;
            }
            let st = st.clone();
            let res = results.get(&aid).copied();
            if !st.notice_ok {
                let ok = matches!(event, Event::Begin { attempt, .. } if attempt == aid)
                    && match res {
                        None => st.notice_failed,
                        Some((s, r)) => {
                            !st.notice_failed
                                && (s == status::NOT_DISPATCHED
                                    || s == status::NO_ENROLLMENT
                                    || (s, r) == (status::DENIED, 2))
                        }
                    };
                assert!(ok, "{}", what(&format!("attempt {a} ended before dispatch without a valid cause")));
                continue;
            }
            let r = st.req.clone().unwrap_or_else(|| panic!("{}", what("dispatched attempt without REQUEST")));
            ended_now.insert(r.request_id);
            let prepared = st.prepared_at.is_some();
            let deadline = st.prepared_at.map_or(st.dispatched_at + D, |p| p + C);
            let expired = now >= deadline;
            let carried_live = live_before == Some(r.session);
            let bound = |kind: DecisionKind| {
                matches!(&event, Event::Decision { session, decision }
                    if *session == r.session && carried_live && decision.request_id == r.request_id && decision.kind == kind)
            };
            let bound_any = matches!(&event, Event::Decision { session, decision }
                if *session == r.session && carried_live && decision.request_id == r.request_id);
            let shim = |e: ShimEvent| matches!(event, Event::Shim { attempt, event: x } if attempt == aid && x == e);
            let not_used = if prepared { outcome::APPROVED_NOT_USED } else { outcome::CANCELLED_BY_HOST };
            let (ok, oc): (bool, Option<u8>) = match res {
                Some((0, 0)) => {
                    let ok = prepared && !st.prepared_failed && shim(ShimEvent::Commit) && !pre[a].shim_ended && !expired;
                    (ok, Some(outcome::APPROVED_USED))
                }
                Some((5, 1)) => (!prepared && expired, Some(outcome::EXPIRED)),
                Some((5, 4)) => (prepared && expired, Some(outcome::APPROVED_NOT_USED)),
                _ if expired => (false, None),
                Some((1, 1)) => (
                    !prepared && (bound(DecisionKind::Deny) || bound(DecisionKind::DenyWithoutWindow)),
                    Some(outcome::DENIED),
                ),
                Some((6, 0)) => (
                    !prepared && (bound(DecisionKind::UsePassword) || bound(DecisionKind::UsePasswordWithoutWindow)),
                    Some(outcome::PASSWORD_CHOSEN),
                ),
                Some((5, 3)) => (!prepared && bound(DecisionKind::CannotApprove), Some(outcome::CANCELLED_BY_HOST)),
                Some((5, 5)) => (!prepared && bound_any, Some(outcome::REJECTED)),
                Some((5, 2)) => (!prepared && live_after != Some(r.session), None),
                Some((5, 6)) => (matches!(event, Event::Revoke), Some(not_used)),
                Some((4, 0)) => ((!prepared && shim(ShimEvent::Commit)) || shim(ShimEvent::Other), Some(not_used)),
                Some(_) => (false, None),
                None => {
                    let ok = (st.prepared_failed && bound(DecisionKind::Approve)) || shim(ShimEvent::Eof) || shim(ShimEvent::Abort);
                    (ok, Some(not_used))
                }
            };
            assert!(ok, "{}", what(&format!("attempt {a} ended with {res:?} without a valid cause")));
            // I8: only these ends open a window, at this step. A window opened
            // by the BEGIN's own attempt (its REQUEST refused by a full queue)
            // applies only to later attempts, so it is recorded after the
            // BEGIN prediction below.
            let own = matches!(event, Event::Begin { attempt, .. } if attempt == aid);
            match res {
                // ADR 0015: "Use password" as decision 6 opens no password window.
                Some((5, 1..=3)) if own => deferred_password = true,
                Some((6, 0)) if own && bound(DecisionKind::UsePassword) => deferred_password = true,
                Some((5, 1..=3)) => self.password_until = Some(now + W),
                Some((6, 0)) if bound(DecisionKind::UsePassword) => self.password_until = Some(now + W),
                // ADR 0013: only a plain Deny (decision 2) opens the deny window.
                Some((1, 1)) if bound(DecisionKind::Deny) => self.deny_until = Some(now + W),
                _ => {}
            }
            if res == Some((0, 0)) {
                assert!(self.approved.insert(r.request_id), "{}", what("approval consumed twice"));
            }
            if let (Some(oc), true) = (oc, carried_live) {
                expected_closes.push((r.session, r.request_id, oc));
            }
            self.recorded.insert(r.request_id, (oc.unwrap_or(outcome::CANCELLED_BY_HOST), now));
        }
        // CLOSE: exactly the ends above on their carrying session, plus tombstone replies.
        for c in &closes {
            if let Some(k) = expected_closes.iter().position(|e| e == c) {
                expected_closes.remove(k);
                continue;
            }
            let reply = matches!(&event, Event::Decision { session, decision }
                if live_before == Some(*session) && *session == c.0 && decision.request_id == c.1)
                && !ended_now.contains(&c.1)
                && self.recorded.get(&c.1).map(|t| t.0) == Some(c.2);
            assert!(reply, "{}", what(&format!("unexpected CLOSE {c:?}")));
        }
        assert!(expected_closes.is_empty(), "{}", what(&format!("missing CLOSE {expected_closes:?}")));

        // Tombstone replies are required, not just allowed (§4.5).
        if let Event::Decision { session, decision } = &event {
            let rid = decision.request_id;
            let eligible = live_before == Some(*session)
                && !current.contains(&rid)
                && pre.iter().any(|a| a.req.as_ref().is_some_and(|r| r.request_id == rid))
                && !refused.contains(session);
            let evictable = self.recorded.get(&rid).is_some_and(|(_, t)| now - t >= TOMBSTONE_MIN_MS);
            if let (true, false, Some((oc, _))) = (eligible, evictable, self.recorded.get(&rid)) {
                let n = closes.iter().filter(|c| **c == (*session, rid, *oc)).count();
                assert!(n == 1, "{}", what("tombstoned request not answered with exactly one CLOSE"));
            }
        }

        // Completeness: every open dispatched attempt makes the transition the
        // spec requires for this event, not merely an allowed one.
        for (a, p) in pre.iter().enumerate().skip(1) {
            if !p.notice_ok || p.closed {
                continue;
            }
            let aid = a as AttemptId;
            let r = p.req.clone().unwrap();
            let prepared = p.prepared_at.is_some();
            let expired = now >= p.prepared_at.map_or(p.dispatched_at + D, |t| t + C);
            let carried_live = live_before == Some(r.session);
            let dropped = !carried_live || live_after != Some(r.session);
            let shim = |e: ShimEvent| matches!(event, Event::Shim { attempt, event: x } if attempt == aid && x == e);
            #[derive(Debug, PartialEq)]
            enum Want {
                Open,
                Result(u8, u8),
                ClosedSilently,
                Prepared,
            }
            let want = if expired {
                Want::Result(5, if prepared { 4 } else { 1 })
            } else if matches!(event, Event::Revoke) {
                Want::Result(5, 6)
            } else if shim(ShimEvent::Commit) {
                if prepared { Want::Result(0, 0) } else { Want::Result(4, 0) }
            } else if shim(ShimEvent::Other) {
                Want::Result(4, 0)
            } else if shim(ShimEvent::Eof) || shim(ShimEvent::Abort) {
                Want::ClosedSilently
            } else if let (false, true, Event::Decision { session, decision }) = (prepared, carried_live, &event) {
                if *session == r.session && decision.request_id == r.request_id {
                    let plain_keys = decision.sig.is_none() && decision.reason.is_none();
                    match decision.kind {
                        DecisionKind::Approve if *decision == approval(&self.h.cfg, &r) => Want::Prepared,
                        DecisionKind::Deny | DecisionKind::DenyWithoutWindow if plain_keys => Want::Result(1, 1),
                        DecisionKind::UsePassword | DecisionKind::UsePasswordWithoutWindow if plain_keys => Want::Result(6, 0),
                        DecisionKind::CannotApprove if decision.sig.is_none() && decision.reason.is_some() => {
                            Want::Result(5, 3)
                        }
                        _ => Want::Result(5, 5),
                    }
                } else if dropped {
                    Want::Result(5, 2)
                } else {
                    Want::Open
                }
            } else if !prepared && dropped {
                Want::Result(5, 2)
            } else {
                Want::Open
            };
            let st = &self.att[a];
            let got = match (closed.contains(&aid), st.result) {
                (false, _) if st.prepared_at.is_some() && !prepared => Want::Prepared,
                (false, _) => Want::Open,
                (true, Some((s, r))) => Want::Result(s, r),
                (true, None) if st.prepared_failed && !prepared => Want::Prepared,
                (true, None) => Want::ClosedSilently,
            };
            assert!(got == want, "{}", what(&format!("attempt {a}: want {want:?}, got {got:?}")));
        }

        for a in closed {
            self.att[a as usize].closed = true;
        }
        // Rows 5-11 of §4.2 are fully determined here (router rows 1-4 pass,
        // E and the UID always hold, and four attempts never reach the rate
        // limit), so the oracle predicts every BEGIN's outcome exactly.
        // Deadlines are processed before the event, so an attempt they end in
        // this step no longer makes the BEGIN busy, and a session they drop
        // (a full queue for their CLOSE) is no longer fresh.
        if let Event::Begin { attempt, .. } = event {
            let active = |until: Option<u64>| until.is_some_and(|u| now < u);
            let busy = (1..=ATTEMPTS).any(|a| a != attempt as usize && self.att[a].notice_ok && !self.att[a].closed);
            let dispatched_now = self.att[attempt as usize].notice_ok || self.att[attempt as usize].notice_failed;
            let dropped_first = live_before.is_some_and(|s| refused.contains(&s)) && !dispatched_now;
            let want = if revoked_before {
                Some((status::NO_ENROLLMENT, 1))
            } else if !fresh_before || dropped_first {
                Some((status::NOT_DISPATCHED, 1))
            } else if active(self.deny_until) {
                Some((status::DENIED, 2))
            } else if active(self.password_until) {
                Some((status::NOT_DISPATCHED, 4))
            } else if busy {
                Some((status::NOT_DISPATCHED, 2))
            } else {
                None
            };
            let st = &self.att[attempt as usize];
            let got = if st.notice_ok || st.notice_failed { None } else { st.result };
            assert!(got == want, "{}", what(&format!("BEGIN: want {want:?} (None = dispatch), got {got:?}")));
        }
        if deferred_password {
            self.password_until = Some(now + W);
        }
        // BEGIN is answered or dispatched in its own step.
        if let Event::Begin { attempt, .. } = event {
            let st = &self.att[attempt as usize];
            assert!(st.closed || (st.notice_ok && st.req.is_some()), "{}", what("BEGIN neither answered nor dispatched"));
        }
        // I7 and session binding: at most one dispatched attempt open, and a
        // DISPATCHED one is always on the live session.
        let open: Vec<usize> = (1..=ATTEMPTS).filter(|&a| self.att[a].notice_ok && !self.att[a].closed).collect();
        assert!(open.len() <= 1, "{}", what("I7: two dispatched attempts open"));
        for a in open {
            let st = &self.att[a];
            if st.prepared_at.is_none() {
                let on = st.req.as_ref().map(|r| r.session);
                assert!(on.is_some() && on == live_after, "{}", what("DISPATCHED request survived losing its session"));
            }
        }
    }
}

fn skeleton(seed: u64, mode: Mode) {
    let mut w = World::new(seed, mode);
    let dts = [0u64, 1, 10, 100];
    // Competitors: phase 0 before BEGIN, 1 before the approval, 2 before COMMIT/ABORT.
    let gap = |w: &mut World, phase: u8| {
        for _ in 0..w.rng.below(5) {
            let dt = dts[w.rng.below(4) as usize];
            let e = match (phase, w.rng.below(8)) {
                (0, 0..=3) | (1, 0..=2) | (2, 0..=1) => match w.live {
                    Some(s) => Event::PhoneMessage { session: s },
                    None => Event::Tick,
                },
                (1 | 2, 3..=4) => match w.unbegun() {
                    Some(a) => w.begin_event(a, dt),
                    None => Event::Tick,
                },
                (2, 2) => {
                    let r = w.att[1].req.clone().unwrap();
                    w.random_decision(&r)
                }
                (2, 5) => w.unknown_decision(),
                (2, 6) => match w.live {
                    Some(s) => Event::SessionLost { session: s },
                    None => w.new_session(),
                },
                (2, 7) => w.new_session(),
                _ => Event::Tick,
            };
            w.step(dt, e);
        }
    };
    gap(&mut w, 0);
    let e = w.begin_event(1, 0);
    w.step(0, e);
    assert!(w.att[1].notice_ok, "seed {seed}: skeleton attempt not dispatched");
    gap(&mut w, 1);
    let r = w.att[1].req.clone().unwrap();
    let d = approval(&w.h.cfg, &r);
    w.step(1, Event::Decision { session: r.session, decision: d });
    assert!(w.att[1].prepared_at.is_some(), "seed {seed}: skeleton approval not prepared");
    gap(&mut w, 2);
    let last = if mode == Mode::Commit { ShimEvent::Commit } else { ShimEvent::Abort };
    w.step(1, Event::Shim { attempt: A1, event: last });
    match mode {
        Mode::Commit => assert_eq!(w.att[1].result, Some((0, 0)), "seed {seed}: skeleton COMMIT not approved"),
        _ => assert!(w.att[1].closed && w.att[1].result.is_none(), "seed {seed}: skeleton ABORT"),
    }
    for a in 1..=ATTEMPTS {
        w.step(0, Event::Shim { attempt: a as AttemptId, event: ShimEvent::Eof });
    }
    for (a, att) in w.att.iter().enumerate().skip(1) {
        assert!(!att.begun || att.closed, "seed {seed}: attempt {a} still open after EOF");
    }
}

fn random_run(seed: u64) {
    let mut w = World::new(seed, Mode::Random);
    let dts = [0u64, 1, 100, 999, 4_999, 5_000, 5_001, 15_000, 29_999, 30_000, 31_000];
    for _ in 0..64 {
        let dt = dts[w.rng.below(dts.len() as u64) as usize];
        let small = dts[w.rng.below(4) as usize];
        // Guided about 40% of the time toward the next useful event.
        let guided = w.rng.below(10) < 4;
        let open = w.open_dispatched();
        let (dt, e) = if let Some(a) = open.filter(|_| guided) {
            if w.att[a].prepared_at.is_some() {
                let e = if w.rng.below(10) < 7 { ShimEvent::Commit } else { ShimEvent::Abort };
                (small, Event::Shim { attempt: a as AttemptId, event: e })
            } else {
                let r = w.att[a].req.clone().unwrap();
                (small, w.random_decision(&r))
            }
        } else if guided && w.unbegun().is_some() && w.live.is_some() {
            let a = w.unbegun().unwrap();
            if w.rng.below(10) == 0 {
                w.h.io.fail_notice.insert(a as AttemptId);
            }
            if w.rng.below(10) == 0 {
                w.h.io.fail_prepared.insert(a as AttemptId);
            }
            let s = w.live.unwrap();
            w.step(0, Event::PhoneMessage { session: s });
            (small, w.begin_event(a, small))
        } else {
            let e = match w.rng.below(100) {
                0..=11 => match w.unbegun() {
                    Some(a) => w.begin_event(a, dt),
                    None => Event::Tick,
                },
                12..=31 => {
                    let newest = (1..=ATTEMPTS).rev().find_map(|a| w.att[a].req.clone());
                    match (newest, w.rng.below(6)) {
                        (Some(r), 0..=4) => w.random_decision(&r),
                        _ => w.unknown_decision(),
                    }
                }
                32..=55 => {
                    let a = 1 + w.rng.below(ATTEMPTS as u64) as AttemptId;
                    let e = match w.rng.below(19) {
                        0..=9 => ShimEvent::Commit,
                        10..=12 => ShimEvent::Abort,
                        13..=16 => ShimEvent::Eof,
                        _ => ShimEvent::Other,
                    };
                    Event::Shim { attempt: a, event: e }
                }
                56..=73 => match w.live {
                    Some(s) => Event::PhoneMessage { session: s },
                    None => w.new_session(),
                },
                74..=77 => match w.live {
                    Some(s) => Event::SessionLost { session: s },
                    None => Event::Tick,
                },
                78..=82 => w.new_session(),
                83 if !w.revoked && w.rng.below(4) == 0 => Event::Revoke,
                84..=86 => Event::PhoneMessage { session: 999 },
                _ => Event::Tick,
            };
            (dt, e)
        };
        w.step(dt, e);
    }
    for a in 1..=ATTEMPTS {
        w.step(0, Event::Shim { attempt: a as AttemptId, event: ShimEvent::Eof });
        assert!(!w.att[a].begun || w.att[a].closed, "seed {seed}: attempt {a} still open after EOF");
    }
}

#[test]
fn t4_skeleton_commit_wins_against_competitors() {
    for seed in 0..150 {
        skeleton(seed, Mode::Commit);
    }
}

#[test]
fn t4_skeleton_abort_wins_against_competitors() {
    for seed in 1_000..1_150 {
        skeleton(seed, Mode::Abort);
    }
}

#[test]
fn t4_random_interleavings() {
    for seed in 10_000..10_400 {
        random_run(seed);
    }
}
