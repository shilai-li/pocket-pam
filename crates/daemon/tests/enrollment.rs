//! Host enrollment, revocation, and startup, docs/protocol_v2.md §15 T12
//! (§7.3-§7.4, §8, revision 23): every §7.4 transition, deadlines at their
//! boundaries, phone versus admin errors, a competing session, retirement,
//! storage failure at every durable sub-operation, resumed revocation, and host
//! crashes cut between any two storage operations.
//!
//! The disk model follows §7.4's stated assumptions: a rename or unlink is
//! visible at once; a successful directory `fsync` makes every earlier change
//! in the directory durable; a change not yet covered by one may or may not
//! survive a crash, independently of the others. Crash conclusions hold under
//! those assumptions, not for every filesystem.

use daemon::enrollment::{
    clear_leftover_pending, done, failed, reject, revoke, startup, AdminOut, EnrollIo, EnrollOut, Offer, OfferCheck,
    Record, RecordState, RevokeProgress, SessionId, StoredFile, Transaction, TxConfig, TxEvent, TxState,
};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;

// ---------- a disk that can crash ----------

#[derive(Clone, Default, Debug)]
struct Disk {
    durable: BTreeMap<String, Record>,
    /// Changes since the last successful directory fsync, in order.
    unsynced: Vec<(String, Option<Record>)>,
}

impl Disk {
    fn visible(&self) -> BTreeMap<String, Record> {
        let mut v = self.durable.clone();
        for (k, r) in &self.unsynced {
            match r {
                Some(r) => v.insert(k.clone(), r.clone()),
                None => v.remove(k),
            };
        }
        v
    }

    /// Every state a crash could leave: each unsynced change survived or not.
    fn crash_outcomes(&self) -> Vec<BTreeMap<String, Record>> {
        let n = self.unsynced.len();
        (0..1u32 << n)
            .map(|mask| {
                let mut v = self.durable.clone();
                for (i, (k, r)) in self.unsynced.iter().enumerate() {
                    if mask & (1 << i) != 0 {
                        match r {
                            Some(r) => v.insert(k.clone(), r.clone()),
                            None => v.remove(k),
                        };
                    }
                }
                v
            })
            .collect()
    }
}

fn loads_after_crash(disk: &Disk) -> Vec<usize> {
    disk.crash_outcomes()
        .into_iter()
        .map(|d| {
            let files: Vec<StoredFile> = d.values().cloned().map(StoredFile::Record).collect();
            startup(&files).expect("startup").load.len()
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Out {
    Phone(SessionId, EnrollOut, bool),
    PhoneClose(SessionId),
    Admin(AdminOut),
    AdminClose,
    Write(RecordState),
    Unlink,
    Fsync(bool),
    MarkRevoking,
    RemoveHandle,
}

impl Out {
    fn storage(&self) -> bool {
        matches!(self, Out::Write(_) | Out::Unlink | Out::Fsync(_))
    }
}

#[derive(Default)]
struct Rec {
    log: Vec<Out>,
    disk: Disk,
    /// Storage sub-operations (0-based, in call order across the run) that fail.
    fail_ops: HashSet<usize>,
    ops: usize,
    /// Take a copy of the disk just before storage operation n (a crash cut).
    snapshot_at: Option<usize>,
    snapshot: Option<Disk>,
    phone_fails: bool,
    admin_fails: bool,
    random_bytes: usize,
}

impl Rec {
    fn next_op_ok(&mut self) -> bool {
        if self.snapshot_at == Some(self.ops) {
            self.snapshot = Some(self.disk.clone());
        }
        let ok = !self.fail_ops.contains(&self.ops);
        self.ops += 1;
        ok
    }
}

impl EnrollIo for Rec {
    fn phone_send(&mut self, session: SessionId, msg: EnrollOut) -> bool {
        let ok = !self.phone_fails;
        self.log.push(Out::Phone(session, msg, ok));
        ok
    }
    fn phone_close(&mut self, session: SessionId) {
        self.log.push(Out::PhoneClose(session));
    }
    fn admin_send(&mut self, msg: AdminOut) -> bool {
        self.log.push(Out::Admin(msg));
        !self.admin_fails
    }
    fn admin_close(&mut self) {
        self.log.push(Out::AdminClose);
    }
    fn write_and_rename(&mut self, record: &Record) -> bool {
        self.log.push(Out::Write(record.state));
        let ok = self.next_op_ok();
        if ok {
            self.disk.unsynced.push((record.account.clone(), Some(record.clone())));
        }
        ok
    }
    fn unlink(&mut self, account: &str) -> bool {
        self.log.push(Out::Unlink);
        let ok = self.next_op_ok();
        if ok {
            self.disk.unsynced.push((account.to_string(), None));
        }
        ok
    }
    fn fsync_dir(&mut self) -> bool {
        let ok = self.next_op_ok();
        self.log.push(Out::Fsync(ok));
        if ok {
            let changes = std::mem::take(&mut self.disk.unsynced);
            for (k, r) in changes {
                match r {
                    Some(r) => self.disk.durable.insert(k, r),
                    None => self.disk.durable.remove(&k),
                };
            }
        }
        ok
    }
    fn random(&mut self, out: &mut [u8]) {
        for b in out.iter_mut() {
            self.random_bytes += 1;
            *b = (self.random_bytes as u8).wrapping_mul(37) ^ 0x5a;
        }
    }
    fn mark_revoking(&mut self, _account: &str) {
        self.log.push(Out::MarkRevoking);
    }
    fn remove_handle(&mut self, _account: &str) {
        self.log.push(Out::RemoveHandle);
    }
}

// ---------- harness ----------

const T0: u64 = 1_000_000;
const INVITE: u64 = 120_000;
const PENDING: u64 = 60_000;
const P1: SessionId = 1;
const P2: SessionId = 2;
const ACCOUNT: &str = "alice";
const CREATED: u64 = 1_790_000_000;

/// The §7.3 code for a channel binding, from tests/vectors/approval_v2.json.
fn sas() -> ([u8; 32], String) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/vectors/approval_v2.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let c = v["sas"].as_array().unwrap().iter().find(|c| c["name"] == "vector_binding").unwrap();
    let h = c["channel_binding"].as_str().unwrap();
    let cb: Vec<u8> = (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap()).collect();
    (cb.try_into().unwrap(), c["expected"].as_str().unwrap().to_string())
}

fn offer() -> Offer {
    Offer { phone_static: [0x11; 32], approval_pub: vec![0x04; 91], device_label: "Pixel 8".into() }
}

struct H {
    tx: Transaction,
    io: Rec,
    now: u64,
    cb: [u8; 32],
    code: String,
}

impl H {
    fn new() -> H {
        let (cb, code) = sas();
        let tx = Transaction::new(TxConfig::default(), T0, ACCOUNT, 1000, "workstation", CREATED).expect("new");
        H { tx, io: Rec::default(), now: T0, cb, code }
    }

    fn ev(&mut self, dt: u64, e: TxEvent) -> Vec<Out> {
        self.now += dt;
        let start = self.io.log.len();
        self.tx.step(self.now, e.clone(), &mut self.io).unwrap_or_else(|err| panic!("step {e:?}: {err:?}"));
        self.io.log[start..].to_vec()
    }

    fn state(&self) -> TxState {
        self.tx.state().expect("state")
    }

    fn offered(&mut self) -> Vec<Out> {
        let cb = self.cb;
        self.ev(0, TxEvent::SessionReady { session: P1, channel_binding: cb, offer: OfferCheck::Valid(offer()) })
    }

    fn right_code(&mut self, dt: u64) -> Vec<Out> {
        let code = self.code.clone();
        self.ev(dt, TxEvent::Code { code })
    }

    fn wrong_code(&self) -> String {
        if self.code == "000000" { "000001".into() } else { "000000".into() }
    }

    /// OPEN → OFFERED → PENDING; returns the ENROLL_ACCEPT's enrollment ID and PSK.
    fn pending(&mut self) -> ([u8; 16], [u8; 32]) {
        self.offered();
        self.ev(1, TxEvent::EnrollConfirmed { session: P1 });
        let out = self.right_code(1);
        assert_eq!(self.state(), TxState::Pending, "{out:?}");
        accept(&out).unwrap_or_else(|| panic!("no ENROLL_ACCEPT: {out:?}"))
    }
}

fn accept(out: &[Out]) -> Option<([u8; 16], [u8; 32])> {
    out.iter().find_map(|o| match o {
        Out::Phone(_, EnrollOut::Accept { enrollment_id, psk, .. }, _) => Some((*enrollment_id, *psk)),
        _ => None,
    })
}

/// Storage sub-operations in exactly this order; the other outputs as a
/// multiset; and the partial orders §7.4 requires: every final admin frame
/// after the last storage operation and before the admin close; nothing sent
/// to a session after it is closed; `ENROLL_ACTIVE` only after the activation
/// rename.
fn expect(got: &[Out], storage: &[Out], frames: &[Out]) {
    let got_storage: Vec<Out> = got.iter().filter(|o| o.storage()).cloned().collect();
    assert_eq!(got_storage, storage, "storage operations: got {got:?}");
    let key = |v: Vec<&Out>| {
        let mut k: Vec<String> = v.iter().map(|o| format!("{o:?}")).collect();
        k.sort();
        k
    };
    assert_eq!(key(got.iter().filter(|o| !o.storage()).collect()), key(frames.iter().collect()), "frames: got {got:?}");
    let last_storage = got.iter().rposition(|o| o.storage());
    let admin_close = got.iter().position(|o| *o == Out::AdminClose);
    for (i, o) in got.iter().enumerate() {
        if matches!(o, Out::Admin(AdminOut::Done(_) | AdminOut::Failed(_))) {
            assert!(last_storage.is_none_or(|l| i > l), "final frame before storage finished: {got:?}");
            assert!(admin_close.is_none_or(|c| i < c), "admin closed before its final frame: {got:?}");
        }
        if let Out::PhoneClose(s) = o {
            assert!(!got[i..].iter().any(|x| matches!(x, Out::Phone(t, _, _) if t == s)), "send after close: {got:?}");
        }
        if matches!(o, Out::Phone(_, EnrollOut::Active { .. }, _)) {
            let rename = got[..i].iter().position(|x| *x == Out::Write(RecordState::Active));
            assert!(rename.is_some(), "ENROLL_ACTIVE before the activation rename: {got:?}");
        }
        // ENROLL_ACCEPT only after the pending record's write and directory
        // fsync have succeeded (§7.4).
        if matches!(o, Out::Phone(_, EnrollOut::Accept { .. }, _)) {
            let write = got[..i].iter().position(|x| *x == Out::Write(RecordState::Pending));
            let synced = write.is_some_and(|w| got[w..i].contains(&Out::Fsync(true)));
            assert!(synced, "ENROLL_ACCEPT before the pending record was durable: {got:?}");
        }
    }
}

fn phone(msg: EnrollOut) -> Out {
    Out::Phone(P1, msg, true)
}

fn delete_ok() -> [Out; 2] {
    [Out::Unlink, Out::Fsync(true)]
}

/// End also removes the actor handle (§7.4).
fn end(mut frames: Vec<Out>) -> Vec<Out> {
    frames.push(Out::RemoveHandle);
    frames
}

fn admin_final(frame: AdminOut) -> [Out; 2] {
    [Out::Admin(frame), Out::AdminClose]
}

fn rejected(reason: u8) -> [Out; 2] {
    [phone(EnrollOut::Reject(reason)), Out::PhoneClose(P1)]
}

/// Drops closes of connections already gone (closing them again is allowed).
fn without_dead_closes(out: Vec<Out>, admin_gone: bool, phone_gone: bool) -> Vec<Out> {
    out.into_iter()
        .filter(|o| !(admin_gone && *o == Out::AdminClose) && !(phone_gone && *o == Out::PhoneClose(P1)))
        .collect()
}

fn record(state: RecordState, id: [u8; 16], psk: [u8; 32]) -> Record {
    Record {
        account: ACCOUNT.into(),
        uid: 1000,
        enrollment_id: id,
        phone_static: [0x11; 32],
        approval_pub: vec![0x04; 91],
        psk,
        device_label: "Pixel 8".into(),
        created_unix: CREATED,
        state,
    }
}

// ---------- §7.4 transitions ----------

#[test]
fn t12_happy_path_both_orders() {
    for code_first in [false, true] {
        let mut h = H::new();
        assert_eq!(h.state(), TxState::Open);
        expect(&h.offered(), &[], &[Out::Admin(AdminOut::CodeNeeded { device_label: "Pixel 8".into() })]);
        assert_eq!(h.state(), TxState::Offered);
        let (first, second) = if code_first {
            (h.right_code(1), h.ev(1, TxEvent::EnrollConfirmed { session: P1 }))
        } else {
            (h.ev(1, TxEvent::EnrollConfirmed { session: P1 }), h.right_code(1))
        };
        expect(&first, &[], &[]);
        let (id, psk) = accept(&second).expect("ENROLL_ACCEPT");
        expect(
            &second,
            &[Out::Write(RecordState::Pending), Out::Fsync(true)],
            &[phone(EnrollOut::Accept { enrollment_id: id, psk, account: ACCOUNT.into(), host_label: "workstation".into() })],
        );
        assert!(
            second.iter().position(|o| matches!(o, Out::Phone(..))) > second.iter().position(|o| *o == Out::Fsync(true)),
            "ENROLL_ACCEPT before the pending record was durable: {second:?}"
        );
        // The stored record is exactly what was offered, sent, and configured,
        // with a fresh ID and PSK (48 CSPRNG bytes, §7.3 step 6).
        assert_eq!(h.io.disk.durable[ACCOUNT], record(RecordState::Pending, id, psk));
        assert_eq!(h.io.random_bytes, 48, "enrollment_id and psk must be drawn from the CSPRNG");
        assert_ne!(id.to_vec(), psk[..16].to_vec());
        let out = h.ev(1, TxEvent::EnrollDone { session: P1, enrollment_id: id });
        expect(
            &out,
            &[Out::Write(RecordState::Active), Out::Fsync(true)],
            &[phone(EnrollOut::Active { enrollment_id: id }), Out::PhoneClose(P1), Out::Admin(AdminOut::Done(done::ACTIVATED)), Out::AdminClose],
        );
        assert_eq!(h.state(), TxState::Active);
        assert_eq!(h.io.disk.durable[ACCOUNT], record(RecordState::Active, id, psk));
    }
}

#[test]
fn t12_invalid_offer() {
    let mut h = H::new();
    let cb = h.cb;
    let out = h.ev(0, TxEvent::SessionReady { session: P1, channel_binding: cb, offer: OfferCheck::Invalid });
    let mut f = rejected(reject::INVALID).to_vec();
    f.extend(admin_final(AdminOut::Failed(failed::INVALID_PHONE)));
    expect(&out, &[], &end(f));
    assert_eq!(h.state(), TxState::Ended);
}

/// Invitation deadline 120 s from the start, in OPEN (no session) and OFFERED;
/// it no longer applies once PENDING.
#[test]
fn t12_invitation_deadline() {
    let mut h = H::new();
    expect(&h.ev(INVITE - 1, TxEvent::Tick), &[], &[]);
    expect(&h.ev(1, TxEvent::Tick), &[], &end(admin_final(AdminOut::Failed(failed::EXPIRED)).to_vec()));
    let mut h = H::new();
    h.offered();
    let out = h.ev(INVITE, TxEvent::EnrollConfirmed { session: P1 });
    let mut f = rejected(reject::EXPIRED).to_vec();
    f.extend(admin_final(AdminOut::Failed(failed::EXPIRED)));
    expect(&out, &[], &end(f));
    let mut h = H::new();
    h.offered();
    h.ev(INVITE - 10, TxEvent::EnrollConfirmed { session: P1 });
    h.right_code(1);
    assert_eq!(h.state(), TxState::Pending);
    expect(&h.ev(20, TxEvent::Tick), &[], &[]);
    assert_eq!(h.state(), TxState::Pending, "the invitation deadline ended a pending transaction");
}

#[test]
fn t12_wrong_code() {
    let mut h = H::new();
    h.offered();
    let wrong = h.wrong_code();
    let out = h.ev(1, TxEvent::Code { code: wrong });
    let mut f = rejected(reject::CODE_MISMATCH).to_vec();
    f.extend(admin_final(AdminOut::Failed(failed::CODE_MISMATCH)));
    expect(&out, &[], &end(f));
}

#[test]
fn t12_session_lost() {
    let mut h = H::new();
    h.offered();
    let out = without_dead_closes(h.ev(1, TxEvent::SessionLost { session: P1 }), false, true);
    expect(&out, &[], &end(admin_final(AdminOut::Failed(failed::PHONE_DISCONNECTED)).to_vec()));
    // In PENDING: no change; the pending deadline ends it (no phone to tell).
    let mut h = H::new();
    h.pending();
    let at = h.now;
    expect(&without_dead_closes(h.ev(1, TxEvent::SessionLost { session: P1 }), false, true), &[], &[]);
    assert_eq!(h.state(), TxState::Pending);
    let out = without_dead_closes(h.ev(at + PENDING - h.now, TxEvent::Tick), false, true);
    expect(&out, &delete_ok(), &end(admin_final(AdminOut::Failed(failed::EXPIRED)).to_vec()));
}

/// Pending deadline: 60 s after ENROLL_ACCEPT, exactly.
#[test]
fn t12_pending_deadline() {
    let mut h = H::new();
    h.pending();
    let at = h.now;
    expect(&h.ev(PENDING - 1, TxEvent::Tick), &[], &[]);
    let out = h.ev(at + PENDING - h.now, TxEvent::Tick);
    let mut f = rejected(reject::EXPIRED).to_vec();
    f.extend(admin_final(AdminOut::Failed(failed::EXPIRED)));
    expect(&out, &delete_ok(), &end(f));
    assert!(!h.io.disk.durable.contains_key(ACCOUNT), "pending record left after the deadline");
}

#[test]
fn t12_enroll_done_with_another_id() {
    let mut h = H::new();
    let (mut id, _) = h.pending();
    id[0] ^= 1;
    let out = h.ev(1, TxEvent::EnrollDone { session: P1, enrollment_id: id });
    let mut f = rejected(reject::INVALID).to_vec();
    f.extend(admin_final(AdminOut::Failed(failed::INVALID_PHONE)));
    expect(&out, &delete_ok(), &end(f));
}

/// Revision 23: phone events from a session other than the bound one are
/// ignored, even with the right enrollment ID (such a session can only reach
/// the transaction as a competing session, which ends it).
#[test]
fn t12_unbound_session_ignored() {
    let mut h = H::new();
    let (id, _) = h.pending();
    for e in [
        TxEvent::EnrollDone { session: P2, enrollment_id: id },
        TxEvent::EnrollConfirmed { session: P2 },
        TxEvent::PhoneOther { session: P2 },
        TxEvent::SessionLost { session: P2 },
    ] {
        expect(&h.ev(1, e), &[], &[]);
        assert_eq!(h.state(), TxState::Pending);
    }
}

/// A session lost in PENDING stays lost: a later phone event from it,
/// even ENROLL_DONE with the right ID, changes nothing; the
/// pending deadline ends the transaction.
#[test]
fn t12_events_after_loss_ignored() {
    let mut h = H::new();
    let (id, _) = h.pending();
    let at = h.now;
    h.ev(1, TxEvent::SessionLost { session: P1 });
    for e in [
        TxEvent::EnrollDone { session: P1, enrollment_id: id },
        TxEvent::EnrollConfirmed { session: P1 },
        TxEvent::PhoneOther { session: P1 },
    ] {
        expect(&h.ev(1, e), &[], &[]);
        assert_eq!(h.state(), TxState::Pending);
    }
    let out = without_dead_closes(h.ev(at + PENDING - h.now, TxEvent::Tick), false, true);
    expect(&out, &delete_ok(), &end(admin_final(AdminOut::Failed(failed::EXPIRED)).to_vec()));
}

/// CANCEL and admin EOF in OPEN, OFFERED, and PENDING.
#[test]
fn t12_cancel_and_admin_eof() {
    for (stage, eof) in [(0, false), (1, false), (2, false), (0, true), (1, true), (2, true)] {
        let mut h = H::new();
        match stage {
            1 => {
                h.offered();
            }
            2 => {
                h.pending();
            }
            _ => {}
        }
        let out = without_dead_closes(h.ev(1, if eof { TxEvent::AdminEof } else { TxEvent::Cancel }), eof, false);
        let mut frames = Vec::new();
        if stage > 0 {
            frames.extend(rejected(reject::CANCELLED_OR_COMPETING));
        }
        if !eof {
            frames.extend(admin_final(AdminOut::Done(done::CANCELLED)));
        }
        let storage: &[Out] = if stage == 2 { &delete_ok() } else { &[] };
        expect(&out, storage, &end(frames));
        assert_eq!(h.state(), TxState::Ended, "stage {stage} eof {eof}");
    }
}

// ---------- storage failures ----------

/// Step 6: the pending write fails before the rename, or its directory fsync
/// fails; either ends the transaction (not retried), and End deletes
/// (revision 22: whenever the pending write was attempted).
#[test]
fn t12_pending_write_fails() {
    for (fail, storage) in [
        (0usize, vec![Out::Write(RecordState::Pending), Out::Unlink, Out::Fsync(true)]),
        (1, vec![Out::Write(RecordState::Pending), Out::Fsync(false), Out::Unlink, Out::Fsync(true)]),
    ] {
        let mut h = H::new();
        h.io.fail_ops.insert(fail);
        h.offered();
        h.ev(1, TxEvent::EnrollConfirmed { session: P1 });
        let out = h.right_code(1);
        let mut f = rejected(reject::STORAGE).to_vec();
        f.extend(admin_final(AdminOut::Failed(failed::STORAGE)));
        expect(&out, &storage, &end(f));
        assert!(accept(&out).is_none(), "ENROLL_ACCEPT sent although the record is not durable");
        assert!(!h.io.disk.visible().contains_key(ACCOUNT), "fail {fail}");
    }
}

/// Activation: failure before the rename ends it (the file is still pending,
/// End deletes it); a directory fsync failure retried once and then passing
/// gives DONE(1); failing twice still commits, with DONE(7).
#[test]
fn t12_activation_failures() {
    // Storage ops: 0 pending write, 1 fsync, 2 activation write, 3 fsync, 4 retry fsync.
    let mut h = H::new();
    h.io.fail_ops.insert(2);
    let (id, _) = h.pending();
    let out = h.ev(1, TxEvent::EnrollDone { session: P1, enrollment_id: id });
    let mut f = rejected(reject::STORAGE).to_vec();
    f.extend(admin_final(AdminOut::Failed(failed::STORAGE)));
    expect(&out, &[Out::Write(RecordState::Active), Out::Unlink, Out::Fsync(true)], &end(f));
    assert_eq!(h.state(), TxState::Ended);

    let mut h = H::new();
    h.io.fail_ops.insert(3);
    let (id, _) = h.pending();
    let out = h.ev(1, TxEvent::EnrollDone { session: P1, enrollment_id: id });
    expect(
        &out,
        &[Out::Write(RecordState::Active), Out::Fsync(false), Out::Fsync(true)],
        &[phone(EnrollOut::Active { enrollment_id: id }), Out::PhoneClose(P1), Out::Admin(AdminOut::Done(done::ACTIVATED)), Out::AdminClose],
    );

    let mut h = H::new();
    h.io.fail_ops.extend([3, 4]);
    let (id, _) = h.pending();
    let out = h.ev(1, TxEvent::EnrollDone { session: P1, enrollment_id: id });
    expect(
        &out,
        &[Out::Write(RecordState::Active), Out::Fsync(false), Out::Fsync(false)],
        &[phone(EnrollOut::Active { enrollment_id: id }), Out::PhoneClose(P1), Out::Admin(AdminOut::Done(done::ACTIVATED_UNCONFIRMED)), Out::AdminClose],
    );
    assert_eq!(h.state(), TxState::Active, "the rename is the commit point");
    // Under the §7.4 assumptions a crash now leaves the record pending (deleted
    // at startup) or active.
    let loads: HashSet<usize> = loads_after_crash(&h.io.disk).into_iter().collect();
    assert_eq!(loads, HashSet::from([0, 1]));
}

/// Crash cuts between every storage operation of a successful enrollment,
/// judged at startup: never more than one active record, and once DONE(1) has
/// been sent the record always loads.
#[test]
fn t12_enrollment_crash_cuts() {
    for cut in 0..=4usize {
        let mut h = H::new();
        h.io.snapshot_at = Some(cut);
        let (id, _) = h.pending();
        h.ev(1, TxEvent::EnrollDone { session: P1, enrollment_id: id });
        let disk = h.io.snapshot.clone().unwrap_or_else(|| h.io.disk.clone());
        let loads = loads_after_crash(&disk);
        assert!(loads.iter().all(|&n| n <= 1), "cut {cut}");
        if cut == 4 {
            assert!(loads.iter().all(|&n| n == 1), "after DONE(1) the record must load");
        }
    }
}

/// End's delete failing still ends the transaction, with FAILED(7).
#[test]
fn t12_end_delete_fails() {
    for fail in [2usize, 3] {
        let mut h = H::new();
        h.io.fail_ops.insert(fail);
        h.pending();
        let out = h.ev(1, TxEvent::Cancel);
        // The unlink is attempted first; after a failed unlink an fsync is
        // allowed but not required. The final frame is FAILED(7), not DONE(6).
        let storage: Vec<Out> = out.iter().filter(|o| o.storage()).cloned().collect();
        let ok = match fail {
            2 => storage == [Out::Unlink] || storage == [Out::Unlink, Out::Fsync(true)],
            _ => storage == [Out::Unlink, Out::Fsync(false)],
        };
        assert!(ok, "fail {fail}: {out:?}");
        let frames: Vec<Out> = out.iter().filter(|o| !o.storage()).cloned().collect();
        let mut f = rejected(reject::CANCELLED_OR_COMPETING).to_vec();
        f.extend(admin_final(AdminOut::Failed(failed::STORAGE)));
        expect(&frames, &[], &end(f));
        assert!(out.iter().rposition(|o| o.storage()) < out.iter().position(|o| matches!(o, Out::Admin(AdminOut::Failed(_)))));
        assert_eq!(h.state(), TxState::Ended);
    }
}

/// A leftover pending record is deleted before the next ENROLL_START goes on.
#[test]
fn t12_leftover_pending() {
    for (fail, want) in [(None, None), (Some(0usize), Some(failed::STORAGE)), (Some(1), Some(failed::STORAGE))] {
        let mut io = Rec::default();
        if let Some(f) = fail {
            io.fail_ops.insert(f);
        }
        assert_eq!(clear_leftover_pending(ACCOUNT, &mut io).expect("clear"), want, "fail {fail:?}");
        assert_eq!(io.log[0], Out::Unlink);
    }
}

// ---------- ACTIVE, errors, competing sessions, retirement ----------

/// ACTIVE is final: failed ENROLL_ACTIVE or DONE sends, CANCEL, EOF, admin or
/// phone events, timers, and a late session change nothing (the handle stays).
#[test]
fn t12_active_is_final() {
    for (phone_fails, admin_fails) in [(true, false), (false, true)] {
        let mut h = H::new();
        let (id, _) = h.pending();
        h.io.phone_fails = phone_fails;
        h.io.admin_fails = admin_fails;
        let out = h.ev(1, TxEvent::EnrollDone { session: P1, enrollment_id: id });
        assert!(out.contains(&Out::Admin(AdminOut::Done(done::ACTIVATED))), "{out:?}");
        assert!(!out.contains(&Out::RemoveHandle), "a committed enrollment keeps its handle: {out:?}");
        assert_eq!(h.state(), TxState::Active);
        for e in [TxEvent::Cancel, TxEvent::AdminEof, TxEvent::AdminError, TxEvent::PhoneOther { session: P1 }, TxEvent::Tick] {
            expect(&h.ev(1, e), &[], &[]);
            assert_eq!(h.state(), TxState::Active);
        }
        expect(&h.ev(PENDING, TxEvent::Tick), &[], &[]);
        let cb = h.cb;
        let late = h.ev(1, TxEvent::SessionReady { session: P2, channel_binding: cb, offer: OfferCheck::Valid(offer()) });
        expect(&late, &[], &[Out::PhoneClose(P2)]);
    }
}

#[test]
fn t12_phone_errors() {
    type Setup = fn(&mut H) -> TxEvent;
    let cases: Vec<(&str, u8, Setup)> = vec![
        ("second_offer", 1, |_| TxEvent::PhoneOther { session: P1 }),
        ("duplicate_confirmed", 1, |h| {
            h.ev(1, TxEvent::EnrollConfirmed { session: P1 });
            TxEvent::EnrollConfirmed { session: P1 }
        }),
        ("done_before_pending", 1, |_| TxEvent::EnrollDone { session: P1, enrollment_id: [7; 16] }),
        ("non_enrollment_in_pending", 2, |_| TxEvent::PhoneOther { session: P1 }),
        ("confirmed_in_pending", 2, |_| TxEvent::EnrollConfirmed { session: P1 }),
    ];
    for (name, stage, setup) in cases {
        let mut h = H::new();
        if stage == 1 {
            h.offered();
        } else {
            h.pending();
        }
        let e = setup(&mut h);
        let out = h.ev(1, e);
        let storage: &[Out] = if stage == 2 { &delete_ok() } else { &[] };
        let mut f = rejected(reject::INVALID).to_vec();
        f.extend(admin_final(AdminOut::Failed(failed::INVALID_PHONE)));
        expect(&out, storage, &end(f));
        assert_eq!(h.state(), TxState::Ended, "{name}");
    }
}

/// Admin errors give FAILED(8) (never FAILED(5)); the phone gets REJECT(2).
/// ENROLL_CODE before CODE_NEEDED or a second one is an admin error.
#[test]
fn t12_admin_errors() {
    for stage in 0..3 {
        let mut h = H::new();
        if stage == 1 {
            h.offered();
        } else if stage == 2 {
            h.pending();
        }
        let out = h.ev(1, TxEvent::AdminError);
        let mut frames = admin_final(AdminOut::Failed(failed::INVALID_ADMIN)).to_vec();
        if stage > 0 {
            frames.extend(rejected(reject::CANCELLED_OR_COMPETING));
        }
        let storage: &[Out] = if stage == 2 { &delete_ok() } else { &[] };
        expect(&out, storage, &end(frames));
    }
    let mut h = H::new();
    let code = h.code.clone();
    expect(&h.ev(1, TxEvent::Code { code }), &[], &end(admin_final(AdminOut::Failed(failed::INVALID_ADMIN)).to_vec()));
    let mut h = H::new();
    h.offered();
    let wrong = h.wrong_code();
    h.right_code(1);
    let out = h.ev(1, TxEvent::Code { code: wrong });
    let mut f = rejected(reject::CANCELLED_OR_COMPETING).to_vec();
    f.extend(admin_final(AdminOut::Failed(failed::INVALID_ADMIN)));
    expect(&out, &[], &end(f));
}

/// A second ready session for the invitation: the QR code leaked (FAILED(10)).
#[test]
fn t12_competing_session() {
    for stage in [1, 2] {
        let mut h = H::new();
        if stage == 1 {
            h.offered();
        } else {
            h.pending();
        }
        let cb = h.cb;
        let out = h.ev(1, TxEvent::SessionReady { session: P2, channel_binding: cb, offer: OfferCheck::Valid(offer()) });
        let storage: &[Out] = if stage == 2 { &delete_ok() } else { &[] };
        let mut f = vec![Out::PhoneClose(P2)];
        f.extend(rejected(reject::CANCELLED_OR_COMPETING));
        f.extend(admin_final(AdminOut::Failed(failed::COMPETING_SESSION)));
        expect(&out, storage, &end(f));
    }
}

/// Retirement: after the transaction ends, later events change nothing; a
/// late session for the consumed invitation is closed without a reply.
#[test]
fn t12_retirement() {
    let mut h = H::new();
    h.offered();
    h.ev(1, TxEvent::Cancel);
    let cb = h.cb;
    let later = [
        TxEvent::EnrollConfirmed { session: P1 },
        TxEvent::Code { code: h.code.clone() },
        TxEvent::EnrollDone { session: P1, enrollment_id: [1; 16] },
        TxEvent::AdminError,
        TxEvent::Cancel,
        TxEvent::Tick,
    ];
    for e in later {
        expect(&h.ev(1, e), &[], &[]);
    }
    expect(&h.ev(INVITE, TxEvent::Tick), &[], &[]);
    let out = h.ev(1, TxEvent::SessionReady { session: P2, channel_binding: cb, offer: OfferCheck::Valid(offer()) });
    expect(&out, &[], &[Out::PhoneClose(P2)]);
}

// ---------- revocation (§8) ----------

fn active(account: &str) -> Record {
    let mut r = record(RecordState::Active, [0xE1; 16], [0x22; 32]);
    r.account = account.into();
    r
}

/// Two accounts on disk: alice and bob. Revoking one never touches the other.
fn io_with_two() -> Rec {
    let mut io = Rec::default();
    io.disk.durable.insert("alice".into(), active("alice"));
    io.disk.durable.insert("bob".into(), active("bob"));
    io
}

#[test]
fn t12_revoke_simple_answers() {
    let mut io = Rec::default();
    let mut p = RevokeProgress::default();
    assert_eq!(revoke(ACCOUNT, None, None, false, &mut p, &mut io).expect("revoke"), AdminOut::Done(done::NO_ENROLLMENT));
    assert!(io.log.is_empty(), "{:?}", io.log);
    // An open transaction gives FAILED(6), even with nothing to revoke.
    for (mem, disk) in [(false, false), (true, true)] {
        let mut io = io_with_two();
        let rec = active(ACCOUNT);
        let got = revoke(ACCOUNT, mem.then_some(&rec), disk.then_some(&rec), true, &mut p, &mut io).expect("revoke");
        assert_eq!(got, AdminOut::Failed(failed::BUSY), "mem {mem} disk {disk}");
        assert!(io.log.is_empty(), "{:?}", io.log);
    }
}

/// The full order: revoking in memory first (handshakes refused before any
/// deletion), rewrite as revoked + fsync, delete + fsync, remove the handle,
/// then DONE(2). Works from memory only, from the file only, or both; the other
/// account is untouched; nothing is ever written as active.
#[test]
fn t12_revoke_order() {
    for (mem, disk) in [(true, true), (false, true), (true, false)] {
        let mut io = io_with_two();
        if !disk {
            io.disk.durable.remove("bob");
        }
        let mut p = RevokeProgress::default();
        let rec = active("bob");
        let got = revoke("bob", mem.then_some(&rec), disk.then_some(&rec), false, &mut p, &mut io).expect("revoke");
        assert_eq!(got, AdminOut::Done(done::REVOKED), "mem {mem} disk {disk}");
        assert_eq!(
            io.log,
            vec![Out::MarkRevoking, Out::Write(RecordState::Revoked), Out::Fsync(true), Out::Unlink, Out::Fsync(true), Out::RemoveHandle],
            "mem {mem} disk {disk}"
        );
        assert!(!io.disk.durable.contains_key("bob"));
        assert_eq!(io.disk.durable.get("alice"), Some(&active("alice")), "the other account was touched");
        assert_eq!(p, RevokeProgress { revoking: true, rewritten: true, deleted: true });
    }
}

/// A failure at each sub-operation gives FAILED(7) and leaves the enrollment
/// revoking; a retry resumes at the first step whose fsync has not succeeded,
/// even when the file is already gone (then it is not DONE(4)).
#[test]
fn t12_revoke_failure_and_resume() {
    let full = [Out::Write(RecordState::Revoked), Out::Fsync(true), Out::Unlink, Out::Fsync(true)];
    for fail in 0..4usize {
        let mut io = io_with_two();
        io.fail_ops.insert(fail);
        let mut p = RevokeProgress::default();
        let rec = active(ACCOUNT);
        let got = revoke(ACCOUNT, Some(&rec), Some(&rec), false, &mut p, &mut io).expect("revoke");
        assert_eq!(got, AdminOut::Failed(failed::STORAGE), "fail {fail}");
        assert!(p.revoking && !io.log.contains(&Out::RemoveHandle), "fail {fail}: {:?}", io.log);
        assert_eq!(p.rewritten, fail >= 2, "fail {fail}");
        assert!(!p.deleted);
        // The retry sees whatever file is visible now (none after fail 3).
        let on_disk = io.disk.visible().get(ACCOUNT).cloned();
        let start = io.log.len();
        let got = revoke(ACCOUNT, Some(&rec), on_disk.as_ref(), false, &mut p, &mut io).expect("retry");
        assert_eq!(got, AdminOut::Done(done::REVOKED), "fail {fail}");
        let retry: Vec<Out> = io.log[start..].iter().filter(|o| o.storage()).cloned().collect();
        let want = if fail < 2 { full.to_vec() } else { full[2..].to_vec() };
        assert_eq!(retry, want, "fail {fail}: retry must resume at the first unsynced step");
        assert!(!io.disk.durable.contains_key(ACCOUNT), "fail {fail}");
        assert!(!io.log.contains(&Out::Write(RecordState::Active)));
    }
}

/// Crash cuts between every storage operation of a revocation (and after the
/// last): once step 1's fsync has succeeded no outcome loads the record as
/// active; before it, loading the old active record is the documented outcome.
/// DONE(2) is returned only after the last fsync.
#[test]
fn t12_revoke_crash_cuts() {
    for cut in 0..=4usize {
        let mut io = Rec::default();
        io.disk.durable.insert(ACCOUNT.into(), active(ACCOUNT));
        io.snapshot_at = Some(cut);
        let mut p = RevokeProgress::default();
        let rec = active(ACCOUNT);
        assert_eq!(revoke(ACCOUNT, Some(&rec), Some(&rec), false, &mut p, &mut io).expect("revoke"), AdminOut::Done(done::REVOKED));
        let disk = io.snapshot.clone().unwrap_or_else(|| io.disk.clone());
        let boundary_passed = cut >= 2; // step 1's fsync is operation 1
        for n in loads_after_crash(&disk) {
            if boundary_passed {
                assert_eq!(n, 0, "cut {cut}: a revoked record loaded as active");
            } else {
                assert!(n <= 1, "cut {cut}");
            }
        }
    }
    // And with failures instead of crashes: DONE(2) never before the boundary.
    for fail_from in 0..4usize {
        let mut io = Rec::default();
        io.disk.durable.insert(ACCOUNT.into(), active(ACCOUNT));
        io.fail_ops.extend(fail_from..10);
        let mut p = RevokeProgress::default();
        let rec = active(ACCOUNT);
        let got = revoke(ACCOUNT, Some(&rec), Some(&rec), false, &mut p, &mut io).expect("revoke");
        assert_ne!(got, AdminOut::Done(done::REVOKED), "DONE(2) after a failed step (fail from {fail_from})");
    }
}

// ---------- startup ----------

/// Revision 23: a UID 0 record is never loaded and is deleted like a pending one.
#[test]
fn t12_startup() {
    let mut pending = active("bob");
    pending.state = RecordState::Pending;
    let mut revoked = active("carol");
    revoked.state = RecordState::Revoked;
    let mut root = active("toor");
    root.uid = 0;
    let files = vec![
        StoredFile::Temp("alice.tmp.1".into()),
        StoredFile::Record(active("alice")),
        StoredFile::Record(pending),
        StoredFile::Record(revoked),
        StoredFile::Record(root),
    ];
    let s = startup(&files).expect("startup");
    assert_eq!(s.load, vec![active("alice")]);
    assert_eq!(s.uid_zero, vec!["toor".to_string()]);
    let mut delete = s.delete.clone();
    delete.sort();
    assert_eq!(delete, vec!["bob".to_string(), "carol".into(), "toor".into()]);
    assert_eq!(s.remove_temps, vec!["alice.tmp.1".to_string()]);
}
