//! Host enrollment (docs/protocol_v2.md §7.3-§7.4), revocation (§8), and
//! startup loading (§7.4 "Restart"), without I/O.
//! Tested by `tests/enrollment.rs` and `tests/admin_frames.rs` (§15 T12).
//!
//! [`Transaction`] is one enrollment transaction, owned by the account's actor
//! and driven one event at a time (§7.4). Storage is reached through
//! [`EnrollIo`] as the §7.4 durable sub-operations, so tests can fail each one
//! and simulate a host crash between any two. `PING`/`PONG` never reach the
//! transaction (the session task answers them, §7.4). Admin frames arrive
//! already decoded and checked for their position in the admin sequence
//! (§7.2); anything else is `TxEvent::AdminError`.

use std::fmt;

use zeroize::Zeroize;

pub type SessionId = u64;

/// §7.2 `FAILED` codes used here.
pub mod failed {
    pub const EXPIRED: u8 = 3;
    pub const CODE_MISMATCH: u8 = 4;
    pub const INVALID_PHONE: u8 = 5;
    pub const BUSY: u8 = 6;
    pub const STORAGE: u8 = 7;
    pub const INVALID_ADMIN: u8 = 8;
    pub const PHONE_DISCONNECTED: u8 = 9;
    pub const COMPETING_SESSION: u8 = 10;
}

/// §7.2 `DONE` outcomes used here.
pub mod done {
    pub const ACTIVATED: u8 = 1;
    pub const REVOKED: u8 = 2;
    pub const NO_ENROLLMENT: u8 = 4;
    pub const CANCELLED: u8 = 6;
    pub const ACTIVATED_UNCONFIRMED: u8 = 7;
}

/// §6.2 `ENROLL_REJECT` reasons.
pub mod reject {
    pub const EXPIRED: u8 = 1;
    pub const CANCELLED_OR_COMPETING: u8 = 2;
    pub const INVALID: u8 = 3;
    pub const CODE_MISMATCH: u8 = 4;
    pub const STORAGE: u8 = 5;
}

/// Times in milliseconds (§2).
#[derive(Debug, Clone)]
pub struct TxConfig {
    /// Invitation lifetime, from `ENROLL_START`.
    pub invitation_ms: u64,
    /// Pending lifetime, from `ENROLL_ACCEPT`.
    pub pending_ms: u64,
}

impl Default for TxConfig {
    fn default() -> Self {
        TxConfig { invitation_ms: 120_000, pending_ms: 60_000 }
    }
}

/// A valid `ENROLL_OFFER` (its §6.3 `approval_pub` and `pop_sig` checks passed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    pub phone_static: [u8; 32],
    pub approval_pub: Vec<u8>,
    pub device_label: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OfferCheck {
    Valid(Offer),
    /// Failed a §6.3 check (bad key, bad proof of possession).
    Invalid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxEvent {
    /// A `mode = 2` session for this invitation became ready; its first
    /// transport message was this `ENROLL_OFFER` (§5.2).
    SessionReady { session: SessionId, channel_binding: [u8; 32], offer: OfferCheck },
    EnrollConfirmed { session: SessionId },
    EnrollDone { session: SessionId, enrollment_id: [u8; 16] },
    /// Any other phone message: a second `ENROLL_OFFER`, a non-enrollment
    /// message, and so on.
    PhoneOther { session: SessionId },
    SessionLost { session: SessionId },
    /// `ENROLL_CODE` in its allowed position (after `CODE_NEEDED`, once).
    Code { code: String },
    Cancel,
    /// ctl's connection ended.
    AdminEof,
    /// An admin frame that is malformed, of an unknown or wrong-direction
    /// type, or in the wrong position (§7.2).
    AdminError,
    Tick,
}

/// Messages to the phone (§6.2).
#[derive(Clone, PartialEq, Eq)]
pub enum EnrollOut {
    Accept { enrollment_id: [u8; 16], psk: [u8; 32], account: String, host_label: String },
    Reject(u8),
    Active { enrollment_id: [u8; 16] },
}

impl fmt::Debug for EnrollOut {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EnrollOut::Accept { enrollment_id, account, host_label, .. } => f
                .debug_struct("Accept")
                .field("enrollment_id", enrollment_id)
                .field("psk", &"<redacted>")
                .field("account", account)
                .field("host_label", host_label)
                .finish(),
            EnrollOut::Reject(r) => f.debug_tuple("Reject").field(r).finish(),
            EnrollOut::Active { enrollment_id } => f.debug_struct("Active").field("enrollment_id", enrollment_id).finish(),
        }
    }
}

impl Drop for EnrollOut {
    fn drop(&mut self) {
        if let EnrollOut::Accept { psk, .. } = self {
            psk.zeroize();
        }
    }
}

/// Frames to ctl (§7.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminOut {
    CodeNeeded { device_label: String },
    Done(u8),
    Failed(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordState {
    Pending,
    Active,
    Revoked,
}

/// One enrollment file (§7.3 step 6).
#[derive(Clone, PartialEq, Eq)]
pub struct Record {
    pub account: String,
    pub uid: u32,
    pub enrollment_id: [u8; 16],
    pub phone_static: [u8; 32],
    pub approval_pub: Vec<u8>,
    pub psk: [u8; 32],
    pub device_label: String,
    pub created_unix: u64,
    pub state: RecordState,
}

impl fmt::Debug for Record {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Record")
            .field("account", &self.account)
            .field("uid", &self.uid)
            .field("enrollment_id", &self.enrollment_id)
            .field("phone_static", &self.phone_static)
            .field("approval_pub_len", &self.approval_pub.len())
            .field("psk", &"<redacted>")
            .field("device_label", &self.device_label)
            .field("created_unix", &self.created_unix)
            .field("state", &self.state)
            .finish()
    }
}

impl Drop for Record {
    fn drop(&mut self) {
        self.psk.zeroize();
    }
}

/// The transaction's and revocation's effects. Storage calls are the §7.4
/// durable sub-operations; each returns false on failure.
pub trait EnrollIo {
    fn phone_send(&mut self, session: SessionId, msg: EnrollOut) -> bool;
    fn phone_close(&mut self, session: SessionId);
    fn admin_send(&mut self, msg: AdminOut) -> bool;
    fn admin_close(&mut self);
    /// Temporary file, write, `fsync`, rename over the account's file. False
    /// if any of these fails (the old file stays in force: "before the rename").
    fn write_and_rename(&mut self, record: &Record) -> bool;
    /// Unlink the account's file (a missing file counts as unlinked).
    fn unlink(&mut self, account: &str) -> bool;
    /// `fsync` of `/var/lib/pocket-pam/`.
    fn fsync_dir(&mut self) -> bool;
    /// CSPRNG (the `enrollment_id`, then the `psk`).
    fn random(&mut self, out: &mut [u8]);
    /// Revocation only: mark the enrollment revoking in memory, refuse its
    /// `mode = 1` handshakes, fail its current request, close its session (§8).
    fn mark_revoking(&mut self, account: &str);
    /// Remove the account's actor handle: at revocation (§8 step 3), and when a
    /// transaction ends without committing (§7.4 End; a new enrollment has no
    /// active record, so End always removes it).
    fn remove_handle(&mut self, account: &str);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxState {
    Open,
    Offered,
    Pending,
    /// Committed: the activation rename succeeded.
    Active,
    /// Ended without committing (retired).
    Ended,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrollError {
    /// The §7.3 code could not be derived (not reachable for a 32-byte binding).
    Internal,
}

/// The session the transaction is bound to (§7.4 "Session binding").
#[derive(Debug, Clone, Copy)]
struct Bound {
    session: SessionId,
    channel_binding: [u8; 32],
    /// Lost in `PENDING` (no change there): nothing can be sent to it.
    lost: bool,
}

/// One enrollment transaction (§7.4), created on a successful `ENROLL_START`.
pub struct Transaction {
    config: TxConfig,
    account: String,
    uid: u32,
    host_label: String,
    created_unix: u64,
    state: TxState,
    invitation_deadline_ms: u64,
    pending_deadline_ms: u64,
    bound: Option<Bound>,
    offer: Option<Offer>,
    confirmed: bool,
    code_ok: bool,
    /// The pending record's ID, once step 6 has run.
    enrollment_id: [u8; 16],
    psk: [u8; 32],
    /// Step 6 attempted the pending write, so End must delete (revision 22).
    pending_write_attempted: bool,
    admin_connected: bool,
}

impl Drop for Transaction {
    fn drop(&mut self) {
        self.psk.zeroize();
    }
}

impl Transaction {
    /// `now_ms` starts the invitation deadline; `created_unix` goes into the record.
    pub fn new(
        config: TxConfig,
        now_ms: u64,
        account: &str,
        uid: u32,
        host_label: &str,
        created_unix: u64,
    ) -> Result<Self, EnrollError> {
        let invitation_deadline_ms = now_ms.saturating_add(config.invitation_ms);
        Ok(Transaction {
            config,
            account: account.to_string(),
            uid,
            host_label: host_label.to_string(),
            created_unix,
            state: TxState::Open,
            invitation_deadline_ms,
            pending_deadline_ms: u64::MAX,
            bound: None,
            offer: None,
            confirmed: false,
            code_ok: false,
            enrollment_id: [0; 16],
            psk: [0; 32],
            pending_write_attempted: false,
            admin_connected: true,
        })
    }

    pub fn step(&mut self, now_ms: u64, event: TxEvent, io: &mut dyn EnrollIo) -> Result<(), EnrollError> {
        if matches!(self.state, TxState::Active | TxState::Ended) {
            // Retired: a late session for the consumed invitation is closed
            // without a reply; everything else is discarded.
            if let TxEvent::SessionReady { session, .. } = event {
                io.phone_close(session);
            }
            return Ok(());
        }
        // Deadlines first: the invitation deadline in OPEN and OFFERED, the
        // pending deadline in PENDING.
        let deadline = match self.state {
            TxState::Pending => self.pending_deadline_ms,
            _ => self.invitation_deadline_ms,
        };
        if now_ms >= deadline {
            self.end(io, Some(reject::EXPIRED), Some(AdminOut::Failed(failed::EXPIRED)));
            if let TxEvent::SessionReady { session, .. } = event {
                io.phone_close(session);
            }
            return Ok(());
        }
        match event {
            TxEvent::SessionReady { session, channel_binding, offer } => {
                if self.bound.is_some() {
                    // Two phones hold the invitation: the QR code leaked.
                    io.phone_close(session);
                    self.end(io, Some(reject::CANCELLED_OR_COMPETING), Some(AdminOut::Failed(failed::COMPETING_SESSION)));
                    return Ok(());
                }
                self.bound = Some(Bound { session, channel_binding, lost: false });
                match offer {
                    OfferCheck::Valid(offer) => {
                        io.admin_send(AdminOut::CodeNeeded { device_label: offer.device_label.clone() });
                        self.offer = Some(offer);
                        self.state = TxState::Offered;
                    }
                    OfferCheck::Invalid => self.phone_error(io),
                }
            }
            TxEvent::EnrollConfirmed { session } => {
                if !self.is_bound(session) {
                    return Ok(());
                }
                if self.state != TxState::Offered || self.confirmed {
                    self.phone_error(io);
                    return Ok(());
                }
                self.confirmed = true;
                if self.code_ok {
                    self.write_pending(now_ms, io);
                }
            }
            TxEvent::EnrollDone { session, enrollment_id } => {
                if !self.is_bound(session) {
                    return Ok(());
                }
                if self.state != TxState::Pending || enrollment_id != self.enrollment_id {
                    self.phone_error(io);
                    return Ok(());
                }
                self.activate(io);
            }
            TxEvent::PhoneOther { session } => {
                if self.is_bound(session) {
                    self.phone_error(io);
                }
            }
            TxEvent::SessionLost { session } => {
                if !self.is_bound(session) {
                    return Ok(());
                }
                if self.state == TxState::Pending {
                    // No change: the pending deadline ends it.
                    if let Some(b) = &mut self.bound {
                        b.lost = true;
                    }
                } else {
                    if let Some(b) = &mut self.bound {
                        b.lost = true;
                    }
                    self.end(io, None, Some(AdminOut::Failed(failed::PHONE_DISCONNECTED)));
                }
            }
            TxEvent::Code { code } => {
                // ENROLL_CODE only once, and only after CODE_NEEDED (§7.2).
                if self.state != TxState::Offered || self.code_ok {
                    self.admin_error(io);
                    return Ok(());
                }
                let binding = self.bound.map(|b| b.channel_binding).unwrap_or([0; 32]);
                let want = auth_core::wire_v2::sas_code(&binding).map_err(|_| EnrollError::Internal)?;
                if !same_code(want.as_bytes(), code.as_bytes()) {
                    self.end(io, Some(reject::CODE_MISMATCH), Some(AdminOut::Failed(failed::CODE_MISMATCH)));
                    return Ok(());
                }
                self.code_ok = true;
                if self.confirmed {
                    self.write_pending(now_ms, io);
                }
            }
            TxEvent::Cancel => {
                self.end(io, Some(reject::CANCELLED_OR_COMPETING), Some(AdminOut::Done(done::CANCELLED)));
            }
            TxEvent::AdminEof => {
                self.admin_connected = false;
                self.end(io, Some(reject::CANCELLED_OR_COMPETING), None);
            }
            TxEvent::AdminError => self.admin_error(io),
            TxEvent::Tick => {}
        }
        Ok(())
    }

    pub fn state(&self) -> Result<TxState, EnrollError> {
        Ok(self.state)
    }

    /// A phone event from the bound session, while it is not lost. Events
    /// from any other session, or from the bound one after its loss, are
    /// ignored (§7.4).
    fn is_bound(&self, session: SessionId) -> bool {
        self.bound.is_some_and(|b| b.session == session && !b.lost)
    }

    /// §7.4 phone errors: `ENROLL_REJECT(3)`, `FAILED(5)`.
    fn phone_error(&mut self, io: &mut dyn EnrollIo) {
        self.end(io, Some(reject::INVALID), Some(AdminOut::Failed(failed::INVALID_PHONE)));
    }

    /// §7.2 admin errors: `FAILED(8)`, and `ENROLL_REJECT(2)` to the phone.
    fn admin_error(&mut self, io: &mut dyn EnrollIo) {
        self.end(io, Some(reject::CANCELLED_OR_COMPETING), Some(AdminOut::Failed(failed::INVALID_ADMIN)));
    }

    fn record(&self, state: RecordState) -> Record {
        let offer = self.offer.clone().expect("step 6 runs only after a valid offer");
        Record {
            account: self.account.clone(),
            uid: self.uid,
            enrollment_id: self.enrollment_id,
            phone_static: offer.phone_static,
            approval_pub: offer.approval_pub,
            psk: self.psk,
            device_label: offer.device_label,
            created_unix: self.created_unix,
            state,
        }
    }

    /// §7.3 step 6: fresh ID and PSK, a durable pending record, then
    /// `ENROLL_ACCEPT`. Any failure, including the directory `fsync`, ends it.
    fn write_pending(&mut self, now: u64, io: &mut dyn EnrollIo) {
        io.random(&mut self.enrollment_id);
        io.random(&mut self.psk);
        let record = self.record(RecordState::Pending);
        self.pending_write_attempted = true;
        if !(io.write_and_rename(&record) && io.fsync_dir()) {
            self.end(io, Some(reject::STORAGE), Some(AdminOut::Failed(failed::STORAGE)));
            return;
        }
        let session = self.bound.map(|b| b.session).expect("bound in OFFERED");
        io.phone_send(
            session,
            EnrollOut::Accept {
                enrollment_id: self.enrollment_id,
                psk: self.psk,
                account: self.account.clone(),
                host_label: self.host_label.clone(),
            },
        );
        self.pending_deadline_ms = now.saturating_add(self.config.pending_ms);
        self.state = TxState::Pending;
    }

    /// §7.3 step 7: the activation rename is the commit point; its directory
    /// `fsync` is retried once, and failing twice gives `DONE(7)`.
    fn activate(&mut self, io: &mut dyn EnrollIo) {
        let record = self.record(RecordState::Active);
        if !io.write_and_rename(&record) {
            self.end(io, Some(reject::STORAGE), Some(AdminOut::Failed(failed::STORAGE)));
            return;
        }
        self.state = TxState::Active;
        let durable = io.fsync_dir() || io.fsync_dir();
        if let Some(b) = self.bound.filter(|b| !b.lost) {
            io.phone_send(b.session, EnrollOut::Active { enrollment_id: self.enrollment_id });
            io.phone_close(b.session);
        }
        if self.admin_connected {
            io.admin_send(AdminOut::Done(if durable { done::ACTIVATED } else { done::ACTIVATED_UNCONFIRMED }));
            io.admin_close();
        }
    }

    /// §7.4 End (never after the activation rename): tell the phone if a
    /// session exists, durably delete the pending record if its write was
    /// attempted, send the final admin frame (`FAILED(7)` if that delete
    /// failed), and remove the actor handle.
    fn end(&mut self, io: &mut dyn EnrollIo, phone_reject: Option<u8>, admin: Option<AdminOut>) {
        self.state = TxState::Ended;
        if let (Some(b), Some(reason)) = (self.bound.filter(|b| !b.lost), phone_reject) {
            io.phone_send(b.session, EnrollOut::Reject(reason));
            io.phone_close(b.session);
        }
        let mut admin = admin;
        if self.pending_write_attempted && !(io.unlink(&self.account) && io.fsync_dir()) {
            admin = admin.map(|_| AdminOut::Failed(failed::STORAGE));
        }
        if let (true, Some(frame)) = (self.admin_connected, admin) {
            io.admin_send(frame);
            io.admin_close();
        }
        io.remove_handle(&self.account);
    }
}

/// Compares the typed code with the §7.3 code without an early exit.
fn same_code(want: &[u8], got: &[u8]) -> bool {
    want.len() == got.len() && want.iter().zip(got).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
}

/// Where a revocation has got to (§8): each step counts once its directory
/// `fsync` has succeeded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RevokeProgress {
    pub revoking: bool,
    pub rewritten: bool,
    pub deleted: bool,
}

/// Admin `REVOKE` for `account` (§8). `in_memory` is the account's loaded
/// record, if any; `on_disk` the record read from its file, if the file exists
/// (the caller reads it); `transaction_open` whether an enrollment transaction
/// is open. Order: an open transaction gives `FAILED(6)`; a revocation already
/// in progress (`progress.revoking`) resumes; otherwise, with neither a record
/// in memory nor a file, `DONE(4)`. Returns the frame for ctl and updates
/// `progress`, so a retried `REVOKE` resumes at the first unsynced step. It
/// never writes a record as active.
pub fn revoke(
    account: &str,
    in_memory: Option<&Record>,
    on_disk: Option<&Record>,
    transaction_open: bool,
    progress: &mut RevokeProgress,
    io: &mut dyn EnrollIo,
) -> Result<AdminOut, EnrollError> {
    if transaction_open {
        return Ok(AdminOut::Failed(failed::BUSY));
    }
    if !progress.revoking && in_memory.is_none() && on_disk.is_none() {
        return Ok(AdminOut::Done(done::NO_ENROLLMENT));
    }
    if !progress.revoking {
        // Handshakes are refused and the request fails before any deletion.
        io.mark_revoking(account);
        progress.revoking = true;
    }
    if !progress.rewritten {
        // Step 1: durably rewrite the record as revoked (never as active).
        if let Some(record) = on_disk.or(in_memory) {
            let mut revoked = record.clone();
            revoked.state = RecordState::Revoked;
            if !(io.write_and_rename(&revoked) && io.fsync_dir()) {
                return Ok(AdminOut::Failed(failed::STORAGE));
            }
        }
        progress.rewritten = true;
    }
    if !progress.deleted {
        // Step 2: durably delete it (idempotent).
        if !(io.unlink(account) && io.fsync_dir()) {
            return Ok(AdminOut::Failed(failed::STORAGE));
        }
        progress.deleted = true;
    }
    io.remove_handle(account);
    Ok(AdminOut::Done(done::REVOKED))
}

/// Before step 2 of §7.3: retry the idempotent delete of a pending record
/// left by a transaction whose End delete failed. `None` to go on, or the
/// `FAILED` code to answer.
pub fn clear_leftover_pending(account: &str, io: &mut dyn EnrollIo) -> Result<Option<u8>, EnrollError> {
    if io.unlink(account) && io.fsync_dir() {
        Ok(None)
    } else {
        Ok(Some(failed::STORAGE))
    }
}

/// A file found in `/var/lib/pocket-pam/` at startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoredFile {
    /// A temporary file from an interrupted write.
    Temp(String),
    Record(Record),
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Startup {
    /// Records to load as active.
    pub load: Vec<Record>,
    /// Account files to delete durably (pending, revoked, or refused).
    pub delete: Vec<String>,
    /// Accounts whose stored record had UID 0 (subset of `delete`, logged per §7.4).
    pub uid_zero: Vec<String>,
    /// Temporary files to remove.
    pub remove_temps: Vec<String>,
}

/// §7.4 "Restart": load only records marked active; never load one for UID 0
/// but delete it like a pending record (revision 23; T8-05: defence in
/// depth); delete every pending and revoked record; remove temporaries. This
/// returns the plan; the daemon carries out each delete durably.
pub fn startup(files: &[StoredFile]) -> Result<Startup, EnrollError> {
    let mut plan = Startup::default();
    for file in files {
        match file {
            StoredFile::Temp(name) => plan.remove_temps.push(name.clone()),
            StoredFile::Record(r) if r.state == RecordState::Active && r.uid != 0 => plan.load.push(r.clone()),
            // Pending, revoked, or UID 0 (tampering or a bug; the caller logs UID 0).
            StoredFile::Record(r) => {
                if r.uid == 0 {
                    plan.uid_zero.push(r.account.clone());
                }
                plan.delete.push(r.account.clone());
            }
        }
    }
    Ok(plan)
}
