//! The router (docs/protocol_v2.md §4.1, §4.2 rows 1-4 and `E`), without I/O.
//!
//! Checked by `tests/router.rs` (§15 T7, T8).
//!
//! The router owns an attempt from its complete `BEGIN` until it either
//! answers it (rows 1-4, a lookup error, a full lookup queue or actor ingress,
//! or `E`) or hands it to the account's actor. Only the current owner writes
//! to the attempt's IPC connection (§4.1). Like the actor, each `step` takes
//! the current `CLOCK_BOOTTIME` time in milliseconds and one event, and
//! checks `E` against that time before anything else.

use crate::request_actor::{status, AttemptId};
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
pub struct RouterConfig {
    /// The one enabled service (v2: `sudo`, row 4).
    pub enabled_service: String,
}

impl Default for RouterConfig {
    fn default() -> Self {
        RouterConfig { enabled_service: "sudo".to_string() }
    }
}

/// An NSS account lookup's result (rows 1-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lookup {
    Found { uid: u32 },
    NotFound,
    /// NSS failed; any error while evaluating the rows is `NOT_DISPATCHED(5)`.
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouterEvent {
    /// A complete, valid `BEGIN` (§3.3). `e_deadline_ms` is when `E` expires,
    /// set by the IPC task when the `BEGIN` became complete, so a `BEGIN` that
    /// waited in a queue gets no extra time.
    Begin { attempt: AttemptId, user: String, service: String, ruser: String, e_deadline_ms: u64 },
    /// The lookup submitted for `attempt` returned (possibly after `E`).
    LookupDone { attempt: AttemptId, result: Lookup },
    /// The shim's connection ended (EOF or a bad frame) while the router
    /// still owned the attempt; ignored for attempts it no longer owns.
    ShimClosed { attempt: AttemptId },
    /// A timer fired; the router re-checks `E` for every attempt it owns.
    Tick,
}

/// What handing an attempt to an actor did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Forward {
    /// Queued on the actor's ingress; the actor now owns the attempt.
    Accepted,
    /// No actor handle for the account (row 5 via the registry, §4.1).
    NoActor,
    /// The actor's ingress is full (§2 actor ingress).
    Full,
}

/// The router's only effects. Implementations never block.
pub trait RouterIo {
    /// Queues an NSS lookup for `account`; false if the lookup queue is full.
    fn submit_lookup(&mut self, attempt: AttemptId, account: &str) -> bool;
    /// Hands the attempt to `account`'s actor as its `Event::Begin`.
    fn forward(&mut self, account: &str, attempt: AttemptId, uid: u32, service: &str, e_deadline_ms: u64) -> Forward;
    /// Writes `RESULT` in full; false if the write failed (the router then
    /// still closes the connection).
    fn ipc_result(&mut self, attempt: AttemptId, status: u8, reason: u8) -> bool;
    fn ipc_close(&mut self, attempt: AttemptId);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouterError {
    NotImplemented,
}

/// An attempt the router owns: its `BEGIN` fields and `E`.
struct Owned {
    user: String,
    service: String,
    ruser: String,
    e_deadline_ms: u64,
}

pub struct Router {
    config: RouterConfig,
    owned: BTreeMap<AttemptId, Owned>,
}

/// §4.2 row answers the router gives.
const NO_ENROLLMENT_ACCOUNT_UNKNOWN: u8 = 4;
const NO_ENROLLMENT_ROOT: u8 = 5;
const NO_ENROLLMENT_REQUESTER: u8 = 2;
const NO_ENROLLMENT_SERVICE: u8 = 3;
const NO_ENROLLMENT_NONE: u8 = 1;
const NOT_DISPATCHED_EVALUATION: u8 = 5;

fn answer(io: &mut dyn RouterIo, attempt: AttemptId, st: u8, reason: u8) {
    // A failed write still ends with the close (§4.2).
    let _ = io.ipc_result(attempt, st, reason);
    io.ipc_close(attempt);
}

impl Router {
    pub fn new(config: RouterConfig) -> Self {
        Router { config, owned: BTreeMap::new() }
    }

    pub fn config(&self) -> &RouterConfig {
        &self.config
    }

    pub fn step(&mut self, now_ms: u64, event: RouterEvent, io: &mut dyn RouterIo) -> Result<(), RouterError> {
        // `E` takes precedence over everything: every owned attempt whose `E`
        // has been reached ends as NOT_DISPATCHED(5) before the event is seen.
        let expired: Vec<AttemptId> =
            self.owned.iter().filter(|(_, o)| now_ms >= o.e_deadline_ms).map(|(a, _)| *a).collect();
        for attempt in expired {
            self.owned.remove(&attempt);
            answer(io, attempt, status::NOT_DISPATCHED, NOT_DISPATCHED_EVALUATION);
        }
        match event {
            RouterEvent::Begin { attempt, user, service, ruser, e_deadline_ms } => {
                if now_ms >= e_deadline_ms {
                    answer(io, attempt, status::NOT_DISPATCHED, NOT_DISPATCHED_EVALUATION);
                    return Ok(());
                }
                if !io.submit_lookup(attempt, &user) {
                    answer(io, attempt, status::NOT_DISPATCHED, NOT_DISPATCHED_EVALUATION);
                    return Ok(());
                }
                self.owned.insert(attempt, Owned { user, service, ruser, e_deadline_ms });
            }
            RouterEvent::LookupDone { attempt, result } => {
                // Late or repeated results for an attempt no longer owned are discarded.
                let Some(o) = self.owned.remove(&attempt) else {
                    return Ok(());
                };
                self.evaluate(attempt, o, result, io);
            }
            RouterEvent::ShimClosed { attempt } => {
                if self.owned.remove(&attempt).is_some() {
                    io.ipc_close(attempt);
                }
            }
            RouterEvent::Tick => {}
        }
        Ok(())
    }

    /// Rows 1-4 once the lookup returned, then the hand-off to the actor.
    fn evaluate(&self, attempt: AttemptId, o: Owned, result: Lookup, io: &mut dyn RouterIo) {
        let uid = match result {
            Lookup::Error => return answer(io, attempt, status::NOT_DISPATCHED, NOT_DISPATCHED_EVALUATION),
            Lookup::NotFound => return answer(io, attempt, status::NO_ENROLLMENT, NO_ENROLLMENT_ACCOUNT_UNKNOWN),
            Lookup::Found { uid: 0 } => return answer(io, attempt, status::NO_ENROLLMENT, NO_ENROLLMENT_ROOT),
            Lookup::Found { uid } => uid,
        };
        // Row 3: byte for byte, no case folding or normalization (ADR 0009).
        if o.ruser.is_empty() || o.ruser.as_bytes() != o.user.as_bytes() {
            return answer(io, attempt, status::NO_ENROLLMENT, NO_ENROLLMENT_REQUESTER);
        }
        if o.service != self.config.enabled_service {
            return answer(io, attempt, status::NO_ENROLLMENT, NO_ENROLLMENT_SERVICE);
        }
        match io.forward(&o.user, attempt, uid, &o.service, o.e_deadline_ms) {
            Forward::Accepted => {}
            Forward::NoActor => answer(io, attempt, status::NO_ENROLLMENT, NO_ENROLLMENT_NONE),
            Forward::Full => answer(io, attempt, status::NOT_DISPATCHED, NOT_DISPATCHED_EVALUATION),
        }
    }

    /// The earliest `E` among attempts the router still owns.
    pub fn next_deadline_ms(&self) -> Result<Option<u64>, RouterError> {
        Ok(self.owned.values().map(|o| o.e_deadline_ms).min())
    }

    /// How many attempts the router still owns.
    pub fn owned(&self) -> Result<usize, RouterError> {
        Ok(self.owned.len())
    }
}
