//! When to dial which endpoint (§9.2, §9.4): nothing while Bluetooth has its
//! first chance (revision 44), then LAN endpoints before tailnet peers, which
//! wait 3 s after the LAN may dial and while the LAN is busy; last good first, at most 4 dials in
//! progress, 5 s connect timeout, at most 30 dials in any 60 s, per-endpoint
//! backoff from 1 s doubling to 60 s, at most 32 endpoints, forgotten 10 min
//! after last seen, no duplicate dials, and at most 4 resolutions, only while
//! the daemon wants a session.

use std::collections::VecDeque;

use crate::endpoints::{route_ok, Endpoint, RouteTable};
use crate::tailnet::NO_INTERFACE;
use crate::HelperError;

const MAX_ENDPOINTS: usize = 32;
const MAX_DIALS: usize = 4;
const CONNECT_TIMEOUT_MS: u64 = 5_000;
/// Dial attempts in any sliding window of `DIAL_WINDOW_MS`.
const MAX_DIALS_PER_WINDOW: usize = 30;
const DIAL_WINDOW_MS: u64 = 60_000;
const BACKOFF_FIRST_MS: u64 = 1_000;
const BACKOFF_MAX_MS: u64 = 60_000;
const FORGET_MS: u64 = 600_000;
const MAX_RESOLUTIONS: usize = 4;
/// Tailnet peers are dialled only this long after the LAN may dial (`WANT`
/// became 1, or Bluetooth's first chance ended), so the LAN goes first (§9.4,
/// revisions 43 and 44).
pub const TAILNET_DELAY_MS: u64 = 3_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Idle,
    Dialing { started_ms: u64 },
    Connected { ready: bool },
}

#[derive(Debug, Clone)]
struct Entry {
    ep: Endpoint,
    /// Insertion order, to dial and list in a stable order.
    seq: u64,
    last_seen_ms: u64,
    /// Failed dials or closes before `READY` since the last `READY`.
    failures: u32,
    /// No dial before this time (backoff); 0 if none.
    not_before_ms: u64,
    state: State,
    /// Forgotten while a dial or connection was in progress (a peer removed
    /// from the tailnet file, §9.4): dropped as soon as that ends.
    doomed: bool,
    /// A dial overtaken by a `READY` on a preferred carrier (§9.3, §9.4,
    /// revisions 43 and 44): when it ends, its connection is dropped and it
    /// adds no backoff.
    preempted: bool,
}

pub struct Dialer {
    want: bool,
    /// When `WANT` last became 1.
    want_since_ms: u64,
    /// Bluetooth has its first chance: no dial starts (§9.3, revision 44).
    held: bool,
    /// When the last Bluetooth hold ended.
    released_ms: u64,
    entries: Vec<Entry>,
    next_seq: u64,
    last_good: Option<Endpoint>,
    /// Start times of dial attempts inside the sliding window.
    dial_times: VecDeque<u64>,
    resolutions: usize,
}

impl Default for Dialer {
    fn default() -> Self {
        Self::new()
    }
}

impl Dialer {
    pub fn new() -> Self {
        Dialer {
            want: false,
            want_since_ms: 0,
            held: false,
            released_ms: 0,
            entries: Vec::new(),
            next_seq: 0,
            last_good: None,
            dial_times: VecDeque::new(),
            resolutions: 0,
        }
    }

    /// The kernel route check before the dial failed (it runs in the dial
    /// task, off the runtime): the endpoint is forgotten (§9.2) and its dial
    /// slot is free again.
    pub fn route_failed(&mut self, ep: Endpoint) -> Result<(), HelperError> {
        self.entries.retain(|e| e.ep != ep);
        Ok(())
    }

    /// A dialer for the next daemon connection: it starts from nothing
    /// (§9.1) except the 30-dials-in-60-s window, which a reconnect must not
    /// reset.
    pub fn new_session(&self) -> Dialer {
        Dialer { dial_times: self.dial_times.clone(), ..Dialer::new() }
    }

    /// Forgets an endpoint that is idle (a peer removed from the tailnet
    /// file, §9.4); one with a dial or connection stays, so it is never
    /// dialled twice, but it is dropped as soon as that ends, and is never
    /// dialled again unless it is seen again first. Returns
    /// whether it was forgotten now.
    pub fn forget(&mut self, ep: Endpoint) -> bool {
        let Some(e) = self.entries.iter_mut().find(|e| e.ep == ep) else { return false };
        e.doomed = true;
        self.sweep();
        !self.entries.iter().any(|e| e.ep == ep)
    }

    /// Drops idle endpoints marked by [`Dialer::forget`]; one that was the
    /// last good endpoint stops being it.
    fn sweep(&mut self) {
        let last_good = self.last_good;
        let mut lost_good = false;
        self.entries.retain(|e| {
            let drop = e.doomed && e.state == State::Idle;
            lost_good |= drop && Some(e.ep) == last_good;
            !drop
        });
        if lost_good {
            self.last_good = None;
        }
    }

    /// The daemon's `WANT` at `now_ms`. Turning it off stops new dials and
    /// resolutions; it never closes a connection (§9.1).
    pub fn set_want(&mut self, now_ms: u64, want: bool) -> Result<(), HelperError> {
        if want && !self.want {
            self.want_since_ms = now_ms;
        }
        self.want = want;
        Ok(())
    }

    /// Whether Bluetooth has its first chance at `now_ms` (§9.3, revision
    /// 44): while it has, no LAN or tailnet dial starts; dials already in
    /// progress go on. The tailnet's 3 s count from when it ends.
    pub fn set_held(&mut self, now_ms: u64, held: bool) {
        if self.held && !held {
            self.released_ms = now_ms;
        }
        self.held = held;
    }

    /// A validated endpoint seen in DNS-SD at `now_ms`.
    pub fn seen(&mut self, now_ms: u64, ep: Endpoint) -> Result<(), HelperError> {
        self.forget_stale(now_ms);
        if let Some(e) = self.entries.iter_mut().find(|e| e.ep == ep) {
            e.last_seen_ms = now_ms; // re-advertising does not reset the backoff
            e.doomed = false; // listed again before its connection ended
            return Ok(());
        }
        if self.entries.len() >= MAX_ENDPOINTS {
            // Replace the least recently seen idle endpoint that is not the
            // last good one; with none (not reachable: at most 4 dials and 16
            // connections), the new endpoint is dropped.
            let last_good = self.last_good;
            let victim = self
                .entries
                .iter()
                .enumerate()
                // A listed tailnet peer (no interface, at most 4) is never
                // evicted by DNS-SD answers (§9.4, review TN-02).
                .filter(|(_, e)| e.state == State::Idle && Some(e.ep) != last_good && e.ep.ifindex != NO_INTERFACE)
                .min_by_key(|(_, e)| (e.last_seen_ms, e.seq))
                .map(|(i, _)| i);
            match victim {
                Some(i) => {
                    self.entries.remove(i);
                }
                None => return Ok(()),
            }
        }
        self.entries.push(Entry {
            ep,
            seq: self.next_seq,
            last_seen_ms: now_ms,
            failures: 0,
            not_before_ms: 0,
            state: State::Idle,
            doomed: false,
            preempted: false,
        });
        self.next_seq += 1;
        Ok(())
    }

    /// Dials to start now, every eligible endpoint within the bounds, last
    /// good first. Each is route-checked against `routes` just before it is
    /// returned (`endpoints::route_ok`); one that fails is forgotten. Also
    /// abandons dials older than 5 s (as failures).
    pub fn poll(&mut self, now_ms: u64, routes: &dyn RouteTable) -> Result<Vec<Endpoint>, HelperError> {
        for i in 0..self.entries.len() {
            if let State::Dialing { started_ms } = self.entries[i].state {
                if now_ms >= started_ms.saturating_add(CONNECT_TIMEOUT_MS) {
                    self.fail(i, now_ms);
                }
            }
        }
        self.sweep();
        self.forget_stale(now_ms);
        while self.dial_times.front().is_some_and(|&t| now_ms >= t.saturating_add(DIAL_WINDOW_MS)) {
            self.dial_times.pop_front();
        }
        let mut started = Vec::new();
        if !self.want || self.held {
            return Ok(started);
        }
        let in_progress = self.entries.iter().filter(|e| matches!(e.state, State::Dialing { .. })).count();
        let mut room = MAX_DIALS
            .saturating_sub(in_progress)
            .min(MAX_DIALS_PER_WINDOW.saturating_sub(self.dial_times.len()));
        // Candidates: idle and out of backoff; LAN endpoints before tailnet
        // peers (revision 43), and within each the last good endpoint first.
        let mut order: Vec<(bool, bool, u64, Endpoint)> = self
            .entries
            .iter()
            .filter(|e| e.state == State::Idle && now_ms >= e.not_before_ms)
            .map(|e| (e.ep.ifindex == NO_INTERFACE, Some(e.ep) != self.last_good, e.seq, e.ep))
            .collect();
        order.sort_unstable_by_key(|&(tailnet, not_good, seq, _)| (tailnet, not_good, seq));
        let lan_from = self.want_since_ms.max(self.released_ms);
        let tailnet_due = now_ms >= lan_from.saturating_add(TAILNET_DELAY_MS);
        for (tailnet, _, _, ep) in order {
            if room == 0 {
                break;
            }
            // A tailnet peer waits 3 s after the LAN may dial and while any LAN dial
            // or connection is open, including one started in this poll (§9.4).
            if tailnet && (!tailnet_due || self.lan_busy()) {
                continue;
            }
            let routed = routes.route(&ep).is_some_and(|r| route_ok(&ep, &r).unwrap_or(false));
            if !routed {
                self.entries.retain(|e| e.ep != ep); // dropped: the network changed
                continue;
            }
            if let Some(e) = self.entries.iter_mut().find(|e| e.ep == ep) {
                e.state = State::Dialing { started_ms: now_ms };
            }
            self.dial_times.push_back(now_ms);
            started.push(ep);
            room -= 1;
        }
        Ok(started)
    }

    /// Whether a LAN (DNS-SD) endpoint has a dial in progress or a connection
    /// open that is not ready yet. A ready one does not count: while it is
    /// fresh the daemon wants no session, and once `WANT` is 1 again it is
    /// stale or another enrollment's (review ORD-01).
    fn lan_busy(&self) -> bool {
        self.entries.iter().any(|e| {
            e.ep.ifindex != NO_INTERFACE && matches!(e.state, State::Dialing { .. } | State::Connected { ready: false })
        })
    }

    /// A dial connected: the endpoint now has an open connection.
    pub fn connected(&mut self, now_ms: u64, ep: Endpoint) -> Result<(), HelperError> {
        let _ = now_ms;
        if let Some(e) = self.entries.iter_mut().find(|e| e.ep == ep) {
            e.state = State::Connected { ready: false };
        }
        Ok(())
    }

    /// The daemon sent `READY` for a LAN connection (§9.4, revision 43): every
    /// tailnet connection not yet ready is returned, for the caller to close,
    /// and is idle again; every tailnet dial in progress is marked, so that
    /// its connection is dropped when it ends ([`Dialer::take_preempted`]). Neither
    /// adds backoff, and the failure count is reset (review ORD-04). A ready
    /// tailnet connection, another enrollment's session, is kept (review ORD-01).
    pub fn on_lan_ready(&mut self, now_ms: u64) -> Result<Vec<Endpoint>, HelperError> {
        let _ = now_ms;
        Ok(self.preempt(|ep| ep.ifindex == NO_INTERFACE))
    }

    /// The daemon sent `READY` for a Bluetooth connection (§9.3, revision 44):
    /// as [`Dialer::on_lan_ready`], for every endpoint, LAN and tailnet.
    pub fn on_ble_ready(&mut self, now_ms: u64) -> Result<Vec<Endpoint>, HelperError> {
        let _ = now_ms;
        Ok(self.preempt(|_| true))
    }

    /// Closes the connections not yet ready of the endpoints `which` picks and
    /// marks their dials in progress; returns the endpoints to close.
    fn preempt(&mut self, which: impl Fn(&Endpoint) -> bool) -> Vec<Endpoint> {
        let mut closed = Vec::new();
        for e in self.entries.iter_mut().filter(|e| which(&e.ep)) {
            match e.state {
                State::Dialing { .. } => e.preempted = true,
                State::Connected { ready: false } => {
                    e.state = State::Idle;
                    e.failures = 0;
                    e.not_before_ms = 0;
                    closed.push(e.ep);
                }
                State::Connected { ready: true } | State::Idle => {}
            }
        }
        self.sweep();
        closed
    }

    /// A dial connected: whether its connection must be dropped without
    /// `OPENED` because a `READY` on a preferred carrier overtook it (review
    /// ORD-02). If so the
    /// endpoint is idle again, without backoff.
    pub fn take_preempted(&mut self, ep: Endpoint) -> bool {
        let Some(e) = self.entries.iter_mut().find(|e| e.ep == ep && e.preempted) else { return false };
        e.preempted = false;
        e.state = State::Idle;
        e.failures = 0;
        e.not_before_ms = 0;
        self.sweep();
        true
    }

    /// A dial failed.
    pub fn failed(&mut self, now_ms: u64, ep: Endpoint) -> Result<(), HelperError> {
        if let Some(i) = self.entries.iter().position(|e| e.ep == ep && matches!(e.state, State::Dialing { .. })) {
            self.fail(i, now_ms);
        }
        self.sweep();
        Ok(())
    }

    /// The daemon sent `READY` for the endpoint's connection.
    pub fn ready(&mut self, ep: Endpoint) -> Result<(), HelperError> {
        self.last_good = Some(ep);
        if let Some(e) = self.entries.iter_mut().find(|e| e.ep == ep) {
            if let State::Connected { ready } = &mut e.state {
                *ready = true;
            }
            e.failures = 0;
            e.not_before_ms = 0;
        }
        Ok(())
    }

    /// The endpoint's connection ended, before or after `READY`.
    pub fn closed(&mut self, now_ms: u64, ep: Endpoint) -> Result<(), HelperError> {
        if let Some(i) = self.entries.iter().position(|e| e.ep == ep) {
            match self.entries[i].state {
                State::Connected { ready: true } => self.entries[i].state = State::Idle,
                State::Connected { ready: false } | State::Dialing { .. } => self.fail(i, now_ms),
                State::Idle => {}
            }
        }
        self.sweep();
        Ok(())
    }

    /// May a resolution start? At most 4 at a time, only while wanted.
    pub fn start_resolution(&mut self) -> Result<bool, HelperError> {
        if !self.want || self.resolutions >= MAX_RESOLUTIONS {
            return Ok(false);
        }
        self.resolutions += 1;
        Ok(true)
    }

    pub fn end_resolution(&mut self) -> Result<(), HelperError> {
        self.resolutions = self.resolutions.saturating_sub(1);
        Ok(())
    }

    /// The time before which `ep` will not be dialled because of backoff (0 if
    /// none), or `None` if `ep` is not remembered. A forgotten or evicted
    /// endpoint loses its backoff.
    pub fn backoff_until(&self, ep: Endpoint) -> Result<Option<u64>, HelperError> {
        Ok(self.entries.iter().find(|e| e.ep == ep).map(|e| e.not_before_ms))
    }

    /// Endpoints currently remembered (after forgetting any unseen for 10 min).
    pub fn endpoints(&mut self, now_ms: u64) -> Result<Vec<Endpoint>, HelperError> {
        self.forget_stale(now_ms);
        Ok(self.entries.iter().map(|e| e.ep).collect())
    }

    /// A failed dial, or a connection closed before `READY`: back off 1 s,
    /// doubling up to 60 s.
    fn fail(&mut self, i: usize, now_ms: u64) {
        let e = &mut self.entries[i];
        e.state = State::Idle;
        if e.preempted {
            // Overtaken by a READY on a preferred carrier: not a failure
            // (revisions 43 and 44).
            e.preempted = false;
            e.failures = 0;
            e.not_before_ms = 0;
            return;
        }
        e.failures = e.failures.saturating_add(1);
        let delay = BACKOFF_FIRST_MS.saturating_mul(1u64 << (e.failures - 1).min(16)).min(BACKOFF_MAX_MS);
        e.not_before_ms = now_ms.saturating_add(delay);
    }

    /// Forgets idle endpoints not seen in DNS-SD for 10 min. One with a dial
    /// or connection stays until that ends, so it is never dialled twice.
    fn forget_stale(&mut self, now_ms: u64) {
        self.entries
            .retain(|e| e.state != State::Idle || now_ms < e.last_seen_ms.saturating_add(FORGET_MS));
    }
}
