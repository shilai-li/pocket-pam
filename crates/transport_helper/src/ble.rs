//! Bluetooth LE in the helper without I/O, docs/protocol_v2.md §9.3: which
//! BlueZ devices may be dialled ([`parse_service_data`]), and when to scan and
//! whom to dial ([`BleDialer`]): discovery windows, Bluetooth's first chance
//! (revision 44), the TCP-first rule of later windows, one dial at a time,
//! backoff, and the dial budget of §2.
//!
//! Nothing here touches BlueZ or a socket, and nothing here logs: a Bluetooth
//! address, a device name, or service data never reaches a log (§11). The
//! caller supplies the clock (milliseconds on a monotonic clock).

use std::collections::VecDeque;

/// The PocketPAM service UUID (§2), as BlueZ prints it.
pub const SERVICE_UUID: &str = "f997571b-730a-46cd-af84-91ca427168e4";
/// The phone's dynamic LE PSM range (§2).
pub const PSM_MIN: u16 = 0x0080;
pub const PSM_MAX: u16 = 0x00FF;

/// A window other than the first starts this long after `WANT` became 1 (and
/// no TCP attempt is under way, §9.3, revision 39).
pub const START_DELAY_MS: u64 = 3_000;
/// A discovery window lasts at most this long (§2).
pub const WINDOW_MS: u64 = 10_000;
/// The next window starts at least this long after the previous one ended (§2).
pub const PAUSE_MS: u64 = 20_000;
/// A connect not completed after this long is abandoned (§2).
pub const CONNECT_TIMEOUT_MS: u64 = 5_000;
/// Bluetooth's first chance holds TCP dials for at most this long from the
/// start of the first window: the window plus a connect begun at its end
/// (§9.3, revision 44).
pub const FIRST_CHANCE_MS: u64 = WINDOW_MS + CONNECT_TIMEOUT_MS;
/// Dial attempts in any sliding minute (§2).
pub const MAX_DIALS_PER_MINUTE: usize = 10;
const DIAL_WINDOW_MS: u64 = 60_000;
/// Devices tracked in one window (§2).
pub const MAX_DEVICES: usize = 32;
const BACKOFF_FIRST_MS: u64 = 1_000;
const BACKOFF_MAX_MS: u64 = 60_000;

/// The PSM in a device's service data for [`SERVICE_UUID`] (the bytes after the
/// UUID, which is how BlueZ reports it): exactly 2 bytes, big-endian, inside
/// [`PSM_MIN`]`..=`[`PSM_MAX`]. Anything else is not a PocketPAM phone and the
/// device is never contacted (§9.3).
pub fn parse_service_data(data: &[u8]) -> Option<u16> {
    let &[hi, lo] = data else { return None };
    let psm = u16::from_be_bytes([hi, lo]);
    (PSM_MIN..=PSM_MAX).contains(&psm).then_some(psm)
}

/// BlueZ's object path of a device (`/org/bluez/hci0/dev_AA_BB_…`): the key of
/// a device inside one window, never kept longer (§9.3 point 4).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DeviceKey(pub String);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddrType {
    Public,
    Random,
}

/// A device that passed §9.3 point 1 in the current window: where to connect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub key: DeviceKey,
    /// The address in the order BlueZ prints it (`AA:BB:CC:DD:EE:FF` is
    /// `[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]`).
    pub addr: [u8; 6],
    pub addr_type: AddrType,
    pub psm: u16,
}

/// What the caller must do to BlueZ's discovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscoveryAction {
    Start,
    Stop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Idle,
    Dialing { started_ms: u64 },
    Connected { ready: bool },
}

#[derive(Debug, Clone)]
struct Entry {
    target: Target,
    seq: u64,
    failures: u32,
    /// No dial before this time (backoff); 0 if none.
    not_before_ms: u64,
    state: State,
}

pub struct BleDialer {
    want: bool,
    want_since_ms: u64,
    tcp_active: bool,
    /// `WANT` became 1 and the next [`BleDialer::discovery`] has not yet
    /// decided whether Bluetooth goes first (revision 44).
    first_due: bool,
    /// When the first window started, while Bluetooth's first chance lasts.
    first_start: Option<u64>,
    /// When the open window started.
    window: Option<u64>,
    /// A connection was established in the open window: it ends at the next
    /// [`BleDialer::discovery`].
    stop_pending: bool,
    last_window_end_ms: Option<u64>,
    entries: Vec<Entry>,
    next_seq: u64,
    dial_times: VecDeque<u64>,
}

impl Default for BleDialer {
    fn default() -> Self {
        Self::new()
    }
}

impl BleDialer {
    pub fn new() -> Self {
        BleDialer {
            want: false,
            want_since_ms: 0,
            tcp_active: false,
            first_due: false,
            first_start: None,
            window: None,
            stop_pending: false,
            last_window_end_ms: None,
            entries: Vec::new(),
            next_seq: 0,
            dial_times: VecDeque::new(),
        }
    }

    /// A dialler for the next daemon connection: it starts from nothing (§9.1)
    /// except the dial budget and the pause between windows, which a reconnect
    /// must not reset.
    pub fn new_session(&self) -> BleDialer {
        BleDialer {
            dial_times: self.dial_times.clone(),
            last_window_end_ms: self.last_window_end_ms,
            ..BleDialer::new()
        }
    }

    /// The daemon's `WANT`. Turning it on gives Bluetooth its first chance at
    /// the next [`BleDialer::discovery`] and starts the 3 s count of later
    /// windows; turning it off ends the first chance, ends the window at the
    /// next [`BleDialer::discovery`], and stops new dials (it never closes a
    /// connection, §9.1).
    pub fn set_want(&mut self, now_ms: u64, want: bool) {
        if want && !self.want {
            self.want_since_ms = now_ms;
            self.first_due = true;
        }
        if !want {
            self.first_due = false;
            self.first_start = None;
        }
        self.want = want;
    }

    /// The back end reported Bluetooth unavailable (no BlueZ, no powered
    /// adapter, or discovery refused): Bluetooth's first chance ends, so TCP
    /// is not held for it. The back end reports it at each window start for
    /// as long as it lasts, so the next `WANT` tries again (§9.3, revision
    /// 44, review BTF-02).
    pub fn unavailable(&mut self) {
        self.first_start = None;
    }

    /// Whether TCP dials must wait because Bluetooth has its first chance
    /// (§9.3, revision 44): the first window is open, or a dial or a
    /// connection not yet ready is under way, for at most
    /// [`FIRST_CHANCE_MS`] from the start of that window. Once false, it
    /// stays false until `WANT` next becomes 1.
    pub fn holds_tcp(&mut self, now_ms: u64) -> bool {
        let Some(started) = self.first_start else { return false };
        let attempt = self.entries.iter().any(|e| matches!(e.state, State::Dialing { .. } | State::Connected { ready: false }));
        if self.want && now_ms < started.saturating_add(FIRST_CHANCE_MS) && (self.window_open() || attempt) {
            return true;
        }
        self.first_start = None;
        false
    }

    /// Whether a TCP connection is open or a TCP dial is in progress (§9.3,
    /// revision 39). Remembered endpoints do not count.
    pub fn set_tcp_active(&mut self, active: bool) {
        self.tcp_active = active;
    }

    /// Whether a window is open and still taking sightings.
    pub fn window_open(&self) -> bool {
        self.window.is_some() && !self.stop_pending
    }

    /// Call on every tick: starts a window when the rules allow, ends it at 10 s,
    /// on `WANT = 0`, or once a connection was established. The first call
    /// after `WANT` became 1 starts the first window at once if the pause
    /// allows (revision 44); otherwise windows wait for TCP (revision 39).
    pub fn discovery(&mut self, now_ms: u64) -> Option<DiscoveryAction> {
        if let Some(started) = self.window {
            if !self.want || self.stop_pending || now_ms >= started.saturating_add(WINDOW_MS) {
                self.end_window(now_ms);
                return Some(DiscoveryAction::Stop);
            }
            // WANT went 0 and back to 1 while this window stayed open: it is
            // the first window, bounded from its own start (review BTF-03).
            if std::mem::take(&mut self.first_due) {
                self.first_start = Some(started);
            }
            return None;
        }
        let paused = self.last_window_end_ms.is_some_and(|end| now_ms < end.saturating_add(PAUSE_MS));
        if std::mem::take(&mut self.first_due) && self.want && !paused {
            self.window = Some(now_ms);
            self.stop_pending = false;
            self.first_start = Some(now_ms);
            return Some(DiscoveryAction::Start);
        }
        let ripe = self.want && now_ms >= self.want_since_ms.saturating_add(START_DELAY_MS) && !self.tcp_active && !paused;
        if ripe {
            self.window = Some(now_ms);
            self.stop_pending = false;
            return Some(DiscoveryAction::Start);
        }
        None
    }

    fn end_window(&mut self, now_ms: u64) {
        self.window = None;
        self.stop_pending = false;
        self.last_window_end_ms = Some(now_ms);
        // The table belongs to one window (§9.3 point 4); a dial or a
        // connection stays until it ends, so it is never dialled twice.
        self.entries.retain(|e| e.state != State::Idle);
    }

    /// A device that passed §9.3 point 1 in the open window. Outside a window,
    /// or with `WANT = 0`, it is ignored.
    pub fn seen(&mut self, _now_ms: u64, target: Target) {
        if !self.window_open() || !self.want {
            return;
        }
        if let Some(e) = self.entries.iter_mut().find(|e| e.target.key == target.key) {
            if e.state == State::Idle {
                e.target = target; // the address may have rotated
            }
            return;
        }
        if self.entries.len() >= MAX_DEVICES {
            return;
        }
        self.entries.push(Entry { target, seq: self.next_seq, failures: 0, not_before_ms: 0, state: State::Idle });
        self.next_seq += 1;
    }

    /// The dial to start now, if any: one at a time, within the budget, out of
    /// backoff, and only inside an open window. Abandons a dial older than 5 s
    /// first (as a failure).
    pub fn poll(&mut self, now_ms: u64) -> Vec<Target> {
        for i in 0..self.entries.len() {
            if let State::Dialing { started_ms } = self.entries[i].state {
                if now_ms >= started_ms.saturating_add(CONNECT_TIMEOUT_MS) {
                    self.fail(i, now_ms);
                }
            }
        }
        while self.dial_times.front().is_some_and(|&t| now_ms >= t.saturating_add(DIAL_WINDOW_MS)) {
            self.dial_times.pop_front();
        }
        if !self.want || !self.window_open() {
            return Vec::new();
        }
        if self.entries.iter().any(|e| matches!(e.state, State::Dialing { .. })) || self.dial_times.len() >= MAX_DIALS_PER_MINUTE {
            return Vec::new();
        }
        let next = self
            .entries
            .iter_mut()
            .filter(|e| e.state == State::Idle && now_ms >= e.not_before_ms)
            .min_by_key(|e| e.seq);
        match next {
            Some(e) => {
                e.state = State::Dialing { started_ms: now_ms };
                self.dial_times.push_back(now_ms);
                vec![e.target.clone()]
            }
            None => Vec::new(),
        }
    }

    /// The dial connected: the device now has an open connection, and the window
    /// ends (discovery stops once a connection is established, §9.3).
    pub fn connected(&mut self, _now_ms: u64, key: &DeviceKey) {
        if let Some(e) = self.entries.iter_mut().find(|e| &e.target.key == key) {
            e.state = State::Connected { ready: false };
            if self.window.is_some() {
                self.stop_pending = true;
            }
        }
    }

    /// The dial failed.
    pub fn failed(&mut self, now_ms: u64, key: &DeviceKey) {
        if let Some(i) = self.entries.iter().position(|e| &e.target.key == key && matches!(e.state, State::Dialing { .. })) {
            self.fail(i, now_ms);
        }
    }

    /// The daemon sent `READY` for the device's connection.
    pub fn ready(&mut self, key: &DeviceKey) {
        if let Some(e) = self.entries.iter_mut().find(|e| &e.target.key == key) {
            if let State::Connected { ready } = &mut e.state {
                *ready = true;
            }
            e.failures = 0;
            e.not_before_ms = 0;
        }
    }

    /// The device's connection ended, before or after `READY`.
    pub fn closed(&mut self, now_ms: u64, key: &DeviceKey) {
        let Some(i) = self.entries.iter().position(|e| &e.target.key == key) else { return };
        if !self.window_open() {
            self.entries.remove(i); // nothing left to apply a backoff to
            return;
        }
        match self.entries[i].state {
            State::Connected { ready: true } => self.entries[i].state = State::Idle,
            State::Connected { ready: false } | State::Dialing { .. } => self.fail(i, now_ms),
            State::Idle => {}
        }
    }

    /// The time before which the device will not be dialled because of backoff
    /// (0 if none), or `None` if it is not tracked.
    pub fn backoff_until(&self, key: &DeviceKey) -> Option<u64> {
        self.entries.iter().find(|e| &e.target.key == key).map(|e| e.not_before_ms)
    }

    /// Devices tracked in this window, plus any dial or connection still open.
    pub fn devices(&self) -> usize {
        self.entries.len()
    }

    /// A failed dial, or a connection closed before `READY`: back off 1 s,
    /// doubling up to 60 s; after the window, the entry just goes.
    fn fail(&mut self, i: usize, now_ms: u64) {
        if !self.window_open() {
            self.entries.remove(i);
            return;
        }
        let e = &mut self.entries[i];
        e.state = State::Idle;
        e.failures = e.failures.saturating_add(1);
        let delay = BACKOFF_FIRST_MS.saturating_mul(1u64 << (e.failures - 1).min(16)).min(BACKOFF_MAX_MS);
        e.not_before_ms = now_ms.saturating_add(delay);
    }
}
