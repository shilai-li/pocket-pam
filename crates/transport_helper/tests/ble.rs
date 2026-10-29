//! Bluetooth LE in the helper, docs/protocol_v2.md §9.3 and §15 T16: the
//! service-data rule against `tests/vectors/ble_v2.json`, and when to scan and
//! whom to dial (windows, Bluetooth's first chance, the TCP-first rule of later
//! windows, one dial at a time, the bounds of §2). No I/O: times are milliseconds on a made-up clock.

use transport_helper::ble::{
    parse_service_data, AddrType, BleDialer, DeviceKey, DiscoveryAction, Target, CONNECT_TIMEOUT_MS, FIRST_CHANCE_MS,
    MAX_DEVICES, MAX_DIALS_PER_MINUTE, PAUSE_MS, START_DELAY_MS, WINDOW_MS,
};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

fn target(n: u8) -> Target {
    Target {
        key: DeviceKey(format!("/org/bluez/hci0/dev_AA_BB_CC_DD_EE_{n:02X}")),
        addr: [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, n],
        addr_type: AddrType::Public,
        psm: 0x80,
    }
}

/// A dialler wanting a session since `t = 0` whose first window has opened
/// at once (revision 44).
fn open_window() -> (BleDialer, u64) {
    let mut d = BleDialer::new();
    d.set_want(0, true);
    assert_eq!(d.discovery(0), Some(DiscoveryAction::Start));
    (d, 0)
}

// ---------------------------------------------------------------- the vectors

#[test]
fn t16_service_data_follows_the_vectors() {
    let v: serde_json::Value = serde_json::from_str(include_str!("../../../tests/vectors/ble_v2.json")).unwrap();
    for case in v["parse"].as_array().unwrap() {
        let data = hex(case["service_data"].as_str().unwrap());
        assert_eq!(parse_service_data(&data), Some(case["psm"].as_u64().unwrap() as u16), "{}", case["name"]);
    }
    for case in v["parse_rejected"].as_array().unwrap() {
        let data = hex(case["service_data"].as_str().unwrap());
        assert_eq!(parse_service_data(&data), None, "{}", case["name"]);
    }
    assert!(!v["parse"].as_array().unwrap().is_empty() && !v["parse_rejected"].as_array().unwrap().is_empty());
}

// ------------------------------------------------------------ when to discover

#[test]
fn t16_no_discovery_until_the_daemon_wants_a_session() {
    let mut d = BleDialer::new();
    assert_eq!(d.discovery(60_000), None);
    assert!(!d.holds_tcp(60_000));
}

/// Revision 44 (owner, 2026-10-28): Bluetooth goes first. The first window
/// starts at the first evaluation after WANT becomes 1, with no 3 s wait and
/// whatever TCP is doing.
#[test]
fn t16_the_first_window_starts_at_once_and_only_once() {
    assert_eq!(FIRST_CHANCE_MS, WINDOW_MS + CONNECT_TIMEOUT_MS);
    let mut d = BleDialer::new();
    d.set_want(1_000, true);
    d.set_tcp_active(true);
    assert_eq!(d.discovery(1_000), Some(DiscoveryAction::Start));
    assert!(d.window_open());
    assert_eq!(d.discovery(1_001), None, "a window is started once");
}

#[test]
fn t16_the_first_window_holds_tcp_while_it_is_open() {
    let mut d = BleDialer::new();
    d.set_want(0, true);
    assert_eq!(d.discovery(0), Some(DiscoveryAction::Start));
    assert!(d.holds_tcp(0));
    assert!(d.holds_tcp(WINDOW_MS - 1));
    assert_eq!(d.discovery(WINDOW_MS), Some(DiscoveryAction::Stop));
    assert!(!d.holds_tcp(WINDOW_MS), "nothing found in the window: TCP goes on");
}

#[test]
fn t16_an_attempt_from_the_first_window_holds_tcp_until_it_ends() {
    let mut d = BleDialer::new();
    d.set_want(0, true);
    d.discovery(0);
    d.seen(500, target(1));
    assert_eq!(d.poll(500), vec![target(1)]);
    d.connected(1_000, &target(1).key);
    assert_eq!(d.discovery(1_000), Some(DiscoveryAction::Stop), "a connection ends the window");
    assert!(d.holds_tcp(1_000), "connected, not ready yet");
    d.ready(&target(1).key);
    assert!(!d.holds_tcp(1_100), "ready: the first chance is over");
}

#[test]
fn t16_a_dial_at_the_window_end_holds_tcp_until_it_fails() {
    let mut d = BleDialer::new();
    d.set_want(0, true);
    d.discovery(0);
    d.seen(9_000, target(1));
    assert_eq!(d.poll(9_000), vec![target(1)]);
    assert_eq!(d.discovery(WINDOW_MS), Some(DiscoveryAction::Stop));
    assert!(d.holds_tcp(WINDOW_MS), "the dial is still in progress");
    d.failed(11_000, &target(1).key);
    assert!(!d.holds_tcp(11_000));
}

#[test]
fn t16_the_first_chance_lasts_at_most_fifteen_seconds() {
    let mut d = BleDialer::new();
    d.set_want(0, true);
    d.discovery(0);
    d.seen(500, target(1));
    d.poll(500);
    d.connected(1_000, &target(1).key);
    assert!(d.holds_tcp(FIRST_CHANCE_MS - 1));
    assert!(!d.holds_tcp(FIRST_CHANCE_MS), "a session that never becomes ready holds TCP no longer");
    assert!(!d.holds_tcp(1_000), "and once over, it does not come back");
}

#[test]
fn t16_want_off_or_an_unavailable_back_end_ends_the_first_chance() {
    let mut d = BleDialer::new();
    d.set_want(0, true);
    d.discovery(0);
    d.set_want(2_000, false);
    assert!(!d.holds_tcp(2_000));
    let mut d = BleDialer::new();
    d.set_want(0, true);
    d.discovery(0);
    d.unavailable();
    assert!(!d.holds_tcp(100), "no BlueZ or no adapter: TCP at once");
}

/// An unavailable report ends only the current first chance: a transient
/// failure (adapter not yet powered, discovery refused) must not turn
/// Bluetooth-first off for later WANTs (review BTF-02). A back end that
/// stays unavailable reports it again at each window start.
#[test]
fn t16_an_unavailable_report_ends_only_this_first_chance() {
    let mut d = BleDialer::new();
    d.set_want(0, true);
    assert_eq!(d.discovery(0), Some(DiscoveryAction::Start));
    d.unavailable();
    assert!(!d.holds_tcp(0));
    assert_eq!(d.discovery(WINDOW_MS), Some(DiscoveryAction::Stop));
    d.set_want(WINDOW_MS, false);
    let again = WINDOW_MS + PAUSE_MS;
    d.set_want(again, true);
    assert_eq!(d.discovery(again), Some(DiscoveryAction::Start));
    assert!(d.holds_tcp(again), "the next WANT gives Bluetooth its first chance again");
}

/// WANT 1, 0, 1 while a window stays open: that window is the first window,
/// bounded from its own start (review BTF-03).
#[test]
fn t16_a_window_still_open_at_a_new_want_is_the_first_window() {
    let mut d = BleDialer::new();
    d.set_want(0, true);
    assert_eq!(d.discovery(0), Some(DiscoveryAction::Start));
    d.set_want(2_000, false);
    d.set_want(2_100, true);
    assert_eq!(d.discovery(2_200), None, "the window goes on");
    assert!(d.holds_tcp(2_200));
    assert!(d.holds_tcp(WINDOW_MS - 1));
    assert_eq!(d.discovery(WINDOW_MS), Some(DiscoveryAction::Stop));
    assert!(!d.holds_tcp(WINDOW_MS));
}

#[test]
fn t16_no_first_chance_inside_the_pause() {
    let (mut d, t) = open_window();
    assert_eq!(d.discovery(t + WINDOW_MS), Some(DiscoveryAction::Stop));
    let end = t + WINDOW_MS;
    d.set_want(end + 1_000, false);
    d.set_want(end + 2_000, true);
    assert_eq!(d.discovery(end + 2_000), None, "inside the 20 s pause");
    assert!(!d.holds_tcp(end + 2_000), "so Bluetooth does not go first this time");
    // The later window waits for TCP as before (revision 39).
    d.set_tcp_active(true);
    assert_eq!(d.discovery(end + PAUSE_MS), None);
    d.set_tcp_active(false);
    assert_eq!(d.discovery(end + PAUSE_MS), Some(DiscoveryAction::Start));
    assert!(!d.holds_tcp(end + PAUSE_MS), "a later window holds nothing");
}

#[test]
fn t16_want_again_after_the_pause_gives_bluetooth_the_first_chance_again() {
    let (mut d, t) = open_window();
    assert_eq!(d.discovery(t + WINDOW_MS), Some(DiscoveryAction::Stop));
    d.set_want(t + WINDOW_MS, false);
    let again = t + WINDOW_MS + PAUSE_MS;
    d.set_want(again, true);
    d.set_tcp_active(true);
    assert_eq!(d.discovery(again), Some(DiscoveryAction::Start));
    assert!(d.holds_tcp(again));
}

/// After the first window, Bluetooth waits for TCP (revision 39): a later window
/// starts only while no TCP connection is open and no TCP dial is in progress.
#[test]
fn t16_a_tcp_attempt_holds_a_later_window_back_until_it_ends() {
    let (mut d, t) = open_window();
    assert_eq!(d.discovery(t + WINDOW_MS), Some(DiscoveryAction::Stop));
    let next = t + WINDOW_MS + PAUSE_MS;
    d.set_tcp_active(true);
    assert_eq!(d.discovery(next), None);
    assert_eq!(d.discovery(next + 20_000), None, "still held while TCP is connecting or connected");
    d.set_tcp_active(false);
    assert_eq!(d.discovery(next + 20_250), Some(DiscoveryAction::Start));
}

#[test]
fn t16_a_remembered_but_unreachable_endpoint_is_not_tcp_activity() {
    // Only an open connection or a dial in progress counts (revision 39): the
    // dialler is told nothing about idle endpoints, so a stale record cannot
    // hold Bluetooth back.
    let (mut d, t) = open_window();
    assert_eq!(d.discovery(t + WINDOW_MS), Some(DiscoveryAction::Stop));
    d.set_tcp_active(false);
    assert_eq!(d.discovery(t + WINDOW_MS + PAUSE_MS), Some(DiscoveryAction::Start));
}

#[test]
fn t16_tcp_activity_after_the_window_started_does_not_stop_it() {
    let (mut d, t) = open_window();
    d.set_tcp_active(true);
    assert_eq!(d.discovery(t + 1_000), None);
    assert!(d.window_open());
}

#[test]
fn t16_a_window_lasts_ten_seconds_and_the_next_waits_twenty() {
    let (mut d, t) = open_window();
    assert_eq!(d.discovery(t + WINDOW_MS - 1), None);
    assert_eq!(d.discovery(t + WINDOW_MS), Some(DiscoveryAction::Stop));
    assert!(!d.window_open());
    let end = t + WINDOW_MS;
    assert_eq!(d.discovery(end + PAUSE_MS - 1), None);
    assert_eq!(d.discovery(end + PAUSE_MS), Some(DiscoveryAction::Start));
}

#[test]
fn t16_the_pause_survives_want_going_off_and_on() {
    let (mut d, t) = open_window();
    assert_eq!(d.discovery(t + WINDOW_MS), Some(DiscoveryAction::Stop));
    let end = t + WINDOW_MS;
    d.set_want(end + 1_000, false);
    d.set_want(end + 2_000, true);
    // 3 s after the new WANT and still inside the 20 s pause: no window.
    assert_eq!(d.discovery(end + 2_000 + START_DELAY_MS), None);
    assert_eq!(d.discovery(end + PAUSE_MS), Some(DiscoveryAction::Start));
}

#[test]
fn t16_want_off_stops_discovery_and_forgets_the_devices() {
    let (mut d, t) = open_window();
    d.seen(t + 100, target(1));
    assert_eq!(d.devices(), 1);
    d.set_want(t + 200, false);
    assert_eq!(d.discovery(t + 200), Some(DiscoveryAction::Stop));
    assert_eq!(d.devices(), 0);
    assert_eq!(d.poll(t + 300), vec![]);
}

#[test]
fn t16_a_connection_ends_the_window() {
    let (mut d, t) = open_window();
    d.seen(t, target(1));
    let dial = d.poll(t);
    assert_eq!(dial, vec![target(1)]);
    d.connected(t + 300, &target(1).key);
    assert_eq!(d.discovery(t + 300), Some(DiscoveryAction::Stop));
    assert!(!d.window_open());
}

// ------------------------------------------------------------------ whom to dial

#[test]
fn t16_a_device_seen_outside_a_window_is_never_dialled() {
    let mut d = BleDialer::new();
    d.set_want(0, true);
    d.seen(1_000, target(1));
    assert_eq!(d.devices(), 0);
    assert_eq!(d.poll(START_DELAY_MS), vec![]);
    assert_eq!(d.discovery(START_DELAY_MS), Some(DiscoveryAction::Start));
    assert_eq!(d.poll(START_DELAY_MS), vec![], "what was seen before the window does not count");
}

#[test]
fn t16_one_dial_at_a_time() {
    let (mut d, t) = open_window();
    d.seen(t, target(1));
    d.seen(t, target(2));
    assert_eq!(d.poll(t), vec![target(1)]);
    assert_eq!(d.poll(t + 100), vec![], "the first dial is still in progress");
    d.failed(t + 200, &target(1).key);
    assert_eq!(d.poll(t + 200), vec![target(2)]);
}

#[test]
fn t16_a_connect_not_complete_after_five_seconds_is_abandoned_with_a_backoff() {
    let mut d = BleDialer::new();
    d.set_want(0, true);
    let t = START_DELAY_MS;
    assert_eq!(d.discovery(t), Some(DiscoveryAction::Start));
    d.seen(t, target(1));
    assert_eq!(d.poll(t), vec![target(1)]);
    assert_eq!(d.poll(t + CONNECT_TIMEOUT_MS - 1), vec![]);
    // At 5 s the dial is abandoned and the device waits 1 s.
    assert_eq!(d.poll(t + CONNECT_TIMEOUT_MS), vec![]);
    assert_eq!(d.backoff_until(&target(1).key), Some(t + CONNECT_TIMEOUT_MS + 1_000));
    assert_eq!(d.poll(t + CONNECT_TIMEOUT_MS + 999), vec![]);
}

#[test]
fn t16_backoff_starts_at_one_second_and_doubles() {
    let (mut d, t) = open_window();
    d.seen(t, target(1));
    let mut now = t;
    for expected_wait in [1_000u64, 2_000, 4_000] {
        assert_eq!(d.poll(now), vec![target(1)], "at {now}");
        d.failed(now, &target(1).key);
        assert_eq!(d.backoff_until(&target(1).key), Some(now + expected_wait));
        assert_eq!(d.poll(now + expected_wait - 1), vec![]);
        now += expected_wait;
        if now >= t + WINDOW_MS {
            break;
        }
    }
}

#[test]
fn t16_ready_is_remembered_but_resets_nothing_it_does_not_have() {
    let (mut d, t) = open_window();
    d.seen(t, target(1));
    assert_eq!(d.poll(t), vec![target(1)]);
    d.connected(t + 100, &target(1).key);
    d.ready(&target(1).key);
    d.closed(t + 5_000, &target(1).key);
    // The window ended when the connection was established; nothing is dialled.
    assert_eq!(d.poll(t + 5_000), vec![]);
}

#[test]
fn t16_ten_dial_attempts_in_any_sixty_seconds() {
    // Eleven devices in one window, each failing at once: only ten are dialled.
    let (mut d, t) = open_window();
    for n in 0..11u8 {
        d.seen(t, target(n));
    }
    let mut dialled = 0;
    for _ in 0..11 {
        let started = d.poll(t);
        if started.is_empty() {
            break;
        }
        dialled += started.len();
        d.failed(t, &started[0].key);
    }
    assert_eq!(dialled, MAX_DIALS_PER_MINUTE);
    // Later windows: the eleventh device waits until the first attempt (at
    // `t`) is 60 s old, however many windows pass meanwhile.
    assert_eq!(d.discovery(t + WINDOW_MS), Some(DiscoveryAction::Stop));
    let second = t + WINDOW_MS + PAUSE_MS;
    assert_eq!(d.discovery(second), Some(DiscoveryAction::Start));
    d.seen(second, target(10));
    assert_eq!(d.poll(second), vec![], "{} ms after the first attempt", second - t);
    assert_eq!(d.discovery(second + WINDOW_MS), Some(DiscoveryAction::Stop));
    let third = second + WINDOW_MS + PAUSE_MS;
    assert_eq!(third - t, 60_000, "the arithmetic of this test: the third window opens exactly 60 s later");
    assert_eq!(d.discovery(third), Some(DiscoveryAction::Start));
    d.seen(third, target(10));
    assert_eq!(d.poll(third), vec![target(10)], "the first attempt has left the 60 s window");
}

#[test]
fn t16_the_dial_window_survives_a_daemon_reconnect() {
    let (mut d, t) = open_window();
    for n in 0..MAX_DIALS_PER_MINUTE as u8 {
        d.seen(t, target(n));
        let started = d.poll(t);
        assert_eq!(started.len(), 1);
        d.failed(t, &started[0].key);
    }
    let mut next = d.new_session();
    next.set_want(t + 1_000, true);
    // A fresh session starts from nothing, but not with a fresh budget.
    assert_eq!(next.discovery(t + 1_000 + START_DELAY_MS), Some(DiscoveryAction::Start));
    next.seen(t + 5_000, target(99));
    assert_eq!(next.poll(t + 5_000), vec![]);
}

#[test]
fn t16_at_most_thirty_two_devices_in_a_window() {
    let (mut d, t) = open_window();
    for n in 0..(MAX_DEVICES as u8 + 8) {
        d.seen(t, target(n));
    }
    assert_eq!(d.devices(), MAX_DEVICES);
}

#[test]
fn t16_a_seen_device_is_one_entry() {
    let (mut d, t) = open_window();
    d.seen(t, target(1));
    d.seen(t + 500, target(1));
    assert_eq!(d.devices(), 1);
}

#[test]
fn t16_the_window_end_forgets_idle_devices_but_not_a_dial_in_progress() {
    let (mut d, t) = open_window();
    d.seen(t, target(1));
    d.seen(t, target(2));
    assert_eq!(d.poll(t), vec![target(1)]);
    assert_eq!(d.discovery(t + WINDOW_MS), Some(DiscoveryAction::Stop));
    assert_eq!(d.devices(), 1, "device 2 is forgotten, device 1 is being dialled");
    // The dial completes after the window: the connection is recorded, and
    // nothing else is dialled.
    d.connected(t + WINDOW_MS + 100, &target(1).key);
    assert_eq!(d.poll(t + WINDOW_MS + 100), vec![]);
    d.closed(t + WINDOW_MS + 200, &target(1).key);
    assert_eq!(d.devices(), 0);
}

#[test]
fn t16_a_failed_dial_after_the_window_leaves_no_entry() {
    let (mut d, t) = open_window();
    d.seen(t, target(1));
    assert_eq!(d.poll(t), vec![target(1)]);
    assert_eq!(d.discovery(t + WINDOW_MS), Some(DiscoveryAction::Stop));
    d.failed(t + WINDOW_MS + 50, &target(1).key);
    assert_eq!(d.devices(), 0, "the window is over; a backoff has nothing to apply to");
}

#[test]
fn t16_no_dials_while_the_daemon_does_not_want_a_session() {
    let (mut d, t) = open_window();
    d.seen(t, target(1));
    d.set_want(t, false);
    assert_eq!(d.poll(t), vec![]);
}

#[test]
fn t16_a_device_is_never_dialled_twice_at_once() {
    let (mut d, t) = open_window();
    d.seen(t, target(1));
    assert_eq!(d.poll(t), vec![target(1)]);
    d.seen(t + 10, target(1));
    assert_eq!(d.poll(t + 20), vec![]);
}
