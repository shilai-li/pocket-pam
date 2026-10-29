//! The tailnet carrier in the helper, docs/protocol_v2.md §9.4 and §15 T17:
//! the address rule and the peer file against `tests/vectors/tailnet_v2.json`,
//! the file's owner and mode, the route rule before a dial, and how tailnet
//! endpoints live in the §9.2 dialler. No I/O except a temporary peer file.

use std::net::{IpAddr, Ipv4Addr};

use transport_helper::dialer::{Dialer, TAILNET_DELAY_MS};
use transport_helper::endpoints::{Endpoint, Interface, Route, RouteTable};
use transport_helper::tailnet::{
    check_file_meta, endpoint, is_tailnet, parse_ipv4, parse_peer_file, read_peer_file, route_ok, PeerFileError,
    MAX_FILE_BYTES, MAX_PEERS, NO_INTERFACE, PORT,
};

fn vectors() -> serde_json::Value {
    serde_json::from_str(include_str!("../../../tests/vectors/tailnet_v2.json")).unwrap()
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

// ---------------------------------------------------------------- the vectors

#[test]
fn t17_constants_match_the_vectors() {
    let v = vectors();
    assert_eq!(u64::from(PORT), v["port"].as_u64().unwrap());
    assert_eq!(MAX_PEERS as u64, v["max_peers"].as_u64().unwrap());
    assert_eq!(MAX_FILE_BYTES as u64, v["max_file_bytes"].as_u64().unwrap());
}

#[test]
fn t17_address_rule_follows_the_vectors() {
    let v = vectors();
    let cases = v["address_rule"].as_array().unwrap();
    assert!(cases.iter().any(|c| c["tailnet"] == true) && cases.iter().any(|c| c["tailnet"] == false));
    for c in cases {
        let a = parse_ipv4(c["address"].as_str().unwrap()).expect("vector addresses are well formed");
        assert_eq!(is_tailnet(a), c["tailnet"].as_bool().unwrap(), "{}", c["name"]);
    }
}

#[test]
fn t17_peer_file_parses_as_the_vectors_say() {
    let v = vectors();
    for c in v["parse"].as_array().unwrap() {
        let want: Vec<Ipv4Addr> = c["peers"].as_array().unwrap().iter().map(|p| ip(p.as_str().unwrap())).collect();
        assert_eq!(parse_peer_file(&hex(c["file"].as_str().unwrap())), Ok(want), "{}", c["name"]);
    }
    let rejected = v["parse_rejected"].as_array().unwrap();
    assert!(!rejected.is_empty());
    for c in rejected {
        let got = parse_peer_file(&hex(c["file"].as_str().unwrap())).map_err(|e| e.code());
        assert_eq!(got, Err(c["error"].as_str().unwrap()), "{}", c["name"]);
    }
}

// ------------------------------------------------------- the file's owner and mode

#[test]
fn t17_peer_file_must_be_a_regular_root_file_not_writable_by_others() {
    assert_eq!(check_file_meta(true, 0, 0o100644), Ok(()));
    assert_eq!(check_file_meta(true, 0, 0o100600), Ok(()));
    assert_eq!(check_file_meta(true, 0, 0o100444), Ok(()));
    assert_eq!(check_file_meta(false, 0, 0o040755), Err(PeerFileError::NotRegular), "a directory");
    assert_eq!(check_file_meta(true, 1000, 0o100644), Err(PeerFileError::NotRoot));
    assert_eq!(check_file_meta(true, 0, 0o100664), Err(PeerFileError::Writable), "group-writable");
    assert_eq!(check_file_meta(true, 0, 0o100646), Err(PeerFileError::Writable), "world-writable");
}

#[test]
fn t17_reading_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tailnet_peers");
    assert_eq!(read_peer_file(&path), Ok(vec![]), "no file: no peers");
    std::fs::write(&path, "100.101.102.103\n").unwrap();
    // The test runs unprivileged, so the file is not root's and is refused.
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        assert_eq!(read_peer_file(&path), Err(PeerFileError::NotRoot));
    }
    let sub = dir.path().join("sub");
    std::fs::create_dir(&sub).unwrap();
    assert!(read_peer_file(&sub).is_err(), "a directory is refused");
}

// ---------------------------------------------------------- the route before a dial

fn tun() -> Interface {
    Interface { index: 7, v4: vec![(ip("100.101.102.104"), 32)], v6: vec![] }
}

fn wlan() -> Interface {
    Interface { index: 3, v4: vec![(ip("192.168.0.2"), 24)], v6: vec![] }
}

#[test]
fn t17_route_must_leave_through_a_tailnet_interface_without_a_gateway() {
    let ifs = [wlan(), tun()];
    let phone = ip("100.101.102.103");
    assert!(route_ok(phone, &Route { ifindex: 7, via_gateway: false }, &ifs), "tailscale0, no gateway");
    assert!(!route_ok(phone, &Route { ifindex: 7, via_gateway: true }, &ifs), "via a gateway");
    assert!(!route_ok(phone, &Route { ifindex: 3, via_gateway: false }, &ifs), "out of the LAN interface");
    assert!(!route_ok(phone, &Route { ifindex: 9, via_gateway: false }, &ifs), "an interface that is gone");
    assert!(!route_ok(ip("100.101.102.104"), &Route { ifindex: 7, via_gateway: false }, &ifs), "the host's own address");
    assert!(!route_ok(ip("192.168.0.20"), &Route { ifindex: 7, via_gateway: false }, &ifs), "not a tailnet address");
    assert!(!route_ok(ip("100.100.100.100"), &Route { ifindex: 7, via_gateway: false }, &ifs), "the service address");
}

// ------------------------------------------------------------- in the dialler

struct Routes;
impl RouteTable for Routes {
    fn route(&self, ep: &Endpoint) -> Option<Route> {
        Some(Route { ifindex: ep.ifindex, via_gateway: false })
    }
}

#[test]
fn t17_a_tailnet_endpoint_has_the_fixed_port_and_no_interface() {
    let ep = endpoint(ip("100.101.102.103"));
    assert_eq!(ep, Endpoint { addr: IpAddr::V4(ip("100.101.102.103")), port: 47861, ifindex: NO_INTERFACE });
    assert_eq!(NO_INTERFACE, 0, "no interface has index 0, so DNS-SD never yields one");
}

#[test]
fn t17_a_removed_peer_is_forgotten_only_when_idle() {
    let mut d = Dialer::new();
    let ep = endpoint(ip("100.101.102.103"));
    d.set_want(0, true).unwrap();
    d.seen(0, ep).unwrap();
    assert_eq!(d.poll(3_000, &Routes).unwrap(), vec![ep]);
    assert!(!d.forget(ep), "a dial in progress is not forgotten, so it is never dialled twice");
    d.failed(4_000, ep).unwrap();
    assert_eq!(d.endpoints(4_000).unwrap(), vec![], "dropped when the dial ended (review TN-01)");
    assert!(!d.forget(ep), "already gone");
    d.seen(5_000, ep).unwrap();
    assert!(d.forget(ep), "an idle one is forgotten at once");
    assert_eq!(d.endpoints(5_000).unwrap(), vec![]);
}

#[test]
fn t17_a_peer_still_listed_is_never_stale() {
    let mut d = Dialer::new();
    let ep = endpoint(ip("100.101.102.103"));
    // The helper re-reads the file every 30 s and marks each listed peer seen.
    for t in (0..=3_600_000u64).step_by(30_000) {
        d.seen(t, ep).unwrap();
    }
    assert_eq!(d.endpoints(3_600_000).unwrap(), vec![ep]);
}

/// Review TN-01: a peer removed from the file while its session is ready is
/// dropped when that connection ends, and never dialled again, even as the
/// last good endpoint.
#[test]
fn t17_a_peer_removed_while_connected_is_not_dialled_again() {
    let mut d = Dialer::new();
    let ep = endpoint(ip("100.101.102.103"));
    d.set_want(0, true).unwrap();
    d.seen(0, ep).unwrap();
    assert_eq!(d.poll(3_000, &Routes).unwrap(), vec![ep]);
    d.connected(3_100, ep).unwrap();
    d.ready(ep).unwrap();
    assert!(!d.forget(ep), "in use: marked, not yet forgotten");
    d.closed(5_000, ep).unwrap();
    assert_eq!(d.endpoints(5_000).unwrap(), vec![], "forgotten when the connection ended");
    assert_eq!(d.poll(5_000, &Routes).unwrap(), vec![], "not dialled as the last good endpoint");
    // Listed again before it ended: the mark is lifted.
    d.seen(6_000, ep).unwrap();
    assert_eq!(d.poll(6_000, &Routes).unwrap(), vec![ep]);
    assert!(!d.forget(ep));
    d.seen(6_500, ep).unwrap();
    d.failed(7_000, ep).unwrap();
    assert_eq!(d.endpoints(7_000).unwrap(), vec![ep], "re-listed: kept, backing off");
    assert!(!d.forget(endpoint(ip("100.64.0.9"))), "unknown");
    // Removed during a dial that then fails: forgotten at once.
    assert!(d.forget(ep));
    d.seen(8_000, ep).unwrap();
    d.set_want(8_000, true).unwrap();
    assert_eq!(d.poll(70_000, &Routes).unwrap(), vec![ep]);
    assert!(!d.forget(ep));
    d.failed(71_000, ep).unwrap();
    assert_eq!(d.endpoints(71_000).unwrap(), vec![]);
}

/// Review TN-02: DNS-SD answers (forged ones included, §13) never evict a
/// listed tailnet peer from the 32-endpoint table.
#[test]
fn t17_dns_sd_never_evicts_a_tailnet_peer() {
    let mut d = Dialer::new();
    let tail = endpoint(ip("100.101.102.103"));
    d.seen(0, tail).unwrap();
    for n in 0..100u32 {
        let lan = Endpoint { addr: IpAddr::V4(Ipv4Addr::from(0xC0A8_0A00 + n)), port: 47860, ifindex: 3 };
        d.seen(1_000 + u64::from(n), lan).unwrap();
    }
    let kept = d.endpoints(2_000).unwrap();
    assert!(kept.contains(&tail));
    assert_eq!(kept.len(), 32);
}

// ------------------------------------------------- order: Bluetooth, Wi-Fi, Tailscale

fn lan(n: u8) -> Endpoint {
    Endpoint { addr: IpAddr::V4(Ipv4Addr::new(192, 168, 0, n)), port: 47860, ifindex: 3 }
}

/// Revision 43 (owner, 2026-10-08): the tailnet is tried only 3 s after the
/// daemon starts wanting a session, so the LAN goes first.
#[test]
fn t17_tailnet_waits_three_seconds_after_want() {
    assert_eq!(TAILNET_DELAY_MS, 3_000);
    let mut d = Dialer::new();
    let tail = endpoint(ip("100.101.102.103"));
    d.seen(0, tail).unwrap();
    d.set_want(1_000, true).unwrap();
    assert_eq!(d.poll(1_000, &Routes).unwrap(), vec![]);
    assert_eq!(d.poll(3_999, &Routes).unwrap(), vec![]);
    assert_eq!(d.poll(4_000, &Routes).unwrap(), vec![tail]);
    // WANT off and on again: the 3 s start again.
    d.failed(4_500, tail).unwrap();
    d.set_want(5_000, false).unwrap();
    d.set_want(10_000, true).unwrap();
    assert_eq!(d.poll(12_999, &Routes).unwrap(), vec![]);
    assert_eq!(d.poll(13_000, &Routes).unwrap(), vec![tail]);
}

#[test]
fn t17_tailnet_waits_while_a_lan_dial_or_connection_is_open() {
    let mut d = Dialer::new();
    let tail = endpoint(ip("100.101.102.103"));
    d.set_want(0, true).unwrap();
    d.seen(0, tail).unwrap();
    d.seen(0, lan(189)).unwrap();
    assert_eq!(d.poll(0, &Routes).unwrap(), vec![lan(189)], "the LAN at once");
    assert_eq!(d.poll(3_000, &Routes).unwrap(), vec![], "a LAN dial in progress holds the tailnet");
    d.connected(3_100, lan(189)).unwrap();
    assert_eq!(d.poll(3_200, &Routes).unwrap(), vec![], "so does a LAN connection not yet ready");
    d.closed(3_500, lan(189)).unwrap();
    assert_eq!(d.poll(3_500, &Routes).unwrap(), vec![tail], "the LAN closed before READY: the tailnet");
}

#[test]
fn t17_a_lan_dial_started_in_the_same_poll_holds_the_tailnet() {
    let mut d = Dialer::new();
    let tail = endpoint(ip("100.101.102.103"));
    d.set_want(0, true).unwrap();
    d.seen(0, tail).unwrap();
    d.seen(3_000, lan(189)).unwrap();
    assert_eq!(d.poll(3_000, &Routes).unwrap(), vec![lan(189)]);
}

#[test]
fn t17_a_lan_endpoint_backing_off_does_not_hold_the_tailnet() {
    let mut d = Dialer::new();
    let tail = endpoint(ip("100.101.102.103"));
    d.set_want(0, true).unwrap();
    d.seen(0, tail).unwrap();
    d.seen(0, lan(189)).unwrap();
    assert_eq!(d.poll(0, &Routes).unwrap(), vec![lan(189)]);
    d.failed(2_500, lan(189)).unwrap(); // a stale DNS-SD record: next try at 3.5 s
    assert_eq!(d.poll(3_000, &Routes).unwrap(), vec![tail]);
    assert_eq!(d.poll(3_500, &Routes).unwrap(), vec![lan(189)], "the LAN is still tried");
}

/// Review ORD-01: a ready LAN connection does not hold the tailnet back. While
/// it is fresh the daemon wants no session; once WANT is 1 again it is stale
/// (the phone left the Wi-Fi without a FIN) or belongs to another account.
#[test]
fn t17_a_ready_lan_connection_does_not_hold_the_tailnet() {
    let mut d = Dialer::new();
    let tail = endpoint(ip("100.101.102.103"));
    d.set_want(0, true).unwrap();
    d.seen(0, tail).unwrap();
    d.seen(0, lan(189)).unwrap();
    assert_eq!(d.poll(0, &Routes).unwrap(), vec![lan(189)]);
    d.connected(100, lan(189)).unwrap();
    d.ready(lan(189)).unwrap();
    assert_eq!(d.on_lan_ready(100).unwrap(), vec![]);
    d.set_want(200, false).unwrap();
    d.set_want(20_000, true).unwrap(); // the LAN session went stale
    assert_eq!(d.poll(23_000, &Routes).unwrap(), vec![tail]);
}

/// A LAN READY closes tailnet connections that are not ready yet, with no
/// backoff and the failure count reset (review ORD-04); a ready tailnet
/// connection (another account's session) is kept (review ORD-01).
#[test]
fn t17_lan_ready_closes_only_tailnet_connections_not_yet_ready() {
    let mut d = Dialer::new();
    let a = endpoint(ip("100.101.102.103"));
    let b = endpoint(ip("100.70.1.2"));
    d.set_want(0, true).unwrap();
    d.seen(0, a).unwrap();
    d.seen(0, b).unwrap();
    assert_eq!(d.poll(3_000, &Routes).unwrap(), vec![a, b]);
    d.failed(3_100, a).unwrap(); // one failure before: next try at 4.1 s
    assert_eq!(d.poll(4_100, &Routes).unwrap(), vec![a]);
    d.connected(4_200, a).unwrap();
    d.connected(3_200, b).unwrap();
    d.ready(b).unwrap();
    assert_eq!(d.on_lan_ready(4_300).unwrap(), vec![a], "only the one not ready");
    assert_eq!(d.backoff_until(a), Ok(Some(0)), "no backoff");
    assert_eq!(d.poll(4_300, &Routes).unwrap(), vec![a], "idle again, dialled while wanted");
    d.failed(4_400, a).unwrap();
    assert_eq!(d.backoff_until(a), Ok(Some(5_400)), "failures were reset: 1 s, not 4 s");
}

/// Review ORD-02: a tailnet dial still in progress at a LAN READY stays a dial
/// (never dialled twice) and, when it connects, is dropped without OPENED; it
/// adds no backoff whether it connects or fails.
#[test]
fn t17_a_tailnet_dial_in_progress_at_lan_ready_is_dropped_when_it_ends() {
    let mut d = Dialer::new();
    let tail = endpoint(ip("100.101.102.103"));
    d.set_want(0, true).unwrap();
    d.seen(0, tail).unwrap();
    assert_eq!(d.poll(3_000, &Routes).unwrap(), vec![tail]);
    assert_eq!(d.on_lan_ready(3_500).unwrap(), vec![], "a dial has no connection to close yet");
    assert_eq!(d.poll(3_600, &Routes).unwrap(), vec![], "still in progress: not dialled twice");
    assert!(d.take_preempted(tail), "its connection is dropped without OPENED");
    assert!(!d.take_preempted(tail), "once");
    assert_eq!(d.backoff_until(tail), Ok(Some(0)));
    // The same when the dial fails instead.
    assert_eq!(d.poll(4_000, &Routes).unwrap(), vec![tail]);
    d.on_lan_ready(4_100).unwrap();
    d.failed(4_200, tail).unwrap();
    assert_eq!(d.backoff_until(tail), Ok(Some(0)), "a preempted dial that fails adds no backoff");
}

// ------------------------------------------- revision 44: Bluetooth goes first

/// While Bluetooth has its first chance (§9.3), neither the LAN nor the tailnet
/// is dialled; the LAN goes at once when it ends, the tailnet 3 s after that.
#[test]
fn t17_bluetooth_first_holds_the_lan_and_the_tailnet() {
    let mut d = Dialer::new();
    let tail = endpoint(ip("100.101.102.103"));
    d.set_want(0, true).unwrap();
    d.seen(0, tail).unwrap();
    d.seen(0, lan(189)).unwrap();
    d.set_held(0, true);
    assert_eq!(d.poll(0, &Routes).unwrap(), vec![]);
    assert_eq!(d.poll(7_999, &Routes).unwrap(), vec![], "not even the tailnet after 3 s");
    d.set_held(8_000, false);
    assert_eq!(d.poll(8_000, &Routes).unwrap(), vec![lan(189)], "the LAN at once");
    d.failed(8_100, lan(189)).unwrap();
    assert_eq!(d.poll(10_999, &Routes).unwrap(), vec![lan(189)], "the LAN again after its backoff");
    d.failed(10_999, lan(189)).unwrap();
    assert_eq!(d.poll(11_000, &Routes).unwrap(), vec![tail], "the tailnet 3 s after the LAN could dial");
}

#[test]
fn t17_the_tailnet_counts_three_seconds_from_when_the_lan_may_dial() {
    let mut d = Dialer::new();
    let tail = endpoint(ip("100.101.102.103"));
    d.set_want(0, true).unwrap();
    d.seen(0, tail).unwrap();
    d.set_held(0, true);
    d.set_held(1_000, false); // no BlueZ: Bluetooth let go after 1 s
    assert_eq!(d.poll(3_999, &Routes).unwrap(), vec![]);
    assert_eq!(d.poll(4_000, &Routes).unwrap(), vec![tail]);
    // A later WANT with no Bluetooth hold: 3 s from that WANT, as in revision 43.
    d.failed(4_100, tail).unwrap();
    d.set_want(5_000, false).unwrap();
    d.set_want(20_000, true).unwrap();
    d.set_held(20_000, false);
    assert_eq!(d.poll(22_999, &Routes).unwrap(), vec![]);
    assert_eq!(d.poll(23_000, &Routes).unwrap(), vec![tail]);
}

#[test]
fn t17_a_hold_does_not_stop_a_dial_already_in_progress() {
    let mut d = Dialer::new();
    d.set_want(0, true).unwrap();
    d.seen(0, lan(189)).unwrap();
    assert_eq!(d.poll(0, &Routes).unwrap(), vec![lan(189)]);
    d.set_held(100, true);
    d.connected(200, lan(189)).unwrap();
    d.ready(lan(189)).unwrap();
    assert_eq!(d.poll(300, &Routes).unwrap(), vec![]);
}

/// A Bluetooth READY closes every TCP connection not yet ready, LAN or tailnet,
/// and drops every TCP dial in progress, without backoff; a ready TCP
/// connection (another enrollment's session) is kept.
#[test]
fn t17_bluetooth_ready_closes_tcp_connections_not_yet_ready() {
    let mut d = Dialer::new();
    d.set_want(0, true).unwrap();
    d.seen(0, lan(1)).unwrap();
    d.seen(0, lan(2)).unwrap();
    assert_eq!(d.poll(0, &Routes).unwrap(), vec![lan(1), lan(2)]);
    d.connected(100, lan(1)).unwrap();
    d.connected(100, lan(2)).unwrap();
    d.ready(lan(2)).unwrap();
    d.failed(50, lan(1)).unwrap(); // ignored: lan(1) is connected, not dialling
    assert_eq!(d.on_ble_ready(200).unwrap(), vec![lan(1)], "only the one not ready");
    assert_eq!(d.backoff_until(lan(1)), Ok(Some(0)), "no backoff");
    // A tailnet connection not yet ready is closed the same way.
    let mut d = Dialer::new();
    let tail = endpoint(ip("100.101.102.103"));
    d.set_want(0, true).unwrap();
    d.seen(0, tail).unwrap();
    assert_eq!(d.poll(3_000, &Routes).unwrap(), vec![tail]);
    d.connected(3_100, tail).unwrap();
    assert_eq!(d.on_ble_ready(3_200).unwrap(), vec![tail]);
    assert_eq!(d.backoff_until(tail), Ok(Some(0)));
}

#[test]
fn t17_a_tcp_dial_in_progress_at_bluetooth_ready_is_dropped_when_it_ends() {
    let mut d = Dialer::new();
    d.set_want(0, true).unwrap();
    d.seen(0, lan(189)).unwrap();
    assert_eq!(d.poll(0, &Routes).unwrap(), vec![lan(189)]);
    assert_eq!(d.on_ble_ready(500).unwrap(), vec![], "a dial has no connection to close yet");
    assert_eq!(d.poll(600, &Routes).unwrap(), vec![], "still in progress: not dialled twice");
    assert!(d.take_preempted(lan(189)), "its connection is dropped without OPENED");
    assert!(!d.take_preempted(lan(189)), "once");
    assert_eq!(d.backoff_until(lan(189)), Ok(Some(0)));
    // A tailnet dial, and one that fails instead of connecting.
    let mut d = Dialer::new();
    let tail = endpoint(ip("100.101.102.103"));
    d.set_want(0, true).unwrap();
    d.seen(0, tail).unwrap();
    assert_eq!(d.poll(3_000, &Routes).unwrap(), vec![tail]);
    d.on_ble_ready(3_100).unwrap();
    d.failed(3_200, tail).unwrap();
    assert_eq!(d.backoff_until(tail), Ok(Some(0)), "a preempted dial that fails adds no backoff");
}
