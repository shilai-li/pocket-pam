//! Endpoint validation before dialling, docs/protocol_v2.md §15 T15 (§9.2).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use transport_helper::endpoints::{route_ok, src_on_link, validate, Endpoint, Interface, Reject, Route};

const WLAN: u32 = 3;
const ETH: u32 = 2;

fn interfaces() -> Vec<Interface> {
    vec![
        Interface {
            index: WLAN,
            v4: vec![(Ipv4Addr::new(192, 168, 0, 20), 24)],
            v6: vec![
                ("fe80::1".parse().unwrap(), 64),
                ("2001:db8:10::20".parse().unwrap(), 64),
            ],
        },
        Interface { index: ETH, v4: vec![(Ipv4Addr::new(10, 0, 0, 5), 16)], v6: vec![] },
    ]
}

fn ep(addr: &str, ifindex: u32) -> Endpoint {
    Endpoint { addr: addr.parse::<IpAddr>().unwrap(), port: 47860, ifindex }
}

#[test]
fn t15_endpoints_accepted() {
    let ifs = interfaces();
    for (e, what) in [
        (ep("192.168.0.50", WLAN), "IPv4 in the arrival interface's subnet"),
        (ep("fe80::abcd", WLAN), "IPv6 link-local, scoped to the arrival interface"),
        (ep("2001:db8:10::189", WLAN), "IPv6 in an on-link prefix of the arrival interface"),
        (ep("10.0.200.7", ETH), "a /16 on another interface"),
    ] {
        assert_eq!(validate(&e, &ifs), Ok(Ok(())), "{what}");
    }
}

#[test]
fn t15_endpoints_rejected() {
    let ifs = interfaces();
    let mut zero_port = ep("192.168.0.50", WLAN);
    zero_port.port = 0;
    let cases = [
        (ep("192.168.0.50", 9), Reject::UnknownInterface, "unknown interface"),
        (zero_port, Reject::Port, "port 0"),
        (ep("0.0.0.0", WLAN), Reject::Unspecified, "IPv4 unspecified"),
        (ep("::", WLAN), Reject::Unspecified, "IPv6 unspecified"),
        (ep("127.0.0.1", WLAN), Reject::Loopback, "IPv4 loopback"),
        (ep("::1", WLAN), Reject::Loopback, "IPv6 loopback"),
        (ep("224.0.0.251", WLAN), Reject::Multicast, "IPv4 multicast"),
        (ep("ff02::fb", WLAN), Reject::Multicast, "IPv6 multicast"),
        (ep("255.255.255.255", WLAN), Reject::Broadcast, "limited broadcast"),
        (ep("192.168.0.255", WLAN), Reject::Broadcast, "the subnet's broadcast"),
        (ep("192.168.0.20", WLAN), Reject::Own, "the host's own IPv4 address"),
        (ep("2001:db8:10::20", WLAN), Reject::Own, "the host's own IPv6 address"),
        (ep("10.0.0.5", WLAN), Reject::Own, "the host's own address on another interface"),
        (ep("10.0.200.7", WLAN), Reject::OffLink, "on-link for another interface, not the arrival one"),
        (ep("192.168.11.5", WLAN), Reject::OffLink, "another subnet"),
        (ep("8.8.8.8", WLAN), Reject::OffLink, "a routed address"),
        (ep("2001:db8:99::1", WLAN), Reject::OffLink, "an IPv6 prefix that is not on-link"),
        (ep("fe80::abcd", ETH), Reject::OffLink, "link-local on an interface without IPv6"),
    ];
    for (e, want, what) in cases {
        assert_eq!(validate(&e, &ifs), Ok(Err(want)), "{what}");
    }
    // Precedence (§9.2 check order): the first failing check names the reason.
    let mut multicast_port_0 = ep("224.0.0.251", WLAN);
    multicast_port_0.port = 0;
    for (e, want, what) in [
        (ep("127.0.0.1", 9), Reject::UnknownInterface, "unknown interface before loopback"),
        (multicast_port_0, Reject::Port, "port before multicast"),
        (ep("0.0.0.0", ETH), Reject::Unspecified, "unspecified before off-link"),
        (ep("192.168.0.20", ETH), Reject::Own, "own before off-link"),
    ] {
        assert_eq!(validate(&e, &ifs), Ok(Err(want)), "{what}");
    }
    // IPv4-mapped IPv6 never passes, whatever it maps to.
    for mapped in ["::ffff:192.168.0.50", "::ffff:127.0.0.1"] {
        let r = validate(&ep(mapped, WLAN), &ifs);
        assert!(matches!(r, Ok(Err(_))), "{mapped}: {r:?}");
    }
    let _ = Ipv6Addr::LOCALHOST;
}

#[test]
fn t15_route_recheck_before_dial() {
    let e = ep("192.168.0.50", WLAN);
    assert_eq!(route_ok(&e, &Route { ifindex: WLAN, via_gateway: false }), Ok(true));
    assert_eq!(route_ok(&e, &Route { ifindex: WLAN, via_gateway: true }), Ok(false), "via a gateway");
    assert_eq!(route_ok(&e, &Route { ifindex: ETH, via_gateway: false }), Ok(false), "another interface");
}

#[test]
fn zero_prefix_is_rejected() {
    let ifs = vec![Interface {
        index: 5,
        v4: vec![(Ipv4Addr::new(192, 168, 0, 1), 0)],
        v6: vec![("2001:db8::1".parse().unwrap(), 0)],
    }];
    assert_eq!(validate(&ep("8.8.8.8", 5), &ifs), Ok(Err(Reject::OffLink)));
    assert_eq!(validate(&ep("2001:db8:99::1", 5), &ifs), Ok(Err(Reject::OffLink)));
}

#[test]
fn mdns_source_must_be_on_link() {
    let ifs = interfaces();
    assert!(src_on_link(Ipv4Addr::new(192, 168, 0, 50), WLAN, &ifs));
    assert!(!src_on_link(Ipv4Addr::new(10, 0, 200, 7), WLAN, &ifs), "different interface");
    assert!(!src_on_link(Ipv4Addr::new(198, 51, 100, 1), WLAN, &ifs), "routed address");
    assert!(!src_on_link(Ipv4Addr::LOCALHOST, WLAN, &ifs), "loopback");
    assert!(!src_on_link(Ipv4Addr::UNSPECIFIED, WLAN, &ifs), "unspecified");
    assert!(!src_on_link(Ipv4Addr::new(224, 0, 0, 251), WLAN, &ifs), "multicast");
    assert!(!src_on_link(Ipv4Addr::BROADCAST, WLAN, &ifs), "limited broadcast");
    assert!(!src_on_link(Ipv4Addr::new(192, 168, 0, 255), WLAN, &ifs), "subnet broadcast");
    assert!(!src_on_link(Ipv4Addr::new(192, 168, 0, 50), 9, &ifs), "unknown interface");
    let zero_if = vec![Interface { index: 5, v4: vec![(Ipv4Addr::new(192, 168, 0, 1), 0)], v6: vec![] }];
    assert!(!src_on_link(Ipv4Addr::new(8, 8, 8, 8), 5, &zero_if), "/0 prefix rejected");
}
