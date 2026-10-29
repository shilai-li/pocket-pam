//! The route check's input (§9.2): the kernel's effective
//! route to the address, asked with RTM_GETROUTE as `ip route get` does, so
//! policy routing counts. Replies are parsed strictly; anything but a unicast
//! route for this request is no route.

use std::net::{IpAddr, Ipv4Addr};
use transport_helper::endpoints::{Endpoint, Route};
use transport_helper::sys::{interfaces, kernel_route_ok, parse_route_reply, route_request, tailnet_dial_interface};

const RTM_NEWROUTE: u16 = 24;
const NLMSG_ERROR: u16 = 2;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_TABLE: u16 = 15;
const RTA_VIA: u16 = 18;

fn attr(kind: u16, data: &[u8]) -> Vec<u8> {
    let mut v = ((4 + data.len()) as u16).to_ne_bytes().to_vec();
    v.extend_from_slice(&kind.to_ne_bytes());
    v.extend_from_slice(data);
    while !v.len().is_multiple_of(4) {
        v.push(0);
    }
    v
}

fn message(kind: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
    let mut v = ((16 + payload.len()) as u32).to_ne_bytes().to_vec();
    v.extend_from_slice(&kind.to_ne_bytes());
    v.extend_from_slice(&0u16.to_ne_bytes());
    v.extend_from_slice(&seq.to_ne_bytes());
    v.extend_from_slice(&0u32.to_ne_bytes());
    v.extend_from_slice(payload);
    v
}

/// An RTM_NEWROUTE reply: rtmsg with route type `rtype`, then attributes.
fn route(seq: u32, rtype: u8, attrs: &[Vec<u8>]) -> Vec<u8> {
    let mut p = vec![libc::AF_INET as u8, 32, 0, 0, 254, 0, 0, rtype, 0, 0, 0, 0];
    for a in attrs {
        p.extend_from_slice(a);
    }
    message(RTM_NEWROUTE, seq, &p)
}

#[test]
fn route_replies() {
    let oif = attr(RTA_OIF, &3u32.to_ne_bytes());
    let table = attr(RTA_TABLE, &254u32.to_ne_bytes());
    let gw = attr(RTA_GATEWAY, &[192, 168, 0, 1]);
    let via = attr(RTA_VIA, &[10, 0, 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    assert_eq!(parse_route_reply(&route(7, 1, &[table.clone(), oif.clone()]), 7), Some(Route { ifindex: 3, via_gateway: false }), "on-link");
    assert_eq!(parse_route_reply(&route(7, 1, &[gw, oif.clone()]), 7), Some(Route { ifindex: 3, via_gateway: true }), "via a gateway");
    assert_eq!(parse_route_reply(&route(7, 1, &[via, oif.clone()]), 7), Some(Route { ifindex: 3, via_gateway: true }), "via RTA_VIA nexthop");
    assert_eq!(parse_route_reply(&route(7, 2, std::slice::from_ref(&oif)), 7), None, "RTN_LOCAL: the host's own address");
    assert_eq!(parse_route_reply(&route(7, 3, std::slice::from_ref(&oif)), 7), None, "RTN_BROADCAST");
    assert_eq!(parse_route_reply(&route(7, 1, &[table]), 7), None, "no output interface");
    assert_eq!(parse_route_reply(&route(8, 1, std::slice::from_ref(&oif)), 7), None, "another request's reply");
    let unreachable = message(NLMSG_ERROR, 7, &(-libc::ENETUNREACH).to_ne_bytes());
    assert_eq!(parse_route_reply(&unreachable, 7), None, "no route");
    let full = route(7, 1, &[oif]);
    for cut in [0, 15, 20, full.len() - 1] {
        assert_eq!(parse_route_reply(&full[..cut], 7), None, "truncated at {cut}");
    }
    let mut bad_attr = route(7, 1, &[]);
    bad_attr.extend_from_slice(&[64, 0, 4, 0, 3, 0, 0, 0]); // attribute longer than the message
    let len = bad_attr.len() as u32;
    bad_attr[..4].copy_from_slice(&len.to_ne_bytes());
    assert_eq!(parse_route_reply(&bad_attr, 7), None, "attribute past the end");
}

/// The lookup carries the connection's context, as the dial's
/// socket will have it: bound to the endpoint's interface (RTA_OIF), TCP
/// (RTA_IP_PROTO), and the destination port (RTA_DPORT), so policy rules
/// that match any of them count.
#[test]
fn route_request_shape() {
    let r = route_request(Ipv4Addr::new(192, 168, 0, 189), 47860, 3, 9);
    assert_eq!(r.len(), 60);
    assert_eq!(u32::from_ne_bytes(r[0..4].try_into().unwrap()), 60);
    assert_eq!(u16::from_ne_bytes(r[4..6].try_into().unwrap()), 26, "RTM_GETROUTE");
    assert_eq!(u16::from_ne_bytes(r[6..8].try_into().unwrap()), 1, "NLM_F_REQUEST");
    assert_eq!(u32::from_ne_bytes(r[8..12].try_into().unwrap()), 9);
    assert_eq!(&r[16..18], &[libc::AF_INET as u8, 32], "IPv4, a /32 destination");
    let attrs = [
        attr(1, &[192, 168, 0, 189]),       // RTA_DST
        attr(RTA_OIF, &3u32.to_ne_bytes()), // the bound interface
        attr(27, &[libc::IPPROTO_TCP as u8]), // RTA_IP_PROTO
        attr(29, &47860u16.to_be_bytes()),  // RTA_DPORT, network order
    ]
    .concat();
    assert_eq!(&r[28..], &attrs[..]);
}

/// Every byte inside the message must belong to a whole
/// attribute; a trailing partial one makes the reply malformed.
#[test]
fn trailing_partial_attribute() {
    let mut msg = route(7, 1, &[attr(RTA_OIF, &1u32.to_ne_bytes())]);
    msg.push(0xff);
    let len = msg.len() as u32;
    msg[..4].copy_from_slice(&len.to_ne_bytes());
    assert_eq!(parse_route_reply(&msg, 7), None);
}

/// Against this machine's kernel: the loopback address is local, never a
/// route to dial, and an interface that does not exist fails; IPv6 is not
/// dialled in version 1.
#[test]
fn kernel_lookup() {
    let lo = Endpoint { addr: IpAddr::V4(Ipv4Addr::LOCALHOST), port: 47860, ifindex: 1 };
    assert!(!kernel_route_ok(&lo));
    assert!(!kernel_route_ok(&Endpoint { addr: IpAddr::V4(Ipv4Addr::new(192, 168, 0, 189)), port: 47860, ifindex: 999_999 }));
    assert!(!kernel_route_ok(&Endpoint { addr: "fe80::1".parse().unwrap(), port: 47860, ifindex: 1 }));

    // And it can say yes: another address on a subnet of one of this
    // machine's non-loopback interfaces is on-link (when there is one).
    let mut candidates = 0;
    let mut accepted = 0;
    for i in interfaces() {
        for (a, prefix) in i.v4 {
            if a.is_loopback() || prefix == 0 || prefix > 30 {
                continue;
            }
            let mask = u32::MAX << (32 - prefix);
            let net = u32::from(a) & mask;
            let other = (1..4).map(|k| net + k).find(|&x| x != u32::from(a)).expect("a /30 or larger");
            candidates += 1;
            let ep = Endpoint { addr: IpAddr::V4(Ipv4Addr::from(other)), port: 47860, ifindex: i.index };
            accepted += usize::from(kernel_route_ok(&ep));
        }
    }
    assert!(candidates == 0 || accepted > 0, "no on-link address accepted on any of {candidates} subnets");
}

/// §9.4: a tailnet dial asks the kernel which interface it would use, so the
/// lookup has no RTA_OIF; it still carries TCP and the port, so policy rules
/// (Tailscale's table 52) count.
#[test]
fn t17_route_request_without_an_interface() {
    let r = route_request(Ipv4Addr::new(100, 101, 102, 103), 47861, 0, 4);
    assert_eq!(r.len(), 52);
    assert_eq!(u32::from_ne_bytes(r[0..4].try_into().unwrap()), 52);
    let attrs = [
        attr(1, &[100, 101, 102, 103]),       // RTA_DST
        attr(27, &[libc::IPPROTO_TCP as u8]), // RTA_IP_PROTO
        attr(29, &47861u16.to_be_bytes()),    // RTA_DPORT
    ]
    .concat();
    assert_eq!(&r[28..], &attrs[..]);
}

/// Against this machine's kernel: loopback, a LAN address, and the service
/// address never yield a tailnet interface.
#[test]
fn t17_kernel_tailnet_lookup_refuses_non_tailnet_routes() {
    assert_eq!(tailnet_dial_interface(Ipv4Addr::LOCALHOST), None);
    assert_eq!(tailnet_dial_interface(Ipv4Addr::new(192, 168, 0, 189)), None);
    assert_eq!(tailnet_dial_interface(Ipv4Addr::new(100, 100, 100, 100)), None);
}
