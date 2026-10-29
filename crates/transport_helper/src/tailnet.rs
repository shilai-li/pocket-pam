//! The Tailscale tailnet carrier in the helper (docs/protocol_v2.md §9.4,
//! ADR 0017). The address rule and the peer file are shared with
//! `pocket-pam-ctl` ([`transport_codec::tailnet`]); this adds the endpoint
//! form and the route rule checked immediately before each dial. A tailnet
//! endpoint is an ordinary §9.2 endpoint with the fixed port and no interface:
//! the kernel chooses the interface at dial time, and [`route_ok`] decides
//! whether it may be used.

use std::net::{IpAddr, Ipv4Addr};

pub use transport_codec::tailnet::{
    check_file_meta, is_tailnet, parse_ipv4, parse_peer_file, read_peer_file, PeerFileError, MAX_FILE_BYTES, MAX_PEERS,
    PEER_FILE, PORT,
};

use crate::endpoints::{Endpoint, Interface, Route};

/// The interface index of a tailnet endpoint: none (the kernel chooses at
/// dial time). No interface has index 0, so DNS-SD never yields one.
pub const NO_INTERFACE: u32 = 0;

/// The §9.2 endpoint for a listed peer: the fixed port, no interface.
pub fn endpoint(a: Ipv4Addr) -> Endpoint {
    Endpoint { addr: IpAddr::V4(a), port: PORT, ifindex: NO_INTERFACE }
}

/// The check immediately before a tailnet dial (§9.4), on the kernel's route
/// for the address and a fresh read of the interfaces: the address is a
/// tailnet address and not one of the host's own; the route has no gateway;
/// and its output interface exists and holds an IPv4 tailnet address.
pub fn route_ok(a: Ipv4Addr, route: &Route, interfaces: &[Interface]) -> bool {
    if !is_tailnet(a) || route.via_gateway {
        return false;
    }
    if interfaces.iter().any(|i| i.v4.iter().any(|&(own, _)| own == a)) {
        return false;
    }
    interfaces
        .iter()
        .find(|i| i.index == route.ifindex)
        .is_some_and(|i| i.v4.iter().any(|&(own, _)| is_tailnet(own)))
}
