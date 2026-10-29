//! Which resolved DNS-SD endpoints may be dialled (§9.2).

use crate::HelperError;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// One of the host's interfaces with its own addresses and prefix lengths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interface {
    pub index: u32,
    pub v4: Vec<(Ipv4Addr, u8)>,
    pub v6: Vec<(Ipv6Addr, u8)>,
}

/// A numeric endpoint: address, port, and the interface the DNS-SD answer
/// arrived on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Endpoint {
    pub addr: IpAddr,
    pub port: u16,
    pub ifindex: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    UnknownInterface,
    Port,
    Unspecified,
    Loopback,
    Multicast,
    Broadcast,
    Own,
    OffLink,
    /// An IPv4-mapped IPv6 address (`::ffff:a.b.c.d`), refused whatever it maps to.
    Mapped,
}

/// The kernel's route to an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Route {
    pub ifindex: u32,
    pub via_gateway: bool,
}

/// The kernel's routing table, as the dialer sees it just before a dial.
pub trait RouteTable {
    /// The route a connection to `ep` would take.
    fn route(&self, ep: &Endpoint) -> Option<Route>;
}

/// Whether `ep` may be kept as a candidate, given the host's interfaces.
/// The checks run in the §9.2 order and the first failure names the reason:
/// interface, port, IPv4-mapped, unspecified, loopback, multicast, broadcast,
/// own address (on any interface), on-link for the arrival interface.
pub fn validate(ep: &Endpoint, interfaces: &[Interface]) -> Result<Result<(), Reject>, HelperError> {
    let Some(iface) = interfaces.iter().find(|i| i.index == ep.ifindex) else {
        return Ok(Err(Reject::UnknownInterface));
    };
    if ep.port == 0 {
        return Ok(Err(Reject::Port));
    }
    let check = match ep.addr {
        IpAddr::V4(a) => check_v4(a, iface, interfaces),
        IpAddr::V6(a) => check_v6(a, iface, interfaces),
    };
    Ok(check)
}

fn v4_mask(prefix: u8) -> u32 {
    if prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(prefix.min(32))) }
}

fn v6_mask(prefix: u8) -> u128 {
    if prefix == 0 { 0 } else { u128::MAX << (128 - u32::from(prefix.min(128))) }
}

fn check_v4(a: Ipv4Addr, iface: &Interface, all: &[Interface]) -> Result<(), Reject> {
    let bits = u32::from(a);
    if a.is_unspecified() {
        return Err(Reject::Unspecified);
    }
    if a.is_loopback() {
        return Err(Reject::Loopback);
    }
    if a.is_multicast() {
        return Err(Reject::Multicast);
    }
    // Limited broadcast, or a directed broadcast of one of the interface's
    // subnets (a /31 or /32 has none; a /0 prefix is ignored).
    let directed = iface.v4.iter().any(|&(net, p)| (1..=30).contains(&p) && bits == u32::from(net) | !v4_mask(p));
    if a.is_broadcast() || directed {
        return Err(Reject::Broadcast);
    }
    if all.iter().any(|i| i.v4.iter().any(|&(own, _)| own == a)) {
        return Err(Reject::Own);
    }
    let on_link = iface.v4.iter().any(|&(net, p)| p > 0 && (bits ^ u32::from(net)) & v4_mask(p) == 0);
    if on_link { Ok(()) } else { Err(Reject::OffLink) }
}

/// Whether an mDNS packet's IPv4 source address is on-link for `ifindex`
/// (rejecting off-link unicast UDP/5353 injection).
pub fn src_on_link(src: Ipv4Addr, ifindex: u32, interfaces: &[Interface]) -> bool {
    let Some(iface) = interfaces.iter().find(|i| i.index == ifindex) else {
        return false;
    };
    if src.is_unspecified() || src.is_loopback() || src.is_multicast() || src.is_broadcast() {
        return false;
    }
    let bits = u32::from(src);
    let directed = iface.v4.iter().any(|&(net, p)| (1..=30).contains(&p) && bits == u32::from(net) | !v4_mask(p));
    if directed {
        return false;
    }
    iface.v4.iter().any(|&(net, p)| p > 0 && (bits ^ u32::from(net)) & v4_mask(p) == 0)
}

fn check_v6(a: Ipv6Addr, iface: &Interface, all: &[Interface]) -> Result<(), Reject> {
    if a.to_ipv4_mapped().is_some() {
        return Err(Reject::Mapped);
    }
    if a.is_unspecified() {
        return Err(Reject::Unspecified);
    }
    if a.is_loopback() {
        return Err(Reject::Loopback);
    }
    if a.is_multicast() {
        return Err(Reject::Multicast);
    }
    if all.iter().any(|i| i.v6.iter().any(|&(own, _)| own == a)) {
        return Err(Reject::Own);
    }
    let bits = u128::from(a);
    let link_local = bits >> 118 == 0x3fa; // fe80::/10
    let on_link = if link_local {
        !iface.v6.is_empty() // dialled with this interface as its scope
    } else {
        iface.v6.iter().any(|&(net, p)| p > 0 && (bits ^ u128::from(net)) & v6_mask(p) == 0)
    };
    if on_link { Ok(()) } else { Err(Reject::OffLink) }
}

/// The check immediately before a dial: the route leaves through the
/// endpoint's interface with no gateway.
pub fn route_ok(ep: &Endpoint, route: &Route) -> Result<bool, HelperError> {
    Ok(route.ifindex == ep.ifindex && !route.via_gateway)
}
