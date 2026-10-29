//! The helper's view of the host network (docs/protocol_v2.md §9.2): its
//! interfaces, the kernel's route to an address, and a multicast DNS socket that reports the
//! interface each packet arrived on. Version 1 of the helper dials IPv4
//! only; the endpoint rules also cover IPv6 for a later version.

use std::ffi::CStr;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use crate::endpoints::{route_ok, validate, Endpoint, Interface, Route};
use crate::mdns::{MDNS_PORT, MDNS_V4};
use crate::tailnet;

/// Every interface that is up, with its IPv4 and IPv6 addresses.
pub fn interfaces() -> Vec<Interface> {
    let mut out: Vec<Interface> = Vec::new();
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills `head`; freed below.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return out;
    }
    let mut cur = head;
    while !cur.is_null() {
        // SAFETY: `cur` walks the list getifaddrs returned.
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        if ifa.ifa_addr.is_null() || ifa.ifa_flags & libc::IFF_UP as u32 == 0 {
            continue;
        }
        // SAFETY: ifa_name is a NUL-terminated string.
        let index = unsafe { libc::if_nametoindex(ifa.ifa_name) };
        if index == 0 {
            continue;
        }
        let entry = match out.iter_mut().position(|i| i.index == index) {
            Some(p) => &mut out[p],
            None => {
                out.push(Interface { index, v4: vec![], v6: vec![] });
                out.last_mut().expect("just pushed")
            }
        };
        // SAFETY: the family says which sockaddr type the pointers hold.
        unsafe {
            match i32::from((*ifa.ifa_addr).sa_family) {
                libc::AF_INET => {
                    let a = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                    let addr = Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr));
                    let prefix = if ifa.ifa_netmask.is_null() {
                        32
                    } else {
                        u32::from_be((*(ifa.ifa_netmask as *const libc::sockaddr_in)).sin_addr.s_addr).count_ones() as u8
                    };
                    entry.v4.push((addr, prefix));
                }
                libc::AF_INET6 => {
                    let a = &*(ifa.ifa_addr as *const libc::sockaddr_in6);
                    let prefix = if ifa.ifa_netmask.is_null() {
                        128
                    } else {
                        let m = &*(ifa.ifa_netmask as *const libc::sockaddr_in6);
                        m.sin6_addr.s6_addr.iter().map(|b| b.count_ones()).sum::<u32>() as u8
                    };
                    entry.v6.push((a.sin6_addr.s6_addr.into(), prefix));
                }
                _ => {}
            }
        }
    }
    // SAFETY: `head` came from getifaddrs.
    unsafe { libc::freeifaddrs(head) };
    out
}

const RTM_NEWROUTE: u16 = 24;
const RTM_GETROUTE: u16 = 26;
const NLM_F_REQUEST: u16 = 1;
const NLMSG_ERROR: u16 = 2;
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_VIA: u16 = 18;
const RTA_IP_PROTO: u16 = 27;
const RTA_DPORT: u16 = 29;
const RTN_UNICAST: u8 = 1;

/// An RTM_GETROUTE request for a TCP connection to `dst`:`port` from a
/// socket bound to interface `oif`: the context the dial's socket will have,
/// so policy rules matching the interface, protocol, or port count (as
/// `ip route get <dst> oif <dev> ipproto tcp dport <port>`).
/// An `oif` of 0 leaves the interface out, for the kernel to choose (§9.4).
pub fn route_request(dst: Ipv4Addr, port: u16, oif: u32, seq: u32) -> Vec<u8> {
    let mut v = Vec::with_capacity(60);
    v.extend_from_slice(&0u32.to_ne_bytes()); // the length, set below
    v.extend_from_slice(&RTM_GETROUTE.to_ne_bytes());
    v.extend_from_slice(&NLM_F_REQUEST.to_ne_bytes());
    v.extend_from_slice(&seq.to_ne_bytes());
    v.extend_from_slice(&0u32.to_ne_bytes());
    // rtmsg: family, dst_len, src_len, tos, table, protocol, scope, type, flags.
    v.extend_from_slice(&[libc::AF_INET as u8, 32, 0, 0, 0, 0, 0, 0]);
    v.extend_from_slice(&0u32.to_ne_bytes());
    let mut attr = |kind: u16, data: &[u8]| {
        v.extend_from_slice(&((4 + data.len()) as u16).to_ne_bytes());
        v.extend_from_slice(&kind.to_ne_bytes());
        v.extend_from_slice(data);
        v.resize(v.len().next_multiple_of(4), 0);
    };
    attr(RTA_DST, &dst.octets());
    if oif != 0 {
        attr(RTA_OIF, &oif.to_ne_bytes());
    }
    attr(RTA_IP_PROTO, &[libc::IPPROTO_TCP as u8]);
    attr(RTA_DPORT, &port.to_be_bytes());
    let len = v.len() as u32;
    v[..4].copy_from_slice(&len.to_ne_bytes());
    v
}

/// The route in an RTM_GETROUTE reply to request `seq`: its output
/// interface and whether it goes through a gateway. Anything but a unicast
/// route with an output interface (an error, a local or broadcast address, a
/// malformed or foreign message) is no route.
pub fn parse_route_reply(msg: &[u8], seq: u32) -> Option<Route> {
    let u16_at = |p: usize| Some(u16::from_ne_bytes(msg.get(p..p + 2)?.try_into().ok()?));
    let u32_at = |p: usize| Some(u32::from_ne_bytes(msg.get(p..p + 4)?.try_into().ok()?));
    let len = u32_at(0)? as usize;
    if len < 28 || len > msg.len() || u32_at(8)? != seq || u16_at(4)? != RTM_NEWROUTE {
        return None;
    }
    if msg[16] != libc::AF_INET as u8 || msg[23] != RTN_UNICAST {
        return None;
    }
    let (mut oif, mut gateway) = (None, false);
    let mut p = 28;
    while p + 4 <= len {
        let alen = usize::from(u16_at(p)?);
        if alen < 4 || p + alen > len {
            return None;
        }
        match u16_at(p + 2)? {
            RTA_OIF if alen == 8 => oif = Some(u32_at(p + 4)?),
            RTA_GATEWAY | RTA_VIA => gateway = true,
            _ => {}
        }
        p += (alen + 3) & !3;
    }
    // Every byte of the message belongs to a whole attribute.
    if p != len {
        return None;
    }
    oif.filter(|&i| i != 0).map(|ifindex| Route { ifindex, via_gateway: gateway })
}

fn route_get(dst: Ipv4Addr, port: u16, oif: u32) -> io::Result<Option<Route>> {
    // SAFETY: plain socket creation; the fd is owned below.
    let raw = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_ROUTE) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a fresh descriptor this function owns.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let timeout = libc::timeval { tv_sec: 1, tv_usec: 0 };
    setsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVTIMEO, &timeout)?;
    let seq = 1;
    let req = route_request(dst, port, oif, seq);
    // SAFETY: a zeroed sockaddr_nl addressed to the kernel (pid 0).
    let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    // SAFETY: `req` and `kernel` are valid for the call.
    let sent = unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            req.as_ptr().cast(),
            req.len(),
            0,
            (&kernel as *const libc::sockaddr_nl).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if sent != req.len() as isize {
        return Err(io::Error::last_os_error());
    }
    let mut buf = vec![0u8; 8192];
    // SAFETY: zeroed sockaddr_nl filled by recvfrom; we require kernel sender (nl_pid == 0).
    let mut from: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    let mut from_len = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
    // SAFETY: `buf`, `from`, and `from_len` are valid for the call.
    let n = unsafe {
        libc::recvfrom(
            fd.as_raw_fd(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            0,
            (&mut from as *mut libc::sockaddr_nl).cast(),
            &mut from_len,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    if (from_len as usize) < std::mem::size_of::<libc::sockaddr_nl>()
        || i32::from(from.nl_family) != libc::AF_NETLINK
        || from.nl_pid != 0
    {
        return Ok(None);
    }
    let reply = &buf[..n as usize];
    if reply.len() >= 6 && u16::from_ne_bytes([reply[4], reply[5]]) == NLMSG_ERROR {
        return Ok(None);
    }
    Ok(parse_route_reply(reply, seq))
}

/// The §9.2 check immediately before a dial, against the host as it is now:
/// the endpoint passes the endpoint rules on a fresh read of the interfaces,
/// and the kernel's route for the connection's context (bound to the
/// endpoint's interface, TCP, its port) is a unicast route through that
/// interface with no gateway. Local, broadcast, and unreachable addresses fail;
/// so does IPv6 in version 1. This blocks for up to 1 s on the kernel's
/// answer: run it off the async runtime.
pub fn kernel_route_ok(ep: &Endpoint) -> bool {
    let IpAddr::V4(a) = ep.addr else { return false };
    if !matches!(validate(ep, &interfaces()), Ok(Ok(()))) {
        return false;
    }
    match route_get(a, ep.port, ep.ifindex) {
        Ok(Some(route)) => route_ok(ep, &route).unwrap_or(false),
        _ => false,
    }
}

/// The §9.4 check immediately before a tailnet dial, against the host as it
/// is now: the kernel's route for a TCP connection to `a` on the tailnet port,
/// with no interface given (so policy routing, Tailscale's table 52 included,
/// chooses one), passes [`tailnet::route_ok`] on a fresh read of the
/// interfaces. Returns the interface to bind the socket to. This blocks for
/// up to 1 s on the kernel's answer: run it off the async runtime.
pub fn tailnet_dial_interface(a: Ipv4Addr) -> Option<u32> {
    if !tailnet::is_tailnet(a) {
        return None;
    }
    let route = route_get(a, tailnet::PORT, 0).ok()??;
    tailnet::route_ok(a, &route, &interfaces()).then_some(route.ifindex)
}

/// The interface's name, for binding a socket to it.
pub fn interface_name(index: u32) -> Option<Vec<u8>> {
    let mut buf = [0 as libc::c_char; libc::IF_NAMESIZE];
    // SAFETY: `buf` holds IF_NAMESIZE bytes as if_indextoname requires.
    let p = unsafe { libc::if_indextoname(index, buf.as_mut_ptr()) };
    if p.is_null() {
        return None;
    }
    // SAFETY: if_indextoname wrote a NUL-terminated name into `buf`.
    Some(unsafe { CStr::from_ptr(buf.as_ptr()) }.to_bytes().to_vec())
}

fn setsockopt<T>(fd: RawFd, level: i32, name: i32, value: &T) -> io::Result<()> {
    // SAFETY: `value` points to a T of the given size.
    let rc = unsafe {
        libc::setsockopt(fd, level, name, (value as *const T).cast(), std::mem::size_of::<T>() as libc::socklen_t)
    };
    if rc == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

/// A non-blocking UDP socket on `0.0.0.0:5353` (shared with other mDNS
/// software through `SO_REUSEPORT`), joined to 224.0.0.251 on `ifindexes`,
/// reporting each packet's arrival interface.
pub struct MdnsSocket {
    fd: OwnedFd,
}

/// Properly aligned control-message buffer for `recvmsg(2)` (`cmsghdr` requires
/// pointer alignment, 8 bytes on 64-bit Linux).
#[repr(C, align(8))]
struct CmsgBuf([u8; 64]);

/// Metadata returned with one mDNS packet from [`MdnsSocket::recv`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MdnsPacket {
    pub len: usize,
    pub ifindex: u32,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
}

impl MdnsSocket {
    pub fn open(ifindexes: &[u32]) -> io::Result<MdnsSocket> {
        // SAFETY: plain socket creation.
        let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, 0) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a new descriptor we own.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let one: libc::c_int = 1;
        setsockopt(raw, libc::SOL_SOCKET, libc::SO_REUSEADDR, &one)?;
        setsockopt(raw, libc::SOL_SOCKET, libc::SO_REUSEPORT, &one)?;
        setsockopt(raw, libc::IPPROTO_IP, libc::IP_PKTINFO, &one)?;
        setsockopt(raw, libc::IPPROTO_IP, libc::IP_MULTICAST_TTL, &255 as &libc::c_int)?;
        setsockopt(raw, libc::IPPROTO_IP, libc::IP_MULTICAST_LOOP, &0 as &libc::c_int)?;
        let addr = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: MDNS_PORT.to_be(),
            sin_addr: libc::in_addr { s_addr: 0 },
            sin_zero: [0; 8],
        };
        // SAFETY: a valid sockaddr_in.
        let rc = unsafe {
            libc::bind(raw, (&addr as *const libc::sockaddr_in).cast(), std::mem::size_of::<libc::sockaddr_in>() as u32)
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        let s = MdnsSocket { fd };
        for &i in ifindexes {
            let _ = s.join(i);
        }
        Ok(s)
    }

    fn mreqn(ifindex: u32) -> libc::ip_mreqn {
        libc::ip_mreqn {
            imr_multiaddr: libc::in_addr { s_addr: u32::from(MDNS_V4).to_be() },
            imr_address: libc::in_addr { s_addr: 0 },
            imr_ifindex: ifindex as i32,
        }
    }

    /// Joins the mDNS group on one interface (already joined is fine).
    pub fn join(&self, ifindex: u32) -> io::Result<()> {
        match setsockopt(self.fd.as_raw_fd(), libc::IPPROTO_IP, libc::IP_ADD_MEMBERSHIP, &Self::mreqn(ifindex)) {
            Err(e) if e.raw_os_error() == Some(libc::EADDRINUSE) => Ok(()),
            r => r,
        }
    }

    /// Sends one query to 224.0.0.251:5353 out of `ifindex`.
    pub fn send(&self, ifindex: u32, packet: &[u8]) -> io::Result<()> {
        let fd = self.fd.as_raw_fd();
        setsockopt(fd, libc::IPPROTO_IP, libc::IP_MULTICAST_IF, &Self::mreqn(ifindex))?;
        let to = SocketAddrV4::new(MDNS_V4, MDNS_PORT);
        let addr = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: to.port().to_be(),
            sin_addr: libc::in_addr { s_addr: u32::from(*to.ip()).to_be() },
            sin_zero: [0; 8],
        };
        // SAFETY: valid buffer and address.
        let n = unsafe {
            libc::sendto(fd, packet.as_ptr().cast(), packet.len(), 0, (&addr as *const libc::sockaddr_in).cast(), std::mem::size_of::<libc::sockaddr_in>() as u32)
        };
        if n < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    /// One packet with its arrival interface, source IPv4, and destination IPv4.
    pub fn recv(&self, buf: &mut [u8]) -> io::Result<MdnsPacket> {
        let mut iov = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
        let mut control = CmsgBuf([0u8; 64]);
        // SAFETY: zeroed sockaddr_in and msghdr, pointed at valid aligned buffers.
        let mut src_sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_name = (&mut src_sa as *mut libc::sockaddr_in).cast();
        msg.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.0.as_mut_ptr().cast();
        msg.msg_controllen = control.0.len();
        // SAFETY: `msg` describes valid, properly aligned buffers.
        let n = unsafe { libc::recvmsg(self.fd.as_raw_fd(), &mut msg, 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if (msg.msg_namelen as usize) < std::mem::size_of::<libc::sockaddr_in>()
            || i32::from(src_sa.sin_family) != libc::AF_INET
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let src = Ipv4Addr::from(u32::from_be(src_sa.sin_addr.s_addr));
        let mut pktinfo: Option<(u32, Ipv4Addr)> = None;
        let min_cmsg_len = unsafe { libc::CMSG_LEN(std::mem::size_of::<libc::in_pktinfo>() as u32) as usize };
        // SAFETY: walking the control messages the kernel wrote into our 8-byte-aligned buffer.
        unsafe {
            let mut c = libc::CMSG_FIRSTHDR(&msg);
            while !c.is_null() {
                if (*c).cmsg_level == libc::IPPROTO_IP
                    && (*c).cmsg_type == libc::IP_PKTINFO
                    && ((*c).cmsg_len as usize) >= min_cmsg_len
                {
                    let info = std::ptr::read_unaligned(libc::CMSG_DATA(c) as *const libc::in_pktinfo);
                    if info.ipi_ifindex > 0 {
                        let dst = Ipv4Addr::from(u32::from_be(info.ipi_addr.s_addr));
                        pktinfo = Some((info.ipi_ifindex as u32, dst));
                    }
                }
                c = libc::CMSG_NXTHDR(&msg, c);
            }
        }
        let Some((ifindex, dst)) = pktinfo else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        Ok(MdnsPacket { len: n as usize, ifindex, src, dst })
    }
}

impl AsRawFd for MdnsSocket {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}
