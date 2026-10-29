//! LE L2CAP sockets for the helper (docs/protocol_v2.md §9.3), over `libc`.
//!
//! A connection is a non-blocking `SOCK_STREAM` L2CAP socket at the lowest
//! security level: the host never pairs or bonds with the phone and asks the
//! controller for no link-layer protection, because the §5.2 Noise handshake is
//! the only security. No Bluetooth address is logged.
//!
//! Opening an L2CAP socket needs no capability, so the unprivileged helper
//! user can do it.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use tokio::io::unix::AsyncFd;

use crate::ble::{AddrType, Target};

const BTPROTO_L2CAP: libc::c_int = 0;
/// `setsockopt` option at level `SOL_BLUETOOTH` (linux/bluetooth.h).
const BT_SECURITY: libc::c_int = 4;
const BT_SECURITY_LOW: u8 = 1;
/// `setsockopt` option at level `SOL_BLUETOOTH`: the channel's outgoing MTU.
const BT_SNDMTU: libc::c_int = 12;
/// The smallest LE L2CAP MTU (Bluetooth Core Specification): used when the
/// channel will not say.
pub const LE_MIN_MTU: usize = 23;
const BDADDR_LE_PUBLIC: u8 = 1;
const BDADDR_LE_RANDOM: u8 = 2;

/// linux/bluetooth.h `struct bt_security`.
#[repr(C)]
struct BtSecurity {
    level: u8,
    key_size: u8,
}

/// linux/l2cap.h `struct sockaddr_l2`. Little-endian PSM, and the address in the
/// order the kernel keeps it: least significant byte first, the reverse of how
/// it is printed.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockaddrL2 {
    pub family: libc::sa_family_t,
    pub psm: u16,
    pub bdaddr: [u8; 6],
    pub cid: u16,
    pub bdaddr_type: u8,
}

/// The kernel's address type byte for an LE address.
pub fn le_type(t: AddrType) -> u8 {
    match t {
        AddrType::Public => BDADDR_LE_PUBLIC,
        AddrType::Random => BDADDR_LE_RANDOM,
    }
}

/// `sockaddr_l2` for `addr` (printed order), its type and a PSM.
pub fn sockaddr(addr: [u8; 6], addr_type: AddrType, psm: u16) -> SockaddrL2 {
    let mut bdaddr = addr;
    bdaddr.reverse();
    SockaddrL2 { family: libc::AF_BLUETOOTH as libc::sa_family_t, psm: psm.to_le(), bdaddr, cid: 0, bdaddr_type: le_type(addr_type) }
}

fn cvt(r: libc::c_int) -> io::Result<libc::c_int> {
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

/// Starts a non-blocking LE L2CAP connection to `target`, from the adapter with
/// address `from` when given (so that the kernel does not choose another
/// adapter on a machine with several). Returns the socket with the connect
/// still in progress (`EINPROGRESS`): wait for it with [`finish_connect`].
pub fn start_connect(target: &Target, from: Option<([u8; 6], AddrType)>) -> io::Result<OwnedFd> {
    // SAFETY: plain syscall; the result is checked and owned at once.
    let raw = cvt(unsafe { libc::socket(libc::AF_BLUETOOTH, libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, BTPROTO_L2CAP) })?;
    // SAFETY: `raw` is a freshly created descriptor nothing else owns.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let sec = BtSecurity { level: BT_SECURITY_LOW, key_size: 0 };
    // SAFETY: `sec` is valid for the call and its size is passed.
    cvt(unsafe {
        libc::setsockopt(fd.as_raw_fd(), libc::SOL_BLUETOOTH, BT_SECURITY, (&sec as *const BtSecurity).cast(), std::mem::size_of::<BtSecurity>() as libc::socklen_t)
    })?;
    if let Some((addr, addr_type)) = from {
        let src = sockaddr(addr, addr_type, 0);
        // SAFETY: `src` is valid for the call and its size is passed.
        cvt(unsafe { libc::bind(fd.as_raw_fd(), (&src as *const SockaddrL2).cast(), std::mem::size_of::<SockaddrL2>() as libc::socklen_t) })?;
    }
    let dst = sockaddr(target.addr, target.addr_type, target.psm);
    // SAFETY: `dst` is valid for the call and its size is passed.
    let r = unsafe { libc::connect(fd.as_raw_fd(), (&dst as *const SockaddrL2).cast(), std::mem::size_of::<SockaddrL2>() as libc::socklen_t) };
    if r < 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::EINPROGRESS) {
            return Err(e);
        }
    }
    Ok(fd)
}

/// Waits for a connect started by [`start_connect`] and reports its outcome
/// (`SO_ERROR`). The caller bounds the wait with a timeout (§2: 5 s).
pub async fn finish_connect(fd: OwnedFd) -> io::Result<OwnedFd> {
    let afd = AsyncFd::with_interest(fd, tokio::io::Interest::WRITABLE)?;
    let mut guard = afd.writable().await?;
    let mut err: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `err` and `len` are valid for the call.
    cvt(unsafe { libc::getsockopt(afd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_ERROR, (&mut err as *mut libc::c_int).cast(), &mut len) })?;
    guard.retain_ready();
    if err != 0 {
        return Err(io::Error::from_raw_os_error(err));
    }
    Ok(afd.into_inner())
}

/// Connects to `target` and waits for the result.
pub async fn connect(target: &Target, from: Option<([u8; 6], AddrType)>) -> io::Result<OwnedFd> {
    finish_connect(start_connect(target, from)?).await
}

/// The descriptor of an owned socket, for `shutdown`.
pub fn raw(fd: &OwnedFd) -> RawFd {
    fd.as_raw_fd()
}

/// The most one write may carry on this channel: its outgoing MTU. An LE L2CAP
/// write is one SDU, and a longer one fails with `EMSGSIZE`.
pub fn send_mtu(fd: &OwnedFd) -> Option<usize> {
    let mut mtu: u16 = 0;
    let mut len = std::mem::size_of::<u16>() as libc::socklen_t;
    // SAFETY: `mtu` and `len` are valid for the call.
    let r = unsafe { libc::getsockopt(fd.as_raw_fd(), libc::SOL_BLUETOOTH, BT_SNDMTU, (&mut mtu as *mut u16).cast(), &mut len) };
    (r == 0 && mtu > 0).then_some(usize::from(mtu))
}
