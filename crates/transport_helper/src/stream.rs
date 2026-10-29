//! A phone connection of either carrier (docs/protocol_v2.md §9.1): a TCP stream
//! or any other connected, non-blocking stream socket (an LE L2CAP channel,
//! §9.3). The relay code reads and writes it the same way; the byte stream is
//! all it relies on, never message boundaries (§5.1).

use std::io;
use std::os::fd::{AsRawFd, OwnedFd};

use tokio::io::unix::AsyncFd;
use tokio::io::Interest;
use tokio::net::TcpStream;

pub enum PeerStream {
    Tcp(TcpStream),
    /// A connected stream socket in non-blocking mode. `write_cap` is the most one
    /// write may carry: an LE L2CAP channel takes a write as one SDU and fails
    /// with `EMSGSIZE` above its outgoing MTU (`BT_SNDMTU`).
    Fd { fd: AsyncFd<OwnedFd>, write_cap: Option<usize> },
}

impl PeerStream {
    pub fn from_fd(fd: OwnedFd) -> io::Result<PeerStream> {
        Ok(PeerStream::Fd { fd: AsyncFd::new(fd)?, write_cap: None })
    }

    /// As [`PeerStream::from_fd`], with writes of at most `cap` bytes (at least 1).
    pub fn from_fd_capped(fd: OwnedFd, cap: usize) -> io::Result<PeerStream> {
        Ok(PeerStream::Fd { fd: AsyncFd::new(fd)?, write_cap: Some(cap.max(1)) })
    }

    /// Waits until a read may succeed (like `TcpStream::readable`).
    pub async fn readable(&self) -> io::Result<()> {
        match self {
            PeerStream::Tcp(s) => s.readable().await,
            PeerStream::Fd { fd, .. } => fd.readable().await.map(|_| ()),
        }
    }

    /// Waits until a write may succeed (like `TcpStream::writable`).
    pub async fn writable(&self) -> io::Result<()> {
        match self {
            PeerStream::Tcp(s) => s.writable().await,
            PeerStream::Fd { fd, .. } => fd.writable().await.map(|_| ()),
        }
    }

    /// One non-blocking read: `WouldBlock` clears the readiness, 0 is end of stream.
    pub fn try_read(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            PeerStream::Tcp(s) => s.try_read(buf),
            // `try_io` clears the readiness on `WouldBlock`, which `readable` waits for.
            PeerStream::Fd { fd, .. } => fd.try_io(Interest::READABLE, |inner| {
                // SAFETY: `buf` is valid for `buf.len()` bytes for the call.
                let n = unsafe { libc::read(inner.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            }),
        }
    }

    /// One non-blocking write; it may take part of `buf`.
    pub fn try_write(&self, buf: &[u8]) -> io::Result<usize> {
        match self {
            PeerStream::Tcp(s) => s.try_write(buf),
            PeerStream::Fd { fd, write_cap } => fd.try_io(Interest::WRITABLE, |inner| {
                let take = write_cap.map_or(buf.len(), |cap| buf.len().min(cap));
                // SAFETY: `buf` is valid for `take <= buf.len()` bytes for the call.
                let n = unsafe { libc::write(inner.as_raw_fd(), buf.as_ptr().cast(), take) };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            }),
        }
    }

    /// Shuts the connection down now, both directions; dropping the last handle
    /// releases the socket.
    pub fn close_now(&self) {
        let fd = match self {
            PeerStream::Tcp(s) => s.as_raw_fd(),
            PeerStream::Fd { fd, .. } => fd.as_raw_fd(),
        };
        // SAFETY: the descriptor is open while `self` is borrowed.
        unsafe { libc::shutdown(fd, libc::SHUT_RDWR) };
    }

    /// Disables Nagle's algorithm on TCP; nothing to do on other carriers.
    pub fn set_nodelay(&self) {
        if let PeerStream::Tcp(s) = self {
            let _ = s.set_nodelay(true);
        }
    }
}
