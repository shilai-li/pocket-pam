use std::os::unix::io::AsRawFd;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCredentials {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

/// Retrieves peer credentials using SO_PEERCRED on Linux.
pub fn get_peer_credentials(
    stream: &tokio::net::UnixStream,
) -> Result<PeerCredentials, std::io::Error> {
    let fd = stream.as_raw_fd();
    let mut ucred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;

    let ret = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut ucred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };

    if ret != 0 {
        return Err(std::io::Error::last_os_error());
    }

    if len as usize != std::mem::size_of::<libc::ucred>() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "SO_PEERCRED returned unexpected length",
        ));
    }

    Ok(PeerCredentials {
        pid: ucred.pid,
        uid: ucred.uid,
        gid: ucred.gid,
    })
}

/// Peer authorization policy for the daemon socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerPolicy {
    /// Only root (UID 0) is allowed (production default, ADR 0002)
    RootOnly,
    /// Only the current process UID is allowed (for non-root mock runs and tests)
    CurrentUid,
    /// Only the specified UID is allowed
    SpecificUid(u32),
    /// Any UID allowed
    Any,
    /// Reject all connections (for testing peer credential rejection)
    RejectAll,
}

impl PeerPolicy {
    pub fn verify(&self, creds: &PeerCredentials) -> bool {
        match self {
            PeerPolicy::RootOnly => creds.uid == 0,
            PeerPolicy::CurrentUid => {
                let current_uid = unsafe { libc::getuid() };
                creds.uid == current_uid
            }
            PeerPolicy::SpecificUid(expected) => creds.uid == *expected,
            PeerPolicy::Any => true,
            PeerPolicy::RejectAll => false,
        }
    }
}
