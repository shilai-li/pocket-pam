//! The Tailscale tailnet peers (docs/protocol_v2.md §9.4, ADR 0017): the
//! tailnet address rule and the root-written peer file, shared by
//! `pocket-pam-ctl tailnet` (which edits the file) and the transport helper
//! (which reads it). The daemon itself never reads it: a tailnet connection
//! reaches the daemon as an ordinary TCP connection from the helper.
//!
//! Nothing here grants anything: a tailnet address only tells the helper
//! where to carry Noise ciphertext (§13).

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::Ipv4Addr;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

/// The phone's tailnet listener port (§2).
pub const PORT: u16 = 47861;
/// At most this many addresses in the peer file.
pub const MAX_PEERS: usize = 4;
/// The peer file is at most this many bytes.
pub const MAX_FILE_BYTES: usize = 4096;
/// Where root lists the phones' tailnet addresses (`pocket-pam-ctl tailnet`).
pub const PEER_FILE: &str = "/etc/pocket-pam/tailnet_peers";

const NET: u32 = 0x6440_0000; // 100.64.0.0
const PREFIX: u32 = 10;
const SERVICE: u32 = 0x6464_6464; // 100.100.100.100, Tailscale's own service address
const BLANKS: &[char] = &[' ', '\t', '\r'];

/// Why the peer file was refused; any of them means no tailnet peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerFileError {
    TooLarge,
    NotUtf8,
    MalformedAddress,
    NotTailnet,
    Duplicate,
    TooMany,
    NotRegular,
    NotRoot,
    Writable,
    Io,
}

impl EditError {
    /// What ctl prints.
    pub fn text(&self) -> String {
        match self {
            EditError::MalformedAddress => "not an IPv4 address in dotted-quad form (for example 100.101.102.103)".into(),
            EditError::NotTailnet => "not a tailnet address (100.64.0.0/10, other than 100.100.100.100)".into(),
            EditError::AlreadyListed => "already listed".into(),
            EditError::NotListed => "not listed".into(),
            EditError::TooMany => format!("the file already lists {MAX_PEERS} addresses, the most it may hold"),
            EditError::Existing(e) => format!("the current file is refused ({}); fix or remove it by hand", e.code()),
            EditError::Result(e) => format!("the edited file would be refused ({})", e.code()),
        }
    }
}

impl PeerFileError {
    /// The error names of `tests/vectors/tailnet_v2.json`, and what the helper logs.
    pub fn code(&self) -> &'static str {
        match self {
            PeerFileError::TooLarge => "too_large",
            PeerFileError::NotUtf8 => "not_utf8",
            PeerFileError::MalformedAddress => "malformed_address",
            PeerFileError::NotTailnet => "not_tailnet",
            PeerFileError::Duplicate => "duplicate",
            PeerFileError::TooMany => "too_many",
            PeerFileError::NotRegular => "not_regular",
            PeerFileError::NotRoot => "not_owned_by_root",
            PeerFileError::Writable => "writable_by_others",
            PeerFileError::Io => "io",
        }
    }
}

/// A strict dotted quad: four parts of 1-3 ASCII digits, each 0-255, with no
/// leading zero (so nothing reads as octal).
pub fn parse_ipv4(text: &str) -> Option<Ipv4Addr> {
    let mut parts = [0u8; 4];
    let mut n = 0;
    for p in text.split('.') {
        if n == 4 || p.is_empty() || p.len() > 3 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if p.len() > 1 && p.starts_with('0') {
            return None;
        }
        parts[n] = p.parse::<u16>().ok().and_then(|v| u8::try_from(v).ok())?;
        n += 1;
    }
    (n == 4).then(|| Ipv4Addr::from(parts))
}

/// A tailnet address: inside `100.64.0.0/10` and not `100.100.100.100`.
pub fn is_tailnet(a: Ipv4Addr) -> bool {
    let bits = u32::from(a);
    bits >> (32 - PREFIX) == NET >> (32 - PREFIX) && bits != SERVICE
}

/// The addresses in a peer file, in order. The first failing check names the
/// error, and any error refuses the whole file (§9.4).
pub fn parse_peer_file(data: &[u8]) -> Result<Vec<Ipv4Addr>, PeerFileError> {
    if data.len() > MAX_FILE_BYTES {
        return Err(PeerFileError::TooLarge);
    }
    let text = std::str::from_utf8(data).map_err(|_| PeerFileError::NotUtf8)?;
    let mut peers: Vec<Ipv4Addr> = Vec::new();
    for line in text.split('\n') {
        let line = line.trim_matches(BLANKS);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let a = parse_ipv4(line).ok_or(PeerFileError::MalformedAddress)?;
        if !is_tailnet(a) {
            return Err(PeerFileError::NotTailnet);
        }
        if peers.contains(&a) {
            return Err(PeerFileError::Duplicate);
        }
        if peers.len() == MAX_PEERS {
            return Err(PeerFileError::TooMany);
        }
        peers.push(a);
    }
    Ok(peers)
}

/// The file's type, owner, and mode: a regular file owned by root and not
/// writable by group or others.
pub fn check_file_meta(regular: bool, uid: u32, mode: u32) -> Result<(), PeerFileError> {
    if !regular {
        return Err(PeerFileError::NotRegular);
    }
    if uid != 0 {
        return Err(PeerFileError::NotRoot);
    }
    if mode & 0o022 != 0 {
        return Err(PeerFileError::Writable);
    }
    Ok(())
}

/// Verifies `dir` is a real directory (not a symlink) owned by root and not
/// writable by group or others.
fn check_parent_root_dir(path: &Path) -> Result<(), PeerFileError> {
    let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) else {
        return Ok(());
    };
    let meta = std::fs::symlink_metadata(dir).map_err(|_| PeerFileError::Io)?;
    if !meta.file_type().is_dir() {
        return Err(PeerFileError::NotRegular);
    }
    if meta.uid() != 0 {
        return Err(PeerFileError::NotRoot);
    }
    if meta.mode() & 0o022 != 0 {
        return Err(PeerFileError::Writable);
    }
    Ok(())
}

/// The peer file's bytes after the type, owner, and mode checks (at most one
/// byte more than [`MAX_FILE_BYTES`], so that "too large" is still seen). A
/// missing file is empty. The file is opened without following a symbolic
/// link and checked on the open descriptor, so what is checked is what is read.
pub fn read_peer_bytes(path: &Path) -> Result<Vec<u8>, PeerFileError> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(vec![]),
        // A symbolic link (ELOOP) is not a regular file.
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return Err(PeerFileError::NotRegular),
        Err(_) => return Err(PeerFileError::Io),
    };
    let meta = file.metadata().map_err(|_| PeerFileError::Io)?;
    check_file_meta(meta.file_type().is_file(), meta.uid(), meta.mode())?;
    check_parent_root_dir(path)?;
    let mut data = Vec::with_capacity(MAX_FILE_BYTES + 1);
    let read = <File as Read>::take(file, MAX_FILE_BYTES as u64 + 1).read_to_end(&mut data);
    read.map_err(|_| PeerFileError::Io)?;
    Ok(data)
}

/// Reads and checks the peer file (§9.4). A missing file is no peers.
pub fn read_peer_file(path: &Path) -> Result<Vec<Ipv4Addr>, PeerFileError> {
    parse_peer_file(&read_peer_bytes(path)?)
}

// ------------------------------------------------------------------ editing (ctl)

/// Why `pocket-pam-ctl tailnet add` or `remove` changed nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditError {
    /// The argument is not a dotted quad.
    MalformedAddress,
    /// The argument is not a tailnet address (§9.4).
    NotTailnet,
    AlreadyListed,
    NotListed,
    /// The file would list more than [`MAX_PEERS`].
    TooMany,
    /// The file as it is now is refused; ctl does not edit a file the helper
    /// would refuse (the owner fixes or removes it by hand).
    Existing(PeerFileError),
    /// The result would be refused (for example, too large).
    Result(PeerFileError),
}

/// The argument as an address ctl may list: exactly a dotted quad (no
/// blanks), and a tailnet address.
fn argument(addr: &str) -> Result<Ipv4Addr, EditError> {
    let a = parse_ipv4(addr).ok_or(EditError::MalformedAddress)?;
    if is_tailnet(a) { Ok(a) } else { Err(EditError::NotTailnet) }
}

/// The edited file, checked as the helper will check it.
fn checked(out: Vec<u8>) -> Result<Vec<u8>, EditError> {
    parse_peer_file(&out).map_err(EditError::Result)?;
    Ok(out)
}

/// The file with `addr` added on a line of its own at the end; every other
/// line, comments included, is kept.
pub fn add_peer(existing: &[u8], addr: &str) -> Result<Vec<u8>, EditError> {
    let a = argument(addr)?;
    let listed = parse_peer_file(existing).map_err(EditError::Existing)?;
    if listed.contains(&a) {
        return Err(EditError::AlreadyListed);
    }
    if listed.len() >= MAX_PEERS {
        return Err(EditError::TooMany);
    }
    let mut out = existing.to_vec();
    if !out.is_empty() && !out.ends_with(b"\n") {
        out.push(b'\n');
    }
    out.extend_from_slice(a.to_string().as_bytes());
    out.push(b'\n');
    checked(out)
}

/// The file without the line(s) holding `addr`; every other line is kept.
pub fn remove_peer(existing: &[u8], addr: &str) -> Result<Vec<u8>, EditError> {
    let a = argument(addr)?;
    let listed = parse_peer_file(existing).map_err(EditError::Existing)?;
    if !listed.contains(&a) {
        return Err(EditError::NotListed);
    }
    // The file parsed, so it is UTF-8; a line is the address when it parses
    // to it after the blanks are trimmed, as the helper reads it.
    let text = std::str::from_utf8(existing).map_err(|_| EditError::Existing(PeerFileError::NotUtf8))?;
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let content = line.trim_end_matches('\n').trim_matches(BLANKS);
        if parse_ipv4(content) != Some(a) {
            out.push_str(line);
        }
    }
    checked(out.into_bytes())
}

fn random_bytes(out: &mut [u8]) -> io::Result<()> {
    let mut filled = 0;
    while filled < out.len() {
        // SAFETY: the pointer and length describe the unfilled part of `out`.
        let n = unsafe { libc::getrandom(out[filled..].as_mut_ptr().cast(), out.len() - filled, 0) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "getrandom returned 0"));
        }
        filled += n as usize;
    }
    Ok(())
}

/// Ensures `dir` exists as a real directory (not a symlink) owned by the
/// caller (`geteuid`) and not writable by group or others, then returns an
/// open handle to it.
fn ensure_owned_dir(dir: &Path) -> io::Result<File> {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            // SAFETY: geteuid has no preconditions.
            let euid = unsafe { libc::geteuid() };
            if !meta.file_type().is_dir() || meta.uid() != euid || meta.mode() & 0o022 != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "peer file directory must be a non-symlink directory owned by caller and not writable by others",
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new().mode(0o755).create(dir)?;
            // The mode given to mkdir is masked by the umask; set it outright.
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))?;
        }
        Err(e) => return Err(e),
    }
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir)?;
    let meta = f.metadata()?;
    // SAFETY: geteuid has no preconditions.
    let euid = unsafe { libc::geteuid() };
    if !meta.file_type().is_dir() || meta.uid() != euid || meta.mode() & 0o022 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "peer file directory must be a non-symlink directory owned by caller and not writable by others",
        ));
    }
    Ok(f)
}

/// Creates the file's directory if it is missing (mode 0755), verifies it is a
/// real directory owned by the caller and not writable by others, and takes an
/// exclusive `flock` on it, held until the returned handle is dropped. ctl
/// holds it from reading the file to renaming the new one into place, so two
/// edits at once cannot lose one.
pub fn lock_peer_dir(path: &Path) -> io::Result<File> {
    use std::os::fd::AsRawFd;

    let dir = path.parent().ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let handle = ensure_owned_dir(dir)?;
    // SAFETY: flock on a descriptor this function owns.
    if unsafe { libc::flock(handle.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(handle)
}

/// Replaces `path` with `contents`, owned by the caller (root) with mode
/// 0644: a new CSPRNG-named temporary file in the same directory, `fsync`,
/// rename into place, `fsync` of the directory (§9.4). Creates the directory
/// (mode 0755) if it is missing.
pub fn write_peer_file(path: &Path, contents: &[u8]) -> io::Result<()> {
    let dir = path.parent().ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let name = path.file_name().ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let dir_handle = ensure_owned_dir(dir)?;
    let mut suffix = [0u8; 8];
    random_bytes(&mut suffix)?;
    let hex: String = suffix.iter().map(|b| format!("{b:02x}")).collect();
    let mut tmp_name = name.to_os_string();
    tmp_name.push(format!(".tmp.{hex}"));
    let tmp = dir.join(tmp_name);
    let result = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)?;
        f.set_permissions(std::fs::Permissions::from_mode(0o644))?;
        f.write_all(contents)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        dir_handle.sync_all().map_err(|e| {
            io::Error::new(e.kind(), format!("the file was replaced, but syncing its directory failed: {e}"))
        })
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}
