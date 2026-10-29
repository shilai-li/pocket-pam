//! `pocket-pam-ctl` (docs/protocol_v2.md §7.1-§7.3, §8): enroll, revoke, and
//! status over the admin socket.
//!
//! The invitation QR code carries the invitation secret, so ctl draws it only
//! on a terminal, on the alternate screen, and clears it when the phone
//! answers or the invitation ends; it never prints the secret otherwise and
//! never displays the §7.3 code (the owner types the code the phone shows).
//! Phone-supplied text is escaped (§6.1, revision 21).

use std::io::{self, Read, Write};
use std::os::unix::io::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use auth_core::wire_v2::escape_display;
use zeroize::Zeroize;

use crate::admin::{ctl_enroll_check, decode_admin_frame, encode_admin_frame, AdminFrame, AdminType, CtlCheck};

pub const ADMIN_SOCKET: &str = "/run/pocket-pam/admin.sock";

/// Enter and leave the terminal's alternate screen (clearing the alternate
/// buffer before leaving so the secret QR code does not remain in terminal
/// memory).
pub const ALT_SCREEN_ON: &str = "\x1b[?1049h\x1b[2J\x1b[H";
pub const ALT_SCREEN_OFF: &str = "\x1b[2J\x1b[3J\x1b[H\x1b[?1049l";

#[derive(Debug)]
pub enum CtlError {
    Usage(String),
    Io(io::Error),
    /// The daemon answered with something outside the §7.2 sequence.
    Protocol,
}

impl From<io::Error> for CtlError {
    fn from(e: io::Error) -> Self {
        CtlError::Io(e)
    }
}

/// The daemon's final frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Final {
    Done(u64),
    Failed(u64),
}

impl Final {
    pub fn success(self) -> bool {
        matches!(self, Final::Done(1..=4) | Final::Done(7))
    }

    /// What ctl prints for it (§7.2 codes).
    pub fn text(self) -> &'static str {
        match self {
            Final::Done(1) => "Paired: the phone can now approve sudo for this account.",
            Final::Done(2) => "Revoked: the pairing is removed from this computer.",
            Final::Done(3) => "This account has an active pairing.",
            Final::Done(4) => "This account has no pairing.",
            Final::Done(5) => "A pairing for this account is in progress.",
            Final::Done(6) => "Cancelled.",
            Final::Done(7) => "Paired, but the computer could not confirm it was saved to disk. \
                               Check `pocket-pam-ctl status` after a reboot; revoke and pair again if needed.",
            Final::Failed(1) => "Refused: the account is invalid, unknown, or root.",
            Final::Failed(2) => "Refused: the account already has a pairing (revoke it first).",
            Final::Failed(3) => "The invitation expired.",
            Final::Failed(4) => "The code did not match the phone's. Nothing was paired.",
            Final::Failed(5) => "The phone sent an invalid offer or message. Nothing was paired.",
            Final::Failed(6) => "Busy: another pairing or revocation is in progress.",
            Final::Failed(7) => "Internal or storage error on this computer.",
            Final::Failed(8) => "Invalid request.",
            Final::Failed(9) => "The phone disconnected. Nothing was paired.",
            Final::Failed(10) => "A second phone used this invitation: the QR code leaked. Nothing was paired.",
            _ => "Unexpected answer from the daemon.",
        }
    }
}

pub struct AdminClient {
    stream: UnixStream,
    inbuf: Vec<u8>,
}

fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    let mut ucred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `ucred` and `len` are valid for `getsockopt(SO_PEERCRED)`.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut ucred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if len as usize != std::mem::size_of::<libc::ucred>() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "SO_PEERCRED returned unexpected length"));
    }
    Ok(ucred.uid)
}

impl Drop for AdminClient {
    fn drop(&mut self) {
        self.inbuf.zeroize();
    }
}

impl AdminClient {
    /// Connects to the admin socket and checks `SO_PEERCRED` against the
    /// caller's effective UID (0 when run as root in production).
    pub fn connect(path: &Path) -> io::Result<AdminClient> {
        // SAFETY: geteuid has no preconditions.
        let expected_uid = unsafe { libc::geteuid() };
        Self::connect_with_uid(path, expected_uid)
    }

    pub fn connect_with_uid(path: &Path, expected_uid: u32) -> io::Result<AdminClient> {
        let stream = UnixStream::connect(path)?;
        if peer_uid(&stream)? != expected_uid {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "admin socket peer UID mismatch"));
        }
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        Ok(AdminClient { stream, inbuf: Vec::new() })
    }

    pub fn fd(&self) -> RawFd {
        self.stream.as_raw_fd()
    }

    pub fn send(&mut self, t: AdminType, account: Option<&str>, code: Option<&str>) -> Result<(), CtlError> {
        let frame = AdminFrame {
            frame_type: t,
            account: account.map(str::to_string),
            code: code.map(str::to_string),
            qr: None,
            expires_in_s: None,
            device_label: None,
            value: None,
        };
        let mut bytes = encode_admin_frame(&frame).map_err(|_| CtlError::Usage("invalid account or code".into()))?;
        let res = self.stream.write_all(&bytes);
        bytes.zeroize();
        res?;
        Ok(())
    }

    /// The next frame (blocking).
    pub fn recv(&mut self) -> Result<AdminFrame, CtlError> {
        loop {
            match decode_admin_frame(&self.inbuf, false) {
                Ok((frame, used)) => {
                    self.inbuf[..used].zeroize();
                    self.inbuf.drain(..used);
                    return Ok(frame);
                }
                Err(crate::admin::AdminCodecError::Invalid("truncated")) if self.inbuf.len() < 2 + 2048 => {}
                Err(_) => return Err(CtlError::Protocol),
            }
            let mut chunk = [0u8; 1024];
            let n = self.stream.read(&mut chunk)?;
            if n == 0 {
                chunk.zeroize();
                return Err(CtlError::Io(io::ErrorKind::UnexpectedEof.into()));
            }
            self.inbuf.extend_from_slice(&chunk[..n]);
            chunk.zeroize();
        }
    }
}

fn final_of(frame: &AdminFrame) -> Option<Final> {
    match frame.frame_type {
        AdminType::Done => frame.value.map(Final::Done),
        AdminType::Failed => frame.value.map(Final::Failed),
        _ => None,
    }
}

/// `revoke` or `status`: one request, one final frame.
pub fn simple(socket: &Path, t: AdminType, account: &str) -> Result<Final, CtlError> {
    let mut c = AdminClient::connect(socket)?;
    c.send(t, Some(account), None)?;
    final_of(&c.recv()?).ok_or(CtlError::Protocol)
}

/// Six ASCII digits (§7.2 `ENROLL_CODE`).
pub fn valid_code(code: &str) -> bool {
    code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit())
}

/// Waits until `fd` (or the admin socket) is readable; returns which.
fn wait_either(input: RawFd, admin: RawFd) -> io::Result<(bool, bool)> {
    let mut fds = [
        libc::pollfd { fd: input, events: libc::POLLIN, revents: 0 },
        libc::pollfd { fd: admin, events: libc::POLLIN, revents: 0 },
    ];
    loop {
        // SAFETY: `fds` is a valid array of two pollfd.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        return Ok((fds[0].revents != 0, fds[1].revents != 0));
    }
}

/// Appends what one readable `input` gave; false at EOF.
fn read_some(fd: RawFd, buf: &mut Vec<u8>) -> io::Result<bool> {
    let mut chunk = [0u8; 64];
    loop {
        // SAFETY: reading into a valid buffer.
        let n = unsafe { libc::read(fd, chunk.as_mut_ptr().cast(), chunk.len()) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        buf.extend_from_slice(&chunk[..n as usize]);
        return Ok(n > 0);
    }
}

/// The terminal attributes saved while echo is off, for the signal handler.
static mut SAVED_TERMIOS: std::mem::MaybeUninit<libc::termios> = std::mem::MaybeUninit::uninit();
static SAVED_VALID: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static SAVED_FD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

/// Restores the terminal's echo; async-signal-safe (for ctl's handlers).
pub fn restore_terminal_from_handler() {
    if SAVED_VALID.load(std::sync::atomic::Ordering::SeqCst) {
        // SAFETY: SAVED_TERMIOS was written before SAVED_VALID was set.
        unsafe {
            let saved = std::ptr::addr_of!(SAVED_TERMIOS).cast::<libc::termios>();
            libc::tcsetattr(SAVED_FD.load(std::sync::atomic::Ordering::SeqCst), libc::TCSANOW, saved);
        }
    }
}

/// Echo off on a terminal `fd` until dropped (ctl never displays the code,
/// not even as it is typed).
pub struct EchoOff {
    fd: RawFd,
    saved: Option<libc::termios>,
}

impl EchoOff {
    pub fn new(fd: RawFd) -> EchoOff {
        // SAFETY: tcgetattr fills a zeroed termios; tcsetattr with a copy.
        unsafe {
            let mut t: libc::termios = std::mem::zeroed();
            if libc::isatty(fd) != 1 || libc::tcgetattr(fd, &mut t) != 0 {
                return EchoOff { fd, saved: None };
            }
            std::ptr::addr_of_mut!(SAVED_TERMIOS).cast::<libc::termios>().write(t);
            SAVED_FD.store(fd, std::sync::atomic::Ordering::SeqCst);
            SAVED_VALID.store(true, std::sync::atomic::Ordering::SeqCst);
            let mut quiet = t;
            quiet.c_lflag &= !(libc::ECHO | libc::ECHONL);
            libc::tcsetattr(fd, libc::TCSANOW, &quiet);
            EchoOff { fd, saved: Some(t) }
        }
    }
}

impl Drop for EchoOff {
    fn drop(&mut self) {
        if let Some(t) = self.saved {
            // SAFETY: restoring the attributes read in new().
            unsafe { libc::tcsetattr(self.fd, libc::TCSANOW, &t) };
            SAVED_VALID.store(false, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

/// Black on bright white for every QR line. The block glyphs draw dark
/// modules in the terminal's foreground colour, so a dark theme inverts the
/// code, and the phone's reader did not scan it (test phone, 2026-10-01).
const QR_COLORS: &str = "\x1b[30;107m";
const QR_RESET: &str = "\x1b[0m";

/// The QR code for the terminal, with the error correction the phone scans
/// comfortably from a screen, in fixed colours whatever the theme.
pub fn render_qr(payload: &str) -> Option<String> {
    use qrcode::{render::unicode, EcLevel, QrCode};
    let code = QrCode::with_error_correction_level(payload.as_bytes(), EcLevel::M).ok()?;
    let plain = code.render::<unicode::Dense1x2>().quiet_zone(true).build();
    Some(plain.lines().map(|l| format!("{QR_COLORS}{l}{QR_RESET}")).collect::<Vec<_>>().join("\n"))
}

/// Where the invitation is shown while ctl waits for the phone.
pub trait InvitationDisplay {
    fn show(&mut self, account: &str, payload: &str, expires_in_s: u64) -> io::Result<()>;
    fn hide(&mut self) -> io::Result<()>;
}

/// The terminal: the QR code on the alternate screen, cleared afterwards.
/// The binary uses it only when stdin and stdout are terminals.
pub struct TerminalDisplay<W: Write> {
    pub out: W,
}

impl<W: Write> InvitationDisplay for TerminalDisplay<W> {
    fn show(&mut self, account: &str, payload: &str, expires_in_s: u64) -> io::Result<()> {
        let qr = render_qr(payload).ok_or_else(|| io::Error::other("QR code"))?;
        write!(
            self.out,
            "{ALT_SCREEN_ON}Pair a phone for sudo on account {}.\r\n\
             In the PocketPAM app choose Pair, scan this code, and confirm with your fingerprint.\r\n\
             The code expires in {expires_in_s} s. Press Ctrl-C to cancel.\r\n\r\n{}\r\n",
            escape_display(account).unwrap_or_default(),
            qr.replace('\n', "\r\n"),
        )?;
        self.out.flush()
    }
    fn hide(&mut self) -> io::Result<()> {
        write!(self.out, "{ALT_SCREEN_OFF}")?;
        self.out.flush()
    }
}

/// `enroll`: the §7.1 check, `ENROLL_START`, the invitation shown until the
/// phone answers, then the code typed on `input`, then the final frame.
pub fn enroll(
    socket: &Path,
    account: &str,
    sudo_user: Option<&str>,
    other_account: bool,
    input: RawFd,
    display: &mut dyn InvitationDisplay,
    out: &mut dyn Write,
) -> Result<Final, CtlError> {
    if ctl_enroll_check(account, sudo_user, other_account).ok() != Some(CtlCheck::Proceed) {
        return Err(CtlError::Usage(
            "the account differs from the invoking user; add --other-account to pair it anyway".into(),
        ));
    }
    let mut c = AdminClient::connect(socket)?;
    c.send(AdminType::EnrollStart, Some(account), None)?;
    let inv = c.recv()?;
    if let Some(f) = final_of(&inv) {
        return Ok(f);
    }
    let mut payload = match (inv.frame_type, inv.qr.as_deref()) {
        (AdminType::Invitation, Some(p)) => p.to_string(),
        _ => return Err(CtlError::Protocol),
    };
    let show_res = display.show(account, &payload, inv.expires_in_s.unwrap_or(0));
    payload.zeroize();
    show_res?;
    let answer = c.recv();
    display.hide()?;
    let needed = answer?;
    if let Some(f) = final_of(&needed) {
        return Ok(f);
    }
    if needed.frame_type != AdminType::CodeNeeded {
        return Err(CtlError::Protocol);
    }
    let label = escape_display(needed.device_label.as_deref().unwrap_or("")).unwrap_or_default();
    writeln!(out, "The phone \"{label}\" wants to pair with account {}.", escape_display(account).unwrap_or_default())?;
    {
        let _quiet = EchoOff::new(input);
        let mut line: Vec<u8> = Vec::new();
        write!(out, "Enter the 6-digit code shown on the phone: ")?;
        out.flush()?;
        'entry: loop {
            // Every complete line already typed, in order.
            while let Some(end) = line.iter().position(|&b| b == b'\n') {
                let mut code = String::from_utf8_lossy(&line[..end]).trim().to_string();
                line[..=end].zeroize();
                line.drain(..=end);
                writeln!(out)?;
                if valid_code(&code) {
                    let send_res = c.send(AdminType::EnrollCode, None, Some(&code));
                    code.zeroize();
                    send_res?;
                    break 'entry;
                }
                code.zeroize();
                write!(out, "The code is six digits. Enter the code: ")?;
                out.flush()?;
            }
            if line.len() > 64 {
                line.zeroize();
                line.clear(); // far longer than a code: refused as a whole
            }
            // Both the terminal and the daemon are watched until a whole line
            // arrives, so a transaction that ends meanwhile is seen at once.
            let (typed, daemon) = wait_either(input, c.fd())?;
            if daemon {
                line.zeroize();
                writeln!(out)?;
                return final_of(&c.recv()?).ok_or(CtlError::Protocol);
            }
            if typed && !read_some(input, &mut line)? {
                line.zeroize();
                writeln!(out)?;
                c.send(AdminType::Cancel, None, None)?;
                return final_of(&c.recv()?).ok_or(CtlError::Protocol);
            }
        }
        line.zeroize();
    }
    writeln!(out, "Waiting for the phone to save the pairing...")?;
    out.flush()?;
    final_of(&c.recv()?).ok_or(CtlError::Protocol)
}
