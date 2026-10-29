//! `pocket-pam-daemon`: the protocol v2 root daemon (docs/protocol_v2.md).
//!
//! Takes no arguments: the socket and state paths, the peer UID (0), and the
//! helper account are fixed, so nothing on the command line can weaken them.
//! Run by systemd (`packaging/systemd/pocket-pam-daemon.service`).

use std::ffi::CString;
use std::path::PathBuf;

use daemon::shell::{run, ShellConfig};

const RUNTIME_DIR: &str = "/run/pocket-pam";
const STATE_DIR: &str = "/var/lib/pocket-pam";
/// The unprivileged account of `pocket-pam-transport` (§9).
const HELPER_USER: &str = "pocket-pam-transport";

fn helper_ids() -> Option<(u32, u32)> {
    let name = CString::new(HELPER_USER).ok()?;
    let mut buf = vec![0 as libc::c_char; 16 * 1024];
    // SAFETY: zeroed passwd is valid for getpwnam_r to fill; every pointer is valid.
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    let rc = unsafe { libc::getpwnam_r(name.as_ptr(), &mut pwd, buf.as_mut_ptr(), buf.len(), &mut result) };
    (rc == 0 && !result.is_null() && pwd.pw_uid != 0).then_some((pwd.pw_uid, pwd.pw_gid))
}

fn host_label() -> String {
    let mut buf = [0u8; 256];
    // SAFETY: the buffer is valid for its length.
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) };
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let name = if rc == 0 { String::from_utf8_lossy(&buf[..end]).into_owned() } else { String::new() };
    // HELLO_ACK and the QR code carry at most 64 bytes of §6.1 text.
    let clean: String = name.chars().filter(|c| c.is_ascii_graphic()).collect();
    clean.chars().take(64).collect()
}

fn main() -> std::process::ExitCode {
    if std::env::args_os().len() > 1 {
        eprintln!("pocket-pam-daemon takes no arguments");
        return std::process::ExitCode::from(2);
    }
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("pocket-pam-daemon must run as root");
        return std::process::ExitCode::from(1);
    }
    let Some((helper_uid, helper_gid)) = helper_ids() else {
        eprintln!("pocket-pam-daemon: the account {HELPER_USER} does not exist (see packaging/sysusers.d)");
        return std::process::ExitCode::from(1);
    };
    let cfg = ShellConfig {
        runtime_dir: PathBuf::from(RUNTIME_DIR),
        state_dir: PathBuf::from(STATE_DIR),
        host_label: host_label(),
        helper_uid,
        helper_gid,
        peer_uid: 0,
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("pocket-pam-daemon: {e}");
            return std::process::ExitCode::from(1);
        }
    };
    match runtime.block_on(run(cfg)) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("pocket-pam-daemon: {e}");
            std::process::ExitCode::from(1)
        }
    }
}
