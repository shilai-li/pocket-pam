//! `pocket-pam-ctl` against a live test daemon (§7.1-§7.3, §8): enroll with
//! the code typed on a pipe while a simulated phone pairs over the helper
//! socket, then status, revoke, status; the §7.1 account check; a mistyped
//! code is re-asked, not sent.

mod common;

use auth_core::noise_v2::generate_keypair;
use auth_core::wire_v2::{self, FieldValue};
use common::*;
use daemon::admin::AdminType;
use daemon::ctl::{enroll, render_qr, simple, valid_code, CtlError, Final, InvitationDisplay};
use daemon::shell::run;
use std::io::{self, Write};
use std::sync::mpsc;

/// Hands the payload to the phone instead of drawing it.
struct Capture(mpsc::Sender<String>, usize);

impl InvitationDisplay for Capture {
    fn show(&mut self, _account: &str, payload: &str, expires_in_s: u64) -> io::Result<()> {
        assert_eq!(expires_in_s, 120);
        self.0.send(payload.to_string()).unwrap();
        Ok(())
    }
    fn hide(&mut self) -> io::Result<()> {
        self.1 += 1;
        Ok(())
    }
}

fn pipe() -> (i32, std::fs::File) {
    let mut fds = [0; 2];
    // SAFETY: a valid two-element array.
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    use std::os::unix::io::FromRawFd;
    // SAFETY: fds[1] is a new, owned descriptor.
    (fds[0], unsafe { std::fs::File::from_raw_fd(fds[1]) })
}

#[test]
fn qr_and_code_rules() {
    let qr = render_qr("PPAM2:AAAA").expect("renders");
    assert!(qr.lines().count() > 10);
    for (code, ok) in [("123456", true), ("12345", false), ("1234567", false), ("12a456", false), ("１２３４５６", false)] {
        assert_eq!(valid_code(code), ok, "{code}");
    }
}

/// The code must scan on dark and light terminal themes alike: each line
/// forces black on bright white, and the quiet zone is light (spaces).
#[test]
fn qr_forces_black_on_white() {
    const COLORS: &str = "\x1b[30;107m";
    const RESET: &str = "\x1b[0m";
    let qr = render_qr("PPAM2:AAAA").expect("renders");
    for line in qr.lines() {
        assert!(line.starts_with(COLORS) && line.ends_with(RESET), "{line:?}");
    }
    let first = qr.lines().next().unwrap();
    let inner = &first[COLORS.len()..first.len() - RESET.len()];
    assert!(!inner.is_empty() && inner.chars().all(|c| c == ' '), "{first:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enroll_status_revoke_through_ctl() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = test_config(dir.path());
    let daemon = tokio::spawn(run(cfg.clone()));
    let host_public = host_public(&cfg);
    let (user, _, _) = current_user();

    let result = tokio::task::spawn_blocking(move || {
        let socket = cfg.runtime_dir.join("admin.sock");
        // §7.1: another account needs --other-account; nothing is sent.
        let (input, _) = pipe();
        let mut shown = Capture(mpsc::channel().0, 0);
        let r = enroll(&socket, &user, Some("someone-else"), false, input, &mut shown, &mut Vec::new());
        assert!(matches!(r, Err(CtlError::Usage(_))), "{r:?}");

        let (tx, rx) = mpsc::channel();
        let (input, mut typed) = pipe();
        let ctl_socket = socket.clone();
        let ctl_user = user.clone();
        let ctl = std::thread::spawn(move || {
            let mut shown = Capture(tx, 0);
            let mut out = Vec::new();
            let r = enroll(&ctl_socket, &ctl_user, Some(&ctl_user), false, input, &mut shown, &mut out);
            (r, shown.1, String::from_utf8_lossy(&out).into_owned())
        });

        // The phone scans the payload and pairs over the helper socket.
        let payload = rx.recv().unwrap();
        let qr = wire_v2::qr_decode(&payload).unwrap();
        assert_eq!(qr.host_static_pub, host_public);
        let mut link = connect(&cfg.runtime_dir.join("transport.sock"));
        let (phone_static, _) = generate_keypair().unwrap();
        let (approval, approval_pub) = approval_key();
        let mut t = handshake(&mut link, 1, (&phone_static, &host_public, &qr.invitation_secret), 2, &qr.invitation_id);
        let binding = t.channel_binding().unwrap();
        let host_id = wire_v2::host_id(&host_public).unwrap();
        let pop = wire_v2::pop_input(&host_id, &qr.invitation_id, &binding, &approval_pub).unwrap();
        let offer = msg(
            "ENROLL_OFFER",
            vec![
                ("approval_pub", FieldValue::Bytes(approval_pub)),
                ("device_label", FieldValue::Text("Phone caf\u{e9}".into())),
                ("pop_sig", FieldValue::Bytes(sign(&approval, &pop).to_vec())),
            ],
        );
        phone_send(&mut link, 1, &mut t, &offer);
        link_until(&mut link, |ty, c, _| ty == READY && c == 1);
        phone_send(&mut link, 1, &mut t, &msg("ENROLL_CONFIRMED", vec![]));
        // A mistyped code is asked again and never sent; then the right one.
        let code = wire_v2::sas_code(&binding).unwrap();
        writeln!(typed, "12345\n{code}").unwrap();
        let accept = phone_recv(&mut link, 1, &mut t);
        assert_eq!(accept.name, "ENROLL_ACCEPT");
        let id = bytes_of(&accept, "enrollment_id");
        phone_send(&mut link, 1, &mut t, &msg("ENROLL_DONE", vec![("enrollment_id", FieldValue::Bytes(id))]));
        assert_eq!(phone_recv(&mut link, 1, &mut t).name, "ENROLL_ACTIVE");

        let (r, hidden, out) = ctl.join().unwrap();
        assert_eq!(r.unwrap(), Final::Done(1));
        assert_eq!(hidden, 1, "the invitation is hidden once the phone answers");
        assert!(out.contains("The code is six digits."), "{out}");
        assert!(out.contains("Phone caf\\u{E9}"), "the device label is escaped: {out}");
        assert!(!out.contains(&code), "ctl never displays the code");

        assert_eq!(simple(&socket, AdminType::Status, &user).unwrap(), Final::Done(3));
        assert_eq!(simple(&socket, AdminType::Revoke, &user).unwrap(), Final::Done(2));
        assert_eq!(simple(&socket, AdminType::Status, &user).unwrap(), Final::Done(4));
        assert_eq!(simple(&socket, AdminType::Revoke, &user).unwrap(), Final::Done(4));
    })
    .await;
    daemon.abort();
    result.expect("client side");
}

// ---------- the code typed on a real terminal ----------

use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};

/// A pseudo-terminal: (master, slave).
fn pty() -> (OwnedFd, OwnedFd) {
    // SAFETY: standard pty setup; every descriptor checked and owned.
    unsafe {
        let m = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
        assert!(m >= 0);
        assert_eq!(libc::grantpt(m), 0);
        assert_eq!(libc::unlockpt(m), 0);
        let mut name = [0 as libc::c_char; 128];
        assert_eq!(libc::ptsname_r(m, name.as_mut_ptr(), name.len()), 0);
        let s = libc::open(name.as_ptr(), libc::O_RDWR | libc::O_NOCTTY);
        assert!(s >= 0);
        (OwnedFd::from_raw_fd(m), OwnedFd::from_raw_fd(s))
    }
}

fn echo_on(fd: i32) -> bool {
    // SAFETY: a zeroed termios for tcgetattr to fill.
    let mut t: libc::termios = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::tcgetattr(fd, &mut t) }, 0);
    t.c_lflag & libc::ECHO != 0
}

fn write_fd(fd: i32, bytes: &[u8]) {
    // SAFETY: a valid buffer.
    assert_eq!(unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) }, bytes.len() as isize);
}

/// Everything the terminal shows (what the master can read), without waiting.
fn drain(fd: i32) -> Vec<u8> {
    // SAFETY: fcntl and read on an owned descriptor into a valid buffer.
    unsafe { libc::fcntl(fd, libc::F_SETFL, libc::fcntl(fd, libc::F_GETFL) | libc::O_NONBLOCK) };
    let mut all = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n <= 0 {
            return all;
        }
        all.extend_from_slice(&buf[..n as usize]);
    }
}

struct Pairing {
    ctl: std::thread::JoinHandle<Result<Final, CtlError>>,
    link: std::os::unix::net::UnixStream,
    t: auth_core::noise_v2::Transport,
    code: String,
}

/// ctl runs `enroll` with `input` while a phone pairs up to CODE_NEEDED.
fn pair_until_code(cfg: &daemon::shell::ShellConfig, host_public: [u8; 32], user: &str, input: i32) -> Pairing {
    let (tx, rx) = mpsc::channel();
    let socket = cfg.runtime_dir.join("admin.sock");
    let who = user.to_string();
    let ctl = std::thread::spawn(move || {
        let mut shown = Capture(tx, 0);
        enroll(&socket, &who, Some(&who), false, input, &mut shown, &mut Vec::new())
    });
    let qr = wire_v2::qr_decode(&rx.recv().unwrap()).unwrap();
    let mut link = connect(&cfg.runtime_dir.join("transport.sock"));
    let (phone_static, _) = generate_keypair().unwrap();
    let (approval, approval_pub) = approval_key();
    let mut t = handshake(&mut link, 1, (&phone_static, &host_public, &qr.invitation_secret), 2, &qr.invitation_id);
    let binding = t.channel_binding().unwrap();
    let pop = wire_v2::pop_input(&wire_v2::host_id(&host_public).unwrap(), &qr.invitation_id, &binding, &approval_pub).unwrap();
    let offer = msg(
        "ENROLL_OFFER",
        vec![
            ("approval_pub", FieldValue::Bytes(approval_pub)),
            ("device_label", FieldValue::Text("tty test".into())),
            ("pop_sig", FieldValue::Bytes(sign(&approval, &pop).to_vec())),
        ],
    );
    phone_send(&mut link, 1, &mut t, &offer);
    link_until(&mut link, |ty, c, _| ty == READY && c == 1);
    phone_send(&mut link, 1, &mut t, &msg("ENROLL_CONFIRMED", vec![]));
    Pairing { ctl, link, t, code: wire_v2::sas_code(&binding).unwrap() }
}

fn wait_until(what: &str, f: impl Fn() -> bool) {
    let start = std::time::Instant::now();
    while !f() {
        assert!(start.elapsed() < std::time::Duration::from_secs(10), "timed out waiting for {what}");
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_code_is_not_echoed() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = test_config(dir.path());
    let daemon = tokio::spawn(run(cfg.clone()));
    let host_public = host_public(&cfg);
    let (user, _, _) = current_user();
    let result = tokio::task::spawn_blocking(move || {
        let (master, slave) = pty();
        let (m, s) = (master.as_raw_fd(), slave.as_raw_fd());
        assert!(echo_on(s));
        let mut p = pair_until_code(&cfg, host_public, &user, s);
        wait_until("echo off during code entry", || !echo_on(s));
        write_fd(m, format!("{}\n", p.code).as_bytes());
        let accept = phone_recv(&mut p.link, 1, &mut p.t);
        assert_eq!(accept.name, "ENROLL_ACCEPT");
        let id = bytes_of(&accept, "enrollment_id");
        phone_send(&mut p.link, 1, &mut p.t, &msg("ENROLL_DONE", vec![("enrollment_id", FieldValue::Bytes(id))]));
        assert_eq!(p.ctl.join().unwrap().unwrap(), Final::Done(1));
        let shown = String::from_utf8_lossy(&drain(m)).into_owned();
        assert!(!shown.contains(&p.code), "the typed code was echoed: {shown:?}");
        assert!(echo_on(s), "echo restored afterwards");
        drop(slave);
    })
    .await;
    daemon.abort();
    result.expect("client side");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partial_code_does_not_hide_the_end_of_the_pairing() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = test_config(dir.path());
    let daemon = tokio::spawn(run(cfg.clone()));
    let host_public = host_public(&cfg);
    let (user, _, _) = current_user();
    let result = tokio::task::spawn_blocking(move || {
        let (master, slave) = pty();
        let (m, s) = (master.as_raw_fd(), slave.as_raw_fd());
        let p = pair_until_code(&cfg, host_public, &user, s);
        wait_until("echo off during code entry", || !echo_on(s));
        // "123" and Ctrl-D: the terminal delivers "123" with no newline.
        write_fd(m, b"123\x04");
        std::thread::sleep(std::time::Duration::from_millis(200));
        // The phone goes away: the transaction ends with FAILED(9).
        drop(p.link);
        let start = std::time::Instant::now();
        let r = p.ctl.join().unwrap();
        assert_eq!(r.unwrap(), Final::Failed(9));
        assert!(start.elapsed() < std::time::Duration::from_secs(5), "ctl noticed late");
        assert!(echo_on(s), "echo restored afterwards");
    })
    .await;
    daemon.abort();
    result.expect("client side");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_client_rejects_mismatched_peer_uid() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = test_config(dir.path());
    let daemon = tokio::spawn(run(cfg.clone()));
    let _ = host_public(&cfg);
    let (_, uid, _) = current_user();
    let socket = cfg.runtime_dir.join("admin.sock");
    let err = daemon::ctl::AdminClient::connect_with_uid(&socket, uid ^ 1)
        .err()
        .expect("mismatched peer UID must fail");
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    daemon.abort();
}

#[test]
fn terminal_display_clears_alt_screen_on_hide() {
    let mut disp = daemon::ctl::TerminalDisplay { out: Vec::new() };
    disp.show("alice", "pocketpam://v2/test", 120).unwrap();
    disp.out.clear();
    disp.hide().unwrap();
    assert_eq!(disp.out, b"\x1b[2J\x1b[3J\x1b[H\x1b[?1049l");
}
