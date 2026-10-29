//! A LAN test host for the real phone app (test-only; never install it).
//!
//! Runs, unprivileged and in a fresh temporary directory, the real v2 daemon
//! (`daemon::shell::run`, admitting this user's UID instead of root) and the
//! real transport helper (`transport_helper::runtime::run`, TCP and DNS-SD on
//! the LAN). Changes nothing on the host: no PAM, no /run, no /var/lib, no
//! firewall. Commands on stdin:
//!
//! - `pair`: pocket-pam-ctl's enroll flow against this daemon: the QR code
//!   on this terminal (scan it with PocketPAM), then the code the phone shows.
//!   With `POCKETPAM_LAN_ADB_SERIAL` set, the invitation is instead handed to
//!   the debug app on that one device through its intent extra (adb), so a
//!   test needs no camera; the invitation is never written to a file or log.
//! - `sudo`: one IPC v3 attempt as the shim would make it (GREETING, BEGIN,
//!   NOTICE, PREPARED, COMMIT, RESULT), printing each frame's type.
//! - `status`, `revoke`, `quit`.
//!
//! Bluetooth LE (docs/protocol_v2.md §9.3), for the owner-approved host test:
//! `POCKETPAM_LAN_BLUETOOTH=1` gives the helper BlueZ (this machine's controller,
//! through the system bus) and turns DNS-SD off, so the phone can only be reached
//! over Bluetooth. `POCKETPAM_LAN_ADB_PACKAGE` names the app to hand the
//! invitation to (default `dev.pocketpam.app`; the lab copy is
//! `dev.pocketpam.app.lab`), and `POCKETPAM_LAN_ADB_VIA=bluetooth|wifi` is the
//! carrier it should pair over (debug builds only).
//!
//! Tailscale tailnet (docs/protocol_v2.md §9.4, ADR 0017): `POCKETPAM_LAN_TAILNET`
//! holds the phone's tailnet address(es), one per line or comma-separated, under
//! the peer-file rules; the helper then also dials them on port 47861. With
//! `POCKETPAM_LAN_TAILNET_ONLY=1` DNS-SD is off, so the phone can only be
//! reached over the tailnet.

use std::io::{BufRead, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use daemon::admin::AdminType;
use daemon::ctl::{enroll, simple, InvitationDisplay, TerminalDisplay};
use daemon::ipc_v3::{decode_frame, encode_frame, Direction, Frame, FrameType};
use daemon::shell::{run as run_daemon, ShellConfig};
use std::sync::Arc;
use transport_helper::bluez::BluezBackend;
use transport_helper::runtime::{run as run_helper, HelperConfig, TailnetPeers};

/// Hands the invitation to the debug app on one adb device.
struct AdbDisplay(String);

impl InvitationDisplay for AdbDisplay {
    fn show(&mut self, _account: &str, payload: &str, expires_in_s: u64) -> std::io::Result<()> {
        let package = std::env::var("POCKETPAM_LAN_ADB_PACKAGE").unwrap_or_else(|_| "dev.pocketpam.app".into());
        let component = format!("{package}/dev.pocketpam.app.MainActivity");
        let mut cmd = std::process::Command::new("adb");
        cmd.args(["-s", &self.0, "shell", "am", "start", "-n", &component, "--es", "dev.pocketpam.app.INVITATION", payload]);
        if let Ok(via) = std::env::var("POCKETPAM_LAN_ADB_VIA") {
            cmd.args(["--es", "dev.pocketpam.app.VIA", &via]);
        }
        let status = cmd.stdout(std::process::Stdio::null()).status()?;
        println!("invitation sent to the phone over adb ({status}); it expires in {expires_in_s} s");
        Ok(())
    }
    fn hide(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn user() -> (String, u32, u32) {
    // SAFETY: getpwuid returns static storage, read at once.
    unsafe {
        let uid = libc::getuid();
        let pw = libc::getpwuid(uid);
        let name = std::ffi::CStr::from_ptr((*pw).pw_name).to_string_lossy().into_owned();
        (name, uid, libc::getgid())
    }
}

fn frame_name(t: FrameType) -> &'static str {
    match t {
        FrameType::Greeting => "GREETING",
        FrameType::Notice => "NOTICE",
        FrameType::Prepared => "PREPARED",
        FrameType::Result => "RESULT",
        _ => "?",
    }
}

fn read_frame(s: &mut UnixStream) -> Option<Frame> {
    let mut h = [0u8; 26];
    s.read_exact(&mut h).ok()?;
    let len = u16::from_be_bytes([h[24], h[25]]) as usize;
    let mut all = h.to_vec();
    all.resize(26 + len, 0);
    s.read_exact(&mut all[26..]).ok()?;
    decode_frame(&all, Direction::DaemonToShim).ok().map(|f| f.0)
}

/// One attempt, as `pam_pocketpam_v3.so` makes it (§3.6), with a 45 s total.
fn sudo(run: &Path, user: &str) {
    let Ok(mut s) = UnixStream::connect(run.join("auth.sock")) else {
        println!("no daemon");
        return;
    };
    s.set_read_timeout(Some(Duration::from_secs(45))).ok();
    let Some(g) = read_frame(&mut s) else { return println!("no GREETING") };
    println!("<- {}", frame_name(g.frame_type));
    let mut id = [0u8; 16];
    // SAFETY: filling a local buffer.
    unsafe { libc::getrandom(id.as_mut_ptr().cast(), 16, 0) };
    let begin = Frame {
        frame_type: FrameType::Begin,
        ipc_id: id,
        user: user.as_bytes().to_vec(),
        service: b"sudo".to_vec(),
        ruser: user.as_bytes().to_vec(),
        status: 0,
        reason: 0,
        msg: vec![],
    };
    s.write_all(&encode_frame(&begin).unwrap()).ok();
    println!("-> BEGIN (sudo for {user})");
    while let Some(f) = read_frame(&mut s) {
        let text = String::from_utf8_lossy(&f.msg);
        println!("<- {} {}{}", frame_name(f.frame_type), if f.frame_type == FrameType::Result { format!("status {} reason {} ", f.status, f.reason) } else { String::new() }, text);
        match f.frame_type {
            FrameType::Prepared => {
                let commit = Frame { frame_type: FrameType::Commit, ..begin.clone() };
                s.write_all(&encode_frame(&commit).unwrap()[..26]).ok();
                println!("-> COMMIT");
            }
            FrameType::Result => {
                println!(
                    "{}",
                    match f.status {
                        0 => "=> APPROVED: sudo would run without a password",
                        2 | 3 | 6 => "=> falls back to the password prompt",
                        _ => "=> sudo would say \"Sorry, try again.\"",
                    }
                );
                return;
            }
            _ => {}
        }
    }
    println!("connection ended");
}

fn main() {
    let dir = std::env::temp_dir().join(format!("pocketpam_lan_{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let (name, uid, gid) = user();
    let cfg = ShellConfig {
        runtime_dir: dir.join("run"),
        state_dir: dir.join("state"),
        host_label: "pocketpam-lan-test".into(),
        helper_uid: uid,
        helper_gid: gid,
        peer_uid: uid,
    };
    let run: PathBuf = cfg.runtime_dir.clone();
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(3).enable_all().build().expect("runtime");
    rt.spawn(run_daemon(cfg));
    let bluetooth = std::env::var("POCKETPAM_LAN_BLUETOOTH").is_ok_and(|v| v == "1");
    let tailnet = match std::env::var("POCKETPAM_LAN_TAILNET") {
        Ok(v) => match transport_helper::tailnet::parse_peer_file(v.replace(',', "\n").as_bytes()) {
            Ok(peers) => TailnetPeers::Fixed(peers),
            Err(e) => {
                eprintln!("POCKETPAM_LAN_TAILNET refused: {}", e.code());
                return;
            }
        },
        Err(_) => TailnetPeers::None,
    };
    let tailnet_only = std::env::var("POCKETPAM_LAN_TAILNET_ONLY").is_ok_and(|v| v == "1");
    let helper_cfg = HelperConfig {
        daemon_socket: run.join("transport.sock"),
        mdns: !bluetooth && !tailnet_only,
        static_endpoints: vec![],
        ble: bluetooth.then(|| Arc::new(BluezBackend) as Arc<dyn transport_helper::ble_io::BleBackend>),
        tailnet,
    };
    rt.spawn(run_helper(helper_cfg));
    println!("LAN test host in {} (account {name}, {}). Commands: pair, sudo, status, revoke, quit", dir.display(), if bluetooth { "Bluetooth only" } else { "DNS-SD over TCP" });
    let stdin = std::io::stdin();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        match line.trim() {
            "pair" => {
                let mut terminal = TerminalDisplay { out: std::io::stdout() };
                let mut adb = std::env::var("POCKETPAM_LAN_ADB_SERIAL").ok().map(AdbDisplay);
                let display: &mut dyn InvitationDisplay = match adb.as_mut() {
                    Some(a) => a,
                    None => &mut terminal,
                };
                let r = enroll(&run.join("admin.sock"), &name, Some(&name), false, 0, display, &mut std::io::stdout());
                match r {
                    Ok(f) => println!("{}", f.text()),
                    Err(e) => println!("pairing error: {e:?}"),
                }
            }
            "sudo" => sudo(&run, &name),
            "status" => println!("{:?}", simple(&run.join("admin.sock"), AdminType::Status, &name).map(|f| f.text())),
            "revoke" => println!("{:?}", simple(&run.join("admin.sock"), AdminType::Revoke, &name).map(|f| f.text())),
            "quit" => break,
            "" => {}
            other => println!("unknown command {other}"),
        }
    }
    rt.shutdown_timeout(Duration::from_secs(1));
    let _ = std::fs::remove_dir_all(&dir);
}
