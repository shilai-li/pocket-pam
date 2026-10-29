//! `pocket-pam-ctl`: pair, revoke, and check phones (docs/protocol_v2.md
//! §7.1-§7.3, §8), and list the phones' tailnet addresses for the transport
//! helper (§9.4). Run with sudo; the admin socket admits root only.

use std::path::Path;
use std::process::ExitCode;

use daemon::admin::AdminType;
use daemon::ctl::{enroll, simple, CtlError, TerminalDisplay, ADMIN_SOCKET, ALT_SCREEN_OFF};

const USAGE: &str = "usage: pocket-pam-ctl enroll --account <name> [--other-account]
       pocket-pam-ctl revoke --account <name>
       pocket-pam-ctl status --account <name>
       pocket-pam-ctl tailnet list
       pocket-pam-ctl tailnet add <tailnet IPv4 address>
       pocket-pam-ctl tailnet remove <tailnet IPv4 address>";

/// `pocket-pam-ctl tailnet ...` (§9.4): edits the peer file the transport
/// helper reads every 30 s. It does not talk to the daemon.
fn tailnet(args: &[String]) -> ExitCode {
    use daemon::tailnet::{add_peer, lock_peer_dir, parse_peer_file, read_peer_bytes, remove_peer, write_peer_file, PEER_FILE};
    enum Action<'a> {
        List,
        Add(&'a str),
        Remove(&'a str),
    }
    let action = match args {
        [cmd] if cmd == "list" => Action::List,
        [cmd, addr] if cmd == "add" => Action::Add(addr),
        [cmd, addr] if cmd == "remove" => Action::Remove(addr),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    let path = Path::new(PEER_FILE);
    // Held from the read to the rename, so concurrent edits cannot lose one;
    // `list` changes nothing and takes no lock (and creates no directory).
    let editing = !matches!(action, Action::List);
    let _lock = match editing.then(|| lock_peer_dir(path)).transpose() {
        Ok(l) => l,
        Err(e) => {
            eprintln!("pocket-pam-ctl: cannot lock {}: {e}", path.parent().map(|d| d.display().to_string()).unwrap_or_default());
            return ExitCode::from(1);
        }
    };
    let current = match read_peer_bytes(path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("pocket-pam-ctl: {PEER_FILE} is refused ({}); fix or remove it by hand", e.code());
            return ExitCode::from(1);
        }
    };
    let (edited, done, arg) = match action {
        Action::List => {
            return match parse_peer_file(&current) {
                Ok(peers) if peers.is_empty() => {
                    println!("No tailnet addresses listed.");
                    ExitCode::SUCCESS
                }
                Ok(peers) => {
                    for p in peers {
                        println!("{p}");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("pocket-pam-ctl: {PEER_FILE} is refused ({}); fix or remove it by hand", e.code());
                    ExitCode::from(1)
                }
            };
        }
        Action::Add(addr) => (add_peer(&current, addr), format!("Added {addr}."), addr),
        Action::Remove(addr) => (remove_peer(&current, addr), format!("Removed {addr}."), addr),
    };
    let edited = match edited {
        Ok(b) => b,
        Err(e) => {
            eprintln!("pocket-pam-ctl: {arg}: {}", e.text());
            return ExitCode::from(1);
        }
    };
    if let Err(e) = write_peer_file(path, &edited) {
        eprintln!("pocket-pam-ctl: cannot write {PEER_FILE}: {e}");
        return ExitCode::from(1);
    }
    println!("{done} The transport helper reads {PEER_FILE} within 30 s.");
    ExitCode::SUCCESS
}

extern "C" fn leave_alt_screen(_sig: libc::c_int) {
    // Async-signal-safe: tcsetattr(3), write(2), and _exit(2) only. Closing
    // the admin socket on exit cancels a pairing in progress (§7.4 admin EOF).
    daemon::ctl::restore_terminal_from_handler();
    // SAFETY: a static buffer and plain syscalls.
    unsafe {
        libc::write(1, ALT_SCREEN_OFF.as_ptr().cast(), ALT_SCREEN_OFF.len());
        libc::write(1, b"\nCancelled.\n".as_ptr().cast(), 12);
        libc::_exit(130);
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|a| a == "tailnet") {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("pocket-pam-ctl must run as root (for example with sudo)");
            return ExitCode::from(1);
        }
        return tailnet(&args[1..]);
    }
    let mut account = None;
    let mut other = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--account" if i + 1 < args.len() => {
                account = Some(args[i + 1].clone());
                i += 1;
            }
            "--other-account" => other = true,
            _ => {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    let (Some(command), Some(account)) = (args.first(), account) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("pocket-pam-ctl must run as root (for example with sudo)");
        return ExitCode::from(1);
    }
    let socket = Path::new(ADMIN_SOCKET);
    let result = match command.as_str() {
        "enroll" => {
            // SAFETY: isatty and signal with a valid handler.
            let tty = unsafe { libc::isatty(1) == 1 && libc::isatty(0) == 1 };
            unsafe {
                for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
                    libc::signal(sig, leave_alt_screen as extern "C" fn(libc::c_int) as libc::sighandler_t);
                }
            }
            if !tty {
                // The QR code carries the invitation secret: never into a file or pipe.
                eprintln!("pocket-pam-ctl: enroll shows a secret QR code and needs a terminal");
                return ExitCode::from(2);
            }
            let sudo_user = std::env::var("SUDO_USER").ok();
            let mut display = TerminalDisplay { out: std::io::stdout() };
            enroll(socket, &account, sudo_user.as_deref(), other, 0, &mut display, &mut std::io::stdout())
        }
        "revoke" if !other => simple(socket, AdminType::Revoke, &account),
        "status" if !other => simple(socket, AdminType::Status, &account),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(f) => {
            println!("{}", f.text());
            if f.success() { ExitCode::SUCCESS } else { ExitCode::from(1) }
        }
        Err(CtlError::Usage(m)) => {
            eprintln!("pocket-pam-ctl: {m}");
            ExitCode::from(2)
        }
        Err(CtlError::Io(e)) => {
            eprintln!("pocket-pam-ctl: cannot talk to the daemon: {e}");
            ExitCode::from(1)
        }
        Err(CtlError::Protocol) => {
            eprintln!("pocket-pam-ctl: unexpected answer from the daemon");
            ExitCode::from(1)
        }
    }
}
