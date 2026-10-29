//! Test-only: the real transport helper ([`run`], DNS-SD browsing on) against
//! a daemon socket named on the command line, for the T14 `real-phone` tier
//! (tests/pam_vm_t14/README.md). There the daemon runs in a NAT'd VM and its
//! `transport.sock` is reached through an SSH-forwarded socket, because the
//! VM cannot see the phone's LAN. The product binary takes only an optional
//! `--bluetooth` flag and always uses `/run/pocket-pam/transport.sock`.
//!
//!   forwarded_helper <daemon socket> [--bluetooth]
//!
//! `--bluetooth` adds Bluetooth LE through BlueZ (docs/protocol_v2.md §9.3), for
//! trying the helper by hand against a stand-in daemon.

use std::sync::Arc;

use transport_helper::bluez::BluezBackend;
use transport_helper::runtime::{run, HelperConfig, TailnetPeers};

fn main() -> std::process::ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let (socket, bluetooth) = match args.as_slice() {
        [socket] => (socket, false),
        [socket, flag] if flag == "--bluetooth" => (socket, true),
        _ => {
            eprintln!("usage: forwarded_helper <daemon socket> [--bluetooth]");
            return std::process::ExitCode::from(2);
        }
    };
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("forwarded_helper must not run as root");
        return std::process::ExitCode::from(1);
    }
    let cfg = HelperConfig { daemon_socket: socket.into(), mdns: true, static_endpoints: vec![], ble: bluetooth.then(|| Arc::new(BluezBackend) as Arc<dyn transport_helper::ble_io::BleBackend>), tailnet: TailnetPeers::None };
    let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("forwarded_helper: {e}");
            return std::process::ExitCode::from(1);
        }
    };
    runtime.block_on(run(cfg));
    std::process::ExitCode::SUCCESS
}
