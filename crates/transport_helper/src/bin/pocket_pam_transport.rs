//! `pocket-pam-transport`: the unprivileged transport helper
//! (docs/protocol_v2.md §9). Run by systemd as `pocket-pam-transport`
//! (packaging/systemd/pocket-pam-transport.service). The one optional argument,
//! `--bluetooth`, adds Bluetooth LE through BlueZ (§9.3, ADR 0014); without it
//! the helper does what it did before and opens no Bluetooth socket. Tailnet
//! peers (§9.4, ADR 0017) come from `/etc/pocket-pam/tailnet_peers`, which
//! root writes with `pocket-pam-ctl tailnet`; without that file there are none.

use std::sync::Arc;

use transport_helper::bluez::BluezBackend;
use transport_helper::runtime::{run, HelperConfig, TailnetPeers};

/// `Some(bluetooth)` for no argument or exactly `--bluetooth`; `None` otherwise.
fn parse_args(args: &[std::ffi::OsString]) -> Option<bool> {
    match args {
        [] => Some(false),
        [a] if a == "--bluetooth" => Some(true),
        _ => None,
    }
}

fn main() -> std::process::ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let Some(bluetooth) = parse_args(&args) else {
        eprintln!("usage: pocket-pam-transport [--bluetooth]");
        return std::process::ExitCode::from(2);
    };
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("pocket-pam-transport must not run as root");
        return std::process::ExitCode::from(1);
    }
    let cfg = HelperConfig {
        daemon_socket: "/run/pocket-pam/transport.sock".into(),
        mdns: true,
        static_endpoints: vec![],
        tailnet: TailnetPeers::File(transport_helper::tailnet::PEER_FILE.into()),
        ble: bluetooth.then(|| Arc::new(BluezBackend) as Arc<dyn transport_helper::ble_io::BleBackend>),
    };
    let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("pocket-pam-transport: {e}");
            return std::process::ExitCode::from(1);
        }
    };
    runtime.block_on(run(cfg));
    std::process::ExitCode::SUCCESS
}
