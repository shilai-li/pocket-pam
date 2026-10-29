//! The helper binary's command line (docs/protocol_v2.md §9.3): Bluetooth is
//! off unless `--bluetooth` is the one argument; anything else is refused
//! before the helper does anything.

use std::process::Command;

fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_pocket-pam-transport")).args(args).output().unwrap()
}

#[test]
fn t16_unknown_arguments_are_refused() {
    for args in [&["--bogus"][..], &["--bluetooth", "--bogus"], &["bluetooth"], &["--bluetooth=1"], &["--bluetooth", "--bluetooth"]] {
        let out = run(args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("usage: pocket-pam-transport [--bluetooth]"), "{args:?}");
    }
}
