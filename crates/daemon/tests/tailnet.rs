//! `pocket-pam-ctl tailnet` (docs/protocol_v2.md §9.4, §15 T17): editing the
//! peer file keeps every other line, enforces the address rule and the limits
//! of `tests/vectors/tailnet_v2.json`, refuses to edit a file the helper would
//! refuse, and replaces the file atomically with mode 0644.

use std::os::unix::fs::PermissionsExt;

use daemon::tailnet::{add_peer, parse_peer_file, remove_peer, write_peer_file, EditError, PeerFileError};

fn peers(file: &[u8]) -> Vec<String> {
    parse_peer_file(file).unwrap().iter().map(|a| a.to_string()).collect()
}

#[test]
fn t17_add_to_nothing() {
    let out = add_peer(b"", "100.101.102.103").unwrap();
    assert_eq!(peers(&out), ["100.101.102.103"]);
}

#[test]
fn t17_add_keeps_comments_and_order() {
    let before = b"# phones\n100.64.0.1\n\n# old one\n";
    let out = add_peer(before, "100.64.0.2").unwrap();
    assert_eq!(peers(&out), ["100.64.0.1", "100.64.0.2"]);
    assert!(out.starts_with(before), "existing lines unchanged");
    let no_newline = add_peer(b"100.64.0.1", "100.64.0.2").unwrap();
    assert_eq!(peers(&no_newline), ["100.64.0.1", "100.64.0.2"], "a last line without a newline");
}

#[test]
fn t17_add_refuses_what_the_helper_would_refuse() {
    assert_eq!(add_peer(b"", "100.064.0.1"), Err(EditError::MalformedAddress));
    assert_eq!(add_peer(b"", "phone.tail1234.ts.net"), Err(EditError::MalformedAddress));
    assert_eq!(add_peer(b"", " 100.64.0.1"), Err(EditError::MalformedAddress), "the argument is exact");
    assert_eq!(add_peer(b"", "192.168.0.20"), Err(EditError::NotTailnet));
    assert_eq!(add_peer(b"", "100.100.100.100"), Err(EditError::NotTailnet));
    assert_eq!(add_peer(b"100.64.0.1\n", "100.64.0.1"), Err(EditError::AlreadyListed));
    let four = b"100.64.0.1\n100.64.0.2\n100.64.0.3\n100.64.0.4\n";
    assert_eq!(add_peer(four, "100.64.0.5"), Err(EditError::TooMany));
    assert_eq!(add_peer(b"10.0.0.1\n", "100.64.0.1"), Err(EditError::Existing(PeerFileError::NotTailnet)));
    let big = vec![b'#'; 4090];
    assert_eq!(add_peer(&big, "100.64.0.1"), Err(EditError::Result(PeerFileError::TooLarge)));
}

#[test]
fn t17_remove() {
    let before = b"# phones\n100.64.0.1\n  100.64.0.2 \r\n# 100.64.0.2 was the old phone\n";
    let out = remove_peer(before, "100.64.0.2").unwrap();
    assert_eq!(peers(&out), ["100.64.0.1"]);
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("# phones\n") && text.contains("# 100.64.0.2 was the old phone\n"), "comments stay: {text:?}");
    assert_eq!(remove_peer(b"100.64.0.1\n", "100.64.0.2"), Err(EditError::NotListed));
    assert_eq!(remove_peer(b"100.64.0.1\n", "nonsense"), Err(EditError::MalformedAddress));
    assert_eq!(remove_peer(b"\xff", "100.64.0.1"), Err(EditError::Existing(PeerFileError::NotUtf8)));
    assert_eq!(peers(&remove_peer(b"100.64.0.1\n", "100.64.0.1").unwrap()), Vec::<String>::new());
}

#[test]
fn t17_write_replaces_the_file_with_mode_0644() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pocket-pam").join("tailnet_peers");
    write_peer_file(&path, b"100.64.0.1\n").unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"100.64.0.1\n");
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o7777, 0o644);
    let dmode = std::fs::metadata(path.parent().unwrap()).unwrap().permissions().mode();
    assert_eq!(dmode & 0o7777, 0o755, "the created directory");
    write_peer_file(&path, b"100.64.0.2\n").unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"100.64.0.2\n");
    let left: Vec<_> = std::fs::read_dir(path.parent().unwrap()).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(left, ["tailnet_peers"], "no temporary file is left behind");
}

/// `ctl` holds an exclusive lock on the file's directory from
/// reading to renaming, so two edits at once cannot lose one; the lock
/// creates the directory if it is missing.
#[test]
fn t17_edits_are_serialized_by_a_directory_lock() {
    use std::os::fd::AsRawFd;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pocket-pam").join("tailnet_peers");
    let held = daemon::tailnet::lock_peer_dir(&path).unwrap();
    assert!(path.parent().unwrap().is_dir());
    let other = std::fs::File::open(path.parent().unwrap()).unwrap();
    // SAFETY: flock on a valid descriptor.
    let rc = unsafe { libc::flock(other.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    assert_eq!(rc, -1, "a second editor must wait");
    drop(held);
    // SAFETY: as above.
    assert_eq!(unsafe { libc::flock(other.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }, 0, "free once released");
}

#[test]
fn t17_symlink_parent_directory_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("real");
    std::fs::create_dir(&target).unwrap();
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let path = link.join("tailnet_peers");
    assert!(daemon::tailnet::lock_peer_dir(&path).is_err(), "symlink parent refused on lock");
    assert!(write_peer_file(&path, b"100.64.0.1\n").is_err(), "symlink parent refused on write");
}
