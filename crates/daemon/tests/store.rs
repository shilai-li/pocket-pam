//! The state directory (§7.3-§7.4, §12): record encoding, durable writes,
//! the host key, and the startup scan.

use daemon::enrollment::{startup, Record, RecordState, StoredFile};
use daemon::store::{decode_record, encode_record, Store};
use std::os::unix::fs::PermissionsExt;

fn record(account: &str, state: RecordState) -> Record {
    Record {
        account: account.into(),
        uid: 1000,
        enrollment_id: [1; 16],
        phone_static: [2; 32],
        approval_pub: vec![4; 91],
        psk: [3; 32],
        device_label: "Phone \u{e9}".into(),
        created_unix: 1_790_000_000,
        state,
    }
}

#[test]
fn record_round_trip_and_strictness() {
    for state in [RecordState::Pending, RecordState::Active, RecordState::Revoked] {
        let r = record("alice", state);
        assert_eq!(decode_record(&encode_record(&r)), Some(r));
    }
    let good = encode_record(&record("alice", RecordState::Active));
    for cut in [0, 1, good.len() - 1] {
        assert_eq!(decode_record(&good[..cut]), None, "truncated at {cut}");
    }
    let mut extra = good.clone();
    extra.push(0);
    assert_eq!(decode_record(&extra), None, "trailing byte");
}

#[test]
fn durable_writes_and_scan() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state");
    let store = Store::open(&path).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o700);

    let (private, public) = store.host_key().unwrap();
    assert_eq!(store.host_key().unwrap(), (private, public), "the host key is created once");

    assert!(store.write_and_rename(&record("alice", RecordState::Pending)) && store.fsync_dir());
    assert!(store.write_and_rename(&record("alice", RecordState::Active)) && store.fsync_dir());
    assert!(store.write_and_rename(&record("bob", RecordState::Revoked)));
    assert_eq!(store.read_record("alice").map(|r| r.state), Some(RecordState::Active));
    assert_eq!(store.read_record("carol"), None);
    for entry in std::fs::read_dir(&path).unwrap() {
        let mode = entry.unwrap().metadata().unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    std::fs::write(path.join(".tmp_0123456789abcdef"), b"partial").unwrap();
    std::fs::write(path.join("enrollment_0000.cbor"), b"not a record").unwrap();
    let (files, unreadable) = store.scan().unwrap();
    assert_eq!(unreadable, vec!["enrollment_0000.cbor".to_string()]);
    let plan = startup(&files).unwrap();
    assert_eq!(plan.load, vec![record("alice", RecordState::Active)]);
    assert_eq!(plan.delete, vec!["bob".to_string()]);
    assert_eq!(plan.remove_temps, vec![".tmp_0123456789abcdef".to_string()]);
    assert!(store.remove_temp(".tmp_0123456789abcdef"));
    assert!(!store.remove_temp("../escape"));

    assert!(store.unlink("bob") && store.unlink("bob"), "unlink is idempotent");
    assert_eq!(store.read_record("bob"), None);
    let files = store.scan().unwrap().0;
    assert!(files.iter().all(|f| !matches!(f, StoredFile::Temp(_))));
}

#[test]
fn a_record_file_with_another_accounts_content_is_not_trusted() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    assert!(store.write_and_rename(&record("alice", RecordState::Active)));
    // Copy alice's file over bob's name: its content names alice.
    let entries: Vec<_> = std::fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().path()).collect();
    let alice = entries.iter().find(|p| p.file_name().unwrap().to_string_lossy().starts_with("enrollment_")).unwrap();
    assert!(store.write_and_rename(&record("bob", RecordState::Active)));
    let bob_path = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p != alice && p.file_name().unwrap().to_string_lossy().starts_with("enrollment_"))
        .unwrap();
    std::fs::copy(alice, &bob_path).unwrap();
    assert_eq!(store.read_record("bob"), None);
    let (files, unreadable) = store.scan().unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(unreadable.len(), 1);
}

/// A record file that is not a private regular file of ours
/// is not read: wrong mode, a FIFO (which must not block), a symlink.
#[test]
fn unsafe_record_files_are_not_trusted() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    assert!(store.write_and_rename(&record("alice", RecordState::Active)));
    let alice = store.record_path("alice");
    std::fs::set_permissions(&alice, std::fs::Permissions::from_mode(0o666)).unwrap();
    assert_eq!(store.read_record("alice"), None, "group- and world-writable");
    let (files, unreadable) = store.scan().unwrap();
    assert!(files.is_empty() && unreadable.len() == 1);
    std::fs::set_permissions(&alice, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(store.read_record("alice").is_some());

    let fifo = store.record_path("bob");
    let c = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: a valid path.
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    let start = std::time::Instant::now();
    assert_eq!(store.read_record("bob"), None);
    assert!(store.scan().is_ok());
    assert!(start.elapsed() < std::time::Duration::from_secs(1), "a FIFO must not block");
    std::fs::remove_file(&fifo).unwrap();

    std::os::unix::fs::symlink(&alice, store.record_path("carol")).unwrap();
    assert_eq!(store.read_record("carol"), None, "a symlink is not followed");
}

/// The host key is created only when absent; a malformed,
/// oversized, mismatched, or exposed key file stops startup and is kept.
#[test]
fn host_key_is_never_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let path = dir.path().join("host_key");
    let good = store.host_key().unwrap();
    let mut bytes = good.0.to_vec();
    bytes.extend_from_slice(&good.1);
    for (bad, what) in [
        (vec![7u8; 4097], "oversized"),
        (vec![7u8; 63], "short"),
        ([good.0.to_vec(), vec![0u8; 32]].concat(), "halves do not match"),
    ] {
        std::fs::write(&path, &bad).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(store.host_key().is_err(), "{what}");
        assert_eq!(std::fs::read(&path).unwrap(), bad, "{what}: the file was replaced");
    }
    std::fs::write(&path, &bytes).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(store.host_key().is_err(), "readable by others");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(store.host_key().unwrap(), good);
}
