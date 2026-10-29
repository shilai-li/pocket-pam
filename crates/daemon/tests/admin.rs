//! Enrollment of UID 0 refused, docs/protocol_v2.md §15 T8 (revision 17):
//! `ENROLL_START` step 1 of §7.3 and its check order.
//! Runs by default now that `daemon::admin` is implemented.

use daemon::admin::{check_enroll_start, ctl_enroll_check, failed, AccountState, CtlCheck, StartCheck};
use daemon::router::Lookup;

fn check(account: &str, lookup: Lookup, state: AccountState) -> StartCheck {
    check_enroll_start(account, lookup, state).unwrap_or_else(|e| panic!("{account:?}: {e:?}"))
}

const NONE: AccountState = AccountState { active_record: false, transaction_open: false, revoking: false };

#[test]
fn t8_enroll_uid0_refused_by_uid() {
    // Root by UID, whatever the name: "root" and an alias such as "toor".
    for name in ["root", "toor", "alice"] {
        assert_eq!(check(name, Lookup::Found { uid: 0 }, NONE), StartCheck::Failed(failed::ACCOUNT_INVALID_OR_ROOT), "{name}");
    }
    // UID 0 is refused before any other state is considered.
    let busy = AccountState { active_record: true, transaction_open: true, revoking: true };
    assert_eq!(check("root", Lookup::Found { uid: 0 }, busy), StartCheck::Failed(failed::ACCOUNT_INVALID_OR_ROOT));
    // An ordinary account proceeds with its UID.
    assert_eq!(check("alice", Lookup::Found { uid: 1000 }, NONE), StartCheck::Proceed { uid: 1000 });
    assert_eq!(check("svc", Lookup::Found { uid: 1 }, NONE), StartCheck::Proceed { uid: 1 });
    // The converse: the name "root" with a non-zero UID is an ordinary account.
    assert_eq!(check("root", Lookup::Found { uid: 1000 }, NONE), StartCheck::Proceed { uid: 1000 });
}

#[test]
fn t8_enroll_start_order() {
    let found = Lookup::Found { uid: 1000 };
    let active = AccountState { active_record: true, ..NONE };
    let open = AccountState { transaction_open: true, ..NONE };
    let revoking = AccountState { revoking: true, ..NONE };
    let long = "a".repeat(257);
    let max = "a".repeat(256);
    // Byte, not character, limits: "é" is 2 bytes, so 128 of them are 256
    // bytes (proceed) and 129 are 258 bytes but only 129 characters (refused).
    let max_multibyte = "\u{e9}".repeat(128);
    let long_multibyte = "\u{e9}".repeat(129);
    let cases: Vec<(&str, &str, Lookup, AccountState, StartCheck)> = vec![
        ("empty_name", "", found, NONE, StartCheck::Failed(failed::ACCOUNT_INVALID_OR_ROOT)),
        ("name_257_bytes", &long, found, NONE, StartCheck::Failed(failed::ACCOUNT_INVALID_OR_ROOT)),
        ("name_256_bytes", &max, found, NONE, StartCheck::Proceed { uid: 1000 }),
        ("name_256_bytes_multibyte", &max_multibyte, found, NONE, StartCheck::Proceed { uid: 1000 }),
        ("name_258_bytes_multibyte", &long_multibyte, found, NONE, StartCheck::Failed(failed::ACCOUNT_INVALID_OR_ROOT)),
        ("name_with_newline", "ali\nce", found, NONE, StartCheck::Failed(failed::ACCOUNT_INVALID_OR_ROOT)),
        ("name_with_del", "ali\u{7f}ce", found, NONE, StartCheck::Failed(failed::ACCOUNT_INVALID_OR_ROOT)),
        ("name_with_c1", "ali\u{85}ce", found, NONE, StartCheck::Failed(failed::ACCOUNT_INVALID_OR_ROOT)),
        ("name_with_nul", "ali\u{0}ce", found, NONE, StartCheck::Failed(failed::ACCOUNT_INVALID_OR_ROOT)),
        ("name_with_us", "ali\u{1f}ce", found, NONE, StartCheck::Failed(failed::ACCOUNT_INVALID_OR_ROOT)),
        ("name_with_c1_first", "ali\u{80}ce", found, NONE, StartCheck::Failed(failed::ACCOUNT_INVALID_OR_ROOT)),
        ("name_with_c1_last", "ali\u{9f}ce", found, NONE, StartCheck::Failed(failed::ACCOUNT_INVALID_OR_ROOT)),
        ("name_with_nbsp_after_c1", "ali\u{a0}ce", found, NONE, StartCheck::Proceed { uid: 1000 }),
        ("non_ascii_name", "josé", found, NONE, StartCheck::Proceed { uid: 1000 }),
        ("unknown", "alice", Lookup::NotFound, NONE, StartCheck::Failed(failed::ACCOUNT_INVALID_OR_ROOT)),
        ("lookup_error", "alice", Lookup::Error, NONE, StartCheck::Failed(failed::INTERNAL)),
        ("active_record", "alice", found, active, StartCheck::Failed(failed::ALREADY_ENROLLED)),
        ("open_transaction", "alice", found, open, StartCheck::Failed(failed::BUSY)),
        ("revoking", "alice", found, revoking, StartCheck::Failed(failed::BUSY)),
        // Order: name before lookup, lookup before state, active before busy.
        ("bad_name_before_lookup_error", "", Lookup::Error, NONE, StartCheck::Failed(failed::ACCOUNT_INVALID_OR_ROOT)),
        ("unknown_before_state", "alice", Lookup::NotFound, active, StartCheck::Failed(failed::ACCOUNT_INVALID_OR_ROOT)),
        ("lookup_error_before_state", "alice", Lookup::Error, active, StartCheck::Failed(failed::INTERNAL)),
        (
            "active_before_busy",
            "alice",
            found,
            AccountState { active_record: true, transaction_open: true, revoking: false },
            StartCheck::Failed(failed::ALREADY_ENROLLED),
        ),
    ];
    for (name, account, lookup, state, want) in cases {
        assert_eq!(check(account, lookup, state), want, "{name}");
    }
}

/// §7.1 (revision 17): ctl requires `--other-account` when the account is not
/// the invoking user, compared byte for byte, and always without `SUDO_USER`.
#[test]
fn t8_ctl_other_account_rule() {
    let cases: Vec<(&str, &str, Option<&str>, bool, CtlCheck)> = vec![
        ("self", "alice", Some("alice"), false, CtlCheck::Proceed),
        ("self_with_flag", "alice", Some("alice"), true, CtlCheck::Proceed),
        ("other_without_flag", "bob", Some("alice"), false, CtlCheck::NeedsOtherAccount),
        ("other_with_flag", "bob", Some("alice"), true, CtlCheck::Proceed),
        ("case_differs", "Alice", Some("alice"), false, CtlCheck::NeedsOtherAccount),
        ("normalization_differs", "jose\u{301}", Some("jos\u{e9}"), false, CtlCheck::NeedsOtherAccount),
        ("root_shell_without_flag", "alice", None, false, CtlCheck::NeedsOtherAccount),
        ("root_shell_with_flag", "alice", None, true, CtlCheck::Proceed),
        ("empty_sudo_user", "alice", Some(""), false, CtlCheck::NeedsOtherAccount),
    ];
    for (name, account, sudo_user, flag, want) in cases {
        assert_eq!(ctl_enroll_check(account, sudo_user, flag).expect("ctl check"), want, "{name}");
    }
}
