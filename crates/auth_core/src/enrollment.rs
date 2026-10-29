#![allow(deprecated)]
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use crate::error::AuthCoreError;

/// An enrolled public key associated with a local account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrolledKey {
    pub account: String,
    pub public_key: Vec<u8>,
    pub key_id: Option<String>,
    pub enrolled_at: Option<u64>,
}

/// Read-only trait for looking up enrolled keys.
///
/// Per architecture proposal §3 and acceptance criterion 8:
/// The daemon must never autonomously write to the enrollment store.
/// Enrolled keys are administered out-of-band by a privileged enrollment tool.
pub trait EnrollmentStore: Send + Sync {
    /// Retrieve the enrolled key for the specified account, or None if not enrolled.
    fn get_enrolled_key(&self, account: &str) -> Result<Option<EnrolledKey>, AuthCoreError>;
}

/// In-memory enrollment store for testing and development.
pub struct MockEnrollmentStore {
    keys: RwLock<HashMap<String, EnrolledKey>>,
}

impl MockEnrollmentStore {
    pub fn new() -> Self {
        Self {
            keys: RwLock::new(HashMap::new()),
        }
    }

    pub fn with_key(self, account: impl Into<String>, public_key: Vec<u8>) -> Self {
        let acc = account.into();
        let key = EnrolledKey {
            account: acc.clone(),
            public_key,
            key_id: None,
            enrolled_at: None,
        };
        // Expect/unwrap is forbidden on untrusted paths, but in builder pattern setup:
        if let Ok(mut map) = self.keys.write() {
            map.insert(acc, key);
        }
        self
    }

    pub fn add_key(&self, account: impl Into<String>, public_key: Vec<u8>) {
        let acc = account.into();
        let key = EnrolledKey {
            account: acc.clone(),
            public_key,
            key_id: None,
            enrolled_at: None,
        };
        if let Ok(mut map) = self.keys.write() {
            map.insert(acc, key);
        }
    }

    pub fn remove_key(&self, account: &str) {
        if let Ok(mut map) = self.keys.write() {
            map.remove(account);
        }
    }
}

impl Default for MockEnrollmentStore {
    fn default() -> Self {
        Self::new()
    }
}

impl EnrollmentStore for MockEnrollmentStore {
    fn get_enrolled_key(&self, account: &str) -> Result<Option<EnrolledKey>, AuthCoreError> {
        match self.keys.read() {
            Ok(map) => Ok(map.get(account).cloned()),
            Err(e) => Err(AuthCoreError::StoreError(format!(
                "failed to acquire read lock on mock store: {}",
                e
            ))),
        }
    }
}

/// Read-only directory-based enrollment store.
///
/// Looks for public key files in `<dir>/<account>.pub`.
/// The file contents may be raw binary or hex-encoded public key bytes.
pub struct DirectoryEnrollmentStore {
    base_dir: PathBuf,
}

impl DirectoryEnrollmentStore {
    pub fn new(base_dir: impl AsRef<Path>) -> Self {
        Self {
            base_dir: base_dir.as_ref().to_path_buf(),
        }
    }

    pub fn base_dir(&self) -> &Path {
        &self.base_dir
    }
}

impl EnrollmentStore for DirectoryEnrollmentStore {
    fn get_enrolled_key(&self, account: &str) -> Result<Option<EnrolledKey>, AuthCoreError> {
        // Prevent path traversal attacks in account names
        if account.is_empty()
            || account.contains('/')
            || account.contains('\\')
            || account.contains("..")
        {
            return Err(AuthCoreError::StoreError(format!(
                "invalid account name format: '{}'",
                account
            )));
        }

        let key_file = self.base_dir.join(format!("{}.pub", account));
        if !key_file.exists() {
            return Ok(None);
        }

        let data = fs::read(&key_file).map_err(|e| {
            AuthCoreError::StoreError(format!(
                "failed to read enrollment key at {}: {}",
                key_file.display(),
                e
            ))
        })?;

        let public_key = validate_and_parse_key(&data, &key_file)?;

        Ok(Some(EnrolledKey {
            account: account.to_string(),
            public_key,
            key_id: None,
            enrolled_at: None,
        }))
    }
}

fn validate_and_parse_key(data: &[u8], path: &Path) -> Result<Vec<u8>, AuthCoreError> {
    if data.is_empty() {
        return Err(AuthCoreError::StoreError(format!(
            "malformed enrollment file at {}: file is empty (0 bytes)",
            path.display()
        )));
    }

    // Check if file content is ASCII text
    if let Ok(s) = std::str::from_utf8(data) {
        let trimmed = s.trim();
        if trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
            if trimmed.len() != 66 && trimmed.len() != 130 {
                return Err(AuthCoreError::StoreError(format!(
                    "malformed or truncated enrollment key at {}: hex length {} is invalid (expected 66 for compressed SEC1 or 130 for uncompressed)",
                    path.display(),
                    trimmed.len()
                )));
            }
            let bytes = hex_decode(trimmed).map_err(|_| {
                AuthCoreError::StoreError(format!(
                    "failed to decode hex enrollment key at {}",
                    path.display()
                ))
            })?;
            validate_sec1_bytes(&bytes, path)?;
            return Ok(bytes);
        } else if trimmed.chars().any(|c| c.is_ascii_graphic()) {
            return Err(AuthCoreError::StoreError(format!(
                "malformed enrollment key at {}: text contains non-hex characters",
                path.display()
            )));
        }
    }

    // Binary format
    validate_sec1_bytes(data, path)?;
    Ok(data.to_vec())
}

fn validate_sec1_bytes(bytes: &[u8], path: &Path) -> Result<(), AuthCoreError> {
    match bytes.len() {
        33 => {
            if bytes[0] != 0x02 && bytes[0] != 0x03 {
                return Err(AuthCoreError::StoreError(format!(
                    "malformed enrollment key at {}: compressed SEC1 point must start with 0x02 or 0x03, found 0x{:02x}",
                    path.display(),
                    bytes[0]
                )));
            }
            if bytes[1..33].iter().all(|&b| b == 0) {
                return Err(AuthCoreError::StoreError(format!(
                    "malformed enrollment key at {}: point X coordinate cannot be zero",
                    path.display()
                )));
            }
            Ok(())
        }
        65 => {
            if bytes[0] != 0x04 {
                return Err(AuthCoreError::StoreError(format!(
                    "malformed enrollment key at {}: uncompressed SEC1 point must start with 0x04, found 0x{:02x}",
                    path.display(),
                    bytes[0]
                )));
            }
            if bytes[1..33].iter().all(|&b| b == 0) || bytes[33..65].iter().all(|&b| b == 0) {
                return Err(AuthCoreError::StoreError(format!(
                    "malformed enrollment key at {}: point coordinates cannot be zero",
                    path.display()
                )));
            }
            Ok(())
        }
        other => Err(AuthCoreError::StoreError(format!(
            "malformed or truncated enrollment key at {}: invalid byte length {} (expected 33 or 65 bytes)",
            path.display(),
            other
        ))),
    }
}

fn hex_decode(s: &str) -> Result<Vec<u8>, ()> {
    if !s.len().is_multiple_of(2) {
        return Err(());
    }
    let mut bytes = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        let byte = u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| ())?;
        bytes.push(byte);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mock_store() {
        let store = MockEnrollmentStore::new().with_key("alice", vec![1, 2, 3]);
        assert_eq!(
            store.get_enrolled_key("alice").unwrap().unwrap().public_key,
            vec![1, 2, 3]
        );
        assert!(store.get_enrolled_key("bob").unwrap().is_none());

        store.add_key("bob", vec![4, 5, 6]);
        assert_eq!(
            store.get_enrolled_key("bob").unwrap().unwrap().public_key,
            vec![4, 5, 6]
        );
    }

    #[test]
    fn test_directory_store_traversal() {
        let store = DirectoryEnrollmentStore::new("/tmp");
        assert!(store.get_enrolled_key("../etc/passwd").is_err());
        assert!(store.get_enrolled_key("foo/bar").is_err());
    }

    struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        fn new(name: &str) -> Self {
            let mut path = std::env::temp_dir();
            path.push(format!(
                "pocket_pam_test_{}_{}",
                name,
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn test_directory_store_valid_hex_key() {
        let dir = TestDir::new("valid_hex");
        let store = DirectoryEnrollmentStore::new(dir.path());
        let valid_hex = format!("02{}", "1a".repeat(32));
        fs::write(dir.path().join("alice.pub"), valid_hex).unwrap();

        let key = store
            .get_enrolled_key("alice")
            .unwrap()
            .expect("should find alice");
        assert_eq!(key.public_key.len(), 33);
        assert_eq!(key.public_key[0], 0x02);
    }

    #[test]
    fn test_directory_store_malformed_keys_fail_closed() {
        let dir = TestDir::new("malformed");
        let store = DirectoryEnrollmentStore::new(dir.path());

        // 1. Empty file
        fs::write(dir.path().join("empty.pub"), b"").unwrap();
        assert!(matches!(
            store.get_enrolled_key("empty"),
            Err(AuthCoreError::StoreError(_))
        ));

        // 2. Truncated hex
        fs::write(dir.path().join("truncated_hex.pub"), "021122").unwrap();
        assert!(matches!(
            store.get_enrolled_key("truncated_hex"),
            Err(AuthCoreError::StoreError(_))
        ));

        // 3. Truncated binary
        fs::write(dir.path().join("truncated_bin.pub"), [0x02, 0x01, 0x02]).unwrap();
        assert!(matches!(
            store.get_enrolled_key("truncated_bin"),
            Err(AuthCoreError::StoreError(_))
        ));

        // 4. Non-hex characters
        let invalid_hex = format!("02{}zz", "1a".repeat(31));
        fs::write(dir.path().join("non_hex.pub"), invalid_hex).unwrap();
        assert!(matches!(
            store.get_enrolled_key("non_hex"),
            Err(AuthCoreError::StoreError(_))
        ));

        // 5. Invalid SEC1 prefix
        let wrong_prefix = format!("05{}", "1a".repeat(32));
        fs::write(dir.path().join("wrong_prefix.pub"), wrong_prefix).unwrap();
        assert!(matches!(
            store.get_enrolled_key("wrong_prefix"),
            Err(AuthCoreError::StoreError(_))
        ));

        // 6. Zero coordinate
        let zero_coord = format!("02{}", "00".repeat(32));
        fs::write(dir.path().join("zero_coord.pub"), zero_coord).unwrap();
        assert!(matches!(
            store.get_enrolled_key("zero_coord"),
            Err(AuthCoreError::StoreError(_))
        ));
    }
}
