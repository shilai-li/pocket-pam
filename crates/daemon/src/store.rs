//! `/var/lib/pocket-pam/` (docs/protocol_v2.md §7.3-§7.4, §12): the host
//! static key and one record file per enrollment, each `0600` in a `0700`
//! directory owned by root.
//!
//! A durable write creates a temporary file, writes and `fsync`s it, and
//! renames it over the target; the directory `fsync` is a separate step, so
//! the §7.4 sub-operations can each fail on their own. Records are canonical
//! CBOR (§6.1). A record's file name is derived from the SHA-256 of its
//! account, so any §3.3 account name maps to a safe, fixed-length name; the
//! account itself is inside the record.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use auth_core::wire_v2::{cbor_decode_strict, cbor_encode, Cbor};
use zeroize::Zeroize;

use crate::enrollment::{Record, RecordState, StoredFile};

const RECORD_PREFIX: &str = "enrollment_";
const RECORD_SUFFIX: &str = ".cbor";
const TEMP_PREFIX: &str = ".tmp_";
const HOST_KEY: &str = "host_key";
const RECORD_VERSION: u64 = 1;
/// No record comes near this; a larger file is not read.
const MAX_RECORD: u64 = 4096;

pub struct Store {
    dir: PathBuf,
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

fn state_code(s: RecordState) -> u64 {
    match s {
        RecordState::Pending => 1,
        RecordState::Active => 2,
        RecordState::Revoked => 3,
    }
}

/// The record as canonical CBOR.
pub fn encode_record(r: &Record) -> Vec<u8> {
    let map = Cbor::Map(vec![
        (1, Cbor::Uint(RECORD_VERSION)),
        (2, Cbor::Text(r.account.clone())),
        (3, Cbor::Uint(u64::from(r.uid))),
        (4, Cbor::Bytes(r.enrollment_id.to_vec())),
        (5, Cbor::Bytes(r.phone_static.to_vec())),
        (6, Cbor::Bytes(r.approval_pub.clone())),
        (7, Cbor::Bytes(r.psk.to_vec())),
        (8, Cbor::Text(r.device_label.clone())),
        (9, Cbor::Uint(r.created_unix)),
        (10, Cbor::Uint(state_code(r.state))),
    ]);
    let mut out = Vec::new();
    cbor_encode(&map, &mut out);
    out
}

/// Strictly decodes a record; `None` for anything else.
pub fn decode_record(bytes: &[u8]) -> Option<Record> {
    let Ok(Cbor::Map(entries)) = cbor_decode_strict(bytes, 1) else { return None };
    let keys: Vec<u64> = entries.iter().map(|(k, _)| *k).collect();
    if keys != (1..=10).collect::<Vec<u64>>() {
        return None;
    }
    let get = |k: u64| &entries[(k - 1) as usize].1;
    let uint = |k| match get(k) {
        Cbor::Uint(n) => Some(*n),
        _ => None,
    };
    let text = |k| match get(k) {
        Cbor::Text(t) => Some(t.clone()),
        _ => None,
    };
    let bytes_n = |k, n: usize| match get(k) {
        Cbor::Bytes(b) if b.len() == n => Some(b.clone()),
        _ => None,
    };
    if uint(1)? != RECORD_VERSION {
        return None;
    }
    let state = match uint(10)? {
        1 => RecordState::Pending,
        2 => RecordState::Active,
        3 => RecordState::Revoked,
        _ => return None,
    };
    Some(Record {
        account: text(2)?,
        uid: u32::try_from(uint(3)?).ok()?,
        enrollment_id: bytes_n(4, 16)?.try_into().ok()?,
        phone_static: bytes_n(5, 32)?.try_into().ok()?,
        approval_pub: bytes_n(6, 91)?,
        psk: bytes_n(7, 32)?.try_into().ok()?,
        device_label: text(8)?,
        created_unix: uint(9)?,
        state,
    })
}

/// Fills `out` from the kernel CSPRNG.
pub fn random_bytes(out: &mut [u8]) -> io::Result<()> {
    let mut filled = 0;
    while filled < out.len() {
        // SAFETY: the pointer and length describe the unfilled part of `out`.
        let n = unsafe { libc::getrandom(out[filled..].as_mut_ptr().cast(), out.len() - filled, 0) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "getrandom returned 0"));
        }
        filled += n as usize;
    }
    Ok(())
}

impl Store {
    /// Opens (creating if needed) the state directory, which must be a real
    /// directory owned by the current user with mode `0700`.
    pub fn open(dir: &Path) -> io::Result<Store> {
        if !dir.exists() {
            fs::DirBuilder::new().mode(0o700).create(dir)?;
        }
        let meta = fs::symlink_metadata(dir)?;
        // SAFETY: geteuid has no preconditions.
        let euid = unsafe { libc::geteuid() };
        if !meta.is_dir() || meta.uid() != euid {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "state directory is not ours"));
        }
        if meta.mode() & 0o077 != 0 {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
        Ok(Store { dir: dir.to_path_buf() })
    }

    pub fn record_path(&self, account: &str) -> PathBuf {
        self.dir.join(format!("{RECORD_PREFIX}{}{RECORD_SUFFIX}", sha256_hex(account.as_bytes())))
    }

    /// Temporary file, write, `fsync`, rename over `target` (no directory fsync).
    fn write_file(&self, target: &Path, bytes: &[u8]) -> io::Result<()> {
        let mut suffix = [0u8; 8];
        random_bytes(&mut suffix)?;
        let name: String = suffix.iter().map(|b| format!("{b:02x}")).collect();
        let tmp = self.dir.join(format!("{TEMP_PREFIX}{name}"));
        let result = (|| {
            let mut f = OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&tmp)?;
            f.write_all(bytes)?;
            f.sync_all()?;
            fs::rename(&tmp, target)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result
    }

    /// §7.4 durable write, first part: false leaves the old file in force.
    pub fn write_and_rename(&self, record: &Record) -> bool {
        let mut encoded = encode_record(record);
        let ok = self.write_file(&self.record_path(&record.account), &encoded).is_ok();
        encoded.zeroize();
        ok
    }

    /// Unlinks the account's file; a missing file counts as unlinked.
    pub fn unlink(&self, account: &str) -> bool {
        match fs::remove_file(self.record_path(account)) {
            Ok(()) => true,
            Err(e) => e.kind() == io::ErrorKind::NotFound,
        }
    }

    pub fn fsync_dir(&self) -> bool {
        File::open(&self.dir).and_then(|d| d.sync_all()).is_ok()
    }

    /// Reads a small file we own: opened without following a symlink and
    /// without blocking on a FIFO, then required to be a regular file owned
    /// by this user with no group or other access.
    /// `Ok(None)` if it does not exist.
    fn read_owned(path: &Path) -> io::Result<Option<Vec<u8>>> {
        let f = match OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let meta = f.metadata()?;
        // SAFETY: geteuid has no preconditions.
        let euid = unsafe { libc::geteuid() };
        if !meta.file_type().is_file() || meta.uid() != euid || meta.mode() & 0o077 != 0 {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "not a private regular file"));
        }
        let mut bytes = Vec::new();
        f.take(MAX_RECORD + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_RECORD {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "too large"));
        }
        Ok(Some(bytes))
    }

    pub fn read_record(&self, account: &str) -> Option<Record> {
        let mut bytes = Self::read_owned(&self.record_path(account)).ok()??;
        let r = decode_record(&bytes);
        bytes.zeroize();
        let r = r?;
        // A record whose content names another account is not this one's.
        (r.account == account).then_some(r)
    }

    /// The host static key pair, created durably at first start (§7.3 step
    /// 2). Created only when the file does not exist: a file that cannot be
    /// read, has the wrong size or ownership, or whose public half does not
    /// match its private half stops the daemon.
    pub fn host_key(&self) -> io::Result<([u8; 32], [u8; 32])> {
        let path = self.dir.join(HOST_KEY);
        if let Some(mut bytes) = Self::read_owned(&path)? {
            if bytes.len() != 64 {
                bytes.zeroize();
                return Err(io::Error::new(io::ErrorKind::InvalidData, "host key file is malformed"));
            }
            let mut private: [u8; 32] = bytes[..32].try_into().expect("32 bytes");
            let public: [u8; 32] = bytes[32..].try_into().expect("32 bytes");
            bytes.zeroize();
            if auth_core::noise_v2::public_key(&private).ok() != Some(public) {
                private.zeroize();
                return Err(io::Error::new(io::ErrorKind::InvalidData, "host key halves do not match"));
            }
            return Ok((private, public));
        }
        let (mut private, public) = auth_core::noise_v2::generate_keypair()
            .map_err(|_| io::Error::other("host key generation failed"))?;
        let mut bytes = private.to_vec();
        bytes.extend_from_slice(&public);
        let write_res = self.write_file(&path, &bytes);
        bytes.zeroize();
        if let Err(e) = write_res {
            private.zeroize();
            return Err(e);
        }
        if !self.fsync_dir() {
            private.zeroize();
            return Err(io::Error::other("fsync of the state directory failed"));
        }
        Ok((private, public))
    }

    /// Everything §7.4 Restart looks at: temporary files and records. Files
    /// that are neither (the host key, unknown names) are ignored; a record
    /// file that does not parse is reported in `unreadable` and left alone.
    pub fn scan(&self) -> io::Result<(Vec<StoredFile>, Vec<String>)> {
        let mut files = Vec::new();
        let mut unreadable = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with(TEMP_PREFIX) {
                files.push(StoredFile::Temp(name));
            } else if name.starts_with(RECORD_PREFIX) && name.ends_with(RECORD_SUFFIX) {
                let decoded = Self::read_owned(&entry.path()).ok().flatten().and_then(|mut b| {
                    let r = decode_record(&b);
                    b.zeroize();
                    r
                });
                match decoded {
                    Some(r) if self.record_path(&r.account).file_name() == Some(entry.file_name().as_os_str()) => {
                        files.push(StoredFile::Record(r))
                    }
                    _ => unreadable.push(name),
                }
            }
        }
        Ok((files, unreadable))
    }

    pub fn remove_temp(&self, name: &str) -> bool {
        name.starts_with(TEMP_PREFIX) && !name.contains('/') && fs::remove_file(self.dir.join(name)).is_ok()
    }
}
