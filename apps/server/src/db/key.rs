//! Per-install database key.
//!
//! The server database is encrypted with SQLCipher under a random 256-bit key.
//! The key is a *storage* secret: it is unrelated to vault crypto, is never
//! derived from the master password, and never leaves this process. It lives in
//! a 0600 `<db>.key` file beside the database (e.g. `voult.db.key`), with
//! `DATABASE_KEY` as an operator override for deployments that manage secrets
//! externally. The key is scoped to one database *file*, not to a directory, so
//! two databases never share a key.
//!
//! Format: exactly 64 lowercase hex characters plus a trailing newline. Hex is
//! deliberately boring: it is unambiguous, fixed-length, and can be embedded in
//! SQLCipher's `PRAGMA key = "x'…'"` form after a trivial validation.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use rand::RngCore;

use crate::config;

/// Raw key length in bytes (AES-256).
pub const KEY_BYTES: usize = 32;
/// Length of the hex representation (2 chars per byte).
pub const KEY_HEX_CHARS: usize = KEY_BYTES * 2;

/// A validated 256-bit database key.
///
/// Deliberately has no `Display`, `Serialize`, or `Clone`: the only formatter is
/// a redacted `Debug`, and the raw form is reachable only through the two
/// methods that need it (`to_hex` for the key file, `pragma_value` for SQLCipher).
pub struct DbKey([u8; KEY_BYTES]);

impl DbKey {
    /// Generates a fresh key from the OS CSPRNG.
    pub fn generate() -> Self {
        let mut bytes = [0u8; KEY_BYTES];
        rand::thread_rng().fill_bytes(&mut bytes);
        Self(bytes)
    }

    /// Parses exactly 64 hex characters (either case).
    pub fn from_hex(value: &str) -> Result<Self, HexError> {
        if value.len() != KEY_HEX_CHARS {
            return Err(HexError::WrongLength(value.len()));
        }

        let mut bytes = [0u8; KEY_BYTES];
        let raw = value.as_bytes();
        for (index, pair) in raw.chunks_exact(2).enumerate() {
            let hi = hex_nibble(pair[0]).ok_or(HexError::NotHex)?;
            let lo = hex_nibble(pair[1]).ok_or(HexError::NotHex)?;
            bytes[index] = (hi << 4) | lo;
        }
        Ok(Self(bytes))
    }

    /// Lowercase hex, without a newline (the file writer adds it).
    pub fn to_hex(&self) -> String {
        let mut out = String::with_capacity(KEY_HEX_CHARS);
        for byte in self.0 {
            use std::fmt::Write as _;
            // Writing into a String cannot fail.
            let _ = write!(out, "{byte:02x}");
        }
        out
    }

    /// The value for SQLCipher's `PRAGMA key`.
    ///
    /// This is a *quoted string* containing the `x'…'` raw-key literal:
    /// `"x'<64 hex>'"`. The bare blob form `x'…'` is a PRAGMA syntax error, and
    /// passing the hex as a plain passphrase would run PBKDF2 256000 times on
    /// every pooled connection.
    pub fn pragma_value(&self) -> String {
        format!("\"x'{}'\"", self.to_hex())
    }
}

impl fmt::Debug for DbKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DbKey(<redacted>)")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HexError {
    /// The string had the wrong length; the value is safe to report.
    WrongLength(usize),
    NotHex,
}

impl fmt::Display for HexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongLength(len) => {
                write!(
                    f,
                    "database key must be {KEY_HEX_CHARS} hex characters (got {len})"
                )
            }
            Self::NotHex => write!(f, "database key contains a non-hex character"),
        }
    }
}

impl std::error::Error for HexError {}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Where the key in hand came from. Logged for support; never includes the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySource {
    Env,
    File,
}

impl KeySource {
    pub fn label(self) -> &'static str {
        match self {
            Self::Env => "env",
            Self::File => "file",
        }
    }
}

#[derive(Debug)]
pub enum KeyError {
    InvalidEnv(HexError),
    InvalidFile {
        path: PathBuf,
        source: HexError,
    },
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    /// Another process won the `create_new` race but has not finished writing
    /// the key yet.
    Initializing {
        path: PathBuf,
    },
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEnv(e) => {
                write!(f, "{}: {e}", config::ENV_DATABASE_KEY)
            }
            Self::InvalidFile { path, source } => {
                write!(f, "invalid database key file {}: {source}", path.display())
            }
            Self::Io { path, source } => {
                write!(f, "database key file {}: {source}", path.display())
            }
            Self::Initializing { path } => write!(
                f,
                "another Voult process is still writing the database key at {}; retry",
                path.display()
            ),
        }
    }
}

impl std::error::Error for KeyError {}

/// `<db>.key` beside the database, e.g. `voult.db.key`.
///
/// Derived from the database *file* name, not its directory: two databases in
/// the same folder must not share a key, or rotating one would invalidate the
/// other and a single leaked key would open both.
pub fn key_path(db_path: &Path) -> PathBuf {
    let mut name = db_path.as_os_str().to_os_string();
    name.push(".key");
    PathBuf::from(name)
}

/// `<db>.key.new`, written first by `--rekey-db` and promoted after the swap.
pub fn new_key_path(db_path: &Path) -> PathBuf {
    let mut name = db_path.as_os_str().to_os_string();
    name.push(".key.new");
    PathBuf::from(name)
}

/// The key from `DATABASE_KEY`, if it is set and parses.
///
/// An invalid value is an error, never a reason to fall back to a file: an
/// operator who sets the variable expects it to be used.
pub fn from_env() -> Result<Option<DbKey>, KeyError> {
    match config::optional_env(config::ENV_DATABASE_KEY) {
        None => Ok(None),
        Some(raw) => DbKey::from_hex(&raw)
            .map(Some)
            .map_err(KeyError::InvalidEnv),
    }
}

/// Reads and validates a key file.
pub fn read_file(path: &Path) -> Result<DbKey, KeyError> {
    let mut file = fs::File::open(path).map_err(|source| KeyError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut contents = String::new();
    file.read_to_string(&mut contents)
        .map_err(|source| KeyError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    DbKey::from_hex(contents.trim()).map_err(|source| KeyError::InvalidFile {
        path: path.to_path_buf(),
        source,
    })
}

/// Creates `path` with a fresh key, 0600, or reads the key a concurrent
/// creator won the race with.
///
/// Two starts (or a start and a rotation) must never both generate keys: the
/// loser must adopt the winner's key, not overwrite it. `create_new` makes the
/// win atomic; on `AlreadyExists` we re-read, retrying briefly because the
/// winner may still be writing the file. A partial file is never left behind
/// by a failed write.
pub fn create_file(path: &Path) -> Result<DbKey, KeyError> {
    let key = DbKey::generate();
    let mut file = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Ok(file) => file,
        Err(source) if source.kind() == std::io::ErrorKind::AlreadyExists => {
            let mut last_error = None;
            for _ in 0..10 {
                match read_file(path) {
                    Ok(existing) => return Ok(existing),
                    Err(error) => last_error = Some(error),
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            return Err(last_error.unwrap_or(KeyError::Initializing {
                path: path.to_path_buf(),
            }));
        }
        Err(source) => {
            return Err(KeyError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    if let Err(error) = write_hex(&mut file, &key, path) {
        // A truncated key would make the next start refuse to open an otherwise
        // valid install, and no database has been created under it yet.
        let _ = fs::remove_file(path);
        return Err(error);
    }
    Ok(key)
}

/// Writes `key` to `path` (0600), replacing a stale file from a failed rotation.
///
/// Only `--rekey-db` calls this, after startup reconciliation has already
/// decided which key the database uses.
pub fn write_file_atomic(path: &Path, key: &DbKey) -> Result<(), KeyError> {
    let temp = path.with_extension("tmp");
    let _ = fs::remove_file(&temp);
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)
            .map_err(|source| KeyError::Io {
                path: temp.clone(),
                source,
            })?;
        write_hex(&mut file, key, &temp)?;
    }
    // Rename replaces any stale target atomically, so a crash can never leave
    // a truncated key file behind.
    fs::rename(&temp, path).map_err(|source| KeyError::Io {
        path: temp.clone(),
        source,
    })?;
    fsync_dir(path.parent().unwrap_or_else(|| Path::new(".")));
    Ok(())
}

fn write_hex(file: &mut fs::File, key: &DbKey, path: &Path) -> Result<(), KeyError> {
    file.write_all(format!("{}\n", key.to_hex()).as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|source| KeyError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    // Be explicit even though the mode above already restricts creation; this
    // also fixes a file created before the mode was enforced.
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    Ok(())
}

/// fsyncs a directory so a rename survives a crash. Best-effort: some
/// filesystems refuse to open directories, and the rename itself is already
/// atomic.
pub fn fsync_dir(dir: &Path) {
    if let Ok(handle) = fs::File::open(dir) {
        let _ = handle.sync_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_sixty_four_hex_chars_in_either_case() {
        let lower = "0123456789abcdef".repeat(4);
        let upper = lower.to_uppercase();
        assert_eq!(
            DbKey::from_hex(&lower).unwrap().to_hex(),
            DbKey::from_hex(&upper).unwrap().to_hex()
        );
    }

    #[test]
    fn rejects_wrong_lengths_and_non_hex() {
        assert!(matches!(
            DbKey::from_hex(&"a".repeat(63)),
            Err(HexError::WrongLength(63))
        ));
        assert!(matches!(
            DbKey::from_hex(&"a".repeat(65)),
            Err(HexError::WrongLength(65))
        ));
        assert!(matches!(DbKey::from_hex(""), Err(HexError::WrongLength(0))));
        assert!(matches!(
            DbKey::from_hex(&"g".repeat(64)),
            Err(HexError::NotHex)
        ));
        assert!(matches!(
            DbKey::from_hex(&format!("0x{}", "a".repeat(62))),
            Err(HexError::NotHex)
        ));
    }

    #[test]
    fn debug_never_leaks_the_key() {
        let key = DbKey::from_hex(&"ab".repeat(32)).unwrap();
        let rendered = format!("{key:?}");
        assert_eq!(rendered, "DbKey(<redacted>)");
        assert!(!rendered.contains("abab"));
    }

    #[test]
    fn pragma_value_is_the_quoted_raw_key_form() {
        let hex = "2dd29ca851e7b56e4697b0e1f08507293d761a05ce4d1b628663f411a8086d99";
        let key = DbKey::from_hex(hex).unwrap();
        assert_eq!(key.pragma_value(), format!("\"x'{hex}'\""));
    }

    #[test]
    fn round_trips_through_the_file_format() {
        let key = DbKey::from_hex(&"0123456789abcdef".repeat(4)).unwrap();
        assert_eq!(key.to_hex().len(), KEY_HEX_CHARS);
        assert_eq!(
            DbKey::from_hex(&key.to_hex()).unwrap().pragma_value(),
            key.pragma_value()
        );
    }

    #[test]
    fn key_files_are_scoped_to_the_database_file() {
        let one = key_path(Path::new("/data/one.db"));
        let two = key_path(Path::new("/data/two.db"));
        assert_eq!(one, PathBuf::from("/data/one.db.key"));
        assert_eq!(two, PathBuf::from("/data/two.db.key"));
        assert_ne!(one, two);
        assert_eq!(
            new_key_path(Path::new("/data/voult.db")),
            PathBuf::from("/data/voult.db.key.new")
        );
    }

    #[test]
    fn create_file_adopts_an_existing_key_instead_of_overwriting_it() {
        let dir = std::env::temp_dir().join(format!("voult-key-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let path = key_path(&dir.join("voult.db"));

        let first = create_file(&path).unwrap();
        let second = create_file(&path).unwrap();
        assert_eq!(first.to_hex(), second.to_hex());
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        fs::remove_dir_all(dir).unwrap();
    }
}
