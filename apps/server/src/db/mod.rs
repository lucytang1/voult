//! Database startup, key custody, and the SQLCipher connection.
//!
//! # Shape of the change
//!
//! The server database is encrypted at rest. `db::prepare` inspects the file
//! before anything opens it and decides one of three things:
//!
//! - **missing / empty** → create a key (unless one is supplied) and a new
//!   encrypted database;
//! - **encrypted** → load the key and prove it opens the file;
//! - **plaintext** → refuse. This build has no conversion path by design; the
//!   project runs on an empty slate and a pre-change database must be deleted by
//!   the operator.
//!
//! A database is never deleted, renamed, or recreated here. A missing or wrong
//! key is a hard error, not a signal to start over.

pub mod file;
pub mod key;

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use sea_orm::{ConnectionTrait, Database, DatabaseConnection, DbBackend, DbErr, Statement};
use sqlx::Connection as _;

use crate::config;

pub use file::DbFileState;
pub use key::{DbKey, KeySource};

/// Configuration/lifecycle logging context: this module owns database paths,
/// key files, and startup decisions.
const LOG: logger::ServerLogger = logger::Logger::create(logger::ServerContext::Config);

pub type DbPool = DatabaseConnection;

/// What `prepare` learned and produced.
///
/// `Debug` is safe: `DbKey` renders as `DbKey(<redacted>)`. The key is `None` only for `:memory:`
/// databases, which are tests and never persist anything.
#[derive(Debug)]
pub struct PreparedDatabase {
    pub key: Option<DbKey>,
    pub source: Option<KeySource>,
}

#[derive(Debug)]
pub enum DbInitError {
    /// A pre-change database. Never opened, converted, or deleted.
    PlaintextDatabase(PathBuf),
    /// An encrypted database with no key file and no `DATABASE_KEY`.
    KeyMissing {
        db: PathBuf,
        expected: PathBuf,
    },
    /// A key was found, but it does not open this database.
    KeyMismatch {
        db: PathBuf,
    },
    /// Another Voult process holds the exclusive database lock.
    DatabaseInUse {
        db: PathBuf,
    },
    /// The key material itself is malformed or unreadable.
    Key(key::KeyError),
    Io {
        path: PathBuf,
        source: io::Error,
    },
    Db(DbErr),
    Sqlx(sqlx::Error),
    Export(file::ExportError),
    /// `--db-status` / `--rekey-db` on `:memory:`.
    NoDatabaseFile,
    /// `--rekey-db` on a database that is not encrypted yet.
    RekeyRequiresEncrypted(PathBuf),
    /// `--rekey-db` with `DATABASE_KEY` set: the command manages the key file only.
    RekeyNeedsFileKey,
}

impl fmt::Display for DbInitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PlaintextDatabase(path) => write!(
                f,
                "refusing to open plaintext database at {}; this build requires an encrypted \
                 database and does not convert. Delete it (or point DATABASE_URL elsewhere) and \
                 restart.",
                path.display()
            ),
            Self::KeyMissing { db, expected } => write!(
                f,
                "database at {} is encrypted and no key was found; expected {} or DATABASE_KEY",
                db.display(),
                expected.display()
            ),
            Self::KeyMismatch { db } => write!(
                f,
                "database at {} is encrypted (or is not a valid SQLCipher database) but the \
                 supplied key does not open it; restore the matching key file or DATABASE_KEY",
                db.display()
            ),
            Self::DatabaseInUse { db } => write!(
                f,
                "database at {} is already open in another Voult process; stop that server \
                 before starting another instance or rotating the key",
                db.display()
            ),
            Self::Key(error) => write!(f, "{error}"),
            Self::Io { path, source } => write!(f, "database file {}: {source}", path.display()),
            Self::Db(error) => write!(f, "database connection failed: {error}"),
            Self::Sqlx(error) => write!(f, "database query failed: {error}"),
            Self::Export(error) => write!(f, "key rotation failed: {error}"),
            Self::NoDatabaseFile => f.write_str(
                "this command requires a file-backed DATABASE_URL (not sqlite::memory:)",
            ),
            Self::RekeyRequiresEncrypted(path) => write!(
                f,
                "--rekey-db requires an encrypted database; {} is not one",
                path.display()
            ),
            Self::RekeyNeedsFileKey => f.write_str(
                "--rekey-db manages the key file only; unset DATABASE_KEY and run it again",
            ),
        }
    }
}

impl std::error::Error for DbInitError {}

impl From<key::KeyError> for DbInitError {
    fn from(error: key::KeyError) -> Self {
        Self::Key(error)
    }
}

impl From<DbErr> for DbInitError {
    fn from(error: DbErr) -> Self {
        Self::Db(error)
    }
}

impl From<file::ExportError> for DbInitError {
    fn from(error: file::ExportError) -> Self {
        Self::Export(error)
    }
}

fn io_error(path: &Path, source: io::Error) -> DbInitError {
    DbInitError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// `<db>.lock` beside the database.
fn lock_path(db_path: &Path) -> PathBuf {
    let mut name = db_path.as_os_str().to_os_string();
    name.push(".lock");
    PathBuf::from(name)
}

/// `<db>.rekey-tmp`, the destination of a key-rotation export.
fn rekey_temp_path(db_path: &Path) -> PathBuf {
    let mut name = db_path.as_os_str().to_os_string();
    name.push(".rekey-tmp");
    PathBuf::from(name)
}

/// Exclusive, process-lifetime lock on `<db>.lock`.
///
/// The server holds this while it runs and `--rekey-db` requires it, so a
/// running server can never have its database swapped underneath it, and two
/// servers cannot open the same file. The lock is advisory (`flock`) and only
/// coordinates Voult processes — exactly the set that touches these files.
/// Released when dropped. (`File::try_lock` requires Rust ≥ 1.89.)
pub struct DbLock {
    _file: fs::File,
}

/// Acquires the database lock for the lifetime of the returned value.
///
/// `Ok(None)` for `:memory:` URLs, which have no file to lock.
pub fn acquire_lock(database_url: &str) -> Result<Option<DbLock>, DbInitError> {
    let Some(db_path) = file::sqlite_file_path(database_url) else {
        return Ok(None);
    };
    let path = lock_path(&db_path);
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .mode(0o600)
        .open(&path)
        .map_err(|source| io_error(&path, source))?;
    match file.try_lock() {
        Ok(()) => Ok(Some(DbLock { _file: file })),
        Err(std::fs::TryLockError::WouldBlock) => Err(DbInitError::DatabaseInUse { db: db_path }),
        Err(std::fs::TryLockError::Error(source)) => Err(io_error(&path, source)),
    }
}

/// Removes a `<db>.rekey-tmp` left behind by a crashed rotation.
///
/// Must only be called while holding the database lock: a live rotation is the
/// only writer of that file.
pub fn cleanup_stale_rotation_temp(database_url: &str) {
    let Some(path) = file::sqlite_file_path(database_url) else {
        return;
    };
    let temp = rekey_temp_path(&path);
    if !temp.exists() {
        return;
    }
    match fs::remove_file(&temp) {
        Ok(()) => LOG.warn(
            format_args!("removed a stale rotation temporary at {}", temp.display()),
            logger::Metadata::new(),
        ),
        Err(error) => LOG.warn(
            format_args!(
                "could not remove stale rotation temporary {}: {error}",
                temp.display()
            ),
            logger::Metadata::new(),
        ),
    }
}

/// Prepares the database file and resolves its key, without opening a pooled
/// connection. See the module docs for the three states.
pub async fn prepare(database_url: &str) -> Result<PreparedDatabase, DbInitError> {
    let env_key = key::from_env()?;
    prepare_with_key(database_url, env_key, true).await
}

/// The testable core of [`prepare`].
///
/// `env_key` is the parsed `DATABASE_KEY`, passed explicitly so tests can
/// exercise the override without mutating process environment. `reconcile`
/// enables the rotation/startup repair (promote `<db>.key.new`, delete a stale
/// one, chmod); `--db-status` passes `false` and must not mutate anything.
async fn prepare_with_key(
    database_url: &str,
    env_key: Option<DbKey>,
    reconcile: bool,
) -> Result<PreparedDatabase, DbInitError> {
    let Some(path) = file::sqlite_file_path(database_url) else {
        // In-memory databases have no at-rest representation; tests use them.
        return Ok(PreparedDatabase {
            key: None,
            source: None,
        });
    };

    let state = file::inspect(&path).map_err(|source| io_error(&path, source))?;
    match state {
        // Checked before keys or permissions: the refusal must not modify the
        // file in any way, not even its mode.
        DbFileState::Plaintext => Err(DbInitError::PlaintextDatabase(path)),
        DbFileState::Missing => prepare_fresh(path, env_key),
        DbFileState::Encrypted => prepare_existing(path, env_key, reconcile).await,
    }
}

fn prepare_fresh(path: PathBuf, env_key: Option<DbKey>) -> Result<PreparedDatabase, DbInitError> {
    let (key, source) = match env_key {
        Some(key) => (key, KeySource::Env),
        None => {
            let default_path = key::key_path(&path);
            let new_path = key::new_key_path(&path);
            if new_path.exists() {
                // A rotation that swapped the database and then saw the file
                // deleted before the key was promoted. The new key is the only
                // one that could belong to a fresh database, so finish the
                // promotion.
                let key = key::read_file(&new_path)?;
                fs::rename(&new_path, &default_path)
                    .map_err(|source| io_error(&new_path, source))?;
                key::fsync_dir(new_path.parent().unwrap_or_else(|| Path::new(".")));
                (key, KeySource::File)
            } else if default_path.exists() {
                (key::read_file(&default_path)?, KeySource::File)
            } else {
                (key::create_file(&default_path)?, KeySource::File)
            }
        }
    };

    // Create the file ourselves with 0600 before SQLite can create it with the
    // process umask (0644 by default). `create(true)` never truncates.
    let handle = OpenOptions::new()
        .write(true)
        .create(true)
        .mode(0o600)
        .open(&path)
        .map_err(|source| io_error(&path, source))?;
    handle
        .sync_all()
        .map_err(|source| io_error(&path, source))?;
    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));

    LOG.log(
        format_args!(
            "created a new encrypted database at {} (key from {})",
            path.display(),
            source.label()
        ),
        logger::metadata! { "state" => state_label(DbFileState::Missing) },
    );

    Ok(PreparedDatabase {
        key: Some(key),
        source: Some(source),
    })
}

async fn prepare_existing(
    path: PathBuf,
    env_key: Option<DbKey>,
    reconcile: bool,
) -> Result<PreparedDatabase, DbInitError> {
    // An explicit override is authoritative: falling back to a file would hide
    // an operator misconfiguration.
    if let Some(key) = env_key {
        if file::probe(&path, &key).await.is_ok() {
            let default_path = key::key_path(&path);
            let new_path = key::new_key_path(&path);
            if default_path.exists() || new_path.exists() {
                LOG.warn(
                    format_args!(
                        "{} is set; ignoring the key files in {}",
                        config::ENV_DATABASE_KEY,
                        path.parent().unwrap_or_else(|| Path::new(".")).display()
                    ),
                    logger::Metadata::new(),
                );
            }
            if reconcile {
                chmod_existing(&path);
                if default_path.exists() {
                    chmod_existing(&default_path);
                }
            }
            LOG.log(
                format_args!("database is encrypted at {}", path.display()),
                logger::metadata! { "key_source" => "env" },
            );
            return Ok(PreparedDatabase {
                key: Some(key),
                source: Some(KeySource::Env),
            });
        }
        return Err(DbInitError::KeyMismatch { db: path });
    }

    let default_path = key::key_path(&path);
    let new_path = key::new_key_path(&path);
    let mut saw_new = false;

    // `<db>.key.new` is written before the database swap during rotation. If it
    // opens the database, the swap completed and the promotion was interrupted.
    if new_path.exists() {
        saw_new = true;
        if let Ok(key) = key::read_file(&new_path) {
            if file::probe(&path, &key).await.is_ok() {
                if reconcile {
                    fs::rename(&new_path, &default_path)
                        .map_err(|source| io_error(&new_path, source))?;
                    key::fsync_dir(new_path.parent().unwrap_or_else(|| Path::new(".")));
                    chmod_existing(&default_path);
                    chmod_existing(&path);
                    LOG.log(
                        "completed an interrupted database key rotation",
                        logger::metadata! { "key_source" => "file" },
                    );
                }
                return Ok(PreparedDatabase {
                    key: Some(key),
                    source: Some(KeySource::File),
                });
            }
        }
    }

    if default_path.exists() {
        let key = key::read_file(&default_path)?;
        if file::probe(&path, &key).await.is_ok() {
            if reconcile {
                if saw_new {
                    // The rotation never swapped the database; the new key is stale.
                    let _ = fs::remove_file(&new_path);
                    LOG.warn(
                        "discarded a stale key file from an interrupted rotation",
                        logger::Metadata::new(),
                    );
                }
                chmod_existing(&default_path);
                chmod_existing(&path);
                LOG.log(
                    format_args!("database is encrypted at {}", path.display()),
                    logger::metadata! { "key_source" => "file" },
                );
            }
            return Ok(PreparedDatabase {
                key: Some(key),
                source: Some(KeySource::File),
            });
        }
        return Err(DbInitError::KeyMismatch { db: path });
    }

    Err(DbInitError::KeyMissing {
        db: path,
        expected: default_path,
    })
}

/// Builds the keyed SeaORM connection.
///
/// `sqlx_logging(false)` is load-bearing: SQLx logs the entire PRAGMA string,
/// including the key, and SeaORM enables statement logging at `Info` by default.
/// The explicit schema read is what turns a wrong key into a startup error
/// instead of an opaque failure inside `Migrator::up`.
pub async fn establish_connection(
    database_url: &str,
    key: Option<&DbKey>,
) -> Result<DatabaseConnection, DbErr> {
    let mut options = sea_orm::ConnectOptions::new(database_url);
    if let Some(key) = key {
        options
            .sqlcipher_key(key.pragma_value())
            .sqlx_logging(false)
            .map_sqlx_sqlite_opts(|options| {
                options
                    .pragma("cipher_memory_security", "ON")
                    .pragma("temp_store", "MEMORY")
            });
    }

    let db = Database::connect(options).await?;
    if key.is_some() {
        // Forces page 1 through the codec; sqlx opens lazily and the
        // connect-time PRAGMAs do not read the header.
        let probe = Statement::from_string(
            DbBackend::Sqlite,
            "SELECT count(*) FROM sqlite_master".to_string(),
        );
        db.query_one_raw(probe).await?;
    }
    Ok(db)
}

/// `--db-status`: a support-friendly view of the file and its crypto state.
/// Prints no key material.
pub async fn print_status(database_url: &str) -> Result<(), DbInitError> {
    let Some(path) = file::sqlite_file_path(database_url) else {
        return Err(DbInitError::NoDatabaseFile);
    };
    let state = file::inspect(&path).map_err(|source| io_error(&path, source))?;

    println!("database: {}", path.display());
    println!("state: {}", state.label());

    if state != DbFileState::Encrypted {
        if state == DbFileState::Plaintext {
            println!("note: this build refuses plaintext databases and does not convert them");
        }
        return Ok(());
    }

    // Read-only resolution: status must never promote <db>.key.new or chmod files.
    let env_key = key::from_env()?;
    let prepared = prepare_with_key(database_url, env_key, false).await?;
    let key = prepared
        .key
        .as_ref()
        .expect("an encrypted database always has a key");
    let mut conn = file::open_keyed(&path, key)
        .await
        .map_err(DbInitError::Sqlx)?;

    let cipher = file::cipher_version(&mut conn)
        .await
        .map_err(DbInitError::Sqlx)?
        .unwrap_or_else(|| "unknown".to_string());
    let sqlite: String = sqlx::query_scalar("SELECT sqlite_version()")
        .fetch_one(&mut conn)
        .await
        .map_err(DbInitError::Sqlx)?;
    let vaults = file::count_rows(&mut conn, "vault")
        .await
        .map_err(DbInitError::Sqlx)?;
    let migrations = file::count_rows(&mut conn, "seaql_migrations")
        .await
        .map_err(DbInitError::Sqlx)?;
    conn.close().await.map_err(DbInitError::Sqlx)?;

    println!("cipher: {cipher}");
    println!("sqlite: {sqlite}");
    println!(
        "key source: {}",
        prepared.source.map(KeySource::label).unwrap_or("none")
    );
    println!("vault rows: {vaults}");
    println!("migrations: {migrations}");
    Ok(())
}

/// `--rekey-db`: re-export the database under a fresh key, then promote it.
///
/// Export-and-swap rather than `PRAGMA rekey` so a crash has a recoverable
/// state: the database is only replaced after the copy verifies, and the new
/// key file exists before the swap.
pub async fn rekey(database_url: &str) -> Result<(), DbInitError> {
    let Some(path) = file::sqlite_file_path(database_url) else {
        return Err(DbInitError::NoDatabaseFile);
    };
    let state = file::inspect(&path).map_err(|source| io_error(&path, source))?;
    if state != DbFileState::Encrypted {
        return Err(DbInitError::RekeyRequiresEncrypted(path));
    }

    // Rotation manages the key file only; an env-managed key has to be rotated by
    // whoever manages the environment.
    if key::from_env()?.is_some() {
        return Err(DbInitError::RekeyNeedsFileKey);
    }

    // Excluding a live server is mandatory: swapping the file under its open
    // connection would lose writes and break its pool. `_lock` is held until
    // this function returns.
    let _lock = acquire_lock(database_url)?.ok_or(DbInitError::NoDatabaseFile)?;
    cleanup_stale_rotation_temp(database_url);

    let prepared = prepare_with_key(database_url, None, true).await?;
    let current = prepared
        .key
        .as_ref()
        .expect("an encrypted database always has a key");

    let new_key = DbKey::generate();
    let new_key_path = key::new_key_path(&path);
    let temp_path = rekey_temp_path(&path);

    // The new key must be durable before the database is written under it.
    key::write_file_atomic(&new_key_path, &new_key)?;

    let copied = async {
        file::export_with_key(&path, current, &temp_path, &new_key).await?;
        file::verify_copy(&path, current, &temp_path, &new_key).await?;
        Ok::<(), file::ExportError>(())
    }
    .await;

    if let Err(error) = copied {
        // Nothing has been swapped: both temporaries belong to the failed attempt.
        let _ = fs::remove_file(&temp_path);
        let _ = fs::remove_file(&new_key_path);
        return Err(DbInitError::Export(error));
    }

    if let Err(source) = fs::rename(&temp_path, &path) {
        let _ = fs::remove_file(&temp_path);
        let _ = fs::remove_file(&new_key_path);
        return Err(io_error(&temp_path, source));
    }
    key::fsync_dir(path.parent().unwrap_or_else(|| Path::new(".")));

    // From here the database is under the new key. If promotion fails, leave
    // `<db>.key.new` in place: the next startup tries it first and promotes it.
    fs::rename(&new_key_path, key::key_path(&path))
        .map_err(|source| io_error(&new_key_path, source))?;
    key::fsync_dir(path.parent().unwrap_or_else(|| Path::new(".")));

    LOG.log(
        format_args!("database rekeyed: {}", path.display()),
        logger::Metadata::new(),
    );
    println!("Rekeyed {} with a new 256-bit key.", path.display());
    Ok(())
}

fn chmod_existing(path: &Path) {
    if path.exists() {
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
}

fn state_label(state: DbFileState) -> &'static str {
    match state {
        DbFileState::Missing => "new",
        DbFileState::Encrypted => "encrypted",
        DbFileState::Plaintext => "plaintext",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::io::Write;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("voult-db-{tag}-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn url(path: &Path) -> String {
        format!("sqlite://{}?mode=rwc", path.display())
    }

    #[tokio::test]
    async fn prepares_a_fresh_encrypted_database() {
        let dir = temp_dir("fresh");
        let path = dir.join("voult.db");
        let prepared = prepare(&url(&path)).await.unwrap();
        assert!(prepared.key.is_some());
        assert_eq!(prepared.source, Some(KeySource::File));
        assert!(key::key_path(&path).exists());

        // The file exists at 0600 before SQLite touches it.
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let key = prepared.key.as_ref().unwrap();
        let db = establish_connection(&url(&path), Some(key)).await.unwrap();
        // A read alone does not materialise the header; the first write does.
        db.execute_unprepared("CREATE TABLE probe (id TEXT)")
            .await
            .unwrap();
        drop(db);
        assert!(file::probe(&path, key).await.is_ok());
        assert_eq!(file::inspect(&path).unwrap(), DbFileState::Encrypted);

        fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn refuses_a_plaintext_database_without_touching_it() {
        let dir = temp_dir("refuse");
        let path = dir.join("voult.db");
        let mut file = File::create(&path).unwrap();
        file.write_all(b"SQLite format 3\0").unwrap();
        file.write_all(&[0u8; 48]).unwrap();
        drop(file);
        let before = fs::read(&path).unwrap();

        let error = prepare(&url(&path)).await.unwrap_err();
        assert!(matches!(error, DbInitError::PlaintextDatabase(_)));

        assert_eq!(fs::read(&path).unwrap(), before);
        assert!(!key::key_path(&path).exists());
        assert!(!key::new_key_path(&path).exists());

        fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn an_encrypted_database_without_a_key_is_an_error() {
        let dir = temp_dir("missing-key");
        let path = dir.join("voult.db");

        // Create a real encrypted database, then remove its key.
        let prepared = prepare(&url(&path)).await.unwrap();
        let key = prepared.key.unwrap();
        let db = establish_connection(&url(&path), Some(&key)).await.unwrap();
        db.execute_unprepared("CREATE TABLE probe (id TEXT)")
            .await
            .unwrap();
        drop(db);
        fs::remove_file(key::key_path(&path)).unwrap();

        let error = prepare(&url(&path)).await.unwrap_err();
        assert!(matches!(error, DbInitError::KeyMissing { .. }));
        assert_eq!(file::inspect(&path).unwrap(), DbFileState::Encrypted);

        fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn rekey_swaps_the_database_and_the_key_file() {
        let dir = temp_dir("rekey");
        let path = dir.join("voult.db");

        let prepared = prepare(&url(&path)).await.unwrap();
        let old_key = prepared.key.unwrap();
        drop(
            establish_connection(&url(&path), Some(&old_key))
                .await
                .unwrap(),
        );

        // rekey expects the schema tables it verifies, so create them.
        let mut conn = file::open_keyed(&path, &old_key).await.unwrap();
        sqlx::query(
            "CREATE TABLE vault (id TEXT PRIMARY KEY);
             CREATE TABLE seaql_migrations (version TEXT PRIMARY KEY);
             INSERT INTO vault VALUES ('v1');
             INSERT INTO seaql_migrations VALUES ('m1');",
        )
        .execute(&mut conn)
        .await
        .unwrap();
        conn.close().await.unwrap();

        // A running server holds this lock; rotation must refuse instead of
        // swapping the file underneath it.
        let held = acquire_lock(&url(&path)).unwrap().expect("file-backed");
        assert!(matches!(
            rekey(&url(&path)).await,
            Err(DbInitError::DatabaseInUse { .. })
        ));
        drop(held);

        rekey(&url(&path)).await.unwrap();

        let new_key = key::read_file(&key::key_path(&path)).unwrap();
        assert_ne!(new_key.to_hex(), old_key.to_hex());
        assert!(file::probe(&path, &new_key).await.is_ok());
        assert!(file::probe(&path, &old_key).await.is_err());
        assert!(!key::new_key_path(&path).exists());
        assert!(!PathBuf::from(format!("{}.rekey-tmp", path.display())).exists());

        fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_promoted_key_file_repairs_an_interrupted_rotation() {
        let dir = temp_dir("promote");
        let path = dir.join("voult.db");

        let prepared = prepare(&url(&path)).await.unwrap();
        let old_key = prepared.key.unwrap();
        drop(
            establish_connection(&url(&path), Some(&old_key))
                .await
                .unwrap(),
        );

        // Simulate the post-swap crash: the database is under a new key that
        // still lives in <db>.key.new, while <db>.key is the old key.
        let new_key = DbKey::generate();
        let temp = PathBuf::from(format!("{}.rekey-tmp", path.display()));
        file::export_with_key(&path, &old_key, &temp, &new_key)
            .await
            .unwrap();
        key::write_file_atomic(&key::new_key_path(&path), &new_key).unwrap();
        fs::rename(&temp, &path).unwrap();

        let prepared = prepare(&url(&path)).await.unwrap();
        assert_eq!(prepared.source, Some(KeySource::File));
        assert!(
            file::probe(&path, prepared.key.as_ref().unwrap())
                .await
                .is_ok()
        );
        assert!(!key::new_key_path(&path).exists());
        assert!(key::key_path(&path).exists());

        fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn the_database_lock_excludes_a_second_holder() {
        let dir = temp_dir("lock");
        let path = dir.join("voult.db");
        let url = url(&path);

        let held = acquire_lock(&url).unwrap().expect("file-backed");
        assert!(matches!(
            acquire_lock(&url),
            Err(DbInitError::DatabaseInUse { .. })
        ));
        drop(held);
        assert!(acquire_lock(&url).unwrap().is_some());
        assert!(acquire_lock("sqlite::memory:").unwrap().is_none());

        fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn env_key_creates_and_opens_without_a_key_file() {
        let dir = temp_dir("env-key");
        let path = dir.join("voult.db");
        let url = url(&path);
        let key = DbKey::from_hex(&"44".repeat(32)).unwrap();

        let prepared = prepare_with_key(&url, Some(key), true).await.unwrap();
        assert_eq!(prepared.source, Some(KeySource::Env));
        assert!(!key::key_path(&path).exists());

        let db = establish_connection(&url, prepared.key.as_ref())
            .await
            .unwrap();
        db.execute_unprepared("CREATE TABLE probe (id TEXT)")
            .await
            .unwrap();
        drop(db);

        let wrong = DbKey::from_hex(&"55".repeat(32)).unwrap();
        assert!(matches!(
            prepare_with_key(&url, Some(wrong), true).await,
            Err(DbInitError::KeyMismatch { .. })
        ));

        let again = DbKey::from_hex(&"44".repeat(32)).unwrap();
        let prepared = prepare_with_key(&url, Some(again), true).await.unwrap();
        assert_eq!(prepared.source, Some(KeySource::Env));
        assert!(!key::key_path(&path).exists());

        fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn read_only_resolution_does_not_mutate_a_pending_rotation() {
        let dir = temp_dir("readonly");
        let path = dir.join("voult.db");
        let url = url(&path);
        let prepared = prepare(&url).await.unwrap();
        let old_key = prepared.key.unwrap();
        drop(establish_connection(&url, Some(&old_key)).await.unwrap());

        // Simulate the post-swap crash state once more, then resolve without
        // reconcile (what --db-status does).
        let new_key = DbKey::generate();
        let temp = rekey_temp_path(&path);
        file::export_with_key(&path, &old_key, &temp, &new_key)
            .await
            .unwrap();
        key::write_file_atomic(&key::new_key_path(&path), &new_key).unwrap();
        fs::rename(&temp, &path).unwrap();

        let read_only = prepare_with_key(&url, None, false).await.unwrap();
        assert!(
            file::probe(&path, read_only.key.as_ref().unwrap())
                .await
                .is_ok()
        );
        assert!(
            key::new_key_path(&path).exists(),
            "read-only resolution must not promote <db>.key.new"
        );

        let reconciled = prepare_with_key(&url, None, true).await.unwrap();
        assert!(
            file::probe(&path, reconciled.key.as_ref().unwrap())
                .await
                .is_ok()
        );
        assert!(!key::new_key_path(&path).exists());

        fs::remove_dir_all(dir).unwrap();
    }

    /// The key must never reach a log record. SeaORM enables SQLx statement
    /// logging at `Info` by default and SQLx logs the whole `PRAGMA key = ...`
    /// string, so removing `sqlx_logging(false)` makes this test fail.
    #[tokio::test]
    async fn the_database_key_never_reaches_the_log() {
        use std::sync::{Mutex, OnceLock};

        static RECORDS: OnceLock<Mutex<Vec<String>>> = OnceLock::new();
        struct Capture;
        impl log::Log for Capture {
            fn enabled(&self, _: &log::Metadata<'_>) -> bool {
                true
            }
            fn log(&self, record: &log::Record<'_>) {
                if let Some(records) = RECORDS.get() {
                    records.lock().unwrap().push(record.args().to_string());
                }
            }
            fn flush(&self) {}
        }

        // No test in this crate installs a `log` backend, so this succeeds once
        // for the whole test binary and every other test's records are harmless.
        RECORDS.get_or_init(|| {
            let _ = log::set_boxed_logger(Box::new(Capture));
            log::set_max_level(log::LevelFilter::Debug);
            Mutex::new(Vec::new())
        });

        let dir = temp_dir("log-leak");
        let path = dir.join("voult.db");
        let prepared = prepare(&url(&path)).await.unwrap();
        let key = prepared.key.unwrap();
        let hex = key.to_hex();

        let db = establish_connection(&url(&path), Some(&key)).await.unwrap();
        db.execute_unprepared(
            "CREATE TABLE probe (id TEXT);
             CREATE TABLE vault (id TEXT PRIMARY KEY);
             CREATE TABLE seaql_migrations (version TEXT PRIMARY KEY);",
        )
        .await
        .unwrap();
        drop(db);

        // Cover the other keyed raw paths too: the startup probe and the
        // rotation export/verify.
        file::probe(&path, &key).await.unwrap();
        let rotated = dir.join("rotated.db");
        let new_key = DbKey::generate();
        file::export_with_key(&path, &key, &rotated, &new_key)
            .await
            .unwrap();
        file::verify_copy(&path, &key, &rotated, &new_key)
            .await
            .unwrap();
        fs::remove_file(&rotated).unwrap();

        let captured = RECORDS.get().unwrap().lock().unwrap().join("\n");
        assert!(
            !captured.contains(&hex),
            "the database key appeared in a log record"
        );
        assert!(
            !captured.contains("PRAGMA key"),
            "SQLx logged the key pragma"
        );

        fs::remove_dir_all(dir).unwrap();
    }
}
