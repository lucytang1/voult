//! On-disk shape of the server database.
//!
//! Everything here is deliberately small and explicit: decide whether a path
//! holds a plaintext SQLite file, an SQLCipher file, or nothing; open a keyed
//! raw connection; and copy a keyed database under a new key for rotation.
//!
//! There is intentionally **no** plaintext-to-encrypted conversion. This build
//! runs on an empty slate: a plaintext database is refused by `db::prepare`,
//! not migrated.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use sqlx::sqlite::SqliteConnectOptions;
use sqlx::{ConnectOptions, Connection, Executor};

use super::key::DbKey;

/// A plaintext SQLite database starts with this 16-byte header. A SQLCipher
/// database starts with the random per-database salt instead.
const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbFileState {
    /// No file, or a zero-byte file left by an interrupted first start.
    Missing,
    /// A non-SQLite header: an SQLCipher database (or an unreadable file, which
    /// the keyed probe will reject).
    Encrypted,
    /// An ordinary SQLite file from before this change. Refused, never read.
    Plaintext,
}

impl DbFileState {
    pub fn label(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Encrypted => "encrypted",
            Self::Plaintext => "plaintext",
        }
    }
}

/// The filesystem path behind a `DATABASE_URL`, or `None` for `:memory:`.
///
/// Mirrors the shapes `config::database_url` produces (`sqlite:///abs`,
/// `sqlite://rel`, optional `?mode=rwc`). Percent-encoded paths are not
/// supported because nothing in this project generates them; a literal space in
/// "Application Support" is handled as-is, exactly like sqlx does.
pub fn sqlite_file_path(database_url: &str) -> Option<PathBuf> {
    let rest = database_url
        .strip_prefix("sqlite://")
        .or_else(|| database_url.strip_prefix("sqlite:"))?;
    if rest.starts_with(":memory:") {
        return None;
    }
    let path = rest.split('?').next().unwrap_or(rest);
    if path.is_empty() {
        return None;
    }
    Some(PathBuf::from(path))
}

/// Reads the first 16 bytes. A missing or empty file is `Missing`; zero bytes
/// is what `sqlite3_open_v2` leaves behind if it creates a file and the process
/// dies before the first write.
pub fn inspect(path: &Path) -> io::Result<DbFileState> {
    match fs::metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(DbFileState::Missing),
        Err(error) => Err(error),
        Ok(meta) if meta.len() == 0 => Ok(DbFileState::Missing),
        Ok(_) => {
            let mut head = [0u8; 16];
            let mut file = fs::File::open(path)?;
            let read = file.read(&mut head)?;
            if read == head.len() && &head == SQLITE_MAGIC {
                Ok(DbFileState::Plaintext)
            } else {
                Ok(DbFileState::Encrypted)
            }
        }
    }
}

/// Opens a raw, keyed connection with statement logging disabled.
///
/// `disable_statement_logging` is not optional: SQLx logs the full
/// `PRAGMA key = "x'…'"` statement, which would put the database key in the
/// server log (and in any support bundle built from it).
pub async fn open_keyed(path: &Path, key: &DbKey) -> Result<sqlx::SqliteConnection, sqlx::Error> {
    let options = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(false)
        .pragma("key", key.pragma_value())
        .disable_statement_logging();
    sqlx::SqliteConnection::connect_with(&options).await
}

/// Opens the database and touches the schema. A wrong key fails here, not
/// later inside migrations.
pub async fn probe(path: &Path, key: &DbKey) -> Result<(), sqlx::Error> {
    let mut conn = open_keyed(path, key).await?;
    sqlx::query("SELECT count(*) FROM sqlite_master")
        .execute(&mut conn)
        .await?;
    conn.close().await
}

/// SQLCipher's own version string (`4.5.7 community`), if the codec is linked.
pub async fn cipher_version(
    conn: &mut sqlx::SqliteConnection,
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("PRAGMA cipher_version")
        .fetch_optional(&mut *conn)
        .await
}

/// Copies every page of a **keyed** database into `dst`, encrypted with
/// `dst_key`.
///
/// This is the rotation primitive, not an upgrade path. `dst` must not exist;
/// the caller owns the temporary path and its cleanup.
pub async fn export_with_key(
    src: &Path,
    src_key: &DbKey,
    dst: &Path,
    dst_key: &DbKey,
) -> Result<(), ExportError> {
    // SQLite opens attached databases with the main connection's flags. Create
    // the target ourselves (0600) so the rotation does not depend on
    // `create_if_missing` and the new file never appears world-readable.
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dst)
        .map_err(ExportError::Io)?;

    let mut conn = open_keyed(src, src_key).await.map_err(ExportError::Sqlx)?;
    let escaped = dst.to_string_lossy().replace('\'', "''");
    let sql = format!(
        "ATTACH DATABASE '{escaped}' AS rotated KEY {};
         SELECT sqlcipher_export('rotated');
         DETACH DATABASE rotated;",
        dst_key.pragma_value()
    );
    conn.execute(sql.as_str())
        .await
        .map_err(ExportError::Sqlx)?;
    conn.close().await.map_err(ExportError::Sqlx)
}

/// `SELECT count(*) FROM <table>`, treating a missing table as zero.
///
/// An encrypted database can exist before migrations have ever run (the
/// process died between `prepare` and `Migrator::up`); rotation and `--db-status`
/// must still describe it instead of failing on "no such table". The table
/// names are internal constants, never user input.
pub async fn count_rows(
    conn: &mut sqlx::SqliteConnection,
    table: &str,
) -> Result<i64, sqlx::Error> {
    let sql = format!("SELECT count(*) FROM {table}");
    match sqlx::query_scalar::<_, i64>(&sql)
        .fetch_one(&mut *conn)
        .await
    {
        Ok(rows) => Ok(rows),
        Err(sqlx::Error::Database(error)) if error.message().contains("no such table") => Ok(0),
        Err(error) => Err(error),
    }
}

/// What we compare between the source and a rotated copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fingerprint {
    /// `(type, name)` for every non-internal object, in a stable order.
    pub objects: Vec<(String, String)>,
    pub vault_rows: i64,
    pub migration_rows: i64,
}

async fn fingerprint(conn: &mut sqlx::SqliteConnection) -> Result<Fingerprint, ExportError> {
    let objects: Vec<(String, String)> = sqlx::query_as(
        "SELECT type, name FROM sqlite_master
         WHERE name NOT LIKE 'sqlite_%'
         ORDER BY type, name",
    )
    .fetch_all(&mut *conn)
    .await
    .map_err(ExportError::Sqlx)?;

    let vault_rows = count_rows(conn, "vault").await.map_err(ExportError::Sqlx)?;
    let migration_rows = count_rows(conn, "seaql_migrations")
        .await
        .map_err(ExportError::Sqlx)?;

    Ok(Fingerprint {
        objects,
        vault_rows,
        migration_rows,
    })
}

/// Verifies that `dst` is a complete, readable copy of `src` under `dst_key`.
///
/// Checks the cipher, an integrity check (which also validates page HMACs), the
/// object list, and the two row counts whose loss would be unrecoverable.
pub async fn verify_copy(
    src: &Path,
    src_key: &DbKey,
    dst: &Path,
    dst_key: &DbKey,
) -> Result<Fingerprint, ExportError> {
    let mut source = open_keyed(src, src_key).await.map_err(ExportError::Sqlx)?;
    let expected = fingerprint(&mut source).await?;
    source.close().await.map_err(ExportError::Sqlx)?;

    let mut copy = open_keyed(dst, dst_key).await.map_err(ExportError::Sqlx)?;

    let version = cipher_version(&mut copy).await.map_err(ExportError::Sqlx)?;
    if version.as_deref().unwrap_or("").is_empty() {
        return Err(ExportError::NotEncrypted);
    }

    let integrity: Vec<(String,)> = sqlx::query_as("PRAGMA integrity_check")
        .fetch_all(&mut copy)
        .await
        .map_err(ExportError::Sqlx)?;
    if integrity.len() != 1 || integrity[0].0 != "ok" {
        return Err(ExportError::Integrity(
            integrity.into_iter().map(|row| row.0).collect(),
        ));
    }

    let actual = fingerprint(&mut copy).await?;
    copy.close().await.map_err(ExportError::Sqlx)?;

    if actual.objects != expected.objects {
        return Err(ExportError::SchemaMismatch);
    }
    if actual.vault_rows != expected.vault_rows {
        return Err(ExportError::CountMismatch {
            table: "vault",
            source: expected.vault_rows,
            copy: actual.vault_rows,
        });
    }
    if actual.migration_rows != expected.migration_rows {
        return Err(ExportError::CountMismatch {
            table: "seaql_migrations",
            source: expected.migration_rows,
            copy: actual.migration_rows,
        });
    }

    Ok(actual)
}

#[derive(Debug)]
pub enum ExportError {
    Io(std::io::Error),
    Sqlx(sqlx::Error),
    NotEncrypted,
    Integrity(Vec<String>),
    SchemaMismatch,
    CountMismatch {
        table: &'static str,
        source: i64,
        copy: i64,
    },
}

impl fmt::Display for ExportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "database export I/O failed: {error}"),
            Self::Sqlx(error) => write!(f, "database export failed: {error}"),
            Self::NotEncrypted => f.write_str("exported database is not SQLCipher-encrypted"),
            Self::Integrity(rows) => {
                write!(f, "exported database failed integrity_check: {rows:?}")
            }
            Self::SchemaMismatch => f.write_str("exported database has a different schema"),
            Self::CountMismatch {
                table,
                source,
                copy,
            } => write!(
                f,
                "exported database has {copy} rows in {table}, expected {source}"
            ),
        }
    }
}

impl std::error::Error for ExportError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::key::DbKey;
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("voult-db-{tag}-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn parses_the_url_shapes_the_config_produces() {
        assert_eq!(
            sqlite_file_path(
                "sqlite:///Users/x/Library/Application Support/Voult/voult.db?mode=rwc"
            ),
            Some(PathBuf::from(
                "/Users/x/Library/Application Support/Voult/voult.db"
            ))
        );
        assert_eq!(
            sqlite_file_path("sqlite://voult.db?mode=rwc"),
            Some(PathBuf::from("voult.db"))
        );
        assert_eq!(
            sqlite_file_path("sqlite:/tmp/voult.db"),
            Some(PathBuf::from("/tmp/voult.db"))
        );
        assert_eq!(sqlite_file_path("sqlite::memory:"), None);
        assert_eq!(sqlite_file_path("postgres://x"), None);
    }

    #[test]
    fn inspect_distinguishes_missing_plaintext_and_encrypted() {
        let dir = temp_dir("inspect");
        let missing = dir.join("missing.db");
        assert_eq!(inspect(&missing).unwrap(), DbFileState::Missing);

        let empty = dir.join("empty.db");
        fs::write(&empty, b"").unwrap();
        assert_eq!(inspect(&empty).unwrap(), DbFileState::Missing);

        let plain = dir.join("plain.db");
        let mut bytes = Vec::from(SQLITE_MAGIC.as_slice());
        bytes.extend_from_slice(&[0u8; 64]);
        fs::write(&plain, &bytes).unwrap();
        assert_eq!(inspect(&plain).unwrap(), DbFileState::Plaintext);

        let encrypted = dir.join("enc.db");
        fs::write(&encrypted, [0x42u8; 64]).unwrap();
        assert_eq!(inspect(&encrypted).unwrap(), DbFileState::Encrypted);

        fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn count_rows_treats_a_missing_table_as_zero() {
        let dir = temp_dir("count");
        let path = dir.join("fresh.db");
        let key = DbKey::from_hex(&"66".repeat(32)).unwrap();
        let mut conn = sqlx::SqliteConnection::connect_with(
            &SqliteConnectOptions::new()
                .filename(&path)
                .create_if_missing(true)
                .pragma("key", key.pragma_value())
                .disable_statement_logging(),
        )
        .await
        .unwrap();
        conn.execute("CREATE TABLE actual (id TEXT)").await.unwrap();
        assert_eq!(count_rows(&mut conn, "vault").await.unwrap(), 0);
        assert_eq!(count_rows(&mut conn, "actual").await.unwrap(), 0);
        conn.close().await.unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn keyed_probe_rejects_a_plaintext_file() {
        let dir = temp_dir("plain-probe");
        let path = dir.join("plain.db");
        let mut conn =
            sqlx::SqliteConnection::connect(&format!("sqlite://{}?mode=rwc", path.display()))
                .await
                .unwrap();
        conn.execute("CREATE TABLE vault (id TEXT PRIMARY KEY)")
            .await
            .unwrap();
        conn.close().await.unwrap();

        let key = DbKey::from_hex(&"11".repeat(32)).unwrap();
        assert!(probe(&path, &key).await.is_err());

        fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn rotation_export_is_readable_only_with_the_new_key() {
        let dir = temp_dir("rotation");
        let src = dir.join("src.db");
        let dst = dir.join("dst.db");
        let old = DbKey::from_hex(&"22".repeat(32)).unwrap();
        let new = DbKey::from_hex(&"33".repeat(32)).unwrap();

        {
            let mut created = sqlx::SqliteConnection::connect_with(
                &SqliteConnectOptions::new()
                    .filename(&src)
                    .create_if_missing(true)
                    .pragma("key", old.pragma_value())
                    .disable_statement_logging(),
            )
            .await
            .unwrap();
            created
                .execute(
                    "CREATE TABLE vault (id TEXT PRIMARY KEY, blob TEXT);
                     CREATE TABLE seaql_migrations (version TEXT PRIMARY KEY);
                     INSERT INTO vault VALUES ('v1', 'cipher');
                     INSERT INTO seaql_migrations VALUES ('m1');",
                )
                .await
                .unwrap();
            created.close().await.unwrap();
        }

        export_with_key(&src, &old, &dst, &new).await.unwrap();
        let fingerprint = verify_copy(&src, &old, &dst, &new).await.unwrap();
        assert_eq!(fingerprint.vault_rows, 1);
        assert_eq!(fingerprint.migration_rows, 1);

        assert!(probe(&dst, &new).await.is_ok());
        assert!(probe(&dst, &old).await.is_err());

        fs::remove_dir_all(dir).unwrap();
    }
}
