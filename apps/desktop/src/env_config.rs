//! Environment configuration for the desktop app and its menu-bar server
//! supervisor.
//!
//! The app loads the same `.env` sources as the server and the former standalone
//! launcher so `VOULT_ENV` (auto-start behavior) and `VOULT_LOG_LEVEL` work
//! regardless of the current working directory. Priority (shell wins,
//! `from_path` does not override):
//! 1. CWD `.env`
//! 2. `apps/server/.env` (authoritative dev file)
//! 3. repo root `.env`
//! 4. per-install `.env` (`~/Library/Application Support/Voult/.env` on macOS,
//!    `$XDG_DATA_HOME/Voult/.env` / `~/.local/share/Voult/.env` elsewhere)

use std::{env, path::PathBuf};

pub const ENV_VOULT_ENV: &str = "VOULT_ENV";

const CONFIG_LOG: logger::DesktopLogger = logger::Logger::create(logger::DesktopContext::Config);
const APP_LOG: logger::DesktopLogger = logger::Logger::create(logger::DesktopContext::Desktop);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Environment {
    Development,
    Production,
}

impl Environment {
    /// Strict — only `development` / `production` (case-insensitive). Panics
    /// otherwise, matching the server and the former launcher.
    pub fn from_env() -> Self {
        match env::var(ENV_VOULT_ENV) {
            Ok(raw) => match raw.trim().to_lowercase().as_str() {
                "development" => Self::Development,
                "production" => Self::Production,
                "" => {
                    CONFIG_LOG.warn(
                        format_args!("{ENV_VOULT_ENV} is empty, defaulting to production"),
                        logger::metadata! { "env_var" => ENV_VOULT_ENV },
                    );
                    Self::Production
                }
                other => {
                    panic!("{ENV_VOULT_ENV} must be 'development' or 'production', got '{other}'")
                }
            },
            Err(_) => Self::Production,
        }
    }

    pub fn is_dev(self) -> bool {
        self == Self::Development
    }
}

/// Platform data directory, deliberately identical to the server's
/// `apps/server/src/config.rs::voult_data_dir()`:
/// - macOS: `~/Library/Application Support/Voult`
/// - Linux: `$XDG_DATA_HOME/Voult` or `~/.local/share/Voult`
///
/// The app and server must agree so a per-install `.env` is read by both.
fn voult_data_dir() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    let base =
        env::var_os("HOME").map(|home| PathBuf::from(home).join("Library/Application Support"))?;

    #[cfg(not(target_os = "macos"))]
    let base = env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/share")))?;

    Some(base.join("Voult"))
}

/// Load `.env` files from the same locations as the server and the former
/// launcher.
pub fn load_dotenv() {
    let _ = dotenvy::dotenv();
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    if let Some(apps_dir) = manifest_dir.parent() {
        let server_env = apps_dir.join("server/.env");
        if server_env.exists() {
            let _ = dotenvy::from_path(&server_env);
        }
        if let Some(root) = apps_dir.parent() {
            let root_env = root.join(".env");
            if root_env.exists() {
                let _ = dotenvy::from_path(&root_env);
            }
        }
    }

    // A bundled app has no useful CWD/repo root. The server already reads this
    // per-install file, so the desktop app reads it too; otherwise
    // VOULT_LOG_LEVEL / VOULT_ENV would work for only one of the two processes.
    if let Some(dir) = voult_data_dir() {
        let user_env = dir.join(".env");
        if user_env.exists() {
            let _ = dotenvy::from_path(&user_env);
        }
    }
}

/// Load env files, initialize the shared logger backend, and emit the startup
/// diagnostics. Returns the resolved log filter.
pub fn init_logging() -> logger::LevelFilter {
    load_dotenv();
    let log_filter = logger::init();
    APP_LOG.log(
        format_args!("desktop starting (VOULT_LOG_LEVEL={log_filter})"),
        logger::Metadata::new(),
    );
    if Environment::from_env().is_dev() {
        APP_LOG.log(
            "VOULT_ENV=development detected (dev mode)",
            logger::Metadata::new(),
        );
    }
    log_filter
}
