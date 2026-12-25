//! `--install`, `--uninstall` and `--status`: the per-user host manifest in each
//! browser's `NativeMessagingHosts` directory.

use std::ffi::OsString;
use std::fs::{self, DirBuilder, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::SystemTime;

use serde_json::{Value, json};

use crate::{ORIGINS, log};

const NAME: &str = "app.voult.host";
const DESCRIPTION: &str = "Voult password manager";
const BINARY: &str = "voult-browser-host";

/// Id, directory under the config home, Snap name, Flatpak id.
const BROWSERS: &[(&str, &str, Option<&str>, &str)] = &[
    ("chrome", "google-chrome", None, "com.google.Chrome"),
    (
        "chromium",
        "chromium",
        Some("chromium"),
        "org.chromium.Chromium",
    ),
    (
        "brave",
        "BraveSoftware/Brave-Browser",
        Some("brave"),
        "com.brave.Browser",
    ),
    ("edge", "microsoft-edge", None, "com.microsoft.Edge"),
    ("vivaldi", "vivaldi", Some("vivaldi"), "com.vivaldi.Vivaldi"),
];

struct Browser {
    name: &'static str,
    /// Its user data directory; `None` without a home directory.
    dir: Option<PathBuf>,
    sandboxed: Vec<&'static str>,
}

impl Browser {
    fn found(&self) -> bool {
        self.dir.as_deref().is_some_and(Path::is_dir)
    }

    fn manifest(&self) -> Option<PathBuf> {
        let dir = self.dir.as_ref()?;
        Some(
            dir.join("NativeMessagingHosts")
                .join(format!("{NAME}.json")),
        )
    }
}

pub(crate) fn absolute(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}

fn browsers() -> Vec<Browser> {
    let home = absolute("HOME");
    let config = absolute("XDG_CONFIG_HOME").or_else(|| Some(home.as_ref()?.join(".config")));
    let has = |path: String| home.as_ref().is_some_and(|h| h.join(path).is_dir());
    BROWSERS
        .iter()
        .map(|&(name, dir, snap, flatpak)| {
            let mut sandboxed = Vec::new();
            if snap.is_some_and(|s| has(format!("snap/{s}"))) {
                sandboxed.push("snap");
            }
            if has(format!(".var/app/{flatpak}")) {
                sandboxed.push("flatpak");
            }
            Browser {
                name,
                dir: config.as_ref().map(|c| c.join(dir)),
                sandboxed,
            }
        })
        .collect()
}

/// Whether the file at `path` is one we wrote, perhaps for another build of us.
/// `None` when there is nothing there.
fn ours(path: &Path) -> io::Result<Option<bool>> {
    let found = match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        other => other?,
    };
    // A link or anything else was put there by someone else.
    if !found.is_file() {
        return Ok(Some(false));
    }
    let manifest: Value = serde_json::from_slice(&fs::read(path)?).unwrap_or_default();
    Ok(Some(
        manifest["name"] == NAME
            && manifest["description"] == DESCRIPTION
            && manifest["path"]
                .as_str()
                .is_some_and(|p| Path::new(p).file_name().is_some_and(|n| n == BINARY)),
    ))
}

fn not_ours() -> io::Error {
    io::Error::other("the manifest there is not Voult's; left as it is")
}

fn install(path: &Path, binary: &str) -> io::Result<()> {
    if ours(path)? == Some(false) {
        return Err(not_ours());
    }
    let dir = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    // Private whatever the umask says: whoever can write here chooses what the
    // browser runs.
    DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    let origins: Vec<String> = ORIGINS
        .iter()
        .map(|id| format!("chrome-extension://{id}/"))
        .collect();
    let manifest = json!({
        "name": NAME,
        "description": DESCRIPTION,
        "path": binary,
        "type": "stdio",
        "allowed_origins": origins,
    });
    // Written beside it and renamed, so a browser never reads half a manifest.
    // A crashed run may have left one behind under the same pid.
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default();
    let temporary = dir.join(format!(
        ".{NAME}.{}.{}.tmp",
        std::process::id(),
        now.as_nanos()
    ));
    // Outside the clean-up below: a file we could not create is not ours.
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)?;
    // Set afterwards, so the umask has no say.
    let written = file
        .set_permissions(Permissions::from_mode(0o644))
        .and_then(|()| writeln!(file, "{manifest:#}"))
        // Or a power cut can leave an empty file, which is then not "ours".
        .and_then(|()| file.sync_all())
        .and_then(|()| fs::rename(&temporary, path));
    if written.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    written
}

fn uninstall(path: &Path) -> io::Result<()> {
    match ours(path)? {
        Some(true) => fs::remove_file(path),
        Some(false) => Err(not_ours()),
        None => Ok(()),
    }
}

fn status(browsers: &[Browser]) -> Value {
    let rows: Vec<Value> = browsers
        .iter()
        .map(|b| {
            let installed = b
                .manifest()
                .is_some_and(|path| matches!(ours(&path), Ok(Some(true))));
            json!({
                "name": b.name,
                "found": b.found(),
                "installed": installed,
                "sandboxed": b.sandboxed,
            })
        })
        .collect();
    json!({ "browsers": rows })
}

/// `args` starts with the command. All three print the status afterwards.
pub fn run(args: &[OsString]) -> ExitCode {
    let (command, browsers) = match args {
        [command] => (command, browsers()),
        [command, flag, dir] if flag == "--browser-dir" => {
            let Ok(dir) = std::path::absolute(dir) else {
                log(format_args!("--browser-dir needs a directory"));
                return ExitCode::FAILURE;
            };
            let custom = Browser {
                name: "custom",
                dir: Some(dir),
                sandboxed: Vec::new(),
            };
            (command, vec![custom])
        }
        _ => {
            log(format_args!(
                "usage: --install | --uninstall | --status [--browser-dir <path>]"
            ));
            return ExitCode::FAILURE;
        }
    };
    // No home to look in: saying "done" would be a lie.
    if browsers.iter().all(|browser| browser.dir.is_none()) {
        log(format_args!("HOME is not set"));
        return ExitCode::FAILURE;
    }
    let binary = std::env::current_exe().ok();
    let binary = binary.as_deref().and_then(Path::to_str);
    let mut failed = false;
    for browser in &browsers {
        let Some(path) = browser.manifest() else {
            continue;
        };
        let done = match command.to_str().unwrap_or_default() {
            // `--browser-dir` names a directory to use even before the browser has.
            "--install" if browser.found() || browser.name == "custom" => match binary {
                Some(binary) => install(&path, binary),
                None => Err(io::Error::other("cannot tell where this program is")),
            },
            // Also where the browser seems to be gone.
            "--uninstall" => uninstall(&path),
            _ => Ok(()),
        };
        if let Err(error) = done {
            log(format_args!("{}: {error}", path.display()));
            failed = true;
        }
    }
    if writeln!(io::stdout(), "{}", status(&browsers)).is_err() || failed {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
