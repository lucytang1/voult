//! `--install`, `--uninstall`, `--status` and `--refresh`: the per-user host
//! manifest in each browser's `NativeMessagingHosts` directory.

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

/// Id, directory under the config home, Snap name, Flatpak id, and where under
/// `/etc` the package puts a manifest for all users.
type Known = (
    &'static str,
    &'static str,
    Option<&'static str>,
    &'static str,
    Option<&'static str>,
);

const BROWSERS: &[Known] = &[
    (
        "chrome",
        "google-chrome",
        None,
        "com.google.Chrome",
        Some("opt/chrome"),
    ),
    (
        "chromium",
        "chromium",
        Some("chromium"),
        "org.chromium.Chromium",
        Some("chromium"),
    ),
    (
        "brave",
        "BraveSoftware/Brave-Browser",
        Some("brave"),
        "com.brave.Browser",
        None,
    ),
    ("edge", "microsoft-edge", None, "com.microsoft.Edge", None),
    (
        "vivaldi",
        "vivaldi",
        Some("vivaldi"),
        "com.vivaldi.Vivaldi",
        None,
    ),
];

struct Browser {
    name: &'static str,
    /// Its user data directory; `None` without a home directory.
    dir: Option<PathBuf>,
    /// The package's manifest for this browser, where it has a place for one.
    system: Option<PathBuf>,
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

fn browsers(etc: &Path) -> Vec<Browser> {
    let home = absolute("HOME");
    let config = absolute("XDG_CONFIG_HOME").or_else(|| Some(home.as_ref()?.join(".config")));
    let has = |path: String| home.as_ref().is_some_and(|h| h.join(path).is_dir());
    BROWSERS
        .iter()
        .map(|&(name, dir, snap, flatpak, system)| {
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
                system: system.map(|under| {
                    etc.join(under)
                        .join("native-messaging-hosts")
                        .join(format!("{NAME}.json"))
                }),
                sandboxed,
            }
        })
        .collect()
}

/// What is at a manifest's path.
enum At {
    Nothing,
    Theirs,
    /// One we wrote, perhaps for another build of us, and the program it names.
    Ours(PathBuf),
}

fn at(path: &Path) -> io::Result<At> {
    let found = match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(At::Nothing),
        other => other?,
    };
    // A link or anything else was put there by someone else.
    if !found.is_file() {
        return Ok(At::Theirs);
    }
    let manifest: Value = serde_json::from_slice(&fs::read(path)?).unwrap_or_default();
    let binary = manifest["path"].as_str().map(PathBuf::from);
    Ok(match binary {
        Some(binary)
            if manifest["name"] == NAME
                && manifest["description"] == DESCRIPTION
                && binary.file_name().is_some_and(|n| n == BINARY) =>
        {
            At::Ours(binary)
        }
        _ => At::Theirs,
    })
}

/// The program the package's manifest names, if it has one for this browser.
fn packaged(browser: &Browser) -> Option<PathBuf> {
    match at(browser.system.as_deref()?) {
        Ok(At::Ours(binary)) => Some(binary),
        _ => None,
    }
}

fn not_ours() -> io::Error {
    io::Error::other("the manifest there is not Voult's; left as it is")
}

fn install(path: &Path, binary: &str) -> io::Result<()> {
    if matches!(at(path)?, At::Theirs) {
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
    let text = format!("{manifest:#}\n");
    if fs::read(path).is_ok_and(|old| old == text.as_bytes()) {
        return Ok(());
    }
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
        .and_then(|()| file.write_all(text.as_bytes()))
        // Or a power cut can leave an empty file, which is then not "ours".
        .and_then(|()| file.sync_all())
        .and_then(|()| fs::rename(&temporary, path));
    if written.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    written
}

fn uninstall(path: &Path) -> io::Result<()> {
    match at(path)? {
        At::Ours(_) => fs::remove_file(path),
        At::Theirs => Err(not_ours()),
        At::Nothing => Ok(()),
    }
}

fn status(browsers: &[Browser]) -> Value {
    let rows: Vec<Value> = browsers
        .iter()
        .map(|b| {
            let system = packaged(b);
            // The browser reads the user's manifest before the package's.
            let used = match b.manifest().map(|path| at(&path)) {
                Some(Ok(At::Ours(binary))) => Some(binary),
                Some(Ok(At::Nothing)) => system.clone(),
                _ => None,
            };
            json!({
                "name": b.name,
                "found": b.found(),
                "installed": used.is_some(),
                "system": system.is_some(),
                "missing": used.filter(|binary| !binary.is_file()),
                "sandboxed": b.sandboxed,
            })
        })
        .collect();
    json!({ "browsers": rows })
}

/// Gives a browser the package does not cover our own manifest, and takes away
/// one that would shadow the package's. Someone else's manifest stays.
fn refresh(browser: &Browser, path: &Path, binary: Option<&str>) -> io::Result<()> {
    if matches!(at(path)?, At::Theirs) {
        return Ok(());
    }
    if packaged(browser).is_some_and(|binary| binary.is_file()) {
        uninstall(path)
    } else {
        install(path, binary.ok_or_else(unknown_binary)?)
    }
}

fn unknown_binary() -> io::Error {
    io::Error::other("cannot tell where this program is")
}

/// `args` starts with the command. All of them print the status afterwards.
pub fn run(args: &[OsString]) -> ExitCode {
    let usage = || {
        log(format_args!(
            "usage: --install | --uninstall | --status | --refresh \
             [--browser-dir <path>] [--system-dir <path>]"
        ));
        ExitCode::FAILURE
    };
    let Some((command, mut flags)) = args.split_first() else {
        return usage();
    };
    let (mut custom, mut etc) = (None, PathBuf::from("/etc"));
    while let [flag, value, rest @ ..] = flags {
        let Ok(value) = std::path::absolute(value) else {
            return usage();
        };
        match flag.to_str() {
            Some("--browser-dir") => custom = Some(value),
            Some("--system-dir") => etc = value,
            _ => return usage(),
        }
        flags = rest;
    }
    if !flags.is_empty() {
        return usage();
    }
    let browsers = match custom {
        Some(dir) => vec![Browser {
            name: "custom",
            dir: Some(dir),
            system: None,
            sandboxed: Vec::new(),
        }],
        None => browsers(&etc),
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
        // `--browser-dir` names a directory to use even before the browser has.
        let wanted = browser.found() || browser.name == "custom";
        let done = match command.to_str().unwrap_or_default() {
            "--install" if wanted => binary
                .ok_or_else(unknown_binary)
                .and_then(|binary| install(&path, binary)),
            "--refresh" if wanted => refresh(browser, &path, binary),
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
