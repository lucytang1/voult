mod common;

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::Command;

use common::{HOST, Temp, origin};
use serde_json::{Value, json};

const MANIFEST: &str = "NativeMessagingHosts/app.voult.host.json";

/// Runs with `home` as the only home there is.
fn run(home: &Path, args: &[&str]) -> (bool, Value) {
    let output = Command::new(HOST)
        .args(args)
        .args(["--system-dir", "etc"])
        .env_clear()
        .env("HOME", home)
        .current_dir(home)
        .output()
        .unwrap();
    let printed = serde_json::from_slice(&output.stdout).unwrap_or_default();
    (output.status.success(), printed)
}

fn row(status: &Value, name: &str) -> Value {
    let rows = status["browsers"].as_array().unwrap();
    rows.iter().find(|r| r["name"] == name).unwrap().clone()
}

#[test]
fn install_status_and_uninstall() {
    let home = Temp::new();
    let config = home.0.join(".config");
    for dir in ["google-chrome", "BraveSoftware/Brave-Browser"] {
        fs::create_dir_all(config.join(dir)).unwrap();
    }
    fs::create_dir_all(home.0.join("snap/chromium")).unwrap();
    fs::create_dir_all(home.0.join(".var/app/com.brave.Browser")).unwrap();

    let (ok, status) = run(&home.0, &["--install"]);
    assert!(ok);
    assert_eq!(
        row(&status, "chrome"),
        json!({ "name": "chrome", "found": true, "installed": true, "system": false,
                "missing": null, "sandboxed": [] })
    );
    assert_eq!(row(&status, "brave")["sandboxed"], json!(["flatpak"]));
    assert_eq!(
        row(&status, "chromium"),
        json!({ "name": "chromium", "found": false, "installed": false, "system": false,
                "missing": null, "sandboxed": ["snap"] })
    );
    assert!(!config.join("chromium").exists());
    for sandbox in ["snap/chromium", ".var/app/com.brave.Browser"] {
        assert_eq!(fs::read_dir(home.0.join(sandbox)).unwrap().count(), 0);
    }

    let path = config.join("google-chrome").join(MANIFEST);
    let mode = fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o644);
    let manifest: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(manifest["name"], "app.voult.host");
    assert_eq!(manifest["type"], "stdio");
    assert_eq!(manifest["allowed_origins"], json!([origin()]));
    assert_eq!(manifest["path"], json!(fs::canonicalize(HOST).unwrap()));
    assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);

    // Ours from another place: replaced.
    let mut old = manifest.clone();
    old["path"] = json!("/old/place/voult-browser-host");
    fs::write(&path, old.to_string()).unwrap();
    assert!(run(&home.0, &["--install"]).0);
    let again: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(again, manifest);

    let (ok, status) = run(&home.0, &["--uninstall"]);
    assert!(ok && !path.exists());
    assert_eq!(row(&status, "chrome")["installed"], false);
    assert!(run(&home.0, &["--uninstall"]).0);
}

#[test]
fn other_manifests_are_left_alone() {
    let home = Temp::new();
    let path = home.0.join(".config/chromium").join(MANIFEST);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let theirs = r#"{"name":"app.voult.host","path":"/usr/bin/other"}"#;
    let target = home.0.join("target.json");
    for link in [false, true] {
        let _ = fs::remove_file(&path);
        if link {
            fs::write(&target, theirs).unwrap();
            std::os::unix::fs::symlink(&target, &path).unwrap();
        } else {
            fs::write(&path, theirs).unwrap();
        }
        for command in ["--install", "--uninstall"] {
            let (ok, status) = run(&home.0, &[command]);
            assert!(!ok);
            assert_eq!(row(&status, "chromium")["installed"], false);
            assert_eq!(fs::read_to_string(&path).unwrap(), theirs);
        }
    }
}

/// The package's manifest for Chrome or Chromium, as the .deb lays it out.
fn packaged(home: &Path, dir: &str, binary: &str) {
    let dir = home.join("etc").join(dir).join("native-messaging-hosts");
    fs::create_dir_all(&dir).unwrap();
    let manifest = json!({
        "name": "app.voult.host",
        "description": "Voult password manager",
        "path": binary,
    });
    fs::write(dir.join("app.voult.host.json"), manifest.to_string()).unwrap();
}

#[test]
fn status_reads_the_packages_manifests_and_names_a_missing_binary() {
    let home = Temp::new();
    fs::create_dir_all(home.0.join(".config/google-chrome")).unwrap();
    packaged(&home.0, "opt/chrome", HOST);
    packaged(&home.0, "chromium", "/gone/voult-browser-host");

    let (ok, status) = run(&home.0, &["--status"]);
    assert!(ok);
    let chrome = row(&status, "chrome");
    assert_eq!(
        (&chrome["installed"], &chrome["system"], &chrome["missing"]),
        (&json!(true), &json!(true), &Value::Null)
    );
    assert_eq!(
        row(&status, "chromium")["missing"],
        "/gone/voult-browser-host"
    );
    assert_eq!(row(&status, "brave")["installed"], false);

    // The user's own manifest is the one the browser reads.
    assert!(run(&home.0, &["--install"]).0);
    let path = home.0.join(".config/google-chrome").join(MANIFEST);
    let mut manifest: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    manifest["path"] = json!("/old/voult-browser-host");
    fs::write(&path, manifest.to_string()).unwrap();
    let (_, status) = run(&home.0, &["--status"]);
    assert_eq!(row(&status, "chrome")["missing"], "/old/voult-browser-host");
}

/// What the installed daemon runs.
#[test]
fn refresh_covers_what_the_package_does_not() {
    let home = Temp::new();
    let config = home.0.join(".config");
    for dir in [
        "google-chrome",
        "chromium",
        "BraveSoftware/Brave-Browser",
        "microsoft-edge",
    ] {
        fs::create_dir_all(config.join(dir)).unwrap();
    }
    fs::create_dir_all(home.0.join("snap/vivaldi")).unwrap();
    let user = |dir: &str| config.join(dir).join(MANIFEST);
    // Left from before the package: it would shadow the package's own.
    assert!(run(&home.0, &["--install"]).0);
    packaged(&home.0, "opt/chrome", HOST);
    // A package whose program is gone covers nothing.
    packaged(&home.0, "chromium", "/gone/voult-browser-host");
    let brave = fs::read_to_string(user("BraveSoftware/Brave-Browser")).unwrap();
    fs::write(
        user("BraveSoftware/Brave-Browser"),
        brave.replace(
            env!("CARGO_BIN_EXE_voult-browser-host"),
            "/old/voult-browser-host",
        ),
    )
    .unwrap();
    let theirs = r#"{"name":"app.voult.host","path":"/usr/bin/other"}"#;
    fs::write(user("microsoft-edge"), theirs).unwrap();

    let (ok, status) = run(&home.0, &["--refresh"]);
    assert!(ok, "someone else's manifest is not a failure");
    assert!(!user("google-chrome").exists());
    assert_eq!(row(&status, "chrome")["installed"], true);
    assert!(user("chromium").is_file());
    assert_eq!(row(&status, "brave")["missing"], Value::Null);
    assert_eq!(row(&status, "brave")["installed"], true);
    assert_eq!(fs::read_to_string(user("microsoft-edge")).unwrap(), theirs);
    assert!(
        !config.join("vivaldi").exists()
            && !home.0.join("snap/vivaldi/NativeMessagingHosts").exists()
    );

    // Nothing to change: the files are not rewritten.
    let before = fs::metadata(user("chromium")).unwrap().ino();
    assert!(run(&home.0, &["--refresh"]).0);
    assert_eq!(fs::metadata(user("chromium")).unwrap().ino(), before);
}

#[test]
fn a_named_browser_directory_and_a_config_home() {
    let home = Temp::new();
    let profile = home.0.join("profile");
    let (ok, status) = run(&home.0, &["--install", "--browser-dir", "profile"]);
    assert!(ok);
    assert_eq!(row(&status, "custom")["installed"], true);
    assert!(profile.join(MANIFEST).is_file());
    assert!(!home.0.join(".config").exists());
    assert!(run(&home.0, &["--uninstall", "--browser-dir", "profile"]).0);
    assert!(!profile.join(MANIFEST).exists());

    let config = home.0.join("elsewhere");
    fs::create_dir_all(config.join("vivaldi")).unwrap();
    let output = Command::new(HOST)
        .arg("--install")
        .env_clear()
        .env("HOME", &home.0)
        .env("XDG_CONFIG_HOME", &config)
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(config.join("vivaldi").join(MANIFEST).is_file());
    assert!(!run(&home.0, &["--status", "--browser-dir"]).0);
}

#[test]
fn without_a_home_nothing_is_claimed_to_be_done() {
    let cwd = Temp::new();
    for home in [None, Some(""), Some("relative")] {
        for command in ["--install", "--uninstall"] {
            let output = Command::new(HOST)
                .arg(command)
                .env_clear()
                .envs(home.map(|h| ("HOME", h)))
                .current_dir(&cwd.0)
                .output()
                .unwrap();
            assert!(!output.status.success(), "{command} with HOME {home:?}");
        }
    }
    assert!(!cwd.0.join("relative").exists() && !cwd.0.join(".config").exists());
}

#[test]
fn a_leftover_temporary_file_is_neither_removed_nor_in_the_way() {
    let home = Temp::new();
    let dir = home.0.join(".config/chromium/NativeMessagingHosts");
    fs::create_dir_all(&dir).unwrap();
    // `exec` keeps the pid, which a temporary name may be made of.
    let output = Command::new("/bin/sh")
        .args([
            "-c",
            r#"echo keep > "$1/.app.voult.host.$$.tmp"; exec "$2" --install"#,
        ])
        .args(["sh".as_ref(), dir.as_os_str(), HOST.as_ref()])
        .env_clear()
        .env("HOME", &home.0)
        .output()
        .unwrap();
    assert!(output.status.success());
    let left = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|x| x == "tmp"))
        .expect("the file we did not write is still there");
    assert_eq!(fs::read_to_string(left).unwrap(), "keep\n");
}

/// Another user who can write there could point the browser at their program.
#[test]
fn created_directories_are_private_whatever_the_umask() {
    let home = Temp::new();
    let output = Command::new("/bin/sh")
        .args([
            "-c",
            r#"umask 000; exec "$0" --install --browser-dir p"#,
            HOST,
        ])
        .env_clear()
        .env("HOME", &home.0)
        .current_dir(&home.0)
        .output()
        .unwrap();
    assert!(output.status.success());
    for dir in ["p", "p/NativeMessagingHosts"] {
        let mode = fs::metadata(home.0.join(dir)).unwrap().permissions().mode();
        assert_eq!(mode & 0o022, 0, "{dir} {mode:o}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn a_browser_directory_that_is_not_utf8_is_used_as_named() {
    use std::os::unix::ffi::OsStrExt;
    let home = Temp::new();
    let name = std::ffi::OsStr::from_bytes(b"p\xff");
    let output = Command::new(HOST)
        .args(["--install".as_ref(), "--browser-dir".as_ref(), name])
        .env_clear()
        .env("HOME", &home.0)
        .current_dir(&home.0)
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(home.0.join(name).join(MANIFEST).is_file());
    assert_eq!(
        fs::read_dir(&home.0).unwrap().count(),
        2,
        "p\\xff and voult"
    );
}
