//! Browsers installed as Snap or Flatpak packages cannot start Voult's helper
//! (plan 10.6). They are found by looking at what is installed; `snap` and
//! `flatpak` are never run.

use std::path::{Path, PathBuf};

/// Those the extension could be added to, as (name, snap, flatpak id).
const BROWSERS: [(&str, &str, &str); 6] = [
    ("Chrome", "", "com.google.Chrome"),
    ("Chromium", "chromium", "org.chromium.Chromium"),
    ("Brave", "brave", "com.brave.Browser"),
    ("Edge", "", "com.microsoft.Edge"),
    ("Vivaldi", "vivaldi", "com.vivaldi.Vivaldi"),
    ("Opera", "opera", "com.opera.Opera"),
];

/// The sentence to show, if any such install exists.
pub fn warning() -> Option<String> {
    // Tests stand a directory of their own in for `/`.
    let system = std::env::var_os("VOULT_SYSTEM_ROOT").map_or_else(|| "/".into(), PathBuf::from);
    let data = std::env::var_os("XDG_DATA_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| Some(PathBuf::from(std::env::var_os("HOME")?).join(".local/share")))
        .unwrap_or_default();
    let found = find(&system, &data);
    (!found.is_empty()).then(|| {
        format!(
            "Cannot connect to Voult: {}. Browsers installed as Snap or Flatpak cannot; \
             install a normal package from the browser's website to use the extension.",
            found.join(", ")
        )
    })
}

fn find(system: &Path, data_home: &Path) -> Vec<String> {
    let desktop_files: Vec<String> =
        std::fs::read_dir(system.join("var/lib/snapd/desktop/applications"))
            .into_iter()
            .flatten()
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .collect();
    let flatpaks = [
        system.join("var/lib/flatpak/app"),
        data_home.join("flatpak/app"),
    ];
    let mut found = Vec::new();
    for (name, snap, id) in BROWSERS {
        let snapped = !snap.is_empty()
            && (system.join("snap").join(snap).is_dir()
                || desktop_files
                    .iter()
                    .any(|f| f.starts_with(&format!("{snap}_"))));
        if snapped {
            found.push(format!("{name} (Snap)"));
        }
        if flatpaks.iter().any(|apps| apps.join(id).is_dir()) {
            found.push(format!("{name} (Flatpak)"));
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::find;

    #[test]
    fn snap_and_flatpak_browsers_are_found_by_looking() {
        let root = std::env::temp_dir().join(format!("voult-sandboxed-{}", std::process::id()));
        let (system, data) = (root.join("system"), root.join("data"));
        std::fs::create_dir_all(&system).unwrap();
        assert!(find(&system, &data).is_empty());
        for dir in ["snap/chromium", "var/lib/flatpak/app/com.google.Chrome"] {
            std::fs::create_dir_all(system.join(dir)).unwrap();
        }
        let apps = system.join("var/lib/snapd/desktop/applications");
        std::fs::create_dir_all(&apps).unwrap();
        std::fs::write(apps.join("brave_brave.desktop"), "").unwrap();
        // Another program's snap, and a flatpak that is no browser.
        std::fs::write(apps.join("bravery_game.desktop"), "").unwrap();
        std::fs::create_dir_all(data.join("flatpak/app/org.chromium.Chromium")).unwrap();
        std::fs::create_dir_all(data.join("flatpak/app/org.example.Editor")).unwrap();
        assert_eq!(
            find(&system, &data),
            [
                "Chrome (Flatpak)",
                "Chromium (Snap)",
                "Chromium (Flatpak)",
                "Brave (Snap)"
            ]
        );
        std::fs::remove_dir_all(&root).unwrap();
    }
}
