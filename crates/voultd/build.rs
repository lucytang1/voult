//! A release must not ship without the ids it signs in to Drive and Dropbox
//! with: they are built in (`voult-sync`, `App::configured`), and without one
//! the app can only say that the service is not available.
//!
//! Checked when `VOULT_RELEASE=1`, and for every tag built by GitHub Actions.
//! Other release builds, on a developer's computer or in CI, need no ids.

const IDS: [&str; 3] = [
    "VOULT_GOOGLE_CLIENT_ID",
    "VOULT_GOOGLE_CLIENT_SECRET",
    "VOULT_DROPBOX_APP_KEY",
];

fn main() {
    let var = |name: &str| {
        println!("cargo:rerun-if-env-changed={name}");
        std::env::var(name).unwrap_or_default()
    };
    let release = var("VOULT_RELEASE") == "1";
    let tag =
        var("GITHUB_REF_TYPE") == "tag" && std::env::var("PROFILE").as_deref() == Ok("release");
    // Every name is read either way, so that setting one builds again.
    let missing: Vec<&str> = IDS.into_iter().filter(|id| var(id).is_empty()).collect();
    if (release || tag) && !missing.is_empty() {
        panic!("a release of Voult needs {}", missing.join(", "));
    }
}
