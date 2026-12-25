//! What the app asks about beyond the items: sites never asked about, and why
//! the vault is locked.

use voult_core::items::SsoSignIn;
use voult_proto::app::LockedBy;

use super::*;

impl T {
    fn never_sites(&self) -> Vec<String> {
        match self.app(R::NeverSites).unwrap() {
            Reply::NeverSites(sites) => sites,
            other => panic!("{other:?}"),
        }
    }

    fn offers_to_save(&self, origin: &str) -> bool {
        let request = b::Request::CheckLogin {
            origin: origin.into(),
            username: "u".into(),
            password: Text::new("pw"),
        };
        match self.browser(request).unwrap() {
            b::Reply::SaveOffer(offer) => !matches!(offer, b::SaveOffer::Nothing),
            other => panic!("{other:?}"),
        }
    }

    fn lock_for(&self, reason: LockReason) {
        let (done, locked) = oneshot::channel();
        self.command(Command::Lock { reason, done });
        locked.blocking_recv().unwrap();
    }
}

#[test]
fn never_for_this_site_is_listed_and_taken_back() {
    let (a, file) = T::created();
    a.approve();
    for origin in ["https://b.example", "https://a.example"] {
        let never = b::Request::Never {
            origin: format!("{origin}/login"),
        };
        a.browser(never).unwrap();
        assert!(!a.offers_to_save(origin));
    }
    assert_eq!(a.never_sites(), ["https://a.example", "https://b.example"]);

    let forget = |origin: &str| R::ForgetNeverSite {
        origin: origin.into(),
    };
    a.done(forget("https://a.example"));
    assert_eq!(a.never_sites(), ["https://b.example"]);
    assert!(a.offers_to_save("https://a.example"));
    // Twice is no error.
    a.done(forget("https://a.example"));

    // It is part of the vault, so it reaches the other computers.
    let b = second(&a, &file);
    b.unlock(PASSWORD).unwrap();
    assert_eq!(b.never_sites(), ["https://b.example"]);
    b.done(forget("https://b.example"));
    a.receive_from(&b);
    assert!(a.never_sites().is_empty());

    a.lock();
    assert_eq!(a.code(R::NeverSites), Code::Locked);
    assert_eq!(a.code(forget("https://b.example")), Code::Locked);
}

#[test]
fn status_says_why_it_is_locked() {
    let (t, _) = T::created();
    let why = |t: &T| t.status().locked_by;
    assert_eq!(why(&t), None);
    t.lock();
    assert_eq!(why(&t), Some(LockedBy::User));
    for (reason, by) in [
        (LockReason::Idle, LockedBy::Idle),
        (LockReason::ScreenLock, LockedBy::Screen),
        (LockReason::Sleep, LockedBy::Sleep),
        (LockReason::Manual, LockedBy::User),
    ] {
        t.unlock(PASSWORD).unwrap();
        assert_eq!(why(&t), None);
        t.lock_for(reason);
        assert_eq!(why(&t), Some(by));
        // Locked already: the first reason stands.
        t.lock_for(LockReason::Sleep);
        assert_eq!(why(&t), Some(by));
    }
    assert_eq!(why(&t.restart()), None);
}

#[test]
fn a_new_password_has_at_least_eight_characters() {
    // Seven characters, more than eight bytes: characters count.
    let short = "pässwör";
    let long = "pässwörd";
    let text = |s: &str| Text::new(s);
    let refused = |t: &T, request: R| {
        let error = t.app(request).unwrap_err();
        assert_eq!(error.code, Code::Invalid);
        assert!(error.message.contains("8 characters"), "{}", error.message);
    };
    let t = fresh();
    let prepare = |password| R::PrepareVault {
        name: "Test".into(),
        device_name: "Laptop".into(),
        password: text(password),
    };
    refused(&t, prepare(short));
    let file = match t.app(prepare(long)).unwrap() {
        Reply::RecoveryFile { file, .. } => file,
        other => panic!("{other:?}"),
    };
    t.done(R::CommitSetup);
    let change = |new| R::ChangePassword {
        current: text(long),
        new: text(new),
    };
    refused(&t, change(short));
    let reset = |new| R::ResetPassword {
        file: file.clone(),
        new: text(new),
    };
    refused(&t, reset(short));
    t.lock();
    refused(&t, reset(short));
    // Unlocking takes whatever is typed and says only that it is wrong.
    assert_eq!(t.unlock(short).unwrap_err().code, Code::WrongPassword);
    t.unlock(long).unwrap();
    // A restore is refused for the password before anything is looked up.
    let restore = R::PrepareRestore {
        file,
        device_name: "New".into(),
        password: text(short),
        partial: false,
    };
    refused(&fresh(), restore);
}

#[test]
fn one_item_is_one_account() {
    let (t, _) = T::created();
    t.approve();
    let sso = |list: &[(SsoProvider, &str)]| {
        let methods = list.iter().map(|&(provider, account)| SsoSignIn {
            provider,
            account: account.into(),
        });
        Input::Sso(methods.collect())
    };
    let google = |account| sso(&[(SsoProvider::Google, account)]);
    let site = |url: &str| Input::Urls(vec![url.into()]);
    let username = |id| t.view(id).row.username;
    let refused = |result: Result<ItemId, Error>| {
        let error = result.unwrap_err();
        assert_eq!(error.code, Code::Invalid);
        assert!(error.message.contains("two items"), "{}", error.message);
    };

    // A blank username takes the account, so that signing in there again
    // finds this item.
    let id = t
        .save(
            None,
            &[
                ("urls", site("https://a.example")),
                ("sso", google("Me@x.example")),
            ],
        )
        .unwrap();
    assert_eq!(username(id), "Me@x.example");
    let again = b::Request::SaveSso {
        origin: "https://a.example".into(),
        provider: SsoProvider::Google,
        account: "me@x.example".into(),
        folder: None,
        favicon: None,
    };
    assert!(matches!(t.browser(again), Ok(b::Reply::Id(same)) if same == id));
    assert_eq!(t.list().items.len(), 1);

    // Clearing it fills it again; the same account in other letters is fine.
    t.save(Some(id), &[("username", Input::Clear)]).unwrap();
    assert_eq!(username(id), "Me@x.example");
    t.save(Some(id), &[("username", text("me@X.example"))])
        .unwrap();

    // Another account is another item, whichever of the two is changed.
    refused(t.save(Some(id), &[("username", text("sam"))]));
    refused(t.save(Some(id), &[("sso", google("sam@x.example"))]));
    refused(t.save(
        None,
        &[("username", text("sam")), ("sso", google("me@x.example"))],
    ));
    assert_eq!(t.list().items.len(), 1);

    // A method that names no account says nothing about it; the next one does.
    let bare = t.save(None, &[("sso", google(""))]).unwrap();
    assert_eq!(username(bare), "");
    let second = sso(&[(SsoProvider::Google, ""), (SsoProvider::Github, "octo")]);
    t.save(Some(bare), &[("sso", second)]).unwrap();
    assert_eq!(username(bare), "octo");

    // Items that disagree already, after a merge or a sync, can still be edited.
    let plain = t.login("Old", "sam", "pw", "https://old.example");
    t.done(R::Merge {
        into: plain,
        from: id,
    });
    t.save(Some(plain), &[("password", text("new one"))])
        .unwrap();
}

#[test]
fn folder_names_are_not_repeated() {
    let (t, _) = T::created();
    let save = |folder, name: &str| {
        t.app(R::SaveFolder {
            folder,
            name: name.into(),
        })
    };
    let work = match save(None, "Work").unwrap() {
        Reply::Folder(folder) => folder,
        other => panic!("{other:?}"),
    };
    for name in ["work", "  WORK  ", "personal"] {
        assert_eq!(save(None, name).unwrap_err().code, Code::Exists, "{name}");
    }
    assert_eq!(save(Some(work), "Personal").unwrap_err().code, Code::Exists);
    // Its own name, in other letters.
    save(Some(work), "WORK").unwrap();
    assert_eq!(t.list().folders.len(), 2);
}
