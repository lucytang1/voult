//! Sign-in, Drive and Dropbox against `scripts/test-sync/fake_cloud.py`.

use std::collections::{BTreeMap, HashSet};
use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use reqwest::{Client, Url, redirect};
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tokio::sync::watch;
use voult_core::crypto::Principal;
use voult_core::frame::{Frame, FrameKind, Header};
use voult_core::testkit::identity;
use voult_core::{FrameHash, VaultId, pack};
use voult_sync::mailbox::{
    self, AnyMailbox, Drive, Dropbox, Knowledge, Mailbox, MailboxError, State,
};
use voult_sync::signin::{self, App, Endpoints, Provider, Secret, SignInError};
use voult_sync::{Log, Own, Peers, Received, device_tag, vault_tag};

struct Cloud {
    child: Child,
    base: String,
    client: Client,
}

impl Drop for Cloud {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Cloud {
    fn start() -> Self {
        let script =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/test-sync/fake_cloud.py");
        let mut child = Command::new("python3")
            .arg(script)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("python3");
        let mut port = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut port)
            .unwrap();
        Self {
            child,
            base: format!("http://127.0.0.1:{}", port.trim()),
            // The test is the browser and follows redirects itself.
            client: Client::builder()
                .redirect(redirect::Policy::none())
                .build()
                .unwrap(),
        }
    }

    async fn control(&self, command: Value) -> Value {
        let reply = self
            .client
            .post(format!("{}/_ctl", self.base))
            .json(&command)
            .send()
            .await
            .unwrap();
        reply.json().await.unwrap()
    }

    async fn requests(&self, part: &str) -> usize {
        let state = self.control(json!({})).await;
        let log = state["log"].as_array().unwrap().iter();
        log.filter(|l| l.as_str().unwrap().contains(part)).count()
    }

    fn app(&self, provider: Provider) -> App {
        let base = &self.base;
        let (authorize, token) = match provider {
            Provider::Drive => ("o/oauth2/v2/auth", "token"),
            Provider::Dropbox => ("oauth2/authorize", "oauth2/token"),
        };
        App {
            provider,
            client_id: "test-client".into(),
            client_secret: (provider == Provider::Drive).then(|| "test-secret".into()),
            endpoints: Endpoints {
                authorize: format!("{base}/{authorize}"),
                token: format!("{base}/{token}"),
                api: base.clone(),
                content: base.clone(),
            },
            ports: vec![0],
        }
    }

    /// Where the provider sends the browser after consent.
    async fn consent(&self, url: &str) -> String {
        let reply = self.client.get(url).send().await.unwrap();
        assert_eq!(reply.status(), 302, "{url}");
        reply.headers()["location"].to_str().unwrap().to_owned()
    }

    async fn sign_in(&self, provider: Provider) -> Secret {
        let pending = signin::begin(self.app(provider)).await.unwrap();
        let back = self.consent(&pending.url).await;
        let (token, _) = tokio::join!(pending.wait(), self.client.get(back).send());
        token.unwrap()
    }

    async fn mailbox(&self, provider: Provider) -> AnyMailbox {
        let token = self.sign_in(provider).await;
        match provider {
            Provider::Drive => AnyMailbox::Drive(Drive::new(self.app(provider), token).unwrap()),
            Provider::Dropbox => {
                AnyMailbox::Dropbox(Dropbox::new(self.app(provider), token).unwrap())
            }
        }
    }
}

const BOTH: [Provider; 2] = [Provider::Drive, Provider::Dropbox];

#[tokio::test]
async fn files_round_trip_across_pages() {
    let cloud = Cloud::start();
    cloud.control(json!({"set": {"page": 2}})).await;
    for provider in BOTH {
        let mailbox = cloud.mailbox(provider).await;
        let mut ids = Vec::new();
        for n in 0..5u8 {
            let name = format!("file-{provider:?}-{n}");
            ids.push(mailbox.put(&name, vec![n; 100]).await.unwrap());
        }
        let listed = mailbox.list().await.unwrap();
        for (n, id) in ids.iter().enumerate() {
            let file = listed.iter().find(|f| &f.id == id).unwrap();
            assert_eq!(file.name, format!("file-{provider:?}-{n}"));
            assert_eq!(file.size, 100);
            assert!(file.modified.is_some_and(|t| t > 1_700_000_000));
            assert_eq!(mailbox.get(id).await.unwrap(), vec![n as u8; 100]);
        }
        for id in &ids {
            mailbox.delete(id).await.unwrap();
            mailbox.delete(id).await.unwrap();
            assert_eq!(mailbox.get(id).await, Err(MailboxError::Gone));
        }
    }
}

#[tokio::test]
async fn a_large_upload_resumes_after_being_cut_off() {
    let cloud = Cloud::start();
    let mailbox = cloud.mailbox(Provider::Drive).await;
    let bytes: Vec<u8> = (0..6 * 1024 * 1024u32).map(|i| (i % 251) as u8).collect();
    cloud.control(json!({"set": {"cut": 2}})).await;
    let id = mailbox.put("large", bytes.clone()).await.unwrap();
    assert_eq!(mailbox.get(&id).await.unwrap(), bytes);
    // Start, then three sends with a status query after each of the two cuts.
    assert_eq!(cloud.requests("PUT /upload").await, 5);
    assert_eq!(mailbox.list().await.unwrap().len(), 1);

    // Cut every time: it gives up and nothing half written shows.
    cloud.control(json!({"set": {"cut": 100}})).await;
    assert_eq!(
        mailbox.put("large2", bytes).await,
        Err(MailboxError::Offline)
    );
    assert_eq!(mailbox.list().await.unwrap().len(), 1);
}

#[tokio::test]
async fn provider_errors_are_told_apart() {
    let cloud = Cloud::start();
    for provider in BOTH {
        let mailbox = cloud.mailbox(provider).await;
        let listing = match provider {
            Provider::Drive => "GET /drive/v3/files",
            Provider::Dropbox => "list_folder",
        };
        let wait = |s| MailboxError::RateLimited(Some(Duration::from_secs(s)));
        let mut cases = vec![
            (
                json!({"status": 429, "headers": {"Retry-After": "7"}}),
                wait(7),
            ),
            (json!({"status": 429}), MailboxError::RateLimited(None)),
            (
                json!({"status": 500}),
                MailboxError::Other(format!("{provider:?}: 500")),
            ),
        ];
        cases.extend(match provider {
            Provider::Drive => vec![
                (
                    json!({"status": 403, "body": {"error": {"errors": [{"reason": "userRateLimitExceeded"}]}}}),
                    MailboxError::RateLimited(None),
                ),
                (
                    json!({"status": 403, "body": {"error": {"errors": [{"reason": "storageQuotaExceeded"}]}}}),
                    MailboxError::Full,
                ),
            ],
            Provider::Dropbox => vec![
                (
                    json!({"status": 429, "body": {"error": {"retry_after": 30}}}),
                    wait(30),
                ),
                (
                    json!({"status": 409, "body": {"error_summary": "path/insufficient_space/.."}}),
                    MailboxError::Full,
                ),
            ],
        });
        for (mut fault, expected) in cases {
            fault["match"] = listing.into();
            cloud.control(json!({"fault": fault})).await;
            assert_eq!(mailbox.list().await, Err(expected), "{provider:?}");
        }
    }
}

#[tokio::test]
async fn dropbox_write_contention_is_a_rate_limit() {
    let cloud = Cloud::start();
    let mailbox = cloud.mailbox(Provider::Dropbox).await;
    // `WriteError` for uploads and `DeleteError` for deletes.
    for (route, summary) in [
        ("files/upload", "path/too_many_write_operations/.."),
        ("files/delete_v2", "too_many_write_operations/."),
    ] {
        cloud
            .control(json!({"fault": {
                "match": route, "status": 409, "body": {"error_summary": summary}
            }}))
            .await;
        let result = match route {
            "files/upload" => mailbox.put("name", Vec::new()).await.map(drop),
            _ => mailbox.delete("id:1").await,
        };
        assert_eq!(result, Err(MailboxError::RateLimited(None)), "{route}");
    }
}

#[tokio::test]
async fn files_with_very_long_names_do_not_stop_the_listing() {
    let cloud = Cloud::start();
    for provider in BOTH {
        let mailbox = cloud.mailbox(provider).await;
        let names: Vec<String> = (0..600)
            .map(|n| format!("{n}{}", "x".repeat(8000)))
            .collect();
        cloud.control(json!({"add": names})).await;
        mailbox.put("ours", Vec::new()).await.unwrap();
        let listed = mailbox.list().await.unwrap();
        assert!(listed.iter().any(|f| f.name == "ours"), "{provider:?}");
    }
}

/// Acting on part of a listing would upload everything left out, every round.
#[tokio::test]
async fn a_listing_too_long_to_take_in_is_an_error_not_a_part_of_it() {
    let cloud = Cloud::start();
    let names: Vec<String> = (0..100_001).map(|n| n.to_string()).collect();
    cloud.control(json!({"add": names})).await;
    for provider in BOTH {
        let mailbox = cloud.mailbox(provider).await;
        assert!(
            matches!(mailbox.list().await, Err(MailboxError::Other(_))),
            "{provider:?}"
        );
    }
}

#[tokio::test]
async fn an_expired_access_token_is_refreshed_once_for_everybody() {
    let cloud = Cloud::start();
    for provider in BOTH {
        let mailbox = cloud.mailbox(provider).await;
        let token_path = match provider {
            Provider::Drive => "POST /token",
            Provider::Dropbox => "POST /oauth2/token",
        };
        mailbox.list().await.unwrap();
        let before = cloud.requests(token_path).await;
        cloud.control(json!({"expire_access": true})).await;
        let (a, b, c) = tokio::join!(mailbox.list(), mailbox.list(), mailbox.list());
        assert!(a.is_ok() && b.is_ok() && c.is_ok());
        assert_eq!(cloud.requests(token_path).await, before + 1);

        cloud.control(json!({"revoke": true})).await;
        for _ in 0..3 {
            assert_eq!(mailbox.list().await, Err(MailboxError::SignIn));
        }
        // Refused once, then never asked again.
        assert_eq!(cloud.requests(token_path).await, before + 2);
    }
}

#[derive(Clone, Default)]
struct Empty(Arc<Mutex<HashSet<FrameHash>>>);

impl Log for Empty {
    async fn have(&self) -> Vec<FrameHash> {
        Vec::new()
    }
    async fn missing(&self, _: Vec<FrameHash>) -> Vec<Vec<u8>> {
        Vec::new()
    }
    async fn all(&self) -> HashSet<FrameHash> {
        self.0.lock().unwrap().clone()
    }
    async fn get(&self, _: Vec<FrameHash>) -> Vec<Vec<u8>> {
        Vec::new()
    }
    async fn receive(&self, _: String, _: Vec<Vec<u8>>) -> Received {
        Received::default()
    }
}

#[tokio::test]
async fn a_refused_sign_in_stops_the_loop_and_is_reported_once() {
    let cloud = Cloud::start();
    // Expired, or revoked: both are `invalid_grant`.
    for token in ["expired", "revoked"] {
        let revoked = cloud.sign_in(Provider::Drive).await;
        cloud.control(json!({"revoke": true})).await;
        let token = if token == "expired" {
            Secret::new("never-issued".into())
        } else {
            revoked
        };
        let drive = Drive::new(cloud.app(Provider::Drive), token).unwrap();
        let own = Own {
            vault_tag: "0".repeat(16),
            device_tag: "1".repeat(16),
            net: Default::default(),
        };
        let before = cloud.requests("POST /token").await;
        let (peers, seen) = watch::channel(Peers {
            own: Some(own),
            ..Peers::default()
        });
        let handle = mailbox::spawn(Arc::new(drive), Empty::default(), seen, &[], |_| ());
        let mut status = handle.status();
        status.wait_for(|s| s.state == State::SignIn).await.unwrap();
        // The loop has ended: its side of the channel closes and nothing follows.
        handle.now();
        peers.send_modify(|p| p.grown += 1);
        status.mark_unchanged();
        assert!(status.changed().await.is_err());
        assert_eq!(cloud.requests("POST /token").await, before + 1);
    }
}

async fn send_raw(url: &str, request: &str) {
    let url = Url::parse(url).unwrap();
    let address = (url.host_str().unwrap(), url.port().unwrap());
    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
}

#[tokio::test]
async fn the_listener_takes_only_the_answer_with_our_state() {
    let cloud = Cloud::start();
    let pending = signin::begin(cloud.app(Provider::Drive)).await.unwrap();
    assert!(!pending.needs_code());
    let back = cloud.consent(&pending.url).await;
    let callback = back.split('?').next().unwrap().to_owned();
    let browser = async {
        let get = |url: String| async { cloud.client.get(url).send().await };
        for url in [
            format!("{callback}?code=stolen&state=wrong"),
            format!("{callback}?code=stolen"),
            back.replace("/callback", "/favicon.ico"),
        ] {
            assert_eq!(get(url).await.unwrap().status(), 400);
        }
        // Junk, and a connection that says nothing, do not block the answer.
        send_raw(&callback, "\r\n\r\n").await;
        let url = Url::parse(&callback).unwrap();
        let _idle = tokio::net::TcpStream::connect(("127.0.0.1", url.port().unwrap()))
            .await
            .unwrap();
        let page = get(back.clone()).await.unwrap();
        assert_eq!(page.status(), 200);
        assert!(page.text().await.unwrap().contains("Signed in"));
    };
    let (token, ()) = tokio::join!(pending.wait(), browser);
    assert!(format!("{:?}", token.as_ref().unwrap()) == "Secret(..)");
    // A second request finds nobody listening.
    assert!(cloud.client.get(back).send().await.is_err());
}

#[tokio::test]
async fn refusals_end_the_sign_in() {
    let cloud = Cloud::start();
    for setting in [
        json!({"deny": true}),
        json!({"deny": false, "scope": "openid"}),
    ] {
        cloud.control(json!({"set": setting})).await;
        let pending = signin::begin(cloud.app(Provider::Drive)).await.unwrap();
        let back = cloud.consent(&pending.url).await;
        let (token, _) = tokio::join!(pending.wait(), cloud.client.get(back).send());
        assert_eq!(token, Err(SignInError::Denied));
    }
}

#[tokio::test(start_paused = true)]
async fn the_listener_gives_up_after_five_minutes() {
    let app = App {
        provider: Provider::Drive,
        client_id: "test-client".into(),
        client_secret: None,
        endpoints: Endpoints {
            authorize: "http://127.0.0.1:1/auth".into(),
            token: "http://127.0.0.1:1/token".into(),
            api: String::new(),
            content: String::new(),
        },
        ports: vec![0],
    };
    let pending = signin::begin(app).await.unwrap();
    let start = tokio::time::Instant::now();
    assert_eq!(pending.wait().await, Err(SignInError::TimedOut));
    assert_eq!(start.elapsed().as_secs(), 300);
}

#[tokio::test]
async fn with_every_dropbox_port_busy_the_code_is_pasted() {
    let cloud = Cloud::start();
    let busy: Vec<TcpListener> = (0..3)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let mut app = cloud.app(Provider::Dropbox);
    app.ports = busy
        .iter()
        .map(|l| l.local_addr().unwrap().port())
        .collect();
    let pending = signin::begin(app.clone()).await.unwrap();
    assert!(pending.needs_code());
    assert!(!pending.url.contains("redirect_uri"));
    let shown = cloud.client.get(&pending.url).send().await.unwrap();
    let code = shown.text().await.unwrap();
    assert_eq!(pending.finish("wrong").await, Err(SignInError::Denied));
    let token = pending.finish(&format!(" {code}\n")).await.unwrap();
    Dropbox::new(app.clone(), token)
        .unwrap()
        .list()
        .await
        .unwrap();

    // With one of them free, the browser answers by itself.
    let free = busy[2].local_addr().unwrap().port();
    let _still_busy: Vec<_> = busy.into_iter().take(2).collect();
    let pending = signin::begin(app).await.unwrap();
    assert!(!pending.needs_code());
    assert!(pending.url.contains(&format!("%3A{free}%2Fcallback")));
}

/// Run by the test below in a process of its own, so that everything it writes
/// can be read back.
#[tokio::test]
#[ignore = "run by `tokens_and_names_never_reach_the_output`"]
async fn noisy_flow() {
    logger::init();
    let cloud = Cloud::start();
    for provider in BOTH {
        let token = cloud.sign_in(provider).await;
        println!("{token:?} {:?}", cloud.app(provider).endpoints);
        let mailbox = cloud.mailbox(provider).await;
        let id = mailbox
            .put("secret-file-name", b"secret-content".to_vec())
            .await;
        mailbox.get(&id.unwrap()).await.unwrap();
        cloud.control(json!({"expire_access": true})).await;
        mailbox.list().await.unwrap();
        cloud.control(json!({"revoke": true})).await;
        println!("{:?}", mailbox.list().await);
    }
}

#[test]
fn tokens_and_names_never_reach_the_output() {
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "noisy_flow", "--ignored", "--nocapture"])
        .env("VOULT_LOG_LEVEL", "debug")
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = [out.stdout, out.stderr].concat();
    let text = String::from_utf8_lossy(&text);
    assert!(text.contains("signed in") && text.contains("Secret(..)"));
    for secret in [
        "refresh-",
        "access-",
        "id_",
        "secret-file",
        "secret-content",
        "code=",
    ] {
        assert!(!text.contains(secret), "{secret} in:\n{text}");
    }
}

// -- the mailbox boxes of plan M6 that need no account

/// A computer's log, and what its mailbox loop remembers.
#[derive(Clone)]
struct Computer {
    index: u32,
    own: Own,
    frames: Arc<Mutex<BTreeMap<FrameHash, Vec<u8>>>>,
    knowledge: Knowledge,
}

fn signed(author: u32, vault: VaultId, parents: Vec<FrameHash>, depth: u64, body: u64) -> Frame {
    let signer = identity(author);
    let header = Header {
        version: 1,
        vault_id: vault,
        kind: FrameKind::Member,
        author: signer.id(),
        parents,
        depth,
        epoch: None,
        created_ms: body,
    };
    Frame::sign_member(header, &body.to_le_bytes(), &signer).unwrap()
}

impl Computer {
    fn pair() -> [Self; 2] {
        let genesis = signed(0, VaultId::ZERO, Vec::new(), 0, 0);
        let vault = VaultId::from(genesis.hash());
        [0, 1].map(|index| {
            let frames = [(genesis.hash(), genesis.bytes().to_vec())];
            Self {
                index,
                own: Own {
                    vault_tag: vault_tag(&vault),
                    device_tag: device_tag(&vault, &identity(index).id()),
                    net: Default::default(),
                },
                frames: Arc::new(Mutex::new(BTreeMap::from(frames))),
                knowledge: Knowledge::default(),
            }
        })
    }

    fn hashes(&self) -> HashSet<FrameHash> {
        self.frames.lock().unwrap().keys().copied().collect()
    }

    /// A local change, which needs no mailbox.
    fn edit(&mut self) {
        let mut frames = self.frames.lock().unwrap();
        let body = frames.len() as u64 * 2 + u64::from(self.index);
        let parsed: Vec<Frame> = frames
            .values()
            .map(|b| Frame::parse(b.clone()).unwrap())
            .collect();
        let last = parsed.iter().max_by_key(|f| f.header().depth).unwrap();
        let genesis = parsed.iter().find(|f| f.header().depth == 0).unwrap();
        let new = signed(
            self.index,
            VaultId::from(genesis.hash()),
            vec![last.hash()],
            last.header().depth + 1,
            body,
        );
        frames.insert(new.hash(), new.bytes().to_vec());
    }

    async fn sync(&mut self, mailbox: &AnyMailbox) -> Result<mailbox::Outcome, MailboxError> {
        let log = self.clone();
        mailbox::round(mailbox, &log, &self.own, &mut self.knowledge).await
    }
}

impl Log for Computer {
    async fn have(&self) -> Vec<FrameHash> {
        Vec::new()
    }
    async fn missing(&self, _: Vec<FrameHash>) -> Vec<Vec<u8>> {
        Vec::new()
    }
    async fn all(&self) -> HashSet<FrameHash> {
        self.hashes()
    }
    async fn get(&self, hashes: Vec<FrameHash>) -> Vec<Vec<u8>> {
        let frames = self.frames.lock().unwrap();
        hashes
            .iter()
            .filter_map(|h| frames.get(h).cloned())
            .collect()
    }
    async fn receive(&self, _: String, raw: Vec<Vec<u8>>) -> Received {
        let mut frames = self.frames.lock().unwrap();
        let mut added = 0;
        for bytes in raw {
            let frame = Frame::parse(bytes).unwrap();
            added += usize::from(
                frames
                    .insert(frame.hash(), frame.bytes().to_vec())
                    .is_none(),
            );
        }
        Received {
            added,
            ..Received::default()
        }
    }
}

/// What a computer that only reads finds in the mailbox.
async fn stored(mailbox: &AnyMailbox) -> HashSet<FrameHash> {
    let mut found = HashSet::new();
    for file in mailbox.list().await.unwrap() {
        let bytes = mailbox.get(&file.id).await.unwrap();
        for frame in pack::decode(&bytes).unwrap() {
            found.insert(Frame::parse(frame).unwrap().hash());
        }
    }
    found
}

#[tokio::test]
async fn two_computers_never_on_together_converge() {
    for provider in BOTH {
        let cloud = Cloud::start();
        let [mut a, mut b] = Computer::pair();
        // Each signs in itself, and only one is ever running.
        let first = cloud.mailbox(provider).await;
        a.edit();
        a.sync(&first).await.unwrap();
        drop(first);
        let second = cloud.mailbox(provider).await;
        b.edit();
        b.sync(&second).await.unwrap();
        drop(second);
        let first = cloud.mailbox(provider).await;
        a.sync(&first).await.unwrap();
        assert_eq!(a.hashes().len(), 3);
        assert_eq!(a.hashes(), b.hashes());
    }
}

#[tokio::test]
async fn deleting_every_file_heals_by_itself() {
    for provider in BOTH {
        let cloud = Cloud::start();
        let [mut a, mut b] = Computer::pair();
        let other = cloud.mailbox(provider).await;
        a.edit();
        a.sync(&other).await.unwrap();
        b.edit();
        b.sync(&other).await.unwrap();

        let (_peers, seen) = watch::channel(Peers {
            own: Some(b.own.clone()),
            ..Peers::default()
        });
        let mailbox = Arc::new(cloud.mailbox(provider).await);
        let handle = mailbox::spawn(mailbox, b.clone(), seen, &[], |_| ());
        let mut status = handle.status();
        status.wait_for(|s| s.state == State::Synced).await.unwrap();
        for file in other.list().await.unwrap() {
            other.delete(&file.id).await.unwrap();
        }
        // B also holds frames of A, which go up one round later.
        handle.now();
        tokio::time::timeout(Duration::from_secs(30), async {
            while stored(&other).await != b.hashes() {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("healed");
    }
}

#[tokio::test]
async fn a_failed_request_in_any_step_of_upload_and_merge_loses_nothing() {
    for provider in BOTH {
        let steps = match provider {
            Provider::Drive => [
                "GET /drive/v3/files",
                "GET /drive/v3/files/",
                "POST /upload",
                "DELETE /drive",
            ],
            Provider::Dropbox => [
                "files/list_folder",
                "files/download",
                "files/upload",
                "files/delete_v2",
            ],
        };
        for step in steps {
            let cloud = Cloud::start();
            let mailbox = cloud.mailbox(provider).await;
            let [mut a, mut b] = Computer::pair();
            // Only a merge deletes: over fifty packs of its own set one off.
            // Every call of a merge is interrupted in turn against a mailbox
            // in memory (`mailbox::tests`).
            let merges = step.to_lowercase().contains("delete");
            for _ in 0..if merges { 51 } else { 2 } {
                a.edit();
                a.sync(&mailbox).await.unwrap();
            }
            b.edit();
            b.sync(&mailbox).await.unwrap();
            a.edit();
            let fault = json!({"match": step, "status": 500});
            cloud.control(json!({ "fault": fault })).await;
            let before = cloud.requests(step).await;
            // Fails for all but a download, which is left for later.
            let out = a.sync(&mailbox).await;
            assert!(cloud.requests(step).await > before, "{step} not reached");
            assert!(out.is_err() || out.is_ok_and(|o| o.unread == 1), "{step}");
            let mut kept = stored(&mailbox).await;
            kept.extend(a.hashes());
            assert!(kept.is_superset(&b.hashes()), "{step}");

            a.sync(&mailbox).await.unwrap();
            a.sync(&mailbox).await.unwrap();
            assert_eq!(stored(&mailbox).await, a.hashes(), "{step}");
            if merges {
                assert!(mailbox.list().await.unwrap().len() < 50, "merged");
            }
        }
    }
}

#[tokio::test]
async fn an_expired_sign_in_costs_nothing_made_meanwhile() {
    for provider in BOTH {
        let cloud = Cloud::start();
        let [mut a, mut b] = Computer::pair();
        let mailbox = cloud.mailbox(provider).await;
        a.sync(&mailbox).await.unwrap();
        cloud.control(json!({"revoke": true})).await;
        a.edit();
        assert_eq!(a.sync(&mailbox).await, Err(MailboxError::SignIn));
        a.edit();
        // Signed in again, with what was known before.
        let mailbox = cloud.mailbox(provider).await;
        a.sync(&mailbox).await.unwrap();
        b.sync(&mailbox).await.unwrap();
        assert_eq!(b.hashes().len(), 3);
        assert_eq!(a.hashes(), b.hashes());
    }
}
