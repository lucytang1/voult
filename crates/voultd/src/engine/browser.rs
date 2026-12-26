//! The browser role (DESIGN section 7). Matching, approval and the lock are
//! checked here on every request: the extension is not trusted to have done it.

use std::collections::BTreeSet;

use logger::{Logger, Metadata, VoultContext, VoultLogger};
use sha2::{Digest, Sha256};
use tokio::time::Instant;
use voult_core::fold::{Item, State as Folded};
use voult_core::items::{
    DEFAULT_FOLDER_NAME, FAVICON, FOLDER, PASSWORD, SSO, SsoProvider, SsoSignIn, TITLE, TYPE, URLS,
    USERNAME, find_for_account, normalize_account, normalize_name, sanitize_favicon, sso_accounts,
    upsert_sso,
};
use voult_core::matching::{Rank, canonical_origin, rank};
use voult_core::ops::{Op, Secret, Value};
use voult_core::{FolderId, ItemId};
use voult_proto::app::BrowserPrompt;
use voult_proto::browser::{Login, PAGE, Reply, Request, SaveOffer, State};
use voult_proto::{Code, Error, Event, Text};
use voult_store::ApprovedBrowser;

use super::items::{MAX_LINE, MAX_PASSWORD, MAX_URLS, folders, is_login, new_item};
use super::{
    BrowserReply, ConnId, Effect, Engine, LockReason, Window, fail, invalid, no_vault, not_found,
    now_ms, removed, storage,
};

const LOG: VoultLogger = Logger::create(VoultContext::Browser);

const MIN_SECRET: usize = 32;
const MAX_SECRET: usize = 1_024;
const REFUSALS: usize = 3;
const REFUSAL_WINDOW: std::time::Duration = std::time::Duration::from_secs(600);
/// Accounts offered for "Continue with X": a picker, not a roster.
const ACCOUNT_CHOICES: usize = 8;

/// A connection that said `Connect`.
pub(super) struct Client {
    hash: [u8; 32],
}

/// "Allow Chrome to use Voult?", waiting for an answer.
pub(super) struct Prompt {
    id: String,
    hash: [u8; 32],
    name: String,
    program: Option<String>,
    pub conns: BTreeSet<ConnId>,
    pub expires: Instant,
}

impl Prompt {
    pub(super) fn shown(&self) -> BrowserPrompt {
        BrowserPrompt {
            browser: self.id.clone(),
            name: self.name.clone(),
            program: self.program.clone(),
        }
    }
}

fn needs_approval() -> Error {
    fail(Code::NeedsApproval, "Approve this browser in Voult.")
}

/// A page's origin, as the browser named it.
fn page(origin: &str) -> Result<String, Error> {
    origin
        .contains("://")
        .then(|| canonical_origin(origin))
        .flatten()
        .ok_or_else(|| invalid("Voult cannot use this page's address."))
}

/// What the vault setting for an origin that is never asked about starts with.
const NEVER: &str = "never/";

fn never_key(origin: &str) -> String {
    format!("{NEVER}{origin}")
}

fn is_never(state: &Folded, origin: &str) -> bool {
    matches!(state.settings.get(&never_key(origin)), Some(Value::Text(_)))
}

fn login(state: &Folded, id: ItemId, item: &Item, rank: Option<Rank>, address: &str) -> Login {
    let text = |field| Some(item.text(field).to_owned()).filter(|t| !t.is_empty());
    Login {
        item: id,
        title: item.text(TITLE).to_owned(),
        username: item.text(USERNAME).to_owned(),
        rank,
        address: address.to_owned(),
        has_password: item.has_password(),
        sso: item.sso().to_vec(),
        favicon: text(FAVICON),
        folder: state.folder_of(item).map(|f| f.to_string()),
    }
}

/// The saved address to show for a match of this rank.
fn address<'a>(item: &'a Item, origin: &str, wanted: Rank) -> &'a str {
    let urls = item.urls();
    let matched = urls
        .iter()
        .find(|u| rank(std::slice::from_ref(*u), origin) == Some(wanted));
    matched.map_or("", String::as_str)
}

/// Where a new login goes: the folder asked for, `""` for none, else
/// "Personal", else the first, else none.
fn destination(state: &Folded, asked: Option<&str>) -> Option<FolderId> {
    if asked == Some("") {
        return None;
    }
    asked
        .and_then(FolderId::from_hex)
        .filter(|f| state.folders.contains_key(f))
        .or_else(|| default_folder(state))
}

fn default_folder(state: &Folded) -> Option<FolderId> {
    let rows = folders(state);
    let personal = rows.iter().find(|f| f.name == DEFAULT_FOLDER_NAME);
    personal.or_else(|| rows.first()).map(|f| f.id)
}

fn icon(hint: Option<&str>, origin: &str) -> String {
    hint.and_then(sanitize_favicon)
        .unwrap_or_else(|| format!("{origin}/favicon.ico"))
}

fn site_label(origin: &str) -> &str {
    let host = origin.split_once("://").map_or(origin, |(_, host)| host);
    host.strip_prefix("www.").unwrap_or(host)
}

fn check_login_lengths(username: &str, password: &str) -> Result<(), Error> {
    if username.chars().nth(MAX_LINE).is_some() || password.chars().nth(MAX_PASSWORD).is_some() {
        return Err(invalid("That login is too long to save."));
    }
    Ok(())
}

/// The fields every login saved from a page has.
fn captured(
    state: &Folded,
    origin: &str,
    title: Option<&str>,
    folder: Option<&str>,
    favicon: Option<&str>,
) -> [(&'static str, Value); 5] {
    let title = title
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| site_label(origin));
    let title: String = title.chars().take(MAX_LINE).collect();
    let folder = destination(state, folder);
    [
        (TYPE, Value::Text("login".to_owned())),
        (TITLE, Value::Text(title)),
        (URLS, Value::UrlList(vec![origin.to_owned()])),
        (
            FOLDER,
            folder.map_or(Value::Empty, |f| Value::Text(f.to_string())),
        ),
        (FAVICON, Value::Text(icon(favicon, origin))),
    ]
}

impl Engine {
    pub(super) fn browser(&mut self, conn: ConnId, request: Request, reply: BrowserReply) {
        if matches!(request, Request::RequestUnlock) {
            match self.approved(conn).and_then(|()| self.disk()) {
                Err(error) => {
                    let _ = reply.send(Err(error));
                }
                Ok(disk) => match disk.phase {
                    super::Phase::Unlocked(_) => {
                        let _ = reply.send(Ok(Reply::Done));
                    }
                    super::Phase::Removed(_) => {
                        let _ = reply.send(Err(removed()));
                    }
                    super::Phase::Locked(_) => {
                        self.unlocking.push((conn, reply));
                        self.effect(Effect::OpenWindow(Window::Unlock));
                    }
                },
            }
            return;
        }
        let _ = reply.send(self.browser_request(conn, request));
    }

    fn browser_request(&mut self, conn: ConnId, request: Request) -> Result<Reply, Error> {
        use Request as R;
        match request {
            R::Connect { secret, browser } => return self.connect(conn, &secret, &browser),
            R::State => return Ok(self.browser_state(conn)),
            // The popup's button when there is no vault yet, or none any more.
            // It shows a window and tells the browser nothing.
            R::OpenApp => {
                self.effect(Effect::OpenWindow(Window::Main));
                return Ok(Reply::Done);
            }
            _ => self.approved(conn)?,
        }
        match request {
            // Handled above.
            R::Connect { .. } | R::State | R::RequestUnlock | R::OpenApp => {}
            R::Lock => self.lock(LockReason::Manual),
            R::LoginsFor { origin } => return self.logins_for(&origin),
            R::Fill { item, origin } => return self.fill(item, &origin),
            R::LinkOrigin { item, origin } => self.link_origin(item, &origin)?,
            R::Search { text, page } => return self.search(&text, page),
            R::Reveal { item, field } => {
                if ![PASSWORD, USERNAME, "notes"].contains(&field.as_str()) {
                    return Err(invalid("That field cannot be shown."));
                }
                self.live_login(item)?;
                return Ok(Reply::Secret(self.reveal(item, &field, 0)?));
            }
            R::CheckLogin {
                origin,
                username,
                password,
            } => return self.check_login(&origin, &username, password.expose()),
            R::Save {
                origin,
                username,
                password,
                title,
                folder,
                favicon,
            } => {
                let origin = page(&origin)?;
                let password = password.expose();
                check_login_lengths(&username, password)?;
                if password.is_empty() {
                    return Err(invalid("There is no password to save."));
                }
                let state = self.state()?;
                // A repeated save is the same login, not a second one.
                let same = find_for_account(state.items.iter(), &origin, &username)
                    .filter(|id| state.items[id].text(PASSWORD) == password);
                if let Some(id) = same {
                    return Ok(Reply::Id(id));
                }
                let title = title.as_deref();
                let mut fields =
                    captured(state, &origin, title, folder.as_deref(), favicon.as_deref()).to_vec();
                fields.push((USERNAME, Value::Text(username).or_empty()));
                fields.push((PASSWORD, Value::Secret(Secret::new(password))));
                let (id, ops) = new_item(fields);
                self.apply(ops)?;
                return Ok(Reply::Id(id));
            }
            R::Update {
                item,
                origin,
                password,
            } => return self.update(item, &origin, password.expose()),
            R::CheckSso { origin, provider } => return self.check_sso(&origin, provider),
            R::SaveSso {
                origin,
                provider,
                account,
                folder,
                favicon,
            } => {
                return self.save_sso(
                    &origin,
                    provider,
                    &account,
                    folder.as_deref(),
                    favicon.as_deref(),
                );
            }
            R::Never { origin } => {
                let origin = page(&origin)?;
                self.set_value(never_key(&origin), "1".to_owned())?;
            }
            R::Folders => {
                let state = self.state()?;
                return Ok(Reply::Folders {
                    folders: folders(state),
                    default: default_folder(state).map(|f| f.to_string()),
                });
            }
            R::Generate { options } => {
                self.open()?;
                let password = voult_core::generator::generate(options);
                return Ok(Reply::Secret(Text::new(password.expose())));
            }
            R::Copied { text } => self.copied(text.expose())?,
        }
        Ok(Reply::Done)
    }

    /// The origins of "Never for this site", sorted.
    pub(super) fn never_sites(&mut self) -> Result<Vec<String>, Error> {
        let state = self.state()?;
        Ok(state
            .settings
            .keys()
            .filter_map(|key| key.strip_prefix(NEVER))
            .filter(|origin| is_never(state, origin))
            .map(str::to_owned)
            .collect())
    }

    pub(super) fn forget_never(&mut self, origin: &str) -> Result<(), Error> {
        if !is_never(self.state()?, origin) {
            return Ok(());
        }
        self.apply(vec![Op::VaultSet {
            key: never_key(origin),
            value: Value::Empty,
        }])
    }

    fn is_approved(&self, hash: &[u8; 32]) -> Result<bool, Error> {
        let Some(disk) = &self.disk else {
            return Ok(false);
        };
        let known = disk.store.browsers().map_err(|e| storage(&e))?;
        // The stored value is a hash of the secret, so timing tells nothing.
        Ok(known.iter().any(|b| b.secret_hash == *hash))
    }

    /// Asked for every request, so removing a browser takes effect at once.
    fn approved(&mut self, conn: ConnId) -> Result<(), Error> {
        if self.disk.is_none() {
            return Err(no_vault());
        }
        match self.browsers.get(&conn) {
            Some(client) if self.is_approved(&client.hash)? => Ok(()),
            _ => Err(needs_approval()),
        }
    }

    fn state_reply(&self, state: State) -> Reply {
        Reply::State {
            state,
            clear_clipboard_seconds: self.settings().clear_clipboard_seconds,
        }
    }

    fn browser_state(&mut self, conn: ConnId) -> Reply {
        let state = match self.approved(conn) {
            Err(e) if e.code == Code::NoVault => State::NoVault,
            // Nothing there to approve: every browser is told.
            _ if self.is_removed() => State::Removed,
            Err(_) => State::NeedsApproval,
            Ok(()) if self.is_unlocked() => State::Unlocked,
            Ok(()) => State::Locked,
        };
        self.state_reply(state)
    }

    fn connect(&mut self, conn: ConnId, secret: &Text, browser: &str) -> Result<Reply, Error> {
        if !(MIN_SECRET..=MAX_SECRET).contains(&secret.expose().len()) {
            return Err(invalid("That browser secret is not usable."));
        }
        let mut hasher = Sha256::new();
        hasher.update(b"voult/1/browser");
        hasher.update(secret.expose().as_bytes());
        let hash: [u8; 32] = hasher.finalize().into();
        self.browsers.insert(conn, Client { hash });
        if self.disk.is_none() || self.is_removed() || self.is_approved(&hash)? {
            return Ok(self.browser_state(conn));
        }
        match &mut self.prompt {
            Some(prompt) if prompt.hash == hash => {
                prompt.conns.insert(conn);
            }
            // One question at a time.
            Some(_) => {}
            None => {
                self.refusals.retain(|at| at.elapsed() < REFUSAL_WINDOW);
                if self.refusals.len() < REFUSALS {
                    let prompt = Prompt {
                        id: hex::encode(&hash[..8]),
                        hash,
                        name: normalize_name(browser).unwrap_or_else(|| "A browser".to_owned()),
                        program: self.programs.get(&conn).cloned(),
                        conns: BTreeSet::from([conn]),
                        expires: Instant::now() + self.prompt_ttl,
                    };
                    let shown = prompt.shown();
                    self.prompt = Some(prompt);
                    LOG.log("a new browser asks for access", Metadata::new());
                    self.emit(Event::BrowserRequest(shown));
                    self.effect(Effect::OpenWindow(Window::Prompt));
                }
            }
        }
        Err(needs_approval())
    }

    /// The prompt ends for any reason: answered, expired, closed or locked.
    #[inline(never)]
    pub(super) fn end_prompt(&mut self) {
        if self.prompt.take().is_some() {
            self.emit(Event::BrowserRequestGone);
        }
    }

    pub(super) fn answer_browser(&mut self, browser: &str, allow: bool) -> Result<(), Error> {
        let expired = || fail(Code::NotFound, "That request has expired.");
        // Saying no changes nothing, so it needs no unlocked vault.
        if allow {
            self.open()?;
        }
        let prompt = self.prompt.as_ref().filter(|p| p.id == browser);
        let prompt = prompt.ok_or_else(expired)?;
        if allow {
            let approved = ApprovedBrowser {
                id: prompt.id.clone(),
                secret_hash: prompt.hash,
                name: prompt.name.clone(),
                approved_ms: now_ms(),
            };
            let (store, _) = self.open()?;
            store.approve_browser(&approved).map_err(|e| storage(&e))?;
            LOG.log("browser approved", Metadata::new());
            self.emit(Event::BrowserApproved);
        } else {
            self.refusals.push(Instant::now());
            LOG.log("browser refused", Metadata::new());
        }
        self.end_prompt();
        Ok(())
    }

    pub(super) fn browser_list(&mut self) -> Result<Vec<voult_proto::app::Browser>, Error> {
        let (store, _) = self.open()?;
        let browsers = store.browsers().map_err(|e| storage(&e))?;
        Ok(browsers
            .into_iter()
            .map(|b| voult_proto::app::Browser {
                id: b.id,
                name: b.name,
                approved_ms: b.approved_ms,
            })
            .collect())
    }

    fn logins_for(&mut self, origin: &str) -> Result<Reply, Error> {
        let state = self.state()?;
        let mut logins: Vec<Login> = state
            .items
            .iter()
            .filter(|(_, item)| is_login(item))
            .filter_map(|(id, item)| {
                let found = rank(item.urls(), origin)?;
                let address = address(item, origin, found);
                Some(login(state, *id, item, Some(found), address))
            })
            .collect();
        logins.sort_by_cached_key(|l| (l.rank, l.title.to_lowercase(), l.item));
        logins.truncate(PAGE);
        Ok(Reply::Logins(logins))
    }

    fn fill(&mut self, id: ItemId, origin: &str) -> Result<Reply, Error> {
        let item = self.live_login(id)?;
        match rank(item.urls(), origin) {
            Some(Rank::Exact) => {}
            Some(Rank::Related) => return Err(invalid("Confirm this site first.")),
            None => return Err(not_found()),
        }
        if !item.has_password() && !item.sso().is_empty() {
            return Err(invalid("This login has no password to fill."));
        }
        Ok(Reply::Credentials {
            username: item.text(USERNAME).to_owned(),
            password: Text::new(item.text(PASSWORD)),
        })
    }

    /// The user's "Use here?": only for a site related to one already saved.
    fn link_origin(&mut self, id: ItemId, origin: &str) -> Result<(), Error> {
        let item = self.live_login(id)?;
        match rank(item.urls(), origin) {
            Some(Rank::Exact) => return Ok(()),
            Some(Rank::Related) => {}
            None => return Err(not_found()),
        }
        let mut urls = item.urls().to_vec();
        if urls.len() >= MAX_URLS {
            return Err(invalid("An item can have at most 50 addresses."));
        }
        urls.push(page(origin)?);
        self.apply(vec![Op::Set {
            item: id,
            field: URLS.to_owned(),
            value: Value::UrlList(urls),
        }])
    }

    fn search(&mut self, text: &str, page: u32) -> Result<Reply, Error> {
        let state = self.state()?;
        let needle = text.trim().to_lowercase();
        let has = |text: &str| text.to_lowercase().contains(&needle);
        // Whether it was found only by a sign-in method: those come last.
        let found_by = |item: &Item| -> Option<bool> {
            if [item.text(TITLE), item.text(USERNAME)].into_iter().any(has)
                || item.urls().iter().any(|url| has(url))
            {
                return Some(false);
            }
            let methods = item.sso();
            (methods.iter())
                .any(|m| has(m.provider.label()) || has(&m.account))
                .then_some(true)
        };
        let mut found: Vec<(bool, String, ItemId, &Item)> = state
            .items
            .iter()
            .filter(|(_, item)| is_login(item))
            .filter_map(|(id, item)| {
                let title = item.text(TITLE).to_lowercase();
                Some((found_by(item)?, title, *id, item))
            })
            .collect();
        found.sort_by(|a, b| (a.0, &a.1, a.2).cmp(&(b.0, &b.1, b.2)));
        let skip = usize::try_from(page).map_or(usize::MAX, |p| p.saturating_mul(PAGE));
        let more = found.len() > skip.saturating_add(PAGE);
        let items = found
            .into_iter()
            .skip(skip)
            .take(PAGE)
            .map(|(_, _, id, item)| {
                let shown = item.urls().first().map_or("", String::as_str);
                login(state, id, item, None, shown)
            })
            .collect();
        Ok(Reply::Search { items, more })
    }

    fn check_login(
        &mut self,
        origin: &str,
        username: &str,
        password: &str,
    ) -> Result<Reply, Error> {
        let state = self.state()?;
        let nothing = Ok(Reply::SaveOffer(SaveOffer::Nothing));
        let Ok(origin) = page(origin) else {
            return nothing;
        };
        if username.is_empty() || password.is_empty() || is_never(state, &origin) {
            return nothing;
        }
        let account = normalize_account(username);
        let same: Vec<(&ItemId, &Item)> = state
            .items
            .iter()
            .filter(|(_, item)| {
                is_login(item)
                    && normalize_account(item.text(USERNAME)) == account
                    && rank(item.urls(), &origin) == Some(Rank::Exact)
            })
            .collect();
        let offer = if same.iter().any(|(_, i)| i.text(PASSWORD) == password) {
            SaveOffer::Nothing
        } else if let Some((id, item)) = same.first() {
            SaveOffer::Update {
                item: **id,
                title: item.text(TITLE).to_owned(),
            }
        } else {
            SaveOffer::Save
        };
        Ok(Reply::SaveOffer(offer))
    }

    fn update(&mut self, id: ItemId, origin: &str, password: &str) -> Result<Reply, Error> {
        check_login_lengths("", password)?;
        let item = self.live_login(id)?;
        if rank(item.urls(), origin) != Some(Rank::Exact) {
            return Err(not_found());
        }
        if password.is_empty() {
            return Err(invalid("There is no password to save."));
        }
        if item.text(PASSWORD) != password {
            self.apply(vec![Op::Set {
                item: id,
                field: PASSWORD.to_owned(),
                value: Value::Secret(Secret::new(password)),
            }])?;
        }
        Ok(Reply::Id(id))
    }

    fn check_sso(&mut self, origin: &str, provider: SsoProvider) -> Result<Reply, Error> {
        let state = self.state()?;
        let nothing = Ok(Reply::SsoOffer {
            offer: false,
            accounts: Vec::new(),
        });
        let Ok(origin) = page(origin) else {
            return nothing;
        };
        // One method per provider and site is offered; more are added by hand.
        let known = state.items.values().any(|item| {
            !item.trashed
                && rank(item.urls(), &origin) == Some(Rank::Exact)
                && item.sso().iter().any(|s| s.provider == provider)
        });
        if known || is_never(state, &origin) {
            return nothing;
        }
        let mut accounts = sso_accounts(state.items.values(), provider);
        accounts.truncate(ACCOUNT_CHOICES);
        Ok(Reply::SsoOffer {
            offer: true,
            accounts,
        })
    }

    fn save_sso(
        &mut self,
        origin: &str,
        provider: SsoProvider,
        account: &str,
        folder: Option<&str>,
        favicon: Option<&str>,
    ) -> Result<Reply, Error> {
        let origin = page(origin)?;
        let account = account.trim();
        if account
            .chars()
            .nth(voult_core::items::MAX_ACCOUNT)
            .is_some()
        {
            return Err(invalid("That account name is too long."));
        }
        let state = self.state()?;
        let has = |item: &Item| {
            item.sso().iter().any(|s| {
                s.provider == provider
                    && normalize_account(&s.account) == normalize_account(account)
            })
        };
        let saved = state.items.iter().find(|(_, item)| {
            is_login(item) && rank(item.urls(), &origin) == Some(Rank::Exact) && has(item)
        });
        if let Some((id, _)) = saved {
            return Ok(Reply::Id(*id));
        }
        let method = SsoSignIn {
            provider,
            account: account.to_owned(),
        };
        // Only a named account can join an existing login: one item, one account.
        let (id, ops) = match find_for_account(state.items.iter(), &origin, account) {
            Some(id) => {
                let sso = upsert_sso(state.items[&id].sso(), method);
                let set = Op::Set {
                    item: id,
                    field: SSO.to_owned(),
                    value: Value::SsoList(sso),
                };
                (id, vec![set])
            }
            None => {
                let mut fields = captured(state, &origin, None, folder, favicon).to_vec();
                fields.push((USERNAME, Value::Text(account.to_owned()).or_empty()));
                fields.push((SSO, Value::SsoList(vec![method])));
                new_item(fields)
            }
        };
        self.apply(ops)?;
        Ok(Reply::Id(id))
    }
}

trait OrEmpty {
    fn or_empty(self) -> Value;
}

impl OrEmpty for Value {
    /// An empty text is a cleared field, not a value.
    fn or_empty(self) -> Value {
        match self {
            Value::Text(t) if t.is_empty() => Value::Empty,
            other => other,
        }
    }
}
