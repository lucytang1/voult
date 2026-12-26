//! Sign-in in the system browser: authorisation code with PKCE, answered on
//! `127.0.0.1` (DESIGN section 6).

use std::net::Ipv4Addr;
use std::time::Duration;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as BASE64};
use futures_util::{StreamExt, stream::FuturesUnordered};
use logger::{Logger, VoultContext, VoultLogger};
use reqwest::{Client, Url, redirect};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{Instant, timeout, timeout_at};
use zeroize::Zeroizing;

const LOG: VoultLogger = Logger::create(VoultContext::Mailbox);

/// How long the listener waits for the browser.
const LISTEN: Duration = Duration::from_secs(300);
const DROPBOX_PORTS: [u16; 3] = [53117, 53118, 53119];
const DRIVE_SCOPE: &str = "https://www.googleapis.com/auth/drive.appdata";
const PATH: &str = "/callback";
const MAX_REQUEST: usize = 8 * 1024;
const MAX_CONNECTIONS: usize = 8;
const READ_TIME: Duration = Duration::from_secs(10);

/// A token. Wiped on drop, never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    /// For sealing to disk and for the wire.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(..)")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Provider {
    Drive,
    Dropbox,
}

/// Where a provider lives. Tests point these at a local fake.
#[derive(Clone, Debug)]
pub struct Endpoints {
    pub authorize: String,
    pub token: String,
    /// Metadata calls.
    pub api: String,
    /// Uploads, and Dropbox downloads.
    pub content: String,
}

impl Endpoints {
    fn of(provider: Provider) -> Self {
        let [authorize, token, api, content] = match provider {
            Provider::Drive => [
                "https://accounts.google.com/o/oauth2/v2/auth",
                "https://oauth2.googleapis.com/token",
                "https://www.googleapis.com",
                "https://www.googleapis.com",
            ],
            Provider::Dropbox => [
                "https://www.dropbox.com/oauth2/authorize",
                "https://api.dropboxapi.com/oauth2/token",
                "https://api.dropboxapi.com",
                "https://content.dropboxapi.com",
            ],
        }
        .map(str::to_owned);
        Self {
            authorize,
            token,
            api,
            content,
        }
    }
}

/// This program as registered with a provider.
#[derive(Clone, Debug)]
pub struct App {
    pub provider: Provider,
    pub client_id: String,
    /// Google wants one for desktop apps and says it is not a secret.
    pub client_secret: Option<String>,
    pub endpoints: Endpoints,
    /// Ports for the redirect, tried in order. Zero is any free port.
    pub ports: Vec<u16>,
}

/// A build-time value, which debug builds may override when run.
fn setting(built: Option<&str>, name: &str) -> Option<String> {
    #[cfg(debug_assertions)]
    if let Ok(value) = std::env::var(name) {
        return Some(value).filter(|v| !v.is_empty());
    }
    let _ = name;
    built.filter(|v| !v.is_empty()).map(str::to_owned)
}

#[derive(Deserialize)]
struct TokenReply {
    access_token: String,
    expires_in: Option<u64>,
    refresh_token: Option<String>,
    /// Google says what was granted; the user may untick it.
    scope: Option<String>,
}

pub(crate) enum TokenError {
    /// The grant itself is no good: expired, revoked or wrong.
    Refused,
    Offline,
    Status(u16, Option<Duration>),
}

impl App {
    /// `None` if this build has no client id, and the provider is not offered.
    pub fn configured(provider: Provider) -> Option<Self> {
        let (client_id, client_secret, ports) = match provider {
            Provider::Drive => (
                setting(
                    option_env!("VOULT_GOOGLE_CLIENT_ID"),
                    "VOULT_GOOGLE_CLIENT_ID",
                )?,
                Some(setting(
                    option_env!("VOULT_GOOGLE_CLIENT_SECRET"),
                    "VOULT_GOOGLE_CLIENT_SECRET",
                )?),
                vec![0],
            ),
            Provider::Dropbox => (
                setting(
                    option_env!("VOULT_DROPBOX_APP_KEY"),
                    "VOULT_DROPBOX_APP_KEY",
                )?,
                None,
                DROPBOX_PORTS.to_vec(),
            ),
        };
        Some(Self {
            provider,
            client_id,
            client_secret,
            endpoints: Endpoints::of(provider),
            ports,
        })
    }

    /// Redirects are not followed: none are expected, and a token must not
    /// wander. Plain HTTP only when the endpoints themselves are.
    pub(crate) fn client(&self) -> Result<Client, SignInError> {
        Client::builder()
            .redirect(redirect::Policy::none())
            .connect_timeout(Duration::from_secs(20))
            .read_timeout(Duration::from_secs(60))
            .timeout(Duration::from_secs(600))
            .https_only(self.endpoints.token.starts_with("https:"))
            .build()
            .map_err(|_| SignInError::Failed("no HTTP client"))
    }

    async fn grant(
        &self,
        client: &Client,
        mut form: Vec<(&str, &str)>,
    ) -> Result<TokenReply, TokenError> {
        form.push(("client_id", &self.client_id));
        if let Some(secret) = &self.client_secret {
            form.push(("client_secret", secret));
        }
        let mut response = client
            .post(&self.endpoints.token)
            .form(&form)
            .send()
            .await
            .map_err(|_| TokenError::Offline)?;
        let status = response.status().as_u16();
        let wait = response
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()?.parse().ok())
            .map(Duration::from_secs);
        let mut body = Zeroizing::new(Vec::new());
        while let Some(chunk) = response.chunk().await.map_err(|_| TokenError::Offline)? {
            if body.len() + chunk.len() > 64 * 1024 {
                return Err(TokenError::Status(status, None));
            }
            body.extend_from_slice(&chunk);
        }
        if status == 200 {
            return serde_json::from_slice(&body).map_err(|_| TokenError::Status(status, None));
        }
        // Only `invalid_grant` says that signing in again would help.
        let error = serde_json::from_slice::<serde_json::Value>(&body).unwrap_or_default();
        match error["error"].as_str() {
            Some("invalid_grant") => Err(TokenError::Refused),
            _ => Err(TokenError::Status(status, wait)),
        }
    }

    /// A new access token and how long to use it.
    pub(crate) async fn refresh(
        &self,
        client: &Client,
        refresh: &Secret,
    ) -> Result<(Secret, Duration), TokenError> {
        let reply = self
            .grant(
                client,
                vec![
                    ("grant_type", "refresh_token"),
                    ("refresh_token", refresh.expose()),
                ],
            )
            .await?;
        // A minute early, so it does not run out on the way.
        let lasts = reply.expires_in.unwrap_or(3600).clamp(60, 86_400) - 60;
        Ok((Secret::new(reply.access_token), Duration::from_secs(lasts)))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SignInError {
    #[error("sign-in was not allowed")]
    Denied,
    #[error("sign-in timed out")]
    TimedOut,
    #[error("offline")]
    Offline,
    #[error("sign-in failed: {0}")]
    Failed(&'static str),
}

/// A sign-in the user has yet to finish in the browser.
pub struct Pending {
    app: App,
    /// What the browser should open.
    pub url: String,
    verifier: Secret,
    state: String,
    /// `None`: the provider shows a code and the user pastes it.
    listener: Option<(TcpListener, String)>,
    deadline: Instant,
}

fn random_text() -> Result<String, SignInError> {
    let mut bytes = Zeroizing::new([0; 32]);
    getrandom::fill(&mut *bytes).map_err(|_| SignInError::Failed("no randomness"))?;
    Ok(BASE64.encode(*bytes))
}

pub async fn begin(app: App) -> Result<Pending, SignInError> {
    let verifier = Secret::new(random_text()?);
    let state = random_text()?;
    let mut listener = None;
    for &port in &app.ports {
        if let Ok(bound) = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await {
            let port = bound
                .local_addr()
                .map_err(|_| SignInError::Failed("no local port"))?
                .port();
            listener = Some((bound, format!("http://127.0.0.1:{port}{PATH}")));
            break;
        }
    }
    if listener.is_none() && app.provider == Provider::Drive {
        return Err(SignInError::Failed("no local port"));
    }

    let challenge = BASE64.encode(Sha256::digest(verifier.expose().as_bytes()));
    let mut query = vec![
        ("client_id", app.client_id.as_str()),
        ("response_type", "code"),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
    ];
    match app.provider {
        // `offline` and `consent` are what make Google send a refresh token.
        Provider::Drive => query.extend([
            ("scope", DRIVE_SCOPE),
            ("access_type", "offline"),
            ("prompt", "consent"),
        ]),
        Provider::Dropbox => query.push(("token_access_type", "offline")),
    }
    if let Some((_, redirect)) = &listener {
        query.extend([("redirect_uri", redirect.as_str()), ("state", &state)]);
    }
    let url = Url::parse_with_params(&app.endpoints.authorize, &query)
        .map_err(|_| SignInError::Failed("bad authorize address"))?
        .into();
    Ok(Pending {
        app,
        url,
        verifier,
        state,
        listener,
        deadline: Instant::now() + LISTEN,
    })
}

impl Pending {
    pub fn needs_code(&self) -> bool {
        self.listener.is_none()
    }

    /// Waits for the browser and returns the refresh token.
    pub async fn wait(self) -> Result<Secret, SignInError> {
        let Some((listener, redirect)) = self.listener else {
            return Err(SignInError::Failed("this sign-in needs a code"));
        };
        let code = timeout_at(self.deadline, callback(listener, &self.state))
            .await
            .map_err(|_| SignInError::TimedOut)??;
        exchange(&self.app, &code, &self.verifier, Some(&redirect)).await
    }

    /// For the pasted code.
    pub async fn finish(&self, code: &str) -> Result<Secret, SignInError> {
        if Instant::now() > self.deadline {
            return Err(SignInError::TimedOut);
        }
        exchange(&self.app, code.trim(), &self.verifier, None).await
    }
}

async fn exchange(
    app: &App,
    code: &str,
    verifier: &Secret,
    redirect: Option<&str>,
) -> Result<Secret, SignInError> {
    let mut form = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("code_verifier", verifier.expose()),
    ];
    form.extend(redirect.map(|r| ("redirect_uri", r)));
    let reply = app
        .grant(&app.client()?, form)
        .await
        .map_err(|error| match error {
            TokenError::Refused => SignInError::Denied,
            TokenError::Offline => SignInError::Offline,
            TokenError::Status(..) => SignInError::Failed("the provider refused"),
        })?;
    if app.provider == Provider::Drive
        && reply
            .scope
            .is_some_and(|s| !s.split(' ').any(|s| s == DRIVE_SCOPE))
    {
        return Err(SignInError::Denied);
    }
    let refresh = reply
        .refresh_token
        .ok_or(SignInError::Failed("no refresh token"))?;
    LOG.log("signed in", logger::Metadata::new());
    Ok(Secret::new(refresh))
}

/// Serves until one request carries our `state`, then stops listening.
/// Everything else gets an error page and changes nothing.
async fn callback(listener: TcpListener, state: &str) -> Result<String, SignInError> {
    let mut connections = FuturesUnordered::new();
    loop {
        tokio::select! {
            accepted = listener.accept(), if connections.len() < MAX_CONNECTIONS => {
                let (stream, _) = accepted.map_err(|_| SignInError::Failed("local listener"))?;
                connections.push(serve(stream, state));
            }
            Some(answer) = connections.next(), if !connections.is_empty() => {
                if let Some(answer) = answer {
                    return answer;
                }
            }
        }
    }
}

async fn serve(mut stream: TcpStream, state: &str) -> Option<Result<String, SignInError>> {
    let mut request = Zeroizing::new(vec![0; MAX_REQUEST]);
    let mut read = 0;
    timeout(READ_TIME, async {
        while !request[..read].windows(4).any(|w| w == b"\r\n\r\n") {
            match stream.read(&mut request[read..]).await {
                Ok(0) | Err(_) => return None,
                Ok(n) => read += n,
            }
        }
        Some(())
    })
    .await
    .ok()??;

    let answer = std::str::from_utf8(&request[..read])
        .ok()
        .and_then(|text| answer(text, state));
    let (status, text) = match &answer {
        Some(Ok(_)) => (
            "200 OK",
            "Signed in. You can close this tab and return to Voult.",
        ),
        Some(Err(_)) => ("200 OK", "Sign-in was not allowed. You can close this tab."),
        None => ("400 Bad Request", "Not a Voult sign-in."),
    };
    let page = format!("<!doctype html><meta charset=utf-8><title>Voult</title><p>{text}</p>");
    let reply = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n{page}",
        page.len()
    );
    // The browser not reading the page changes nothing about the answer.
    let _ = timeout(READ_TIME, async {
        stream.write_all(reply.as_bytes()).await?;
        stream.shutdown().await
    })
    .await;
    answer
}

/// The code, or the refusal, if this request is the redirect we asked for.
fn answer(request: &str, state: &str) -> Option<Result<String, SignInError>> {
    let mut line = request.lines().next()?.split(' ');
    let (method, target) = (line.next()?, line.next()?);
    let url = Url::parse(&format!("http://127.0.0.1{target}")).ok()?;
    if method != "GET" || url.path() != PATH {
        return None;
    }
    let get = |name| {
        url.query_pairs()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.into_owned())
    };
    if get("state")? != state {
        return None;
    }
    if get("error").is_some() {
        return Some(Err(SignInError::Denied));
    }
    get("code").map(Ok)
}
