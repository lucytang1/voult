//! What Drive and Dropbox share: access tokens, sending, reading replies.

use std::time::{Duration, Instant};

use reqwest::{Client, RequestBuilder, Response, StatusCode, header::RETRY_AFTER};
use serde::de::DeserializeOwned;
use tokio::sync::Mutex;

use super::{LOG, MailboxError};
use crate::signin::{App, Secret, TokenError};

/// Listing pages. Anybody with the account can give files long names, so this
/// is far above what a page of ours takes.
const MAX_JSON: usize = 32 * 1024 * 1024;
/// A longer wait than this is not believed.
const MAX_WAIT: Duration = Duration::from_secs(24 * 60 * 60);

pub(crate) struct Http {
    pub client: Client,
    app: App,
    refresh: Secret,
    /// Held across a refresh, so only one runs at a time.
    token: Mutex<Token>,
}

#[derive(Default)]
struct Token {
    access: Option<(Secret, Instant)>,
    /// The provider refused the refresh token. Asking again is pointless.
    dead: bool,
}

impl Http {
    pub fn new(app: App, refresh: Secret) -> Result<Self, MailboxError> {
        Ok(Self {
            client: app
                .client()
                .map_err(|_| MailboxError::Other("no HTTP client".into()))?,
            app,
            refresh,
            token: Mutex::default(),
        })
    }

    pub fn app(&self) -> &App {
        &self.app
    }

    /// `stale` is a token the API just refused. It is not handed out again, but
    /// a newer one that another task fetched meanwhile is.
    async fn access(&self, stale: Option<&Secret>) -> Result<Secret, MailboxError> {
        let mut token = self.token.lock().await;
        if token.dead {
            return Err(MailboxError::SignIn);
        }
        if let Some((access, until)) = &token.access
            && *until > Instant::now()
            && Some(access) != stale
        {
            return Ok(access.clone());
        }
        match self.app.refresh(&self.client, &self.refresh).await {
            Ok((access, lasts)) => {
                token.access = Some((access.clone(), Instant::now() + lasts));
                Ok(access)
            }
            Err(TokenError::Refused) => {
                token.dead = true;
                LOG.warn("the sign-in is no longer accepted", logger::Metadata::new());
                Err(MailboxError::SignIn)
            }
            Err(TokenError::Offline) => Err(MailboxError::Offline),
            Err(TokenError::Status(429, wait)) => Err(MailboxError::RateLimited(wait)),
            Err(TokenError::Status(status, _)) => {
                Err(MailboxError::Other(format!("token endpoint: {status}")))
            }
        }
    }

    /// Sends with a bearer token; on 401 refreshes and sends once more.
    pub async fn send(
        &self,
        build: impl Fn(&Client) -> RequestBuilder,
    ) -> Result<Response, MailboxError> {
        let mut access = self.access(None).await?;
        for retried in [false, true] {
            let response = build(&self.client)
                .bearer_auth(access.expose())
                .send()
                .await
                .map_err(offline)?;
            if response.status() != StatusCode::UNAUTHORIZED {
                return Ok(response);
            }
            if !retried {
                access = self.access(Some(&access)).await?;
            }
        }
        Err(MailboxError::SignIn)
    }
}

/// reqwest's errors carry the URL, which holds file ids, so they are dropped.
pub(crate) fn offline(_: reqwest::Error) -> MailboxError {
    MailboxError::Offline
}

pub(crate) fn retry_after(response: &Response) -> Option<Duration> {
    let seconds = response.headers().get(RETRY_AFTER)?.to_str().ok()?;
    Some(Duration::from_secs(seconds.trim().parse().ok()?).min(MAX_WAIT))
}

pub(crate) async fn body(mut response: Response, limit: usize) -> Result<Vec<u8>, MailboxError> {
    let mut out = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(offline)? {
        if out.len() + chunk.len() > limit {
            return Err(MailboxError::Other("reply too large".into()));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

pub(crate) async fn json<T: DeserializeOwned>(response: Response) -> Result<T, MailboxError> {
    serde_json::from_slice(&body(response, MAX_JSON).await?)
        .map_err(|_| MailboxError::Other("unexpected reply".into()))
}

/// The wait a provider asks for, capped.
pub(crate) fn seconds(value: u64) -> Duration {
    Duration::from_secs(value).min(MAX_WAIT)
}

/// Unix seconds of an RFC 3339 UTC time such as `2024-05-01T10:00:00.123Z`,
/// the only form either API sends.
pub(crate) fn unix_time(text: &str) -> Option<u64> {
    let number = |from: usize, to: usize| text.get(from..to)?.parse::<u64>().ok();
    let (year, month, day) = (number(0, 4)?, number(5, 7)?, number(8, 10)?);
    let (hour, minute, second) = (number(11, 13)?, number(14, 16)?, number(17, 19)?);
    if year < 1970 || !(1..=12).contains(&month) || !text.ends_with('Z') {
        return None;
    }
    // Days since 1970 by Howard Hinnant's algorithm, with March as month zero.
    let year = if month <= 2 { year - 1 } else { year };
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day.checked_sub(1)?;
    let days = year * 365 + year / 4 - year / 100 + year / 400 + day_of_year - 719_468;
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

#[cfg(test)]
mod tests {
    #[test]
    fn rfc_3339_to_unix_seconds() {
        for (text, unix) in [
            ("1970-01-01T00:00:00Z", 0),
            ("2000-03-01T00:00:00Z", 951_868_800),
            ("2024-02-29T23:59:59.999Z", 1_709_251_199),
            ("2026-12-25T12:00:00Z", 1_798_200_000),
        ] {
            assert_eq!(super::unix_time(text), Some(unix), "{text}");
        }
        for bad in [
            "",
            "yesterday",
            "2024-13-01T00:00:00Z",
            "2024-01-00T00:00:00Z",
        ] {
            assert_eq!(super::unix_time(bad), None, "{bad}");
        }
    }
}
