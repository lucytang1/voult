//! Dropbox API v2, inside the app folder, whose root is the empty path.

use reqwest::{Response, StatusCode, header};
use serde::Deserialize;
use serde_json::{Value, json};
use voult_core::pack::MAX_PACK;

use super::http::{self, Http};
use super::{MAX_LISTING, MAX_NAME, Mailbox, MailboxError, RemoteFile};
use crate::signin::{App, Secret};

const MAX_PAGES: usize = 200;

pub struct Dropbox(Http);

#[derive(Deserialize)]
struct Page {
    entries: Vec<Entry>,
    cursor: String,
    has_more: bool,
}

#[derive(Deserialize)]
struct Entry {
    #[serde(rename = ".tag")]
    tag: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    id: String,
    #[serde(default)]
    size: u64,
    server_modified: Option<String>,
}

#[derive(Deserialize)]
struct Uploaded {
    id: String,
}

/// Endpoint errors are all 409 and told apart by `error_summary`.
async fn check(response: Response) -> Result<Response, MailboxError> {
    let status = response.status();
    if status.is_success() {
        return Ok(response);
    }
    let wait = http::retry_after(&response);
    let body = http::body(response, 64 * 1024).await.unwrap_or_default();
    let body: Value = serde_json::from_slice(&body).unwrap_or_default();
    let summary = body["error_summary"].as_str().unwrap_or_default();
    Err(match status {
        // The header is not always there; the body may carry the wait instead.
        StatusCode::TOO_MANY_REQUESTS => MailboxError::RateLimited(
            wait.or_else(|| body["error"]["retry_after"].as_u64().map(http::seconds)),
        ),
        StatusCode::SERVICE_UNAVAILABLE if wait.is_some() => MailboxError::RateLimited(wait),
        StatusCode::CONFLICT if summary.contains("too_many_write_operations") => {
            MailboxError::RateLimited(wait)
        }
        StatusCode::CONFLICT if summary.contains("not_found") => MailboxError::Gone,
        StatusCode::CONFLICT if summary.contains("insufficient_space") => MailboxError::Full,
        code => MailboxError::Other(format!("Dropbox: {}", code.as_u16())),
    })
}

/// Header values must be ASCII and ids come from the server. Ids and our names
/// are; anything else is not one of ours.
fn argument(path: &str, rest: Value) -> Result<String, MailboxError> {
    if !path.bytes().all(|b| (b' '..0x7f).contains(&b)) {
        return Err(MailboxError::Gone);
    }
    let mut argument = rest;
    argument["path"] = path.into();
    Ok(argument.to_string())
}

impl Dropbox {
    pub fn new(app: App, refresh: Secret) -> Result<Self, MailboxError> {
        Ok(Self(Http::new(app, refresh)?))
    }

    async fn rpc(&self, route: &str, argument: &Value) -> Result<Response, MailboxError> {
        let url = format!("{}/2/files/{route}", self.0.app().endpoints.api);
        let response = self
            .0
            .send(|client| client.post(&url).json(argument))
            .await?;
        check(response).await
    }

    async fn content(
        &self,
        route: &str,
        argument: &str,
        bytes: Option<&[u8]>,
    ) -> Result<Response, MailboxError> {
        let url = format!("{}/2/files/{route}", self.0.app().endpoints.content);
        let response = self
            .0
            .send(|client| {
                let request = client.post(&url).header("Dropbox-API-Arg", argument);
                match bytes {
                    Some(bytes) => request
                        .header(header::CONTENT_TYPE, "application/octet-stream")
                        .body(bytes.to_vec()),
                    None => request,
                }
            })
            .await?;
        check(response).await
    }
}

impl Mailbox for Dropbox {
    async fn list(&self) -> Result<Vec<RemoteFile>, MailboxError> {
        let mut out = Vec::new();
        let first = json!({ "path": "", "limit": 2000 });
        let mut page: Page = http::json(self.rpc("list_folder", &first).await?).await?;
        for _ in 0..MAX_PAGES {
            out.extend(
                page.entries
                    .into_iter()
                    .filter(|e| e.tag == "file" && e.name.len() <= MAX_NAME)
                    .map(|e| RemoteFile {
                        modified: e.server_modified.as_deref().and_then(http::unix_time),
                        id: e.id,
                        name: e.name,
                        size: e.size,
                    }),
            );
            if out.len() > MAX_LISTING {
                break;
            }
            if !page.has_more {
                return Ok(out);
            }
            let next = json!({ "cursor": page.cursor });
            page = http::json(self.rpc("list_folder/continue", &next).await?).await?;
        }
        Err(MailboxError::Other("Dropbox: too many files".into()))
    }

    async fn get(&self, id: &str) -> Result<Vec<u8>, MailboxError> {
        let argument = argument(id, json!({}))?;
        let response = self.content("download", &argument, None).await?;
        http::body(response, MAX_PACK).await
    }

    async fn put(&self, name: &str, bytes: Vec<u8>) -> Result<String, MailboxError> {
        let rest = json!({ "mode": "add", "autorename": false, "mute": true });
        let argument = argument(&format!("/{name}"), rest)?;
        let response = self.content("upload", &argument, Some(&bytes)).await?;
        Ok(http::json::<Uploaded>(response).await?.id)
    }

    async fn delete(&self, id: &str) -> Result<(), MailboxError> {
        match self.rpc("delete_v2", &json!({ "path": id })).await {
            Ok(_) | Err(MailboxError::Gone) => Ok(()),
            Err(error) => Err(error),
        }
    }
}
