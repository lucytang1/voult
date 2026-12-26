//! Google Drive REST v3, inside `appDataFolder`.

use reqwest::{Response, StatusCode, header};
use serde::Deserialize;
use voult_core::pack::MAX_PACK;

use super::http::{self, Http};
use super::{MAX_LISTING, MAX_NAME, Mailbox, MailboxError, RemoteFile, random};
use crate::signin::{App, Secret};

/// Above this the API wants a resumable upload.
const MULTIPART_MAX: usize = 5 * 1024 * 1024;
/// Drive may return fewer files on a page than asked for.
const MAX_PAGES: usize = 1000;

pub struct Drive(Http);

#[derive(Deserialize)]
struct Page {
    #[serde(default)]
    files: Vec<File>,
    #[serde(rename = "nextPageToken")]
    next: Option<String>,
}

#[derive(Deserialize)]
struct File {
    id: String,
    #[serde(default)]
    name: String,
    /// A 64-bit number, which Drive sends as a string.
    size: Option<String>,
    #[serde(rename = "modifiedTime")]
    modified: Option<String>,
}

/// Ids go into URL paths, so only the characters Drive uses are let through.
fn safe(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 256
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

async fn check(response: Response) -> Result<Response, MailboxError> {
    let status = response.status();
    if status.is_success() {
        return Ok(response);
    }
    let wait = http::retry_after(&response);
    if status == StatusCode::TOO_MANY_REQUESTS {
        return Err(MailboxError::RateLimited(wait));
    }
    // 403 means several things, told apart only by `reason` in the body.
    let body = http::body(response, 64 * 1024).await.unwrap_or_default();
    let body = String::from_utf8_lossy(&body);
    Err(match status.as_u16() {
        403 if body.contains("ateLimitExceeded") => MailboxError::RateLimited(wait),
        403 if body.contains("storageQuotaExceeded") => MailboxError::Full,
        // The user unticked the permission, or took it back.
        403 if body.contains("insufficient") => MailboxError::SignIn,
        404 => MailboxError::Gone,
        code => MailboxError::Other(format!("Drive: {code}")),
    })
}

impl Drive {
    pub fn new(app: App, refresh: Secret) -> Result<Self, MailboxError> {
        Ok(Self(Http::new(app, refresh)?))
    }

    fn files(&self) -> String {
        format!("{}/drive/v3/files", self.0.app().endpoints.api)
    }

    fn uploads(&self) -> String {
        format!("{}/upload/drive/v3/files", self.0.app().endpoints.content)
    }

    fn file(&self, id: &str) -> Result<String, MailboxError> {
        if !safe(id) {
            return Err(MailboxError::Gone);
        }
        Ok(format!("{}/{id}", self.files()))
    }

    async fn multipart(&self, metadata: &str, bytes: &[u8]) -> Result<Response, MailboxError> {
        let boundary = hex::encode(random::<16>()?);
        let mut body = format!(
            "--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{metadata}\r\n\
             --{boundary}\r\nContent-Type: application/octet-stream\r\n\r\n"
        )
        .into_bytes();
        body.extend_from_slice(bytes);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        let url = format!("{}?uploadType=multipart&fields=id", self.uploads());
        let kind = format!("multipart/related; boundary={boundary}");
        self.0
            .send(|client| {
                client
                    .post(&url)
                    .header(header::CONTENT_TYPE, &kind)
                    .body(body.clone())
            })
            .await
    }

    /// One session: send everything, and after an interruption ask how much
    /// arrived and send the rest.
    async fn resumable(&self, metadata: &str, bytes: &[u8]) -> Result<Response, MailboxError> {
        let url = format!("{}?uploadType=resumable&fields=id", self.uploads());
        let total = bytes.len();
        let started = self
            .0
            .send(|client| {
                client
                    .post(&url)
                    .header(header::CONTENT_TYPE, "application/json; charset=UTF-8")
                    .header("X-Upload-Content-Length", total)
                    .body(metadata.to_owned())
            })
            .await?;
        let started = check(started).await?;
        // The access token goes to this address, so it must be on the upload host.
        let session = started
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .filter(|v| v.starts_with(&format!("{}/", self.0.app().endpoints.content)))
            .ok_or_else(|| MailboxError::Other("Drive: no upload session".into()))?
            .to_owned();

        let mut from = 0;
        for _ in 0..4 {
            let sent = self
                .0
                .send(|client| {
                    client
                        .put(&session)
                        .header(
                            header::CONTENT_RANGE,
                            format!("bytes {from}-{}/{total}", total - 1),
                        )
                        .body(bytes[from..].to_vec())
                })
                .await;
            match sent {
                Ok(r) if r.status() == 308 || r.status().is_server_error() => {}
                Ok(r) => return check(r).await,
                Err(MailboxError::Offline) => {}
                Err(error) => return Err(error),
            }
            let status = self
                .0
                .send(|client| {
                    client
                        .put(&session)
                        .header(header::CONTENT_RANGE, format!("bytes */{total}"))
                        .header(header::CONTENT_LENGTH, 0)
                })
                .await?;
            if status.status() != 308 {
                return check(status).await;
            }
            // `Range: bytes=0-42` means 43 bytes are there; none means nothing.
            from = status
                .headers()
                .get(header::RANGE)
                .and_then(|v| v.to_str().ok()?.rsplit_once('-')?.1.parse::<usize>().ok())
                .map_or(0, |last| last.saturating_add(1))
                .min(total - 1);
        }
        Err(MailboxError::Offline)
    }
}

impl Mailbox for Drive {
    async fn list(&self) -> Result<Vec<RemoteFile>, MailboxError> {
        let url = self.files();
        let mut out = Vec::new();
        let mut next: Option<String> = None;
        for _ in 0..MAX_PAGES {
            let response = self
                .0
                .send(|client| {
                    let request = client.get(&url).query(&[
                        ("spaces", "appDataFolder"),
                        ("pageSize", "1000"),
                        ("fields", "nextPageToken,files(id,name,size,modifiedTime)"),
                    ]);
                    match &next {
                        Some(token) => request.query(&[("pageToken", token)]),
                        None => request,
                    }
                })
                .await?;
            let page: Page = http::json(check(response).await?).await?;
            out.extend(
                page.files
                    .into_iter()
                    .filter(|f| safe(&f.id) && f.name.len() <= MAX_NAME)
                    .map(|f| RemoteFile {
                        size: f.size.and_then(|s| s.parse().ok()).unwrap_or(0),
                        modified: f.modified.as_deref().and_then(http::unix_time),
                        id: f.id,
                        name: f.name,
                    }),
            );
            next = page.next;
            if out.len() > MAX_LISTING {
                break;
            }
            if next.is_none() {
                return Ok(out);
            }
        }
        // A partial listing would make us upload what is already there.
        Err(MailboxError::Other("Drive: too many files".into()))
    }

    async fn get(&self, id: &str) -> Result<Vec<u8>, MailboxError> {
        let url = self.file(id)?;
        let response = self
            .0
            .send(|client| client.get(&url).query(&[("alt", "media")]))
            .await?;
        http::body(check(response).await?, MAX_PACK).await
    }

    async fn put(&self, name: &str, bytes: Vec<u8>) -> Result<String, MailboxError> {
        let metadata =
            serde_json::json!({ "name": name, "parents": ["appDataFolder"] }).to_string();
        let response = if bytes.len() <= MULTIPART_MAX {
            self.multipart(&metadata, &bytes).await?
        } else {
            self.resumable(&metadata, &bytes).await?
        };
        let file: File = http::json(check(response).await?).await?;
        Ok(file.id)
    }

    async fn delete(&self, id: &str) -> Result<(), MailboxError> {
        let url = self.file(id)?;
        let response = self.0.send(|client| client.delete(&url)).await?;
        match check(response).await {
            Ok(_) | Err(MailboxError::Gone) => Ok(()),
            Err(error) => Err(error),
        }
    }
}
