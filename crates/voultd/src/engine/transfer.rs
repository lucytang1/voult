//! Import and export (plan 11.6). The `.voult` format is DESIGN section 9.

use std::collections::{BTreeMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use logger::{Metadata, metadata};
use sha2::{Digest, Sha256};
use voult_core::crypto::RecoveryPubs;
use voult_core::fold::{COPY_MARK, State};
use voult_core::import::{self, Draft, Exported, ExportedItem, MAX_FILE, Parsed, Source};
use voult_core::items::{
    FAVICON, FOLDER, ItemType, MAX_NAME, NOTES, PASSWORD, SSO, SsoSignIn, TITLE, TYPE, URLS,
    USERNAME, normalize_account, normalize_name,
};
use voult_core::ops::{Op, Secret, Value};
use voult_core::{FolderId, VaultId};
use voult_proto::app::{ExportKind, ImportPreview, Reply};
use voult_proto::{Code, Error};
use zeroize::Zeroizing;

use super::app::wrong_password;
use super::items::{new_item, origins};
use super::{ConnId, Engine, LOG, Phase, fail, invalid, load_graph};

/// Items written per store transaction.
const BATCH: usize = 200;

pub(super) struct Import {
    pub conn: ConnId,
    source: Source,
    parsed: Parsed,
}

/// Which drafts repeat an item already there, or an earlier draft: same origin,
/// username and password. Without an address, the title stands in for it.
/// Voult's own export lists what a vault held, so two alike in it are both kept.
fn duplicates(state: &State, drafts: &[Draft], source: Source) -> Vec<bool> {
    let own = matches!(source, Source::Voult | Source::VoultCsv);
    // The secret is kept as a hash, so the set holds no copy of it.
    type Seen = (String, String, [u8; 32]);
    let keys = |urls: &[String],
                title: &str,
                user: &str,
                password: &str,
                notes: &str,
                sso: &[SsoSignIn]| {
        let mut places: Vec<String> = origins(urls).collect();
        if places.is_empty() {
            // Not an origin, so it cannot collide with one.
            places.push(format!("title {title}"));
        }
        let secret = if password.is_empty() { notes } else { password };
        let mut secret = Sha256::new_with_prefix(secret.as_bytes());
        // "Continue with X" logins have nothing else to tell them apart.
        for method in sso {
            secret.update([0, method.provider as u8]);
            secret.update(normalize_account(&method.account));
        }
        let secret: [u8; 32] = secret.finalize().into();
        places
            .into_iter()
            .map(|place| -> Seen { (place, normalize_account(user), secret) })
            .collect::<Vec<_>>()
    };
    let mut seen: HashSet<Seen> = state
        .items
        .values()
        .filter(|i| !i.trashed)
        .flat_map(|i| {
            let (title, user) = (i.text(TITLE), i.text(USERNAME));
            let (password, notes) = (i.text(PASSWORD), i.text(NOTES));
            keys(i.urls(), title, user, password, notes, i.sso())
        })
        .collect();
    drafts
        .iter()
        .map(|d| {
            let (password, notes) = (d.password.expose(), d.notes.expose());
            let keys = keys(&d.urls, &d.title, &d.username, password, notes, &d.sso);
            let duplicate = keys.iter().any(|k| seen.contains(k));
            if !own {
                seen.extend(keys);
            }
            duplicate
        })
        .collect()
}

fn read_capped(path: &Path) -> Result<Zeroizing<Vec<u8>>, Error> {
    let unreadable = |_| invalid("That file could not be read.");
    // A pipe or device would block the engine.
    if !std::fs::metadata(path).map_err(unreadable)?.is_file() {
        return Err(invalid("That is not a file."));
    }
    let file = File::open(path).map_err(unreadable)?;
    let size = file.metadata().map_err(unreadable)?.len();
    if size > MAX_FILE as u64 {
        return Err(invalid("That file is too large to import."));
    }
    // Sized up front, so growing leaves no copies behind.
    let mut bytes = Zeroizing::new(Vec::with_capacity(size as usize + 1));
    file.take(MAX_FILE as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(unreadable)?;
    Ok(bytes)
}

/// Puts `contents` at `path` through a file beside it, so that the file being
/// replaced stays whole unless the new one is complete.
fn replace(path: &Path, contents: &[u8]) -> Result<(), Error> {
    let part = path.with_file_name(format!(".voult-export-{}.part", std::process::id()));
    // Left behind by a crash.
    let _ = std::fs::remove_file(&part);
    write_new(&part, contents)?;
    if let Err(error) = std::fs::rename(&part, path) {
        let _ = std::fs::remove_file(&part);
        LOG.warn(
            format!("cannot replace an export: {}", error.kind()),
            Metadata::new(),
        );
        return Err(fail(Code::Storage, "Voult could not write that file."));
    }
    // Makes the new name durable; not every file system allows it.
    if let Some(dir) = path.parent() {
        let _ = File::open(dir).and_then(|d| d.sync_all());
    }
    Ok(())
}

/// Creates a new private file; never replaces one.
fn write_new(path: &Path, contents: &[u8]) -> Result<(), Error> {
    let failed = |error: std::io::Error| match error.kind() {
        ErrorKind::AlreadyExists => fail(Code::Exists, "A file with that name already exists."),
        kind => {
            LOG.warn(format!("cannot write an export: {kind}"), Metadata::new());
            fail(Code::Storage, "Voult could not write that file.")
        }
    };
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(failed)?;
    let written = file.write_all(contents).and_then(|()| file.sync_all());
    if let Err(error) = written {
        let _ = std::fs::remove_file(path);
        return Err(failed(error));
    }
    Ok(())
}

/// Where an export puts what was in the trash of a computer that is out.
const RECOVERED_TRASH: &str = "Trash (recovered)";
/// The ceiling on values in one file that our importer keeps
/// (`voult_core::import`, not public there).
const MAX_VALUES: usize = 4_000_000;

/// What an export holds. A password changed on two computers at once is two
/// items, the second marked. The trash is left out, except for `salvaged`: a
/// computer that was removed may have put things there.
fn collect(state: &State, salvaged: bool) -> Exported {
    let trash = FolderId::random();
    let mut trash_used = false;
    let mut items = Vec::new();
    for item in state.items.values() {
        if item.trashed && !salvaged {
            continue;
        }
        trash_used |= item.trashed;
        let row = ExportedItem {
            kind: item.item_type(),
            title: item.text(TITLE).to_owned(),
            username: item.text(USERNAME).to_owned(),
            password: Secret::new(item.text(PASSWORD)),
            urls: item.urls().to_vec(),
            sso: item.sso().to_vec(),
            notes: Secret::new(item.text(NOTES)),
            folder: if item.trashed {
                Some(trash)
            } else {
                state.folder_of(item)
            },
            favicon: item.text(FAVICON).to_owned(),
            created_ms: item.created_ms,
            modified_ms: item.modified_ms,
        };
        let rivals = item.fields.get(PASSWORD).into_iter().flat_map(|field| {
            let writes = field.rivals.iter().filter_map(|&i| field.writes.get(i));
            writes.filter_map(|write| match &write.value {
                Value::Secret(secret) if !secret.is_empty() => Some(secret),
                _ => None,
            })
        });
        for rival in rivals {
            let title = if row.title.ends_with(COPY_MARK) {
                row.title.clone()
            } else {
                format!("{} {COPY_MARK}", row.title).trim_start().to_owned()
            };
            items.push(ExportedItem {
                title,
                username: row.username.clone(),
                password: rival.clone(),
                urls: row.urls.clone(),
                sso: row.sso.clone(),
                notes: row.notes.clone(),
                favicon: row.favicon.clone(),
                ..row
            });
        }
        items.push(row);
    }
    let mut folders: Vec<_> = state
        .folders
        .iter()
        .map(|(id, n)| (*id, n.clone()))
        .collect();
    if trash_used {
        folders.push((trash, RECOVERED_TRASH.to_owned()));
    }
    Exported { items, folders }
}

/// Chrome's columns, which it reads by name, then `type` and `folder` so that
/// Voult gets back what it wrote. Values are written exactly as they are:
/// prefixing the ones a spreadsheet reads as formulas would change passwords.
fn csv(exported: &Exported) -> Zeroizing<Vec<u8>> {
    let folders: BTreeMap<FolderId, &str> = exported
        .folders
        .iter()
        .map(|(id, name)| (*id, name.as_str()))
        .collect();
    let mut out = Zeroizing::new(b"name,url,username,password,note,type,folder\r\n".to_vec());
    for item in &exported.items {
        let kind = match item.kind {
            ItemType::Login => "login",
            ItemType::Note => "note",
        };
        let folder = item.folder.and_then(|id| folders.get(&id).copied());
        let urls = Zeroizing::new(item.urls.join("\n"));
        let fields = [
            item.title.as_str(),
            urls.as_str(),
            item.username.as_str(),
            item.password.expose(),
            item.notes.expose(),
            kind,
            folder.unwrap_or_default(),
        ];
        for (n, field) in fields.iter().enumerate() {
            if n > 0 {
                out.push(b',');
            }
            out.push(b'"');
            for &byte in field.as_bytes() {
                out.push(byte);
                if byte == b'"' {
                    out.push(byte);
                }
            }
            out.push(b'"');
        }
        out.extend_from_slice(b"\r\n");
    }
    out
}

/// Refuses what our own import would refuse to read for its size.
fn readable_back(csv: Option<&[u8]>, size: usize, exported: &Exported) -> Result<(), Error> {
    let too_large = match csv {
        _ if size > MAX_FILE => true,
        Some(csv) => matches!(
            import::parse(Source::VoultCsv, csv),
            Err(import::ImportError::TooLarge)
        ),
        // Objects, lists and their members, as the importer counts them: each
        // item has 11 fields, plus its addresses and sign-in methods.
        None => {
            let items = exported.items.iter();
            let values: usize = items.map(|i| 12 + i.urls.len() + 3 * i.sso.len()).sum();
            values + 4 * exported.folders.len() > MAX_VALUES
        }
    };
    match too_large {
        false => Ok(()),
        true => Err(invalid(
            "This vault is too large to export into one file that Voult could read back.",
        )),
    }
}

fn voult_file(exported: &Exported, vault: VaultId, to: &RecoveryPubs) -> Result<Vec<u8>, Error> {
    import::seal_export(exported, vault, to)
        .ok_or_else(|| fail(Code::Internal, "Voult could not encrypt the export."))
}

impl Engine {
    pub(super) fn preview_import(
        &mut self,
        conn: ConnId,
        path: &str,
        recovery: Option<&[u8]>,
    ) -> Result<Reply, Error> {
        self.open()?;
        let bytes = read_capped(Path::new(path))?;
        let refused = |e: import::ImportError| invalid(e.to_string());
        let source = import::detect(&bytes).map_err(refused)?;
        let parsed = match (source, recovery) {
            (Source::Voult, None) => return Ok(Reply::NeedsRecoveryFile),
            (Source::Voult, Some(file)) => import::parse_export(&bytes, file),
            _ => import::parse(source, &bytes),
        }
        .map_err(refused)?;
        let (_, open) = self.open()?;
        let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
        let repeated = duplicates(open.vault.state(), &parsed.drafts, source);
        let notes = parsed
            .drafts
            .iter()
            .filter(|d| d.kind == ItemType::Note)
            .count();
        let preview = ImportPreview {
            source,
            logins: count(parsed.drafts.len() - notes),
            notes: count(notes),
            duplicates: count(repeated.iter().filter(|&&d| d).count()),
            skipped: parsed
                .skipped
                .iter()
                .map(|(row, why)| (count(*row), *why))
                .collect(),
            unsupported: parsed
                .unsupported
                .iter()
                .map(|(what, n)| (*what, count(*n)))
                .collect(),
        };
        open.import = Some(Import {
            conn,
            source,
            parsed,
        });
        Ok(Reply::ImportPreview(preview))
    }

    pub(super) fn commit_import(&mut self, conn: ConnId, all: bool) -> Result<(), Error> {
        let (_, open) = self.open()?;
        let import = open
            .import
            .take_if(|i| i.conn == conn)
            .ok_or_else(|| invalid("There is nothing to import."))?;
        // Judged now, so that a retry after a failure skips what already got in.
        let repeated = duplicates(open.vault.state(), &import.parsed.drafts, import.source);
        let drafts: Vec<(usize, &Draft)> = import
            .parsed
            .drafts
            .iter()
            .enumerate()
            .zip(repeated)
            .filter(|(_, repeated)| all || !repeated)
            .map(|(draft, _)| draft)
            .collect();
        let mut folders: BTreeMap<String, FolderId> = open
            .vault
            .state()
            .folders
            .iter()
            .map(|(id, name)| (name.clone(), *id))
            .collect();
        for (n, batch) in drafts.chunks(BATCH).enumerate() {
            let mut ops = Vec::new();
            for &(_, draft) in batch {
                let folder = draft.folder.as_deref().and_then(|name| {
                    let short: String = name.chars().take(MAX_NAME).collect();
                    normalize_name(&short)
                });
                let folder = folder.map(|name| {
                    *folders.entry(name.clone()).or_insert_with(|| {
                        let folder = FolderId::random();
                        ops.push(Op::FolderSet { folder, name });
                        folder
                    })
                });
                let kind = match draft.kind {
                    ItemType::Login => "login",
                    ItemType::Note => "note",
                };
                let text = |t: &str| {
                    if t.is_empty() {
                        Value::Empty
                    } else {
                        Value::Text(t.to_owned())
                    }
                };
                let secret = |s: &Secret, value: fn(Secret) -> Value| {
                    if s.is_empty() {
                        Value::Empty
                    } else {
                        value(s.clone())
                    }
                };
                let urls = if draft.urls.is_empty() {
                    Value::Empty
                } else {
                    Value::UrlList(draft.urls.clone())
                };
                let sso = if draft.sso.is_empty() {
                    Value::Empty
                } else {
                    Value::SsoList(draft.sso.clone())
                };
                let (_, item) = new_item([
                    (TYPE, text(kind)),
                    (TITLE, text(&draft.title)),
                    (USERNAME, text(&draft.username)),
                    (PASSWORD, secret(&draft.password, Value::Secret)),
                    (URLS, urls),
                    (SSO, sso),
                    (FAVICON, text(&draft.favicon)),
                    (NOTES, secret(&draft.notes, Value::Note)),
                    (
                        FOLDER,
                        folder.map_or(Value::Empty, |f| text(&f.to_string())),
                    ),
                ]);
                ops.extend(item);
            }
            if let Err(error) = self.apply(ops) {
                // What is left is kept so that the user can try again.
                let done: HashSet<usize> = drafts.iter().take(n * BATCH).map(|d| d.0).collect();
                let count = import.parsed.drafts.len();
                let mut import = import;
                let mut index = 0..count;
                import
                    .parsed
                    .drafts
                    .retain(|_| index.next().is_some_and(|i| !done.contains(&i)));
                if let Ok((_, open)) = self.open() {
                    open.import = Some(import);
                }
                return Err(error);
            }
        }
        LOG.log(
            "imported items",
            metadata! { "count" => drafts.len(), "source" => format!("{:?}", import.source) },
        );
        Ok(())
    }

    /// Also works on a removed computer, which keeps its data but cannot use it
    /// any other way.
    pub(super) fn export(
        &mut self,
        path: &str,
        kind: ExportKind,
        password: &str,
        overwrite: bool,
    ) -> Result<(), Error> {
        let write = if overwrite { replace } else { write_new };
        let disk = self.disk()?;
        if matches!(disk.phase, Phase::Locked(_)) {
            return Err(super::locked());
        }
        let keys = disk
            .store
            .unlock(password)
            .map_err(|e| wrong_password(&e))?;
        let path = Path::new(path);
        if !path.is_absolute() {
            return Err(invalid("Choose where to save the export."));
        }
        let opened;
        let vault = match &disk.phase {
            Phase::Unlocked(open) => &open.vault,
            _ => {
                let graph = load_graph(&disk.store).map_err(|e| super::storage(&e))?;
                opened = voult_core::vault::Vault::open(graph, keys.device.clone());
                &opened
            }
        };
        // A computer that is out exports what it still holds (core DESIGN 4.8).
        let membership = vault.graph().membership();
        let out = !membership.is_member(&keys.device.pubs().id());
        let salvaged;
        let state = if out {
            salvaged = vault.salvage(disk.store.noted(), disk.store.shown());
            &salvaged
        } else {
            vault.state()
        };
        let exported = collect(state, out);
        match kind {
            ExportKind::Csv => {
                let bytes = csv(&exported);
                readable_back(Some(&bytes), bytes.len(), &exported)?;
                write(path, &bytes)?;
            }
            ExportKind::Voult => {
                let to = membership.current_recovery().ok_or_else(|| {
                    fail(
                        Code::RecoveryFile,
                        "No recovery file works for this vault now, so an encrypted export \
                         could never be opened. Export a CSV file instead.",
                    )
                })?;
                let bytes = voult_file(&exported, vault.id(), to)?;
                readable_back(None, bytes.len(), &exported)?;
                write(path, &bytes)?;
            }
        }
        LOG.log(
            "vault exported",
            metadata! { "kind" => format!("{kind:?}") },
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_too_large_to_read_back_is_not_written() {
        let nothing = Exported {
            items: Vec::new(),
            folders: Vec::new(),
        };
        readable_back(None, MAX_FILE, &nothing).unwrap();
        let refused = readable_back(None, MAX_FILE + 1, &nothing).unwrap_err();
        assert!(refused.message.contains("too large"));
        // Few bytes, more values than the importer takes.
        let rows = b",,,,,,\n".repeat(MAX_VALUES / 6);
        let mut csv = b"name,url,username,password,note,type,folder\n".to_vec();
        csv.extend(rows);
        assert!(readable_back(Some(&csv), csv.len(), &nothing).is_err());
    }
}
