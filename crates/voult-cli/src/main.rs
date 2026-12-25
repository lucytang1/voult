//! Developer and test tool for `voultd`: the app's requests from a shell.
//! Replies are printed as JSON.

mod harden;

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::ExitCode;

use serde_json::Value;
use voult_core::generator::Options;
use voult_core::items;
use voult_proto::app::{ExportKind, Input, Provider, Reply, Request, VaultState};
use voult_proto::{Envelope, MAX_APP, Role, ServerMessage, Text, client};

const USAGE: &str = "\
voult-cli [--password-fd N] <command>

  status | lock | quit | watch
  create --name NAME --device NAME --recovery-file PATH
  unlock
  passwd
  reset-password --recovery-file PATH
  recovery-file --out PATH [--old PATH]
  list
  show ID
  reveal ID [FIELD] [--version N]
  add|edit ID  [--title T] [--username U] [--url URL]... [--note] [--folder ID]
               [--notes TEXT] [--password] [--generate] [--clear FIELD]...
  trash|restore|purge ID...
  folders [add NAME | rename ID NAME | trash ID]
  devices [rename ID NAME | remove ID]
  move ID... --folder ID|none
  join start --device NAME [--mailbox] | join confirm | cancel | finish
  nearby on|off               (lets another computer on this network join)
  allow | deny                (answers the computer that asks to join)
  mailbox drive|dropbox|folder:PATH|disconnect   (folder: debug builds)
  mailbox-code                (reads the pasted code like a password)
  sync
  restore-vault --recovery-file PATH --device NAME [--partial]
  take-back --recovery-file PATH [--keep ID]... [--history ID]...
  take-back-choices           (on a removed computer, asks the password)
  dismiss-undone              (\"Take back control\" was undone: seen)
  start-over                  (only on a removed computer)
  generate [--length N]
  copied                      (reads the copied text like a password)
  settings [--idle MINUTES|never] [--clear-clipboard SECONDS]
  import PATH [--recovery-file PATH] [--commit] [--include-duplicates]
                              (a .voult export needs its recovery file)
  export PATH [--csv]
  raw JSON                    (any request, e.g. '{\"do\":\"sync_now\"}')

Passwords are prompted for, or read one per line from --password-fd in the order
the command asks for them.";

type Result<T> = std::result::Result<T, String>;

struct Args(VecDeque<String>);

impl Args {
    fn next(&mut self, what: &str) -> Result<String> {
        self.0.pop_front().ok_or_else(|| format!("missing {what}"))
    }

    /// Removes `name` wherever it is.
    fn flag(&mut self, name: &str) -> bool {
        let found = self.0.iter().position(|a| a == name);
        found.and_then(|at| self.0.remove(at)).is_some()
    }

    /// Removes `name VALUE`.
    fn option(&mut self, name: &str) -> Result<Option<String>> {
        let Some(at) = self.0.iter().position(|a| a == name) else {
            return Ok(None);
        };
        self.0.remove(at);
        self.0
            .remove(at)
            .map(Some)
            .ok_or_else(|| format!("{name} needs a value"))
    }

    fn required(&mut self, name: &str) -> Result<String> {
        self.option(name)?
            .ok_or_else(|| format!("{name} is required"))
    }

    fn done(&self) -> Result<()> {
        match self.0.front() {
            Some(extra) => Err(format!("unexpected argument {extra}")),
            None => Ok(()),
        }
    }
}

/// Where passwords come from.
struct Secrets(Option<VecDeque<Text>>);

impl Secrets {
    fn from_fd(fd: Option<String>) -> Result<Self> {
        let Some(fd) = fd else { return Ok(Self(None)) };
        let fd: u32 = fd.parse().map_err(|_| "--password-fd needs a number")?;
        let mut all = String::new();
        fs::File::open(format!("/proc/self/fd/{fd}"))
            .and_then(|mut f| f.read_to_string(&mut all))
            .map_err(|e| format!("cannot read --password-fd: {e}"))?;
        let all = Text::new(all);
        Ok(Self(Some(all.expose().lines().map(Text::new).collect())))
    }

    fn read(&mut self, prompt: &str) -> Result<Text> {
        match &mut self.0 {
            Some(lines) => lines
                .pop_front()
                .ok_or_else(|| format!("--password-fd has no line for: {prompt}")),
            None => rpassword::prompt_password(format!("{prompt}: "))
                .map(Text::new)
                .map_err(|e| e.to_string()),
        }
    }

    /// A new password, asked twice at a terminal.
    fn new_one(&mut self, prompt: &str) -> Result<Text> {
        let first = self.read(prompt)?;
        if self.0.is_none() && self.read("Again")? != first {
            return Err("the two passwords differ".to_owned());
        }
        Ok(first)
    }
}

struct Daemon {
    stream: UnixStream,
    next: u64,
}

impl Daemon {
    fn connect() -> Result<Self> {
        let stream = client::connect(Role::App).map_err(|e| format!("cannot reach voultd: {e}"))?;
        Ok(Self { stream, next: 0 })
    }

    fn receive(&mut self) -> Result<ServerMessage<Reply>> {
        voult_proto::read(&mut self.stream, MAX_APP)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "voultd closed the connection".to_owned())
    }

    fn ask(&mut self, request: Request) -> Result<Reply> {
        self.next += 1;
        voult_proto::write(
            &mut self.stream,
            &Envelope {
                id: self.next,
                body: request,
            },
        )
        .map_err(|e| e.to_string())?;
        loop {
            match self.receive()? {
                ServerMessage::Reply { id, result } if id == self.next => {
                    return result.map_err(|e| format!("{e} [{:?}]", e.code));
                }
                _ => {}
            }
        }
    }

    /// Sends and prints what comes back, except a bare `Done`.
    fn run(&mut self, request: Request) -> Result<()> {
        match self.ask(request)? {
            Reply::Done => Ok(()),
            reply => print(&reply),
        }
    }
}

fn print(value: &impl serde::Serialize) -> Result<()> {
    let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    writeln!(std::io::stdout(), "{text}").map_err(|e| e.to_string())
}

fn id<T: serde::de::DeserializeOwned>(text: String) -> Result<T> {
    serde_json::from_value(Value::String(text.clone())).map_err(|_| format!("{text} is not an id"))
}

fn ids<T: serde::de::DeserializeOwned>(args: &mut Args) -> Result<Vec<T>> {
    let mut all = vec![id(args.next("an id")?)?];
    while let Some(next) = args.0.pop_front() {
        all.push(id(next)?);
    }
    Ok(all)
}

/// Saves a recovery file without overwriting anything, readable only by us.
fn save_recovery(path: &str, reply: Reply) -> Result<()> {
    let Reply::RecoveryFile { file, .. } = reply else {
        return Err("expected a recovery file".to_owned());
    };
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .and_then(|mut out| out.write_all(file.expose()).and_then(|()| out.sync_all()))
        .map_err(|e| format!("cannot write {path}: {e}"))
}

fn read_file(path: &str) -> Result<voult_proto::Bytes> {
    fs::read(path)
        .map(voult_proto::Bytes::new)
        .map_err(|e| format!("cannot read {path}: {e}"))
}

/// The daemon reads and writes these itself, from its own directory.
fn absolute(path: String) -> Result<String> {
    let path = std::path::absolute(Path::new(&path)).map_err(|e| e.to_string())?;
    path.into_os_string()
        .into_string()
        .map_err(|_| "the path is not UTF-8".to_owned())
}

fn fields(
    args: &mut Args,
    secrets: &mut Secrets,
    daemon: &mut Daemon,
) -> Result<BTreeMap<String, Input>> {
    let mut fields = BTreeMap::new();
    let text = |value: String| Input::Text(Text::new(value));
    for (flag, field) in [
        ("--title", items::TITLE),
        ("--username", items::USERNAME),
        ("--notes", items::NOTES),
    ] {
        if let Some(value) = args.option(flag)? {
            fields.insert(field.to_owned(), text(value));
        }
    }
    let mut urls = Vec::new();
    while let Some(url) = args.option("--url")? {
        urls.push(url);
    }
    if !urls.is_empty() {
        fields.insert(items::URLS.to_owned(), Input::Urls(urls));
    }
    if args.flag("--note") {
        fields.insert(items::TYPE.to_owned(), text("note".to_owned()));
    }
    if let Some(folder) = args.option("--folder")? {
        fields.insert(items::FOLDER.to_owned(), Input::Folder(Some(id(folder)?)));
    }
    while let Some(field) = args.option("--clear")? {
        fields.insert(field, Input::Clear);
    }
    if args.flag("--generate") {
        let Reply::Password(password) = daemon.ask(Request::Generate {
            options: Options::default(),
        })?
        else {
            return Err("expected a password".to_owned());
        };
        fields.insert(items::PASSWORD.to_owned(), Input::Text(password));
    }
    if args.flag("--password") {
        fields.insert(
            items::PASSWORD.to_owned(),
            Input::Text(secrets.read("Item password")?),
        );
    }
    Ok(fields)
}

fn run(mut args: Args) -> Result<()> {
    let mut secrets = Secrets::from_fd(args.option("--password-fd")?)?;
    let command = args.next("a command")?;
    if matches!(command.as_str(), "help" | "-h" | "--help") {
        println!("{USAGE}");
        return Ok(());
    }
    let mut daemon = Daemon::connect()?;
    let request = match command.as_str() {
        "status" => Request::Status,
        "lock" => Request::Lock,
        "quit" => Request::Quit,
        "unlock" => Request::Unlock {
            password: secrets.read("Master password")?,
        },
        "list" => Request::List,
        "show" => Request::Item {
            item: id(args.next("an id")?)?,
        },
        "reveal" => {
            let version = args
                .option("--version")?
                .map_or(Ok(0), |v| v.parse().map_err(|_| "bad --version"))?;
            let item = id(args.next("an id")?)?;
            let field = args
                .0
                .pop_front()
                .unwrap_or_else(|| items::PASSWORD.to_owned());
            Request::Reveal {
                item,
                field,
                version,
            }
        }
        "add" | "edit" => {
            let item = if command == "edit" {
                Some(id(args.next("an id")?)?)
            } else {
                None
            };
            let fields = fields(&mut args, &mut secrets, &mut daemon)?;
            Request::Save { item, fields }
        }
        "trash" => Request::Trash {
            items: ids(&mut args)?,
        },
        "restore" => Request::Restore {
            items: ids(&mut args)?,
        },
        "purge" => Request::Purge {
            items: ids(&mut args)?,
        },
        "folders" => match args.0.pop_front().as_deref() {
            None => {
                let Reply::List(list) = daemon.ask(Request::List)? else {
                    return Err("expected a list".to_owned());
                };
                return print(&list.folders);
            }
            Some("add") => Request::SaveFolder {
                folder: None,
                name: args.next("a name")?,
            },
            Some("rename") => Request::SaveFolder {
                folder: Some(id(args.next("an id")?)?),
                name: args.next("a name")?,
            },
            Some("trash") => Request::TrashFolder {
                folder: id(args.next("an id")?)?,
            },
            Some(other) => return Err(format!("unknown folders command {other}")),
        },
        "passwd" => Request::ChangePassword {
            current: secrets.read("Current password")?,
            new: secrets.new_one("New password")?,
        },
        "reset-password" => Request::ResetPassword {
            file: read_file(&args.required("--recovery-file")?)?,
            new: secrets.new_one("New password")?,
        },
        "devices" => match args.0.pop_front().as_deref() {
            None => Request::Devices,
            Some("rename") => Request::RenameDevice {
                device: id(args.next("an id")?)?,
                name: args.next("a name")?,
            },
            Some("remove") => Request::RemoveDevice {
                device: id(args.next("an id")?)?,
            },
            Some(other) => return Err(format!("unknown devices command {other}")),
        },
        "move" => {
            let folder = args.required("--folder")?;
            let folder = match folder.as_str() {
                "none" => None,
                _ => Some(id(folder)?),
            };
            Request::MoveItems {
                items: ids(&mut args)?,
                folder,
            }
        }
        "join" => match args.next("start, confirm, cancel or finish")?.as_str() {
            "start" => Request::StartJoin {
                mailbox: args.flag("--mailbox"),
                device_name: args.required("--device")?,
            },
            "confirm" => Request::ConfirmJoin,
            "cancel" => Request::CancelJoin,
            "finish" => Request::FinishJoin {
                password: secrets.read("Master password")?,
            },
            other => return Err(format!("unknown join command {other}")),
        },
        "nearby" => Request::AllowNearby {
            on: match args.next("on or off")?.as_str() {
                "on" => true,
                "off" => false,
                other => return Err(format!("expected on or off, not {other}")),
            },
        },
        "allow" | "deny" => {
            let Reply::Status(status) = daemon.ask(Request::Status)? else {
                return Err("expected a status".to_owned());
            };
            let prompt = status.join.ok_or("no computer is asking to join")?;
            print(&prompt)?;
            Request::AnswerJoin {
                session: prompt.session,
                allow: command == "allow",
            }
        }
        "mailbox" => {
            let target = args.next("drive, dropbox, folder:PATH or disconnect")?;
            args.done()?;
            let provider = match target.as_str() {
                "drive" => Provider::Drive,
                "dropbox" => Provider::Dropbox,
                "disconnect" => return daemon.run(Request::DisconnectMailbox),
                folder => {
                    let path = folder
                        .strip_prefix("folder:")
                        .ok_or_else(|| format!("unknown mailbox {folder}"))?;
                    // The folder's path travels as the sign-in "code".
                    let code = Text::new(absolute(path.to_owned())?);
                    daemon.ask(Request::ConnectMailbox {
                        provider: Provider::Folder,
                    })?;
                    return daemon.run(Request::MailboxCode { code });
                }
            };
            return daemon.run(Request::ConnectMailbox { provider });
        }
        "mailbox-code" => Request::MailboxCode {
            code: secrets.read("Code")?,
        },
        "sync" => Request::SyncNow,
        "restore-vault" => {
            let file = read_file(&args.required("--recovery-file")?)?;
            let device_name = args.required("--device")?;
            let partial = args.flag("--partial");
            args.done()?;
            let password = secrets.new_one("New password")?;
            // Setup belongs to this connection, as for `create`.
            daemon.ask(Request::PrepareRestore {
                file,
                device_name,
                password,
                partial,
            })?;
            return daemon.run(Request::CommitSetup);
        }
        "take-back" => {
            let file = read_file(&args.required("--recovery-file")?)?;
            let mut keep = Vec::new();
            while let Some(device) = args.option("--keep")? {
                keep.push(id(device)?);
            }
            let mut history = Vec::new();
            while let Some(device) = args.option("--history")? {
                history.push(id(device)?);
            }
            Request::TakeBackControl {
                file,
                keep,
                history,
                password: secrets.read("Master password")?,
            }
        }
        "take-back-choices" => {
            let Reply::Status(status) = daemon.ask(Request::Status)? else {
                return Err("expected a status".to_owned());
            };
            let removed = status.state == VaultState::Removed;
            Request::TakeBackChoices {
                password: removed
                    .then(|| secrets.read("Master password"))
                    .transpose()?,
            }
        }
        "dismiss-undone" => Request::DismissTakeBackUndone,
        "start-over" => Request::StartOver,
        "generate" => {
            let mut options = Options::default();
            if let Some(length) = args.option("--length")? {
                options.length = length.parse().map_err(|_| "bad --length")?;
            }
            Request::Generate { options }
        }
        "copied" => Request::Copied {
            text: secrets.read("Copied text")?,
        },
        "settings" => {
            let idle = args.option("--idle")?;
            let clipboard = args.option("--clear-clipboard")?;
            if idle.is_none() && clipboard.is_none() {
                Request::Settings
            } else {
                let Reply::Settings(mut settings) = daemon.ask(Request::Settings)? else {
                    return Err("expected settings".to_owned());
                };
                if let Some(idle) = idle {
                    settings.idle_minutes = match idle.as_str() {
                        "never" => None,
                        minutes => Some(minutes.parse().map_err(|_| "bad --idle")?),
                    };
                }
                if let Some(seconds) = clipboard {
                    settings.clear_clipboard_seconds =
                        seconds.parse().map_err(|_| "bad --clear-clipboard")?;
                }
                Request::SetSettings { settings }
            }
        }
        "create" => {
            let name = args.required("--name")?;
            let device_name = args.required("--device")?;
            let path = args.required("--recovery-file")?;
            args.done()?;
            let password = secrets.new_one("Master password")?;
            // Setup belongs to this connection, and nothing is written until the
            // recovery file is safely on disk.
            let file = daemon.ask(Request::PrepareVault {
                name,
                device_name,
                password,
            })?;
            save_recovery(&path, file)?;
            return daemon.run(Request::CommitSetup);
        }
        "recovery-file" => {
            let out = args.required("--out")?;
            let old = args.option("--old")?.map(|p| read_file(&p)).transpose()?;
            args.done()?;
            let file = daemon.ask(Request::PrepareRecoveryFile { old })?;
            save_recovery(&out, file)?;
            return daemon.run(Request::CommitRecoveryFile);
        }
        "import" => {
            let commit = args.flag("--commit");
            let include_duplicates = args.flag("--include-duplicates");
            let recovery = args.option("--recovery-file")?;
            let recovery = recovery.map(|p| read_file(&p)).transpose()?;
            let path = absolute(args.next("a path")?)?;
            args.done()?;
            daemon.run(Request::PreviewImport { path, recovery })?;
            return daemon.run(if commit {
                Request::CommitImport { include_duplicates }
            } else {
                Request::CancelImport
            });
        }
        "export" => {
            let kind = if args.flag("--csv") {
                ExportKind::Csv
            } else {
                ExportKind::Voult
            };
            let path = absolute(args.next("a path")?)?;
            Request::Export {
                path,
                kind,
                password: secrets.read("Master password")?,
                overwrite: false,
            }
        }
        "raw" => serde_json::from_str(&args.next("a request")?)
            .map_err(|e| format!("bad request: {e}"))?,
        "watch" => {
            args.done()?;
            daemon.ask(Request::Subscribe)?;
            loop {
                if let ServerMessage::Event(event) = daemon.receive()? {
                    print(&event)?;
                }
            }
        }
        other => return Err(format!("unknown command {other}\n\n{USAGE}")),
    };
    args.done()?;
    daemon.run(request)
}

fn main() -> ExitCode {
    if let Err(error) = harden::no_core_dumps() {
        eprintln!("warning: crash dumps stay on: {error}");
    }
    match run(Args(std::env::args().skip(1).collect())) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}
