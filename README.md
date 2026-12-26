# Voult

A password manager for Linux that keeps your logins on your own computers. There is no account and no Voult server.

**Voult is a beta. Nobody outside the project has reviewed its security.** Keep that in mind before you trust it with passwords you cannot afford to lose or leak.

## How it works

- A background program (`voultd`) holds the encrypted vault. The app, the tray icon and the browser extension are windows onto it. Unlock once and all of them are unlocked. Lock one and all are locked.
- Every computer has a full copy and works offline.
- Computers on the same network sync directly. For computers that are never on together, Voult can leave encrypted changes in your own Google Drive or Dropbox. The provider cannot read them.
- A recovery file, saved when you create the vault, opens it if you forget the master password.

It stores logins and notes in folders, fills logins in Chrome-based browsers, keeps password history, and imports from Chrome, Bitwarden and 1Password. It does not do one-time codes or passkeys. There is no macOS, Windows or phone app.

## What it protects against, and what it cannot

| Somebody who | Can |
|---|---|
| Copies the disk of a powered-off or locked computer | Only try to guess your master password. Each guess is deliberately slow (Argon2id) |
| Gets into your Drive or Dropbox | See file sizes and times, delete or hold back files. Not read or forge them |
| Has your recovery file and your Drive, Dropbox or disk | Read your vault |
| Is on the same network | See that Voult is there. Not connect |
| Gives you a malicious web page | Get a login only if you pick one for that address |
| Takes over the browser extension | Ask for logins while Voult is unlocked. Not export, change the password or manage computers |
| Runs malware as you while Voult is unlocked | Read your vault. Voult does not defend against this |

Also know this:

- Removing a lost computer stops it getting anything new. It keeps what it already had. Change the passwords that matter.
- After removing a stolen computer, sign it out of Drive or Dropbox too. While it can still reach that folder it can push your other computers out until you use the recovery file.
- A thief who has one of your computers **unlocked** can also push the others out. The recovery file takes control back.
- A new computer that restores from Drive or Dropbox alone cannot tell whether it was given old data.
- "Delete permanently" removes an item from Voult, but its encrypted bytes stay in the history.
- Clipboard history tools may keep a copy of what you copy.
- Lose the recovery file and forget the password, or lose every computer without Drive or Dropbox set up, and the vault is gone. Nobody can reset it.

## Install

You need Ubuntu 24.04 or newer, or a Debian release with libraries at least as new, and a Vulkan driver. GNOME is what gets tested. Download the `.deb` and its `SHA256SUMS` files from the releases page (TODO-USER: link; also say where to get the key fingerprint).

```sh
gpg --import voult-release-key.asc
gpg --verify SHA256SUMS.asc SHA256SUMS && sha256sum -c SHA256SUMS
sudo apt install ./voult_*.deb
```

Open **Voult** from your applications. It also starts, locked, at each login. On GNOME the tray icon needs the AppIndicator extension. Removing the package keeps your vault in `~/.local/share/voult`.

## Browser extension

The extension is not part of the `.deb`. Get it from TODO-USER (extension store link), or build it and load it yourself (below). It needs the Voult app and stores no vault.

It works in Chrome and Chromium, and is set up for Brave, Edge and Vivaldi too. Only Chrome is covered by the automated tests. Browsers installed as Snap or Flatpak cannot use it.

The first time, Voult asks whether to allow the browser. Then click a sign-in field, or press Ctrl+Shift+L. Voult never fills on page load and never submits.

## First steps

1. Open Voult and choose **Create a new vault**.
2. Choose a master password of at least 8 characters. Longer is much better.
3. Save the recovery file. Nothing is stored until you do.
4. Optionally connect Drive or Dropbox and add the browser extension.

Voult locks when the screen locks, when the computer sleeps, after 15 idle minutes (changeable) and when you press Ctrl+L.

## A second computer

1. On the first computer, unlock Voult. To connect over the network, open **Devices** and choose **Add a computer**.
2. On the new computer, choose **I already have Voult on another computer**, then the network or your Drive or Dropbox.
3. Both show a six-digit number. If they match, allow it on the first computer and confirm on the new one.
4. Type your master password on the new computer.

Only allow a request while you are setting up a computer.

## Recovery file

A one-page PDF that opens your vault without the master password. Keep it somewhere safe, and not in the Drive or Dropbox account Voult syncs with.

- **Forgot the password:** choose **Forgot password?** on the unlock window.
- **Lost every computer:** choose **Restore from a recovery file** and sign in to Drive or Dropbox.
- **File lost or seen by somebody:** make a new one in Settings. If you no longer have the old one and somebody else may, start a new vault instead: the old file can still take over.

## Build from source

You need Linux, [rustup](https://rustup.rs) (the version is pinned in `rust-toolchain.toml`) and:

```sh
sudo apt install libxkbcommon-dev libxkbcommon-x11-dev libwayland-dev libxcb1-dev libfontconfig-dev libfreetype-dev
cargo build --release -p voultd -p voult-app -p voult-tray -p voult-browser-host
target/release/voult-app          # starts voultd itself; uses your real data folder
```

A package (needs `dpkg-dev` and `python3`): `packaging/linux/build-deb.sh`, then find it in `target/deb/`.

Drive and Dropbox are offered only if the build had `VOULT_GOOGLE_CLIENT_ID`, `VOULT_GOOGLE_CLIENT_SECRET` and `VOULT_DROPBOX_APP_KEY` set (your own OAuth apps).

The extension (Node 22.18 or newer):

```sh
cd apps/extension && npm ci && npm run build
../../target/release/voult-browser-host --install    # only needed without the .deb
```

Then open `chrome://extensions`, turn on Developer mode, choose **Load unpacked** and pick `apps/extension/dist`.

## More

- [Design and threat model](plans/local-first-redesign.md)
- [What a hostile party can still do](crates/voult-core/DESIGN.md), section 9
- [Browser extension](apps/extension/README.md)
- [For contributors and coding agents](AGENTS.md)

Licence: TODO-USER (none chosen yet; all rights reserved). Contact and security reports: TODO-USER.
