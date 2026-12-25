# Voult Extension: store listing draft

## Basics

- **Name:** Voult
- **Short description:** Fill and save your logins with the Voult app on this computer.
- **Category:** Productivity
- **Requires:** the Voult desktop app (Linux). Browsers installed as Snap or
  Flatpak packages are not supported.

## Long description (draft)

Voult is a password manager that keeps your logins on your own computers. This
extension connects your browser to the Voult app: it suggests logins when you
click a sign-in field, offers to save or update them after you sign in,
generates passwords for new accounts, and remembers which account you use with
"Continue with Google" and similar buttons. Unlocking the app unlocks the
extension, and you never type your master password in the browser.

The extension keeps no copy of your vault.

## Permission justifications

| Permission | Why |
|---|---|
| `nativeMessaging` | Talk to the Voult app on this computer. |
| `storage` | A random id for this browser profile, so the app can approve it, and the popup's folder filter for the session. |
| `activeTab` | When you open the popup or press the shortcut, see which site the tab is on. |
| `scripting` | At that moment, identify the tab's current document so a login is filled only there. |
| Content scripts on `https://*/*` and local `http` addresses | Find sign-in fields, show suggestions and the save card. Top frame only. |

No host permissions, `cookies`, `webRequest`, `tabs` or
`web_accessible_resources`.

## Privacy

- No analytics, telemetry, remote code or network requests.
- Stored in the browser: the random browser id and, for the session, a folder id.
- Passwords pass through the extension only to fill a field, show or copy one
  you asked for, or save one you just submitted. They are never written to
  browser storage.
- Data goes only to the Voult app on the same computer.

## Release checklist

1. `npm test`, `npm run build` and `scripts/test-desktop/test_extension.py` pass.
2. The manual checks in `README.md` pass.
3. `manifest.json` version matches the listing.
4. The store's extension id is added to the host's allowed origins
   (`crates/voult-browser-host`), and the `key` is removed from the store upload
   if the store assigns its own.
