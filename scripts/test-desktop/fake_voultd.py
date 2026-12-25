#!/usr/bin/env python3
"""An in-memory `voultd` for developing and testing the app.

Speaks the app protocol of `crates/voult-proto` on
`$XDG_RUNTIME_DIR/voult/daemon.sock`. Nothing is stored; the vault is seeded
with invented data. The password is "correct horse battery".

    XDG_RUNTIME_DIR=/tmp/x python3 -B fake_voultd.py --state unlocked

Tests drive it through a second socket, `voult/fake.sock`, one JSON object per
line, answered with one line:

    {"cmd": "lock"} {"cmd": "unlock"} {"cmd": "join"} {"cmd": "join_gone"}
    ("lock" takes "by": "user" (the default), "idle", "screen" or "sleep")
    {"cmd": "never", "sites": [...]}  (the "Never for this site" list)
    {"cmd": "browser"} {"cmd": "sync", "state": "waiting"} {"cmd": "remove"}
    {"cmd": "recovery_lost"}  (the recovery file stopped working)
    {"cmd": "take_back_undone"}  (a "Take back control" stopped counting)
    {"cmd": "sign_in", "mode": "ok"|"code"|"fail"|"hang"}  (what the next
    `connect_mailbox` leads to; "code" is finished by `mailbox_code`)
    {"cmd": "joining", "progress": {"step": "failed", "reason": "refused"}}
    ("join" takes a "device_name", "browser" a "name"; "join_expire" drops the
    request without saying so)
    {"cmd": "notice", "notice": "device_added", "device_name": "Laptop"}
    {"cmd": "notice", "notice": "recovery_file_replaced", "device_name": "Desk", "at_ms": 0}
    {"cmd": "delay", "do": "unlock", "seconds": 2}
    {"cmd": "fail", "do": "list", "code": "storage", "message": "..."}
    {"cmd": "log"}    -> requests seen so far (names and safe arguments)
    {"cmd": "state"}  -> {"state": ..., "items": n}
    {"cmd": "quit"}
"""

import argparse
import copy
import hashlib
import json
import os
import random
import secrets
import socket
import string
import struct
import sys
import threading
import time

PASSWORD = "correct horse battery"
MIN_PASSWORD = 8
RECOVERY_MARK = b"VOULT-RECOVERY-V2"
# Opens only part of the vault: the account lost something.
INCOMPLETE_MARK = b"VOULT-INCOMPLETE"
# A replaced file that can only remove computers: it restores nothing.
OLDER_MARK = b"VOULT-OLDER-FILE"
DAY = 86_400_000


def now_ms():
    return int(time.time() * 1000)


def hex_id(seed, length=16):
    return hashlib.sha256(seed.encode()).hexdigest()[: length * 2]


class Refused(Exception):
    def __init__(self, code, message):
        self.code, self.message = code, message


def done():
    return {"is": "done"}


def reply(kind, value):
    return {"is": kind, "with": value}


# -- seeded vault --------------------------------------------------------

FOLDERS = ["Personal", "Work", "Family and shared household accounts", "Unicode \u65e5\u672c\u8a9e"]

SITES = [
    ("GitHub", "sam@example.com", "github.com", 0), ("Bank", "sam.w", "bank.example", 0),
    ("Mail", "sam@example.com", "mail.example", 0), ("Train tickets", "samw", "trains.example", 0),
    ("A very long title that goes on and on until it cannot possibly fit in the list column",
     "an.equally.long.username+with-suffix@subdomain.very-long-domain.example", "long.example", 1),
    ("Jira", "sam@work.example", "jira.work.example", 1), ("Figma", "sam@gmail.example", "figma.com", 1),
    ("VPN", "swinters", "vpn.work.example", 1), ("Payroll", "sam.winters", "payroll.example", 1),
    ("\u00dcbersetzer M\u00fcller & S\u00f6hne", "j\u00fcrgen@beispiel.example", "uebersetzer.example", 3),
    ("\u65e5\u672c\u306e\u9280\u884c", "\u5c71\u7530", "ginko.example.jp", 3),
    ("\U0001F3B5 Music", "listener", "music.example", 0), ("Streaming", "family@example.com", "stream.example", 2),
    ("School portal", "parent", "school.example", 2), ("Energy supplier", "4471-2231", "energy.example", 2),
    ("Water", "4471-2231", "water.example", 2), ("Insurance", "sam@example.com", "insure.example", 2),
    ("Library", "20419", "library.example", 0), ("Forum", "samwise", "forum.example", None),
    ("Wi-Fi router", "admin", "192.168.1.1", None), ("Airline", "sam@example.com", "fly.example", 0),
    ("Hotel", "sam@example.com", "stay.example", 0), ("Pharmacy", "sam@example.com", "pharmacy.example", 2),
    ("Gym", "sam@example.com", "gym.example", None), ("Recipes", "cook", "recipes.example", None),
    ("Shop", "sam@example.com", "shop.example", 0), ("Second shop", "sam@example.com", "shop.example", 0),
    ("Cloud storage", "sam@example.com", "cloud.example", 1), ("Domain registrar", "sam", "domains.example", 1),
    ("Server root", "root", "server.example", 1), ("Social", "@samw", "social.example", 0),
    ("News", "sam@gmail.example", "news.example", 0), ("Game", "xX_sam_Xx", "game.example", None),
    ("Photo printing", "sam@example.com", "prints.example", 2), ("Charity", "sam@example.com", "give.example", 0),
]

NOTES = [("Library card", 0), ("Passport numbers", 2), ("Spare key code", None), ("Door alarm", 2)]


class Vault:
    def __init__(self, count=None):
        self.name = "Sam's vault"
        self.folders = [{"id": hex_id("folder" + n), "name": n} for n in FOLDERS]
        self.items = {}
        for i, (title, user, host, folder) in enumerate(SITES):
            sso = [{"provider": "google", "account": "sam@gmail.example"}] if title in ("Figma", "News") else []
            self.add("login", title, user, ["https://%s/login" % host], folder, sso=sso,
                     password="" if title == "News" else "pw-%02d-Xy7!quartz" % i, age=i)
        for i, (title, folder) in enumerate(NOTES):
            self.add("note", title, "", [], folder, notes="Line one of %s\nLine two" % title.lower(), age=40 + i)
        github = self.find("GitHub")
        github["history"]["password"] = [("pw-00-Xy7!quartz", now_ms() - DAY, "Laptop"),
                                        ("rival-Pa55word", now_ms() - DAY - 60_000, "Desktop"),
                                        ("old-password", now_ms() - 90 * DAY, "Laptop")]
        github["rivals"] = [1]
        github["notes"] = "Recovery codes are in the safe."
        shop, second = self.find("Shop"), self.find("Second shop")
        second["duplicate_of"] = shop["id"]
        for title in ("Old mail", "Closed account"):
            self.add("login", title, "sam@example.com", ["https://old.example"], None,
                     password="gone", age=200)["trashed"] = True
        if count is not None:
            self.items = {}
            for i in range(count):
                self.add("login", "Login %04d" % (i + 1), "user%d@example.com" % (i + 1),
                         ["https://site%d.example" % i], i % 4, password="p%d" % i, age=i % 300)

    def add(self, kind, title, username, urls, folder, sso=(), password="", notes="", age=0):
        item = {
            "id": secrets.token_hex(16), "kind": kind, "title": title, "username": username,
            "urls": urls, "folder": None if folder is None else self.folders[folder]["id"],
            "sso": list(sso), "password": password, "notes": notes, "trashed": False,
            "created": now_ms() - (age + 30) * DAY, "modified": now_ms() - age * DAY,
            "history": {"password": [(password, now_ms() - age * DAY, "Laptop")]} if password else {},
            "rivals": [], "duplicate_of": None,
        }
        self.items[item["id"]] = item
        return item

    def find(self, title):
        return next(i for i in self.items.values() if i["title"] == title)

    def item(self, item_id):
        if item_id not in self.items:
            raise Refused("not_found", "That item no longer exists.")
        return self.items[item_id]

    def row(self, i):
        return {
            "id": i["id"], "kind": i["kind"], "title": i["title"], "username": i["username"],
            "urls": i["urls"], "folder": i["folder"], "sso": i["sso"],
            "has_password": bool(i["password"]), "two_versions": bool(i["rivals"]),
            "modified_ms": i["modified"],
        }

    def list(self):
        rows = sorted(self.items.values(), key=lambda i: i["title"].casefold())
        live = [self.row(i) for i in rows if not i["trashed"]]
        folders = [{**f, "count": sum(r["folder"] == f["id"] for r in live)} for f in self.folders]
        return {"items": live, "trash": [self.row(i) for i in rows if i["trashed"]], "folders": folders}

    def view(self, i):
        history = {
            field: [{"created_ms": at, "device_name": device} for _, at, device in versions]
            for field, versions in i["history"].items()
        }
        return {
            "row": self.row(i), "trashed": i["trashed"], "created_ms": i["created"],
            "has_notes": bool(i["notes"]), "history": history, "password_rivals": i["rivals"],
            "duplicate_of": i["duplicate_of"],
        }

    def set_field(self, i, field, value):
        if field in ("password", "notes", "username", "title") and i.get(field):
            versions = i["history"].setdefault(field, [(i[field], i["modified"], "Laptop")])
            versions.insert(0, (value, now_ms(), "Laptop"))
        i[field] = value


# -- daemon --------------------------------------------------------------


def safe_args(r):
    """What a test may know of a request: names and arguments that are not secrets.
    Shared with the proxy that records requests in front of the real daemon."""
    do = r["do"]
    safe = {k: v for k, v in r.items() if k in ("do", "item", "field", "allow", "version", "on")}
    safe.update({k: r[k] for k in {
        "rename_vault": ["name"], "rename_device": ["device", "name"], "remove_device": ["device"],
        "start_join": ["device_name", "mailbox"], "prepare_vault": ["name", "device_name"],
        "connect_mailbox": ["provider"], "set_settings": ["settings"], "remove_browser": ["browser"],
        "move_items": ["items", "folder"], "export": ["kind", "overwrite"],
        "commit_import": ["include_duplicates"], "take_back_control": ["keep", "history"],
        "remove_vault_here": ["vault"], "forget_never_site": ["origin"],
    }.get(do, []) if k in r})
    if "fields" in r:
        safe["fields"] = sorted(r["fields"])  # names only
    if do == "copied":
        safe["sha256"] = hashlib.sha256(r["text"].encode()).hexdigest()
    return safe

class Daemon:
    def __init__(self, args):
        self.lock = threading.RLock()
        self.clients = {}  # socket -> subscribed
        self.state = "locked" if args.state == "locked" else args.state
        self.locked_by = None
        self.never = ["https://bank.example", "https://forum.example"]
        self.password = PASSWORD
        self.vault = Vault(args.items)
        self.vault_id = hex_id("vault", 32)
        self.this_device = hex_id("this", 32)
        self.devices = {
            self.this_device: {"name": "Laptop", "last": now_ms(), "nearby": False, "added": now_ms() - 30 * DAY},
            hex_id("desk", 32): {"name": "Desktop in the study", "last": now_ms() - 3 * DAY, "nearby": True,
                                 "added": now_ms() - 20 * DAY},
        }
        # The recovery file is as old as the vault: every computer was a member later.
        self.recovery_made, self.recovery_lost = now_ms() - 30 * DAY, False
        self.sync = {"mailbox": None, "state": "not_backed_up", "last_ms": None, "nearby": 0,
                     "signing_in": None, "joinable_until_ms": None}
        self.sign_in, self.pending_provider, self.attempt = "ok", None, 0
        self.set_sync(args.sync)
        self.join = self.browser = self.joining = self.join_name = None
        self.join_attempt = 0
        # What was prepared and not committed, and the connection it belongs to.
        self.prepared = {}
        self.notices = []
        # Computers that were removed, and whether "Take back control" was undone.
        self.removed, self.take_back_undone = {}, False
        self.settings = {"idle_minutes": 15, "sync_nearby": True, "clear_clipboard_seconds": 30}
        self.browsers = [{"id": "b1", "name": "Chrome", "approved_ms": now_ms() - 5 * DAY}]
        self.import_preview = None
        self.delays, self.errors, self.log = {}, {}, []
        for spec in args.delay:
            name, seconds = spec.split("=")
            self.delays[name] = float(seconds)
        for spec in args.error:
            name, code = spec.split("=")
            code, _, message = code.partition(":")
            self.errors[name] = (code, message or "Something went wrong (%s)." % code)
        if args.join_prompt:
            self.join = self.join_prompt()
        if args.browser_prompt:
            self.browser = {"browser": "b2", "name": "Chromium",
                            "program": "/usr/lib/chromium/chromium"}

    def set_sync(self, name):
        states = {"synced": "drive", "syncing": "drive", "waiting": "drive", "sign_in_needed": "drive",
                  "not_backed_up": None}
        self.sync.update(state=name, mailbox=states.get(name),
                         last_ms=now_ms() - 120_000 if name == "synced" else None)

    def join_prompt(self):
        return {"session": "s1", "device_name": "MacBook", "number": "482913",
                "expires_ms": now_ms() + 600_000}

    def status(self):
        unlocked = self.state == "unlocked"
        exists = self.state != "none"
        notices = self.notices if unlocked else []
        if self.state == "removed":
            notices = [{"notice": "removed_here"}]
        return {
            "state": self.state,
            "locked_by": self.locked_by if self.state == "locked" else None,
            "vault_id": self.vault_id if exists else None,
            "vault_name": self.vault.name if unlocked else None,
            "this_device": self.this_device if exists else None,
            "recovery_file_lost": self.recovery_lost,
            "recovery_made_ms": None if self.recovery_lost or not exists else self.recovery_made,
            "sync": self.sync, "join": self.join, "joining": self.joining,
            "browser": self.browser, "notices": notices, "take_back_undone": self.take_back_undone,
        }

    def device_list(self, devices):
        return [{"id": k, "name": d["name"], "this": k == self.this_device, "added_ms": d["added"],
                 "last_seen_ms": d["last"], "nearby": d["nearby"]} for k, d in devices.items()]

    # -- events

    def send(self, client, message):
        data = json.dumps(message).encode()
        try:
            client.sendall(struct.pack("<I", len(data)) + data)
        except OSError:
            self.clients.pop(client, None)

    def emit(self, name, /, **with_):
        with self.lock:
            for client, subscribed in list(self.clients.items()):
                if subscribed:
                    self.send(client, {"event": {"event": name, **with_}})

    def forget_prepared(self):
        for kind in ("rotation", "import"):
            self.prepared.pop(kind, None)
        self.sync["joinable_until_ms"] = None

    def do_lock(self, by="user"):
        if self.state == "unlocked":
            self.state, self.locked_by = "locked", by
            self.forget_prepared()
            self.emit("locked")

    def do_remove(self):
        """Another computer removed this one."""
        self.state = "removed"
        self.forget_prepared()
        self.attempt += 1
        self.set_sync("not_backed_up")
        self.sync["signing_in"] = None
        self.emit("locked")
        self.emit("notice", notice="removed_here")

    def forget_vault(self):
        """Nothing of the vault is left on this computer."""
        self.state, self.vault, self.notices, self.never = "none", Vault(0), [], []
        self.join = self.browser = None
        self.prepared, self.browsers, self.removed = {}, [], {}
        self.recovery_lost, self.take_back_undone = False, False
        self.set_sync("not_backed_up")
        self.sync.update(signing_in=None, joinable_until_ms=None, nearby=0)

    def check_new_password(self, password):
        if len(password) < MIN_PASSWORD:
            raise Refused("invalid", "Use at least 8 characters for the password.")

    def take_prepared(self, kind, client):
        owner, value = self.prepared.get(kind, (None, None))
        if owner is not client:
            raise Refused("invalid", "There is nothing to finish.")
        del self.prepared[kind]
        return value

    def do_unlock(self):
        if self.state in ("locked", "none"):
            self.state = "unlocked"
            self.emit("unlocked")

    def need_unlocked(self):
        if self.state != "unlocked":
            raise Refused("locked", "Voult is locked.")

    def check_password(self, password):
        if password != self.password:
            raise Refused("wrong_password", "Wrong password.")

    def check_recovery(self, data):
        if RECOVERY_MARK not in bytes(data):
            raise Refused("recovery_file", "That is not the recovery file for this vault.")

    def recovery_file(self):
        return reply("recovery_file", {
            "file": list(b"%PDF-1.4\n% " + RECOVERY_MARK + b" fake\n%%EOF\n"),
            "name": "Voult recovery file.pdf"})

    # -- requests

    OPEN = {"check_recovery_file", "prompt_seen", "subscribe", "status", "activity", "quit", "lock", "unlock", "reset_password",
            "prepare_vault", "prepare_restore", "commit_setup", "cancel_setup",
            "start_join", "confirm_join", "cancel_join", "finish_join", "strength", "generate",
            "start_over", "dismiss_take_back_undone", "remove_vault_here"}
    # What a removed computer still answers.
    REMOVED = {"subscribe", "status", "activity", "quit", "lock", "export", "start_over",
               "strength", "generate", "take_back_choices", "take_back_control", "remove_vault_here",
               "dismiss_take_back_undone", "dismiss_notice"}

    def handle(self, client, r):
        """Returns the reply; events caused by the request are sent by the caller after it."""
        do = r["do"]
        after = []
        safe = safe_args(r)
        self.log.append(safe)
        if do in self.errors:
            raise Refused(*self.errors[do])
        # A computer without a vault signs in first, to join or restore.
        before = self.state == "none" and do in (
            "connect_mailbox", "mailbox_code", "disconnect_mailbox", "cancel_sign_in")
        if self.state == "removed":
            if do not in self.REMOVED:
                raise Refused("not_member", "This computer was removed from the vault.")
        elif do not in self.OPEN and not before:
            # Refusing a browser needs no open vault; allowing it does.
            if not (do == "answer_browser" and not r["allow"]):
                self.need_unlocked()
        v = self.vault
        if do == "subscribe":
            self.clients[client] = True
        elif do == "status":
            return reply("status", self.status()), after
        elif do in ("activity", "copied", "sync_now", "quit"):
            pass
        elif do == "unlock":
            if self.state == "none":
                raise Refused("no_vault", "There is no vault on this computer yet.")
            self.check_password(r["password"])
            if self.state == "locked":
                self.state = "unlocked"
                after.append(("unlocked", {}))
        elif do == "prompt_seen":
            pass
        elif do == "check_recovery_file":
            self.check_recovery(r["file"])
            if self.state == "none" and OLDER_MARK in bytes(r["file"]):
                raise Refused("recovery_file", "That older recovery file can no longer restore this "
                              "vault. Use your newest one; without it, export from a computer that "
                              "still has the vault and start a new one.")
            if self.state == "none" and not self.sync["mailbox"]:
                raise Refused("sign_in", "Connect Drive or Dropbox first.")
            if self.state == "none" and INCOMPLETE_MARK in bytes(r["file"]):
                raise Refused("incomplete", "Part of your vault is missing from this account.")
        elif do == "lock":
            if self.state == "unlocked":
                self.state, self.locked_by = "locked", "user"
                self.forget_prepared()
                after.append(("locked", {}))
        elif do == "change_password":
            self.check_new_password(r["new"])
            self.check_password(r["current"])
            self.password = r["new"]
        elif do == "reset_password":
            self.check_new_password(r["new"])
            self.check_recovery(r["file"])
            self.password = r["new"]
            self.state = "unlocked"
            after.append(("unlocked", {}))
        elif do in ("prepare_vault", "prepare_restore"):
            if self.state != "none":
                raise Refused("vault_exists", "This computer already has a vault.")
            self.check_new_password(r["password"])
            if do == "prepare_restore":
                self.check_recovery(r["file"])
                if not self.sync["mailbox"]:
                    raise Refused("sign_in", "Connect the account your vault syncs with first.")
                if INCOMPLETE_MARK in bytes(r["file"]) and not r["partial"]:
                    raise Refused("incomplete", "Part of your vault is missing from this account.")
                self.prepared["setup"] = (client, ("Restored vault", r["device_name"], r["password"]))
            else:
                self.prepared["setup"] = (client, (r["name"], r["device_name"], r["password"]))
                return self.recovery_file(), after
        elif do == "commit_setup":
            name, device, self.password = self.take_prepared("setup", client)
            self.vault = Vault(0)
            self.vault.name = name
            self.recovery_made, self.recovery_lost = now_ms(), False
            self.devices = {self.this_device: {"name": device, "last": now_ms(), "nearby": False,
                                               "added": self.recovery_made}}
            self.state = "unlocked"
            after.append(("unlocked", {}))
        elif do == "cancel_setup":
            if self.prepared.get("setup", (None,))[0] is client:
                del self.prepared["setup"]
        elif do == "list":
            return reply("list", v.list()), after
        elif do == "item":
            return reply("item", v.view(v.item(r["item"]))), after
        elif do == "reveal":
            item = v.item(r["item"])
            if r["version"]:
                versions = item["history"].get(r["field"], [])
                if r["version"] >= len(versions):
                    raise Refused("not_found", "That version no longer exists.")
                return reply("secret", versions[r["version"]][0]), after
            return reply("secret", item.get(r["field"], "")), after
        elif do == "save":
            self.check_account(v.item(r["item"]) if r["item"] else {}, r["fields"])
            item = v.item(r["item"]) if r["item"] else v.add("login", "", "", [], None)
            for field, value in r["fields"].items():
                if value == "clear":
                    value = [] if field in ("urls", "sso") else None if field == "folder" else ""
                else:
                    (_, value), = value.items()
                if field == "urls":  # as the daemon, which takes a bare host as https
                    value = [u if "://" in u else "https://" + u for u in value]
                if field == "type":
                    item["kind"] = value
                else:
                    v.set_field(item, field, value)
            account = next((m["account"] for m in item["sso"] if m["account"]), "")
            if {"username", "sso"} & set(r["fields"]) and not item["username"].strip() and account:
                v.set_field(item, "username", account)
            item["modified"] = now_ms()
            after.append(("vault_changed", {}))
            return reply("id", item["id"]), after
        elif do in ("trash", "restore", "purge"):
            for item_id in r["items"]:
                if do == "purge":
                    v.items.pop(item_id, None)
                else:
                    v.item(item_id)["trashed"] = do == "trash"
            after.append(("vault_changed", {}))
        elif do == "use_version":
            item = v.item(r["item"])
            item[r["field"]] = item["history"][r["field"]][r["version"]][0]
            item["rivals"] = []
            after.append(("vault_changed", {}))
        elif do == "merge":
            into, source = v.item(r["into"]), v.item(r["from"])
            into["urls"] += [u for u in source["urls"] if u not in into["urls"]]
            source["trashed"] = True
            into["duplicate_of"] = source["duplicate_of"] = None
            after.append(("vault_changed", {}))
        elif do == "move_items":
            if r["folder"] is not None and r["folder"] not in [f["id"] for f in v.folders]:
                raise Refused("not_found", "That folder no longer exists.")
            moved = [v.item(i) for i in r["items"]]
            for item in moved:
                item["folder"], item["modified"] = r["folder"], now_ms()
            after.append(("vault_changed", {}))
        elif do == "start_over":
            if self.state != "removed":
                raise Refused("invalid", "This computer was not removed.")
            self.forget_vault()
            after.append(("locked", {}))
        elif do == "remove_vault_here":
            if self.state == "none":
                raise Refused("no_vault", "There is no vault on this computer yet.")
            if r["vault"] != self.vault_id:
                raise Refused("not_found", "That vault is not on this computer any more.")
            self.forget_vault()
            after.append(("locked", {}))
        elif do == "never_sites":
            return reply("never_sites", sorted(self.never)), after
        elif do == "forget_never_site":
            if r["origin"] in self.never:
                self.never.remove(r["origin"])
                after.append(("vault_changed", {}))
        elif do == "save_folder":
            name = " ".join(r["name"].split())
            if not 1 <= len(name) <= 48:
                raise Refused("invalid", "A folder name has 1 to 48 characters.")
            folder = next((f for f in v.folders if f["id"] == r["folder"]), None)
            if any(f is not folder and f["name"].lower() == name.lower() for f in v.folders):
                raise Refused("exists", "You already have a folder with that name.")
            if not folder:
                folder = {"id": secrets.token_hex(16), "name": name}
                v.folders.append(folder)
            folder["name"] = name
            after.append(("vault_changed", {}))
            return reply("folder", folder["id"]), after
        elif do == "trash_folder":
            for item in v.items.values():
                if item["folder"] == r["folder"]:
                    item["trashed"] = True
            v.folders = [f for f in v.folders if f["id"] != r["folder"]]
            after.append(("vault_changed", {}))
        elif do == "rename_vault":
            v.name = r["name"]
            after.append(("vault_changed", {}))
        elif do == "generate":
            o = r["options"]
            sets = [s for on, s in ((o.get("lowercase", True), string.ascii_lowercase),
                                    (o.get("uppercase", True), string.ascii_uppercase),
                                    (o.get("digits", True), string.digits),
                                    (o.get("symbols", True), "!@#$%^&*-_=+")) if on]
            alphabet = "".join(sets) or string.ascii_lowercase
            return reply("password", "".join(random.choice(alphabet) for _ in range(o.get("length", 20)))), after
        elif do == "strength":
            return reply("strength", {"score": min(4, len(r["password"]) // 4)}), after
        elif do == "devices":
            return reply("devices", self.device_list(self.devices)), after
        elif do == "rename_device":
            self.devices[r["device"]]["name"] = r["name"]
        elif do == "remove_device":
            if r["device"] == self.this_device:
                raise Refused("invalid", "You cannot remove the computer you are using.")
            gone = self.devices.pop(r["device"], None)
            if gone is None:
                raise Refused("not_found", "That computer is no longer part of your vault.")
            self.removed[r["device"]] = gone
        elif do == "allow_nearby":
            self.sync["joinable_until_ms"] = now_ms() + 600_000 if r["on"] else None
            after.append(("sync_status", self.sync))
        elif do == "answer_join":
            if not self.join or self.join["session"] != r["session"]:
                raise Refused("not_found", "That request has expired.")
            if r["allow"]:
                self.devices[hex_id("joined", 32)] = {
                    "name": self.join["device_name"], "last": now_ms(), "nearby": True, "added": now_ms()}
            self.join = None
            after.append(("join_request_gone", {}))
        elif do == "start_join":
            self.join_name = r["device_name"]
            self.join_attempt += 1
            self.joining = {"step": "searching"}
            self.later(1.0, {"step": "compare", "number": "482913", "confirmed": False})
            after.append(("joining", {"progress": self.joining}))
        elif do == "confirm_join":
            if not self.joining or self.joining["step"] != "compare":
                raise Refused("invalid", "There is nothing to confirm.")
            self.joining = {**self.joining, "confirmed": True}
            after.append(("joining", {"progress": self.joining}))
            self.later(1.5, {"step": "password"})
        elif do == "cancel_join":
            self.join_attempt += 1
            self.joining = None
        elif do == "finish_join":
            if not self.joining or self.joining["step"] != "password":
                raise Refused("invalid", "There is nothing to finish.")
            self.check_password(r["password"])
            self.joining = None
            self.state = "unlocked"
            after.append(("unlocked", {}))
        elif do == "prepare_recovery_file":
            if r["old"] is not None:
                self.check_recovery(r["old"])
            self.prepared["rotation"] = (client, True)
            return self.recovery_file(), after
        elif do == "commit_recovery_file":
            self.take_prepared("rotation", client)
            self.recovery_made = now_ms()
            after.append(("vault_changed", {}))
            if self.recovery_lost:
                self.recovery_lost = False
                after.append(("recovery_file_lost", {"lost": False}))
        elif do == "cancel_recovery_file":
            self.prepared.pop("rotation", None)
        elif do == "take_back_control":
            # This computer's master password, which opens its keys.
            self.check_password(r["password"])
            self.check_recovery(r["file"])
            history = r.get("history", [])
            if any(k not in self.removed for k in history):
                raise Refused("not_found", "That no longer exists.")
            self.removed.update({k: d for k, d in self.devices.items()
                                 if k not in r["keep"] and k != self.this_device})
            self.devices = {k: d for k, d in self.devices.items() if k in r["keep"] or k == self.this_device}
            self.take_back_undone = False
            if self.state == "removed":
                self.state = "unlocked"
                after.append(("unlocked", {}))
        elif do == "take_back_choices":
            if self.state == "removed":
                if r.get("password") is None:
                    raise Refused("wrong_password", "Enter your master password.")
                self.check_password(r["password"])
            others = lambda devices: self.device_list(
                {k: d for k, d in devices.items() if k != self.this_device})
            return reply("take_back_choices",
                         {"members": others(self.devices), "removed": others(self.removed)}), after
        elif do == "dismiss_take_back_undone":
            self.take_back_undone = False
        elif do == "connect_mailbox":
            self.attempt += 1
            self.pending_provider = r["provider"]
            self.sync["signing_in"] = "code" if self.sign_in == "code" else "browser"
            if self.sign_in in ("ok", "fail"):
                self.signed_in_later(0.8, self.sign_in)
            after.append(("sync_status", self.sync))
            return reply("open_url", "https://example.invalid/oauth"), after
        elif do == "mailbox_code":
            if self.sync["signing_in"] != "code":
                raise Refused("invalid", "Nothing is waiting for a code.")
            self.connected()
            after.append(("sync_status", self.sync))
        elif do == "cancel_sign_in":
            self.attempt += 1
            self.sync["signing_in"] = None
            after.append(("sync_status", self.sync))
        elif do == "disconnect_mailbox":
            self.attempt += 1
            self.set_sync("not_backed_up")
            self.sync["signing_in"] = None
            after.append(("sync_status", self.sync))
        elif do == "settings":
            return reply("settings", self.settings), after
        elif do == "set_settings":
            self.settings = r["settings"]
        elif do == "browsers":
            return reply("browsers", self.browsers), after
        elif do == "answer_browser":
            if not self.browser or self.browser["browser"] != r["browser"]:
                raise Refused("not_found", "That request has expired.")
            if r["allow"]:
                self.browsers.append({"id": r["browser"], "name": self.browser["name"], "approved_ms": now_ms()})
                after.append(("browser_approved", {}))
            after.append(("browser_request_gone", {}))
            self.browser = None
        elif do == "dismiss_notice":
            self.notices = [n for n in self.notices if n != r["notice"]]
        elif do == "remove_browser":
            self.browsers = [b for b in self.browsers if b["id"] != r["browser"]]
        elif do == "preview_import":
            if not os.path.isfile(r["path"]):
                raise Refused("invalid", "That file could not be read.")
            source = "chrome_csv"
            with open(r["path"], "rb") as chosen:
                if chosen.read(9) == b"VOULTEXP\x01":
                    if not r.get("recovery"):
                        return {"is": "needs_recovery_file"}, after
                    if b"VOULT-RECOVERY" not in bytes(r["recovery"]):
                        raise Refused("invalid", "That is not a recovery file.")
                    source = "voult"
            self.prepared["import"] = (client, True)
            return reply("import_preview", {
                "source": source, "logins": 12, "notes": 1, "duplicates": 2,
                "skipped": [[4, "empty"], [9, "malformed"]], "unsupported": {"totp": 3}}), after
        elif do == "commit_import":
            self.take_prepared("import", client)
            for n in range(13 if r["include_duplicates"] else 11):
                v.add("login", "Imported %02d" % n, "sam", ["https://imported%d.example" % n], None, password="x")
            after.append(("vault_changed", {}))
        elif do == "cancel_import":
            self.prepared.pop("import", None)
        elif do == "export":
            self.check_password(r["password"])
            if r["kind"] == "voult" and self.recovery_lost:
                raise Refused("recovery_file", "No recovery file works for this vault now, so an "
                              "encrypted export could never be opened. Export a CSV file instead.")
            if os.path.exists(r["path"]) and not r["overwrite"]:
                raise Refused("exists", "A file with that name already exists.")
            with open(r["path"], "w") as f:
                f.write("VOULTEXP\x01 fake" if r["kind"] == "voult" else "fake export\n")
        else:
            raise Refused("protocol", "Unknown request.")
        return done(), after

    def check_account(self, item, fields):
        """One item, one account: as `one_account` in the daemon."""
        if not {"username", "sso"} & set(fields):
            return

        def after(field, empty):
            value = fields.get(field)
            if value is None:
                return item.get(field, empty)
            return empty if value == "clear" else next(iter(value.values()))
        account = next((m["account"] for m in after("sso", []) if m["account"]), "")
        username = after("username", "").strip()
        if account and username and username.casefold() != account.strip().casefold():
            raise Refused("invalid", "That username and the sign-in account are different. "
                          "Save them as two items.")

    def later(self, seconds, joining):
        attempt = self.join_attempt

        def step():
            with self.lock:
                if self.joining and attempt == self.join_attempt:
                    self.joining = joining
                    self.emit("joining", progress=joining)
        timer = threading.Timer(seconds, step)
        timer.daemon = True
        timer.start()

    def connected(self):
        self.sync.update(mailbox=self.pending_provider, state="synced", last_ms=now_ms(),
                         signing_in=None)

    def signed_in_later(self, seconds, outcome):
        attempt = self.attempt

        def step():
            with self.lock:
                if attempt != self.attempt:
                    return
                if outcome == "ok":
                    self.connected()
                else:
                    self.sync["signing_in"] = "failed"
                self.emit("sync_status", **self.sync)
        timer = threading.Timer(seconds, step)
        timer.daemon = True
        timer.start()

    def answer(self, client, envelope):
        request_id, body = envelope["id"], envelope["body"]
        do = body["do"]
        try:
            with self.lock:
                result, after = self.handle(client, copy.deepcopy(body))
                message = {"reply": {"id": request_id, "result": {"Ok": result}}}
        except Refused as e:
            message, after = {"reply": {"id": request_id, "result": {
                "Err": {"code": e.code, "message": e.message}}}}, []
        except (KeyError, IndexError, ValueError) as e:
            print("bad request %s: %r" % (do, e), file=sys.stderr)
            message, after = {"reply": {"id": request_id, "result": {
                "Err": {"code": "invalid", "message": "That did not work."}}}}, []
        # The delay is applied to the answer, after the work: a late reply.
        time.sleep(self.delays.get(do, 0))
        with self.lock:
            # Events first, as the real daemon sends them.
            for name, fields in after:
                self.emit(name, **fields)
            self.send(client, message)
        if do == "quit":
            os._exit(0)

    def serve(self, client):
        def read(n):
            data = b""
            while len(data) < n:
                part = client.recv(n - len(data))
                if not part:
                    return None
                data += part
            return data

        def message():
            head = read(4)
            body = head and read(struct.unpack("<I", head)[0])
            return json.loads(body) if body else None

        try:
            hello = message()
            if not hello or hello.get("protocol") != 1:
                return
            self.send(client, {"protocol": 1, "version": "fake"})
            with self.lock:
                self.clients[client] = False
            while (envelope := message()) is not None:
                # A thread each, so a delayed request does not hold up the others.
                if envelope["body"]["do"] in self.delays:
                    threading.Thread(target=self.answer, args=(client, envelope), daemon=True).start()
                else:
                    self.answer(client, envelope)
        except OSError:
            pass
        finally:
            with self.lock:
                self.clients.pop(client, None)
                self.prepared = {k: v for k, v in self.prepared.items() if v[0] is not client}
            client.close()

    # -- test control

    def command(self, c):
        cmd = c["cmd"]
        with self.lock:
            if cmd == "lock":
                self.do_lock(c.get("by", "user"))
            elif cmd == "unlock":
                self.do_unlock()
            elif cmd == "remove":
                self.do_remove()
            elif cmd == "never":
                self.never = list(c["sites"])
                self.emit("vault_changed")
            elif cmd == "take_back_undone":
                self.take_back_undone = True
                self.emit("take_back_undone")
            elif cmd == "recovery_lost":
                self.recovery_lost = True
                self.emit("recovery_file_lost", lost=True)
            elif cmd == "sign_in":
                self.sign_in = c["mode"]
            elif cmd == "join":
                self.join = self.join_prompt()
                self.join["device_name"] = c.get("device_name", self.join["device_name"])
                self.emit("join_request", **self.join)
            elif cmd == "join_expire":
                self.join = None  # without the event: it expired as it was answered
            elif cmd == "join_gone":
                self.join = None
                self.emit("join_request_gone")
            elif cmd == "browser":
                self.browser = {"browser": "b2", "name": c.get("name", "Chromium"),
                                "program": c.get("program", "/usr/lib/chromium/chromium")}
                self.emit("browser_request", **self.browser)
            elif cmd == "joining":
                self.joining = c["progress"]
                self.emit("joining", progress=self.joining)
            elif cmd == "sync":
                self.set_sync(c["state"])
                self.emit("sync_status", **self.sync)
            elif cmd == "notice":
                notice = {k: v for k, v in c.items() if k != "cmd"}
                self.notices.append(notice)
                self.emit("notice", **notice)
            elif cmd == "delay":
                self.delays[c["do"]] = c["seconds"]
            elif cmd == "fail":
                if c.get("code"):
                    self.errors[c["do"]] = (c["code"], c.get("message", "Something went wrong."))
                else:
                    self.errors.pop(c["do"], None)
            elif cmd == "log":
                return {"log": self.log}
            elif cmd == "state":
                return {"state": self.state, "items": sum(not i["trashed"] for i in self.vault.items.values())}
            elif cmd != "quit":
                return {"error": "unknown command"}
        return {"ok": True}

    def control(self, client):
        with client, client.makefile("rw") as f:
            for line in f:
                c = json.loads(line)
                f.write(json.dumps(self.command(c)) + "\n")
                f.flush()
                if c["cmd"] == "quit":
                    os._exit(0)


def listen(path, handler):
    if os.path.exists(path):
        os.unlink(path)
    server = socket.socket(socket.AF_UNIX)
    server.bind(path)
    os.chmod(path, 0o600)
    server.listen()

    def accept():
        while True:
            client, _ = server.accept()
            threading.Thread(target=handler, args=(client,), daemon=True).start()

    return accept


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--state", choices=["none", "locked", "unlocked", "removed"], default="locked")
    p.add_argument("--join-prompt", action="store_true")
    p.add_argument("--browser-prompt", action="store_true")
    p.add_argument("--items", type=int, help="replace the seeded items with this many logins")
    p.add_argument("--sync", default="not_backed_up",
                   choices=["not_backed_up", "synced", "syncing", "waiting", "sign_in_needed"])
    p.add_argument("--delay", action="append", default=[], metavar="REQUEST=SECONDS")
    p.add_argument("--error", action="append", default=[], metavar="REQUEST=CODE[:MESSAGE]")
    args = p.parse_args()

    runtime = os.environ.get("XDG_RUNTIME_DIR")
    if not runtime:
        sys.exit("XDG_RUNTIME_DIR is not set")
    directory = os.path.join(runtime, "voult")
    os.makedirs(directory, mode=0o700, exist_ok=True)
    daemon = Daemon(args)
    control = listen(os.path.join(directory, "fake.sock"), daemon.control)
    serve = listen(os.path.join(directory, "daemon.sock"), daemon.serve)
    threading.Thread(target=control, daemon=True).start()
    print("ready", flush=True)
    serve()


if __name__ == "__main__":
    main()
