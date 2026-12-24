#!/usr/bin/env python3
"""An in-memory `voultd` for developing and testing the app.

Speaks the app protocol of `crates/voult-proto` on
`$XDG_RUNTIME_DIR/voult/daemon.sock`. Nothing is stored; the vault is seeded
with invented data. The password is "correct horse battery".

    XDG_RUNTIME_DIR=/tmp/x python3 -B fake_voultd.py --state unlocked

Tests drive it through a second socket, `voult/fake.sock`, one JSON object per
line, answered with one line:

    {"cmd": "lock"} {"cmd": "unlock"} {"cmd": "join"} {"cmd": "join_gone"}
    {"cmd": "browser"} {"cmd": "sync", "state": "waiting"}
    ("join" takes a "device_name", "browser" a "name"; "join_expire" drops the
    request without saying so)
    {"cmd": "notice", "notice": "device_added", "device_name": "Laptop"}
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
RECOVERY_MARK = b"VOULT-RECOVERY-V2"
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
    ("Jira", "sam@work.example", "jira.work.example", 1), ("Figma", "sam@work.example", "figma.com", 1),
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
    ("News", "sam@example.com", "news.example", 0), ("Game", "xX_sam_Xx", "game.example", None),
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

class Daemon:
    def __init__(self, args):
        self.lock = threading.RLock()
        self.clients = {}  # socket -> subscribed
        self.state = "locked" if args.state == "locked" else args.state
        self.password = PASSWORD
        self.vault = Vault(args.items)
        self.vault_id = hex_id("vault", 32)
        self.this_device = hex_id("this", 32)
        self.devices = {
            self.this_device: {"name": "Laptop", "last": now_ms(), "nearby": False},
            hex_id("desk", 32): {"name": "Desktop in the study", "last": now_ms() - 3 * DAY, "nearby": True},
        }
        self.sync = {"mailbox": None, "state": "not_backed_up", "last_ms": None, "nearby": 0}
        self.set_sync(args.sync)
        self.join = self.browser = self.joining = self.setup = self.join_name = None
        self.notices = []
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
            self.browser = {"browser": "b2", "name": "Chromium"}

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
        return {
            "state": self.state,
            "vault_id": self.vault_id if exists else None,
            "vault_name": self.vault.name if unlocked else None,
            "this_device": self.this_device if exists else None,
            "sync": self.sync, "join": self.join, "joining": self.joining,
            "browser": self.browser, "notices": self.notices,
        }

    # -- events

    def send(self, client, message):
        data = json.dumps(message).encode()
        try:
            client.sendall(struct.pack("<I", len(data)) + data)
        except OSError:
            self.clients.pop(client, None)

    def emit(self, name, **with_):
        with self.lock:
            for client, subscribed in list(self.clients.items()):
                if subscribed:
                    self.send(client, {"event": {"event": name, **with_}})

    def do_lock(self):
        if self.state == "unlocked":
            self.state = "locked"
            self.emit("locked")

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

    OPEN = {"subscribe", "status", "activity", "quit", "lock", "unlock", "reset_password",
            "prepare_vault", "prepare_restore", "commit_setup", "cancel_setup",
            "start_join", "cancel_join", "finish_join", "strength", "generate"}

    def handle(self, client, r):
        """Returns the reply; events caused by the request are sent by the caller after it."""
        do = r["do"]
        after = []
        safe = {k: v for k, v in r.items() if k in ("do", "item", "field", "allow", "version", "on")}
        self.log.append(safe)
        if do in self.errors:
            raise Refused(*self.errors[do])
        if do not in self.OPEN:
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
        elif do == "lock":
            if self.state == "unlocked":
                self.state = "locked"
                after.append(("locked", {}))
        elif do == "change_password":
            self.check_password(r["current"])
            self.password = r["new"]
        elif do == "reset_password":
            self.check_recovery(r["file"])
            self.password = r["new"]
            self.state = "unlocked"
            after.append(("unlocked", {}))
        elif do == "prepare_vault":
            self.setup = (r["name"], r["device_name"], r["password"])
            return self.recovery_file(), after
        elif do == "prepare_restore":
            self.check_recovery(r["file"])
            self.setup = ("Restored vault", r["device_name"], r["password"])
        elif do == "commit_setup":
            if not self.setup:
                raise Refused("invalid", "There is nothing to finish.")
            name, device, self.password = self.setup
            self.setup = None
            self.vault = Vault(0)
            self.vault.name = name
            self.devices = {self.this_device: {"name": device, "last": now_ms(), "nearby": False}}
            self.state = "unlocked"
            after.append(("unlocked", {}))
        elif do == "cancel_setup":
            self.setup = None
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
            item = v.item(r["item"]) if r["item"] else v.add("login", "", "", [], None)
            for field, value in r["fields"].items():
                if value == "clear":
                    value = [] if field in ("urls", "sso") else None if field == "folder" else ""
                else:
                    (_, value), = value.items()
                if field == "type":
                    item["kind"] = value
                else:
                    v.set_field(item, field, value)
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
        elif do == "save_folder":
            name = " ".join(r["name"].split())
            if not 1 <= len(name) <= 48:
                raise Refused("invalid", "A folder name has 1 to 48 characters.")
            folder = next((f for f in v.folders if f["id"] == r["folder"]), None)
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
            return reply("devices", [
                {"id": k, "name": d["name"], "this": k == self.this_device,
                 "last_seen_ms": d["last"], "nearby": d["nearby"]} for k, d in self.devices.items()]), after
        elif do == "rename_device":
            self.devices[r["device"]]["name"] = r["name"]
        elif do == "remove_device":
            self.devices.pop(r["device"], None)
        elif do == "allow_nearby":
            pass
        elif do == "answer_join":
            if not self.join or self.join["session"] != r["session"]:
                raise Refused("not_found", "That request has expired.")
            if r["allow"]:
                self.devices[hex_id("joined", 32)] = {
                    "name": self.join["device_name"], "last": now_ms(), "nearby": True}
            self.join = None
            after.append(("join_request_gone", {}))
        elif do == "start_join":
            self.join_name = r["device_name"]
            self.joining = {"step": "searching"}
            self.later(1.0, {"step": "compare", "number": "482913"})
            self.later(4.0, {"step": "password"})
        elif do == "cancel_join":
            self.joining = None
        elif do == "finish_join":
            self.check_password(r["password"])
            self.joining = None
            self.state = "unlocked"
            after.append(("unlocked", {}))
        elif do == "prepare_recovery_file":
            if r["old"] is not None:
                self.check_recovery(r["old"])
            return self.recovery_file(), after
        elif do in ("commit_recovery_file", "cancel_recovery_file"):
            pass
        elif do == "take_back_control":
            self.check_recovery(r["file"])
            self.devices = {k: d for k, d in self.devices.items() if k in r["keep"] or k == self.this_device}
        elif do == "connect_mailbox":
            self.sync.update(mailbox=r["provider"], state="synced", last_ms=now_ms())
            after.append(("sync_status", self.sync))
            return reply("open_url", "https://example.invalid/oauth"), after
        elif do == "mailbox_code":
            pass
        elif do == "disconnect_mailbox":
            self.set_sync("not_backed_up")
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
            return reply("import_preview", {
                "source": "chrome_csv", "logins": 12, "notes": 1, "duplicates": 2,
                "skipped": [[4, "empty"], [9, "malformed"]], "unsupported": {"totp": 3}}), after
        elif do == "commit_import":
            for n in range(13 if r["include_duplicates"] else 11):
                v.add("login", "Imported %02d" % n, "sam", ["https://imported%d.example" % n], None, password="x")
            after.append(("vault_changed", {}))
        elif do == "cancel_import":
            pass
        elif do == "export":
            self.check_password(r["password"])
            with open(r["path"], "w") as f:
                f.write("fake export\n")
        else:
            raise Refused("protocol", "Unknown request.")
        return done(), after

    def later(self, seconds, joining):
        def step():
            with self.lock:
                if self.joining:
                    self.joining = joining
                    self.emit("joining", progress=joining)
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
            client.close()

    # -- test control

    def command(self, c):
        cmd = c["cmd"]
        with self.lock:
            if cmd == "lock":
                self.do_lock()
            elif cmd == "unlock":
                self.do_unlock()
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
                self.browser = {"browser": "b2", "name": c.get("name", "Chromium")}
                self.emit("browser_request", **self.browser)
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
