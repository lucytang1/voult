#!/usr/bin/env python3
"""An in-memory `voultd` for the browser extension: the browser role only.

Listens on `$XDG_RUNTIME_DIR/voult/daemon.sock` and speaks `voult-proto`, so
the real `voult-browser-host` sits in between. All data is invented. Matching is
a stand-in for the daemon's: same origin is `exact`; hosts sharing their last
two labels are `related`, except under `pages.localhost`, which plays the part
of a public suffix like `github.io`.

`FAKE_STATE` (locked, unlocked, no_vault) and `FAKE_APPROVED=0` set the start.
Tests drive it through `voult/fake.sock`, one JSON object per line:

    {"cmd": "seed", "items": [...]}   {"cmd": "state", "state": "locked"}
    {"cmd": "approve"}                {"cmd": "log"}       {"cmd": "items"}
    {"cmd": "delay", "do": "fill", "seconds": 1}           {"cmd": "quit"}
    {"cmd": "fail", "do": ["copied"]}                        answer `internal`
    {"cmd": "unlock_after", "seconds": 0.5}   what `request_unlock` does
                                              (null: the user dismisses it)
"""

import json
import os
import secrets
import socket
import struct
import threading
import time
from urllib.parse import urlsplit

FOLDERS = [{"id": "a" * 32, "name": "Personal"}, {"id": "b" * 32, "name": "Work"}]


class Refused(Exception):
    pass


def destination(folder):
    if folder == "":
        return None
    return folder or FOLDERS[0]["id"]


def origin_of(address):
    parts = urlsplit(address)
    return "%s://%s" % (parts.scheme, parts.netloc)


def rank(item, origin):
    page = urlsplit(origin)
    best = None
    for url in item["urls"]:
        if origin_of(url) == origin:
            return "exact"
        saved = urlsplit(url)
        a, b = saved.hostname.split("."), page.hostname.split(".")
        if (saved.scheme == page.scheme and len(a) > 1 and a[-2:] == b[-2:]
                and a[-2:] != ["pages", "localhost"]):
            best = "related"
    return best


class Daemon:
    def __init__(self):
        self.state = os.environ.get("FAKE_STATE", "unlocked")
        self.approved = os.environ.get("FAKE_APPROVED", "1") == "1"
        self.items, self.never, self.log, self.delays = [], set(), [], {}
        self.failing = set()
        self.unlock_after = 0.3
        self.subscribers = []
        self.lock = threading.RLock()

    # -- data --------------------------------------------------------------

    def add(self, username="", password="", url="", title=None, folder=None, sso=()):
        item = {"item": secrets.token_hex(16), "username": username, "password": password,
                "urls": [url], "title": title or urlsplit(url).hostname,
                "folder": folder, "sso": list(sso)}
        self.items.append(item)
        return item

    def row(self, item, origin=None):
        return {"item": item["item"], "title": item["title"], "username": item["username"],
                "rank": rank(item, origin) if origin else None, "address": item["urls"][0],
                "has_password": bool(item["password"]), "sso": item["sso"],
                "favicon": None, "folder": item["folder"]}

    def get(self, item_id):
        for item in self.items:
            if item["item"] == item_id:
                return item
        raise Refused("not_found")

    def logins(self, origin):
        rows = [self.row(i, origin) for i in self.items if rank(i, origin)]
        return sorted(rows, key=lambda r: r["rank"] != "exact")

    # -- requests ----------------------------------------------------------

    def event(self, name):
        for send in list(self.subscribers):
            send({"event": {"event": name}})

    def set_state(self, state):
        if state == self.state:
            return
        self.state = state
        if state in ("locked", "unlocked"):
            self.event(state)
        elif state == "removed":
            self.event("locked")  # like `voultd`, when the removal is found

    def handle(self, body, conn):
        do = body["do"]
        time.sleep(self.delays.get(do, 0))
        with self.lock:
            self.log.append(body)
            if do in self.failing:
                raise Refused("internal")
            if do == "connect":
                if len(body["secret"]) < 32:
                    raise Refused("invalid")
                if conn["send"] not in self.subscribers:
                    self.subscribers.append(conn["send"])
                conn["connected"] = True
                if not self.approved:
                    raise Refused("needs_approval")
                do = "state"
            if do == "state":
                # Like `voultd`: only a connection that said `connect` is approved.
                state = self.state if self.approved and conn["connected"] else "needs_approval"
                return {"is": "state", "with": {"state": state, "clear_clipboard_seconds": 30}}
            if not conn["connected"] or not self.approved:
                raise Refused("needs_approval")
            if do == "open_app":
                return {"is": "done"}
            if self.state == "no_vault":
                raise Refused("no_vault")
            if self.state == "removed":
                raise Refused("not_member")
        if do == "request_unlock":
            if self.unlock_after is None:
                time.sleep(0.3)
                raise Refused("locked")
            time.sleep(self.unlock_after)
            with self.lock:
                self.set_state("unlocked")
            return {"is": "done"}
        with self.lock:
            if self.state == "locked":
                raise Refused("locked")
            return self.unlocked(do, body)

    def unlocked(self, do, b):
        done = {"is": "done"}

        def reply(kind, value):
            return {"is": kind, "with": value}

        origin = b.get("origin")
        if do == "logins_for":
            return reply("logins", self.logins(origin))
        if do in ("fill", "link_origin"):
            item = self.get(b["item"])
            match = rank(item, origin)
            if do == "link_origin" and match == "related":
                item["urls"].append(origin)
                return done
            if do == "fill" and match == "exact":
                return reply("credentials", {"username": item["username"], "password": item["password"]})
            raise Refused("forbidden")
        if do == "search":
            text = b["text"].lower()
            found = [self.row(i) for i in self.items
                     if text in (i["title"] + " " + i["username"]).lower()]
            start = b["page"] * 100
            return reply("search", {"items": found[start:start + 100], "more": len(found) > start + 100})
        if do == "reveal":
            return reply("secret", self.get(b["item"])[b["field"]])
        if do == "check_login":
            same = [i for i in self.items
                    if rank(i, origin) == "exact" and i["username"] == b["username"]]
            if origin in self.never or (same and same[0]["password"] == b["password"]):
                return reply("save_offer", {"offer": "nothing"})
            if same:
                return reply("save_offer", {"offer": "update", "item": same[0]["item"],
                                            "title": same[0]["title"]})
            return reply("save_offer", {"offer": "save"})
        if do == "save":
            item = self.add(b["username"], b["password"], origin, b["title"], destination(b["folder"]))
            self.event("vault_changed")
            return reply("id", item["item"])
        if do == "update":
            self.get(b["item"])["password"] = b["password"]
            return reply("id", b["item"])
        if do == "check_sso":
            have = any(rank(i, origin) == "exact" and any(s["provider"] == b["provider"] for s in i["sso"])
                       for i in self.items)
            accounts = [s["account"] for i in self.items for s in i["sso"]
                        if s["provider"] == b["provider"] and s["account"]]
            return reply("sso_offer", {"offer": not have and origin not in self.never,
                                       "accounts": sorted(set(accounts))})
        if do == "save_sso":
            sso = [{"provider": b["provider"], "account": b["account"]}]
            return reply("id", self.add(url=origin, folder=destination(b["folder"]), sso=sso)["item"])
        if do == "never":
            self.never.add(origin)
            return done
        if do == "folders":
            rows = [{**f, "count": sum(i["folder"] == f["id"] for i in self.items)} for f in FOLDERS]
            return reply("folders", {"folders": rows, "default": FOLDERS[0]["id"]})
        if do == "generate":
            return reply("secret", "Gen-%s-9!" % secrets.token_urlsafe(12))
        if do == "copied":
            return done
        if do == "lock":
            self.set_state("locked")
            return done
        raise Refused("invalid")

    def control(self, c):
        cmd = c["cmd"]
        with self.lock:
            if cmd == "seed":
                self.items, self.never, self.log, self.delays = [], set(), [], {}
                self.failing = set()
                self.unlock_after = 0.3
                return [self.add(**i)["item"] for i in c["items"]]
            if cmd == "state":
                self.set_state(c["state"])
            elif cmd == "approve":
                self.approved = True
                self.event("browser_approved")
            elif cmd == "log":
                return self.log
            elif cmd == "items":
                return {"items": self.items, "never": sorted(self.never)}
            elif cmd == "fail":
                self.failing = set(c["do"])
            elif cmd == "delay":
                self.delays[c["do"]] = c["seconds"]
            elif cmd == "unlock_after":
                self.unlock_after = c["seconds"]
            elif cmd == "quit":
                threading.Timer(0.05, os._exit, (0,)).start()
        return True


# -- sockets ---------------------------------------------------------------

def receive(sock):
    head = sock.recv(4, socket.MSG_WAITALL)
    if len(head) < 4:
        return None
    return json.loads(sock.recv(struct.unpack("<I", head)[0], socket.MSG_WAITALL))


def serve_client(daemon, sock):
    writing = threading.Lock()

    def send(message):
        data = json.dumps(message).encode()
        try:
            with writing:
                sock.sendall(struct.pack("<I", len(data)) + data)
        except OSError:
            pass

    conn = {"send": send, "connected": False}

    def answer(envelope):
        try:
            result = {"Ok": daemon.handle(envelope["body"], conn)}
        except Refused as e:
            code = e.args[0]
            result = {"Err": {"code": code, "message": "Voult refused (%s)." % code}}
        send({"reply": {"id": envelope["id"], "result": result}})

    hello = receive(sock)
    assert hello == {"protocol": 1, "role": "browser"}, hello
    send({"protocol": 1, "version": "fake"})
    while (envelope := receive(sock)) is not None:
        threading.Thread(target=answer, args=(envelope,), daemon=True).start()
    if send in daemon.subscribers:
        daemon.subscribers.remove(send)


def serve_control(daemon, sock):
    with sock, sock.makefile("rw") as f:
        for line in f:
            f.write(json.dumps(daemon.control(json.loads(line))) + "\n")
            f.flush()


def listen(path, daemon, serve):
    server = socket.socket(socket.AF_UNIX)
    if os.path.exists(path):
        os.remove(path)
    server.bind(path)
    server.listen(16)

    def accept():
        while True:
            client, _ = server.accept()
            threading.Thread(target=serve, args=(daemon, client), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()


if __name__ == "__main__":
    run = os.path.join(os.environ["XDG_RUNTIME_DIR"], "voult")
    os.makedirs(run, mode=0o700, exist_ok=True)
    daemon = Daemon()
    listen(os.path.join(run, "fake.sock"), daemon, serve_control)
    listen(os.path.join(run, "daemon.sock"), daemon, serve_client)
    threading.Event().wait()
