#!/usr/bin/env python3
"""The app's foundation, driven with real keys and pointer events in the private
GNOME session.

    cargo build -p voult-app
    python3 -B scripts/test-desktop/test_app.py                  # all
    python3 -B scripts/test-desktop/test_app.py unlock lock      # some
    python3 -B scripts/test-desktop/test_app.py --daemon real    # against voultd

With the real daemon, tests that need the fake's controls are skipped. State is
read from the daemon and AT-SPI; screenshots (in OUT) are for people.
"""

import argparse
import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback

sys.dont_write_bytecode = True

import fake_voultd  # noqa: E402
import test_daemon as daemon_checks  # noqa: E402  (a `test_` name is a test)
from desktop import Desktop  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
TARGET = os.path.join(ROOT, "target", "debug")
APP = os.path.join(TARGET, "voult-app")
OUT = os.environ.get("VOULT_TEST_OUT", "/tmp/claude-1000/voult/m3-base/tests")
PASSWORD = "correct horse battery"

Atspi = None


def atspi(d):
    """AT-SPI for the private session. Must be set up before the first import."""
    global Atspi
    if Atspi is None:
        os.environ.update(
            DBUS_SESSION_BUS_ADDRESS=d.env["DBUS_SESSION_BUS_ADDRESS"],
            XDG_RUNTIME_DIR=d.env["XDG_RUNTIME_DIR"],
        )
        import gi

        gi.require_version("Atspi", "2.0")
        from gi.repository import Atspi as module

        Atspi = module
    return Atspi


class Skip(Exception):
    """The test needs a state only the fake daemon can be put in."""


def frames(sock):
    """Length-prefixed messages off a socket, as raw bytes, until it closes."""
    def exactly(count):
        data = b""
        while len(data) < count:
            piece = sock.recv(count - len(data))
            if not piece:
                return None
            data += piece
        return data

    while head := exactly(4):
        body = exactly(struct.unpack("<I", head)[0])
        if body is None:
            return
        yield head + body


class Proxy:
    """Stands where the app looks for the daemon, in front of the real one, and
    records the requests in the fake's words."""

    def __init__(self, path, upstream):
        self.log, self.upstream, self.socks = [], upstream, []
        self.listener = socket.socket(socket.AF_UNIX)
        self.listener.bind(path)
        self.listener.listen()
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                client, _ = self.listener.accept()
                server = socket.socket(socket.AF_UNIX)
                server.connect(self.upstream)
            except OSError:
                return
            self.socks += [client, server]
            for source, to, record in ((client, server, True), (server, client, False)):
                threading.Thread(target=self.pipe, args=(source, to, record), daemon=True).start()

    def pipe(self, source, to, record):
        try:
            for frame in frames(source):
                if record:
                    body = json.loads(frame[4:]).get("body")
                    if body:
                        self.log.append(fake_voultd.safe_args(body))
                to.sendall(frame)
        except OSError:
            pass
        for s in (source, to):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def close(self):
        for s in [self.listener, *self.socks]:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            s.close()


class Daemon:
    """The fake (or real) daemon of one test, and its app processes."""

    def __init__(self, d, kind, state, args):
        self.d, self.kind, self.apps, self.proxy = d, kind, [], None
        self.run = os.path.join(d.env["XDG_RUNTIME_DIR"], "voult")
        self.out = open(os.path.join(OUT, "daemon.log"), "a")
        if kind == "fake":
            argv = [sys.executable, "-B", os.path.join(HERE, "fake_voultd.py"), "--state", state, *args]
            self.proc = d.spawn(argv, stdout=self.out, stderr=self.out)
            d.wait(lambda: self.connectable("daemon.sock"), 10)
            return
        count = int(args[1]) if args[:1] == ["--items"] else None
        if args and count is None:
            raise Skip(args[0])
        root = tempfile.mkdtemp(prefix="real-", dir=d.root)
        self.data = os.path.join(root, "data")
        real = os.path.join(root, "voult", "daemon.sock")
        # The daemon's own windows would connect around the proxy, and a request
        # ends when its window does: a window that only waits.
        window = os.path.join(root, "window")
        with open(window, "w") as f:
            f.write("#!/bin/sh\nexec sleep 60\n")
        os.chmod(window, 0o700)
        # A runtime directory of its own: the app's socket is the proxy's.
        self.proc = d.spawn(
            [os.path.join(TARGET, "voultd")], stdout=self.out, stderr=self.out,
            env={"XDG_RUNTIME_DIR": root, "VOULT_DATA_DIR": self.data, "VOULT_TRAY": "/bin/true", "VOULT_APP": window,
                 "WAYLAND_DISPLAY": os.path.join(d.env["XDG_RUNTIME_DIR"], "vd-0")})
        d.wait(lambda: os.path.exists(real) and self.connectable(real), 10)
        os.makedirs(self.run, mode=0o700, exist_ok=True)
        self.proxy = Proxy(os.path.join(self.run, "daemon.sock"), real)
        self.direct = real
        if state != "none":
            self.seed(count)
            if state == "locked":
                self.request({"do": "lock"})

    def seed(self, count):
        """The fake's invented vault, written through the real daemon."""
        vault = fake_voultd.Vault(count)
        with Connection(self.direct) as c:
            # One connection: setup belongs to the one that began it.
            c.request({"do": "prepare_vault", "name": vault.name, "device_name": "Laptop",
                       "password": PASSWORD})
            c.request({"do": "commit_setup"})
            made = {f["name"] for f in c.request({"do": "list"})["folders"]}
            for folder in vault.folders:
                if folder["name"] not in made:  # a new vault has "Personal"
                    c.request({"do": "save_folder", "folder": None, "name": folder["name"]})
            names = {f["name"]: f["id"] for f in c.request({"do": "list"})["folders"]}
            folders = {f["id"]: names[f["name"]] for f in vault.folders}
            trashed = []
            for item in vault.items.values():
                passwords = [p for p, _, device in reversed(item["history"].get("password", []))]
                fields = {"title": {"text": item["title"]}}
                if item["kind"] == "note":
                    fields["type"] = {"text": "note"}
                # The daemon keeps one account per item: where the sample vault
                # names another one to sign in with, that is the username.
                account = next((m["account"] for m in item["sso"] if m["account"]), "")
                if account or item["username"]:
                    fields["username"] = {"text": account or item["username"]}
                if item["urls"]:
                    fields["urls"] = {"urls": item["urls"]}
                if item["sso"]:
                    fields["sso"] = {"sso": item["sso"]}
                if item["notes"]:
                    fields["notes"] = {"text": item["notes"]}
                if item["folder"]:
                    fields["folder"] = {"folder": folders[item["folder"]]}
                if passwords:
                    fields["password"] = {"text": passwords[0]}
                saved = c.request({"do": "save", "item": None, "fields": fields})
                for password in passwords[1:]:
                    c.request({"do": "save", "item": saved,
                               "fields": {"password": {"text": password}}})
                if item["trashed"]:
                    trashed.append(saved)
            if trashed:
                c.request({"do": "trash", "items": trashed})

    def recovery_pdf(self):
        """A recovery file this locked daemon accepts. A real one checks it as
        soon as it is chosen, so it is made through it; leaves it locked."""
        if self.kind != "real":
            return b"%PDF VOULT-RECOVERY-V2"
        self.request({"do": "unlock", "password": PASSWORD})
        with Connection(self.direct) as c:  # the one that asked commits it
            made = c.request({"do": "prepare_recovery_file", "old": None})
            c.request({"do": "commit_recovery_file"})
        self.request({"do": "lock"})
        return bytes(made["file"])

    def approve_browser(self, name="Chrome"):
        """As the extension asking and the user allowing it."""
        with Connection(self.direct, role="browser") as c:
            c.send({"id": 1, "body": {"do": "connect", "secret": "s" * 43, "browser": name}})
            next(c.stream)  # needs approval
            prompt = self.request({"do": "status"})["browser"]
            self.request({"do": "answer_browser", "browser": prompt["browser"], "allow": True})

    def connectable(self, name):
        with socket.socket(socket.AF_UNIX) as s:
            return s.connect_ex(os.path.join(self.run, name)) == 0

    def request(self, *bodies, timeout=20):
        """Requests on a connection of their own, as any app-role client. Returns
        the last answer."""
        path = self.direct if self.kind == "real" else os.path.join(self.run, "daemon.sock")
        with Connection(path, timeout) as c:
            for body in bodies:
                answer = c.request(body)
            return answer

    def state(self):
        return self.request({"do": "status"})["state"]

    def control(self, cmd, **fields):
        if self.kind == "real":
            if cmd == "log":
                return {"log": self.proxy.log}
            if cmd == "lock":
                return self.request({"do": "lock"})
            if cmd == "unlock":
                return self.request({"do": "unlock", "password": PASSWORD})
            raise Skip(cmd)
        with socket.socket(socket.AF_UNIX) as s:
            s.connect(os.path.join(self.run, "fake.sock"))
            with s.makefile("rw") as f:
                f.write(json.dumps({"cmd": cmd, **fields}) + "\n")
                f.flush()
                return json.loads(f.readline())

    def seen(self, do):
        return [r for r in self.control("log")["log"] if r["do"] == do]

    def app(self, *args, title="^Voult$", **env):
        log = open(os.path.join(OUT, "app.log"), "a")
        stdout = subprocess.PIPE if args else log
        # A lost daemon must not be replaced by a real one next to the app.
        env = {"VOULT_DAEMON": os.path.join(self.d.root, "no-voultd"), **env}
        p = self.d.spawn([APP, *args], env=env, stdout=stdout, stderr=log)
        self.apps.append(p)
        self.d.wait_window(title, 30, focused=True)
        time.sleep(0.8)  # first frames and the status round trip
        return p

    def stop(self):
        for p in [*self.apps, self.proc]:
            if p.poll() is None:
                p.terminate()
                p.wait(10)
        if self.proxy:
            self.proxy.close()


class Connection:
    """One app-role connection, spoken by hand."""

    def __init__(self, path, timeout=60, role="app"):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(timeout)
        self.sock.connect(path)
        self.stream = frames(self.sock)
        self.send({"protocol": 1, "role": role})
        next(self.stream)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.sock.close()

    def send(self, message):
        data = json.dumps(message).encode()
        self.sock.sendall(struct.pack("<I", len(data)) + data)

    def request(self, body):
        self.send({"id": 1, "body": body})
        result = json.loads(next(self.stream)[4:])["reply"]["result"]
        if "Err" in result:
            raise RuntimeError("%s: %s" % (body["do"], result["Err"]["code"]))
        return result["Ok"].get("with")


# -- accessibility -------------------------------------------------------


def nodes(d):
    """Every (role, name) in the app's accessibility tree."""
    api = atspi(d)
    found = []

    def walk(node, depth=0):
        if node is None or depth > 30:
            return
        try:
            found.append((node.get_role_name(), node.get_name() or "", node))
            for i in range(node.get_child_count()):
                walk(node.get_child_at_index(i), depth + 1)
        except Exception:  # a node that went away while we walked
            pass

    desktop = api.get_desktop(0)
    desktop.clear_cache()
    for i in range(desktop.get_child_count()):
        app = desktop.get_child_at_index(i)
        pid = getattr(d, "app_pid", None)  # with two apps, the one being driven
        try:
            if app and "voult" in (app.get_name() or "").lower() and pid in (None, app.get_process_id()):
                app.clear_cache()
                walk(app)
        except Exception:  # an application that just ended
            pass
    return found


def find(d, name, role=None):
    return next((n for r, got, n in nodes(d) if got == name and role in (None, r)), None)


def wait_node(d, name, role=None, timeout=10):
    try:
        return d.wait(lambda: find(d, name, role), timeout, step=0.2)
    except TimeoutError:
        tree = "\n".join("%s: %s" % (r, n) for r, n, _ in nodes(d) if n)
        raise AssertionError("no %r in the accessibility tree:\n%s" % (name, tree))


def gone(d, name, timeout=10):
    d.wait(lambda: find(d, name) is None, timeout, step=0.2)


def click(d, name, role=None, window="Voult"):
    """A real pointer click in the middle of the named node."""
    node = wait_node(d, name, role)
    rect = node.get_component_iface().get_extents(atspi(d).CoordType.WINDOW)
    # AT-SPI counts from the surface, which includes the shadow when not maximised.
    w = d.eval("(() => { const r = global.get_window_actors().map(a => a.meta_window)"
               ".find(w => w.get_title() === %s && (%s === null || w.get_pid() === %s))"
               ".get_buffer_rect(); return {x: r.x, y: r.y}; })()"
               % (json.dumps(window), *[json.dumps(getattr(d, "app_pid", None))] * 2))
    d.click(w["x"] + rect.x + rect.width // 2, w["y"] + rect.y + rect.height // 2)


def names(d):
    return {n for _, n, _ in nodes(d)}


def focused(d):
    """(role, name, node) of what has the keyboard, or None."""
    state = atspi(d).StateType.FOCUSED
    for role, name, node in nodes(d):
        try:
            if node.get_state_set().contains(state):
                return role, name, node
        except Exception:  # a node that went away
            pass
    return None


def tab_to(d, name, most=80):
    """Moves the keyboard to `name`, which also scrolls it into view."""
    wait_node(d, name)
    seen = []
    for _ in range(most):
        d.key("Tab")
        time.sleep(0.08)
        got = focused(d)
        if got and got[1] == name:
            return got
        seen.append(got and got[1])
    raise AssertionError("Tab does not reach %r: %s" % (name, seen))


# -- tests ----------------------------------------------------------------


def test_unlock(d, run):
    """Wrong password, then the right one; the list appears."""
    daemon = run("locked")
    daemon.app()
    wait_node(d, "Master password")
    d.type("wrong")
    d.key("Return")
    wait_node(d, "Wrong password. If you changed it on another computer, use the old one here once.")
    assert daemon.state() == "locked"
    d.screenshot(OUT + "/wrong-password.png")
    # The text stayed selected: typing replaces it.
    d.type(PASSWORD)
    d.key("Return")
    wait_node(d, "Lock", "button")
    assert daemon.state() == "unlocked"
    d.screenshot(OUT + "/main.png")


def test_secret_field(d, run):
    """Editing keys, paste-free: caret, delete, select all; nothing readable."""
    daemon = run("locked")
    daemon.app()
    wait_node(d, "Master password")
    d.type("xcorrect hrse batteryzz")
    d.key("Home")
    d.key("Delete")
    for _ in range(9):
        d.key("Right")
    d.type("o")
    d.key("End")
    d.key("BackSpace")
    d.key("BackSpace")
    field = find(d, "Master password")
    assert field.get_role_name() == "password text", field.get_role_name()
    assert field.get_text_iface() is None or field.get_text_iface().get_character_count() == 0
    d.key("Return")
    d.wait(lambda: daemon.state() == "unlocked")


def test_paste_and_reveal(d, run):
    """Ctrl+A, Ctrl+V, the eye button, and Ctrl+C copies nothing from here."""
    daemon = run("locked")
    daemon.app()
    wait_node(d, "Master password")
    d.type("nonsense")
    d.eval("imports.gi.St.Clipboard.get_default().set_text(1, %s); true" % json.dumps(PASSWORD))
    d.key("ctrl+a")
    d.key("ctrl+v")
    time.sleep(0.5)  # the app reads the clipboard later; do not replace it first
    d.key("ctrl+a")
    # Ctrl+C in a secret field must leave the clipboard alone.
    d.eval("imports.gi.St.Clipboard.get_default().set_text(1, 'untouched'); true")
    d.key("ctrl+c")
    time.sleep(0.3)
    d.eval("imports.gi.St.Clipboard.get_default().get_text(1, (c, t) => { global._clip = t; }); true")
    d.wait(lambda: d.eval("global._clip") == "untouched", 5)
    click(d, "Show master password", "button")
    wait_node(d, "Hide master password", "button")
    d.screenshot(OUT + "/revealed.png")
    d.key("Return")
    d.wait(lambda: daemon.state() == "unlocked")


def test_starts_daemon(d, run):
    """With no daemon running the app starts one."""
    directory = os.path.join(d.env["XDG_RUNTIME_DIR"], "voult")
    shutil.rmtree(directory, ignore_errors=True)
    script = os.path.join(d.root, "start-daemon")
    pid = os.path.join(d.root, "daemon.pid")
    with open(script, "w") as f:
        f.write("#!/bin/sh\necho $$ > %s\nexec %s -B %s --state locked\n"
                % (pid, sys.executable, os.path.join(HERE, "fake_voultd.py")))
    os.chmod(script, 0o700)
    log = open(os.path.join(OUT, "app.log"), "a")
    app = d.spawn([APP], env={"VOULT_DAEMON": script}, stdout=log, stderr=log)
    try:
        d.wait_window("^Voult$", 30)
        wait_node(d, "Master password")
    finally:
        app.terminate()
        app.wait(5)
        with open(pid) as f:
            # Detached from the app, so it is ours to stop: exactly this one.
            os.kill(int(f.read()), 15)


def test_stopped_daemon_stays_stopped(d, run):
    """An upgrade, removal or the user stops the daemon: an open window must not
    bring it back. "Start Voult" and opening the app again do."""
    daemon = run("locked")
    marker = os.path.join(d.root, "started")
    script = os.path.join(d.root, "mark-start")
    with open(script, "w") as f:
        f.write("#!/bin/sh\necho x >> %s\n" % marker)
    os.chmod(script, 0o700)
    starts = lambda: len(open(marker).readlines()) if os.path.exists(marker) else 0
    daemon.app(VOULT_DAEMON=script)
    wait_node(d, "Master password")
    daemon.proc.terminate()
    daemon.proc.wait(5)
    wait_node(d, "Voult is not running")
    time.sleep(3)
    assert starts() == 0, "the open window started a daemon that was stopped"
    click(d, "Start Voult", "button")
    d.wait(lambda: starts() >= 1, 10)
    # Opening the app again is the other way to ask.
    time.sleep(6)
    before = starts()
    other = d.spawn([APP])
    assert other.wait(10) == 0
    d.wait(lambda: starts() > before, 10)


def test_lock(d, run):
    """Ctrl+L and a lock from elsewhere drop every piece of vault content."""
    daemon = run("unlocked")
    daemon.app()
    wait_node(d, "All items, 39")
    d.key("ctrl+l")
    wait_node(d, "Master password")
    assert daemon.state() == "locked"
    assert not any("GitHub" in n or "example" in n for n in names(d)), names(d)
    d.type(PASSWORD)
    d.key("Return")
    wait_node(d, "Lock", "button")
    daemon.request({"do": "lock"})
    wait_node(d, "Master password")
    assert not any("GitHub" in n or "All items" in n for n in names(d))


def test_late_reply(d, run):
    """A list that answers after the lock never reaches the window."""
    daemon = run("locked", "--delay", "list=2", fake=True)
    daemon.app()
    daemon.control("unlock")
    wait_node(d, "Lock", "button")
    daemon.control("lock")
    time.sleep(2.5)
    assert find(d, "Master password")
    assert not any("All items" in n for n in names(d))


def test_keys(d, run):
    """Search is focused; Ctrl+F returns to it; the sidebar is reachable."""
    daemon = run("unlocked")
    daemon.app()
    wait_node(d, "Lock", "button")
    d.type("zzzz")
    if daemon.kind == "fake":
        # Many key presses and pointer events, one report in a minute.
        d.move(300, 300)
        time.sleep(0.3)
        assert len(daemon.seen("activity")) == 1, daemon.seen("activity")
    wait_node(d, "Nothing selected")
    d.screenshot(OUT + "/no-match.png")
    d.key("Escape")
    click(d, "Settings", "button")
    wait_node(d, "Settings", "button")
    d.key("ctrl+f")
    d.type("git")
    d.screenshot(OUT + "/search.png")
    d.key("ctrl+l")
    wait_node(d, "Master password")


def test_buttons(d, run):
    """The pointer and Tab reach the same controls."""
    daemon = run("unlocked")
    daemon.app()
    click(d, "Lock", "button")
    wait_node(d, "Master password")
    d.type(PASSWORD)
    click(d, "Unlock", "button")
    wait_node(d, "Lock", "button")
    # From the search field: sync line, then Lock.
    d.key("Tab")
    d.key("Tab")
    d.key("Return")
    wait_node(d, "Master password")
    assert daemon.state() == "locked"


def choose_file(d, path):
    """Picks `path` in the desktop portal's file chooser."""
    d.wait_window("Open File", 30, focused=True)
    time.sleep(1.5)
    d.type(path)
    time.sleep(1.0)
    d.key("Return")
    time.sleep(1.0)
    if d.window("Open File"):
        d.key("Return")
    d.wait(lambda: d.window("Open File") is None, 10)


def test_recovery(d, run):
    """Recovery file: a wrong file is refused, the right one sets a password."""
    daemon = run("locked", fake=True)
    daemon.app()
    bad, good = os.path.join(d.root, "other.pdf"), os.path.join(d.root, "recovery.pdf")
    for path, text in ((bad, "%PDF nothing"), (good, "%PDF VOULT-RECOVERY-V2")):
        with open(path, "w") as f:
            f.write(text)
    click(d, "Forgot password?", "button")
    click(d, "Use recovery file", "button")
    wait_node(d, "Choose file…", "button")
    # A replaced file no longer opens anything: not "the one you set up with".
    wait_node(d, "Choose your newest recovery file, or drop it on this window.")
    d.screenshot(OUT + "/recovery-choose.png")
    for path in (bad, good):
        d.key("Return")  # "Choose file…" has focus
        choose_file(d, path)
        if path == bad:
            # Refused as chosen, before any password is asked for.
            wait_node(d, "That is not the recovery file for this vault.")
            assert not find(d, "New master password") and daemon.state() == "locked"
    wait_node(d, "New master password")
    d.type("second new one")
    d.key("Return")
    d.type("second new one")
    d.screenshot(OUT + "/recovery-password.png")
    d.key("Return")
    wait_node(d, "Lock", "button")
    d.key("ctrl+l")
    wait_node(d, "Master password")
    d.type("second new one")
    d.key("Return")
    d.wait(lambda: daemon.state() == "unlocked")


def test_hidden_prompt(d, run):
    """A question raised while Voult is behind another window is announced, by
    the daemon, which the app tells when the question is in front of the user."""
    daemon = run("unlocked")
    daemon.app()

    def announced():
        return d.eval("Main.messageTray.getSources().flatMap(s => s.notifications)"
                      ".some(n => n.title === 'Voult is waiting')")

    def activate(match):
        d.eval("global.get_window_actors().map(a => a.meta_window)"
               ".find(w => %s).activate(global.get_current_time()); true" % match)

    def ask(secret):
        browser = Connection(daemon.direct, role="browser")
        browser.send({"id": 1, "body": {"do": "connect", "secret": secret * 43, "browser": "Chrome"}})
        next(browser.stream)  # needs approval
        return browser

    if daemon.kind == "fake":
        daemon.control("browser")
    else:
        browsers = [ask("s")]
    wait_node(d, "Don't allow", "button")
    time.sleep(1.8)
    if daemon.kind == "fake":
        assert daemon.seen("prompt_seen"), "a focused window did not say so"
    else:
        assert not announced(), "a question in front of the user was announced"
    click(d, "Don't allow", "button")
    gone(d, "Don't allow")

    front = d.spawn([sys.executable, "-c", daemon_checks.WINDOW, "front"], stderr=subprocess.DEVNULL)
    d.wait_window("front", focused=True)
    before = len(daemon.seen("prompt_seen"))
    if daemon.kind == "fake":
        daemon.control("browser")
        time.sleep(1.8)
        assert len(daemon.seen("prompt_seen")) == before, "a hidden window claimed to be seen"
    else:
        browsers.append(ask("t"))
        d.wait(announced, 4)
        d.screenshot(OUT + "/hidden-prompt.png")
    activate("w.title === 'Voult'")
    if daemon.kind == "fake":
        d.wait(lambda: len(daemon.seen("prompt_seen")) > before, 5)
    else:
        d.wait(lambda: not announced(), 5)
        # What the daemon saw, apart from what was claimed.
        wait_node(d, "Allow a browser to use Voult?")
        program = "The program asking is " + os.path.realpath(sys.executable)
        assert program in names(d), sorted(names(d))
    front.terminate()


def session_pid(d, program):
    """The private session's own process for `program`, never anyone else's."""
    mine = ("XDG_RUNTIME_DIR=" + d.env["XDG_RUNTIME_DIR"]).encode()
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            with open("/proc/%s/cmdline" % pid, "rb") as f:
                if not f.read().split(b"\0")[0].endswith(program.encode()):
                    continue
            with open("/proc/%s/environ" % pid, "rb") as f:
                if mine in f.read().split(b"\0"):
                    return int(pid)
        except OSError:
            continue
    raise AssertionError("no %s in the private session" % program)


def test_chooser_left_open(d, run):
    """A file chooser that never answers: the form stays usable, a second try
    works, and what the first one says later changes nothing."""
    daemon = run("locked", fake=True)
    daemon.app()
    good = os.path.join(d.root, "good.pdf")
    with open(good, "w") as f:
        f.write("%PDF VOULT-RECOVERY-V2")

    def choosers():
        return [w for w in d.windows() if w["title"] == "Open File"]

    def choose():
        click(d, "Choose file…", "button")
        time.sleep(1.0)

    click(d, "Forgot password?", "button")

    click(d, "Use recovery file", "button")
    choose()
    d.wait_window("Open File", 30)
    d.key("Escape")
    d.wait(lambda: not choosers(), 10)
    # The portal the app talks to. The chooser itself is Nautilus, which quits
    # when idle: stopping that would lose the requests instead of holding them.
    portal = session_pid(d, "/xdg-desktop-portal")
    os.kill(portal, signal.SIGSTOP)
    try:
        choose()  # nothing appears, and nothing comes back
        assert not choosers()
        click(d, "Back", "button")
        wait_node(d, "Master password")
        click(d, "Forgot password?", "button")
        click(d, "Use recovery file", "button")
        choose()
        choose()  # a second try from the same step
        time.sleep(12)  # past Nautilus's idle exit, so it starts afresh
    finally:
        os.kill(portal, signal.SIGCONT)
    d.wait(lambda: len(choosers()) == 3, 30)
    time.sleep(1.5)
    # All three open late, and which belongs to which attempt cannot be seen.
    # Answer each in turn: only the attempt the form still waits for is read.
    for left in (2, 1, 0):
        top = choosers()[-1]
        if not top["focused"]:
            d.click(top["x"] + 90, top["y"] + 22)  # the chooser's title
            time.sleep(0.5)
        d.type(good)
        time.sleep(1.0)
        d.key("Return")
        time.sleep(1.0)
        if len(choosers()) > left:
            d.key("Return")
        d.wait(lambda: len(choosers()) == left, 10)
        time.sleep(1.0)
    wait_node(d, "New master password")
    assert len(daemon.seen("check_recovery_file")) == 1, "a late answer was read"


def test_resize_keeps_typing(d, run):
    """Narrowing the window in the middle of typing loses neither the text nor
    the keyboard."""
    daemon = run("unlocked", fake=True)
    daemon.app()
    d.key("ctrl+n")
    wait_node(d, "New item")
    d.type("Zoo ")
    d.eval("const w = global.get_window_actors()[0].meta_window; w.unmaximize(3);"
           "w.move_resize_frame(true, 100, 80, 640, 480); true")
    d.type("pass")
    time.sleep(0.8)
    d.type(" two")
    d.key("Return")
    wait_node(d, "Zoo pass two", "label")


def test_unlock_window(d, run):
    """--unlock prints `focused`, exits 0 when unlocked and 1 when dismissed."""
    daemon = run("locked")
    app = daemon.app("--unlock", title="Unlock Voult")
    assert app.stdout.readline() == b"focused\n"
    d.screenshot(OUT + "/unlock-window.png")
    d.type(PASSWORD)
    d.key("Return")
    assert app.wait(10) == 0
    daemon.request({"do": "lock"})
    app = daemon.app("--unlock", title="Unlock Voult")
    d.key("Escape")
    assert app.wait(10) == 1
    app = daemon.app("--unlock", title="Unlock Voult")
    daemon.request({"do": "unlock", "password": PASSWORD})
    assert app.wait(10) == 0


def test_join_prompt(d, run):
    """Allow is not the default and waits; Don't allow answers no."""
    daemon = run("unlocked", "--join-prompt", fake=True)
    app = daemon.app("--prompt", title="Voult request")
    wait_node(d, "4 8 2, 9 1 3")
    d.screenshot(OUT + "/join.png")
    d.key("Return")
    time.sleep(0.5)
    assert app.poll() is None and not daemon.seen("answer_join")
    click(d, "Don't allow", "button", window="Voult request")
    assert app.wait(10) == 0
    assert daemon.seen("answer_join") == [{"do": "answer_join", "allow": False}]


def test_join_gone(d, run):
    """A withdrawn request closes its window."""
    daemon = run("unlocked", "--join-prompt", fake=True)
    app = daemon.app("--prompt", title="Voult request")
    daemon.control("join_gone")
    assert app.wait(10) == 1


def test_browser_prompt(d, run):
    """Locked: unlock first, then allow by keyboard."""
    daemon = run("locked", "--browser-prompt", fake=True)
    app = daemon.app("--prompt", title="Voult request")
    d.type(PASSWORD)
    d.key("Return")
    wait_node(d, "Allow a browser to use Voult?")
    d.screenshot(OUT + "/browser.png")
    time.sleep(0.6)
    # Don't allow, then Allow.
    for _ in range(2):
        d.key("Tab")
    d.key("Return")
    assert app.wait(10) == 0
    assert daemon.seen("answer_browser") == [{"do": "answer_browser", "allow": True}]


def test_prompt_dialog(d, run):
    """The main window shows a join request as a dialog."""
    daemon = run("unlocked", fake=True)
    daemon.app()
    wait_node(d, "Lock", "button")
    daemon.control("join")
    wait_node(d, "MacBook wants to join")
    d.screenshot(OUT + "/join-dialog.png")
    time.sleep(0.9)  # Allow arms half a second after the window has focus
    click(d, "Allow", "button")
    gone(d, "MacBook wants to join")
    assert daemon.seen("answer_join") == [{"do": "answer_join", "allow": True}]


def test_single_instance(d, run):
    """A second launch exits and leaves one focused window."""
    daemon = run("locked")
    first = daemon.app()
    other = d.spawn([APP])
    assert other.wait(10) == 0
    time.sleep(0.5)
    assert first.poll() is None
    assert [w["title"] for w in d.windows()] == ["Voult"]
    mode = os.stat(os.path.join(daemon.run, "app.sock")).st_mode & 0o777
    assert mode == 0o600, oct(mode)


def test_states(d, run):
    """640x480, sync line, notice, daemon loss and return."""
    daemon = run("unlocked", "--sync", "sign_in_needed", fake=True)
    daemon.app()
    d.eval("const w = global.get_window_actors()[0].meta_window; w.unmaximize(3);"
           "w.move_resize_frame(true, 100, 80, 640, 480); true")
    wait_node(d, "Sign in to Drive again", "button")
    daemon.control("notice", notice="password_changed_elsewhere", device_name="Desktop")
    wait_node(d, "Your Voult password was changed on Desktop.")
    d.screenshot(OUT + "/small-notice.png")
    click(d, "Dismiss", "button")
    gone(d, "Your Voult password was changed on Desktop.")
    daemon.proc.terminate()
    daemon.proc.wait(5)
    wait_node(d, "Voult is not running")
    assert not any("GitHub" in n or "All items" in n for n in names(d))
    d.screenshot(OUT + "/not-running.png")
    run("locked")
    wait_node(d, "Master password")


def test_many(d, run):
    """2,000 items."""
    daemon = run("unlocked", "--items", "2000", fake=True)
    daemon.app()
    wait_node(d, "All items, 2000")
    d.type("login 1999")
    time.sleep(0.5)
    d.screenshot(OUT + "/many.png")


def test_setup(d, run):
    daemon = run("none")
    daemon.app()
    wait_node(d, "Welcome to Voult")


def test_lock_with_dialog(d, run):
    """A dialog neither blocks Ctrl+L nor keeps the keyboard after a lock."""
    daemon = run("unlocked", fake=True)
    daemon.app()
    for lock in (lambda: d.key("ctrl+l"), lambda: daemon.control("lock")):
        wait_node(d, "Lock", "button")
        daemon.control("join")
        wait_node(d, "MacBook wants to join")
        lock()
        wait_node(d, "Master password")
        assert daemon.state() == "locked"
        gone(d, "MacBook wants to join")
        time.sleep(0.3)
        d.type(PASSWORD)
        d.key("Return")
        d.wait(lambda: daemon.state() == "unlocked", 5)
        # The request is still pending, so it is shown again.
        wait_node(d, "MacBook wants to join")
        daemon.control("join_gone")
        gone(d, "MacBook wants to join")


def test_search_released(d, run):
    """Locking frees the search field, not only hides it."""
    daemon = run("unlocked")
    log = os.path.join(OUT, "app.log")
    start = os.path.getsize(log) if os.path.exists(log) else 0
    daemon.app(VOULT_LOG_LEVEL="debug")
    wait_node(d, "Lock", "button")
    d.type("secret words")

    def released():
        with open(log, errors="replace") as f:
            f.seek(start)
            return "search field released" in f.read()

    assert not released()
    d.key("ctrl+l")
    wait_node(d, "Master password")
    d.wait(released, 5, step=0.2)


def test_long_name(d, run):
    """A very long computer name leaves the buttons in the small window."""
    daemon = run("unlocked", "--join-prompt", fake=True)
    app = daemon.app("--prompt", title="Voult request")
    daemon.control("join", device_name="W" * 300 + "\nsecond line")
    short = "W" * 40 + "\u2026 wants to join"
    wait_node(d, short)
    d.screenshot(OUT + "/join-long.png")
    time.sleep(0.6)
    click(d, "Don't allow", "button", window="Voult request")
    assert app.wait(10) == 0


def test_bidi(d, run):
    """Direction overrides in a stored title or username do not reorder what
    Voult shows; the stored value is left as it was."""
    daemon = run("unlocked")
    daemon.app()
    title, username = "Invoice \u202egpj.exe", "\u2067sam\u200f@example.com"
    item = daemon.request({"do": "save", "item": None,
                           "fields": {"title": {"text": title}, "username": {"text": username}}})
    d.type("Invoice")
    wait_node(d, "Invoice gpj.exe, sam@example.com")
    d.key("Down")
    d.key("Return")
    wait_node(d, "Edit", "button")
    marks = "\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u061c"
    shown = [found[1] for found in nodes(d)]
    assert any("Invoice gpj.exe" in n for n in shown), shown
    assert not [n for n in shown if set(n) & set(marks)], shown
    d.screenshot(OUT + "/bidi.png")
    kept = daemon.request({"do": "item", "item": item})
    assert title in json.dumps(kept, ensure_ascii=False), kept


def test_prompt_expired(d, run):
    """Answering a request that just expired closes the window."""
    daemon = run("unlocked", "--join-prompt", fake=True)
    app = daemon.app("--prompt", title="Voult request")
    daemon.control("join_expire")
    click(d, "Don't allow", "button", window="Voult request")
    assert app.wait(10) == 1


def field_pixels(d, path):
    """The pixels of the password field's text area, from a screenshot."""
    import gi

    gi.require_version("GdkPixbuf", "2.0")
    from gi.repository import GdkPixbuf

    time.sleep(0.5)
    d.screenshot(path)
    rect = wait_node(d, "Master password").get_component_iface().get_extents(atspi(d).CoordType.WINDOW)
    w = d.eval("(() => { const r = global.get_window_actors()[0].meta_window.get_buffer_rect();"
               "return {x: r.x, y: r.y}; })()")
    crop = GdkPixbuf.Pixbuf.new_from_file(path).new_subpixbuf(
        w["x"] + rect.x, w["y"] + rect.y, rect.width, rect.height)
    return crop.copy().get_pixels()


def test_secret_scroll(d, run):
    """What replaces a long, selected password is all shown."""
    daemon = run("locked")
    daemon.app()
    wait_node(d, "Master password")
    d.type("xyz")
    fresh = field_pixels(d, OUT + "/short.png")
    d.key("ctrl+a")
    d.type("a" * 90)
    d.key("ctrl+a")
    d.type("xyz")
    # A loaded software renderer can be seconds behind after that many keys.
    time.sleep(2)
    d.wait(lambda: field_pixels(d, OUT + "/short-again.png") == fresh, 10)


def test_escape(d, run):
    """Esc goes one step back, keeps typed text, and only then dismisses."""
    daemon = run("locked")
    app = daemon.app("--unlock", title="Unlock Voult")
    click(d, "Forgot password?", "button", window="Unlock Voult")
    click(d, "Use recovery file", "button", window="Unlock Voult")
    wait_node(d, "Choose file\u2026", "button")
    d.key("Escape")
    wait_node(d, "Unlock", "button")
    assert app.poll() is None
    d.key("Escape")
    assert app.wait(10) == 1


def test_one_chooser(d, run):
    """Pressing "Choose file" twice opens one file chooser; Esc keeps a typed password."""
    daemon = run("locked")
    data = daemon.recovery_pdf()  # before the window, which closes on an unlock
    app = daemon.app("--unlock", title="Unlock Voult")
    click(d, "Forgot password?", "button", window="Unlock Voult")
    click(d, "Use recovery file", "button", window="Unlock Voult")
    wait_node(d, "Choose file\u2026", "button")
    d.key("Return")
    d.key("Return")
    d.wait_window("Open File", 30, focused=True)
    time.sleep(1.5)
    assert [w["title"] for w in d.windows()].count("Open File") == 1, d.windows()
    path = os.path.join(d.root, "recovery.pdf")
    with open(path, "wb") as f:
        f.write(data)
    choose_file(d, path)
    wait_node(d, "New master password")
    d.type("half typed")
    d.key("Escape")
    time.sleep(0.5)
    assert app.poll() is None and find(d, "New master password")


def test_list_states(d, run):
    """A list still coming, or refused, never reads as an empty vault."""
    daemon = run("unlocked", "--delay", "list=3", "--error", "list=storage:The disk said no.",
                 fake=True)
    daemon.app()
    wait_node(d, "Loading\u2026")
    assert not find(d, "No items") and not any(n.startswith("All items, ") for n in names(d))
    wait_node(d, "Your items did not load")
    wait_node(d, "The disk said no.")
    d.screenshot(OUT + "/list-failed.png")
    daemon.control("fail", do="list")
    click(d, "Try again", "button")
    wait_node(d, "All items, 39")


def test_lock_reason(d, run):
    """The unlock form says why Voult is locked."""
    daemon = run("unlocked", fake=True)
    daemon.app()
    wait_node(d, "Lock", "button")
    daemon.control("lock", by="idle")
    wait_node(d, "Locked after a while without use.")
    d.screenshot(OUT + "/locked-idle.png")
    for by, words in (("screen", "Locked with your screen."),
                      ("sleep", "Locked when the computer went to sleep.")):
        daemon.control("unlock")
        wait_node(d, "Lock", "button")
        daemon.control("lock", by=by)
        wait_node(d, words)
    d.type(PASSWORD)
    d.key("Return")
    wait_node(d, "Lock", "button")
    d.key("ctrl+l")
    wait_node(d, "You locked Voult.")


ONLY_COPY = ("This vault is nowhere else: no other computer and no Drive or Dropbox. "
             "Everything in it will be lost.")
SURE = "I understand this cannot be undone"


def test_remove_here_locked(d, run):
    """Forgot the password, no recovery file: two deliberate steps, and Enter
    alone never deletes."""
    daemon = run("locked", fake=True)
    daemon.app()
    click(d, "Forgot password?", "button")
    wait_node(d, "Use recovery file", "button")
    d.screenshot(OUT + "/forgot.png")
    click(d, "Remove from this computer\u2026", "button")
    wait_node(d, ONLY_COPY)
    d.screenshot(OUT + "/remove-only-copy.png")
    d.key("Return")  # "Cancel" has the keyboard
    gone(d, SURE)
    assert not daemon.seen("remove_vault_here")
    click(d, "Remove from this computer\u2026", "button")
    click(d, "Remove from this computer", "button")  # not ticked yet
    time.sleep(0.5)
    assert not daemon.seen("remove_vault_here")
    click(d, SURE, "check box")
    click(d, "Remove from this computer", "button")
    wait_node(d, "Welcome to Voult")
    assert len(daemon.seen("remove_vault_here")) == 1
    assert daemon.state() == "none"


def test_remove_here_settings(d, run):
    """From Settings, with a mailbox: says what stays instead of warning."""
    daemon = run("unlocked", "--sync", "synced", fake=True)
    daemon.app()
    click(d, "Settings", "button")
    tab_to(d, "Remove from this computer\u2026")
    d.key("Return")
    wait_node(d, "Your other computers, and what is in Drive or Dropbox, stay as they are. "
                 "To get the vault back here, add this computer again.")
    assert not find(d, ONLY_COPY)
    d.screenshot(OUT + "/remove-settings.png")
    d.key("Escape")
    gone(d, SURE)
    assert daemon.state() == "unlocked" and not daemon.seen("remove_vault_here")


def test_never_sites(d, run):
    """The "Never for this site" list, with Remove."""
    daemon = run("unlocked", fake=True)
    daemon.app()
    click(d, "Settings", "button")
    tab_to(d, "Remove https://bank.example")
    d.screenshot(OUT + "/never-sites.png")
    d.key("Return")
    gone(d, "https://bank.example")
    assert find(d, "https://forum.example")
    assert daemon.seen("forget_never_site") == [
        {"do": "forget_never_site", "origin": "https://bank.example"}]
    daemon.control("never", sites=[])
    gone(d, "Never for this site")


def test_folder_name_taken(d, run):
    """A folder name that is taken is said under the field, until it is edited."""
    daemon = run("unlocked", fake=True)
    daemon.app()
    click(d, "New folder", "button")
    d.type(" work ")
    d.key("Return")
    wait_node(d, "You already have a folder with that name.")
    d.screenshot(OUT + "/folder-taken.png")
    d.type("shop")
    gone(d, "You already have a folder with that name.")
    d.key("Return")
    gone(d, "New folder name")


def test_short_password(d, run):
    """Eight characters, said while typing, for a new vault."""
    daemon = run("none", fake=True)
    daemon.app()
    click(d, "Create a new vault", "button")
    d.type("short77")
    wait_node(d, "Use at least 8 characters.")
    d.screenshot(OUT + "/short-password.png")
    d.key("Return")
    d.type("short77")
    d.key("Return")
    time.sleep(0.5)
    assert not daemon.seen("prepare_vault")
    click(d, "Master password", "password text")
    d.key("ctrl+a")
    d.type("eight888")
    gone(d, "Use at least 8 characters.")


def test_crash_leaves_no_dump(d, run):
    """A crash writes no memory anywhere, and starts no crash handler."""
    daemon = run("unlocked")
    app = daemon.app()
    wait_node(d, "Lock", "button")
    pid = session_pid(d, "voult-app")
    with open("/proc/%d/limits" % pid) as f:
        core = next(line.split() for line in f if line.startswith("Max core file size"))
    # Zero would be ignored by a handler such as apport; one stops the kernel.
    assert core[4:6] == ["1", "1"], core
    reports = set(os.listdir("/var/crash")) if os.path.isdir("/var/crash") else set()
    assert app.pid == pid, (app.pid, pid)
    os.kill(pid, signal.SIGABRT)
    _, status = os.waitpid(pid, 0)
    assert os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGABRT, status
    assert not os.WCOREDUMP(status), "the kernel wrote a core dump"
    app.returncode = -signal.SIGABRT
    if os.path.isdir("/var/crash"):
        new = [f for f in set(os.listdir("/var/crash")) - reports if "voult" in f]
        assert not new, new


TESTS = {name[5:]: f for name, f in globals().items() if name.startswith("test_")}


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--daemon", choices=["fake", "real"], default="fake")
    p.add_argument("tests", nargs="*", help="of: " + " ".join(TESTS))
    args = p.parse_args()
    os.makedirs(OUT, exist_ok=True)
    failed = []
    with Desktop() as d:
        # GPUI builds the accessibility tree only when the session asks for it.
        subprocess.run(["gdbus", "call", "--session", "--dest", "org.a11y.Bus", "--object-path",
                        "/org/a11y/bus", "--method", "org.freedesktop.DBus.Properties.Set",
                        "org.a11y.Status", "IsEnabled", "<true>"],
                       env=d.env, check=True, stdout=subprocess.DEVNULL)
        for name in args.tests or TESTS:
            daemons = []

            def run(state, *extra, fake=False):
                if fake and args.daemon != "fake":
                    raise Skip("asked for")
                shutil.rmtree(os.path.join(d.env["XDG_RUNTIME_DIR"], "voult"), ignore_errors=True)
                daemons.append(Daemon(d, args.daemon, state, list(extra)))
                return daemons[-1]

            try:
                TESTS[name](d, run)
                print("PASS", name, flush=True)
            except Skip as reason:
                print("SKIP", name, "(needs the fake daemon: %s)" % reason, flush=True)
            except Exception:
                failed.append(name)
                print("FAIL", name)
                traceback.print_exc()
                d.screenshot("%s/fail-%s.png" % (OUT, name))
            finally:
                for daemon in daemons:
                    daemon.stop()
                d.wait(lambda: not d.windows(), 10)
    print("%d failed" % len(failed) if failed else "all passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
