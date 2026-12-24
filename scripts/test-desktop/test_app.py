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
import socket
import struct
import subprocess
import sys
import tempfile
import time
import traceback

sys.dont_write_bytecode = True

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


class Daemon:
    """The fake (or real) daemon of one test, and its app processes."""

    def __init__(self, d, kind, state, args):
        self.d, self.kind, self.apps = d, kind, []
        self.run = os.path.join(d.env["XDG_RUNTIME_DIR"], "voult")
        self.out = open(os.path.join(OUT, "daemon.log"), "a")
        if kind == "fake":
            argv = [sys.executable, "-B", os.path.join(HERE, "fake_voultd.py"), "--state", state, *args]
            self.proc = d.spawn(argv, stdout=self.out, stderr=self.out)
        else:
            data = os.path.join(d.root, "data-%d" % time.monotonic_ns())
            self.proc = d.spawn([os.path.join(TARGET, "voultd")], env={"VOULT_DATA_DIR": data},
                                stdout=self.out, stderr=self.out)
        d.wait(lambda: self.connectable("daemon.sock"), 10)
        if kind == "real" and state != "none":
            self.request({"do": "prepare_vault", "name": "Test", "device_name": "Laptop",
                          "password": PASSWORD}, timeout=60)
            self.request({"do": "commit_setup"}, timeout=60)
            self.request({"do": "save", "item": None, "fields": {
                "title": {"text": "GitHub"}, "username": {"text": "sam@example.com"}}})
            if state == "locked":
                self.request({"do": "lock"})

    def connectable(self, name):
        with socket.socket(socket.AF_UNIX) as s:
            return s.connect_ex(os.path.join(self.run, name)) == 0

    def request(self, body, timeout=20):
        """One request on a connection of its own, as any app-role client."""
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(timeout)
            s.connect(os.path.join(self.run, "daemon.sock"))

            def send(message):
                data = json.dumps(message).encode()
                s.sendall(struct.pack("<I", len(data)) + data)

            def receive():
                head = s.recv(4, socket.MSG_WAITALL)
                return json.loads(s.recv(struct.unpack("<I", head)[0], socket.MSG_WAITALL))

            send({"protocol": 1, "role": "app"})
            receive()
            send({"id": 1, "body": body})
            result = receive()["reply"]["result"]
            if "Err" in result:
                raise RuntimeError("%s: %s" % (body["do"], result["Err"]["code"]))
            return result["Ok"].get("with")

    def state(self):
        return self.request({"do": "status"})["state"]

    def control(self, cmd, **fields):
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
        p = self.d.spawn([APP, *args], env=env, stdout=stdout, stderr=log)
        self.apps.append(p)
        self.d.wait_window(title, 30, focused=True)
        time.sleep(0.8)  # first frames and the status round trip
        return p

    def stop(self):
        for p in [*self.apps, self.proc]:
            if p.poll() is None:
                p.terminate()
                p.wait(5)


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
        if app and "voult" in (app.get_name() or "").lower():
            app.clear_cache()
            walk(app)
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
               ".find(w => w.get_title() === %s).get_buffer_rect();"
               "return {x: r.x, y: r.y}; })()" % json.dumps(window))
    d.click(w["x"] + rect.x + rect.width // 2, w["y"] + rect.y + rect.height // 2)


def names(d):
    return {n for _, n, _ in nodes(d)}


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


def test_lock(d, run):
    """Ctrl+L and a lock from elsewhere drop every piece of vault content."""
    daemon = run("unlocked")
    daemon.app()
    wait_node(d, "All items, 39" if daemon.kind == "fake" else "All items, 1")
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
    click(d, "Use recovery file", "button")
    wait_node(d, "Choose file…", "button")
    d.screenshot(OUT + "/recovery-choose.png")
    for path, password in ((bad, "first new one"), (good, "second new one")):
        d.key("Return")  # "Choose file…" has focus
        choose_file(d, path)
        wait_node(d, "New master password")
        d.type(password)
        d.key("Return")
        d.type(password)
        d.screenshot(OUT + "/recovery-password.png")
        d.key("Return")
        if path == bad:
            wait_node(d, "That is not the recovery file for this vault.")
            assert daemon.state() == "locked"
    wait_node(d, "Lock", "button")
    d.key("ctrl+l")
    wait_node(d, "Master password")
    d.type("second new one")
    d.key("Return")
    d.wait(lambda: daemon.state() == "unlocked")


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
    wait_node(d, "Allow Chromium to use Voult?")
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
    time.sleep(0.6)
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
    """900x600, sync line, notice, daemon loss and return."""
    daemon = run("unlocked", "--sync", "sign_in_needed", fake=True)
    daemon.app()
    d.eval("const w = global.get_window_actors()[0].meta_window; w.unmaximize(3);"
           "w.move_resize_frame(true, 100, 80, 900, 600); true")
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
    assert field_pixels(d, OUT + "/short-again.png") == fresh


def test_escape(d, run):
    """Esc goes one step back, keeps typed text, and only then dismisses."""
    daemon = run("locked")
    app = daemon.app("--unlock", title="Unlock Voult")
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
    app = daemon.app("--unlock", title="Unlock Voult")
    click(d, "Use recovery file", "button", window="Unlock Voult")
    wait_node(d, "Choose file\u2026", "button")
    d.key("Return")
    d.key("Return")
    d.wait_window("Open File", 30, focused=True)
    time.sleep(1.5)
    assert [w["title"] for w in d.windows()].count("Open File") == 1, d.windows()
    path = os.path.join(d.root, "recovery.pdf")
    with open(path, "w") as f:
        f.write("%PDF VOULT-RECOVERY-V2")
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


TESTS = {name[5:]: f for name, f in globals().items() if name.startswith("test_")}


class Skip(Exception):
    pass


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
                    raise Skip
                shutil.rmtree(os.path.join(d.env["XDG_RUNTIME_DIR"], "voult"), ignore_errors=True)
                daemons.append(Daemon(d, args.daemon, state, list(extra)))
                return daemons[-1]

            try:
                TESTS[name](d, run)
                print("PASS", name, flush=True)
            except Skip:
                print("SKIP", name, "(needs the fake daemon)")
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
