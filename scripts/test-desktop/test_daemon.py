#!/usr/bin/env python3
"""voultd in the private GNOME session: lock signals, windows, clipboard.

    cargo build -p voultd
    python3 scripts/test-desktop/test_daemon.py [--fake] [--only sleep,idle]

--fake runs the daemon around a stand-in engine (crates/voultd/src/fake_engine.rs)
instead of the vault; everything else is the same code.
"""

import argparse
import json
import os
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from desktop import Desktop  # noqa: E402
from gi.repository import Gio, GLib  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PASSWORD = "correct horse battery staple"
SECRET = "s3cret-pass-Z9!"

# A window that says when it is focused, as voult-app does.
APP = r'''#!/usr/bin/env python3
import os, sys, time, gi
# Read before GTK takes it out of the environment.
TOKEN = os.environ.get("XDG_ACTIVATION_TOKEN")
gi.require_version("Gtk", "4.0")
from gi.repository import Gio, Gtk

with open(os.environ["STUB_LOG"], "a") as log:
    log.write("%s %d %s\n" % (" ".join(sys.argv[1:]) or "-", os.getpid(),
                              "token" if TOKEN else "plain"))

# A start slower than the daemon waits for.
if os.path.exists(os.environ["STUB_LOG"] + ".slow"):
    time.sleep(3)

def activate(app):
    window = Gtk.ApplicationWindow(application=app, title="Voult stub")
    window.set_default_size(300, 200)
    def active(w, _):
        if w.is_active():
            print("focused", flush=True)
    window.connect("notify::is-active", active)
    # As GPUI does with its first window.
    if TOKEN:
        window.set_startup_id(TOKEN)
    window.present()

app = Gtk.Application(application_id=None, flags=Gio.ApplicationFlags.NON_UNIQUE)
app.connect("activate", activate)
app.run([])
'''

# Puts its argument on the Wayland clipboard once focused, like a user copying.
WINDOW = r'''
import sys, gi
gi.require_version("Gtk", "4.0")
from gi.repository import Gio, Gtk

def activate(app):
    window = Gtk.ApplicationWindow(application=app, title=sys.argv[1])
    window.set_default_size(300, 200)
    def active(w, _):
        if w.is_active() and len(sys.argv) > 2:
            w.get_clipboard().set(sys.argv[2])
            print("copied", flush=True)
    window.connect("notify::is-active", active)
    window.present()

app = Gtk.Application(application_id=None, flags=Gio.ApplicationFlags.NON_UNIQUE)
app.connect("activate", activate)
app.run([])
'''


class Refused(Exception):
    def __init__(self, error):
        super().__init__(error["message"])
        self.code = error["code"]


class Client:
    """The socket protocol of voult-proto."""

    def __init__(self, run, role="app"):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(60)
        self.sock.connect(os.path.join(run, "voult", "daemon.sock"))
        self.next = 0
        self.events = []
        self.replies = {}  # they may come out of order
        self._send({"protocol": 1, "role": role})
        assert self._read()["protocol"] == 1

    def _send(self, message):
        body = json.dumps(message).encode()
        self.sock.sendall(struct.pack("<I", len(body)) + body)

    def _exactly(self, n):
        data = b""
        while len(data) < n:
            piece = self.sock.recv(n - len(data))
            if not piece:
                raise ConnectionError("closed by voultd")
            data += piece
        return data

    def _read(self):
        return json.loads(self._exactly(struct.unpack("<I", self._exactly(4))[0]))

    def send(self, do, **fields):
        self.next += 1
        self._send({"id": self.next, "body": {"do": do, **fields}})
        return self.next

    def reply(self, id):
        while id not in self.replies:
            message = self._read()
            if "event" in message:
                self.events.append(message["event"]["event"])
            else:
                self.replies[message["reply"]["id"]] = message["reply"]["result"]
        result = self.replies.pop(id)
        if "Err" in result:
            raise Refused(result["Err"])
        return result["Ok"].get("with")

    def ask(self, do, **fields):
        return self.reply(self.send(do, **fields))


class Logind:
    """A stand-in for systemd-logind on the private "system" bus, and as much of
    GDM as the shell needs to have a lock screen."""

    XML = """<node>
      <interface name="org.freedesktop.login1.Manager">
        <method name="Inhibit"><arg type="s" direction="in"/><arg type="s" direction="in"/>
          <arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="h" direction="out"/></method>
        <method name="GetSessionByPID"><arg type="u" direction="in"/><arg type="o" direction="out"/></method>
        <method name="GetUser"><arg type="u" direction="in"/><arg type="o" direction="out"/></method>
        <signal name="PrepareForSleep"><arg type="b"/></signal>
      </interface>
      <interface name="org.gnome.DisplayManager.Manager">
        <method name="RegisterSession"/><method name="RegisterDisplay"/>
        <property name="Version" type="s" access="read"/>
      </interface>
      <interface name="org.freedesktop.login1.User">
        <property name="Display" type="(so)" access="read"/>
      </interface>
      <interface name="org.freedesktop.login1.Session">
        <method name="SetLockedHint"><arg type="b" direction="in"/></method>
        <property name="LockedHint" type="b" access="read"/>
        <signal name="Lock"/>
      </interface>
    </node>"""
    ROOT = "/org/freedesktop/login1"
    USER = ROOT + "/user/_1000"
    SESSION = ROOT + "/session/_31"

    def __init__(self, address):
        self.address = address
        self.inhibitors = []  # voultd's read ends; EOF when it closes its end
        self.own = None  # what GetSessionByPID answers
        self.others = 0
        self.ready = threading.Event()
        threading.Thread(target=self._serve, daemon=True).start()
        assert self.ready.wait(10)

    def _serve(self):
        context = GLib.MainContext()
        context.push_thread_default()
        self.conn = Gio.DBusConnection.new_for_address_sync(
            self.address, Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT
            | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION, None, None)
        interfaces = {i.name.rsplit(".", 1)[1]: i
                      for i in Gio.DBusNodeInfo.new_for_xml(self.XML).interfaces
                      if i.name.startswith("org.freedesktop.login1")}
        for path, name in ((self.ROOT, "Manager"), (self.USER, "User"), (self.SESSION, "Session")):
            self.conn.register_object(path, interfaces[name], self._call, self._get, None)
        gdm = next(i for i in Gio.DBusNodeInfo.new_for_xml(self.XML).interfaces
                   if i.name == "org.gnome.DisplayManager.Manager")
        self.conn.register_object("/org/gnome/DisplayManager/Manager", gdm, self._call, self._get, None)
        for owned in ("org.freedesktop.login1", "org.gnome.DisplayManager"):
            self.conn.call_sync("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
                                "RequestName", GLib.Variant("(su)", (owned, 0)), None, 0, -1, None)
        self.ready.set()
        GLib.MainLoop(context).run()

    def _call(self, conn, sender, path, iface, method, args, invocation):
        if method == "Inhibit":
            if args[1] != "Voult":
                self.others += 1
            read, write = os.pipe()
            os.set_blocking(read, False)
            fds = Gio.UnixFDList()
            fds.append(write)
            os.close(write)
            invocation.return_value_with_unix_fd_list(GLib.Variant("(h)", (0,)), fds)
            del fds
            if args[1] == "Voult":
                assert args[0] == "sleep" and args[3] == "delay", args
                self.inhibitors.append(read)
        elif method == "GetSessionByPID" and self.own:
            invocation.return_value(GLib.Variant("(o)", (self.own,)))
        elif method == "GetSessionByPID":
            # As for a systemd user service, which is in no session.
            invocation.return_dbus_error("org.freedesktop.login1.NoSessionForPID", "none")
        elif method == "GetUser":
            invocation.return_value(GLib.Variant("(o)", (self.USER,)))
        else:
            invocation.return_value(None)

    def _get(self, conn, sender, path, iface, name):
        if name == "Version":
            return GLib.Variant("s", "50.0")
        if name == "Display":
            return GLib.Variant("(so)", ("31", self.SESSION))
        return GLib.Variant("b", False)

    def emit(self, path, iface, signal_name, value=None):
        self.conn.emit_signal(None, path, iface, signal_name, value)
        self.conn.flush_sync(None)

    def sleep(self, going):
        self.emit(self.ROOT, "org.freedesktop.login1.Manager", "PrepareForSleep",
                  GLib.Variant("(b)", (going,)))

    def new_session(self):
        self.emit(self.ROOT, "org.freedesktop.login1.Manager", "SessionNew",
                  GLib.Variant("(so)", ("99", self.ROOT + "/session/_39")))

    def forge(self, pid, path, iface, signal_name, value=None):
        """What any user of the system bus can do: send a signal straight to
        voultd that claims to be logind's."""
        other = Gio.DBusConnection.new_for_address_sync(
            self.address, Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT
            | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION, None, None)
        def bus(method, arg=None):
            return other.call_sync(
                "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
                method, arg, None, 0, -1, None).unpack()[0]
        # Every connection voultd has on this bus: names are public.
        ours = [n for n in bus("ListNames") if n.startswith(":")
                and bus("GetConnectionUnixProcessID", GLib.Variant("(s)", (n,))) == pid]
        assert ours, "voultd is not on the system bus"
        for name in ours:
            other.emit_signal(name, path, iface, signal_name, value)
        other.flush_sync(None)
        other.close_sync(None)

    def lock(self):
        self.emit(self.SESSION, "org.freedesktop.login1.Session", "Lock")

    def locked_hint(self):
        self.emit(self.SESSION, "org.freedesktop.DBus.Properties", "PropertiesChanged",
                  GLib.Variant("(sa{sv}as)", ("org.freedesktop.login1.Session",
                                              {"LockedHint": GLib.Variant("b", True)}, [])))

    @staticmethod
    def released(fd):
        try:
            return os.read(fd, 1) == b""
        except BlockingIOError:
            return False


class Daemon:
    def __init__(self, desktop, argv, log, **env):
        self.d = desktop
        self.run = desktop.env["XDG_RUNTIME_DIR"]
        self.log_path = log
        self.log = open(log, "w")
        self.p = desktop.spawn(argv, env={"VOULT_LOG_LEVEL": "debug", **env},
                               stdout=self.log, stderr=self.log)
        desktop.wait(lambda: self.said("voultd is ready") or self.p.poll() is not None, 10)
        assert self.p.poll() is None, self.text()
        self.client = Client(self.run)
        if self.client.ask("status")["state"] == "none":
            self.client.ask("prepare_vault", name="Test", device_name="Desk", password=PASSWORD)
            self.client.ask("commit_setup")
            self.client.ask("lock")  # as after any start

    def text(self):
        with open(self.log_path) as f:
            return f.read()

    def said(self, what):
        return what in self.text()

    def state(self):
        return self.client.ask("status")["state"]

    def unlock(self):
        if self.state() != "unlocked":
            self.client.ask("unlock", password=PASSWORD)
        assert self.state() == "unlocked"

    def wait_locked(self, why, timeout=10):
        self.d.wait(lambda: self.state() == "locked", timeout, 0.05)
        assert self.said(why), "not locked by %r:\n%s" % (why, self.text())

    def stop(self):
        if self.p.poll() is None:
            self.p.send_signal(signal.SIGTERM)
            assert self.p.wait(30) == 0, "SIGTERM did not end cleanly:\n" + self.text()
        self.log.close()


def check_socket(d, daemon, logind):
    directory = os.path.join(daemon.run, "voult")
    assert stat.S_IMODE(os.stat(directory).st_mode) == 0o700
    assert stat.S_IMODE(os.stat(os.path.join(directory, "daemon.sock")).st_mode) == 0o600
    with open("/proc/%d/limits" % daemon.p.pid) as f:
        assert "Max core file size        0                    0" in f.read()
    # Undumpable processes' /proc files belong to root.
    assert os.stat("/proc/%d/mem" % daemon.p.pid).st_uid == 0
    second = subprocess.run(daemon.argv, env=d.env, capture_output=True, timeout=20)
    assert second.returncode != 0 and daemon.p.poll() is None, "a second daemon started"


def check_sleep(d, daemon, logind):
    d.wait(lambda: logind.inhibitors, 5)
    daemon.unlock()
    held = logind.inhibitors[-1]
    taken = len(logind.inhibitors)
    assert not logind.released(held), "the inhibitor was not held while awake"
    # Forged by someone else: it must not cost the delay, nor lock anything.
    logind.forge(daemon.p.pid, logind.ROOT, "org.freedesktop.login1.Manager", "PrepareForSleep",
                 GLib.Variant("(b)", (True,)))
    logind.forge(daemon.p.pid, logind.SESSION, "org.freedesktop.login1.Session", "Lock")
    time.sleep(1)
    assert not logind.released(held), "a forged signal released the inhibitor"
    assert daemon.state() == "unlocked", "a forged signal was believed"
    logind.sleep(True)
    d.wait(lambda: logind.released(held), 10, 0.002)
    # Asked at once: the lock was confirmed before the inhibitor went.
    if "fake_engine::daemon" in daemon.argv:  # it takes its time over this one
        assert daemon.said("fake engine: lock Sleep"), "slept without waiting"
    assert daemon.state() == "locked"
    assert daemon.said("locking before sleep")
    logind.sleep(False)
    d.wait(lambda: len(logind.inhibitors) == taken + 1, 5)
    assert not logind.released(logind.inhibitors[-1])


def check_session(d, daemon, logind):
    d.wait(lambda: logind.inhibitors, 5)
    time.sleep(0.3)  # the session is looked up after the inhibitor
    daemon.unlock()
    logind.lock()
    daemon.wait_locked("locking with the session")
    clear_screen(d)
    daemon.unlock()
    before = daemon.text().count("locking with the session")
    logind.locked_hint()
    daemon.wait_locked("locking with the session")
    assert daemon.text().count("locking with the session") == before + 1
    # Started from a login of its own (a terminal over SSH, say): the desktop's
    # session still counts.
    logind.own = logind.ROOT + "/session/_39"
    try:
        logind.new_session()
        clear_screen(d)
        daemon.unlock()
        logind.lock()
        d.wait(lambda: daemon.state() == "locked", 5)
    finally:
        logind.own = None
        logind.new_session()


def clear_screen(d):
    """Unlocking takes long enough for a screen lock still under way to arrive
    during it, and lock again."""
    d.eval("Main.screenShield.deactivate(false); true")
    d.wait(lambda: d.eval("!Main.screenShield.active && !Main.screenShield.locked"), 10)
    time.sleep(1)  # it takes the lock screen down in steps


def check_screen(d, daemon, logind):
    # The session checks' `Lock` reaches the shell too: start from unlocked.
    clear_screen(d)
    daemon.unlock()
    # The shell's real lock screen, which announces org.gnome.ScreenSaver.
    d.eval("Main.screenShield.lock(false); true")
    try:
        daemon.wait_locked("locking with the screen")
    finally:
        d.eval("Main.screenShield.deactivate(false); true")


def check_events(d, daemon, logind):
    watcher = Client(daemon.run)
    watcher.ask("subscribe")
    daemon.unlock()
    daemon.client.ask("lock")
    watcher.ask("status")
    d.wait(lambda: watcher.ask("status") and "locked" in watcher.events, 5)
    assert "unlocked" in watcher.events, watcher.events


def check_clipboard(d, daemon, logind):
    assert "DISPLAY" in d.env
    def paste():
        r = subprocess.run(["wl-paste", "--no-newline"], env=d.env, capture_output=True, timeout=10)
        return r.stdout.decode() if r.returncode == 0 else ""

    windows = []

    def copy(text):
        for w in windows:
            os.killpg(w.pid, signal.SIGKILL)
        windows.clear()
        copier = d.spawn([sys.executable, "-c", WINDOW, "copier", text],
                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        windows.append(copier)
        assert copier.stdout.readline().strip() == b"copied"
        # Another window takes the focus: the owner of the secret is in the back.
        time.sleep(0.3)
        windows.append(d.spawn([sys.executable, "-c", WINDOW, "bystander"],
                               stderr=subprocess.DEVNULL))
        d.wait_window("bystander", focused=True)

    def set_seconds(seconds):
        daemon.unlock()
        daemon.client.ask("set_settings", settings={
            "idle_minutes": 15, "sync_nearby": True, "clear_clipboard_seconds": seconds})

    # After the delay, with the copying window not focused.
    set_seconds(5)
    copy(SECRET)
    daemon.client.ask("copied", text=SECRET)
    assert paste() == SECRET
    d.wait(lambda: daemon.said("cleared a copied secret"), 15)
    time.sleep(0.3)
    assert paste() == "", "the secret is still on the clipboard"

    # Something else was copied meanwhile: left alone.
    set_seconds(1)
    copy("shopping list")
    daemon.client.ask("copied", text=SECRET)
    d.wait(lambda: daemon.said("the clipboard holds something else"), 10)
    assert paste() == "shopping list"

    # On lock, long before the delay.
    set_seconds(300)
    copy(SECRET)
    daemon.client.ask("copied", text=SECRET)
    before = daemon.text().count("cleared a copied secret")
    daemon.client.ask("lock")
    d.wait(lambda: daemon.text().count("cleared a copied secret") == before + 1, 10)
    time.sleep(0.3)
    assert paste() == ""

    # On quit: still empty once the daemon, which served the empty text, is gone.
    set_seconds(300)
    copy(SECRET)
    daemon.client.ask("copied", text=SECRET)
    daemon.stop()
    time.sleep(0.5)
    left = paste()
    assert left != SECRET, "the secret survived quitting"
    for w in windows:
        os.killpg(w.pid, signal.SIGKILL)


def notifications(d):
    return d.eval("Main.messageTray.getSources().flatMap(s => s.notifications).map(n => n.title)")


def lines(path):
    try:
        with open(path) as f:
            return f.read().split("\n")[:-1]
    except FileNotFoundError:
        return []


def approved_browser(daemon):
    """Approving opens a prompt window, which is waited for and closed so that
    it does not turn up in the middle of what follows."""
    log = os.path.join(daemon.d.root, "stub.log")
    open(log, "w").close()
    host = Client(daemon.run, "browser")
    secret = "test-browser-secret-0123456789abcdef"
    try:
        host.ask("connect", secret=secret, browser="Chrome")
    except Refused as e:
        assert e.code == "needs_approval", e.code
        prompt = daemon.client.ask("status")["browser"]
        daemon.d.wait(lambda: lines(log), 10)
        daemon.client.ask("answer_browser", browser=prompt["browser"], allow=True)
        os.kill(int(lines(log)[0].split()[1]), signal.SIGTERM)
        time.sleep(0.5)
        host.ask("connect", secret=secret, browser="Chrome")
    return host


def check_prompt(d, daemon, logind):
    """A new browser gets a prompt window, unless an open app can ask instead."""
    log = os.path.join(d.root, "stub.log")
    daemon.unlock()

    def connect(secret):
        host = Client(daemon.run, "browser")
        try:
            host.ask("connect", secret=secret, browser="Newcomer")
        except Refused as e:
            assert e.code == "needs_approval", e.code
        prompt = daemon.client.ask("status")["browser"]
        if prompt:
            daemon.client.ask("answer_browser", browser=prompt["browser"], allow=False)

    open(log, "w").close()
    connect("first-browser-secret-0123456789abcdef")
    d.wait(lambda: lines(log), 10)
    assert lines(log)[0].startswith("--prompt "), lines(log)
    os.kill(int(lines(log)[0].split()[1]), signal.SIGTERM)
    time.sleep(0.5)
    app = Client(daemon.run)
    app.ask("subscribe")
    open(log, "w").close()
    connect("second-browser-secret-0123456789abcde")
    time.sleep(1.5)
    assert not lines(log), "a prompt window although an app is open"
    app.sock.close()
    # That app never said the question was on screen, so it was announced; the
    # stand-in engine never withdraws it. Later checks start without it.
    d.eval("Main.messageTray.getSources().flatMap(s => s.notifications)"
           ".forEach(n => n.destroy()); true")


def check_window(d, daemon, logind):
    """A new window is focused: no notification."""
    log = os.path.join(d.root, "stub.log")
    daemon.unlock()
    host = approved_browser(daemon)
    daemon.client.ask("lock")
    open(log, "w").close()
    before = len(notifications(d))
    waiting = host.send("request_unlock")
    second = host.send("request_unlock")
    d.wait_window("Voult stub", focused=True)
    time.sleep(1.5)
    assert len(notifications(d)) == before, "a focused window was announced"
    assert [l.split()[0] for l in lines(log)] == ["--unlock"], lines(log)
    daemon.unlock()
    host.reply(waiting)
    host.reply(second)
    os.kill(int(lines(log)[0].split()[1]), signal.SIGTERM)


def click_notification(d):
    """A real click: the shell only hands out a token that focuses for real
    input. In strict mode GNOME also says "python3 is ready" about a window
    that asked for focus, so that banner is cleared out of the way first."""
    d.eval("Main.messageTray.getSources().flatMap(s => s.notifications)"
           ".filter(n => n.title !== 'Voult is waiting').forEach(n => n.destroy());"
           "Main.messageTray._updateState(); true")
    d.wait(lambda: d.eval("Main.messageTray._notification?.title === 'Voult is waiting'"
                          " && !!Main.messageTray._banner?.mapped"), 10)
    time.sleep(0.6)  # it slides in
    x, y = d.eval("(() => { const b = Main.messageTray._banner;"
                  "const [x, y] = b.get_transformed_position();"
                  "const [w, h] = b.get_transformed_size();"
                  "return [x + w / 3, y + h / 2]; })()")
    d.click(x, y)


def check_inapp(d, daemon, logind):
    """A question an open app shows itself: without word within a second that its
    window has focus, a notification, whose click opens a prompt window."""
    log = os.path.join(d.root, "stub.log")
    daemon.unlock()
    app = Client(daemon.run)
    app.ask("subscribe")
    clear = ("Main.messageTray.getSources().flatMap(s => s.notifications)"
             ".forEach(n => n.destroy()); true")
    d.eval(clear)
    hosts = []

    def ask(secret):
        hosts.append(Client(daemon.run, "browser"))
        try:
            hosts[-1].ask("connect", secret=secret + "-0123456789abcdef" * 2, browser="Newcomer")
        except Refused as e:
            assert e.code == "needs_approval", e.code
        prompt = daemon.client.ask("status")["browser"]
        # Not our helper, so the program named is the one that connected.
        assert prompt["program"] == os.path.realpath(sys.executable), prompt
        return prompt["browser"]

    def deny(browser, allow=False):
        daemon.client.ask("answer_browser", browser=browser, allow=allow)

    open(log, "w").close()
    seen = ask("seen")
    app.ask("prompt_seen")  # the window has focus and shows it
    time.sleep(1.8)
    assert "Voult is waiting" not in notifications(d), "announced although seen"
    deny(seen, allow=True)  # not a third refusal, which would end the prompts

    hidden = ask("hidden")
    d.wait(lambda: "Voult is waiting" in notifications(d), 3)
    app.ask("prompt_seen")  # the user came to the window
    d.wait(lambda: "Voult is waiting" not in notifications(d), 5)
    deny(hidden)

    gone = ask("gone")
    d.wait(lambda: "Voult is waiting" in notifications(d), 3)
    deny(gone)
    d.wait(lambda: "Voult is waiting" not in notifications(d), 5)
    assert not lines(log), "a window although an app is open"

    d.eval(clear)
    daemon.client.ask("status")
    clicked = ask("clicked")
    click_notification(d)
    d.wait(lambda: lines(log), 10)
    assert lines(log)[0].startswith("--prompt ") and lines(log)[0].endswith("token"), lines(log)
    d.wait_window("Voult stub", focused=True)
    deny(clicked)
    os.kill(int(lines(log)[0].split()[1]), signal.SIGTERM)
    app.sock.close()


def check_notify(d, daemon, logind):
    """Strict focus: the notification of plan 11.2, and its activation token."""
    log = os.path.join(d.root, "stub.log")
    daemon.unlock()
    host = approved_browser(daemon)
    daemon.client.ask("lock")
    d.eval("new imports.gi.Gio.Settings({schema_id: 'org.gnome.desktop.wm.preferences'})"
           ".set_string('focus-new-windows', 'strict'); true")
    front = d.spawn([sys.executable, "-c", WINDOW, "front"], stderr=subprocess.DEVNULL)
    try:
        d.wait_window("front")
        d.eval("global.get_window_actors().map(a => a.meta_window)"
               ".find(w => w.title === 'front').activate(global.get_current_time()); true")
        d.wait_window("front", focused=True)
        d.key("shift")
        open(log, "w").close()
        waiting = host.send("request_unlock")
        d.wait(lambda: "Voult is waiting" in notifications(d), 10)
        assert not d.window("Voult stub")["focused"]
        click_notification(d)
        d.wait(lambda: len(lines(log)) == 2, 10)
        assert lines(log)[1].endswith("token"), lines(log)
        d.wait_window("Voult stub", focused=True)
        d.wait(lambda: "Voult is waiting" not in notifications(d), 5)
        # The replaced window did not count as a dismissal.
        host.sock.settimeout(1)
        try:
            host.reply(waiting)
            raise AssertionError("the request ended early")
        except TimeoutError:
            pass
        host.sock.settimeout(30)
        # Closing the window ends the request.
        os.kill(int(lines(log)[1].split()[1]), signal.SIGTERM)
        try:
            host.reply(waiting)
            raise AssertionError("unlocked by closing a window")
        except Refused as e:
            assert e.code == "locked", e.code
    finally:
        os.killpg(front.pid, signal.SIGKILL)
        d.eval("new imports.gi.Gio.Settings({schema_id: 'org.gnome.desktop.wm.preferences'})"
               ".reset('focus-new-windows'); true")


def check_join(d, daemon, logind):
    """A computer that asks to join a locked vault: a notification, and an unlock
    window only on a click. Gone again when that computer gives up."""
    log = os.path.join(d.root, "stub.log")
    open(log, "w").close()
    ask = lambda: daemon.client.ask("start_join", device_name="Desk", mailbox=True)
    ask()
    d.wait(lambda: "Voult is waiting" in notifications(d), 10)
    time.sleep(1)
    assert not lines(log), "a window opened by itself"
    daemon.client.ask("cancel_join")
    d.wait(lambda: "Voult is waiting" not in notifications(d), 5)
    ask()
    click_notification(d)
    d.wait(lambda: lines(log), 10)
    assert lines(log)[0].startswith("--unlock ") and lines(log)[0].endswith("token"), lines(log)
    d.wait_window("Voult stub", focused=True)
    d.wait(lambda: "Voult is waiting" not in notifications(d), 5)
    os.kill(int(lines(log)[0].split()[1]), signal.SIGTERM)


def check_late(d, daemon, logind):
    """A slow start: announced after a second, withdrawn once focused."""
    log = os.path.join(d.root, "stub.log")
    daemon.unlock()
    host = approved_browser(daemon)
    daemon.client.ask("lock")
    d.eval("Main.messageTray.getSources().flatMap(s => s.notifications).forEach(n => n.destroy()); true")
    open(log, "w").close()
    open(log + ".slow", "w").close()
    try:
        waiting = host.send("request_unlock")
        d.wait(lambda: "Voult is waiting" in notifications(d), 2.5)
        d.wait_window("Voult stub", focused=True)
        d.wait(lambda: "Voult is waiting" not in notifications(d), 5)
        assert len(lines(log)) == 1
        daemon.unlock()
        host.reply(waiting)
        os.kill(int(lines(log)[0].split()[1]), signal.SIGTERM)
    finally:
        os.unlink(log + ".slow")


def check_fallback(d, daemon, logind):
    """No Mutter and no Wayland: idle time counts from the last use of Voult.
    Run on a daemon with a session bus of its own and a 4 second limit."""
    daemon.unlock()
    for _ in range(7):
        time.sleep(1)
        daemon.client.ask("activity")
        daemon.client.ask("status")
    assert daemon.state() == "unlocked", "locked although Voult was in use"
    started = time.time()
    daemon.wait_locked("locking after being idle", 15)
    assert 3 < time.time() - started < 8
    assert daemon.said("counting from the last use of Voult")


def check_idle(d, daemon, logind):
    """Run on a daemon with a 4 second limit."""
    d.key("shift")
    daemon.unlock()
    for _ in range(8):
        time.sleep(1)
        d.key("shift")
    assert daemon.state() == "unlocked", "locked although the user was typing"
    started = time.time()
    daemon.wait_locked("locking after being idle", 15)
    assert time.time() - started > 3
    assert daemon.said("idle time comes from Mutter")
    # A second round: the watch fires again after the user was back.
    d.key("shift")
    daemon.unlock()
    before = daemon.text().count("locking after being idle")
    d.wait(lambda: daemon.state() == "locked", 15, 0.2)
    assert daemon.text().count("locking after being idle") > before
    # Unlocked without touching the desktop (the developer tool, say): a watch
    # that has fired must be set again, or the vault stays open.
    before = daemon.text().count("locking after being idle")
    daemon.client.ask("unlock", password=PASSWORD)
    d.wait(lambda: daemon.text().count("locking after being idle") > before, 15, 0.2)


def check_quit(d, daemon, logind):
    daemon.unlock()
    watcher = Client(daemon.run)
    watcher.ask("subscribe")
    daemon.client.ask("quit")
    assert daemon.p.wait(30) == 0, daemon.text()
    # Locked first, and the subscriber was told.
    try:
        while True:
            watcher.events.append(watcher._read()["event"]["event"])
    except ConnectionError:
        assert "locked" in watcher.events, watcher.events
    assert not os.path.exists(os.path.join(daemon.run, "voult", "daemon.sock"))


CHECKS = {
    "socket": check_socket, "events": check_events, "sleep": check_sleep,
    "session": check_session, "screen": check_screen, "prompt": check_prompt,
    "window": check_window,
    "notify": check_notify, "join": check_join, "inapp": check_inapp, "late": check_late, "clipboard": check_clipboard,
    "quit": check_quit, "idle": check_idle, "fallback": check_fallback,
}


def fake_binary():
    out = subprocess.run(["cargo", "test", "-p", "voultd", "--no-run", "--message-format=json"],
                         cwd=REPO, capture_output=True, text=True, check=True).stdout
    binary = next(m["executable"] for m in map(json.loads, out.splitlines()) if m.get("executable"))
    return [binary, "--ignored", "--exact", "fake_engine::daemon", "--nocapture"]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--fake", action="store_true")
    parser.add_argument("--daemon", default=os.path.join(REPO, "target/debug/voultd"))
    parser.add_argument("--only")
    args = parser.parse_args()
    argv = fake_binary() if args.fake else [args.daemon]
    names = args.only.split(",") if args.only else list(CHECKS)
    if args.fake and "inapp" in names:
        print("skip inapp: the stand-in engine raises no real prompts")
        names.remove("inapp")
    if not args.fake and "join" in names:
        print("skip join: it needs a second computer; run it with --fake")
        names.remove("join")
    failed = []
    logind = None

    def services(env):
        nonlocal logind
        logind = Logind(env["DBUS_SYSTEM_BUS_ADDRESS"])

    with Desktop(x11=True, before_shell=services) as d:
        app = os.path.join(d.root, "voult-app")
        with open(app, "w") as f:
            f.write(APP)
        os.chmod(app, 0o700)
        env = {"VOULT_APP": app, "STUB_LOG": os.path.join(d.root, "stub.log")}
        daemon = None
        for name in names:
            # These need a daemon of their own; the idle checks with a short limit.
            alone = name in ("idle", "fallback", "inapp")  # inapp: no refusals yet
            if daemon and (alone or daemon.p.poll() is not None):
                daemon.stop()
                daemon = None
            if daemon is None:
                extra = {"VOULT_IDLE_SECONDS": "4"} if name in ("idle", "fallback") else {}
                if name == "fallback":
                    extra.update(DBUS_SESSION_BUS_ADDRESS=d._bus(), WAYLAND_DISPLAY="none")
                logind.inhibitors.clear()
                daemon = Daemon(d, argv, os.path.join(d.root, "daemon-%s.log" % name), **env, **extra)
                daemon.argv = argv
            try:
                # The shell hears the stand-in logind too and locks its screen.
                clear_screen(d)
                CHECKS[name](d, daemon, logind)
                print("ok  ", name, flush=True)
            except Exception:
                import traceback
                failed.append(name)
                print("FAIL", name, flush=True)
                traceback.print_exc()
                print(daemon.text()[-4000:])
                daemon.stop()
                daemon = None
        if daemon:
            daemon.stop()
    print("failed:", ", ".join(failed) if failed else "none")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
