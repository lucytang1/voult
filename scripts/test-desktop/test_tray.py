#!/usr/bin/env python3
"""Drives the real voult-tray on a private D-Bus session, with a stand-in
StatusNotifierWatcher/host and a fake voult-app. `RealDaemonTest` runs it as the
real `voultd` starts it; the others use a minimal fake daemon, because they need
late, unreadable or made-up answers (sync states) on demand.

    cargo build -p voultd -p voult-tray && python3 scripts/test-desktop/test_tray.py
"""

import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.dont_write_bytecode = True


from gi.repository import Gio, GLib

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TRAY = os.environ.get("VOULT_TRAY", os.path.join(ROOT, "target/debug/voult-tray"))
SNI = "org.kde.StatusNotifierItem"
MENU = "com.canonical.dbusmenu"
WATCHER_XML = """<node><interface name="org.kde.StatusNotifierWatcher">
  <method name="RegisterStatusNotifierItem"><arg type="s" direction="in"/></method>
  <property name="IsStatusNotifierHostRegistered" type="b" access="read"/>
</interface></node>"""


def wait(cond, timeout=8):
    end = time.time() + timeout
    while True:
        try:
            value = cond()
        except GLib.Error:
            value = None
        if value:
            return value
        if time.time() > end:
            raise AssertionError("condition not met in %ss" % timeout)
        time.sleep(0.02)


class Daemon:
    """Just enough of voultd: hello, subscribe, status, lock, quit."""

    def __init__(self, run):
        self.path = os.path.join(run, "voult", "daemon.sock")
        os.makedirs(os.path.dirname(self.path), mode=0o700, exist_ok=True)
        self.state, self.requests, self.clients = "locked", [], []
        self.sync = {"mailbox": None, "state": "not_backed_up", "last_ms": None, "nearby": 0}
        self.hold, self.held, self.garbage, self.hellos = False, [], False, 0
        self.start()

    def start(self):
        self.server = socket.socket(socket.AF_UNIX)
        self.server.bind(self.path)
        self.server.listen()
        threading.Thread(target=self._accept, args=(self.server,), daemon=True).start()

    def stop(self):
        for s in [self.server, *self.clients]:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            s.close()
        self.clients = []
        if os.path.exists(self.path):
            os.unlink(self.path)

    def _accept(self, server):
        while True:
            try:
                client, _ = server.accept()
            except OSError:
                return
            self.clients.append(client)
            threading.Thread(target=self._serve, args=(client,), daemon=True).start()

    def _serve(self, client):
        stream = client.makefile("rb")

        def read():
            head = stream.read(4)
            return json.loads(stream.read(struct.unpack("<I", head)[0])) if head else None

        try:
            hello = read()
            assert hello == {"protocol": 1, "role": "app"}, hello
            self.hellos += 1
            self._write(client, {"protocol": 1, "version": "fake"})
            while message := read():
                do = message["body"]["do"]
                self.requests.append(do)
                reply = {"is": "done"}
                if do == "status":
                    reply = {"is": "status", "with": {
                        "state": self.state, "vault_id": None, "vault_name": None,
                        "this_device": None, "recovery_file_lost": False,
                        "recovery_made_ms": None, "sync": self.sync, "join": None,
                        "joining": None, "browser": None, "notices": []}}
                answer = {"reply": {"id": message["id"], "result": {"Ok": reply}}}
                if do == "status" and self.hold:
                    # Answered late, as of now: replies may arrive out of order.
                    self.hold = False
                    self.held.append((client, answer))
                    continue
                self._write(client, answer)
                if do == "status" and self.garbage:
                    client.sendall(struct.pack("<I", 1) + b"?")
                if do == "lock":
                    self.set("locked")
                if do == "quit":
                    self.stop()
        except OSError:
            pass

    @staticmethod
    def _write(client, message):
        body = json.dumps(message).encode()
        client.sendall(struct.pack("<I", len(body)) + body)

    def release(self):
        for client, answer in self.held:
            self._write(client, answer)
        self.held = []

    def set(self, vault=None, **sync):
        self.state = vault or self.state
        self.sync = {**self.sync, **sync}
        event = {"event": "sync_status", **self.sync} if sync else {
            "event": "unlocked" if self.state == "unlocked" else "locked"}
        for client in list(self.clients):
            self._write(client, {"event": event})


class Watcher:
    def __init__(self, address):
        self.items = []
        self.context = GLib.MainContext()
        self.ready = threading.Event()
        threading.Thread(target=self._run, args=(address,), daemon=True).start()
        self.ready.wait(5)

    def _run(self, address):
        self.context.push_thread_default()
        self.bus = connect(address)
        info = Gio.DBusNodeInfo.new_for_xml(WATCHER_XML).interfaces[0]

        def call(_bus, _sender, _path, _iface, _method, args, invocation):
            self.items.append(args.unpack()[0])
            invocation.return_value(None)

        self.bus.register_object("/StatusNotifierWatcher", info, call,
                                 lambda *_: GLib.Variant("b", True), None)
        Gio.bus_own_name_on_connection(
            self.bus, "org.kde.StatusNotifierWatcher", Gio.BusNameOwnerFlags.NONE,
            lambda *_: self.ready.set(), None)
        GLib.MainLoop(self.context).run()


def connect(address):
    return Gio.DBusConnection.new_for_address_sync(
        address, Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT
        | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION, None, None)


class TrayTest(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="vt-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.run_dir = os.path.join(self.root, "run")
        os.mkdir(self.run_dir, 0o700)
        bus = subprocess.Popen(["dbus-daemon", "--session", "--nofork", "--print-address"],
                               stdout=subprocess.PIPE, text=True,
                               env={"PATH": os.environ["PATH"], "XDG_RUNTIME_DIR": self.run_dir,
                                    "HOME": self.root})
        self.addCleanup(self.end, bus)
        self.address = bus.stdout.readline().strip()
        self.bus = connect(self.address)
        self.calls = os.path.join(self.root, "calls")
        app = os.path.join(self.root, "voult-app")
        with open(app, "w") as f:
            f.write('#!/bin/sh\necho "$$|$*|$XDG_ACTIVATION_TOKEN" >> "%s"\n'
                    '[ "$1" = --unlock ] && exec sleep 30\n' % self.calls)
        os.chmod(app, 0o755)
        self.env = {"PATH": os.environ["PATH"], "HOME": self.root,
                    "XDG_RUNTIME_DIR": self.run_dir, "VOULT_APP": app,
                    "DBUS_SESSION_BUS_ADDRESS": self.address,
                    "XDG_ACTIVATION_TOKEN": "inherited"}

    @staticmethod
    def end(process):
        if process.poll() is None:
            process.terminate()
        process.wait(5)
        for stream in (process.stdout, process.stderr):
            if stream:
                stream.close()

    def daemon(self):
        daemon = Daemon(self.run_dir)
        self.addCleanup(daemon.stop)
        return daemon

    def tray(self):
        process = subprocess.Popen([TRAY], env=self.env, stderr=subprocess.PIPE, text=True)
        self.addCleanup(self.end, process)
        return process

    def start(self):
        daemon, watcher = self.daemon(), Watcher(self.address)
        process = self.tray()
        self.item = wait(lambda: watcher.items)[0]
        return daemon, process

    def call(self, path, iface, method, sig=None, *args):
        return self.bus.call_sync(
            self.item, path, iface, method, GLib.Variant(sig, args) if sig else None, None,
            Gio.DBusCallFlags.NONE, 5000, None).unpack()

    def prop(self, name):
        return self.call("/StatusNotifierItem", "org.freedesktop.DBus.Properties", "Get",
                         "(ss)", SNI, name)[0]

    def menu(self):
        """[(id, label, enabled)] without the separators."""
        _, (_, _, children) = self.call("/MenuBar", MENU, "GetLayout", "(iias)", 0, -1, [])
        return [(i, p.get("label", ""), p.get("enabled", True))
                for i, p, _ in children if p.get("type") != "separator"]

    def labels(self):
        return [label for _, label, _ in self.menu()]

    def click(self, label, token=None):
        item = next(i for i, text, _ in self.menu() if text == label)
        if token:
            self.call("/StatusNotifierItem", SNI, "ProvideXdgActivationToken", "(s)", token)
        self.call("/MenuBar", MENU, "Event", "(isvu)", item, "clicked", GLib.Variant("i", 0), 0)

    def launches(self, count):
        def lines():
            if not os.path.exists(self.calls):
                return None
            with open(self.calls) as f:
                got = f.read().split()
            return got if len(got) >= count else None
        return [line.split("|") for line in wait(lines)]

    def test_icon_menu_and_lock(self):
        daemon, _ = self.start()
        self.assertEqual(self.labels(), ["Open Voult", "Unlock…", "Not backed up", "Quit Voult"])
        self.assertEqual([enabled for _, _, enabled in self.menu()], [True, True, False, True])
        self.assertEqual(self.prop("Status"), "Active")
        self.assertEqual(self.prop("ToolTip")[2:], ("Voult", "Locked · Not backed up"))
        locked = self.prop("IconPixmap")
        self.assertEqual([w for w, _, _ in locked], [16, 22, 24, 32, 40, 48])
        for width, height, data in locked:
            self.assertEqual(len(data), 4 * width * height)

        daemon.set("unlocked")
        wait(lambda: "Lock" in self.labels())
        self.assertNotEqual(self.prop("IconPixmap"), locked)

        self.click("Lock")
        wait(lambda: "Unlock…" in self.labels())
        self.assertIn("lock", daemon.requests)
        self.assertEqual(self.prop("IconPixmap"), locked)

        daemon.set("none")
        wait(lambda: self.labels() == ["Open Voult", "Quit Voult"])

    def test_sync_line_and_attention(self):
        daemon, _ = self.start()
        plain = self.prop("IconPixmap")
        daemon.set(mailbox="drive", state="synced", last_ms=int(time.time() * 1000) - 130_000)
        wait(lambda: "Synced 2 min ago" in self.labels())
        daemon.set(state="sign_in_needed")
        wait(lambda: self.prop("Status") == "NeedsAttention")
        self.assertIn("Sign in to Drive again", self.labels())
        self.assertNotEqual(self.prop("AttentionIconPixmap"), plain)
        daemon.set(state="waiting")
        wait(lambda: self.prop("Status") == "Active")
        self.assertIn("Waiting for Drive", self.labels())
        self.assertEqual(self.prop("IconPixmap"), plain)

    def test_opening_the_app(self):
        daemon, _ = self.start()
        self.call("/StatusNotifierItem", SNI, "ProvideXdgActivationToken", "(s)", "tok-1")
        self.call("/StatusNotifierItem", SNI, "Activate", "(ii)", 0, 0)
        self.assertEqual(self.launches(1)[0][1:], ["", "tok-1"])
        # No token from the host: the inherited one must not be passed on.
        self.click("Open Voult")
        self.assertEqual(self.launches(2)[1][1:], ["", ""])
        self.click("Unlock…", token="tok-2")
        first = self.launches(3)[2]
        self.assertEqual(first[1:], ["--unlock", "tok-2"])
        # Asking again replaces the window, never leaves two.
        self.click("Unlock…")
        second = self.launches(4)[3]
        wait(lambda: not os.path.exists("/proc/%s" % first[0]))
        self.assertTrue(os.path.exists("/proc/%s" % second[0]))
        os.kill(int(second[0]), 15)
        self.assertNotIn("unlock", daemon.requests)

    def test_a_late_status_does_not_win(self):
        daemon, _ = self.start()
        daemon.hold = True
        daemon.set("unlocked")
        wait(lambda: daemon.held)
        daemon.set("locked")
        time.sleep(0.3)
        daemon.release()
        time.sleep(0.3)
        self.assertIn("Unlock…", self.labels())

    def test_change_before_the_first_status(self):
        daemon, watcher = self.daemon(), Watcher(self.address)
        daemon.hold = True
        self.tray()
        wait(lambda: daemon.held)
        daemon.set("unlocked")
        time.sleep(0.3)
        daemon.release()
        self.item = wait(lambda: watcher.items)[0]
        wait(lambda: "Lock" in self.labels())

    def test_unreadable_messages_do_not_spin(self):
        daemon, _ = self.start()
        daemon.garbage = True
        before = daemon.hellos
        daemon.set("unlocked")
        time.sleep(1)
        self.assertLessEqual(daemon.hellos - before, 6)

    def test_quit(self):
        daemon, process = self.start()
        self.click("Quit Voult")
        self.assertEqual(process.wait(3), 0)
        self.assertIn("quit", daemon.requests)

    def test_daemon_restart_then_gone(self):
        daemon, process = self.start()
        daemon.set("unlocked")
        wait(lambda: "Lock" in self.labels())
        daemon.stop()
        wait(lambda: self.labels() == ["Open Voult", "Quit Voult"])
        daemon.state = "locked"
        daemon.start()
        wait(lambda: "Unlock…" in self.labels())
        daemon.stop()
        self.assertEqual(process.wait(10), 0)

    def test_no_daemon(self):
        Watcher(self.address)
        self.assertEqual(self.tray().wait(10), 0)

    def test_waits_quietly_for_a_watcher(self):
        self.daemon()
        process = self.tray()
        time.sleep(1.5)
        self.assertIsNone(process.poll())
        watcher = Watcher(self.address)
        self.item = wait(lambda: watcher.items)[0]
        self.assertEqual(self.prop("Id"), "voult")
        # A second tray for the same daemon leaves at once.
        self.assertEqual(self.tray().wait(3), 0)
        process.terminate()
        self.assertEqual(process.communicate(timeout=5)[1], "")

class RealDaemonTest(TrayTest):
    """The tray as `voultd` starts it, and what it does to a real vault."""

    def test_the_real_daemon(self):
        from test_app import PASSWORD, Connection

        watcher = Watcher(self.address)
        log = open(os.path.join(self.root, "voultd.log"), "w")
        self.addCleanup(log.close)
        daemon = subprocess.Popen(
            [os.path.join(ROOT, "target/debug/voultd")], stdout=log, stderr=log,
            env={**self.env, "VOULT_TRAY": TRAY, "VOULT_LAN": "off",
                 "VOULT_DATA_DIR": os.path.join(self.root, "data")})
        self.addCleanup(self.end, daemon)
        self.item = wait(lambda: watcher.items)[0]
        self.assertEqual(self.labels(), ["Open Voult", "Quit Voult"])
        path = os.path.join(self.run_dir, "voult", "daemon.sock")
        with Connection(path) as app:
            app.request({"do": "prepare_vault", "name": "Test", "device_name": "Laptop",
                         "password": PASSWORD})
            app.request({"do": "commit_setup"})
            wait(lambda: "Lock" in self.labels())
            self.assertIn("Not backed up", self.labels())
            self.click("Lock")
            wait(lambda: "Unlock\u2026" in self.labels())
            self.assertEqual(app.request({"do": "status"})["state"], "locked")
            self.click("Unlock\u2026", token="tok-3")
            self.assertEqual(self.launches(1)[0][1:], ["--unlock", "tok-3"])
            app.request({"do": "unlock", "password": PASSWORD})
            wait(lambda: "Lock" in self.labels())
        self.click("Quit Voult")
        self.assertEqual(daemon.wait(10), 0)
        # The tray ends with its daemon.
        wait(lambda: not os.path.exists("/proc/%s" % watcher_pid(self.run_dir)), 10)


def watcher_pid(run_dir):
    """The pid of the tray that holds this runtime directory, or 0."""
    for pid in os.listdir("/proc"):
        try:
            with open("/proc/%s/environ" % pid, "rb") as f:
                if b"XDG_RUNTIME_DIR=" + run_dir.encode() + b"\0" not in f.read():
                    continue
            with open("/proc/%s/cmdline" % pid, "rb") as f:
                if f.read().split(b"\0")[0].endswith(b"voult-tray"):
                    return int(pid)
        except (OSError, PermissionError):
            continue
    return 0


# The real one inherits the helpers, not the fake daemon's cases.
for name in [n for n in dir(TrayTest) if n.startswith("test_")]:
    setattr(RealDaemonTest, name, None)


if __name__ == "__main__":
    unittest.main(warnings="ignore")
