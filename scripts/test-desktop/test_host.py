#!/usr/bin/env python3
"""voult-browser-host on real pipes against a real voultd.

    cargo build -p voult-browser-host -p voultd
    python3 scripts/test-desktop/test_host.py

Everything is temporary, both D-Bus addresses lead nowhere and there is no
display, so the daemon sees no session and opens no window.
"""

import json
import os
import select
import shlex
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
HOST = os.path.join(REPO, "target/debug/voult-browser-host")
DAEMON = os.path.join(REPO, "target/debug/voultd")
LIMIT = 1024 * 1024
PASSWORD = "correct horse battery staple"
SECRET = "s3cret-pass-Z9!"


def origin():
    with open(os.path.join(REPO, "crates/voult-browser-host/src/main.rs")) as source:
        ident = source.read().split('const DEV_ID: &str = "')[1].split('"')[0]
    return "chrome-extension://%s/" % ident


def check(what, ok, detail=""):
    if not ok:
        sys.exit("FAIL %s %s" % (what, detail))
    print("ok   %s" % what)


def exactly(read, count):
    data = b""
    while len(data) < count:
        chunk = read(count - len(data))
        if not chunk:
            raise EOFError
        data += chunk
    return data


class Host:
    def __init__(self, env):
        self.process = subprocess.Popen(
            [HOST, origin()], env=env, bufsize=0, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def send(self, message):
        body = json.dumps(message).encode()
        self.process.stdin.write(struct.pack("=I", len(body)) + body)

    def next(self):
        if not select.select([self.process.stdout], [], [], 30)[0]:
            sys.exit("FAIL no message from the host within 30 s")
        read = self.process.stdout.read
        (length,) = struct.unpack("=I", exactly(read, 4))
        assert length <= LIMIT
        return json.loads(exactly(read, length))

    def reply(self, number, do, **fields):
        """Sends a request and returns (result, events seen before it)."""
        self.send({"id": number, "body": dict(do=do, **fields)})
        events = []
        while True:
            message = self.next()
            if "reply" in message:
                assert message["reply"]["id"] == number, message
                return message["reply"]["result"], events
            events.append(message)


class App:
    """The daemon's app role, which only this test speaks."""

    def __init__(self, runtime, subscribe=True):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(60)
        self.sock.connect(os.path.join(runtime, "voult/daemon.sock"))
        self.send({"protocol": 1, "role": "app"})
        self.read()
        self.number = 0
        self.events = []
        # A subscriber counts as an open app window: the daemon then leaves
        # approval prompts to it and opens none.
        if subscribe:
            self.ask("subscribe")

    def send(self, message):
        body = json.dumps(message).encode()
        self.sock.sendall(struct.pack("<I", len(body)) + body)

    def read(self):
        (length,) = struct.unpack("<I", exactly(self.sock.recv, 4))
        return json.loads(exactly(self.sock.recv, length))

    def ask(self, do, **fields):
        self.number += 1
        self.send({"id": self.number, "body": dict(do=do, **fields)})
        while True:
            message = self.read()
            if "event" in message:
                self.events.append(message["event"])
            elif message["reply"]["id"] == self.number:
                result = message["reply"]["result"]
                assert "Ok" in result, (do, result)
                return result["Ok"]

    def event(self, name):
        while True:
            for event in self.events:
                if event["event"] == name:
                    return event
            self.events.append(self.read()["event"])


def alive(pid):
    try:
        with open("/proc/%d/stat" % pid) as stat:
            return stat.read().rsplit(")", 1)[1].split()[0] != "Z"
    except FileNotFoundError:
        return False


def vault_flow(host, runtime):
    """Approval, save and fill against a real vault."""
    app = App(runtime)
    app.ask("prepare_vault", name="Test", device_name="Here", password=PASSWORD)
    app.ask("commit_setup")

    result, _ = host.reply(3, "connect", secret="ab" * 32, browser="Test")
    check("an unknown browser needs approval",
          result.get("Err", {}).get("code") == "needs_approval", result)
    asked = app.event("browser_request")
    # What the daemon saw itself: the program that started the helper.
    check("the prompt names the asking program",
          asked.get("program") == os.path.realpath(sys.executable), asked)
    app.ask("answer_browser", browser=asked["browser"], allow=True)
    check("approval reaches the extension",
          host.next() == {"event": {"event": "browser_approved"}})

    where = "https://example.com"
    result, events = host.reply(
        4, "save", origin=where, username="ada", password=SECRET,
        title=None, folder=None, favicon=None)
    check("save", result["Ok"]["is"] == "id", result)
    item = result["Ok"]["with"]
    result, more = host.reply(5, "logins_for", origin=where)
    check("logins_for has no secret",
          result["Ok"]["with"][0]["item"] == item and SECRET not in json.dumps(result))
    result, last = host.reply(6, "fill", item=item, origin=where)
    check("fill returns the password", result["Ok"]["with"]["password"] == SECRET, result)
    return app, events + more + last


def run(root, daemon):
    runtime = os.path.join(root, "run")
    os.mkdir(runtime, 0o700)
    pids = os.path.join(root, "pids")
    # Notes the pid, so that only daemons started here are ever signalled.
    wrapper = os.path.join(root, "voultd")
    with open(wrapper, "w") as script:
        script.write('#!/bin/sh\necho $$ >> "%s"\nexec %s\n' % (pids, shlex.join(daemon)))
    os.chmod(wrapper, 0o700)
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": root,
        "XDG_RUNTIME_DIR": runtime,
        "VOULT_DATA_DIR": os.path.join(root, "data"),
        "VOULT_DAEMON": wrapper,
        "VOULT_APP": "/bin/false",
        "DBUS_SESSION_BUS_ADDRESS": "unix:path=/nonexistent",
        "DBUS_SYSTEM_BUS_ADDRESS": "unix:path=/nonexistent",
    }

    def daemons():
        if not os.path.exists(pids):
            return []
        with open(pids) as file:
            return [int(line) for line in file]

    hosts = []
    try:
        host = Host(env)
        hosts.append(host)
        check("no daemon: daemon_down", host.next() == {"host": "daemon_down"})
        result, _ = host.reply(1, "state")
        check("a request while down is offline", result["Err"]["code"] == "offline")

        began = time.monotonic()
        host.send({"host": "start"})
        check("start: connected", host.next() == {"host": "connected"},
              "after %.2f s" % (time.monotonic() - began))
        pid = daemons()[-1]
        check("the daemon has its own session", os.getsid(pid) == pid)

        result, _ = host.reply(2, "unlock", password=PASSWORD)
        check("unlock never passes", result["Err"]["code"] == "forbidden")

        app, events = vault_flow(host, runtime)

        app.ask("lock")
        locked = {"event": {"event": "locked"}}
        while locked not in events:
            events.append(host.next())
        check("events reach the extension", True)

        numbers = range(100, 1100)
        for number in numbers:
            host.send({"id": number, "body": {"do": "state"}})
        answered = []
        while len(answered) < len(numbers):
            message = host.next()
            if "reply" in message:
                answered.append(message["reply"]["id"])
        check("1,000 quick messages are all answered", sorted(answered) == list(numbers))

        os.kill(pid, signal.SIGKILL)
        check("a killed daemon: daemon_down", host.next() == {"host": "daemon_down"})
        host.send({"host": "start"})
        check("start again: connected", host.next() == {"host": "connected"})
        pid = daemons()[-1]

        host.process.stdin.close()
        check("end of stdin: clean exit", host.process.wait(10) == 0)
        log = host.process.stderr.read().decode()
        check("no secret or panic in the log",
              not any(s in log for s in (PASSWORD, SECRET, "ab" * 32, "panicked")), log)
        check("the daemon outlives the host", alive(pid))

        host = Host(env)
        hosts.append(host)
        check("a running daemon: connected", host.next() == {"host": "connected"})
        host.process.stdin.write(struct.pack("=I", LIMIT + 1))
        check("an oversized message ends the host", host.process.wait(10) != 0)
    finally:
        for host in hosts:
            if host.process.poll() is None:
                host.process.kill()
                host.process.wait()
        for pid in daemons():
            # A pid can be reused once its process is gone.
            # The daemon hides its `exe` link, so the command line is compared.
            try:
                with open("/proc/%d/cmdline" % pid, "rb") as file:
                    if file.read().split(b"\0")[0].decode() == daemon[0]:
                        os.kill(pid, signal.SIGKILL)
            except OSError:
                pass


def until(what, ready):
    end = time.monotonic() + 10
    while not ready():
        check(what, time.monotonic() < end, "not within 10 s")
        time.sleep(0.05)


def manifests(root):
    """A daemon outside `target/` sets up the browsers the package does not cover."""
    # Outside /tmp, which is in RAM: the debug daemon is large. A hard link
    # costs nothing where the file system is the same.
    cache = os.path.expanduser("~/.cache/voult-build/d-daemon")
    os.makedirs(cache, exist_ok=True)
    installed = tempfile.mkdtemp(prefix="installed-", dir=cache)
    daemon = None
    try:
        for source in (DAEMON, HOST):
            copy = os.path.join(installed, os.path.basename(source))
            try:
                os.link(source, copy)
            except OSError:
                shutil.copy2(source, copy)
        helper = os.path.join(os.path.realpath(installed), "voult-browser-host")
        for name, program in (("target", DAEMON),
                              ("installed", os.path.join(installed, "voultd"))):
            home = os.path.join(root, name)
            runtime = os.path.join(home, "run")
            brave = os.path.join(home, ".config/BraveSoftware/Brave-Browser")
            os.makedirs(brave)
            os.mkdir(runtime, 0o700)
            manifest = os.path.join(brave, "NativeMessagingHosts/app.voult.host.json")
            daemon = subprocess.Popen([program], stderr=subprocess.DEVNULL, env={
                "PATH": "/usr/bin:/bin",
                "HOME": home,
                "XDG_RUNTIME_DIR": runtime,
                "VOULT_DATA_DIR": os.path.join(home, "data"),
                "VOULT_APP": "/bin/false",
                "DBUS_SESSION_BUS_ADDRESS": "unix:path=/nonexistent",
                "DBUS_SYSTEM_BUS_ADDRESS": "unix:path=/nonexistent",
            })
            until("the daemon listens", lambda: os.path.exists(
                os.path.join(runtime, "voult/daemon.sock")))
            if name == "installed":
                until("a manifest at start", lambda: os.path.exists(manifest))
                with open(manifest) as file:
                    check("it names the helper beside the daemon",
                          json.load(file)["path"] == helper)
            app = App(runtime, subscribe=False)
            app.ask("prepare_vault", name="Test", device_name="Here", password=PASSWORD)
            app.ask("commit_setup")
            if name == "installed":
                os.remove(manifest)
            app.ask("browsers")
            if name == "installed":
                until("and again when the app asks for browsers",
                      lambda: os.path.exists(manifest))
            else:
                time.sleep(1)
                check("a build in target/ touches no browser",
                      not os.path.exists(os.path.dirname(manifest)))
            app.sock.close()
            daemon.terminate()
            daemon.wait(30)
    finally:
        if daemon and daemon.poll() is None:
            daemon.kill()
            daemon.wait()
        shutil.rmtree(installed, ignore_errors=True)


def main():
    base = "/tmp/claude-1000/voult/m4-host"
    os.makedirs(base, exist_ok=True)
    root = tempfile.mkdtemp(prefix="run-", dir=base)
    try:
        run(root, [DAEMON])
        manifests(root)
    finally:
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    main()
