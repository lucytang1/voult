#!/usr/bin/env python3
"""Real daemons on one machine, joined and synced through the fake cloud and a
folder mailbox. Nothing leaves the machine: the local network is off
(VOULT_LAN=off), and there is no D-Bus, display or real Voult data.

    cargo build -p voultd -p voult-cli
    python3 scripts/test-sync/test_two_daemons.py [--only drive,folder,membership,kill]

The daemons' logs are kept and searched for every secret used here.
"""

import argparse
import csv
import ctypes
import json
import os
import random
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.request
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BIN = ROOT / "target/debug"
PASSWORD = "correct-horse-battery-7Q"
SECOND = "staple-orbit-lantern-4Z"
RESTORED = "velvet-harbor-comet-9K"
VAULT_NAME = "ZanzibarVault"
NAMES = {"a": "Amethyst-Laptop", "b": "Basalt-Desktop", "c": "Cobalt-Tablet"}
SECRETS = [PASSWORD, SECOND, RESTORED, VAULT_NAME, *NAMES.values()]


LIBC = ctypes.CDLL(None)


def die_with_parent():
    """PR_SET_PDEATHSIG: however the script ends, no daemon is left over."""
    LIBC.prctl(1, signal.SIGKILL)


def wait(what, done, timeout=60, every=0.2):
    until = time.monotonic() + timeout
    while True:
        result = done()
        if result:
            return result
        if time.monotonic() > until:
            raise AssertionError(f"timed out: {what}")
        time.sleep(every)


class Computer:
    def __init__(self, base, name, cloud=None):
        self.name, self.cloud = name, cloud
        self.dir = base / name
        for part in ("data", "run", "home"):
            (self.dir / part).mkdir(parents=True, mode=0o700, exist_ok=True)
        self.log = self.dir / "voultd.log"
        self.process = None

    def env(self):
        nowhere = "unix:path=/nonexistent/bus"
        env = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(self.dir / "home"),
            "XDG_RUNTIME_DIR": str(self.dir / "run"),
            "VOULT_DATA_DIR": str(self.dir / "data"),
            "DBUS_SESSION_BUS_ADDRESS": nowhere,
            "DBUS_SYSTEM_BUS_ADDRESS": nowhere,
            "VOULT_APP": "/bin/true",
            "VOULT_TRAY": "/bin/true",
            "VOULT_LAN": "off",
            "VOULT_LOG_LEVEL": "debug",
        }
        if self.cloud:
            env |= {
                "VOULT_CLOUD_URL": self.cloud,
                "VOULT_GOOGLE_CLIENT_ID": "test-client",
                "VOULT_GOOGLE_CLIENT_SECRET": "test-secret",
            }
        return env

    def start(self):
        with open(self.log, "ab") as log:
            self.process = subprocess.Popen(
                [BIN / "voultd"], env=self.env(), stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                preexec_fn=die_with_parent,
            )
        wait(f"{self.name} listens", lambda: self.try_cli("status")[0] == 0, 20, 0.05)
        return self

    def stop(self, how=signal.SIGTERM):
        if self.process and self.process.poll() is None:
            self.process.send_signal(how)
            self.process.wait(30)
        self.process = None

    def kill(self):
        self.stop(signal.SIGKILL)

    def restart(self):
        self.stop()
        return self.start()

    def try_cli(self, *args, passwords=()):
        fd = ["--password-fd", "0"] if passwords else []
        done = subprocess.run(
            [BIN / "voult-cli", *fd, *args],
            env=self.env(),
            input="".join(f"{p}\n" for p in passwords),
            capture_output=True,
            text=True,
            timeout=120,
        )
        return done.returncode, done.stdout, done.stderr

    def cli(self, *args, passwords=()):
        code, out, err = self.try_cli(*args, passwords=passwords)
        assert code == 0, f"{self.name}: voult-cli {args[:2]} failed: {err.strip()}"
        return out

    def refused(self, code_name, *args, passwords=()):
        code, _, err = self.try_cli(*args, passwords=passwords)
        assert code != 0 and f"[{code_name}]" in err, f"{self.name}: {args[:2]} gave {code} {err!r}"

    def reply(self, *args, **kwargs):
        return json.loads(self.cli(*args, **kwargs))["with"]

    def status(self):
        return self.reply("status")

    def state(self):
        return self.status()["state"]

    def joining(self):
        return self.status()["joining"] or {}

    def unlock(self, password=PASSWORD):
        self.cli("unlock", passwords=[password])

    def list(self):
        return self.reply("list")

    def titles(self):
        return sorted(row["title"] for row in self.list()["items"])

    def item(self, title):
        return next(row for row in self.list()["items"] if row["title"] == title)

    def add(self, title, password):
        user, url = f"user-{title}", f"https://{title.lower()}.example"
        SECRETS.extend([title, user, password, f"{title.lower()}.example"])
        self.cli("add", "--title", title, "--username", user, "--url", url, "--password",
                 passwords=[password])

    def reveal(self, title):
        return self.reply("reveal", self.item(title)["id"])

    def set_password(self, title, password):
        SECRETS.append(password)
        self.cli("edit", self.item(title)["id"], "--password", passwords=[password])

    def rivals(self, title):
        return self.reply("show", self.item(title)["id"])["password_rivals"]

    def sign_in(self, provider="drive"):
        url = self.reply("mailbox", provider)
        # The "browser": allows at once and follows the redirect to the daemon.
        with urllib.request.urlopen(url, timeout=20) as page:
            assert b"Signed in" in page.read()
        wait(f"{self.name} connected", lambda: self.status()["sync"]["mailbox"] == provider)

    def folder(self, path):
        self.cli("mailbox", f"folder:{path}")
        wait(f"{self.name} connected", lambda: self.status()["sync"]["mailbox"] == "folder")


def settle(what, computers, done, timeout=60):
    """Lets the computers check their mailbox until `done`."""
    asked = [0.0]

    def step():
        if time.monotonic() - asked[0] > 0.5:
            for computer in computers:
                computer.cli("sync")
            asked[0] = time.monotonic()
        return done()

    wait(what, step, timeout)


def recovery_text(path):
    """The key as printed in the recovery file, so the logs can be searched."""
    data = Path(path).read_bytes()
    for match in re.finditer(rb"stream\r?\n(.*?)endstream", data, re.S):
        try:
            data += zlib.decompress(match.group(1))
        except zlib.error:
            pass
    found = re.search(rb"(?:[0-9A-HJKMNP-TV-Z]{4}-){7}[0-9A-HJKMNP-TV-Z]{4}", data)
    assert found, "no key in the recovery file"
    return found.group().decode()


def create(computer, recovery):
    computer.cli("create", "--name", VAULT_NAME, "--device", NAMES[computer.name],
                 "--recovery-file", str(recovery), passwords=[PASSWORD])
    SECRETS.append(recovery_text(recovery))


def start_join(new, old):
    """To the number on both screens."""
    new.cli("join", "start", "--mailbox", "--device", NAMES[new.name])
    settle("both show a number", [old],
           lambda: old.status()["join"] and new.joining().get("step") == "compare", 90)
    prompt, joining = old.status()["join"], new.joining()
    assert prompt["number"] == joining["number"] and len(prompt["number"]) == 6
    assert prompt["device_name"] == NAMES[new.name]
    SECRETS.append(f"{prompt['number'][:3]} {prompt['number'][3:]}")
    return prompt


def join(new, old):
    start_join(new, old)
    new.cli("join", "confirm")
    old.cli("allow")
    wait("password asked", lambda: new.joining().get("step") == "password", 90)
    assert new.state() == "none"
    assert not (new.dir / "data/vault.db").exists()
    new.refused("WrongPassword", "join", "finish", passwords=["not-the-password"])
    assert new.state() == "none"
    new.cli("join", "finish", passwords=[PASSWORD])
    assert new.state() == "unlocked"


def walkthroughs_and_drive(base, cloud, control):
    a, b, c = (Computer(base, n, cloud).start() for n in "abc")
    recovery = base / "recovery.pdf"
    create(a, recovery)
    a.add("Alderney", "pw-alderney-Xk2")
    assert a.status()["sync"]["state"] == "not_backed_up"
    a.sign_in()
    wait("backed up", lambda: a.status()["sync"]["state"] == "synced")

    print("walkthrough 2: join through Drive")
    b.sign_in()
    join(b, a)
    assert b.titles() == ["Alderney"] and b.reveal("Alderney") == "pw-alderney-Xk2"
    settle("A lists B", [a], lambda: len(a.reply("devices")) == 2)

    print("expired sign-in: asked once, local use goes on")
    events = base / "a-events.json"
    with open(events, "wb") as out:
        watch = subprocess.Popen([BIN / "voult-cli", "watch"], env=a.env(), stdout=out)
    time.sleep(0.5)
    control({"revoke": True})
    settle("asks to sign in", [a], lambda: a.status()["sync"]["state"] == "sign_in_needed")
    a.add("Barnacle", "pw-barnacle-Lm4")
    a.cli("lock")
    a.unlock()
    for _ in range(3):
        a.cli("sync")
        time.sleep(0.5)
    watch.kill()
    watch.wait()
    states = [json.loads(m)["state"] for m in
              re.findall(r'\{\s*"event": "sync_status".*?\n\}', events.read_text(), re.S)]
    asked = sum(1 for i, s in enumerate(states)
                if s == "sign_in_needed" and (i == 0 or states[i - 1] != s))
    assert asked == 1, states
    assert a.status()["sync"]["state"] == "sign_in_needed"
    a.sign_in()
    b.sign_in()
    settle("B has the edit", [a, b], lambda: "Barnacle" in b.titles())

    print("walkthrough 6: every computer lost")
    a.stop()
    b.stop()
    c.sign_in()
    restore = ["restore-vault", "--recovery-file", str(recovery), "--device", NAMES["c"]]
    c.cli(*restore, passwords=[RESTORED])
    assert c.titles() == ["Alderney", "Barnacle"]
    assert c.reveal("Barnacle") == "pw-barnacle-Lm4"
    c.cli("lock")
    c.unlock(RESTORED)
    c.stop()


def folder_scenarios(base):
    shared = base / "mailbox"
    shared.mkdir()
    a, b = (Computer(base, n).start() for n in "ab")
    recovery = base / "folder-recovery.pdf"
    create(a, recovery)
    a.add("Cormorant", "pw-cormorant-1")
    a.folder(shared)
    b.folder(shared)
    join(b, a)

    print("edit while the other is locked, then unlocked")
    b.cli("lock")
    a.add("Dunlin", "pw-dunlin-2")
    time.sleep(4)  # A uploads 2 s after the edit
    b.cli("sync")
    time.sleep(2)
    a.stop()
    # Gone from the mailbox: what B shows now arrived while it was locked.
    aside = base / "aside"
    shared.rename(aside)
    shared.mkdir()
    b.unlock()
    assert "Dunlin" in b.titles()
    shutil.rmtree(shared)
    aside.rename(shared)

    print("never online together")
    b.add("Eider", "pw-eider-3")
    b.cli("sync")
    time.sleep(4)
    b.stop()
    a.start()
    a.unlock()
    settle("A has B's edit", [a], lambda: "Eider" in a.titles())
    a.add("Fulmar", "pw-fulmar-4")
    time.sleep(4)
    a.stop()
    b.start()
    assert b.status()["sync"]["mailbox"] is None, "nothing runs before the first unlock"
    b.unlock()
    settle("B has A's edit", [b], lambda: "Fulmar" in b.titles())
    a.start()
    a.unlock()

    print("a wiped mailbox heals")
    for file in shared.iterdir():
        file.unlink()
    settle("uploaded again", [a, b], lambda: any(shared.glob("*.pack")))
    a.add("Gannet", "pw-gannet-5")
    settle("B has it", [a, b], lambda: "Gannet" in b.titles())

    print("simultaneous edits: two versions on both, then settled")
    a.cli("mailbox", "disconnect")
    b.cli("mailbox", "disconnect")
    a.set_password("Gannet", "from-amethyst-88")
    b.set_password("Gannet", "from-basalt-99")
    a.folder(shared)
    b.folder(shared)
    settle("both see two", [a, b], lambda: len(a.rivals("Gannet")) == 1 and len(b.rivals("Gannet")) == 1)
    assert a.reveal("Gannet") == b.reveal("Gannet")
    a.cli("raw", json.dumps({"do": "use_version", "item": a.item("Gannet")["id"],
                             "field": "password", "version": 0}))
    settle("settled", [a, b], lambda: not b.rivals("Gannet"))

    print("password changed on one computer reaches the other")
    a.cli("passwd", passwords=[PASSWORD, SECOND])
    settle("B is told", [a, b], lambda: any(
        n["notice"] == "password_changed_elsewhere" for n in b.status()["notices"]))
    b.cli("lock")
    b.unlock(SECOND)

    print("removal cuts off")
    device = b.status()["this_device"]
    a.cli("devices", "remove", device)
    settle("B learns it", [a, b], lambda: b.state() == "removed")
    assert b.status()["sync"]["mailbox"] is None
    a.add("Hoopoe", "pw-hoopoe-6")
    b.refused("NotMember", "list")
    b.restart()
    assert b.state() == "removed"
    b.refused("NotMember", "unlock", passwords=[SECOND])
    b.refused("NotMember", "mailbox", f"folder:{shared}")
    b.cli("start-over")
    assert b.state() == "none"
    assert not list((b.dir / "data").glob("vault.db*"))

    print("the number does not match, then refused")
    for file in shared.glob("*.join.*"):
        file.unlink()
    b.folder(shared)
    start_join(b, a)
    a.cli("deny")
    wait("refused", lambda: b.joining().get("reason") == "refused", 30)
    b.cli("join", "cancel")
    assert b.state() == "none" and not (b.dir / "data/vault.db").exists()

    print("giving up is noticed at once")
    start_join(b, a)
    began = time.monotonic()
    b.cli("join", "cancel")
    wait("question withdrawn", lambda: a.status()["join"] is None, 30)
    print(f"  {time.monotonic() - began:.1f} s after the cancel")
    assert time.monotonic() - began < 15, "only silence was noticed"

    print("locked right after Allow: the transfer goes on")
    start_join(b, a)
    b.cli("join", "confirm")
    # A file where the folder was: the upload cannot finish before the lock.
    away = base / "away"
    shared.rename(away)
    shared.write_bytes(b"")
    a.cli("allow")
    a.cli("lock")
    time.sleep(4)
    assert b.joining().get("step") == "compare"
    shared.unlink()
    away.rename(shared)
    wait("password asked", lambda: b.joining().get("step") == "password", 90)
    b.cli("join", "finish", passwords=[SECOND])
    assert "Hoopoe" in b.titles() and a.state() == "locked"
    a.stop()
    b.stop()


def killed_while_joining(base):
    """kill -9 at every step of the new computer: no vault, or a whole one."""
    shared = base / "kill-mailbox"
    shared.mkdir()
    a = Computer(base, "a").start()
    create(a, base / "kill-recovery.pdf")
    a.add("Ibis", "pw-ibis-7")
    a.folder(shared)
    wait("backed up", lambda: a.status()["sync"]["state"] == "synced")
    b = Computer(base, "b")

    def fresh():
        """A forgets the abandoned session, and a new computer starts."""
        b.kill()
        shutil.rmtree(b.dir / "data")
        (b.dir / "data").mkdir(mode=0o700)
        a.restart()
        a.unlock()
        for file in shared.glob("*.join.*"):
            file.unlink()
        b.start()
        b.folder(shared)

    def check(step):
        b.kill()
        b.start()
        state = b.state()
        if state == "none":
            assert not (b.dir / "data/vault.db").exists(), step
        else:
            assert state == "locked", (step, state)
            b.unlock()
            assert b.titles() == ["Ibis"] and b.reveal("Ibis") == "pw-ibis-7", step
        print(f"  killed {step}: {state}")
        return state

    def to_password():
        start_join(b, a)
        b.cli("join", "confirm")
        a.cli("allow")
        wait("password asked", lambda: b.joining().get("step") == "password", 90)

    b.start()
    b.folder(shared)
    b.cli("join", "start", "--mailbox", "--device", NAMES["b"])
    assert check("after start") == "none"
    fresh()
    start_join(b, a)
    assert check("at the number") == "none"
    fresh()
    start_join(b, a)
    b.cli("join", "confirm")
    assert check("after confirm") == "none"
    fresh()
    start_join(b, a)
    b.cli("join", "confirm")
    a.cli("allow")
    assert check("right after Allow") == "none"
    fresh()
    to_password()
    b.refused("WrongPassword", "join", "finish", passwords=["not-the-password"])
    assert check("after a wrong password") == "none"
    # During the write itself, at random moments.
    states = []
    for attempt in range(6):
        fresh()
        to_password()
        finishing = subprocess.Popen(
            [BIN / "voult-cli", "--password-fd", "0", "join", "finish"], env=b.env(),
            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        finishing.stdin.write(f"{PASSWORD}\n".encode())
        finishing.stdin.close()
        # A debug build derives the password key for about a second or more.
        time.sleep(random.uniform(0.05, 0.4) if attempt < 2 else attempt - 1.5 + random.random())
        states.append(check(f"during finish {attempt}"))
        finishing.wait(30)
    print("  during finish:", states)
    fresh()
    join(b, a)
    assert check("after finish") == "locked"
    a.stop()
    b.stop()


def csv_rows(computer, path):
    computer.cli("export", str(path), "--csv", passwords=[PASSWORD])
    with open(path, newline="") as f:
        return {row["name"]: row for row in csv.DictReader(f)}


def membership(base):
    """A real removal, what the removed computer can still export, "Take back
    control" with a ticked computer, and two that undo each other."""
    shared = base / "mailbox"
    shared.mkdir()
    a, b, c = (Computer(base, n).start() for n in "abc")
    recovery = base / "recovery.pdf"
    create(a, recovery)
    a.add("Jackdaw", "pw-jackdaw-1")
    a.folder(shared)
    for new in (b, c):
        new.folder(shared)
        join(new, a)
    c.add("Kestrel", "pw-kestrel-2")
    c.cli("trash", c.item("Kestrel")["id"])
    settle("all in step", [a, b, c], lambda: a.reply("list")["trash"] and b.reply("list")["trash"])

    print("removal: A has not seen what C wrote last")
    stolen = c.status()["this_device"]
    a.cli("mailbox", "disconnect")
    c.add("Linnet", "pw-linnet-3")
    c.cli("sync")
    time.sleep(4)  # C uploads 2 s after the edit
    a.cli("devices", "remove", stolen)

    def seen():
        return a.reply("take-back-choices")["removed"][0]["last_seen_ms"]

    before = seen()
    a.folder(shared)
    settle("C learns it", [a, c], lambda: c.state() == "removed")
    settle("A has what C wrote", [a], lambda: seen() > before)

    print("the removed computer exports everything it showed")
    c.restart()
    rows = csv_rows(c, base / "removed.csv")
    assert rows["Linnet"]["password"] == "pw-linnet-3", rows
    assert rows["Jackdaw"]["password"] == "pw-jackdaw-1"
    assert rows["Kestrel"]["folder"] == "Trash (recovered)", rows
    c.cli("export", str(base / "removed.voult"), passwords=[PASSWORD])

    print("take back control, vouching for the removed computer")
    choices = a.reply("take-back-choices")
    assert [d["id"] for d in choices["removed"]] == [stolen]
    assert choices["removed"][0]["name"] == NAMES["c"] and choices["removed"][0]["last_seen_ms"]
    assert "Linnet" not in a.titles()
    a.cli("take-back", "--recovery-file", str(recovery), "--keep", b.status()["this_device"],
          "--history", stolen, passwords=[PASSWORD])
    assert "Linnet" in a.titles() and a.reveal("Linnet") == "pw-linnet-3"
    settle("B has it", [a, b], lambda: "Linnet" in b.titles())
    assert not a.status()["take_back_undone"] and not b.status()["take_back_undone"]

    print("two take backs that do not see each other: one is undone")
    a_id, b_id = a.status()["this_device"], b.status()["this_device"]
    a.cli("mailbox", "disconnect")
    b.cli("mailbox", "disconnect")
    for computer, other in ((a, b_id), (b, a_id)):
        computer.cli("take-back", "--recovery-file", str(recovery), "--keep", other,
                     passwords=[PASSWORD])
    a.folder(shared)
    b.folder(shared)
    settle("one is told", [a, b],
           lambda: a.status()["take_back_undone"] or b.status()["take_back_undone"])
    time.sleep(2)
    told = [x for x in (a, b) if x.status()["take_back_undone"]]
    assert len(told) == 1, "both or neither"
    loser = told[0]
    loser.restart()
    assert loser.state() == "locked" and loser.status()["take_back_undone"]
    loser.cli("dismiss-undone")
    loser.restart()
    assert not loser.status()["take_back_undone"]
    for computer in (a, b, c):
        computer.stop()


def audit(base, expected=("(sync)", "(join)")):
    logs = "\n".join(p.read_text(errors="replace") for p in base.rglob("voultd.log"))
    assert all(part in logs for part in expected), "not the daemons' logs"
    lower = logs.lower()
    found = sorted({s for s in SECRETS if s.lower() in lower})
    # Tokens, codes and the mailbox's file names.
    for pattern in (r"refresh-[0-9a-f]{24}", r"access-[0-9a-f]{24}", r"v1\.[0-9a-f]{16}\.",
                    r"\.pack\b", r"id_[0-9a-f]{16}", r"[?&]code=", r"panicked"):
        found += re.findall(pattern, logs)[:3]
    assert not found, f"in the logs: {found}"
    print(f"log audit: {len(logs.splitlines())} lines, {len(set(SECRETS))} secrets, none found")


def main():
    args = argparse.ArgumentParser()
    args.add_argument("--only", default="drive,folder,membership,kill")
    args.add_argument("--keep", action="store_true")
    args = args.parse_args()
    work = Path("/tmp/claude-1000/voult/m5-wire")
    work.mkdir(parents=True, exist_ok=True)
    base = Path(tempfile.mkdtemp(prefix="two-", dir=work))
    cloud = subprocess.Popen(
        [sys.executable, ROOT / "scripts/test-sync/fake_cloud.py"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, preexec_fn=die_with_parent)
    url = f"http://127.0.0.1:{cloud.stdout.readline().strip()}"

    def control(command):
        request = urllib.request.Request(f"{url}/_ctl", json.dumps(command).encode())
        with urllib.request.urlopen(request, timeout=10) as answer:
            return json.load(answer)

    scenarios = {
        "drive": lambda d: walkthroughs_and_drive(d, url, control),
        "folder": folder_scenarios,
        "membership": membership,
        "kill": killed_while_joining,
    }
    ok = False
    try:
        for name in args.only.split(","):
            directory = base / name
            directory.mkdir()
            began = time.monotonic()
            scenarios[name](directory)
            print(f"ok {name} ({time.monotonic() - began:.0f} s)")
        audit(base)
        ok = True
    finally:
        cloud.stdin.close()
        cloud.wait(10)
        if ok and not args.keep:
            shutil.rmtree(base)
        else:
            print("kept", base)


if __name__ == "__main__":
    main()
