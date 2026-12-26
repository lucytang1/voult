#!/usr/bin/env python3
"""Real daemons in two guests with no internet: joining over the network, either
daemon killed in the middle of it, live sync, switching sync off and on, a
changed address, a pulled cable, removal (also of a computer that is away at the
time, checking what it was sent), and somebody in the middle. Builds the release
binaries itself (debug ones do not fit the guests).

    python3 scripts/test-lan/test_daemon_lan.py

The daemons' logs are searched for every secret used here.
"""

import base64
import io
import json
import re
import shlex
import shutil
import sqlite3
import struct
import subprocess
import sys
import tarfile
import time
import types
from pathlib import Path

import lan as harness
from lan import Lan

ROOT = Path(__file__).resolve().parents[2]
WORK = Path("/tmp/claude-1000/voult/m5-wire/lan")
PASSWORD = "correct-horse-battery-7Q"
NAMES = {"a": "Amethyst-Laptop", "b": "Basalt-Desktop"}
VAULT_NAME = "ZanzibarVault"
SECRETS = [PASSWORD, VAULT_NAME, *NAMES.values()]
ENV = ("export XDG_RUNTIME_DIR=/tmp/run HOME=/tmp/home VOULT_DATA_DIR=/tmp/data "
       "VOULT_APP=/bin/true VOULT_TRAY=/bin/true VOULT_LOG_LEVEL=debug;")


def bigger(args, **kwargs):
    """The harness gives a guest 256 MiB, which one password derivation takes."""
    args = ["1024" if before == "-m" else arg for before, arg in zip([None, *args], args)]
    return subprocess.Popen(args, **kwargs)


harness.subprocess = types.SimpleNamespace(
    Popen=bigger, run=subprocess.run, PIPE=subprocess.PIPE, STDOUT=subprocess.STDOUT)


def wait(what, done, timeout=60, every=0.1):
    started = time.monotonic()
    while True:
        result = done()
        if result:
            return result
        if time.monotonic() - started > timeout:
            raise AssertionError(f"{what}: not within {timeout} s")
        time.sleep(every)


class Computer:
    def __init__(self, vm):
        self.vm, self.pid = vm, None

    def start(self):
        self.vm.run("mkdir -p -m 700 /tmp/run /tmp/home /tmp/data")
        self.pid = self.vm.spawn(f"{ENV} exec voultd", "/tmp/voultd.log.new")
        wait("daemon listens", lambda: self.try_cli("status")[0] == 0, 20)

    def stop(self):
        self.vm.run(f"kill {self.pid}; while kill -0 {self.pid} 2>/dev/null; do sleep 0.1; done; "
                    "cat /tmp/voultd.log.new >>/tmp/voultd.log")

    def kill(self):
        self.vm.run(f"kill -9 {self.pid}; while kill -0 {self.pid} 2>/dev/null; do sleep 0.1; done; "
                    "cat /tmp/voultd.log.new >>/tmp/voultd.log")

    def wipe(self):
        self.vm.run("rm -rf /tmp/data")

    def try_cli(self, *args, passwords=()):
        command = shlex.join(["voult-cli", *(["--password-fd", "0"] if passwords else []), *args])
        if passwords:
            command = f"printf '%s\\n' {shlex.join(passwords)} >/tmp/pw; {ENV} {command} </tmp/pw"
        else:
            command = f"{ENV} {command}"
        # `run` gives the command no input, so the file is named inside.
        return self.vm.run(f"sh -c {shlex.quote(command)}")

    def cli(self, *args, passwords=()):
        code, out = self.try_cli(*args, passwords=passwords)
        assert code == 0, f"{self.vm.name}: {args[:2]} failed: {out}"
        return out

    def reply(self, *args):
        out = self.cli(*args)
        return json.loads(out[out.index("{"):])["with"]

    def status(self):
        return self.reply("status")

    def received(self):
        """Every frame in this computer's database, also those still waiting for
        a parent, as the header facts `voult-sync`'s example prints."""
        out = self.vm.run("tar -C /tmp/data -cf - . | gzip | base64", timeout=120)[1]
        with tarfile.open(fileobj=io.BytesIO(base64.b64decode(out)), mode="r:gz") as tar:
            tar.extractall(WORK / "copy", filter="data")
        db = sqlite3.connect(WORK / "copy/vault.db")
        frames = [row for (row,) in
                  db.execute("SELECT bytes FROM frames UNION ALL SELECT bytes FROM pending")]
        db.close()
        shutil.rmtree(WORK / "copy")
        pack = WORK / "received.pack"
        pack.write_bytes(b"VLTP\x01" + b"".join(struct.pack("<I", len(f)) + f for f in frames))
        out = subprocess.run([ROOT / "target/debug/examples/frames", pack],
                             capture_output=True, text=True, check=True).stdout
        return {f["hash"]: f for f in map(json.loads, out.splitlines())}

    def nearby(self):
        return self.status()["sync"]["nearby"]

    def joining(self):
        return self.status()["joining"] or {}

    def titles(self):
        return sorted(row["title"] for row in self.reply("list")["items"])

    def add(self, title, password):
        SECRETS.extend([title, password, f"user-{title}", f"{title.lower()}.example"])
        self.cli("add", "--title", title, "--username", f"user-{title}", "--url",
                 f"https://{title.lower()}.example", "--password", passwords=[password])

    def audit(self, secrets):
        """Searches the log in the guest: debug logs of a long run are too much
        for the console. Returns what was found, the line count and the end."""
        self.vm.put({"/tmp/secrets": "".join(f"{s}\n" for s in [*secrets, "panicked"]).encode()})
        logs = "cat /tmp/voultd.log /tmp/voultd.log.new 2>/dev/null"
        run = lambda command: self.vm.run(command, timeout=120)[1]
        found = run(f"{logs} | grep -i -o -F -f /tmp/secrets | sort -u").split()
        assert run(f"{logs} | grep -c '(join)\\|(sync)'").strip() != "0", "not the daemon's log"
        return found, int(run(f"{logs} | wc -l")), run(f"{logs} | tail -n 300")


def start_join(a, b):
    """To the number on both screens."""
    a.cli("nearby", "on")
    assert a.status()["sync"]["joinable_until_ms"]
    b.cli("join", "start", "--device", NAMES["b"])
    prompt = wait("a number on both", lambda: b.joining().get("step") == "compare"
                  and a.status()["join"], 30)
    assert prompt["number"] == b.joining()["number"], "the numbers differ"
    SECRETS.append(f"{prompt['number'][:3]} {prompt['number'][3:]}")


def join(a, b):
    start_join(a, b)
    b.cli("join", "confirm")
    a.cli("allow")
    wait("password asked", lambda: b.joining().get("step") == "password", 30)
    assert b.status()["state"] == "none"
    b.cli("join", "finish", passwords=[PASSWORD])
    a.cli("nearby", "off")


def killed_during_join(a, b):
    """kill -9 of either daemon at every step: the new computer ends with no
    vault or a whole one, the old one keeps its vault and can invite again."""

    def again():
        """A new start of both: a fresh new computer, and no failures counted."""
        b.kill()
        b.wipe()
        a.kill()
        a.start()
        a.cli("unlock", passwords=[PASSWORD])
        b.start()

    def outcome(step):
        state = b.status()["state"]
        if state == "none":
            assert b.vm.run("test -e /tmp/data/vault.db")[0] != 0, step
        else:
            assert state == "locked", (step, state)
            b.cli("unlock", passwords=[PASSWORD])
            assert b.titles() == ["Alderney"], step
        return state

    for step in ("at the number", "after confirm", "right after Allow", "0.02", "0.2", "0.6"):
        again()
        start_join(a, b)
        if step != "at the number":
            b.cli("join", "confirm")
        if step not in ("at the number", "after confirm"):
            a.cli("allow")
        if step.startswith("0"):
            wait("password asked", lambda: b.joining().get("step") == "password", 30)
            b.vm.run(f"printf '%s\\n' {PASSWORD} >/tmp/pw; {ENV} voult-cli --password-fd 0 "
                     f"join finish </tmp/pw >/dev/null 2>&1 & sleep {step}")
            step = f"{step} s into finish"
        started = time.monotonic()
        b.kill()
        if step in ("at the number", "after confirm"):
            wait(f"{step}: question withdrawn", lambda: a.status()["join"] is None, 60)
            print(f"  new computer killed {step}: withdrawn after "
                  f"{time.monotonic() - started:.1f} s")
        b.start()
        print(f"  new computer killed {step}: {outcome(step)}")
        assert a.titles() == ["Alderney"]

    for step in ("at the number", "after confirm", "right after Allow"):
        again()
        start_join(a, b)
        if step != "at the number":
            b.cli("join", "confirm")
        if step == "right after Allow":
            a.cli("allow")
        a.kill()
        if step == "at the number":
            b.cli("join", "confirm")
        started = time.monotonic()
        end = wait(f"{step}: the new computer is told", lambda: b.joining().get("step")
                   in ("failed", "password") and b.joining(), 90)
        said = end.get("reason", "the vault had arrived")
        print(f"  old computer killed {step}: {said} after {time.monotonic() - started:.1f} s")
        if end["step"] == "password":
            assert step == "right after Allow"
            b.cli("join", "finish", passwords=[PASSWORD])
            assert b.titles() == ["Alderney"]
        else:
            assert b.status()["state"] == "none"
            b.cli("join", "cancel")
        a.start()
        a.cli("unlock", passwords=[PASSWORD])
        assert a.titles() == ["Alderney"]

    # A vault of its own for what follows: the attempts left computers behind.
    again()
    for device in a.reply("devices"):
        if not device["this"]:
            a.cli("devices", "remove", device["id"])


def connected(a, b, what, timeout=60):
    wait(what, lambda: a.nearby() == 1 and b.nearby() == 1, timeout)


def sync_nearby(computer, on):
    settings = computer.reply("settings") | {"sync_nearby": on}
    computer.cli("raw", json.dumps({"do": "set_settings", "settings": settings}))


def udp_sent(vm):
    return sum(n for (proto, _, _), n in vm.sent("lan").items() if proto == "udp")


def arrives(what, computer, title):
    took = wait(what, lambda: title in computer.titles(), 10)
    return took


def binaries():
    """Stripped, to fit the guests' transfer disk."""
    subprocess.run(["cargo", "build", "--release", "-p", "voultd", "-p", "voult-cli", "-j3"],
                   cwd=ROOT, capture_output=True, check=True)
    subprocess.run(["cargo", "build", "-p", "voult-sync", "--example", "frames", "-j3"],
                   cwd=ROOT, capture_output=True, check=True)
    built = subprocess.run(
        ["cargo", "test", "--release", "--no-run", "-p", "voultd", "-j6", "--message-format=json"],
        cwd=ROOT, capture_output=True, text=True, check=True).stdout
    proxy = next(m["executable"] for m in map(json.loads, built.splitlines())
                 if m.get("reason") == "compiler-artifact" and m.get("executable")
                 and m["profile"]["test"])
    out = {}
    WORK.parent.mkdir(parents=True, exist_ok=True)
    for name, path in (("voultd", ROOT / "target/release/voultd"),
                       ("voult-cli", ROOT / "target/release/voult-cli"), ("proxy", proxy)):
        out[name] = WORK.parent / f"{name}.stripped"
        subprocess.run(["strip", "-o", str(out[name]), str(path)], check=True)
    return out


def main():
    programs = binaries()
    with Lan(WORK, internet=False) as lan:
        for vm in lan.vms:
            for name in ("voultd", "voult-cli"):
                vm.put_program(programs[name], f"/bin/{name}")
        lan.a.put_program(programs["proxy"], "/bin/proxy")
        a, b = Computer(lan.a), Computer(lan.b)
        audits, passed = [], False
        try:
            run(lan, a, b)
            passed = True
        finally:
            audits = [c.audit(SECRETS) for c in (a, b)]
            if not passed:
                (WORK / "voultd.log").write_text("\n".join(end for _, _, end in audits))
    found = sorted({s for hits, _, _ in audits for s in hits})
    assert not found, f"in the logs: {found}"
    lines = sum(n for _, n, _ in audits)
    print(f"log audit: {lines} lines, {len(set(SECRETS))} secrets, none found")
    print("ok")


def run(lan, a, b):
    a.start()
    b.start()
    recovery = "/tmp/recovery.pdf"
    a.cli("create", "--name", VAULT_NAME, "--device", NAMES["a"], "--recovery-file", recovery,
          passwords=[PASSWORD])
    a.add("Alderney", "pw-alderney-Xk2")

    print("somebody in the middle")
    lan.a.spawn("proxy --ignored --exact sync::mitm::swapping_proxy --nocapture", "/tmp/proxy.log")
    said = lambda what: what in lan.a.run("cat /tmp/proxy.log")[1]
    wait("proxy up", lambda: said("proxy announces"), 20)
    b.cli("join", "start", "--device", NAMES["b"])
    wait("the new computer is caught", lambda: said("proxy has the Hello"), 30)
    a.cli("nearby", "on")
    prompt = wait("a number on both", lambda: b.joining().get("step") == "compare"
                  and a.status()["join"], 40)
    mine = b.joining()["number"]
    assert said("proxy swapped"), lan.a.run("cat /tmp/proxy.log")[1]
    assert mine != prompt["number"], "a swapped key went unnoticed"
    print(f"  the screens show {mine} and {prompt['number']}")
    b.cli("join", "cancel")
    a.cli("deny")
    a.cli("nearby", "off")
    lan.a.run("killall proxy")
    assert b.status()["state"] == "none"

    print("either daemon killed during a join")
    killed_during_join(a, b)

    print("joining over the network, no internet")
    join(a, b)
    assert b.titles() == ["Alderney"]
    connected(a, b, "connected", 30)
    near = [d for d in a.reply("devices") if d["nearby"]]
    assert [d["name"] for d in near] == [NAMES["b"]], a.reply("devices")

    print("live edits")
    times = []
    for i, (near, far) in enumerate([(a, b), (b, a), (a, b), (b, a)]):
        title = f"Live{i}-Kestrel"
        near.add(title, f"pw-live-{i}-Qm")
        times.append(arrives(f"edit {i}", far, title))
    assert max(times) < 2, times
    print(f"  slowest of {len(times)}: {max(times):.2f} s after the edit was saved")

    print("edit while the receiver is locked")
    b.cli("lock")
    a.add("Merlin", "pw-merlin-Rt")
    time.sleep(2)
    a.stop()
    b.cli("unlock", passwords=[PASSWORD])
    assert "Merlin" in b.titles(), "did not arrive while locked"

    a.start()
    assert a.nearby() == 0, "nothing runs before the first unlock"
    a.cli("unlock", passwords=[PASSWORD])
    wait("connected again", lambda: a.nearby() == 1 and b.nearby() == 1, 60)

    print("Sync on local networks off, then on")
    sync_nearby(a, False)
    wait("disconnected", lambda: a.nearby() == 0 and b.nearby() == 0, 15)
    time.sleep(2)
    sent = udp_sent(lan.a)
    a.add("Plover", "pw-plover-Ab")
    time.sleep(8)
    assert "Plover" not in b.titles() and b.nearby() == 0
    assert udp_sent(lan.a) == sent, "sent something while switched off"
    sync_nearby(a, True)
    connected(a, b, "connected after switching on")
    arrives("the edit made while off", b, "Plover")

    print("the address changes")
    lan.a.run("ip addr del 10.77.0.1/24 dev eth0; ip addr add 10.77.0.7/24 dev eth0", check=True)
    started = time.monotonic()
    a.add("Quail", "pw-quail-Cd")
    wait("the edit after the change", lambda: "Quail" in b.titles(), 120)
    connected(a, b, "connected after the change")
    print(f"  arrived {time.monotonic() - started:.1f} s after the change")

    print("the cable is pulled and put back")
    lan.a.link(False)
    a.add("Rail", "pw-rail-Ef")
    time.sleep(20)
    assert "Rail" not in b.titles()
    lan.a.link(True)
    started = time.monotonic()
    wait("the edit after the cable", lambda: "Rail" in b.titles(), 120)
    connected(a, b, "connected after the cable")
    print(f"  arrived {time.monotonic() - started:.1f} s after plugging in")

    print("removed while away: it comes back and is sent nothing new")
    had = b.received()
    lan.b.link(False)
    wait("apart", lambda: a.nearby() == 0 and b.nearby() == 0, 60)
    victim = b.status()["this_device"]
    a.cli("devices", "remove", victim)
    a.add("Siskin", "pw-siskin-Gh")
    lan.b.link(True)
    time.sleep(45)  # B, which does not know, keeps dialling
    assert a.nearby() == 0 and b.nearby() == 0
    now = b.received()
    new = [f for h, f in now.items() if h not in had]
    assert not [f for f in new if f["data"]], f"sent after the removal: {new}"
    assert "Siskin" not in b.titles(), b.titles()
    print(f"  {len(had)} frames before, {len(now)} after; B says {b.status()['state']}")
    b.kill()
    b.wipe()
    b.start()
    join(a, b)
    connected(a, b, "joined again", 30)

    print("removal closes the connection")
    a.cli("devices", "remove", b.status()["this_device"])
    wait("closed", lambda: a.nearby() == 0 and b.nearby() == 0, 10)
    a.add("Osprey", "pw-osprey-Zw")
    time.sleep(8)  # B keeps dialling meanwhile
    assert a.nearby() == 0 and b.nearby() == 0
    assert "Osprey" not in b.titles()


if __name__ == "__main__":
    sys.exit(main())
