#!/usr/bin/env python3
"""After locking, root finds no password, item text, recovery secret or key in the
daemon's memory.

    cargo build --release -p voultd
    cargo build --release -p voult-store --example m2_tool
    CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true CARGO_TARGET_DIR=~/.cache/voult-build/mb \\
        cargo build --release -p voultd
    scripts/test-daemon/memory.py [BINARIES] [--tool PATH] \\
        --mailbox ~/.cache/voult-build/mb/release

The second `voultd` is the same optimised build with the folder mailbox switched
on, for joining and restoring; without `--mailbox` those are not run and the
check fails. Both daemons of a join live in one guest, with the local network off.

`voultd` is not dumpable, so it runs in a `scripts/test-lan` guest where the
check is root. It is used through its socket, locked, and then every readable
page of `/proc/<pid>/mem` is searched: UTF-8 and UTF-16, whole and both halves.

Every kind of session that handles keys ends in a lock and a scan: creating,
unlocking, changing the password, replacing the recovery file, a forgotten
password, taking back control, joining (both sides) and restoring.

Positive controls: each session must show the computer's local root and signing
key while unlocked. In order of strength, further: a secret found while the daemon holds it
in the normal course of use; one found in the daemon's read buffer while a request
carrying it is half sent; and, last, every searched pattern planted in the locked
daemon and found by the same scan.
"""

import argparse
import base64
import json
import sys
from pathlib import Path

import scenario
from daemon import ROOT, WORK, Refused

sys.path.insert(0, str(ROOT / "scripts/test-lan"))
import lan  # noqa: E402

GUEST_MB = 1536  # Argon2id takes 256 MiB; lan.py's guests have 256 in all
ENV = ("VOULT_LOG_LEVEL=debug "
       "DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent "
       "DBUS_SYSTEM_BUS_ADDRESS=unix:path=/nonexistent VOULT_APP=/nonexistent "
       "VOULT_TRAY=/nonexistent")
# Keys the daemon keeps in memory while locked, by plan 5.3.
ALLOWED = {"device-net"}


def boot(work):
    kernel, initrd = lan.guest_files()
    initrd = lan._initramfs(initrd, work)
    popen = lan.subprocess.Popen

    def bigger(args, **options):
        args = list(args)
        args[args.index("-m") + 1] = str(GUEST_MB)
        return popen(args, **options)

    lan.subprocess.Popen = bigger
    try:
        vm = lan.VM("a", 0, work, kernel, initrd, False)
    finally:
        lan.subprocess.Popen = popen
    vm.boot()
    return vm


class Guest:
    """The `world` of `scenario.run`, inside the VM: one daemon, its files under
    /tmp/NAME. Computers given the same `shared` search for the same secrets."""

    def __init__(self, vm, found, name="a", fd=3, shared=None):
        self.vm, self.found, self.dir = vm, found, f"/tmp/{name}"
        self.name = name
        self.replies = {"app": 0, "browser": 0}
        self.dumps = shared.dumps if shared else []  # (label, holding, hits, summary)
        self.keys = shared.keys if shared else {}
        self.fd = {"app": fd, "browser": fd + 1}
        self.program, self.extra = "/bin/voultd", ""

    def env(self):
        return (f"HOME={self.dir}/home XDG_RUNTIME_DIR={self.dir}/run "
                f"VOULT_DATA_DIR={self.dir}/data {ENV} {self.extra}")

    def start(self):
        vm, at = self.vm, self.dir
        vm.run(f"mkdir -p {at}/home {at}/run {at}/data /tmp/out /tmp/mailbox && "
               f"chmod 700 {at}/run", check=True)
        self.pid = vm.spawn(f"env {self.env()} {self.program}", f"{at}/voultd.log")
        vm.run(f"i=0; while [ ! -S {at}/run/voult/daemon.sock ]; do i=$((i+1)); "
               "[ $i -lt 100 ] || exit 1; sleep 0.1; done", check=True)
        for role in ("app", "browser"):
            self.connect(role)

    def connect(self, role):
        pipe = f"{self.dir}/{role}"
        self.vm.run(f"rm -f {pipe}.in {pipe}.out; mkfifo {pipe}.in; "
                    f"env {self.env()} /bin/m2_tool pipe {role} <{pipe}.in >{pipe}.out "
                    f"2>{pipe}.err &", check=True)
        self.vm._send(f"exec {self.fd[role]}>{pipe}.in")
        self.replies[role] = 0

    def disconnect(self, role):
        self.vm._send(f"exec {self.fd[role]}>&-")
        self.vm.run("sleep 0.5", check=True)

    def send(self, role, line):
        data = (line + "\n").encode()
        if len(data) < 2500:
            encoded = base64.b64encode(data).decode()
            self.vm.run(f"echo {encoded} | base64 -d >&{self.fd[role]}", check=True)
        else:
            self.vm.put({"/tmp/request": data})
            self.vm.run(f"cat /tmp/request >&{self.fd[role]}; rm /tmp/request", check=True)

    def answer(self, role):
        self.replies[role] += 1
        n, pipe = self.replies[role], f"{self.dir}/{role}"
        code, out = self.vm.run(
            f"i=0; while [ $(wc -l <{pipe}.out) -lt {n} ]; do i=$((i+1)); "
            f"[ $i -lt 1200 ] || exit 1; sleep 0.05; done; sed -n {n}p {pipe}.out", timeout=90)
        if code:
            log = self.vm.run(f"cat {pipe}.err {self.dir}/voultd.log | tail -40")[1]
            raise RuntimeError(f"no reply: {log}")
        return out.strip()

    def request(self, role, do, body):
        self.send(role, json.dumps({"do": do, **body}))
        return json.loads(self.answer(role))["reply"]["result"]

    def ask(self, role, do, **body):
        result = self.request(role, do, body)
        if "Err" in result:
            raise Refused(result["Err"])
        return result["Ok"].get("with")

    def refused(self, role, code, do, **body):
        result = self.request(role, do, body)
        assert result.get("Err", {}).get("code") == code, f"{do}: {result}"

    def file(self, name, data):
        self.vm.put({f"/tmp/{name}": data})
        return f"/tmp/{name}"

    def path(self, name):
        return f"/tmp/out/{name}"

    def read_keys(self, password):
        """Opens a copy of the data directory and returns its raw keys."""
        _, out = self.vm.run(
            f"rm -rf /tmp/copy; cp -a {self.dir}/data /tmp/copy && "
            f"/bin/m2_tool keys /tmp/copy '{password}' 2>/tmp/keys.err", check=True, timeout=120)
        return scenario.stored_keys(out, password)

    def needles(self):
        """{needle name: (secret name, form, bytes)} for everything known so far."""
        values = [*self.found.items(), *self.keys.items()]
        return {f"{n}": pattern for n, pattern in enumerate(scenario.patterns(values))}

    def scan(self, label, holding=False):
        needles = self.needles()
        self.vm.put({"/tmp/needles": "".join(
            f"{key} {data.hex()}\n" for key, (_, _, data) in needles.items()).encode()})
        # Planted, everything is found: only which patterns were is sent back, or
        # the console cannot carry it.
        lines = ("awk '$1==\"FOUND\" && !seen[$2]++ {print $1, $2, $3}' /tmp/scan"
                 if label.startswith("planted") else
                 "awk '$1==\"FOUND\" && seen[$2\" \"$3]++ < 2' /tmp/scan")
        _, out = self.vm.run(
            f"/bin/m2_tool scan {self.pid} /tmp/needles >/tmp/scan && grep -c ^FOUND /tmp/scan; "
            f"grep ^SCANNED /tmp/scan; {lines}", check=True, timeout=300)
        hits, summary = [], ""
        for line in out.split("\n"):
            if line.startswith("SCANNED"):
                summary = line
            elif line.startswith("FOUND"):
                _, key, region, *rest = line.split()
                name, form, _ = needles[key]
                hits.append((name, form, region, " ".join(rest)))
        assert summary, out
        read, threads = summary.split("registers=")[1].split()[0].split("/")
        assert read == threads and read != "0", f"registers not read: {summary}"
        self.dumps.append((label, holding, hits, summary))
        names = sorted({h[0] for h in hits})
        print(f"[{label}] {summary.removeprefix('SCANNED ')}\n    found: {', '.join(names) or '-'}",
              flush=True)
        return hits

    def learn(self, password):
        """Adds the keys the vault has now to what is searched for."""
        scenario.add_keys(self.keys, self.read_keys(password))

    def lock_and_scan(self, label):
        self.ask("app", "lock")
        assert self.ask("app", "status")["state"] == "locked"
        first = self.scan(label)
        self.vm.run("sleep 5")
        return first + self.scan(f"{label}, 5 s later")

    def session(self, label, password):
        """Ends a session: the control while unlocked, then the lock and scans."""
        self.learn(password)
        held = {hit[0].split(" (")[0] for hit in self.scan(f"{label}, unlocked")}
        missing = {"local-root", "device-sign"} - held
        assert not missing, f"{label}: the scan cannot see {missing} while unlocked"
        return (label, self.lock_and_scan(f"{label}, locked"))

    def stop(self):
        self.vm.run(f"kill {self.pid}; while [ -e /proc/{self.pid}/maps ] && "
                    f"grep -q . /proc/{self.pid}/maps; do sleep 0.1; done", check=True)
        for role in ("app", "browser"):
            self.vm._send(f"exec {self.fd[role]}>&-")
        self.vm.run("sleep 0.5", check=True)

    def restart(self):
        self.stop()
        self.start()
        self.ask("app", "subscribe")

    def wait(self, what, done, sync=()):
        """Polls until `done`, asking the computers in `sync` to check the mailbox."""
        for _ in range(120):
            for computer in sync:
                computer.ask("app", "sync_now")
            result = done()
            if result:
                return result
            self.vm.run("sleep 1")
        raise RuntimeError(f"timed out: {what}")

    def folder_mailbox(self):
        self.ask("app", "connect_mailbox", provider="folder")
        self.ask("app", "mailbox_code", code="/tmp/mailbox")
        self.wait("mailbox connected",
                  lambda: self.ask("app", "status")["sync"]["mailbox"] == "folder")

    def checkpoint(self, label, hold=None, keys=None):
        if keys:
            self.learn(keys)
        if hold:
            do, body = hold
            self.send("app", "!partial " + json.dumps({"do": do, **body}))
            assert self.answer("app").startswith("partial")
            self.vm.run("sleep 0.2")
            self.scan(label, holding=True)
            self.send("app", "!finish")
            self.answer("app")  # the reply, or a refusal (unlock while ...); both fine
        else:
            self.scan(label)


MASTER_3 = "Mstr3-wK8mDq27ZtRn-Cormorant"
MASTER_4 = "Mstr4-bN6sVe31HxUa-Albatross"
MASTER_5 = "Mstr5-rD2pGy84CkLo-Shearwater"
MASTER_6 = "Mstr6-fJ9xWm52TbQe-Guillemot"
SITE = "https://bank.example.com"


def unlock_and_use(world, found, password):
    world.ask("app", "unlock", password=password)
    login = next(r["id"] for r in world.ask("app", "list")["items"]
                 if r["title"] == found["title"])
    world.ask("app", "reveal", item=login, field="password", version=0)
    return login


def replaced_file(world, found, name, old):
    made = world.ask("app", "prepare_recovery_file", old=old)
    found.recovery(name, made["file"])
    world.ask("app", "commit_recovery_file")
    return made["file"]


def local_sessions(world, found, recovery):
    """Sessions of one computer, each after a restart. Returns them and the
    recovery file that is current at the end."""
    done = []
    world.restart()
    login = unlock_and_use(world, found, scenario.MASTER_2)
    world.ask("browser", "connect", secret=scenario.BROWSER_SECRET, browser="Chrome")
    world.ask("browser", "fill", item=login, origin=SITE)
    done.append(world.session("restart, unlock, fill", scenario.MASTER_2))

    world.restart()
    world.ask("app", "unlock", password=scenario.MASTER_2)
    found["master password 3"] = MASTER_3
    world.ask("app", "change_password", current=scenario.MASTER_2, new=MASTER_3)
    done.append(world.session("restart, unlock, password change", MASTER_3))

    world.restart()
    world.ask("app", "unlock", password=MASTER_3)
    recovery = replaced_file(world, found, "recovery 3", recovery)
    done.append(world.session("recovery file replaced", MASTER_3))

    world.restart()
    found["master password 4"] = MASTER_4
    world.ask("app", "reset_password", file=recovery, new=MASTER_4)
    world.ask("app", "list")
    done.append(world.session("forgotten password", MASTER_4))

    world.restart()
    world.ask("app", "take_back_control", file=recovery, keep=[], history=[], password=MASTER_4)
    world.ask("app", "list")
    done.append(world.session("take back control", MASTER_4))
    return done, recovery


def again(world, found, recovery):
    """The same paths once more, in another order, in one process that is never
    restarted, and locks that fall while something is half done."""
    done = []
    world.restart()

    def session(label, password):
        done.append(world.session(f"again: {label}", password))

    world.ask("app", "take_back_control", file=recovery, keep=[], history=[], password=MASTER_4)
    session("take back control", MASTER_4)
    found["master password 6"] = MASTER_6
    world.ask("app", "reset_password", file=recovery, new=MASTER_6)
    session("forgotten password", MASTER_6)
    world.ask("app", "unlock", password=MASTER_6)
    recovery = replaced_file(world, found, "recovery 4", recovery)
    session("recovery file replaced", MASTER_6)
    world.ask("app", "unlock", password=MASTER_6)
    world.ask("app", "change_password", current=MASTER_6, new=MASTER_4)
    session("password change", MASTER_4)
    unlock_and_use(world, found, MASTER_4)
    session("unlock and reveal", MASTER_4)
    world.ask("app", "unlock", password=MASTER_4)
    pending = world.ask("app", "prepare_recovery_file", old=recovery)
    found.recovery("recovery never saved", pending["file"])
    session("locked with a recovery file pending", MASTER_4)
    path = world.file("pending.csv", ("name,url,username,password,note\n"
                      f"{found.new('pending title', 'Ttl8')},https://p.example.com,u,"
                      f"{found.new('pending password', 'Pwd8')},n\n").encode())
    world.ask("app", "unlock", password=MASTER_4)
    world.ask("app", "preview_import", path=path)
    world.vm.run(f"rm {path}", check=True)
    session("locked with an import previewed", MASTER_4)
    return done, recovery


def mailbox_sessions(a, b, c, found, recovery):
    """Joining, a removed computer taking back control, and restoring."""
    done = []
    a.stop()
    for computer in (a, b, c):
        computer.program, computer.extra = "/bin/voultd-mb", "VOULT_LAN=off"
    a.start()
    a.ask("app", "subscribe")
    unlock_and_use(a, found, MASTER_4)
    a.folder_mailbox()
    b.start()
    b.ask("app", "subscribe")
    b.folder_mailbox()

    b.ask("app", "start_join", device_name=found.new("joining computer", "Dev2"), mailbox=True)
    prompt = a.wait("a number on both", lambda: (b.ask("app", "status")["joining"] or {})
                    .get("step") == "compare" and a.ask("app", "status")["join"], sync=[a])
    b.ask("app", "confirm_join")
    # A file where the folder was keeps the transfer going until after the scans.
    a.vm.run("mv /tmp/mailbox /tmp/aside && touch /tmp/mailbox", check=True)
    a.ask("app", "answer_join", session=prompt["session"], allow=True)
    done.append(("join, locked while the vault is on its way",
                 a.lock_and_scan("locked during the transfer")))
    assert b.ask("app", "status")["joining"]["step"] == "compare", "the transfer was over"
    a.vm.run("rm /tmp/mailbox && mv /tmp/aside /tmp/mailbox", check=True)
    b.wait("password asked", lambda: b.ask("app", "status")["joining"]["step"] == "password")
    b.ask("app", "finish_join", password=MASTER_4)
    assert b.ask("app", "list")["items"]
    done.append(b.session("join, the new computer", MASTER_4))
    a.ask("app", "unlock", password=MASTER_4)
    done.append(a.session("join, the inviting computer", MASTER_4))

    # -- the new computer is removed, and takes the vault back under new keys
    a.ask("app", "unlock", password=MASTER_4)
    b.ask("app", "unlock", password=MASTER_4)
    removed = b.ask("app", "status")["this_device"]
    a.ask("app", "remove_device", device=removed)
    b.wait("removed", lambda: b.ask("app", "status")["state"] == "removed", sync=[a, b])
    a.lock_and_scan("removed the other, locked")
    b.ask("app", "take_back_control", file=recovery, keep=[], history=[], password=MASTER_4)
    b.folder_mailbox()
    b.wait("uploaded", lambda: b.ask("app", "status")["sync"]["state"] == "synced", sync=[b])
    done.append(b.session("a removed computer takes back control", MASTER_4))

    # -- every other computer is lost
    a.stop()
    b.stop()
    c.start()
    c.ask("app", "subscribe")
    c.folder_mailbox()
    found["master password 5"] = MASTER_5
    c.ask("app", "prepare_restore", file=recovery,
          device_name=found.new("restoring computer", "Dev3"), password=MASTER_5, partial=False)
    c.ask("app", "commit_setup")
    assert c.ask("app", "list")["items"]
    done.append(c.session("restore from the mailbox", MASTER_5))
    return done, c


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binaries", nargs="?", default=ROOT / "target/release")
    parser.add_argument("--tool", default=ROOT / "target/release/examples/m2_tool")
    parser.add_argument("--mailbox", help="directory of a voultd with debug assertions")
    args = parser.parse_args()
    work = WORK / "memory"
    lan.shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    lan.DISK_BYTES = 512 << 20

    found = scenario.Secrets()
    vm = boot(work)
    try:
        vm.put_program(Path(args.binaries) / "voultd", "/bin/voultd")
        if args.mailbox:
            vm.put_program(Path(args.mailbox) / "voultd", "/bin/voultd-mb")
        vm.put_program(args.tool, "/bin/m2_tool")
        world = Guest(vm, found)
        world.start()
        recovery = scenario.run(world, found)

        # -- lock, with the app and the browser still connected
        after_lock = [("one session from creation", world.lock_and_scan("locked"))]
        sessions, recovery = local_sessions(world, found, recovery)
        after_lock += sessions
        sessions, recovery = again(world, found, recovery)
        after_lock += sessions
        last = world
        if args.mailbox:
            b = Guest(vm, found, "b", 5, shared=world)
            c = Guest(vm, found, "c", 7, shared=world)
            sessions, last = mailbox_sessions(world, b, c, found, recovery)
            after_lock += sessions

        # The scan itself: everything it looks for, planted in the locked daemon.
        blob = b"\n".join(data for _, _, data in last.needles().values())
        vm.put({"/tmp/plant": blob.hex().encode()})
        last.send("app", "!plant /tmp/plant")
        assert last.answer("app").startswith("planted")
        vm.run("sleep 0.2")
        planted = last.scan("planted control", holding=True)
        status = vm.run(f"grep -E '^(VmSwap|VmLck)' /proc/{last.pid}/status; cat /proc/swaps")[1]
        log = vm.run("cat /tmp/?/voultd.log")[1]
    finally:
        vm.stop()
    code = report(last, found, after_lock, planted, status, log)
    if not args.mailbox:
        print("FAIL: joining and restoring were not run (--mailbox)")
        return 1
    return code


def report(world, found, after_lock, planted, status, log):
    everything = world.needles()
    names = {name for name, _, _ in everything.values()}
    # Dumps taken while unlocked or during setup.
    controls = [d for d in world.dumps
                if not d[0].startswith("planted") and not d[0].split(", 5 s")[0].endswith("locked")
                or d[0].endswith(", unlocked")]
    natural = {h[0] for d in controls if not d[1] for h in d[2]}
    held = {h[0] for d in controls if d[1] for h in d[2]}
    print(f"\nsecrets searched: {len(names)} ({len(everything)} patterns)")
    print(f"control, found in normal use: {len(natural)}: {', '.join(sorted(natural))}")
    print(f"control, found only in a half-sent request: {', '.join(sorted(held - natural)) or '-'}")
    print(f"control, only planted: {', '.join(sorted(names - natural - held)) or '-'}")
    missed = {(n, f) for n, f, _ in everything.values()} - {(h[0], h[1]) for h in planted}
    print(f"planted patterns not found by the scan: {sorted(missed) or 'none'}")
    print(status.strip())
    logged = sorted(n for n, v in [*found.items(), *world.keys.items()]
                    if (v if isinstance(v, str) else v.hex()) in log)
    print(f"secrets in the daemon's debug log: {logged or 'none'}")

    failed = set()
    for session, hits in after_lock:
        print(f"\n== after locking: {session}")
        permitted = lambda name: name.split(" (")[0] in ALLOWED
        allowed = sorted({(h[0], h[2]) for h in hits if permitted(h[0])})
        print(f"allowed by plan 5.3: {allowed or 'none'}")
        left = {}
        for name, form, region, where in hits:
            if not permitted(name):
                left.setdefault((name, region), []).append((form, where))
        for (name, region), places in sorted(left.items()):
            failed.add(name)
            print(f"LEFT AFTER LOCK: {name} in {region}: {sorted({f for f, _ in places})}")
            for where in sorted({w for _, w in places})[:3]:
                print(f"    {where}")
        if not left:
            print("nothing else found")
    ok = not failed and not missed and not logged
    print("\nPASS" if ok else f"\nFAIL: left after locking: {sorted(failed)}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
