#!/usr/bin/env python3
"""Phases M6 and M7 with real daemons: computers that never run together, a
daemon killed at every step of uploading and merging packs, a wiped mailbox, an
expired sign-in, removal (also mutual, then "Take back control") and a computer
put back from an old copy of its data directory.

    cargo build -p voultd -p voult-cli
    cargo build -p voult-sync --example frames
    python3 scripts/test-sync/test_mailbox.py [NAME...]

Without names every scenario runs, each in a process of its own at the same
time. Drive and Dropbox are `fake_cloud.py`; nothing leaves the machine.
"""

import json
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request
from contextlib import contextmanager
from pathlib import Path

import test_two_daemons as two
from test_two_daemons import BIN, NAMES, PASSWORD, ROOT, SECOND, Computer, create, join, settle, wait

WORK = Path("/tmp/claude-1000/voult/finish-s")


@contextmanager
def fake_cloud():
    process = subprocess.Popen(
        [sys.executable, ROOT / "scripts/test-sync/fake_cloud.py"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, preexec_fn=two.die_with_parent)
    url = f"http://127.0.0.1:{process.stdout.readline().strip()}"

    def control(**command):
        request = urllib.request.Request(f"{url}/_ctl", json.dumps(command).encode())
        with urllib.request.urlopen(request, timeout=10) as answer:
            return json.load(answer)

    try:
        yield url, control
    finally:
        process.stdin.close()
        process.wait(10)


def packs(control):
    return [n for n in control()["files"] if n.endswith(".pack")]


def synced(computer):
    """Asks for a round and waits for "Synced": the mailbox holds everything."""
    computer.cli("sync")
    time.sleep(0.5)  # growth takes "Synced" back through the sync loop
    wait(f"{computer.name} synced", lambda: computer.status()["sync"]["state"] == "synced")


def dump(computer):
    """Everything a user can see: rows, folders, every field and password."""
    listed = computer.list()
    items = {}
    for row in listed["items"] + listed["trash"]:
        items[row["id"]] = (computer.reply("show", row["id"]),
                            computer.try_cli("reveal", row["id"])[1])
    return listed, items


def same(a, b):
    wait("both show the same", lambda: dump(a) == dump(b), 30, 0.5)


def quiet(control):
    """Until the daemon has asked the mailbox nothing for a second."""
    seen = [-1]

    def still():
        was, seen[0] = seen[0], len(control()["log"])
        return was == seen[0]

    wait("no round in flight", still, 20, 1)


def restored(base, cloud, recovery, check_name="check"):
    """What a computer that has only the mailbox and the recovery file gets."""
    # A fresh data directory; the log stays for the audit.
    shutil.rmtree(base / check_name / "data", ignore_errors=True)
    computer = Computer(base, check_name, cloud).start()
    computer.sign_in()
    computer.cli("restore-vault", "--recovery-file", str(recovery), "--device", "Checker",
                 passwords=[PASSWORD])
    titles = computer.titles()
    computer.stop()
    return titles


def pair(base, cloud):
    """A and B joined through the fake Drive, both running."""
    a, b = (Computer(base, n, cloud).start() for n in "ab")
    recovery = base / "recovery.pdf"
    create(a, recovery)
    a.add("Alderney", "pw-alderney-Xk2")
    a.sign_in()
    synced(a)
    b.sign_in()
    join(b, a)
    wait("A lists B", lambda: len(a.reply("devices")) == 2)
    synced(a)
    synced(b)
    return a, b, recovery


# -- M6

def apart(base):
    """Two computers that never run at the same time converge."""
    with fake_cloud() as (cloud, _):
        a, b, _recovery = pair(base, cloud)
        a.add("Shared", "pw-shared-0")
        synced(a)
        wait("B has it", lambda: (b.cli("sync"), "Shared" in b.titles())[1])
        a.stop()
        b.stop()

        def turn(computer, expects, change):
            computer.start()
            computer.unlock()
            wait(f"{computer.name} has {expects}", lambda: expects in computer.titles())
            change(computer)
            synced(computer)
            computer.stop()

        def first(c):
            c.add("Bittern", "pw-bittern-1")
            c.set_password("Shared", "from-amethyst-1")

        def second(c):
            c.add("Curlew", "pw-curlew-2")
            c.cli("folders", "add", "Birds")
            folder = c.list()["folders"][0]["id"]
            c.cli("move", c.item("Curlew")["id"], "--folder", folder)
            c.cli("trash", c.item("Alderney")["id"])

        def third(c):
            c.set_password("Bittern", "pw-bittern-changed")
            c.add("Dotterel", "pw-dotterel-3")

        turn(a, "Shared", first)
        turn(b, "Bittern", second)
        turn(a, "Curlew", third)
        turn(b, "Dotterel", lambda c: c.add("Egret", "pw-egret-4"))
        # The last words of B reach A, again with B not running.
        a.start()
        a.unlock()
        wait("A has Egret", lambda: "Egret" in a.titles())
        seen = dump(a)
        assert a.reveal("Bittern") == "pw-bittern-changed" and a.reveal("Shared") == "from-amethyst-1"
        assert [r["title"] for r in seen[0]["trash"]] == ["Alderney"]
        a.stop()
        b.start()
        b.unlock()
        wait("B shows the same", lambda: dump(b) == seen, 30, 0.5)
        b.stop()


def killed(base):
    """kill -9 at every request of an upload that leads to a merge, before the
    request takes effect and after it without the reply reaching the daemon."""
    with fake_cloud() as (cloud, control):
        a = Computer(base, "a", cloud).start()
        recovery = base / "recovery.pdf"
        create(a, recovery)
        a.add("Item00", "pw-item-00")
        a.sign_in()
        synced(a)
        titles = ["Item00"]
        # One pack per edit, up to the most a computer keeps (50).
        while len(packs(control)) < 50:
            before = len(packs(control))
            titles.append(f"Item{len(titles):02}")
            a.add(titles[-1], f"pw-{titles[-1]}")
            a.cli("sync")
            wait("uploaded", lambda: len(packs(control)) > before, 30, 0.05)
        synced(a)
        assert len(packs(control)) == 50, len(packs(control))
        a.stop()
        control(save="fifty")
        shutil.copytree(a.dir / "data", base / "data-fifty")
        print(f"  50 packs of {len(titles)} edits")

        upload = "POST /upload/drive/v3/files"
        post, listing = f"^{upload}$", "^GET /drive/v3/files$"
        delete = "^DELETE /drive/v3/files/"
        # name, hold, and the packs in the mailbox when the daemon dies
        points = [
            ("listing", dict(match=listing), 50),
            ("uploading, nothing stored", dict(match=post), 50),
            ("uploading, stored", dict(match=post, when="after"), 51),
            ("merged pack, nothing stored", dict(match=post, skip=1), 51),
            ("merged pack, stored", dict(match=post, skip=1, when="after"), 52),
            ("listing before deleting", dict(match=listing, uploads=2), 52),
            ("first delete, not done", dict(match=delete), 52),
            ("first delete, done", dict(match=delete, when="after"), 51),
            ("26th delete, not done", dict(match=delete, skip=25), 27),
            ("26th delete, done", dict(match=delete, skip=25, when="after"), 26),
            ("last delete, not done", dict(match=delete, skip=50), 2),
            ("last delete, done", dict(match=delete, skip=50, when="after"), 1),
        ]
        for name, hold, expected in points:
            control(load="fifty")
            shutil.rmtree(a.dir / "data")
            shutil.copytree(base / "data-fifty", a.dir / "data")
            a.start()
            a.unlock()
            wait("first round", lambda: a.status()["sync"]["state"] == "synced")
            quiet(control)
            caught = len(control()["parked"])
            control(hold=hold)
            a.add("Zyzzyva", "pw-zyzzyva")

            uploads = control()["log"].count(upload)

            def reached():
                seen = control()
                if len(seen["parked"]) > caught:
                    return True
                # The edit starts the round that uploads it by itself, and only
                # that one lists here. The merge is the round after it, which has
                # to be asked for.
                if seen["log"].count(upload) - uploads == 1:
                    a.cli("sync")
                return False

            wait(f"{name}: reached", reached, 30, 0.3)
            a.kill()
            there = len(packs(control))
            assert there == expected, f"{name}: {there} packs, expected {expected}"

            # The mailbox at the moment of death: nothing that was there is gone.
            control(save="moment", release=True)
            held = restored(base, cloud, recovery)
            stored = expected != 50
            assert held == sorted(titles + ["Zyzzyva"] * stored), f"{name}: mailbox holds {held}"
            control(load="moment")

            a.start()
            a.unlock()
            assert a.titles() == sorted(titles + ["Zyzzyva"]), f"{name}: lost on this computer"
            assert a.reveal("Zyzzyva") == "pw-zyzzyva" and a.reveal("Item25") == "pw-Item25"
            synced(a)
            a.stop()
            held = restored(base, cloud, recovery)
            assert held == sorted(titles + ["Zyzzyva"]), f"{name}: afterwards {held}"
            print(f"  killed {name}: {there} packs, nothing lost")


def wiped(base):
    """Every file in the mailbox deleted, with both computers running, and with
    one of them off."""
    with fake_cloud() as (cloud, control):
        a, b, recovery = pair(base, cloud)

        control(wipe=True)
        began = time.monotonic()
        # Nobody does anything: the routine look (60 s) has to notice.
        wait("uploaded again by itself", lambda: packs(control), 100, 1)
        synced(a)
        synced(b)
        print(f"  both running: packs back after {time.monotonic() - began:.0f} s")
        assert restored(base, cloud, recovery) == ["Alderney"]

        # B writes what A never sees, and A holds what only B wrote.
        b.add("Fieldfare", "pw-fieldfare")
        synced(b)
        wait("A has it", lambda: (a.cli("sync"), "Fieldfare" in a.titles())[1])
        a.stop()
        b.add("Goldcrest", "pw-goldcrest")
        synced(b)
        b.stop()
        control(wipe=True)
        a.start()
        a.unlock()
        a.add("Hobby", "pw-hobby")
        synced(a)
        a.add("Ibisbill", "pw-ibisbill")
        synced(a)
        # A alone brings back what B wrote and A had read.
        have = restored(base, cloud, recovery)
        assert have == ["Alderney", "Fieldfare", "Hobby", "Ibisbill"], have
        print(f"  one off: the running one restored {len(have)} items")
        a.stop()
        control(wipe=True)
        b.start()
        b.unlock()
        synced(b)
        a.start()
        a.unlock()
        want = ["Alderney", "Fieldfare", "Goldcrest", "Hobby", "Ibisbill"]
        wait("A has everything", lambda: (a.cli("sync"), a.titles() == want)[1])
        wait("B has everything", lambda: (b.cli("sync"), b.titles() == want)[1])
        synced(a)
        synced(b)
        assert restored(base, cloud, recovery) == want
        same(a, b)


def expired(base):
    """One computer's sign-in expires: one request in Status, local use goes on,
    and both catch up after it signs in again."""
    with fake_cloud() as (cloud, control):
        a, b, _recovery = pair(base, cloud)
        control(revoke_one=0)  # the first sign-in was A's
        events = base / "events.json"
        with open(events, "wb") as out:
            watch = subprocess.Popen([BIN / "voult-cli", "watch"], env=a.env(), stdout=out,
                                     preexec_fn=two.die_with_parent)
        time.sleep(0.5)

        def asking():
            status = a.status()
            asked = [status["sync"]["state"] == "sign_in_needed", status["join"],
                     status["browser"], status["notices"]]
            return asked == [True, None, None, []] or print("  status asks:", asked)

        a.cli("sync")
        wait("A asks to sign in", lambda: a.status()["sync"]["state"] == "sign_in_needed")
        assert asking()
        a.add("Jacana", "pw-jacana")
        a.set_password("Alderney", "pw-alderney-changed")
        a.cli("lock")
        a.unlock()
        assert a.reveal("Jacana") == "pw-jacana"
        for _ in range(5):
            a.cli("sync")
            time.sleep(0.5)
            assert asking()
        b.add("Knot", "pw-knot")
        synced(b)
        assert "Knot" not in a.titles()
        watch.kill()
        watch.wait()
        states = [json.loads(m)["state"] for m in
                  two.re.findall(r'\{\s*"event": "sync_status".*?\n\}', events.read_text(), two.re.S)]
        times = sum(1 for i, s in enumerate(states)
                    if s == "sign_in_needed" and states[i - 1 : i] != [s])
        assert times == 1, states
        print(f"  asked {times} time, states {states}")

        a.restart()
        a.unlock()
        wait("still one request", lambda: a.status()["sync"]["state"] == "sign_in_needed")
        time.sleep(2)
        assert asking() and a.titles() == ["Alderney", "Jacana"]
        a.sign_in()
        synced(a)
        want = ["Alderney", "Jacana", "Knot"]
        wait("A caught up", lambda: (a.cli("sync"), a.titles() == want)[1])
        wait("B caught up", lambda: (b.cli("sync"), b.titles() == want)[1])
        same(a, b)
        assert b.reveal("Alderney") == "pw-alderney-changed"


# -- M7

def frames_of(files):
    """The header facts anybody can read, from `voult-sync`'s example."""
    out = subprocess.run([BIN / "examples/frames", *files], capture_output=True, text=True,
                         check=True).stdout
    return [json.loads(line) for line in out.splitlines()]


def stored_frames(computer, scratch):
    """The frames in a stopped computer's database, as packs."""
    db = sqlite3.connect(f"file:{computer.dir / 'data/vault.db'}?mode=ro", uri=True)
    path = scratch / f"{computer.name}.stored"
    path.write_bytes(b"VLTP\x01" + b"".join(
        struct.pack("<I", len(row)) + row for (row,) in db.execute("SELECT bytes FROM frames")))
    db.close()
    return frames_of([path])


def removed(base):
    """A removed computer gets nothing new it could read: no key of a later
    frame is sealed to it, in the mailbox or in what it downloaded, and no later
    text is in its data or export."""
    shared = base / "mailbox"
    shared.mkdir()
    a, b = (Computer(base, n).start() for n in "ab")
    recovery = base / "recovery.pdf"
    create(a, recovery)
    a.add("Lapwing", "pw-lapwing")
    a.folder(shared)
    b.folder(shared)
    join(b, a)
    wait("B has it", lambda: (b.cli("sync"), "Lapwing" in b.titles())[1])
    victim = b.status()["this_device"]
    synced(a)
    b.stop()  # off, so it does not know yet
    shutil.copytree(b.dir / "data", base / "b-old")
    before = {f["hash"] for f in frames_of(sorted(shared.glob("*.pack")))}

    a.cli("devices", "remove", victim)
    a.add("Mallard", "pw-mallard-secret")
    a.set_password("Lapwing", "pw-lapwing-after")
    a.cli("passwd", passwords=[PASSWORD, SECOND])
    synced(a)

    def check(where, frames):
        later = [f for f in frames if f["hash"] not in before]
        keys = {(epoch, to) for f in frames for epoch, to in f["sealed"]}
        data = [f for f in later if f["data"]]
        readable = [f for f in data if (f["epoch"], victim) in keys]
        assert not readable, f"{where}: {len(readable)} later frames under a key B holds"
        assert not [t for f in later for _, t in f["sealed"] if t == victim], f"{where}: sealed to B"
        return len(data)

    count = check("mailbox", frames_of(sorted(shared.glob("*.pack"))))
    assert count >= 3, count
    print(f"  mailbox: {count} data frames after the removal, none under a key B was given")

    def b_learns(label):
        b.start()
        if b.state() != "removed":
            b.unlock()
            wait(f"{label}: B learns it", lambda: b.state() == "removed")
        b.stop()
        check(f"{label}: B's database", stored_frames(b, base))
        for path in (b.dir / "data").rglob("*"):
            if path.is_file():
                data = path.read_bytes()
                for secret in (b"Mallard", b"pw-mallard-secret", b"pw-lapwing-after", SECOND.encode()):
                    assert secret not in data, (label, path, secret)
        b.start()
        exported = base / f"removed-{label}.csv"
        b.cli("export", str(exported), "--csv", passwords=[PASSWORD])
        text = exported.read_text()
        assert "pw-lapwing" in text and "Mallard" not in text and "after" not in text, text
        b.refused("NotMember", "list")
        b.stop()

    b_learns("first")
    # And again from the copy made before the removal.
    shutil.rmtree(b.dir / "data")
    shutil.copytree(base / "b-old", b.dir / "data")
    b_learns("old-copy")
    assert check("mailbox afterwards", frames_of(sorted(shared.glob("*.pack")))) >= count
    a.stop()
    print("  B and its old copy: removed, nothing later readable or stored in clear")


def mutual(base):
    """Two computers remove each other: both are out. "Take back control" on one
    restores a working vault, and the other comes back through it."""
    shared = base / "mailbox"
    shared.mkdir()
    a, b = (Computer(base, n).start() for n in "ab")
    recovery = base / "recovery.pdf"
    create(a, recovery)
    a.add("Nightjar", "pw-nightjar")
    a.folder(shared)
    b.folder(shared)
    join(b, a)
    wait("B has it", lambda: (b.cli("sync"), "Nightjar" in b.titles())[1])
    synced(a)
    synced(b)
    a_id, b_id = a.status()["this_device"], b.status()["this_device"]
    a.cli("mailbox", "disconnect")
    b.cli("mailbox", "disconnect")
    a.cli("devices", "remove", b_id)
    b.cli("devices", "remove", a_id)
    # Written after the removal, so A reads that it is out before it reads this.
    # It must keep it all the same: "Take back control" can only vouch for what
    # its author holds.
    b.add("Plover", "pw-plover-b")
    a.add("Osprey", "pw-osprey-a")
    # Each removal gets out before either computer can read the other's: each
    # uploads to a copy of the mailbox, and the copies are then put together. (A
    # computer that reads it was removed stops at once and sends nothing more.)
    for computer in (a, b):
        side = base / f"side-{computer.name}"
        shutil.copytree(shared, side)
        computer.folder(side)
        synced(computer)
        computer.cli("mailbox", "disconnect")
    for side in ("side-a", "side-b"):
        shutil.copytree(base / side, shared, dirs_exist_ok=True)
    # Not `folder`: one that reads it is out at once, and drops the mailbox again.
    for computer in (a, b):
        computer.cli("mailbox", f"folder:{shared}")

    def both_out():
        for c in (a, b):
            c.try_cli("sync")
        return a.state() == b.state() == "removed"

    wait("both are out", both_out, 60, 0.5)
    print("  both removed")
    choices = a.reply("take-back-choices", passwords=[PASSWORD])
    offered = {d["id"] for d in choices["removed"]}
    assert b_id in offered, choices
    a.cli("take-back", "--recovery-file", str(recovery), "--history", b_id, passwords=[PASSWORD])
    assert a.state() == "unlocked", a.state()
    # Vouched for: what B wrote while out counts again, but B itself stays out.
    want = ["Nightjar", "Osprey", "Plover"]
    wait("A has both histories", lambda: (a.cli("sync"), a.titles() == want)[1])
    assert [d["this"] for d in a.reply("devices")] == [True], a.reply("devices")
    a.add("Quail", "pw-quail")
    if a.status()["sync"]["mailbox"] is None:
        a.folder(shared)
    synced(a)
    b.cli("start-over")
    b.folder(shared)
    join(b, a)
    b.add("Redshank", "pw-redshank")
    want += ["Quail", "Redshank"]
    wait("A has B's new edit", lambda: (a.cli("sync"), b.cli("sync"), a.titles() == want)[2])
    same(a, b)
    print(f"  taken back: both show {a.titles()}")
    a.stop()
    b.stop()


def old_copy(base):
    """A computer put back from an old copy of its data directory catches up,
    does not fork, loses nothing anybody else had, and can go on writing."""
    with fake_cloud() as (cloud, control):
        a, b, recovery = pair(base, cloud)
        b.add("Sanderling", "pw-sanderling")
        synced(b)
        b.stop()
        shutil.copytree(b.dir / "data", base / "b-old")
        b.start()
        b.unlock()
        b.add("Teal", "pw-teal")
        b.set_password("Sanderling", "pw-sanderling-2")
        synced(b)
        wait("A has Teal", lambda: (a.cli("sync"), "Teal" in a.titles())[1])
        a.add("Umber", "pw-umber")
        a.cli("passwd", passwords=[PASSWORD, SECOND])
        synced(a)
        b.stop()
        shutil.rmtree(b.dir / "data")
        shutil.copytree(base / "b-old", b.dir / "data")

        b.start()
        b.unlock()  # the copy still knows only the old password
        assert b.titles() == ["Alderney", "Sanderling"] or "Teal" in b.titles()
        # It edits at once, from where it was.
        b.add("Vanga", "pw-vanga")
        want = ["Alderney", "Sanderling", "Teal", "Umber", "Vanga"]
        wait("the copy caught up", lambda: (b.cli("sync"), b.titles() == want)[1])
        wait("A has its edit", lambda: (a.cli("sync"), a.titles() == want)[1])
        same(a, b)
        assert b.reveal("Sanderling") == "pw-sanderling-2"
        assert not b.rivals("Sanderling"), "an older value came back as a rival"
        assert len(a.reply("devices")) == len(b.reply("devices")) == 2
        b.cli("lock")
        b.unlock(SECOND)
        synced(a)
        synced(b)
        check = Computer(base, "check", cloud).start()
        check.sign_in()
        check.cli("restore-vault", "--recovery-file", str(recovery), "--device", "Checker",
                  passwords=[SECOND])
        assert check.titles() == want
        check.stop()
        a.stop()
        b.stop()


SCENARIOS = {f.__name__: f for f in (apart, killed, wiped, expired, removed, mutual, old_copy)}


def one(name):
    WORK.mkdir(parents=True, exist_ok=True)
    base = Path(tempfile.mkdtemp(prefix=f"{name}-", dir=WORK))
    began = time.monotonic()
    ok = False
    try:
        SCENARIOS[name](base)
        # Nobody joins in `killed`.
        two.audit(base, ("(sync)",) if name == "killed" else ("(sync)", "(join)"))
        ok = True
        print(f"ok {name} ({time.monotonic() - began:.0f} s)")
    finally:
        if ok:
            shutil.rmtree(base)
        else:
            print("kept", base)


def main():
    names = sys.argv[1:] or list(SCENARIOS)
    if len(names) == 1:
        return one(names[0])
    WORK.mkdir(parents=True, exist_ok=True)
    runs = {}
    for name in names:
        log = open(WORK / f"{name}.out", "w")
        runs[name] = subprocess.Popen([sys.executable, "-u", __file__, name], stdout=log,
                                      stderr=log, preexec_fn=two.die_with_parent)
    failed = [name for name, run in runs.items() if run.wait()]
    for name in names:
        print(f"== {name}\n{(WORK / f'{name}.out').read_text()}", end="")
    sys.exit(f"FAILED: {', '.join(failed)}" if failed else 0)


if __name__ == "__main__":
    main()
