#!/usr/bin/env python3
"""`SIGKILL` the daemon during writes and creation; nothing acknowledged is lost.

    cargo build --release -p voultd && cargo build -p voultd
    scripts/test-daemon/kill.py [BINARIES] [--runs 1000] [--workers 4] [--seed 1]

BINARIES holds `voultd` (default target/release). Every vault uses the daemon's
real Argon2id settings: the daemon has no way to create weaker ones.

A *generation* is one vault: its creation is killed, then it is edited and killed
repeatedly. Generation g behaves the same for a given seed (the operations and
kill delays; where exactly a signal lands is up to the kernel). Replay one with
`--only g`.

One request is outstanding at a time, so after a kill the vault must equal the
acknowledged state, or that state plus the whole unanswered request. The one
exception is an import, which is stored 200 items at a time: any whole number of
batches, in order, is accepted.

A password change commits within microseconds of replying, so random kills never
land between the two. A second series aims there with the debug build, which can
be told to wait after the commit (`--password-runs`, `--debug-binaries`): half
its kills land in that wait and half before it, and after each exactly one of the
two passwords opens the vault, the recovery file still resets it and nothing is
missing.
"""

import argparse
import copy
import queue
import random
import shutil
import sqlite3
import sys
import tempfile
import threading
import time
from collections import Counter
from pathlib import Path

from daemon import (ROOT, WORK, Client, Gone, Refused, environment, isolate, start, stop,
                    text)

BATCH = 200  # the daemon's import batch (engine/transfer.rs)
PER_GENERATION = 10
PAUSED = "paused after committing a password change"


class Failure(Exception):
    pass


def require(condition, message):
    if not condition:
        raise Failure(message)


def integrity(data):
    """`PRAGMA integrity_check` on a copy, so the daemon's own recovery still runs."""
    with tempfile.TemporaryDirectory(dir=WORK) as copy_dir:
        for name in ("vault.db", "vault.db-wal", "vault.db-shm"):
            if (data / name).exists():
                shutil.copy(data / name, copy_dir)
        db = sqlite3.connect(f"{copy_dir}/vault.db")
        rows = db.execute("PRAGMA integrity_check").fetchall()
        db.close()
    require(rows == [("ok",)], f"integrity_check: {rows[:5]}")


class Vault:
    """What has been acknowledged."""

    def __init__(self):
        self.items = {}
        self.folders = {}

    def view(self):
        """As `List` and `Reveal` show it: a trashed folder leaves its items bare."""
        items = {
            i: {**v, "folder": v["folder"] if v["folder"] in self.folders else None}
            for i, v in self.items.items()
        }
        return items, dict(self.folders)


def observe(client):
    listed = client.ask("list")
    folders = {f["id"]: f["name"] for f in listed["folders"]}
    items = {}
    for trashed, rows in ((False, listed["items"]), (True, listed["trash"])):
        for row in rows:
            secret = {
                f: client.ask("reveal", item=row["id"], field=f, version=0)
                for f in ("password", "notes")
            }
            items[row["id"]] = {
                "title": row["title"], "username": row["username"], "urls": row["urls"],
                "folder": row["folder"], "trashed": trashed, **secret,
            }
    return items, folders


def blank():
    return {"title": "", "username": "", "urls": [], "password": "", "notes": "",
            "folder": None, "trashed": False}


class Pending:
    """An unanswered change: the states it may have left behind."""

    def __init__(self, kind, candidates):
        self.kind = kind
        self.candidates = candidates  # observed (items, folders) -> [Vault, ...]


class Generation:
    def __init__(self, binaries, seed, number, stats):
        self.binaries, self.number, self.stats = binaries, number, stats
        self.random = random.Random(f"{seed}/{number}")
        self.base = WORK / "kill" / f"g{number}"
        shutil.rmtree(self.base, ignore_errors=True)
        self.env = environment(self.base)
        self.data = self.base / "data"
        self.log = self.base / "voultd.log"
        self.vault = Vault()
        self.password = f"first master password {number}"
        self.pending = None
        self.serial = 0
        self.process = None
        self.timer = None

    def unique(self, prefix):
        self.serial += 1
        return f"{prefix}-{self.number}-{self.serial}"

    def launch(self):
        self.process = start(self.binaries, self.env, self.log)
        return Client(self.env, process=self.process)

    def arm(self, delay):
        self.timer = threading.Timer(delay, self.process.kill)
        self.timer.start()

    def dead(self):
        """Waits for our kill, and checks that nothing else ended the daemon."""
        self.timer.join()
        code = self.process.wait()
        require(code == -9, f"voultd ended by itself with {code}")
        self.stats["kills"] += 1

    # -- creation -----------------------------------------------------------

    def create(self, client):
        made = client.ask("prepare_vault", name="Killed", device_name="Box",
                          password=self.password)
        client.ask("commit_setup")
        return made["file"]

    def killed_creation(self):
        """Kills around `CommitSetup` (and sometimes during the derivation)."""
        client = self.launch()
        acknowledged, recovery = False, None
        early = self.random.random() < 0.25
        try:
            if early:
                self.arm(self.random.uniform(0, 0.4))
            made = client.ask("prepare_vault", name="Killed", device_name="Box",
                              password=self.password)
            recovery = made["file"]
            if not early:
                # A commit takes a few milliseconds.
                self.arm(self.random.choice((0.0, 1.0)) * self.random.uniform(0, 0.03))
            client.ask("commit_setup")
            acknowledged = True
        except Gone:
            pass
        self.dead()
        client.close()
        if (self.data / "vault.db").exists():
            integrity(self.data)

        client = self.launch()
        state = client.ask("status")["state"]
        if state == "none":
            require(not acknowledged, "creation was acknowledged but there is no vault")
            left = sorted(p.name for p in self.data.iterdir())
            require(not left, f"no vault, but files remain: {left}")
            self.stats["creation: no vault"] += 1
            recovery = self.create(client)
            self.new_vault(client)
        else:
            require(state == "locked", f"state after a killed creation: {state}")
            require(recovery is not None, "a vault exists whose recovery file was never sent")
            self.stats["creation: whole vault"] += 1
            # Whole means both ways in work.
            client.ask("unlock", password=self.password)
            self.new_vault(client)
            require(len(client.ask("devices")) == 1, "a new vault has no single computer")
            client.ask("lock")
            client.ask("reset_password", file=recovery, new=self.password)
        stop(self.process)
        client.close()

    def new_vault(self, client):
        items, folders = observe(client)
        require(not items and list(folders.values()) == ["Personal"],
                f"a new vault holds {len(items)} items and folders {list(folders.values())}")
        self.vault.folders = folders

    # -- writing ------------------------------------------------------------

    def change(self, client):
        """One change. Returns once it is acknowledged and in `self.vault`."""
        rng, vault = self.random, self.vault
        live = [i for i, v in vault.items.items() if not v["trashed"]]
        trashed = [i for i, v in vault.items.items() if v["trashed"]]
        kinds = {"add": 34, "edit": 24, "trash": 8, "restore": 5, "purge": 3, "folder": 5,
                 "move": 12, "trash_folder": 1, "password": 2, "import": 2}
        need = {"edit": live, "trash": live, "move": live, "restore": trashed,
                "purge": trashed, "trash_folder": vault.folders}
        names = [k for k in kinds if need.get(k, True)]
        kind = rng.choices(names, [kinds[k] for k in names])[0]

        def send(do, apply, **body):
            """`apply(vault, reply)` records the change; the reply is None if unknown."""
            def one(observed):
                after = copy.deepcopy(vault)
                return [after] if apply(after, None, observed) is not False else []

            self.pending = Pending(kind, one)
            reply = client.ask(do, **body)
            apply(vault, reply, None)
            self.pending = None
            self.stats["acknowledged"] += 1
            return reply

        def fields(values):
            out = {}
            for key, value in values.items():
                if key == "urls":
                    out[key] = {"urls": value}
                elif key == "folder":
                    out[key] = {"folder": value}
                else:
                    out[key] = text(value)
            return out

        def new_values():
            name = self.unique("item")
            values = {"title": name, "username": f"{name}@example.com",
                      "password": f"pw {self.unique('secret')}",
                      "urls": [f"https://{name}.example.com"]}
            if rng.random() < 0.3:
                values["notes"] = "note " * rng.randint(1, 400) + name
            if vault.folders and rng.random() < 0.3:
                values["folder"] = rng.choice(list(vault.folders))
            return values

        if kind == "add":
            values = new_values()

            def apply(v, reply, observed):
                if reply is None:
                    found = [i for i, o in observed[0].items() if o["title"] == values["title"]]
                    if not found:
                        return False
                    reply = found[0]
                v.items[reply] = {**blank(), **values}

            send("save", apply, item=None, fields=fields(values))
        elif kind == "edit":
            item = rng.choice(live)
            fresh = new_values()
            values = {k: fresh[k] for k in rng.sample(list(fresh), rng.randint(1, len(fresh)))}
            send("save", lambda v, *_: v.items[item].update(values),
                 item=item, fields=fields(values))
        elif kind in ("trash", "restore", "purge"):
            pool = live if kind == "trash" else trashed
            chosen = rng.sample(pool, rng.randint(1, min(5, len(pool))))

            def apply(v, *_):
                for item in chosen:
                    if kind == "purge":
                        del v.items[item]
                    else:
                        v.items[item]["trashed"] = kind == "trash"

            send(kind, apply, items=chosen)
        elif kind == "folder":
            folder = rng.choice(list(vault.folders)) if vault.folders and rng.random() < 0.4 else None
            name = self.unique("folder")

            def apply(v, reply, observed):
                key = folder or reply
                if key is None:
                    found = [i for i, n in observed[1].items() if n == name]
                    if not found:
                        return False
                    key = found[0]
                v.folders[key] = name

            send("save_folder", apply, folder=folder, name=name)
        elif kind == "move":
            chosen = rng.sample(live, rng.randint(1, min(20, len(live))))
            folder = rng.choice([None, *vault.folders])

            def apply(v, *_):
                for item in chosen:
                    v.items[item]["folder"] = folder

            send("move_items", apply, items=chosen, folder=folder)
        elif kind == "trash_folder":
            folder = rng.choice(list(vault.folders))

            def apply(v, *_):
                for item in v.items.values():
                    if item["folder"] == folder:
                        item["trashed"] = True
                del v.folders[folder]

            send("trash_folder", apply, folder=folder)
        elif kind == "password":
            new = f"changed master {self.unique('password')}"
            self.pending = Pending("password", lambda _: [copy.deepcopy(vault)])
            self.pending.new = new
            client.ask("change_password", current=self.password, new=new)
            self.password, self.pending = new, None
            self.stats["acknowledged"] += 1
            self.stats["acknowledged password changes"] += 1
        else:
            self.import_batch(client)

    def import_batch(self, client):
        rows = []
        for _ in range(self.random.choice((5, 40, 250, 450))):
            name = self.unique("imported")
            rows.append({**blank(), "title": name, "username": f"{name}@example.com",
                         "urls": [f"https://{name}.example.com"],
                         "password": f"ipw {name}", "notes": f"inote {name}"})
        path = self.base / "import.csv"
        path.write_text("name,url,username,password,note\n" + "".join(
            f"{r['title']},{r['urls'][0]},{r['username']},{r['password']},{r['notes']}\n"
            for r in rows))

        acknowledged = False

        def candidates(observed):
            ids = {o["title"]: i for i, o in observed[0].items()}
            present = 0
            while present < len(rows) and rows[present]["title"] in ids:
                present += 1
            # Part of a transaction, or less than what was acknowledged.
            if present != len(rows) and (acknowledged or present % BATCH):
                return []
            after = copy.deepcopy(self.vault)
            after.items.update({ids[r["title"]]: r for r in rows[:present]})
            if not acknowledged and 0 < present < len(rows):
                self.stats["import cut between two batches"] += 1
            return [after]

        client.ask("preview_import", path=str(path))
        self.pending = Pending("import", candidates)
        client.ask("commit_import", include_duplicates=False)
        acknowledged = True
        self.stats["acknowledged"] += 1
        self.stats["acknowledged imports"] += 1
        # The reply has no ids; read them back. A kill here leaves `pending` set.
        ids = {r["title"]: r["id"] for r in client.ask("list")["items"]}
        require(all(r["title"] in ids for r in rows), "an acknowledged import is incomplete")
        self.vault.items.update({ids[r["title"]]: r for r in rows})
        self.pending = None

    def verify(self, client):
        """Unlocks the restarted daemon and compares it with the record."""
        pending = self.pending
        try:
            client.ask("unlock", password=self.password)
            used = self.password
        except Refused as error:
            require(error.code == "wrong_password" and pending and pending.kind == "password",
                    f"unlock refused: {error}")
            client.ask("unlock", password=pending.new)
            used = pending.new
        observed = observe(client)
        if observed != self.vault.view():
            matching = [v for v in (pending.candidates(observed) if pending else [])
                        if v.view() == observed]
            require(matching, self.difference(observed))
            self.vault = matching[0]
            self.stats[f"unanswered {pending.kind}: applied"] += 1
        elif pending:
            applied = pending.kind == "password" and used != self.password
            self.stats[f"unanswered {pending.kind}: {'applied' if applied else 'absent'}"] += 1
        self.password, self.pending = used, None

    def difference(self, observed):
        items, folders = self.vault.view()
        lost = [i for i in items if i not in observed[0]]
        extra = [i for i in observed[0] if i not in items]
        changed = [(i, items[i], observed[0][i]) for i in items
                   if i in observed[0] and items[i] != observed[0][i]]
        return (f"vault differs (unanswered: {self.pending and self.pending.kind}): "
                f"{len(lost)} missing {lost[:3]}, {len(extra)} unexpected {extra[:3]}, "
                f"{len(changed)} changed {changed[:2]}, folders equal: {folders == observed[1]}")

    def killed_writing(self):
        client = self.launch()
        self.verify(client)
        rng = self.random
        # Mostly short, sometimes long enough for a password change to finish.
        self.arm(rng.uniform(0, 0.25) if rng.random() < 0.85 else rng.uniform(0.25, 2.0))
        try:
            while True:
                self.change(client)
        except Gone:
            pass
        self.dead()
        client.close()
        integrity(self.data)

    def run(self, kills):
        try:
            self.killed_creation()
            for _ in range(kills - 1):
                self.killed_writing()
            if kills > 1:
                client = self.launch()
                self.verify(client)
                stop(self.process)
                integrity(self.data)
        finally:
            if self.timer:
                self.timer.cancel()
            if self.process and self.process.poll() is None:
                self.process.kill()
                self.process.wait()
        errors = [line for line in self.log.read_text().splitlines() if " ERROR " in line]
        require(not errors, f"the daemon logged errors: {errors[:3]}")
        self.stats["items at the end of vaults"] += len(self.vault.items)


class PasswordKills(Generation):
    """One vault on the debug build, killed during password changes only."""

    def launch(self):
        self.env["VOULT_PAUSE_AFTER_PASSWORD_COMMIT_MS"] = "600000"
        return super().launch()

    def pauses(self):
        return self.log.read_text().count(PAUSED)

    def opens(self, client, password):
        try:
            client.ask("unlock", password=password)
        except Refused as error:
            require(error.code == "wrong_password", f"unlock refused: {error}")
            return False
        client.ask("lock")
        return True

    def killed_change(self, recovery, aim_after_commit):
        client = self.launch()
        client.ask("unlock", password=self.password)
        self.change_item(client)
        old, new = self.password, f"changed {self.unique('password')}"
        before = self.pauses()
        outcome = []

        def change():
            try:
                client.ask("change_password", current=old, new=new)
                outcome.append("answered")
            except Gone:
                outcome.append("gone")

        began = time.monotonic()
        thread = threading.Thread(target=change)
        thread.start()
        if aim_after_commit:
            while self.pauses() == before:
                require(self.process.poll() is None, "voultd ended by itself")
                require(time.monotonic() - began < 120, "the change never committed")
                time.sleep(0.01)
            self.change_time = time.monotonic() - began
        else:
            time.sleep(self.random.uniform(0, self.change_time))
        self.process.kill()
        thread.join()
        require(self.process.wait() == -9, "voultd ended by itself")
        require(outcome == ["gone"], f"the change was {outcome}")
        client.close()
        self.stats["kills"] += 1
        committed = self.pauses() > before
        integrity(self.data)

        client = self.launch()
        opens = [self.opens(client, p) for p in (old, new)]
        require(sum(opens) == 1, f"old password opens: {opens[0]}, new: {opens[1]}")
        self.password = new if opens[1] else old
        require(opens[1] or not committed, "a committed password change was lost")
        where = ("between commit and reply" if committed else
                 "before the commit" if opens[0] else "during the commit")
        self.stats[f"password change killed {where}: {'new' if opens[1] else 'old'} opens"] += 1
        client.ask("unlock", password=self.password)
        require(observe(client) == self.vault.view(), "the vault changed with the password")
        # The recovery slot moved to the new root in the same transaction.
        client.ask("lock")
        self.password = f"reset {self.unique('password')}"
        client.ask("reset_password", file=recovery, new=self.password)
        require(observe(client) == self.vault.view(), "the vault changed with the reset")
        stop(self.process)
        client.close()

    def change_item(self, client):
        name = self.unique("item")
        item = client.ask("save", item=None, fields={"title": text(name),
                                                     "password": text(f"pw {name}")})
        self.vault.items[item] = {**blank(), "title": name, "password": f"pw {name}"}

    def run(self, kills):
        self.change_time = 0.0
        try:
            client = self.launch()
            recovery = self.create(client)
            self.new_vault(client)
            stop(self.process)
            client.close()
            for n in range(kills):
                # The first one aims after the commit and times the change.
                self.killed_change(recovery, n % 2 == 0)
        finally:
            if self.process and self.process.poll() is None:
                self.process.kill()
                self.process.wait()
        errors = [line for line in self.log.read_text().splitlines() if " ERROR " in line]
        require(not errors, f"the daemon logged errors: {errors[:3]}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binaries", nargs="?", default=ROOT / "target/release")
    parser.add_argument("--runs", type=int, default=1000)
    parser.add_argument("--workers", type=int, default=4, choices=range(1, 5))
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--only", type=int, help="replay one generation")
    parser.add_argument("--debug-binaries", default=ROOT / "target/debug")
    parser.add_argument("--password-runs", type=int, default=40)
    args = parser.parse_args()
    isolate()
    (WORK / "kill").mkdir(parents=True, exist_ok=True)

    jobs = queue.Queue()
    for number, first in enumerate(range(0, args.runs, PER_GENERATION)):
        if args.only in (None, number):
            jobs.put((number, min(PER_GENERATION, args.runs - first)))
    total, failures = Counter(), []

    def worker():
        while len(failures) < 3:
            try:
                number, kills = jobs.get_nowait()
            except queue.Empty:
                return
            stats = Counter()
            generation = Generation(args.binaries, args.seed, number, stats)
            try:
                generation.run(kills)
                shutil.rmtree(generation.base)
            except Exception as error:  # noqa: BLE001 - reported below
                failures.append(f"generation {number} (kept in {generation.base}): "
                                f"{type(error).__name__}: {error}")
            total.update(stats)
            if number % 10 == 0:
                print(f"  generation {number} done, {total['kills']} kills so far", flush=True)

    started = time.monotonic()
    threads = [threading.Thread(target=worker) for _ in range(args.workers)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    aimed = 0
    if args.password_runs and args.only is None:
        stats = Counter()
        generation = PasswordKills(args.debug_binaries, args.seed, "password", stats)
        try:
            generation.run(args.password_runs)
            aimed = stats["password change killed between commit and reply: new opens"]
            require(aimed >= args.password_runs // 2, f"only {aimed} landed after the commit")
            shutil.rmtree(generation.base)
        except Exception as error:  # noqa: BLE001 - reported below
            failures.append(f"password kills (kept in {generation.base}): "
                            f"{type(error).__name__}: {error}")
        total.update(stats)
    for key, value in sorted(total.items()):
        print(f"{value:8}  {key}")
    for failure in failures:
        print("FAIL", failure)
    expected = args.runs + args.password_runs if args.only is None else total["kills"]
    ok = not failures and total["kills"] == expected
    print(f"{'PASS' if ok else 'FAIL'}: {total['kills']} kills, seed {args.seed}, "
          f"{args.workers} daemons, {time.monotonic() - started:.0f} s")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
