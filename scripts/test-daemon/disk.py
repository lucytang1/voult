#!/usr/bin/env python3
"""The data directory, runtime directory and debug log hold nothing readable.

    cargo build --release -p voultd
    cargo build --release -p voult-store --example m2_tool
    scripts/test-daemon/disk.py [BINARIES] [--tool PATH]

Runs the same use as `memory.py` against a private daemon on the host, and searches
every file after each stage (with the write-ahead log live), after a `SIGKILL`
and after quitting, for every password, title, username, note, address, name,
recovery secret and raw key, in UTF-8 and UTF-16, whole and in halves. The
export files and the recovery file are the user's to place and lie elsewhere.

Controls: the same search finds every pattern in a planted file, the things that
are stored plain by design (vault id, browser name) in the database, and a known
line in the log.
"""

import argparse
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

import scenario
from daemon import ROOT, WORK, Client, Gone, Refused, environment, isolate, start, stop

BROWSER_NAME = "CanaryBrowser-Vx7q"
ADDRESSES = {"address 1": "https://bank.example.com", "address 2": "https://shop.example.com",
             "address 3": "https://imp.example.com"}


class Host:
    """The `world` of `scenario.run`, on this computer."""

    browser_name = BROWSER_NAME

    def __init__(self, args, found):
        self.args, self.found, self.keys = args, found, {}
        self.base = WORK / "disk"
        shutil.rmtree(self.base, ignore_errors=True)
        self.env = environment(self.base, level="debug")
        self.files = self.base / "files"
        self.files.mkdir()
        self.log = self.base / "voultd.log"
        self.hits = []  # (stage, secret name, form, file)
        self.stages = []
        self.old_slots = []
        self.launch()

    def launch(self):
        self.process = start(self.args.binaries, self.env, self.log)
        self.clients = {role: Client(self.env, role, process=self.process)
                        for role in ("app", "browser")}

    def ask(self, role, do, **body):
        return self.clients[role].ask(do, **body)

    def refused(self, role, code, do, **body):
        try:
            self.ask(role, do, **body)
        except Refused as error:
            assert error.code == code, f"{do}: {error}"
        else:
            raise AssertionError(f"{do} was not refused")

    def file(self, name, data):
        (self.files / name).write_bytes(data)
        return str(self.files / name)

    def path(self, name):
        return str(self.files / name)

    def checkpoint(self, label, hold=None, keys=None):
        if keys:
            self.learn(keys)
        if hold:  # in this run the held request is simply made
            if hold[0] == "change_password":
                self.old_slots = self.slots()
            self.ask("app", hold[0], **hold[1])
        self.search(label)

    def learn(self, password):
        with tempfile.TemporaryDirectory(dir=WORK) as copy:
            for path in (self.base / "data").iterdir():
                shutil.copy(path, copy)
            out = subprocess.run([str(self.args.tool), "keys", copy, password],
                                 check=True, capture_output=True, text=True).stdout
        scenario.add_keys(self.keys, scenario.stored_keys(out, password))

    def slots(self):
        """The sealed password slot and device keys as they are now."""
        db = sqlite3.connect(f"file:{self.base}/data/vault.db?mode=ro", uri=True)
        rows = db.execute("SELECT key, value FROM local "
                          "WHERE key IN ('password_slot', 'device_keys')").fetchall()
        db.close()
        assert len(rows) == 2
        return rows

    def contents(self):
        """{name: bytes} of everything the daemon left in its directories."""
        out = {"log": self.log.read_bytes()}
        for top in ("data", "run", "home"):
            for path in sorted((self.base / top).rglob("*")):
                if stat.S_ISREG(path.lstat().st_mode):
                    out[str(path.relative_to(self.base))] = path.read_bytes()
        return out

    def patterns(self):
        values = [*self.found.items(), *self.keys.items(), *ADDRESSES.items()]
        return list(scenario.patterns(values))

    def search(self, stage):
        files = self.contents()
        for name, form, piece in self.patterns():
            self.hits += [(stage, name, form, file) for file, data in files.items() if piece in data]
        self.stages.append(stage)
        sizes = ", ".join(f"{name} {len(data)}" for name, data in files.items())
        print(f"[{stage}] searched {sizes} bytes", flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binaries", nargs="?", default=ROOT / "target/release")
    parser.add_argument("--tool", default=ROOT / "target/release/examples/m2_tool")
    args = parser.parse_args()
    isolate()
    WORK.mkdir(parents=True, exist_ok=True)
    found = scenario.Secrets()
    world = Host(args, found)
    try:
        scenario.run(world, found)
        found["master password 3"] = "Mstr3-wK8mDq27ZtRn-Cormorant"
        items = world.ask("app", "list")["items"]
        ids = [row["id"] for row in items]
        world.ask("app", "trash", items=ids)
        world.ask("app", "purge", items=ids)
        world.search("every item deleted")
        world.old_slots += world.slots()
        world.ask("app", "change_password", current=scenario.MASTER_2,
                  new=found["master password 3"])
        world.learn(found["master password 3"])
        world.search("password changed again")
        replaced = [(key, value) for key, value in world.old_slots
                    if any(value in data for data in world.contents().values())]
        vault_id = bytes.fromhex(world.ask("app", "status")["vault_id"])

        world.process.kill()
        world.process.wait()
        world.search("after SIGKILL")
        world.launch()
        world.ask("app", "unlock", password=found["master password 3"])
        world.ask("app", "quit")
        world.process.wait(30)
        world.search("after quitting")
    finally:
        stop(world.process)

    files = world.contents()
    database = b"".join(data for name, data in files.items() if name.startswith("data/"))
    patterns = world.patterns()
    planted = world.base / "planted"
    planted.write_bytes(b"\n".join(piece for _, _, piece in patterns))
    blob = planted.read_bytes()
    export = (world.files / "out.voult").read_bytes()
    controls = {
        "every pattern found in a planted file": all(piece in blob for _, _, piece in patterns),
        "vault id (plain by design) found in the database": vault_id in database,
        "browser name (plain by design) found in the database": BROWSER_NAME.encode() in database,
        "debug lines in the log": b" DEBUG " in files["log"],
        "the CSV export (plain by design) holds the item password":
            found["edited password"].encode() in (world.files / "out.csv").read_bytes(),
    }
    in_export = sorted({name for name, _, piece in patterns if piece in export})

    print(f"\nsecrets searched: {len({p[0] for p in patterns})} ({len(patterns)} patterns), "
          f"{len(world.stages)} stages")
    for control, held in controls.items():
        print(f"control: {control}: {'yes' if held else 'NO'}")
    for stage, name, form, file in world.hits:
        print(f"FOUND at [{stage}]: {name} ({form}) in {file}")
    print(f"replaced password slots or device keys still on disk: {[k for k, _ in replaced] or 'none'}")
    print(f"secrets readable in the .voult export: {in_export or 'none'}")
    ok = not world.hits and not replaced and not in_export and all(controls.values())
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Gone as error:
        sys.exit(f"the daemon went away: {error}")
