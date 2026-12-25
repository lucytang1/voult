#!/usr/bin/env python3
"""Opening a vault of 20,000 frames through the socket, against plan 6.4: under
500 ms without Argon2id. Release builds only.

    cargo build --release -p voultd
    cargo build --release -p voult-store --example m2_tool
    scripts/test-daemon/budget.py [BINARIES] [--tool PATH] [--frames 20000]

Each of the 5 rounds starts a fresh daemon and times three things: the start,
until it answers (it reads and verifies the log then); a wrong password, which is
Argon2id and nothing else of weight; and the right password followed by `list`.
The budget is applied to start + unlock-to-list - Argon2id.
"""

import argparse
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path

from daemon import ROOT, WORK, Client, Refused, environment, isolate, start, stop

BUDGET_MS = 500
PASSWORD = "budget test password"
ROUNDS = 5


def ms(since):
    return (time.perf_counter() - since) * 1000


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binaries", nargs="?", default=ROOT / "target/release")
    parser.add_argument("--tool", default=ROOT / "target/release/examples/m2_tool")
    parser.add_argument("--frames", type=int, default=20_000)
    args = parser.parse_args()
    isolate()
    base = WORK / "budget"
    shutil.rmtree(base, ignore_errors=True)
    env = environment(base)
    subprocess.run([str(args.tool), "seed", str(base / "data"), PASSWORD, str(args.frames)],
                   check=True, stdout=subprocess.DEVNULL)
    size = (base / "data/vault.db").stat().st_size / 2**20
    print(f"{args.frames} frames, vault.db {size:.1f} MiB")

    rows = []
    for round_ in range(1, ROUNDS + 1):
        began = time.perf_counter()
        process = start(args.binaries, env, base / "voultd.log")
        try:
            client = Client(env, process=process)
            assert client.ask("status")["state"] == "locked"
            ready = ms(began)
            began = time.perf_counter()
            try:
                client.ask("unlock", password="not the password")
            except Refused as error:
                assert error.code == "wrong_password", error
            argon = ms(began)
            began = time.perf_counter()
            client.ask("unlock", password=PASSWORD)
            unlocked = ms(began)
            listed = client.ask("list")
            opened = ms(began)
            count = len(listed["items"]) + len(listed["trash"])
            assert count == 2000, f"{count} items"
        finally:
            stop(process)
        rows.append((ready, argon, unlocked, opened))
        print(f"round {round_}: start {ready:.0f} ms, Argon2id {argon:.0f} ms, "
              f"unlock {unlocked:.0f} ms, unlock-to-list {opened:.0f} ms")

    ready, argon, _, opened = (statistics.median(column) for column in zip(*rows))
    without = statistics.median(row[3] - row[1] for row in rows)
    print(f"\nmedian of {ROUNDS}:")
    print(f"  unlock to list, including Argon2id   {opened:6.0f} ms")
    print(f"  unlock to list, excluding Argon2id   {without:6.0f} ms")
    print(f"  daemon start (read and verify log)   {ready:6.0f} ms")
    print(f"  start + unlock to list, excluding    {ready + without:6.0f} ms  (budget {BUDGET_MS})")
    print(f"  Argon2id at the default settings     {argon:6.0f} ms")
    ok = ready + without < BUDGET_MS
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
