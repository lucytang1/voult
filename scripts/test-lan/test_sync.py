#!/usr/bin/env python3
"""Two guests syncing over `voult-sync`, with and without another default route.

    cargo build -p voult-sync --example peer
    scripts/test-lan/test_sync.py [path/to/peer]
"""

import subprocess
import sys
import time
from pathlib import Path

from lan import Lan

ROOT = Path(__file__).resolve().parents[2]
WORK = Path("/tmp/claude-1000/voult/test-lan/sync")
MDNS = ("udp", "224.0.0.251", 5353)


def state(vm):
    """The last state line of the guest's peer, as a dict."""
    line = vm.run("grep '^state ' /tmp/peer.log | tail -n1")[1].split()
    return dict(part.split("=") for part in line[1:])


def wait(what, done, timeout):
    started = time.monotonic()
    while not done():
        if time.monotonic() - started > timeout:
            raise AssertionError(f"{what}: not within {timeout} s")
        time.sleep(0.05)
    return time.monotonic() - started


def command(vm, word):
    vm.run(f"echo {word} >>/tmp/ctl", check=True)


def in_step(lan, frames):
    a, b = state(lan.a), state(lan.b)
    return bool(a and b) and a == b and a["nearby"] == "1" and int(a["frames"]) == frames


def inet(sent):
    return {key: n for key, n in sent.items() if key[0] in ("udp", "tcp")}


def scenario(name, peer, log, internet):
    print(f"--- {name}")
    with Lan(WORK / name, internet=internet) as lan:
        for n, vm in enumerate(lan.vms):
            vm.put_program(peer, "/bin/peer")
            vm.put({"/tmp/vault": log.read_bytes()})
            if not internet:  # the harness routes through a ghost gateway
                vm.run("ip route del default; ip -6 route del default", check=True)
                left = vm.run("ip route | grep default; ip -6 route | grep default")[1]
                assert not left.strip(), left
        time.sleep(2)  # let the kernel's own chatter happen before the baseline
        wan_before = [vm.sent("wan") for vm in lan.vms] if internet else []
        for n, vm in enumerate(lan.vms):
            vm.spawn(f"peer run {n} /tmp/vault /tmp/ctl", "/tmp/peer.log")
        wait("both started", lambda: state(lan.a) and state(lan.b), 30)
        start = int(state(lan.a)["frames"])
        took = wait("first contact", lambda: in_step(lan, start), 30)
        print(f"connected {took:.2f} s after both started")

        frames, times = start, []
        for i in range(10):
            frames += 1
            began = time.monotonic()
            command(lan.vms[i % 2], "edit")
            wait(f"edit {i}", lambda: in_step(lan, frames), 10)
            times.append(time.monotonic() - began)
        print(f"10 edits arrived, slowest {max(times):.2f} s (includes the harness)")
        assert max(times) < 2

        command(lan.a, "off")
        wait("switched off", lambda: state(lan.a)["nearby"] == "0", 10)
        wait("the other notices", lambda: state(lan.b)["nearby"] == "0", 15)
        time.sleep(1)
        before = inet(lan.a.sent())
        time.sleep(12)  # the other one keeps asking meanwhile
        assert inet(lan.a.sent()) == before, f"sent while off: {inet(lan.a.sent())} {before}"
        print("switched off: no UDP or TCP packet in 12 s, no announcement")
        frames += 1
        command(lan.a, "edit")
        command(lan.a, "on")
        took = wait("switched on", lambda: in_step(lan, frames), 90)
        print(f"switched on again: in step after {took:.2f} s")

        for n, vm in enumerate(lan.vms):
            to = {(proto, dst) for proto, dst, _ in inet(vm.sent())}
            strays = {t for t in to if t[1] not in (f"10.77.0.{2 - n}", MDNS[1])}
            assert not strays, f"{vm.name} sent to {strays} on the link"
            assert vm.sent()[MDNS] > 0
            if internet:
                # The other card is a local network too, so it is announced on.
                # Link-local multicast is all that may appear there.
                new = vm.sent("wan") - wan_before[n]
                print(f"{vm.name}: on the other card since starting: {dict(new) or 'nothing'}")
                assert set(inet(new)) <= {MDNS}, f"{vm.name} sent off the link: {inet(new)}"
                assert not [k for k in new if k[0] not in ("udp", "igmp", "icmpv6", "arp")], new
            else:
                print(f"{vm.name}: UDP/TCP destinations: {sorted(to)}")


def main():
    peer = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "target/debug/examples/peer"
    WORK.mkdir(parents=True, exist_ok=True)
    stripped, log = WORK / "peer", WORK / "vault"
    # The debug binary does not fit the guest's transfer disk with its symbols.
    subprocess.run(["strip", "-o", str(stripped), str(peer)], check=True)
    subprocess.run([str(stripped), "init", str(log)], check=True)
    scenario("no-default-route", stripped, log, internet=False)
    scenario("default-elsewhere", stripped, log, internet=True)
    print("ok")


if __name__ == "__main__":
    main()
