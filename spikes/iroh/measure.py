#!/usr/bin/env python3
"""Runs the M0 measurements in two guests. Build first:
cargo build -j6 -p spike-iroh --release
Usage: measure.py [scenario]...   (default: all)"""

import re
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/test-lan"))
from lan import Lan  # noqa: E402

WORK = Path("/tmp/claude-1000/voult/m0-iroh")
BINARY = ROOT / "target/release/spike-iroh"
KEY_A, KEY_B = "11" * 32, "22" * 32


def setup(name, internet=False, multicast_route=False):
    lan = Lan(WORK / name, internet=internet)
    for vm in lan.vms:
        vm.put_program(BINARY, "/bin/spike-iroh")
        if multicast_route:
            vm.run("ip route add 224.0.0.0/4 dev eth0", check=True)
    ids = [lan.a.run(f"spike-iroh id {k}", check=True)[1].strip() for k in (KEY_A, KEY_B)]
    return lan, ids


def listen(lan, extra=""):
    pid = lan.a.spawn(f"spike-iroh listen {KEY_A} {extra}", "/tmp/listen.log")
    wait_log(lan.a, "/tmp/listen.log", "listening")
    return pid


def wait_log(vm, path, pattern, timeout=60):
    deadline = time.monotonic() + timeout
    while True:
        text = vm.run(f"cat {path}")[1]
        if match := re.search(pattern, text):
            return match
        if time.monotonic() > deadline:
            raise TimeoutError(f"no {pattern!r} in {path}:\n{text}")
        time.sleep(0.05)


def dial(lan, target, extra=""):
    return lan.b.run(f"spike-iroh dial {target} {KEY_B} {extra}", timeout=90)


def ms(out, label):
    match = re.search(rf"^{label} (\d+) ms", out, re.M)
    return int(match[1]) if match else None


def ten_runs(lan, target, extra=""):
    connected = []
    for i in range(10):
        code, out = dial(lan, target, extra)
        values = [ms(out, k) for k in ("start", "discovered", "connected", "echoed")]
        print(f"  run {i + 1:2}: exit {code} start/discovered/connected/echoed = {values} ms")
        if code:
            print(out)
        else:
            connected.append(values[2])
    if connected:
        print(f"  connected {len(connected)}/10, median {statistics.median(connected)} ms, "
              f"max {max(connected)} ms (target 5000)")
    print("  " + "\n  ".join(l for l in out.splitlines() if l.startswith(("discovered", "path"))))


def traffic(lan):
    for vm in lan.vms:
        for nic in ("lan", "wan") if vm.internet else ("lan",):
            print(f"  sent by {vm.name} on {nic}:")
            for (proto, dst, port), n in sorted(vm.sent(nic).items()):
                print(f"    {proto:6} {dst}{f' port {port}' if port else ''}  x{n}")


def lan_only():
    """One NIC; the default route is a black hole on the same link."""
    lan, (a, _) = setup("lan-only")
    with lan:
        listen(lan)
        ten_runs(lan, a)
        traffic(lan)


def internet():
    """Second NIC holds the default route; no route tweak."""
    lan, (a, _) = setup("internet", internet=True)
    with lan:
        listen(lan)
        code, out = dial(lan, a)
        print(f"  exit {code}\n{out}")
        traffic(lan)


def internet_route():
    """Second NIC holds the default route; multicast routed to the link."""
    lan, (a, _) = setup("internet-route", internet=True, multicast_route=True)
    with lan:
        listen(lan)
        ten_runs(lan, a)
        traffic(lan)


def internet_route_bound():
    """As internet_route, with iroh bound to the link address only (--lan)."""
    lan, (a, _) = setup("internet-bound", internet=True, multicast_route=True)
    with lan:
        listen(lan, "--lan 10.77.0.1/24")
        ten_runs(lan, a, "--lan 10.77.0.2/24")
        traffic(lan)


def no_default_route():
    """A network with no gateway at all (two computers and a cable)."""
    lan, (a, _) = setup("no-gateway")
    with lan:
        for vm in lan.vms:
            vm.run("ip route del default; ip -6 route del default", check=True)
        listen(lan)
        code, out = dial(lan, a)
        print(f"  exit {code}\n{out}{lan.a.run('cat /tmp/listen.log')[1]}")


def late_listener():
    lan, (a, _) = setup("late")
    with lan:
        for delay in (2, 8, 15):
            lan.b.spawn(f"spike-iroh dial {a} {KEY_B}", "/tmp/dial.log")
            time.sleep(delay)
            began = time.monotonic()
            pid = listen(lan)
            wait_log(lan.b, "/tmp/dial.log", r"echoed|Error")
            took = time.monotonic() - began
            out = lan.b.run("cat /tmp/dial.log")[1]
            result = "connected" if ms(out, "connected") else "dialer FAILED"
            print(f"  listener {delay} s after dialer: {result} {took:.1f} s after listener "
                  f"start (process: {ms(out, 'connected')} ms)\n{out}")
            lan.a.run(f"kill {pid}; sleep 1")


def restart():
    lan, (a, _) = setup("restart")
    with lan:
        for port in (4001, 4002, 4003):
            pid = listen(lan, f"--port {port}")
            code, out = dial(lan, a)
            print(f"  port {port}: exit {code} connected {ms(out, 'connected')} ms; "
                  + " ".join(l for l in out.splitlines() if l.startswith("path")))
            lan.a.run(f"kill -9 {pid}")
        print("  one dialer process across a restart on another port:")
        pid = listen(lan, "--port 4004")
        lan.b.spawn(f"spike-iroh dial {a} {KEY_B} --hold", "/tmp/dial.log")
        wait_log(lan.b, "/tmp/dial.log", "echoed")
        lan.a.run(f"kill -9 {pid}")
        began = float(lan.b.run("cat /proc/uptime")[1].split()[0])
        listen(lan, "--port 4005")
        match = wait_log(lan.b, "/tmp/dial.log", r"(?m)^reconnected uptime=([\d.]+)")
        print(f"  reconnected {float(match[1]) - began:.1f} s after the restart")
        print(lan.b.run("cat /tmp/dial.log")[1])


def lost(lan, label, break_it, extra=""):
    """Seconds from break_it() until a connected dialer reports the peer gone."""
    lan.b.spawn(f"spike-iroh dial {a_id} {KEY_B} --hold {extra}", "/tmp/dial.log")
    wait_log(lan.b, "/tmp/dial.log", "echoed")
    time.sleep(2)
    before = float(lan.b.run("cat /proc/uptime")[1].split()[0])
    break_it()
    match = wait_log(lan.b, "/tmp/dial.log", r"lost uptime=([\d.]+) reason=(.*)")
    print(f"  {label}: noticed after {float(match[1]) - before:.1f} s ({match[2]})")


def dead_peer():
    global a_id
    lan, (a_id, _) = setup("dead")
    with lan:
        for run in (1, 2, 3):
            pid = listen(lan)
            lost(lan, f"clean stop (SIGTERM) #{run}", lambda: lan.a.run(f"kill {pid}"))
            pid = listen(lan)
            lost(lan, f"kill -9 #{run}", lambda: lan.a.run(f"kill -9 {pid}"))
            pid = listen(lan)
            lost(lan, f"cable pulled #{run}", lambda: lan.a.link(False))
            lan.a.link(True)
            lan.a.run(f"kill -9 {pid}; sleep 1")
        pid = listen(lan)
        lost(lan, "kill -9 with --idle 10", lambda: lan.a.run(f"kill -9 {pid}"), "--idle 10")


def allow_and_toggle():
    lan, (a, b) = setup("allow")
    with lan:
        for label, allowed in (("dialer is a member", b), ("dialer is not a member", a)):
            pid = listen(lan, f"--allow {allowed}")
            code, out = dial(lan, a)
            time.sleep(1)
            print(f"  {label}: exit {code}\n{out}  listener:\n{lan.a.run('cat /tmp/listen.log')[1]}")
            lan.a.run(f"kill {pid}; sleep 1")
        pid = listen(lan)
        for sig, state in (("USR1", "off"), ("USR2", "on")):
            lan.a.run(f"kill -{sig} {pid}")
            wait_log(lan.a, "/tmp/listen.log", f"discovery {state}")
            time.sleep(3)
            before = sum(n for k, n in lan.a.sent().items() if k[2] == 5353)
            time.sleep(5)
            count = sum(n for k, n in lan.a.sent().items() if k[2] == 5353) - before
            code, out = dial(lan, a)
            print(f"  discovery {state}: {count} mDNS packets from listener in 5 idle s; "
                  f"dial exit {code} connected {ms(out, 'connected')} ms")
            if code:
                print(out)


def soak():
    """A connection held for 90 s, long enough for iroh's periodic work (net
    report, path probing) to show up, with the internet NIC present and bound."""
    lan, (a, _) = setup("soak", internet=True, multicast_route=True)
    with lan:
        listen(lan, "--lan 10.77.0.1/24")
        lan.b.spawn(f"spike-iroh dial {a} {KEY_B} --hold --lan 10.77.0.2/24", "/tmp/dial.log")
        wait_log(lan.b, "/tmp/dial.log", "echoed")
        time.sleep(90)
        out = lan.b.run("cat /tmp/dial.log")[1]
        print(f"  still connected after 90 s: {'lost ' not in out}")
        traffic(lan)


SCENARIOS = [lan_only, internet, internet_route, internet_route_bound, no_default_route,
             late_listener, restart, dead_peer,
             allow_and_toggle, soak]

if __name__ == "__main__":
    for scenario in SCENARIOS:
        if len(sys.argv) == 1 or scenario.__name__ in sys.argv[1:]:
            print(f"== {scenario.__name__}: {scenario.__doc__ or ''}", flush=True)
            scenario()
