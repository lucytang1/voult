#!/usr/bin/env python3
"""Two small QEMU guests on a private Ethernet segment, without root.

    with Lan(workdir, internet=True) as lan:
        lan.a.put_program("target/release/thing", "/bin/thing")
        code, out = lan.a.run("thing --help")
        lan.a.spawn("thing serve", "/tmp/serve.log")
        lan.a.link(False)                       # pull the cable
    ...  lan.a.sent("wan")                      # {(proto, destination, port): packets}
    ...  lan.a.pcap(), lan.a.pcap("wan")        # readable during and after

eth0 is the link between the guests (10.77.0.1 and 10.77.0.2 plus IPv6
link-local). With internet=True each guest also has eth1, a QEMU user network
that holds the default route; it is `restrict=on`, so nothing ever reaches the
real network while every attempt still lands in the capture. Without it the
default route points at a gateway that does not exist, so traffic for outside
hosts shows up on eth0 instead of failing silently inside the guest.

Run this file for a self test.
"""

import base64
import gzip
import hashlib
import io
import os
import queue
import re
import shutil
import socket
import struct
import subprocess
import sys
import tarfile
import threading
import time
import urllib.request
from collections import Counter
from pathlib import Path

CACHE = Path.home() / ".cache/voult-test-lan"
ISO = "alpine-virt-3.25.1-x86_64.iso"
ISO_URL = f"https://dl-cdn.alpinelinux.org/alpine/v3.25/releases/x86_64/{ISO}"
ISO_SHA256 = "898a1dbca84095f8d154feb34c190d2e7d0c158057bf4013b41b666212d57352"
DISK_BYTES = 128 << 20  # holds the tar of one put()
GHOST_MAC = "02:00:00:00:00:fe"  # the gateway nobody answers as

INIT = """#!/usr/bin/busybox sh
/usr/bin/busybox --install -s
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
mkdir -p /tmp
# Skip duplicate address detection, so IPv6 is usable as soon as a link is up.
echo 0 > /proc/sys/net/ipv6/conf/default/accept_dad
for m in virtio_net virtio_blk af_packet; do modprobe $m; done
ip link set lo up
stty -echo
echo
echo @@READY
while IFS= read -r line; do eval "$line"; done
poweroff -f
"""


def _iso_entries(f, lba, size):
    """(name, extent, size) of an ISO9660 directory, using Rock Ridge names."""
    f.seek(lba * 2048)
    data, i = f.read(size), 0
    while i < len(data):
        length = data[i]
        if length == 0:  # records never cross a sector; skip the padding
            i = (i // 2048 + 1) * 2048
            continue
        rec = data[i : i + length]
        name = rec[33 : 33 + rec[32]]
        su = rec[33 + rec[32] + (1 - rec[32] % 2) :]
        j = 0
        while j + 4 <= len(su) and su[j + 2]:
            if su[j : j + 2] == b"NM":
                name = su[j + 5 : j + su[j + 2]]
            j += su[j + 2]
        yield name.decode("latin1"), *(struct.unpack("<I", rec[o : o + 4])[0] for o in (2, 10))
        i += length


def guest_files():
    """Downloads Alpine once, checks it, and returns (kernel, initramfs)."""
    CACHE.mkdir(parents=True, exist_ok=True)
    iso, kernel, initrd = (CACHE / n for n in (ISO, "vmlinuz-virt", "initramfs-virt"))
    if not (kernel.exists() and initrd.exists()):
        if not iso.exists() or hashlib.sha256(iso.read_bytes()).hexdigest() != ISO_SHA256:
            urllib.request.urlretrieve(ISO_URL, iso)
        if hashlib.sha256(iso.read_bytes()).hexdigest() != ISO_SHA256:
            raise RuntimeError(f"checksum mismatch for {iso}")
        with iso.open("rb") as f:
            f.seek(16 * 2048 + 156)  # root directory record of the volume descriptor
            root = struct.unpack("<I4xI", f.read(14)[2:14])
            boot = next((l, s) for n, l, s in _iso_entries(f, *root) if n == "boot")
            for name, lba, size in list(_iso_entries(f, *boot)):
                if name in (kernel.name, initrd.name):
                    f.seek(lba * 2048)
                    (CACHE / name).write_bytes(f.read(size))
    return kernel, initrd


def _initramfs(initrd, work):
    """Alpine's initramfs followed by a second archive holding our init."""
    root = work / "overlay"
    root.mkdir(exist_ok=True)
    (root / "vinit").write_text(INIT)
    (root / "vinit").chmod(0o755)
    cpio = subprocess.run(
        ["cpio", "-o", "-H", "newc", "--quiet", "-R", "0:0"],
        cwd=root, input=b"vinit\n", stdout=subprocess.PIPE, check=True,
    ).stdout
    base = initrd.read_bytes()
    out = work / "initramfs"
    out.write_bytes(base + b"\0" * (-len(base) % 4) + gzip.compress(cpio))
    return out


def _destination(frame):
    ethertype, p = struct.unpack_from("!H", frame, 12)[0], frame[14:]
    if ethertype == 0x0806:
        return "arp", socket.inet_ntoa(p[24:28]), 0
    if ethertype == 0x0800:
        proto, dst, body = p[9], socket.inet_ntoa(p[16:20]), p[(p[0] & 15) * 4 :]
    elif ethertype == 0x86DD:
        proto, dst, body = p[6], socket.inet_ntop(socket.AF_INET6, p[24:40]), p[40:]
        if proto == 0:  # hop-by-hop options, used by multicast listener reports
            proto, body = body[0], body[8 + body[1] * 8 :]
    else:
        return f"ethertype {ethertype:#06x}", "?", 0
    name = {1: "icmp", 2: "igmp", 6: "tcp", 17: "udp", 58: "icmpv6"}.get(proto, f"ip {proto}")
    return name, dst, struct.unpack_from("!H", body, 2)[0] if proto in (6, 17) else 0


class VM:
    def __init__(self, name, index, work, kernel, initrd, internet):
        self.name, self.index, self.work, self.internet = name, index, work, internet
        self.disk = work / f"{name}.img"
        with self.disk.open("wb") as f:
            f.truncate(DISK_BYTES)
        mon = work / f"{name}.mon"
        args = [
            "qemu-system-x86_64", "-accel", "kvm", "-accel", "tcg", "-m", "256", "-smp", "2",
            "-nodefaults", "-nographic", "-no-reboot", "-serial", "stdio",
            "-monitor", f"unix:{mon},server=on,wait=off",
            "-kernel", str(kernel), "-initrd", str(initrd),
            "-append", "console=ttyS0 quiet loglevel=1 rdinit=/vinit panic=-1",
            "-drive", f"file={self.disk},format=raw,if=virtio,cache=writeback",
        ]
        # The two guests are joined by a pair of Unix datagram sockets, which
        # nothing else on this computer can see.
        here, there = (work / f"link{i}.sock" for i in (index, 1 - index))
        nics = [("lan", "77", f"dgram,local.type=unix,local.path={here},"
                              f"remote.type=unix,remote.path={there}")]
        if internet:
            net = f"10.0.{2 + index}"
            nics.append(("wan", "99", f"user,restrict=on,ipv6=off,net={net}.0/24,host={net}.2,"
                                      f"dns={net}.3,dhcpstart={net}.15"))
        for nic, group, backend in nics:
            kind, rest = backend.split(",", 1)
            args += [
                "-netdev", f"{kind},id={nic},{rest}",
                "-device", f"virtio-net-pci,netdev={nic},id={nic}0,romfile=,"
                           f"mac=52:54:00:{group}:00:0{index + 1}",
                "-object", f"filter-dump,id=dump-{nic},netdev={nic},file={self.pcap(nic)}",
            ]
        self.proc = subprocess.Popen(
            args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
        )
        self.lines = queue.Queue()
        self.console = []
        threading.Thread(target=self._read, daemon=True).start()
        self._monitor_path = mon

    def _read(self):
        for raw in self.proc.stdout:
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            self.console.append(line)
            self.lines.put(line)

    def _until(self, pattern, timeout):
        deadline, seen = time.monotonic() + timeout, []
        while True:
            try:
                line = self.lines.get(timeout=max(0.01, deadline - time.monotonic()))
            except queue.Empty:
                if time.monotonic() >= deadline or self.proc.poll() is not None:
                    tail = "\n".join(self.console[-30:])
                    raise TimeoutError(f"{self.name}: no {pattern!r} in time\n{tail}") from None
                continue
            match = re.search(pattern, line)
            if match:
                return match, seen
            seen.append(line)

    def _send(self, line):
        # The guest tty is in canonical mode, which cuts lines at 4095 bytes.
        if "\n" in line or len(line) > 4000:
            raise ValueError("one short line per command; put() a script instead")
        self.proc.stdin.write(line.encode() + b"\n")
        self.proc.stdin.flush()

    def run(self, command, timeout=60, check=False):
        """Runs a shell command; returns (exit code, combined output)."""
        self._send(f"( {command}\x20) >/tmp/.out 2>&1 </dev/null; c=$?; "
                   "echo; echo @@OUT; base64 /tmp/.out; echo @@EXIT $c")
        self._until(r"^@@OUT$", timeout)
        match, body = self._until(r"^@@EXIT (\d+)$", timeout)
        code = int(match[1])
        out = base64.b64decode("".join(body)).decode("utf-8", "replace")
        if check and code:
            raise RuntimeError(f"{self.name}: {command!r} exited {code}\n{out}")
        return code, out

    def spawn(self, command, log):
        """Starts a long-running command; returns its guest pid."""
        _, out = self.run(f"{command} >{log} 2>&1 </dev/null & echo $!", check=True)
        return int(out.strip())

    def put(self, files):
        """Copies {guest path: host path or bytes} in, keeping the executable bit."""
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT, dereference=True) as tar:
            for dest, src in files.items():
                name = dest.lstrip("/")
                if isinstance(src, bytes):
                    info = tarfile.TarInfo(name)
                    info.size, info.mode = len(src), 0o755
                    tar.addfile(info, io.BytesIO(src))
                else:
                    tar.add(src, arcname=name)
        if buf.tell() > DISK_BYTES:
            raise ValueError(f"{buf.tell()} bytes do not fit the {DISK_BYTES} byte transfer disk")
        with self.disk.open("r+b") as f:
            f.write(buf.getvalue())
        self.run("blockdev --flushbufs /dev/vda && tar -xf /dev/vda -C /", check=True)

    def put_program(self, src, dest):
        """put() for a dynamic executable: brings the host's loader and libraries."""
        ldd = subprocess.run(["ldd", str(src)], capture_output=True, text=True).stdout
        libs = re.findall(r"(?:=> |^\s*)(/\S+) \(0x", ldd, re.M)
        self.put({dest: str(src), **{lib: lib for lib in libs}})

    def pcap(self, nic="lan"):
        return self.work / f"{self.name}-{nic}.pcap"

    def sent(self, nic="lan"):
        """Counts what this guest put on a NIC, as {(protocol, destination, port): packets}.
        The port is 0 for anything that is not UDP or TCP."""
        mac = bytes([0x52, 0x54, 0, 0x77 if nic == "lan" else 0x99, 0, self.index + 1])
        seen, data, i = Counter(), self.pcap(nic).read_bytes(), 24
        while i + 16 <= len(data):
            size = struct.unpack_from("<I", data, i + 8)[0]
            frame, i = data[i + 16 : i + 16 + size], i + 16 + size
            if frame[6:12] == mac:
                seen[_destination(frame)] += 1
        return seen

    def monitor(self, command):
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(5)
            s.connect(str(self._monitor_path))
            for text in (command + "\n", ""):
                reply = b""
                while not reply.endswith(b"(qemu) "):
                    reply += s.recv(4096)
                s.sendall(text.encode())
                if not text:
                    return reply.decode("utf-8", "replace")

    def link(self, up, nic="lan"):
        """Plugs or pulls this guest's cable; the other guest keeps its carrier."""
        self.monitor(f"set_link {nic}0 {'on' if up else 'off'}")

    def boot(self):
        self._until(r"^@@READY$", 90)
        n = self.index + 1
        self.run(f"hostname {self.name}; ip addr add 10.77.0.{n}/24 dev eth0; ip link set eth0 up",
                 check=True)
        if self.internet:
            net = f"10.0.{2 + self.index}"
            self.run(f"ip addr add {net}.15/24 dev eth1; ip link set eth1 up; "
                     f"ip route add default via {net}.2; echo nameserver {net}.3 >/etc/resolv.conf",
                     check=True)
        else:
            self.run("echo nameserver 10.77.0.254 >/etc/resolv.conf; "
                     f"arp -i eth0 -s 10.77.0.254 {GHOST_MAC}; "
                     "ip route add default via 10.77.0.254; "
                     f"ip neigh add fe80::fe lladdr {GHOST_MAC} dev eth0; "
                     "ip -6 route add default via fe80::fe dev eth0", check=True)

    def stop(self):
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(10)


class Lan:
    def __init__(self, work, internet=False):
        self.work = Path(work)
        if self.work.exists():
            shutil.rmtree(self.work)
        self.work.mkdir(parents=True)
        kernel, initrd = guest_files()
        initrd = _initramfs(initrd, self.work)
        self.vms = []
        try:
            for i, name in enumerate("ab"):
                self.vms.append(VM(name, i, self.work, kernel, initrd, internet))
            self.a, self.b = self.vms
            for vm in self.vms:
                vm.boot()
        except BaseException:
            self.stop()
            raise

    def stop(self):
        for vm in self.vms:
            vm.stop()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.stop()


def selftest(work):
    started = time.monotonic()
    with Lan(work) as lan:
        print(f"booted both guests in {time.monotonic() - started:.1f} s")
        lan.a.run("ping -c2 -W2 10.77.0.2", check=True)
        lan.a.put({"/tmp/x": b"#!/bin/sh\necho copied; exit 3\n"})
        assert lan.a.run("/tmp/x") == (3, "copied\n")
        lan.a.link(False)
        assert lan.b.run("ping -c1 -W2 10.77.0.1")[0] != 0, "cut link still passes packets"
        lan.a.link(True)
        lan.b.run("ping -c3 -W2 10.77.0.1", check=True)
        lan.a.run("ping -c1 -W1 192.0.2.7")  # must be visible in the capture
        seen = subprocess.run(["tcpdump", "-nr", str(lan.a.pcap())], capture_output=True, text=True)
        assert "192.0.2.7" in seen.stdout, "outbound attempt missing from the capture"
        assert ("icmp", "192.0.2.7", 0) in lan.a.sent()
    print("ok")


if __name__ == "__main__":
    selftest(sys.argv[1] if len(sys.argv) > 1 else "/tmp/claude-1000/voult/test-lan/selftest")
