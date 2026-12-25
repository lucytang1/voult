"""Shared by the M2 checks: a private `voultd` and a socket client for it.

The daemon gets temporary data and runtime directories and no way to reach the
desktop: both D-Bus addresses point nowhere, there is no display, and the unlock
window and tray paths do not exist. A script calls `isolate` first, so that no
daemon reaches the network, and every daemon it starts dies with it.
"""

import ctypes
import json
import os
import signal
import socket
import struct
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORK = Path("/tmp/claude-1000/voult/m2-accept")
LIBC = ctypes.CDLL(None, use_errno=True)


def isolate():
    """Puts this script, and with it every daemon it starts, into a network
    namespace of its own with no interface but a dead loopback. Release builds
    ignore VOULT_LAN, so this is what keeps test daemons from announcing
    themselves. Call before starting any thread."""
    os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNET)


def die_with_parent():
    """PR_SET_PDEATHSIG: however the script ends, no daemon is left over."""
    LIBC.prctl(1, signal.SIGKILL)


def environment(base, level="log"):
    base = Path(base)
    for name in ("home", "run", "data"):
        (base / name).mkdir(parents=True, exist_ok=True, mode=0o700)
    nowhere = "unix:path=/nonexistent"
    return {
        "PATH": "/usr/bin:/bin",
        "HOME": str(base / "home"),
        "XDG_RUNTIME_DIR": str(base / "run"),
        "VOULT_DATA_DIR": str(base / "data"),
        "VOULT_LOG_LEVEL": level,
        "DBUS_SESSION_BUS_ADDRESS": nowhere,
        "DBUS_SYSTEM_BUS_ADDRESS": nowhere,
        "VOULT_APP": "/nonexistent",
        "VOULT_TRAY": "/nonexistent",
    }


class Gone(Exception):
    """The daemon closed the connection."""


class Refused(Exception):
    def __init__(self, error):
        super().__init__(f"{error['code']}: {error['message']}")
        self.code = error["code"]


class Client:
    def __init__(self, env, role="app", wait=30.0, process=None):
        path = f"{env['XDG_RUNTIME_DIR']}/voult/daemon.sock"
        deadline = time.monotonic() + wait
        while True:
            self.sock = socket.socket(socket.AF_UNIX)
            try:
                self.sock.connect(path)
                break
            except OSError:
                self.sock.close()
                if process is not None and process.poll() is not None:
                    raise Gone(f"voultd exited with {process.returncode}") from None
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.002)
        self.sock.settimeout(120)
        self.next = 0
        self._send({"protocol": 1, "role": role})
        self._receive()

    def _send(self, message):
        body = json.dumps(message).encode()
        try:
            self.sock.sendall(struct.pack("<I", len(body)) + body)
        except OSError as error:
            raise Gone(str(error)) from None

    def _exactly(self, n):
        parts = []
        while n:
            try:
                part = self.sock.recv(min(n, 1 << 20))
            except ConnectionError as error:
                raise Gone(str(error)) from None
            if not part:
                raise Gone("closed")
            parts.append(part)
            n -= len(part)
        return b"".join(parts)

    def _receive(self):
        return json.loads(self._exactly(struct.unpack("<I", self._exactly(4))[0]))

    def ask(self, do, **body):
        """One request; returns the reply's `with` (None for `done`)."""
        self.next += 1
        self._send({"id": self.next, "body": {"do": do, **body}})
        while True:
            message = self._receive()
            reply = message.get("reply")
            if reply and reply["id"] == self.next:
                if "Err" in reply["result"]:
                    raise Refused(reply["result"]["Err"])
                return reply["result"]["Ok"].get("with")

    def close(self):
        self.sock.close()


def start(binaries, env, log):
    with open(log, "ab") as out:
        return subprocess.Popen(
            [str(Path(binaries) / "voultd")], env=env,
            stdin=subprocess.DEVNULL, stdout=out, stderr=out, preexec_fn=die_with_parent,
        )


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(30)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def text(value):
    return {"text": value}
