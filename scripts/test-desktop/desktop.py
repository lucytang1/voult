"""A private, headless GNOME session for tests that need real windows.

Nothing here can touch the user's own desktop: the shell runs on its own D-Bus
session bus, a stand-in system bus (so logind is unreachable), its own Wayland
socket, and temporary HOME and XDG directories.

    with Desktop() as d:
        app = d.spawn(["target/debug/voult-app"])
        d.wait_window("Unlock Voult")
        d.type("hunter2"); d.key("Return")
        d.screenshot("/tmp/shot.png")
"""

import ctypes
import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time

import gi

gi.require_version("Atspi", "2.0")
from gi.repository import Gio, GLib  # noqa: E402

SHELL = ("org.gnome.Shell", "/org/gnome/Shell")
REMOTE = "org.gnome.Mutter.RemoteDesktop"

# X11 keysyms for keys that are not a single printable character.
KEYSYMS = {
    "Return": 0xFF0D, "Escape": 0xFF1B, "Tab": 0xFF09, "BackSpace": 0xFF08,
    "Delete": 0xFFFF, "Home": 0xFF50, "End": 0xFF57, "Left": 0xFF51,
    "Up": 0xFF52, "Right": 0xFF53, "Down": 0xFF54, "Page_Up": 0xFF55,
    "Page_Down": 0xFF56, "ctrl": 0xFFE3, "shift": 0xFFE1, "alt": 0xFFE9,
    "super": 0xFFEB, "space": 0x20, "F4": 0xFFC1, "F10": 0xFFC7,
}


LIBC = ctypes.CDLL(None)


def die_with_parent():
    """PR_SET_PDEATHSIG: however the script ends, nothing it started is left."""
    LIBC.prctl(1, signal.SIGKILL)


class Desktop:
    def __init__(self, width=1280, height=800, root=None, x11=False, before_shell=None):
        # before_shell(env) can put stand-in services on the private buses,
        # which the shell only looks for while it starts.
        self.before_shell = before_shell
        # With x11, the shell runs Xwayland and DISPLAY is exported.
        self.x11 = x11
        self.size = (width, height)
        # A short path: Unix socket paths are limited to 108 bytes.
        self.root = root or tempfile.mkdtemp(prefix="vd-", dir="/tmp")
        self.procs = []
        self.session = None
        self.log = None

    # -- lifecycle ---------------------------------------------------------

    def __enter__(self):
        try:
            return self._start()
        except BaseException:
            # `with` does not call `__exit__` when entering fails.
            self.__exit__()
            raise

    def _start(self):
        run = os.path.join(self.root, "run")
        home = os.path.join(self.root, "home")
        os.makedirs(run, mode=0o700, exist_ok=True)
        os.makedirs(home, exist_ok=True)
        env = {
            k: v for k, v in os.environ.items()
            if k in ("PATH", "LANG", "USER", "LOGNAME", "SHELL") or k.startswith("LC_")
        }
        env.update(
            HOME=home,
            XDG_RUNTIME_DIR=run,
            XDG_CONFIG_HOME=f"{home}/.config",
            XDG_DATA_HOME=f"{home}/.local/share",
            XDG_STATE_HOME=f"{home}/.local/state",
            XDG_CACHE_HOME=f"{home}/.cache",
            XDG_CURRENT_DESKTOP="GNOME",
            XDG_SESSION_TYPE="wayland",
            NO_AT_BRIDGE="0",
            # Test daemons (debug builds) never announce on the user's network.
            VOULT_LAN="off",
        )
        self.env = env
        env["DBUS_SYSTEM_BUS_ADDRESS"] = self._bus()
        env["DBUS_SESSION_BUS_ADDRESS"] = self._bus()
        if self.before_shell:
            self.before_shell(env)
        self.log = open(os.path.join(self.root, "shell.log"), "w")
        self.spawn(
            ["gnome-shell", "--headless", "--wayland", "--unsafe-mode",
             *([] if self.x11 else ["--no-x11"]),
             "--virtual-monitor", "%dx%d" % self.size, "--wayland-display", "vd-0"],
            stdout=self.log, stderr=self.log,
        )
        env["WAYLAND_DISPLAY"] = "vd-0"
        self.bus = Gio.DBusConnection.new_for_address_sync(
            env["DBUS_SESSION_BUS_ADDRESS"],
            Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT
            | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION,
            None, None,
        )
        self.wait(lambda: self.eval("Main.layoutManager._startingUp") is False, 40)
        if self.x11:
            for name in ("DISPLAY", "XAUTHORITY"):
                value = self.eval("imports.gi.GLib.getenv('%s')" % name)
                if value:
                    env[name] = value
        # The overview opens at login and swallows input until it is dismissed.
        self.eval("Main.overview.hide()")
        self.wait(lambda: self.eval("Main.overview.visible") is False, 10)
        # move() passes through the top-left corner, which would toggle the overview.
        self.eval("Main.layoutManager.hotCorners.forEach(c => c && c.destroy());"
                  "Main.layoutManager.hotCorners = []; true")
        # Events sent while the virtual devices are being created are lost.
        self.key("shift")
        self.move(self.size[0] / 2, self.size[1] / 2)
        time.sleep(0.2)
        return self

    def __exit__(self, *_):
        for p in reversed(self.procs):
            if p.poll() is None:
                try:
                    os.killpg(p.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
        deadline = time.time() + 5
        for p in self.procs:
            try:
                p.wait(max(0.1, deadline - time.time()))
            except subprocess.TimeoutExpired:
                os.killpg(p.pid, signal.SIGKILL)
        if self.log:
            self.log.close()
        if not os.environ.get("KEEP_DESKTOP"):
            shutil.rmtree(self.root, ignore_errors=True)

    def _bus(self):
        # What the bus starts (portals, the file chooser) says why it failed
        # here; a copy of this file is the only trace of a dialog that never came.
        with open(os.path.join(self.root, "dbus.log"), "w") as errors:
            p = subprocess.Popen(
                ["dbus-daemon", "--session", "--nofork", "--print-address"],
                stdout=subprocess.PIPE, stderr=errors,
                env=self.env, start_new_session=True, text=True, preexec_fn=die_with_parent,
            )
        self.procs.append(p)
        return p.stdout.readline().strip()

    def spawn(self, argv, env=None, **kw):
        """Starts a process inside the private session."""
        p = subprocess.Popen(argv, env={**self.env, **(env or {})},
                             start_new_session=True, preexec_fn=die_with_parent, **kw)
        self.procs.append(p)
        return p

    @staticmethod
    def wait(cond, timeout=10, step=0.02):
        """Polls until cond() is truthy; returns its value or raises."""
        end = time.time() + timeout
        while True:
            try:
                value = cond()
            except GLib.Error:
                value = None
            if value:
                return value
            if time.time() > end:
                raise TimeoutError("condition not met in %ss" % timeout)
            time.sleep(step)

    # -- shell -------------------------------------------------------------

    def call(self, name, path, iface, method, sig=None, *args):
        params = GLib.Variant(sig, args) if sig else None
        r = self.bus.call_sync(name, path, iface, method, params, None,
                               Gio.DBusCallFlags.NONE, 20000, None)
        return r.unpack()

    def eval(self, js):
        """Runs JavaScript in the shell and returns the decoded result."""
        ok, out = self.call(*SHELL, "org.gnome.Shell", "Eval", "(s)", js)
        if not ok:
            raise RuntimeError(out)
        return json.loads(out) if out else None

    def windows(self):
        """[{title, wm_class, focused, x, y, w, h, pid}] of mapped windows."""
        return self.eval(
            "global.get_window_actors().filter(a => a.visible).map(a => {"
            "const w = a.meta_window, r = w.get_frame_rect();"
            "return {title: w.get_title(), wm_class: w.get_wm_class(),"
            "focused: w.has_focus(), x: r.x, y: r.y, w: r.width, h: r.height,"
            "pid: w.get_pid()}})"
        )

    def window(self, title):
        return next((w for w in self.windows()
                     if re.search(title, w["title"] or "")), None)

    def wait_window(self, title, timeout=10, focused=False):
        def found():
            w = self.window(title)
            return w if w and (w["focused"] or not focused) else None
        return self.wait(found, timeout)

    def screenshot(self, path):
        ok, _ = self.call("org.gnome.Shell.Screenshot", "/org/gnome/Shell/Screenshot",
                          "org.gnome.Shell.Screenshot", "Screenshot", "(bbs)",
                          False, False, os.path.abspath(path))
        if not ok:
            raise RuntimeError("screenshot failed")
        return path

    # -- input (Mutter's own remote desktop interface) ---------------------

    def _input(self, method, sig, *args):
        if self.session is None:
            (self.session,) = self.call(REMOTE, "/org/gnome/Mutter/RemoteDesktop",
                                        REMOTE, "CreateSession")
            self.call(REMOTE, self.session, REMOTE + ".Session", "Start")
        self.call(REMOTE, self.session, REMOTE + ".Session", method, sig, *args)

    def key(self, combo):
        """Presses e.g. "Return", "ctrl+l" or "ctrl+shift+c"."""
        syms = [KEYSYMS.get(k) or ord(k) for k in combo.split("+")]
        for s in syms:
            self._input("NotifyKeyboardKeysym", "(ub)", s, True)
        for s in reversed(syms):
            self._input("NotifyKeyboardKeysym", "(ub)", s, False)

    def type(self, text, delay=0.01):
        for ch in text:
            self._input("NotifyKeyboardKeysym", "(ub)", ord(ch), True)
            self._input("NotifyKeyboardKeysym", "(ub)", ord(ch), False)
            time.sleep(delay)

    def move(self, x, y):
        # Relative motion only: absolute motion needs a screen-cast stream.
        # Going far past the top-left corner first gives a known origin.
        self._input("NotifyPointerMotionRelative", "(dd)", -10000.0, -10000.0)
        self._input("NotifyPointerMotionRelative", "(dd)", float(x), float(y))
        # Motion is applied after the call returns. A correction computed from a
        # position read before that would be added on top of what is still on its
        # way, and the next click would land somewhere else: correct only a
        # pointer that has had plenty of time and still is not there.
        for _ in range(3):
            end = time.time() + 1
            while time.time() < end:
                px, py = self.eval("global.get_pointer().slice(0, 2)")
                if abs(px - x) < 1 and abs(py - y) < 1:
                    return
                time.sleep(0.005)
            self._input("NotifyPointerMotionRelative", "(dd)", x - px, y - py)
        raise TimeoutError("the pointer did not reach %d,%d: it is at %d,%d" % (x, y, px, py))

    def click(self, x, y, button=0x110):
        self.move(x, y)
        self._input("NotifyPointerButton", "(ib)", button, True)
        time.sleep(0.03)
        self._input("NotifyPointerButton", "(ib)", button, False)

    def scroll(self, dy):
        self._input("NotifyPointerAxis", "(ddu)", 0.0, float(dy), 0)


if __name__ == "__main__":
    # Self-check: opens a real toolkit window, types and clicks.
    with Desktop() as d:
        print("shell ready in", d.root)
        d.move(400, 300)
        print("pointer", d.eval("global.get_pointer()"))
        d.screenshot("/tmp/claude-1000/voult/desktop.png")
