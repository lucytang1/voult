#!/usr/bin/env python3
"""Measures click -> unlock window mapped and focused, in a private GNOME session.

    cargo build -p spike-native --features gpui_platform/wayland
    python3 spikes/native/check.py [--profile release] [--runs 20]
        [--browser /path/to/chrome] [--only idle,typed,maximised,type_after,notify]

The clock starts just before the injected pointer button goes down. It stops
when the shell has focused the window AND finished its open animation: at the
first frame alone the window is still invisible on screen. Both sides use
CLOCK_MONOTONIC. `cold` restarts the service worker and the host before each
click and drops our binaries and the shader cache. Exits 1 if any run fails.
"""

import argparse
import base64
import hashlib
import json
import os
import shutil
import signal
import statistics
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [HERE, os.path.join(REPO, "scripts", "test-desktop")]

from chrome import Chrome  # noqa: E402
from desktop import Desktop  # noqa: E402

TITLE = "Unlock Voult"
LIMIT_MS = 1000

# Records, inside the shell, when each new window draws and takes focus.
PROBE = """
// Desktop.move() passes through the top-left corner, which opens the overview.
new (imports.gi.Gio.Settings)({schema_id: 'org.gnome.desktop.interface'})
    .set_boolean('enable-hot-corners', false);
const GLib = imports.gi.GLib;
global._vs = [];
const note = e => { if (e.focus === null && global.display.focus_window === e.w)
    e.focus = GLib.get_monotonic_time(); };
global.display.connect('window-created', (d, w) => {
    const e = {w, frame: null, focus: null, shown: null, attention: false};
    global._vs.push(e);
    const actor = w.get_compositor_private();
    actor.connect('first-frame', () => {
        e.frame = GLib.get_monotonic_time();
        // The shell then scales and fades the window in.
        GLib.timeout_add(GLib.PRIORITY_DEFAULT, 4, () => {
            if (w.get_compositor_private() !== actor) return false;
            if (!actor.visible || actor.opacity < 255 || actor.scale_x < 1) return true;
            e.shown = GLib.get_monotonic_time();
            return false;
        });
    });
    note(e);
});
global.display.connect('notify::focus-window', () => global._vs.forEach(note));
global.display.connect('window-demands-attention',
    (d, w) => global._vs.forEach(e => { if (e.w === w) e.attention = true; }));
true
"""


def extension_id(manifest):
    key = base64.b64decode(json.load(open(manifest))["key"])
    return "".join(chr(ord("a") + int(c, 16)) for c in hashlib.sha256(key).hexdigest()[:32])


class Bench:
    def __init__(self, desktop, chrome, root, bin_dir, shot):
        self.d, self.chrome = desktop, chrome
        self.bin_dir, self.shot = bin_dir, shot
        self.ext = extension_id(os.path.join(root, "ext", "manifest.json"))

    def open(self, query=""):
        self.target, self.session = self.chrome.open_page(
            f"chrome-extension://{self.ext}/page.html{query}")
        self.d.wait(lambda: self.chrome.evaluate(
            self.session, "document.readyState == 'complete' && !!window.replies"), 10)
        self.d.wait_window("Voult spike page", focused=True)

    def aim(self):
        """Moves the pointer to the middle of the button and returns that point."""
        w = self.d.window("Voult spike page")
        inner, box = self.chrome.evaluate(
            self.session,
            "[innerHeight, unlock.getBoundingClientRect().toJSON()]")
        # The page fills the bottom of the window, below the browser toolbar.
        x = w["x"] + box["x"] + box["width"] / 2
        y = w["y"] + w["h"] - inner + box["y"] + box["height"] / 2
        self.d.move(x, y)

    def press(self):
        start = time.monotonic()
        self.d._input("NotifyPointerButton", "(ib)", 0x110, True)
        time.sleep(0.03)
        self.d._input("NotifyPointerButton", "(ib)", 0x110, False)
        return start

    def unlock_window(self):
        return self.d.eval(
            "(() => { const e = global._vs.filter(e => e.w.get_title() === '%s'"
            " && e.w.get_compositor_private()).at(-1);"
            " return e ? {frame: e.frame, focus: e.focus, shown: e.shown, attention: e.attention,"
            " has_focus: e.w.has_focus()} : null; })()" % TITLE)

    def wait_ready(self, timeout=5):
        def ready():
            w = self.unlock_window()
            return w if w and w["shown"] and w["focus"] else None
        try:
            return self.d.wait(ready, timeout, step=0.01)
        except TimeoutError:
            return None

    def close(self, replies):
        """Escape must reach the window through the real keyboard path."""
        self.d.key("Escape")
        self.d.wait(lambda: not self.d.window(TITLE), 5)
        self.d.wait(lambda: self.chrome.evaluate(self.session, "replies.length") > replies, 5)
        reply = self.chrome.evaluate(self.session, "replies.at(-1)")
        assert reply["type"] == "unlock_result" and reply["ok"], reply
        self.d.wait_window("Voult spike page", focused=True)

    def our_processes(self, binary):
        """Pids of `binary` that belong to this private session."""
        runtime = f"XDG_RUNTIME_DIR={self.d.env['XDG_RUNTIME_DIR']}".encode()
        for pid in filter(str.isdigit, os.listdir("/proc")):
            try:
                if (os.readlink(f"/proc/{pid}/exe") == binary
                        and runtime in open(f"/proc/{pid}/environ", "rb").read()):
                    yield int(pid)
            except OSError:
                pass

    def chill(self):
        """Makes the next click pay for worker, host, port and binary start-up."""
        for t in self.chrome.cdp("Target.getTargets", {"filter": [{}]})["targetInfos"]:
            if t["type"] == "service_worker" and self.ext in t["url"]:
                self.chrome.cdp("Target.closeTarget", {"targetId": t["targetId"]})
        host = os.path.join(self.bin_dir, "spike-host")
        for pid in self.our_processes(host):
            os.kill(pid, signal.SIGTERM)
        self.d.wait(lambda: not list(self.our_processes(host)), 5)
        for binary in (host, os.path.join(self.bin_dir, "spike-unlock")):
            with open(binary, "rb") as f:
                os.posix_fadvise(f.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)
        shutil.rmtree(os.path.join(self.d.env["XDG_CACHE_HOME"], "mesa_shader_cache"),
                      ignore_errors=True)
        time.sleep(0.3)

    def pending_notices(self):
        return self.d.eval("Main.messageTray.getSources().flatMap(s => s.notifications)"
                           ".filter(n => n.title === 'Unlock Voult').length")

    def run(self, mode):
        if mode == "cold":
            self.chill()
        replies = self.chrome.evaluate(self.session, "replies.length")
        self.d.eval("global._vs = []; true")
        self.aim()
        if mode == "typed":
            self.d.type("hunter2", delay=0.02)
        start = self.press()
        if mode == "type_after":
            # Keeps interacting with Chrome while the window is starting.
            while not self.d.window(TITLE) and time.monotonic() - start < 3:
                self.d.type("x", delay=0.02)
        w = self.wait_ready()
        if w is None:
            state = self.unlock_window()
            print("    not ready:", state, [x["title"] for x in self.d.windows()])
            self.d.screenshot(f"/tmp/claude-1000/voult/m0-native/fail-{mode}.png")
            if not state:
                raise RuntimeError("no unlock window appeared")
            self.d.click(640, 400)
            self.close(replies)
            return None
        ms = (max(w["shown"], w["focus"]) / 1e6 - start) * 1000
        if self.shot:
            self.d.screenshot(self.shot)  # evidence of what was on screen
            self.shot = None
        time.sleep(0.3)  # focus must stick
        stuck = self.unlock_window()["has_focus"]
        self.close(replies)
        # A window that was merely slow must not leave its notification behind.
        self.d.wait(lambda: self.pending_notices() == 0, 5)
        return ms if stuck else None

    def series(self, mode, runs):
        results = []
        for i in range(runs):
            ms = self.run(mode)
            results.append(ms)
            print(f"  {mode} {i + 1:2}: " + (f"{ms:.0f} ms" if ms else "NOT FOCUSED"), flush=True)
        good = [r for r in results if r is not None]
        within = sum(r <= LIMIT_MS for r in good)
        stats = (f", median {statistics.median(good):.0f} ms, max {max(good):.0f} ms"
                 if good else "")
        print(f"{mode}: focused {len(good)}/{runs}, within {LIMIT_MS} ms {within}/{runs}{stats} -> "
              + ("PASS" if within == runs else "FAIL"), flush=True)
        return within == runs

    # -- notification fallback ------------------------------------------

    def banner(self):
        return self.d.eval(
            "(() => { const tray = Main.messageTray, b = tray._banner;"
            # In strict mode the shell also posts its own "window is ready".
            " tray.getSources().flatMap(s => [...s.notifications])"
            ".filter(n => !n.body?.startsWith('Click to open')).forEach(n => n.destroy());"
            " if (!b || !b.mapped || tray._notificationState !== 2) return null;"
            " const [x, y] = b.get_transformed_position();"
            " return [x + b.width / 3, y + b.height * 0.6]; })()")

    def focus_mode(self, mode):
        self.d.eval("new imports.gi.Gio.Settings({schema_id:"
                    f"'org.gnome.desktop.wm.preferences'}}).set_string('focus-new-windows', '{mode}'); true")

    def notification(self, refused=False):
        """`refused`: the compositor itself denies the first window focus."""
        replies = self.chrome.evaluate(self.session, "replies.length")
        # Only the notification this request posts may be on screen.
        self.d.eval("Main.messageTray.getSources().forEach(s => [...s.notifications]"
                    ".forEach(n => n.destroy())); global._vs = []; true")
        time.sleep(1)
        self.aim()
        self.press()
        x, y = self.d.wait(self.banner, 10)
        if refused:
            first = self.unlock_window()
            assert first and first["focus"] is None, f"first window took focus: {first}"
            print("  strict: first window not focused, notification offered")
            self.d.eval("global._vs = []; true")
        self.d.move(x, y)
        time.sleep(0.3)
        start = time.monotonic()
        self.d._input("NotifyPointerButton", "(ib)", 0x110, True)
        time.sleep(0.03)
        self.d._input("NotifyPointerButton", "(ib)", 0x110, False)
        w = self.wait_ready()
        if w is None:
            state = self.unlock_window()
            print("  notification: not focused", state)
            self.d.click(640, 400)
        else:
            print(f"  notification click -> focused window: "
                  f"{(max(w['shown'], w['focus']) / 1e6 - start) * 1000:.0f} ms")
        self.close(replies)
        return w is not None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", default="debug")
    parser.add_argument("--runs", type=int, default=20)
    parser.add_argument("--browser")
    # For Playwright's Chromium, which AppArmor denies a sandbox. Test pages only.
    parser.add_argument("--no-sandbox", action="store_true")
    parser.add_argument("--only", default="idle,typed,maximised,type_after,cold,notify,strict")
    parser.add_argument("--deadline-ms", type=int,
                        help="daemon's notify deadline; low values exercise the withdrawal")
    parser.add_argument("--drop-token", action="store_true",
                        help="notification path without the activation token")
    args = parser.parse_args()
    modes = args.only.split(",")
    bin_dir = os.path.join(REPO, "target", args.profile)
    out = "/tmp/claude-1000/voult/m0-native"
    os.makedirs(out, exist_ok=True)

    with Desktop() as d:
        daemon_log = open(os.path.join(out, "daemon.log"), "w")
        d.spawn([os.path.join(bin_dir, "spike-daemon")], stderr=daemon_log,
                env={**({"VOULT_SPIKE_DROP_TOKEN": "1"} if args.drop_token else {}),
                     **({"VOULT_SPIKE_DEADLINE_MS": str(args.deadline_ms)}
                        if args.deadline_ms is not None else {})})
        chrome = Chrome(d, binary=args.browser,
                        extra_args=["--no-sandbox"] if args.no_sandbox else [])
        bench = Bench(d, chrome, HERE, os.path.realpath(bin_dir),
                      os.path.join(out, f"window-{args.profile}.png"))
        passed = True
        chrome.install_native_host("app.voult.host", os.path.join(bin_dir, "spike-host"), bench.ext)
        d.eval(PROBE)  # first: it turns off the hot corner the pointer crosses
        # The seat only gains a pointer and keyboard with the first injected
        # event. Create both now, as on a real desktop, or the first click is lost.
        d.move(640, 400)
        d.key("shift")
        chrome.launch()
        try:
            print("browser:", chrome.cdp("Browser.getVersion")["product"], "profile:", args.profile)
            assert chrome.load_extension(os.path.join(HERE, "ext")) == bench.ext
            bench.open()
            for mode in modes:
                if mode == "notify":
                    bench.open("?force")
                    passed &= bench.notification()
                    continue
                if mode == "strict":
                    # GNOME then refuses focus to new windows, so the 11.2
                    # fallback runs for real instead of being forced.
                    bench.open()
                    bench.focus_mode("strict")
                    passed &= bench.notification(refused=True)
                    bench.focus_mode("smart")
                    continue
                chrome.set_window_state(bench.target,
                                        "maximized" if mode == "maximised" else "normal")
                time.sleep(0.5)
                print(f"{mode}: chrome window", d.window("Voult spike page"))
                passed &= bench.series(mode, args.runs)
        finally:
            chrome.log.flush()
            with open(chrome.log_path, errors="replace") as f, open(os.path.join(out, "chrome.log"), "w") as g:
                g.write(f.read())
    sys.exit(0 if passed else 1)


if __name__ == "__main__":
    main()
