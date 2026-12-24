#!/usr/bin/env python3
"""Drives the GPUI spike in a private headless GNOME session.

    cargo build --release -j6 -p spike-gpui && python3 -B spikes/gpui/check.py

Output (screenshots, app log, AT-SPI dump, Orca log) goes to
/tmp/claude-1000/voult/m0-gpui/. Exits non-zero if any check fails.
"""

import os
import shutil
import signal
import statistics
import subprocess
import sys
import time
from datetime import datetime

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "scripts", "test-desktop"))
sys.dont_write_bytecode = True

from desktop import Desktop  # noqa: E402

import gi  # noqa: E402

gi.require_version("Atspi", "2.0")
from gi.repository import Atspi, GLib  # noqa: E402

OUT = "/tmp/claude-1000/voult/m0-gpui"
APP = os.path.join(ROOT, "target", "release", "spike-gpui")
TITLE = "Voult spike"
TYPED = "Abc123!@#xyzQRS-_=+[]{};:',.<>/?~`%^&*()"
PASTED = "Pasted-Clip.9"

failures = []


def check(ok, what, detail=""):
    print(("PASS " if ok else "FAIL ") + what + (f"  [{detail}]" if detail else ""))
    if not ok:
        failures.append(what)


def pump(seconds=0.4):
    """Sleeps while delivering AT-SPI events to this process."""
    end = time.time() + seconds
    while time.time() < end:
        while GLib.MainContext.default().iteration(False):
            pass
        time.sleep(0.01)


class Log:
    """The app's append-only log; `new()` returns lines since the last call."""

    def __init__(self, path):
        self.path, self.seen = path, 0

    def lines(self):
        try:
            with open(self.path) as f:
                return f.read().split("\n")[:-1]
        except FileNotFoundError:
            return []

    def new(self):
        lines = self.lines()
        new, self.seen = lines[self.seen:], len(lines)
        return new

    def last(self, prefix):
        return next((line[len(prefix):] for line in reversed(self.lines())
                     if line.startswith(prefix)), None)


def launch(d, name, **env):
    log = Log(os.path.join(OUT, name + ".log"))
    err = open(os.path.join(OUT, name + ".stderr"), "w")
    app = d.spawn([APP], env={"VOULT_SPIKE_LOG": log.path, **env}, stderr=err, stdout=err)
    d.wait_window(TITLE, 30, focused=True)
    time.sleep(1.0)
    return app, log


def stop(d, app):
    app.terminate()
    app.wait(5)
    d.wait(lambda: d.window(TITLE) is None)


def stats(values_us):
    ms = sorted(v / 1000 for v in values_us)
    if not ms:
        return "no samples"
    return "n=%d median=%.2f p95=%.2f worst=%.2f ms" % (
        len(ms), statistics.median(ms), ms[int(0.95 * (len(ms) - 1))], ms[-1])


def frame_report(label, lines):
    frames = [int(l.split()[1]) for l in lines if l.startswith("frame ")]
    print(f"  {label}: interval {stats([b - a for a, b in zip(frames, frames[1:])])}")
    print(f"  {label}: cpu      {stats([int(l.split()[1]) for l in lines if l.startswith('cpu ')])}")


def key_latency(lines):
    """Selection change to the start of the frame that shows it (non-animating runs)."""
    pending, out = None, []
    for line in lines:
        kind, *rest = line.split()
        if kind == "select":
            pending = int(rest[1])
        elif kind == "frame" and pending is not None:
            out.append(int(rest[0]) - pending)
            pending = None
    return out


def hold(d, keysym, seconds):
    d._input("NotifyKeyboardKeysym", "(ub)", keysym, True)
    time.sleep(seconds)
    d._input("NotifyKeyboardKeysym", "(ub)", keysym, False)


def scroll_and_hold(d, log, label):
    win = d.window(TITLE)
    d.move(win["x"] + win["w"] // 2, win["y"] + win["h"] // 2)
    time.sleep(0.3)
    log.new()
    bottom, events = 0, 0
    while bottom < 1000 and events < 2000:
        d.scroll(60)
        events += 1
        time.sleep(0.016)
        if events % 50 == 0:
            rows = log.last("rows ")
            bottom = int(rows.split()[1]) if rows else 0
    time.sleep(0.5)
    lines = log.new()
    bottom = max((int(l.split()[2]) for l in lines if l.startswith("rows ")), default=0)
    check(bottom == 1000, f"{label}: wheel reaches row 1000", f"last={bottom}, {events} events")
    frame_report(f"{label} wheel", lines)

    # Click a row (focuses the list), go to the top, then hold Down.
    d.click(win["x"] + win["w"] // 2, win["y"] + win["h"] // 2)
    d.key("Home")
    time.sleep(0.5)
    log.new()
    hold(d, 0xFF54, 8.0)
    time.sleep(0.5)
    lines = log.new()
    picked = [int(l.split()[1]) for l in lines if l.startswith("select ")]
    check(len(picked) >= 200 and picked == list(range(picked[0], picked[0] + len(picked))),
          f"{label}: held Down moves one row per repeat over 200+ rows", f"{len(picked)} rows")
    frame_report(f"{label} held Down", lines)
    return lines


def paint_times(lines):
    """Wall-clock time at which each frame finished painting."""
    out, began = [], None
    for line in lines:
        kind, *rest = line.split()
        if kind == "frame":
            began = int(rest[0])
        elif kind == "cpu" and began:
            out.append(began + int(rest[0]))
            began = None
    return out


def input_latency(d, log, label, key, count=60):
    """Key injection to the end of the paint it caused (presentation is up to a frame later)."""
    out = []
    for i in range(count):
        log.new()
        sent = time.time_ns() // 1000
        d.key(key)
        time.sleep(0.05 + (i % 7) * 0.003)  # drifts against the 60 Hz frame clock
        painted = paint_times(log.new())
        if painted:
            out.append(painted[0] - sent)
    check(len(out) == count, f"every {label} key press paints a frame", f"{len(out)}/{count}")
    print(f"  latency key to painted, {label}: {stats(out)}")


def press(d, *keysyms, mods=()):
    for sym in mods:
        d._input("NotifyKeyboardKeysym", "(ub)", sym, True)
    for sym in keysyms:
        d._input("NotifyKeyboardKeysym", "(ub)", sym, True)
        d._input("NotifyKeyboardKeysym", "(ub)", sym, False)
        time.sleep(0.15)
    for sym in mods:
        d._input("NotifyKeyboardKeysym", "(ub)", sym, False)


# -- phases ------------------------------------------------------------------

def input_and_frames(d):
    print("== typing, paste, button, window (accessibility off)")
    app, log = launch(d, "plain")
    print("  " + (log.last("gpu ") and "gpu " + log.last("gpu ") or "gpu: not reported"))
    d.screenshot(f"{OUT}/1-empty.png")

    began = time.time()
    d.type(TYPED, delay=0.002)
    took = time.time() - began
    time.sleep(0.3)
    check(log.last("secret=") == TYPED, "typed 40 characters arrive intact",
          f"{len(TYPED)} chars in {took * 1000:.0f} ms; got {log.last('secret=')!r}")
    for _ in range(3):
        d.key("BackSpace")
    time.sleep(0.3)
    check(log.last("secret=") == TYPED[:-3], "backspace removes three")
    d.eval("imports.gi.St.Clipboard.get_default().set_text("
           f"imports.gi.St.ClipboardType.CLIPBOARD, '{PASTED}\\n')")
    d.key("ctrl+v")
    time.sleep(0.5)
    check(log.last("secret=") == TYPED[:-3] + PASTED, "paste appends, newline dropped",
          repr(log.last("secret=")))
    d.screenshot(f"{OUT}/2-typed.png")
    for combo in ("ctrl+c", "ctrl+x", "ctrl+z"):
        d.key(combo)
    time.sleep(0.3)
    clip = read_clipboard(d)
    check(clip == PASTED + "\n" and log.last("secret=") == TYPED[:-3] + PASTED,
          "no copy, cut or undo", f"clipboard={clip!r}")
    d.key("ctrl+BackSpace")
    time.sleep(0.3)
    check(log.last("secret=") == "", "ctrl+backspace wipes the field")

    # Tab order: field -> list -> button -> field.
    d.key("Tab")
    d.key("Down")
    time.sleep(0.3)
    check((log.last("select ") or "").split()[:1] == ["1"], "Tab reaches the list; Down selects")
    d.screenshot(f"{OUT}/3-list.png")
    d.key("Tab")
    time.sleep(0.3)
    d.screenshot(f"{OUT}/4-button.png")
    d.key("Return")
    time.sleep(0.3)
    d.key("space")
    time.sleep(0.3)
    check(log.last("click ") == "2", "Tab reaches the button; Return and Space press it",
          log.last("click "))
    win = d.window(TITLE)
    d.click(win["x"] + 60, win["y"] + win["h"] - 45)
    time.sleep(0.3)
    check(log.last("click ") == "3", "pointer presses the button", log.last("click "))

    lines = scroll_and_hold(d, log, "a11y off")
    print(f"  a11y off: key to frame {stats(key_latency(lines))}")
    d.screenshot(f"{OUT}/5-scrolled.png")

    log.new()
    d.key("ctrl+w")
    d.wait(lambda: d.window(TITLE) is None, 5)
    check(app.poll() is None, "process stays alive with no window")
    w = d.wait_window(TITLE, 5, focused=True)
    check(w["focused"], "a fresh window opens from a timer and is focused")
    stop(d, app)

    app, log = launch(d, "animate", VOULT_SPIKE_ANIMATE="1")
    log.new()
    time.sleep(3)
    frame_report("a11y off, idle animation", log.new())
    scroll_and_hold(d, log, "a11y off, animating")
    stop(d, app)


def layouts_and_im(d):
    """Dead keys, non-Latin layouts and the input method state, on the private session."""
    print("== keyboard layouts and input method")
    app, log = launch(d, "im", WAYLAND_DEBUG="1")
    d.type("ab")
    for _ in range(3):  # leave the field and come back
        d.key("Tab")
    time.sleep(0.5)
    with open(f"{OUT}/im.stderr", errors="replace") as f:
        calls = [l.rsplit(".", 1)[1].strip() for l in f
                 if "-> zwp_text_input_v3" in l and (".enable()" in l or ".disable()" in l)]
    check(calls[-1:] == ["disable()"], "input method ends up disabled on the field", calls)
    stop(d, app)

    # us+intl has dead keys; Cyrillic and German have letters outside US ASCII.
    cases = (("us+intl", (0xFE51, ord("e"), 0xFE51, ord("x"), 0xFE51, 0x20), "\u00e9\u00b4x'"),
             ("ru", (0x6C6, 0x6D9, ord("1")), "\u0444\u044b1"),
             ("de", (0xFC, ord("@"), 0xFE52, ord("o")), "\u00fc@\u00f4"))
    sources = ["gsettings", "set", "org.gnome.desktop.input-sources", "sources"]
    try:
        for layout, keys, want in cases:
            d.spawn(sources + [f"[('xkb','{layout}')]"]).wait(10)
            time.sleep(1.5)
            app, log = launch(d, "layout-" + layout)
            press(d, *keys)
            time.sleep(0.5)
            check(log.last("secret=") == want, f"{layout}: typed text arrives composed",
                  repr(log.last("secret=")))
            if layout == "ru":
                d.eval("imports.gi.St.Clipboard.get_default().set_text("
                       "imports.gi.St.ClipboardType.CLIPBOARD, 'p')")
                press(d, 0x6CD, mods=(0xFFE3,))  # the V key types Cyrillic "em" here
                time.sleep(0.5)
                check(log.last("secret=") == want + "p", "ru: Ctrl+V still pastes",
                      repr(log.last("secret=")))
            stop(d, app)
    finally:
        d.spawn(sources + ["[('xkb','us')]"]).wait(10)
        time.sleep(1.0)


def maximized(d):
    print("== maximized window: input latency and frames")
    app, log = launch(d, "max")
    maximize(d)
    input_latency(d, log, "typing", "x")
    d.key("Tab")
    input_latency(d, log, "Down", "Down")
    stop(d, app)
    app, log = launch(d, "max-animate", VOULT_SPIKE_ANIMATE="1")
    maximize(d)
    scroll_and_hold(d, log, "maximized, animating")
    d.screenshot(f"{OUT}/6-maximized.png")
    stop(d, app)


def maximize(d):
    d.eval("global.get_window_actors().map(a => a.meta_window)"
           f".find(w => w.get_title() === '{TITLE}').maximize()")
    time.sleep(1.0)
    win = d.window(TITLE)
    print(f"  window {win['w']}x{win['h']}")


def read_clipboard(d):
    d.eval("imports.gi.St.Clipboard.get_default().get_text("
           "imports.gi.St.ClipboardType.CLIPBOARD, (c, t) => { global._clip = t; })")
    time.sleep(0.3)
    return d.eval("global._clip")


def start_a11y(d):
    """Turns accessibility on inside the private session and points pyatspi at it."""
    d.spawn(["/usr/libexec/at-spi-bus-launcher", "--launch-immediately"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    address = d.wait(lambda: d.call("org.a11y.Bus", "/org/a11y/bus", "org.a11y.Bus",
                                    "GetAddress")[0])
    for prop in ("IsEnabled", "ScreenReaderEnabled"):
        d.call("org.a11y.Bus", "/org/a11y/bus", "org.freedesktop.DBus.Properties", "Set",
               "(ssv)", "org.a11y.Status", prop, GLib.Variant("b", True))
    # Atspi reads the environment: it must never see the real session's buses.
    os.environ.clear()
    os.environ.update(d.env, AT_SPI_BUS_ADDRESS=address)
    assert address.find(d.root) >= 0 or "/run/user/" not in address, address
    Atspi.init()


def walk(node, depth=0):
    yield node, depth
    for i in range(node.get_child_count()):
        child = node.get_child_at_index(i)
        if child is not None:
            yield from walk(child, depth + 1)


def find_frame():
    desktop = Atspi.get_desktop(0)
    desktop.clear_cache()
    for i in range(desktop.get_child_count()):
        app = desktop.get_child_at_index(i)
        for j in range(app.get_child_count() if app else 0):
            frame = app.get_child_at_index(j)
            if frame and frame.get_name() == TITLE:
                frame.clear_cache()
                return frame
    return None


def describe(node):
    states = node.get_state_set()
    flags = [name for name, state in (("focused", Atspi.StateType.FOCUSED),
                                      ("selected", Atspi.StateType.SELECTED))
             if states.contains(state)]
    attrs = node.get_attributes() or {}
    extra = {k: v for k, v in attrs.items() if k in ("posinset", "setsize")}
    return f"{node.get_role_name()} {node.get_name()!r} {' '.join(flags)} {extra or ''}".rstrip()


def accessibility(d):
    print("== AT-SPI (accessibility on)")
    start_a11y(d)
    events = []
    listener = Atspi.EventListener.new(
        lambda e: e.detail1 == 1 and events.append(describe(e.source)))
    listener.register("object:state-changed:focused")
    app, log = launch(d, "a11y")
    d.type("sekret-XYZ", delay=0.01)
    pump(1)
    frame = d.wait(find_frame, 10)
    nodes = [n for n, _ in walk(frame)]
    dump = "\n".join("  " * depth + describe(n) for n, depth in walk(frame))
    with open(f"{OUT}/atspi-tree.txt", "w") as f:
        f.write(dump + "\n")
    print("\n".join(dump.split("\n")[:8]))

    field = next((n for n in nodes if n.get_role() == Atspi.Role.PASSWORD_TEXT), None)
    check(field is not None and field.get_name() == "Master password",
          "field is 'password text' named 'Master password'")
    if field:
        exposed = [field.get_name(), field.get_description(), str(field.get_attributes())]
        if field.get_text_iface():
            exposed.append(Atspi.Text.get_text(field, 0, -1))
        check(not any("sekret" in (s or "") for s in exposed) and "sekret" not in dump,
              "typed characters are not exposed anywhere",
              f"text iface={field.get_text_iface() is not None}")
    rows = [n for n in nodes if n.get_role() == Atspi.Role.LIST_ITEM]
    check(rows and all(r.get_name().startswith("Login ") for r in rows),
          "rows are named list items", f"{len(rows)} of 1000 in the tree (virtualised)")
    check(any(n.get_role() == Atspi.Role.LIST_BOX and n.get_name() == "Items" for n in nodes),
          "list box named 'Items'")
    check(any(n.get_role() == Atspi.Role.BUTTON and n.get_name() == "Copy password"
              for n in nodes), "button named 'Copy password'")

    events.clear()
    for key in ("Tab", "Down", "Down", "Tab", "Tab"):
        d.key(key)
        pump()
    print("  focus events: " + " | ".join(events))
    for i, want in enumerate(("list item 'Login 0001'", "list item 'Login 0002'",
                              "list item 'Login 0003'", "button 'Copy password'",
                              "password text 'Master password'")):
        check(i < len(events) and events[i].startswith(want), f"focus event {i + 1}: {want}")
    check(len(events) > 2 and "selected" in events[2] and "'posinset': '3'" in events[2]
          and "'setsize': '1000'" in events[2], "row reports selected, posinset 3 of 1000")
    listener.deregister("object:state-changed:focused")

    lines = scroll_and_hold(d, log, "a11y on")
    print(f"  a11y on: key to frame {stats(key_latency(lines))}")
    stop(d, app)
    app, log = launch(d, "a11y-animate", VOULT_SPIKE_ANIMATE="1")
    scroll_and_hold(d, log, "a11y on, animating")
    stop(d, app)


def orca(d):
    print("== Orca (speech to debug log only)")
    debug = f"{OUT}/orca-debug.log"
    out = open(f"{OUT}/orca.stderr", "w")
    # A speech system that does not exist plus a dead speechd address: nothing can make sound.
    reader = d.spawn(["orca", "--replace", "--debug-file", debug, "--speech-system", "none"],
                     env={"SPEECHD_ADDRESS": "unix_socket:/nonexistent", "SPEECHD_CMD": "/bin/false"},
                     stdout=out, stderr=out)
    time.sleep(6)
    if reader.poll() is not None:
        check(False, "Orca runs headless", f"exit {reader.returncode}, see {OUT}/orca.stderr")
        return
    # Orca buffers its debug file, so note when each action happened and split the
    # timestamped log after it exits.
    steps = []

    def step(label, action, seconds=3.0):
        steps.append((label, datetime.now().strftime("%H:%M:%S.%f")))
        action()
        time.sleep(seconds)

    app = log = None

    def open_app():
        nonlocal app, log
        app, log = launch(d, "orca")

    def held_down():
        log.new()
        hold(d, 0xFF54, 4.0)
        time.sleep(0.5)
        lines = log.new()
        print(f"  Orca running, held Down: {sum(l.startswith('select ') for l in lines)} rows")
        frame_report("Orca running, held Down", lines)

    step("open window", open_app)
    step("type qzj", lambda: d.type("qzj", delay=0.2))
    step("Tab to list", lambda: d.key("Tab"))
    step("Down 1", lambda: d.key("Down"))
    step("Down 2", lambda: d.key("Down"))
    step("Tab to button", lambda: d.key("Tab"))
    step("Tab to field", lambda: d.key("Tab"))
    step("Tab back to list", lambda: d.key("Tab"))
    step("hold Down", held_down, 4.0)
    steps.append(("end", datetime.now().strftime("%H:%M:%S.%f")))
    reader.send_signal(signal.SIGINT)
    reader.wait(15)
    stop(d, app)

    spoken = [(line[:15], line.split("SPEECH OUTPUT: '", 1)[1].rsplit("' {", 1)[0])
              for line in Log(debug).lines() if "SPEECH OUTPUT: '" in line]
    said = {}
    for (label, start), (_, stop_at) in zip(steps, steps[1:]):
        said[label] = [text for at, text in spoken if start <= at < stop_at]
        print(f"  {label}: {said[label]}")

    def heard(label, text):
        return any(text in s for s in said[label])

    check(heard("open window", "Master password") and heard("open window", "password text"),
          "Orca announces the field")
    check(not set(said["type qzj"]) & set("qzj"), "Orca does not echo typed characters")
    check(heard("Tab to list", "Login 0001"), "Orca announces the first row")
    check(heard("Down 1", "Login 0002"), "Orca announces row 2")
    check(heard("Down 2", "Login 0003"), "Orca announces row 3")
    check(heard("Tab to button", "Copy password"), "Orca announces the button")
    check(heard("Tab to field", "Master password"), "Orca announces the field again")
    last = f"Login {int((log.last('select ') or '0').split()[0]) + 1:04}"
    check(heard("hold Down", last), "after held Down, Orca has caught up to the last row", last)
    check(said["open window"][-2:] == ["Master password", "password text."],
          "the field is the last thing Orca says on open")


def main():
    os.makedirs(OUT, exist_ok=True)
    for name in os.listdir(OUT):
        if name.endswith((".log", ".png", ".stderr", ".txt")):
            os.unlink(os.path.join(OUT, name))
    shutil.rmtree(f"{OUT}/d", ignore_errors=True)
    phases = {"input": input_and_frames, "layouts": layouts_and_im, "max": maximized,
              "a11y": accessibility, "orca": orca}
    wanted = sys.argv[1:] or list(phases)
    with Desktop(root=f"{OUT}/d") as d:
        # Desktop.move() pushes the pointer through the top-left corner, which would
        # toggle the overview every second time and swallow the input.
        d.eval("Main.layoutManager.hotCorners.forEach(c => c?.destroy()); "
               "Main.layoutManager.hotCorners = []")
        # The first key and pointer events create the virtual devices and can be lost.
        d.key("shift")
        d.move(200, 400)
        time.sleep(0.5)
        for name in wanted:
            if name == "orca" and "a11y" not in wanted:
                start_a11y(d)
            phases[name](d)
    print(f"{len(failures)} failed" + (": " + "; ".join(failures) if failures else ""))
    sys.exit(bool(failures))


if __name__ == "__main__":
    main()
