#!/usr/bin/env python3
"""Every window by keyboard, at the normal size, at 640x480 and with 200% text.

On each screen Tab goes round once. Every control drawn (by its AT-SPI role)
must be reached, be on screen while it has the keyboard, and nothing may stick
out of the window sideways.

    cargo build -p voult-app
    python3 -B scripts/test-desktop/test_keyboard.py [normal|small|large] [screen ...]
"""

import os
import subprocess
import sys
import time
import traceback

sys.dont_write_bytecode = True

import test_app as app  # noqa: E402
from desktop import Desktop  # noqa: E402
from test_app import click, find, nodes, wait_node  # noqa: E402

# What the keyboard must reach. Rows of a list are moved through with arrows.
CONTROLS = {"button", "push button", "toggle button", "check box", "radio button",
            "entry", "password text", "list box", "link"}

# The search field's "Clear" is a pointer shortcut for Esc; the walk proves that
# Esc does the same.

# Drawn but disabled until something is typed or chosen, by screen.
DISABLED = {
    "name": {"Continue"},
    "unlock": {"Unlock"},
    "unlock-window": {"Unlock"},
    "change-password": {"Change password"},
    "export": {"Export\u2026"},
    "remove-here": {"Remove from this computer"},
    "settings": {"Rename"},
    "take-back": {"Take back control"},
}


def window_rect(d, title):
    """The visible frame in the surface's coordinates."""
    return d.eval(
        "(() => { const w = global.get_window_actors().map(a => a.meta_window)"
        ".find(w => w.get_title() === %r); const f = w.get_frame_rect(), b = w.get_buffer_rect();"
        "return {x: f.x - b.x, y: f.y - b.y, w: f.width, h: f.height}; })()" % title)


def extents(d, node):
    r = node.get_component_iface().get_extents(app.atspi(d).CoordType.WINDOW)
    return r.x, r.y, r.width, r.height


def under(node, depth=0):
    """(role, name, node) of a subtree."""
    if node is None or depth > 30:
        return
    try:
        yield node.get_role_name(), node.get_name() or "", node
        for i in range(node.get_child_count()):
            yield from under(node.get_child_at_index(i), depth + 1)
    except Exception:  # a node that went away
        return


def scope(d):
    """The top dialog's subtree if one is open, else everything."""
    everything = nodes(d)
    dialogs = [n for r, _, n in everything if r == "dialog"]
    return list(under(dialogs[-1])) if dialogs else everything


def drawn(d):
    out = []
    for role, name, node in scope(d):
        if role in CONTROLS:
            out.append((role, name, node))
    return out


def walk(d, screen, title="Voult"):
    """Tab round the screen once; returns what is wrong."""
    time.sleep(0.6)
    reached, wrong = [], []
    frame = window_rect(d, title)
    for _ in range(120):
        d.key("Tab")
        time.sleep(0.12)
        got = app.focused(d)
        if not got:
            continue
        role, name, node = got
        if role in ("list item", "option"):
            role, name = "list box", "Items"
            node = next(n for r, _, n in nodes(d) if r == "list box")
        if (role, name) in [(r, n) for r, n, _ in reached] and any(node == x for _, _, x in reached):
            break
        reached.append((role, name, node))
        if role in CONTROLS:
            x, y, w, h = extents(d, node)
            if (x < frame["x"] - 1 or y < frame["y"] - 1
                    or x + w > frame["x"] + frame["w"] + 1 or y + h > frame["y"] + frame["h"] + 1):
                wrong.append("off screen while focused: %s %r at %s, window %s"
                             % (role, name, (x, y, w, h), frame))
    have = [n for _, _, n in reached]
    for role, name, node in drawn(d):
        if not any(node == other for other in have):
            if name in DISABLED.get(screen, ()) or name == "Clear":
                continue
            wrong.append("never reached: %s %r" % (role, name))
        x, _, w, _ = extents(d, node)
        if x < frame["x"] - 1 or x + w > frame["x"] + frame["w"] + 1:
            wrong.append("sticks out sideways: %s %r (%d..%d, window %d wide)"
                         % (role, name, x, x + w, frame["w"]))
    for role, name, node in scope(d):
        if role == "label":
            x, _, w, h = extents(d, node)
            if h and (x < frame["x"] - 1 or x + w > frame["x"] + frame["w"] + 1):
                wrong.append("text sticks out sideways: %r" % name)
    if any(name == "Clear" for _, name, _ in drawn(d)):
        for _ in range(4):
            d.key("Escape")
            time.sleep(0.3)
        if find(d, "Clear", "button"):
            wrong.append("Esc does not clear the search")
    return wrong


def press(d, name):
    """By keyboard, so that it works wherever the control is scrolled to."""
    app.tab_to(d, name, most=120)
    d.key("Return")
    time.sleep(0.3)


def shrink(d, title):
    d.eval("const w = global.get_window_actors().map(a => a.meta_window)"
           ".find(w => w.get_title() === %r); w.unmaximize(3);"
           "w.move_resize_frame(true, 100, 80, 640, 480); true" % title)
    time.sleep(0.8)


# -- screens ---------------------------------------------------------------
# Each is (daemon state, extra arguments, steps to get there).


def open_first_item(d):
    d.type("bank")
    time.sleep(0.3)
    d.key("Down")
    d.key("Return")
    wait_node(d, "Edit", "button")


def editor(d):
    d.key("ctrl+n")
    wait_node(d, "New item")


def settings(d):
    press(d, "Settings")
    wait_node(d, "Lock after 15 min")


def in_settings(button, shows):
    def steps(d):
        settings(d)
        press(d, button)
        wait_node(d, shows)

    return steps


def devices(d):
    press(d, "Devices")
    wait_node(d, "Add a computer", "button")


def device_dialog(button):
    def steps(d):
        devices(d)
        press(d, button)
        wait_node(d, "Cancel", "button")

    return steps


def forgot(d):
    press(d, "Forgot password?")
    wait_node(d, "Use recovery file", "button")


def remove_here(d):
    forgot(d)
    press(d, "Remove from this computer\u2026")
    wait_node(d, "Cancel", "button")


def create(d):
    press(d, "Create a new vault")
    wait_node(d, "Continue", "button")


def join(d):
    press(d, "I already have Voult on another computer")
    wait_node(d, "Connect over this network", "button")


def restore(d):
    press(d, "Restore from a recovery file")
    wait_node(d, "Restore your vault")


def new_folder(d):
    press(d, "New folder")
    wait_node(d, "Create folder", "button")


def trash(d):
    press(d, "Trash, 2")
    wait_node(d, "Old mail, sam@example.com")


def take_back(d):
    settings(d)
    press(d, "Take back control\u2026")
    wait_node(d, "Choose file\u2026", "button")


def start_over(d):
    press(d, "Start over\u2026")
    wait_node(d, "Delete and start over", "button")


def nothing(_):
    pass


SCREENS = {
    "welcome": ("none", [], nothing),
    "name": ("none", [], create),
    "join": ("none", [], join),
    "restore": ("none", [], restore),
    "unlock": ("locked", [], nothing),
    "forgot": ("locked", [], forgot),
    "remove-here": ("locked", [], remove_here),
    "items": ("unlocked", [], nothing),
    "details": ("unlocked", [], open_first_item),
    "editor": ("unlocked", [], editor),
    "new-folder": ("unlocked", [], new_folder),
    "trash": ("unlocked", [], trash),
    "devices": ("unlocked", [], devices),
    "rename-device": ("unlocked", [], device_dialog("Rename Desktop in the study")),
    "remove-device": ("unlocked", [], device_dialog("Remove Desktop in the study")),
    "settings": ("unlocked", ["--sync", "synced"], settings),
    "change-password": ("unlocked", [], in_settings("Change master password\u2026", "Cancel")),
    "replace-recovery": ("unlocked", [], in_settings("Replace recovery file\u2026", "I have it")),
    "take-back": ("unlocked", [], take_back),
    "export": ("unlocked", [], in_settings("Export\u2026", "Cancel")),
    "import": ("unlocked", [], in_settings("Import\u2026", "Cancel")),
    "join-dialog": ("unlocked", ["--join-prompt"], nothing),
    "browser-dialog": ("unlocked", ["--browser-prompt"], nothing),
    "removed": ("removed", [], nothing),
    "start-over": ("removed", [], start_over),
}

# Windows of their own: (daemon state, arguments, app arguments, title).
SMALL_WINDOWS = {
    "unlock-window": ("locked", [], ["--unlock"], "Unlock Voult"),
    "join-window": ("unlocked", ["--join-prompt"], ["--prompt"], "Voult request"),
    "browser-window": ("unlocked", ["--browser-prompt"], ["--prompt"], "Voult request"),
}

SIZES = ("normal", "small", "large")


def scale_text(d, factor):
    subprocess.run(["gsettings", "set", "org.gnome.desktop.interface", "text-scaling-factor",
                    str(factor)], env=d.env, check=True)


def main():
    sizes = [a for a in sys.argv[1:] if a in SIZES] or SIZES
    only = [a for a in sys.argv[1:] if a not in SIZES]
    os.makedirs(app.OUT, exist_ok=True)
    failed = []
    with Desktop() as d:
        subprocess.run(["gdbus", "call", "--session", "--dest", "org.a11y.Bus", "--object-path",
                        "/org/a11y/bus", "--method", "org.freedesktop.DBus.Properties.Set",
                        "org.a11y.Status", "IsEnabled", "<true>"],
                       env=d.env, check=True, stdout=subprocess.DEVNULL)
        for size in sizes:
            scale_text(d, 2.0 if size == "large" else 1.0)
            for screen in [*SCREENS, *SMALL_WINDOWS]:
                if only and screen not in only:
                    continue
                name = "%s-%s" % (size, screen)
                daemon = None
                try:
                    if screen in SCREENS:
                        state, extra, steps = SCREENS[screen]
                        args, title = [], "Voult"
                    else:
                        state, extra, args, title = SMALL_WINDOWS[screen]
                        steps = nothing
                    app.shutil.rmtree(os.path.join(d.env["XDG_RUNTIME_DIR"], "voult"),
                                      ignore_errors=True)
                    daemon = app.Daemon(d, "fake", state, list(extra))
                    daemon.app(*args, title="^%s$" % title)
                    if size == "small" and screen in SCREENS:
                        shrink(d, title)
                    if size == "large":
                        time.sleep(0.8)
                        # The text really is larger, or this run proves nothing.
                        heights = [extents(d, n)[3] for r, got, n in nodes(d)
                                   if got == "Close" and r == "button"]
                        assert heights and max(heights) >= 56, ("text was not scaled", heights)
                        if screen in SMALL_WINDOWS:
                            # Twice as large too, but never past the screen.
                            w = d.window(title)
                            assert w["w"] >= 700 and w["y"] + w["h"] <= d.size[1], w
                    steps(d)
                    wrong = walk(d, screen, title)
                    d.screenshot("%s/key-%s.png" % (app.OUT, name))
                    if wrong:
                        failed.append(name)
                        print("FAIL", name, flush=True)
                        for line in wrong:
                            print("    " + line, flush=True)
                    else:
                        print("PASS", name, flush=True)
                except Exception:
                    failed.append(name)
                    print("FAIL", name, flush=True)
                    traceback.print_exc()
                    d.screenshot("%s/key-%s.png" % (app.OUT, name))
                finally:
                    if daemon:
                        daemon.stop()
                        d.wait(lambda: not d.windows(), 10)
    print("%d failed" % len(failed) if failed else "all passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
