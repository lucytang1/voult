#!/usr/bin/env python3
"""The items screens (list, details, editor, folders, trash), driven with real
keys and pointer events against the fake daemon in the private GNOME session.

    cargo build -p voult-app
    python3 -B scripts/test-desktop/test_items.py            # all
    python3 -B scripts/test-desktop/test_items.py edit trash # some
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import traceback

sys.dont_write_bytecode = True
os.environ.setdefault("VOULT_TEST_OUT", "/tmp/claude-1000/voult/m3-items/tests")

from desktop import Desktop  # noqa: E402
from test_app import OUT, Daemon, Skip, atspi, click, find, gone, names, nodes, wait_node  # noqa: E402

GITHUB_PASSWORD = "pw-00-Xy7!quartz"


def start(d, run, *args, small=False, **env):
    daemon = run("unlocked", *args)
    daemon.app(**env)
    # One pane at a time: opening an item takes Enter, the list a step back.
    d.narrow = small
    if small:
        d.eval("const w = global.get_window_actors()[0].meta_window; w.unmaximize(3);"
               "w.move_resize_frame(true, 100, 80, 640, 480); true")
        time.sleep(0.5)
    wait_node(d, "Lock", "button")
    return daemon


def confirm(d, name):
    """Clicks the dialog's button: the one added last, over the window."""
    wait_node(d, name, "button")
    node = [n for r, got, n in nodes(d) if (r, got) == ("button", name)][-1]
    rect = node.get_component_iface().get_extents(atspi(d).CoordType.WINDOW)
    w = d.eval("(() => { const r = global.get_window_actors()[0].meta_window.get_buffer_rect();"
               "return {x: r.x, y: r.y}; })()")
    d.click(w["x"] + rect.x + rect.width // 2, w["y"] + rect.y + rect.height // 2)


def double(d, name, role="button", gap=0.15):
    """Two real clicks, as an impatient or habitual double click makes them."""
    node = wait_node(d, name, role)
    rect = node.get_component_iface().get_extents(atspi(d).CoordType.WINDOW)
    w = d.eval("(() => { const r = global.get_window_actors()[0].meta_window.get_buffer_rect();"
               "return {x: r.x, y: r.y}; })()")
    d.click(w["x"] + rect.x + rect.width // 2, w["y"] + rect.y + rect.height // 2)
    time.sleep(gap)
    for down in (True, False):
        d._input("NotifyPointerButton", "(ib)", 0x110, down)


def item_id(daemon, title, where="items"):
    return next(r["id"] for r in daemon.request({"do": "list"})[where] if r["title"] == title)


def open_item(d, query, title):
    """Searches and moves into the results, as a user would."""
    d.key("ctrl+f")
    d.key("ctrl+a")
    d.type(query)
    time.sleep(0.2)
    d.key("Down")
    if d.narrow:
        time.sleep(0.2)
        d.key("Return")
    wait_node(d, title, "label")


def clipboard(d):
    d.eval("global._clip = null; imports.gi.St.Clipboard.get_default()"
           ".get_text(1, (c, t) => { global._clip = t; }); true")
    time.sleep(0.2)
    return d.eval("global._clip")


def focused(d):
    """The name of the node that has keyboard focus."""
    api = atspi(d)
    return [n for _, n, node in nodes(d)
            if node.get_state_set().contains(api.StateType.FOCUSED)]


def tab_to(d, name, limit=40, key="Tab"):
    for _ in range(limit):
        if name in focused(d):
            return
        d.key(key)
        time.sleep(0.1)
    raise AssertionError("cannot reach %r with %s; focus is %r" % (name, key, focused(d)))


def no_secret(d, *secrets):
    api = atspi(d)
    for role, name, node in nodes(d):
        text = node.get_text_iface()
        value = api.Text.get_text(node, 0, -1) if text else ""
        for secret in secrets:
            assert secret not in name and secret not in (value or ""), (role, name, value)


def github_row(daemon):
    """One computer cannot make two versions, so the real vault has none."""
    return "GitHub, sam@example.com" + (", two versions" if daemon.kind == "fake" else "")


def needs_two_versions(daemon):
    if daemon.kind == "real":
        raise Skip("two versions need two computers")


# -- tests ----------------------------------------------------------------


def test_browse(d, run):
    """Nothing is selected until Down; secrets are fetched only when asked."""
    daemon = start(d, run)
    wait_node(d, "All items, 39")
    wait_node(d, "Nothing selected")
    d.screenshot(OUT + "/list.png")
    open_item(d, "github", "GitHub")
    wait_node(d, "Reveal password", "button")
    assert not daemon.seen("reveal"), daemon.seen("reveal")
    d.screenshot(OUT + "/details.png")

    # Ctrl+C in the list copies the password; nothing shows it.
    d.key("ctrl+c")
    d.wait(lambda: clipboard(d) == GITHUB_PASSWORD, 5)
    d.wait(lambda: daemon.seen("copied"), 5)
    d.key("ctrl+shift+c")
    d.wait(lambda: clipboard(d) == "sam@example.com", 5)
    click(d, "Copy password", "button")
    d.wait(lambda: clipboard(d) == GITHUB_PASSWORD, 5)

    click(d, "Reveal password", "button")
    wait_node(d, "Hide password", "button")
    no_secret(d, GITHUB_PASSWORD, "quartz", "Recovery codes")
    d.screenshot(OUT + "/revealed.png")
    click(d, "Reveal notes", "button")
    wait_node(d, "Hide notes", "button")
    no_secret(d, "Recovery codes")

    # Another item: hidden again, and still hidden on the way back.
    open_item(d, "bank", "Bank")
    open_item(d, "github", "GitHub")
    wait_node(d, "Reveal password", "button")
    assert not find(d, "Hide password")


def test_auto_hide(d, run):
    """A revealed password hides after 30 s."""
    start(d, run)
    open_item(d, "bank", "Bank")
    click(d, "Reveal password", "button")
    wait_node(d, "Hide password", "button")
    time.sleep(27)
    assert find(d, "Hide password")
    wait_node(d, "Reveal password", "button", timeout=8)


def test_two_versions(d, run):
    daemon = start(d, run)
    needs_two_versions(daemon)
    open_item(d, "github", "GitHub")
    wait_node(d, "Two versions of this password")
    click(d, "Reveal version from Desktop", "button")
    wait_node(d, "Hide version from Desktop", "button")
    no_secret(d, "rival-Pa55word")
    d.screenshot(OUT + "/two-versions.png")
    click(d, "Copy version from Desktop", "button")
    d.wait(lambda: clipboard(d) == "rival-Pa55word", 5)
    click(d, "Use this one, version from Desktop", "button")
    gone(d, "Two versions of this password")
    assert daemon.seen("use_version")[0]["version"] == 1


def test_history(d, run):
    daemon = start(d, run)
    open_item(d, "github", "GitHub")
    click(d, "History", "button")
    wait_node(d, "History of GitHub")
    d.screenshot(OUT + "/history.png")
    click(d, "Reveal password 3", "button")
    wait_node(d, "Hide password 3", "button")
    no_secret(d, "old-password")
    click(d, "Restore password 3", "button")
    d.wait(lambda: daemon.seen("use_version"), 5)
    assert daemon.seen("use_version")[0]["version"] == 2
    d.key("Escape")
    wait_node(d, "Edit", "button")


def test_edit(d, run):
    """Only changed fields are sent; the password is not fetched to edit."""
    daemon = start(d, run)
    open_item(d, "bank", "Bank")
    d.key("ctrl+e")
    wait_node(d, "Edit item")
    d.screenshot(OUT + "/editor.png")
    d.key("Tab")  # from Name to Username
    d.type("x")
    d.key("ctrl+s")
    wait_node(d, "Edit", "button")
    assert daemon.seen("save")[-1]["fields"] == ["username"], daemon.seen("save")
    assert not daemon.seen("reveal")
    wait_node(d, "sam.wx")

    # Nothing changed: nothing is sent.
    d.key("ctrl+e")
    wait_node(d, "Edit item")
    d.key("Return")
    wait_node(d, "Edit", "button")
    assert len(daemon.seen("save")) == 1

    d.key("ctrl+e")
    click(d, "Change password", "button")
    wait_node(d, "Password", "password text")
    d.type("brand new secret")
    wait_node(d, "Strength: Strong")
    no_secret(d, "brand new secret")
    click(d, "Add website", "button")
    d.type("second.example")
    click(d, "Add sign-in", "button")
    click(d, "Sign-in 1 provider", "button")
    d.key("Down")
    d.key("Down")
    d.key("Return")
    wait_node(d, "Sign-in 1 provider", "button")
    d.screenshot(OUT + "/editor-changed.png")
    click(d, "Save", "button")
    wait_node(d, "Edit", "button")
    assert daemon.seen("save")[-1]["fields"] == ["password", "sso", "urls"], daemon.seen("save")[-1]
    wait_node(d, "https://second.example")
    wait_node(d, "Sign in with GitHub")


def test_notes(d, run):
    """Editing fetches the notes, and Tab leaves them."""
    daemon = start(d, run)
    open_item(d, "library card", "Library card")
    wait_node(d, "Reveal notes", "button")
    assert not daemon.seen("reveal")
    d.key("ctrl+e")
    wait_node(d, "Notes")
    d.wait(lambda: daemon.seen("reveal"), 5)
    time.sleep(0.3)
    tab_to(d, "Notes")
    d.type("more ")
    # Notes are secret: a copy goes through the daemon, which clears it later.
    d.key("ctrl+a")
    d.key("ctrl+c")
    d.wait(lambda: daemon.seen("copied"), 5)
    d.wait(lambda: "Line one" in (clipboard(d) or ""), 5, step=0.2)
    text = clipboard(d)
    assert "more " in text, text
    assert daemon.seen("copied")[-1]["sha256"] == hashlib.sha256(text.encode()).hexdigest()
    d.key("ctrl+x")
    d.wait(lambda: len(daemon.seen("copied")) == 2, 5)
    d.key("ctrl+v")
    tab_to(d, "Folder, Personal")
    d.screenshot(OUT + "/note-editor.png")
    d.key("ctrl+s")
    wait_node(d, "Edit", "button")
    assert daemon.seen("save")[-1]["fields"] == ["notes"], daemon.seen("save")


def test_notes_menu_copy(d, run):
    """Copy from the notes' right-click menu is cleared later too."""
    daemon = start(d, run)
    open_item(d, "library card", "Library card")
    wait_node(d, "Reveal notes", "button")
    d.key("ctrl+e")
    wait_node(d, "Notes")
    d.wait(lambda: daemon.seen("reveal"), 5)
    time.sleep(0.3)
    tab_to(d, "Notes")
    d.key("ctrl+a")
    node = find(d, "Notes")
    rect = node.get_component_iface().get_extents(atspi(d).CoordType.WINDOW)
    w = d.eval("(() => { const r = global.get_window_actors()[0].meta_window.get_buffer_rect();"
               "return {x: r.x, y: r.y}; })()")
    # On the selected words; elsewhere the click would drop the selection.
    d.click(w["x"] + rect.x + 20, w["y"] + rect.y + 8, button=0x111)
    time.sleep(0.8)
    d.screenshot(OUT + "/notes-menu.png")
    click(d, "Copy")
    d.wait(lambda: daemon.seen("copied"), 5)


def test_new(d, run):
    daemon = start(d, run, small=True)
    d.key("ctrl+n")
    wait_node(d, "New item")
    d.type("Zoo pass")
    d.key("Tab")
    d.type("keeper")
    click(d, "Generate", "button")
    wait_node(d, "20 characters")
    wait_node(d, "Strength: Strong")
    click(d, "Longer", "button")
    wait_node(d, "24 characters")
    d.screenshot(OUT + "/generator-small.png")
    click(d, "Save", "button")
    wait_node(d, "All items, 40")
    wait_node(d, "Zoo pass", "label")
    assert daemon.seen("save")[-1]["fields"] == ["password", "title", "username"]

    d.key("ctrl+n")
    click(d, "Note", "button")
    wait_node(d, "Note, chosen", "button")
    assert not find(d, "Username")
    click(d, "Save", "button")
    wait_node(d, "Give it a name first.")
    tab_to(d, "Name", key="Tab")
    d.type("Shed code")
    d.key("Return")
    wait_node(d, "All items, 41")
    assert daemon.seen("save")[-1]["fields"] == ["title", "type"]
    wait_node(d, "Shed code", "label")
    click(d, "Back to the list", "button")
    wait_node(d, "Shed code, Note")


def test_new_hidden(d, run):
    """A new item that the search or the folder would hide is shown anyway."""
    start(d, run)
    d.key("ctrl+f")
    d.type("github")
    d.key("ctrl+n")
    wait_node(d, "New item")
    d.type("Zebra")
    d.key("Return")
    wait_node(d, "Zebra", "label")
    wait_node(d, "Zebra")
    wait_node(d, "All items, 40")
    search = find(d, "Search", "entry").get_text_iface()
    assert atspi(d).Text.get_character_count(search) == 0, "the search was not cleared"

    click(d, "Work, 8", "button")
    d.key("ctrl+n")
    wait_node(d, "Folder, Work", "button")
    d.type("Yak")
    click(d, "Personal, 14", "button")
    click(d, "Save", "button")
    wait_node(d, "Work, 9")
    wait_node(d, "Yak", "label")
    assert not find(d, "Airline, sam@example.com")


def test_unsaved(d, run):
    """Typed text is never dropped without a question, and survives updates."""
    daemon = start(d, run)
    d.key("ctrl+n")
    wait_node(d, "New item")
    d.type("Half done")
    d.key("Escape")
    wait_node(d, "Discard your changes?")
    d.screenshot(OUT + "/discard.png")
    click(d, "Keep editing", "button")
    gone(d, "Discard your changes?")
    # A change from elsewhere and a visit to another screen leave it alone.
    daemon.request({"do": "save_folder", "folder": None, "name": "Elsewhere"})
    wait_node(d, "Elsewhere, 0")
    click(d, "Settings", "button")
    click(d, "All items, 39", "button")
    wait_node(d, "New item")
    click(d, github_row(daemon))
    wait_node(d, "Discard your changes?")
    d.key("Escape")
    gone(d, "Discard your changes?")
    click(d, "Save", "button")
    wait_node(d, "All items, 40")
    assert daemon.seen("save")[-1]["fields"] == ["title"]

    d.key("ctrl+n")
    d.type("Never")
    click(d, "Cancel", "button")
    click(d, "Discard", "button")
    wait_node(d, "Nothing selected")
    assert len(daemon.seen("save")) == 1


def test_folders(d, run):
    daemon = start(d, run)
    click(d, "New folder", "button")
    wait_node(d, "Create folder", "button")
    d.screenshot(OUT + "/new-folder.png")
    d.type("Travel")
    d.key("Return")
    wait_node(d, "Travel, 0")
    wait_node(d, "This folder is empty.")
    # A new item starts in the open folder.
    d.key("ctrl+n")
    wait_node(d, "Folder, Travel", "button")
    d.type("Visa")
    d.key("Return")
    wait_node(d, "Travel, 1")
    click(d, "Folder actions", "button")
    time.sleep(0.5)
    d.key("Down")
    d.key("Return")
    wait_node(d, "Rename folder")
    time.sleep(0.3)
    d.key("ctrl+a")
    d.type("Trips")
    d.key("Return")
    wait_node(d, "Trips, 1")
    click(d, "Folder actions", "button")
    time.sleep(0.5)
    d.key("Down")
    d.key("Down")
    d.key("Return")
    wait_node(d, "Move the folder \u201cTrips\u201d to Trash?")
    wait_node(d, "Visa", "label")
    d.screenshot(OUT + "/trash-folder.png")
    confirm(d, "Move to Trash")
    gone(d, "Trips, 1")
    wait_node(d, "All items, 39")
    assert daemon.seen("trash_folder")


def test_trash(d, run):
    """Multi-select, move, trash, restore, and delete for good with a question."""
    daemon = start(d, run)
    d.key("Down")  # into the results
    d.key("shift+Down")
    d.key("shift+Down")
    wait_node(d, "3 items selected")
    d.screenshot(OUT + "/multi.png")
    click(d, "Move to folder", "button")
    time.sleep(0.5)
    d.key("Down")
    d.key("Down")
    d.key("Return")
    d.wait(lambda: daemon.seen("move_items"), 5)
    assert len(daemon.seen("move_items")) == 1 and not daemon.seen("save")
    assert len(daemon.seen("move_items")[0]["items"]) == 3
    click(d, "Move to Trash", "button")
    wait_node(d, "All items, 36")
    wait_node(d, "Trash, 5")

    click(d, "Trash, 5", "button")
    wait_node(d, "Old mail, sam@example.com")
    click(d, "Old mail, sam@example.com")
    wait_node(d, "Restore", "button")
    d.screenshot(OUT + "/trash-item.png")
    click(d, "Restore", "button")
    wait_node(d, "Trash, 4")
    d.key("ctrl+f")
    d.key("Down")
    d.key("Delete")
    wait_node(d, "This cannot be undone.")
    d.screenshot(OUT + "/purge.png")
    d.key("Escape")
    gone(d, "This cannot be undone.")
    assert not daemon.seen("purge")
    d.key("ctrl+a")
    wait_node(d, "4 items selected")
    click(d, "Delete for good", "button")
    wait_node(d, "Delete 4 items for good?")
    confirm(d, "Delete for good")
    wait_node(d, "Trash is empty")


def test_ctrl_click(d, run):
    start(d, run)
    click(d, "Airline, sam@example.com")
    d.eval("true")
    d._input("NotifyKeyboardKeysym", "(ub)", 0xFFE3, True)
    click(d, "Bank, sam.w")
    d._input("NotifyKeyboardKeysym", "(ub)", 0xFFE3, False)
    wait_node(d, "2 items selected")
    d._input("NotifyKeyboardKeysym", "(ub)", 0xFFE1, True)
    click(d, "Cloud storage, sam@example.com")
    d._input("NotifyKeyboardKeysym", "(ub)", 0xFFE1, False)
    wait_node(d, "3 items selected")


def test_merge(d, run):
    daemon = start(d, run)
    open_item(d, "second shop", "Second shop")
    wait_node(d, "Same address and username as \u201cShop\u201d")
    d.screenshot(OUT + "/duplicate.png")
    click(d, "Merge\u2026", "button")
    wait_node(d, "Merge these logins?")
    d.screenshot(OUT + "/merge.png")
    click(d, "Merge", "button")
    wait_node(d, "All items, 38")
    gone(d, "Same address and username as \u201cShop\u201d")
    assert daemon.seen("merge")


def test_keyboard(d, run):
    """Enter opens, Tab reaches the actions, Esc goes back one step at a time."""
    daemon = start(d, run)
    d.type("bank")
    d.key("Down")
    wait_node(d, "Bank", "label")
    d.key("Return")
    d.wait(lambda: "Edit" in focused(d), 5, step=0.2)
    tab_to(d, "Copy password")
    d.key("Return")
    d.wait(lambda: clipboard(d) == "pw-01-Xy7!quartz", 5)
    d.screenshot(OUT + "/focus-ring.png")
    d.key("Escape")  # to the list
    d.wait(lambda: "Edit" not in focused(d), 5, step=0.2)
    assert find(d, "Bank", "label")
    d.key("Escape")  # clears the selection
    wait_node(d, "Nothing selected")
    d.key("Escape")  # clears the search
    d.wait(lambda: find(d, github_row(daemon)), 5, step=0.2)
    assert not daemon.seen("reveal") or daemon.seen("reveal")[0]["field"] == "password"


def test_lock(d, run):
    """A lock drops the details, the editor and what was revealed."""
    daemon = start(d, run)
    open_item(d, "github", "GitHub")
    click(d, "Reveal password", "button")
    wait_node(d, "Hide password", "button")
    d.key("ctrl+e")
    d.type("zz")
    d.key("ctrl+l")
    wait_node(d, "Master password")
    assert not any("GitHub" in n or "Edit item" in n for n in names(d)), names(d)
    d.type("correct horse battery")
    d.key("Return")
    wait_node(d, "Nothing selected")


def test_long(d, run):
    """Long titles and names at 640x480."""
    start(d, run, small=True)
    open_item(d, "very long", "A very long title that goes on and on until it cannot possibly fit in the list column")
    d.screenshot(OUT + "/long.png")
    click(d, "Family and shared household accounts, 9", "button")
    d.screenshot(OUT + "/long-folder.png")
    open_item(d, "school", "School portal")
    d.screenshot(OUT + "/small-details.png")
    d.key("ctrl+e")
    wait_node(d, "Edit item")
    d.screenshot(OUT + "/small-editor.png")
    tab_to(d, "Folder, Family and shared household accounts")
    d.screenshot(OUT + "/small-editor-scrolled.png")


def test_many(d, run):
    """2,000 items: each keystroke filters within a frame."""
    log = os.path.join(OUT, "app.log")
    begin = os.path.getsize(log) if os.path.exists(log) else 0
    start(d, run, "--items", "2000", VOULT_LOG_LEVEL="debug")
    wait_node(d, "All items, 2000")
    d.type("login 1999")
    wait_node(d, "Login 1999, user1999@example.com")
    d.screenshot(OUT + "/many.png")
    d.key("Down")
    wait_node(d, "Login 1999", "label")
    d.key("ctrl+f")
    d.key("ctrl+a")
    d.key("BackSpace")
    d.key("Down")
    d.key("End")
    wait_node(d, "Login 2000, user2000@example.com")
    d.screenshot(OUT + "/many-end.png")
    with open(log, errors="replace") as f:
        f.seek(begin)
        times = [int(t) for t in re.findall(r"filtered \d+ of 2000 rows in (\d+) us", f.read())]
    print("  filter times over 2000 rows: max %d us of %d" % (max(times), len(times)))
    assert len(times) >= 10 and max(times) < 16_000, times


def test_double_click(d, run):
    """The second click of a double click must not hit what moved under it."""
    daemon = start(d, run)
    click(d, "Bank, sam.w")
    wait_node(d, "Bank", "label")
    double(d, "Move to Trash")
    wait_node(d, "All items, 38")
    time.sleep(1)
    assert len(daemon.seen("trash")) == 1, daemon.seen("trash")

    click(d, github_row(daemon))
    click(d, "History", "button")
    wait_node(d, "History of GitHub")
    double(d, "Restore password 2")
    d.wait(lambda: daemon.seen("use_version"), 5)
    time.sleep(1)
    assert len(daemon.seen("use_version")) == 1, daemon.seen("use_version")


def test_untouched(d, run):
    """Spaces that were already stored are not an edit."""
    daemon = start(d, run)
    daemon.request({"do": "save", "item": item_id(daemon, "Bank"), "fields": {
        "title": {"text": "Bank "}, "username": {"text": " sam.w"},
        "urls": {"urls": ["https://bank.example/login "]},
        "sso": {"sso": [{"provider": "google", "account": "sam.w "}]}}})
    open_item(d, "bank", "Bank ")
    d.key("ctrl+e")
    wait_node(d, "Edit item")
    time.sleep(0.3)
    d.key("Escape")
    time.sleep(0.5)
    assert not find(d, "Discard your changes?")
    wait_node(d, "Edit", "button")


def test_slow_save(d, run):
    """Text typed while a save is on its way is not thrown away."""
    daemon = start(d, run)
    open_item(d, "bank", "Bank")
    d.key("ctrl+e")
    wait_node(d, "Edit item")
    daemon.control("delay", do="save", seconds=2)
    d.type(" one")
    d.key("ctrl+s")
    d.key("ctrl+s")
    d.type(" two")
    time.sleep(3)
    assert len(daemon.seen("save")) == 1, daemon.seen("save")
    wait_node(d, "Edit item")
    daemon.control("delay", do="save", seconds=0)
    d.key("ctrl+s")
    wait_node(d, "Edit", "button")
    wait_node(d, "Bank one two", "label")


def test_dialog_keys(d, run):
    """No shortcut reaches past a dialog."""
    start(d, run)
    click(d, "New folder", "button")
    wait_node(d, "Create folder", "button")
    d.key("ctrl+n")
    d.key("ctrl+f")
    d.type("Kept")
    time.sleep(0.5)
    assert not find(d, "New item", "label")
    d.key("Return")
    wait_node(d, "Kept, 0")


def test_late_folder(d, run):
    """A dialog that was given up does not close the next one."""
    daemon = start(d, run)
    daemon.control("delay", do="save_folder", seconds=3)
    click(d, "New folder", "button")
    wait_node(d, "Create folder", "button")
    d.type("Slow")
    d.key("Return")
    d.key("Escape")
    gone(d, "Create folder")
    click(d, "New folder", "button")
    wait_node(d, "Create folder", "button")
    d.type("Next")
    time.sleep(4)
    assert find(d, "Create folder", "button")


def test_elsewhere(d, run):
    """What another computer removes does not linger here."""
    daemon = start(d, run)
    click(d, "Work, 8", "button")
    work = next(f["id"] for f in daemon.request({"do": "list"})["folders"] if f["name"] == "Work")
    daemon.request({"do": "trash_folder", "folder": work})
    wait_node(d, "All items, 31")
    gone(d, "This folder is empty.")
    wait_node(d, "Bank, sam.w")

    open_item(d, "second shop", "Second shop")
    wait_node(d, "Merge\u2026", "button")
    daemon.request({"do": "trash", "items": [item_id(daemon, "Shop")]})
    gone(d, "Merge\u2026")


def test_focus_kept(d, run):
    """A button that goes away hands focus on, so Esc still steps back."""
    needs_two_versions(start(d, run))
    open_item(d, "github", "GitHub")
    d.key("Return")
    d.wait(lambda: "Edit" in focused(d), 5, step=0.2)
    tab_to(d, "History")
    d.key("Return")
    d.wait(lambda: "Back" in focused(d), 5, step=0.2)
    d.key("Return")
    d.wait(lambda: "Edit" in focused(d), 5, step=0.2)
    tab_to(d, "Use this one, version from Desktop")
    d.key("Return")
    gone(d, "Two versions of this password")
    d.wait(lambda: "Edit" in focused(d), 5, step=0.2)


def test_lock_everywhere(d, run):
    """Each dialog, menu and view: nothing from the vault stays after a lock."""
    daemon = start(d, run)
    secrets = ("GitHub", "Bank", "sam@example.com", "Personal", "Recovery codes", "quartz")

    def locked():
        daemon.control("lock")
        wait_node(d, "Master password")
        time.sleep(0.3)
        left = [n for n in names(d) if any(s in n for s in secrets)]
        assert not left, left
        no_secret(d, *secrets)
        daemon.control("unlock")
        wait_node(d, "All items, 39")

    open_item(d, "bank", "Bank")
    d.key("ctrl+e")
    wait_node(d, "Edit item")
    d.type("zz")
    d.key("Escape")
    wait_node(d, "Discard your changes?")
    locked()
    click(d, "Personal, 14", "button")
    click(d, "Folder actions", "button")
    time.sleep(0.5)
    locked()
    click(d, "Personal, 14", "button")
    click(d, "Folder actions", "button")
    time.sleep(0.5)
    d.key("Down")
    d.key("Return")
    wait_node(d, "Rename folder")
    locked()
    click(d, "Personal, 14", "button")
    click(d, "Folder actions", "button")
    time.sleep(0.5)
    d.key("Down")
    d.key("Down")
    d.key("Return")
    wait_node(d, "Move to Trash", "button")
    time.sleep(0.3)
    locked()
    open_item(d, "github", "GitHub")
    d.key("ctrl+e")
    click(d, "Folder, Personal", "button")
    time.sleep(0.5)
    locked()
    open_item(d, "github", "GitHub")
    click(d, "History", "button")
    click(d, "Reveal password 2", "button")
    wait_node(d, "Hide password 2", "button")
    locked()
    open_item(d, "second shop", "Second shop")
    click(d, "Merge\u2026", "button")
    wait_node(d, "Merge these logins?")
    locked()


def test_daemon_dies(d, run):
    """The daemon goes away in the middle of a save: nothing stays on screen."""
    daemon = start(d, run)
    open_item(d, "bank", "Bank")
    d.key("ctrl+e")
    wait_node(d, "Edit item")
    daemon.control("delay", do="save", seconds=20)
    d.type(" more")
    d.key("ctrl+s")
    time.sleep(0.3)
    daemon.proc.kill()
    wait_node(d, "Voult is not running", timeout=15)
    assert not any("Bank" in n or "Edit item" in n for n in names(d)), names(d)


def test_empty(d, run):
    start(d, run, "--items", "0", small=True)
    wait_node(d, "All items, 0")
    wait_node(d, "Press Ctrl+N to add your first one.")
    d.screenshot(OUT + "/empty.png")
    d.key("Down")
    d.key("Delete")
    d.key("ctrl+a")
    d.key("ctrl+c")
    click(d, "Trash, 0", "button")
    wait_node(d, "Trash is empty")


def test_odd_names(d, run):
    """A title with a line break and wide characters stays on its row."""
    daemon = start(d, run, small=True)
    daemon.request({"do": "save", "item": None, "fields": {
        "title": {"text": "Aaa first\nsecond \u65e5\u672c\u8a9e \U0001F600 " + "w" * 300},
        "username": {"text": "u\nv " + "n" * 300}}})
    wait_node(d, "All items, 40")
    d.key("Down")
    time.sleep(0.5)
    d.screenshot(OUT + "/odd.png")
    broken = [n for r, n, _ in nodes(d) if r != "application" and "\n" in n]
    assert not broken, broken
    d.key("ctrl+e")
    wait_node(d, "Edit item")
    time.sleep(0.3)
    d.key("Escape")
    time.sleep(0.5)
    assert not find(d, "Discard your changes?")


def test_notes_refused(d, run):
    """Notes that do not come are left alone, and the editor says so."""
    daemon = start(d, run)
    open_item(d, "library card", "Library card")
    daemon.control("fail", do="reveal", code="storage")
    d.key("ctrl+e")
    wait_node(d, "Left as they are.")
    d.type("x")
    d.key("ctrl+s")
    wait_node(d, "Edit", "button")
    assert daemon.seen("save")[-1]["fields"] == ["title"], daemon.seen("save")


def test_editor_focus(d, run):
    """Buttons that remove themselves leave the keyboard in the editor."""
    daemon = start(d, run)
    open_item(d, "bank", "Bank")
    d.key("ctrl+e")
    click(d, "Remove password", "button")
    wait_node(d, "Removed when you save")
    d.key("ctrl+s")
    wait_node(d, "Edit", "button")
    assert daemon.seen("save")[-1]["fields"] == ["password"], daemon.seen("save")


def test_late_reveal(d, run):
    """A secret that arrives after the vault changed is not shown: its version
    number may mean another version by now."""
    daemon = start(d, run)
    open_item(d, "bank", "Bank")
    daemon.control("delay", do="reveal", seconds=2)
    click(d, "Reveal password", "button")
    daemon.request({"do": "save_folder", "folder": None, "name": "Elsewhere"})
    time.sleep(3)
    assert daemon.seen("reveal") and not find(d, "Hide password")


def test_switched_kind(d, run):
    """Login fields typed before switching to a note are not dropped unasked."""
    start(d, run)
    d.key("ctrl+n")
    wait_node(d, "New item")
    d.key("Tab")
    d.type("keeper")
    click(d, "Note", "button")
    wait_node(d, "Note, chosen", "button")
    click(d, "Cancel", "button")
    wait_node(d, "Discard your changes?")


TESTS = {name[5:]: f for name, f in globals().items() if name.startswith("test_")}


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--daemon", choices=["fake", "real"], default="fake")
    p.add_argument("tests", nargs="*", help="of: " + " ".join(TESTS))
    args = p.parse_args()
    os.makedirs(OUT, exist_ok=True)
    failed = []
    with Desktop() as d:
        subprocess.run(["gdbus", "call", "--session", "--dest", "org.a11y.Bus", "--object-path",
                        "/org/a11y/bus", "--method", "org.freedesktop.DBus.Properties.Set",
                        "org.a11y.Status", "IsEnabled", "<true>"],
                       env=d.env, check=True, stdout=subprocess.DEVNULL)
        for name in args.tests or TESTS:
            daemons = []

            def run(state, *extra):
                shutil.rmtree(os.path.join(d.env["XDG_RUNTIME_DIR"], "voult"), ignore_errors=True)
                daemons.append(Daemon(d, args.daemon, state, list(extra)))
                return daemons[-1]

            try:
                TESTS[name](d, run)
                print("PASS", name, flush=True)
            except Skip as reason:
                print("SKIP", name, "(needs the fake daemon: %s)" % reason, flush=True)
            except Exception:
                failed.append(name)
                print("FAIL", name, flush=True)
                traceback.print_exc()
                d.screenshot("%s/fail-%s.png" % (OUT, name))
            finally:
                for daemon in daemons:
                    daemon.stop()
                d.wait(lambda: not d.windows(), 10)
    print("%d failed" % len(failed) if failed else "all passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
