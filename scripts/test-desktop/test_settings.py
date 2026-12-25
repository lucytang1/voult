#!/usr/bin/env python3
"""First run, Settings, Devices, recovery file, import and export, driven with
real keys and pointer events in the private GNOME session against the fake
daemon.

    cargo build -p voult-app
    python3 -B scripts/test-desktop/test_settings.py               # all
    python3 -B scripts/test-desktop/test_settings.py create join   # some

State is read from the daemon and AT-SPI; screenshots (in OUT) are for people.
"""

import argparse
import os
import shutil
import signal
import stat
import subprocess
import sys
import time
import traceback

sys.dont_write_bytecode = True
os.environ.setdefault("VOULT_TEST_OUT", "/tmp/claude-1000/voult/m3-more/tests")

import test_app as app  # noqa: E402
from desktop import Desktop  # noqa: E402

OUT = app.OUT
PASSWORD = app.PASSWORD
NEW = "seven green ladders lean"


# -- helpers ---------------------------------------------------------------


def shot(d, name):
    time.sleep(0.4)
    d.screenshot("%s/%s.png" % (OUT, name))


def extents(d, node):
    return node.get_component_iface().get_extents(app.atspi(d).CoordType.WINDOW)


def click(d, name, role=None):
    """Clicks the node, first scrolling it into the window if need be."""
    for _ in range(40):
        # A walk taken while the tree is rebuilt can miss a node: wait for it.
        rect = extents(d, app.wait_node(d, name, role))
        w = d.window("^Voult$")
        if rect.y > 80 and rect.y + rect.height < w["h"] - 8:
            break
        d.move(w["x"] + w["w"] * 2 // 3, w["y"] + w["h"] // 2)
        d.scroll(60 if rect.y > 80 else -60)
        time.sleep(0.1)
    time.sleep(0.2)
    app.click(d, name, role)
    time.sleep(0.2)


def enabled(d, name):
    node = app.wait_node(d, name, "button")
    return node.get_action_iface() is not None and node.get_action_iface().get_n_actions() > 0


def said(d, text, timeout=10):
    """Waits for static text that contains `text`."""

    def found():
        return any(text in n for n in app.names(d))

    try:
        d.wait(found, timeout, step=0.2)
    except TimeoutError:
        raise AssertionError("never said %r:\n%s" % (text, sorted(app.names(d))))


def fill(d, name, text):
    """Replaces the content of the named ordinary field."""
    click(d, name)
    d.key("ctrl+a")
    d.type(text)


def secret(d, name, text):
    click(d, name, "password text")
    d.key("ctrl+a")
    d.type(text)


def choose_save(d, path, replace=False):
    """Saves under `path`'s name; the chooser starts in the home directory and
    takes no path in its name field."""
    d.wait_window("Save", 30, focused=True)
    time.sleep(1.5)
    d.key("ctrl+a")
    d.type(os.path.basename(path))
    time.sleep(0.8)
    d.key("Return")
    if replace:  # the chooser asks first; say yes, the daemon still refuses
        time.sleep(1.0)
        d.key("alt+r")
    d.wait(lambda: d.window("Save") is None, 10)
    time.sleep(0.5)


def recovery_file(d, name="recovery.pdf", text="%PDF VOULT-RECOVERY-V2"):
    path = os.path.join(d.env["HOME"], name)
    with open(path, "w") as f:
        f.write(text)
    return path


def fake_browser(d):
    """Records the addresses the app opens instead of starting a real browser."""
    urls = os.path.join(d.root, "urls")
    if os.path.exists(urls):
        os.unlink(urls)
    script = os.path.join(d.root, "browser")
    with open(script, "w") as f:
        f.write("#!/bin/sh\necho \"$1\" >> %s\n" % urls)
    os.chmod(script, 0o700)
    apps = os.path.join(d.env["XDG_DATA_HOME"], "applications")
    os.makedirs(apps, exist_ok=True)
    with open(os.path.join(apps, "voult-test-browser.desktop"), "w") as f:
        f.write("[Desktop Entry]\nType=Application\nName=Test browser\nExec=%s %%u\n"
                "MimeType=x-scheme-handler/https;\n" % script)
    os.makedirs(d.env["XDG_CONFIG_HOME"], exist_ok=True)
    with open(os.path.join(d.env["XDG_CONFIG_HOME"], "mimeapps.list"), "w") as f:
        f.write("[Default Applications]\nx-scheme-handler/https=voult-test-browser.desktop\n")
    return urls


def opened(d, urls, url):
    d.wait(lambda: os.path.exists(urls) and url in open(urls).read(), 20, step=0.2)


def settings(d, run, *extra):
    daemon = run("unlocked", *extra)
    if daemon.kind == "real":
        daemon.approve_browser()  # the fake has one from the start
    daemon.app()
    app.wait_node(d, "Lock", "button")  # the items are in: the window has settled
    time.sleep(0.4)
    click(d, "Settings", "button")
    app.wait_node(d, "Lock after 15 min")
    return daemon


def small(d):
    d.eval("const w = global.get_window_actors()[0].meta_window; w.unmaximize(3);"
           "w.move_resize_frame(true, 100, 80, 640, 480); true")
    time.sleep(0.8)


def compare_number(d):
    click(d, "Connect over this network", "button")
    app.wait_node(d, "4 8 2, 9 1 3")


def reach_password(d):
    compare_number(d)
    click(d, "Yes, it matches", "button")
    app.wait_node(d, "Enter your master password")


# -- first run -------------------------------------------------------------


def test_create(d, run):
    """Three steps; Continue waits for a recovery file that was read back."""
    daemon = run("none")
    daemon.app()
    app.wait_node(d, "Welcome to Voult")
    shot(d, "welcome")
    d.key("Return")  # "Create a new vault" has focus
    app.wait_node(d, "Choose a master password")
    d.type(PASSWORD)
    d.key("Return")
    d.type("something else")
    d.key("Return")
    said(d, "The two passwords differ.")
    said(d, "Strong")
    shot(d, "setup-password")
    secret(d, "Repeat password", PASSWORD)
    d.key("Return")
    app.wait_node(d, "Save your recovery file")
    shot(d, "setup-save")
    assert not enabled(d, "Continue")
    click(d, "Continue", "button")
    assert daemon.state() == "none" and not daemon.seen("commit_setup")
    click(d, "Save recovery file…", "button")
    path = os.path.join(d.env["HOME"], "my recovery.pdf")
    choose_save(d, path)
    said(d, "Saved and checked:")
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    with open(path, "rb") as f:
        assert b"VOULT-RECOVERY-V2" in f.read()
    shot(d, "setup-saved")
    click(d, "Continue", "button")
    app.wait_node(d, "Your vault is ready")
    assert daemon.state() == "unlocked"
    shot(d, "setup-done")
    click(d, "Open Voult", "button")
    app.wait_node(d, "Lock", "button")


def test_create_back(d, run):
    """Back from the recovery file throws the prepared vault away."""
    daemon = run("none")
    daemon.app()
    app.wait_node(d, "Welcome to Voult")
    d.key("Return")
    app.wait_node(d, "Choose a master password")
    d.type(PASSWORD)
    d.key("Return")
    d.type(PASSWORD)
    d.key("Return")
    app.wait_node(d, "Save your recovery file")
    d.key("Escape")
    app.wait_node(d, "Choose a master password")
    d.wait(lambda: daemon.seen("cancel_setup"), 5)
    assert daemon.state() == "none"
    d.key("Escape")
    app.wait_node(d, "Welcome to Voult")


def test_join(d, run):
    """Number to compare, master password, wrong then right."""
    daemon = run("none")
    daemon.app()
    click(d, "I already have Voult on another computer", "button")
    app.wait_node(d, "Add this computer")
    shot(d, "join-start")
    click(d, "Connect over this network", "button")
    app.wait_node(d, "Looking for your other computer…")
    app.wait_node(d, "4 8 2, 9 1 3")
    said(d, "did you press Allow there?")
    shot(d, "join-compare")
    d.key("Return")  # a stray Enter confirms nothing
    time.sleep(2)
    assert not daemon.seen("confirm_join")
    click(d, "Yes, it matches", "button")
    app.wait_node(d, "Waiting for the other computer…")
    shot(d, "join-waiting")
    app.wait_node(d, "Enter your master password")
    d.type("nope")
    d.key("Return")
    said(d, "Wrong password. Use the master password of your other computer.")
    shot(d, "join-wrong")
    d.type(PASSWORD)
    d.key("Return")
    app.wait_node(d, "Lock", "button")
    assert daemon.state() == "unlocked"


def test_join_differs(d, run):
    """"No" stops the attempt and says why; nothing is confirmed."""
    daemon = run("none")
    daemon.app()
    click(d, "I already have Voult on another computer", "button")
    compare_number(d)
    click(d, "No", "button")
    said(d, "Somebody else on the network may have answered")
    assert daemon.seen("cancel_join") and not daemon.seen("confirm_join")
    time.sleep(1.5)
    app.wait_node(d, "This computer was not added")
    shot(d, "join-differs")
    click(d, "Try again", "button")
    app.wait_node(d, "4 8 2, 9 1 3")
    click(d, "Cancel", "button") if app.find(d, "Cancel", "button") else d.key("Escape")
    app.wait_node(d, "Add this computer")


def test_join_failures(d, run):
    """Every failure says what to do; Back stops the attempt."""
    daemon = run("none")
    daemon.app()
    click(d, "I already have Voult on another computer", "button")
    reach_password(d)
    for reason, words in [("refused", "did not allow it"), ("expired", "within 10 minutes"),
                          ("mismatch", "network you trust"), ("no_vault_found", "Add a computer"),
                          ("offline", "Check your connection")]:
        daemon.control("joining", progress={"step": "failed", "reason": reason})
        app.wait_node(d, "This computer was not added")
        said(d, words)
    shot(d, "join-failed")
    click(d, "Back", "button")
    app.wait_node(d, "Add this computer")
    assert daemon.seen("cancel_join")


def test_restore(d, run):
    """Sign in, open the recovery file, choose a password."""
    urls = fake_browser(d)
    daemon = run("none")
    daemon.app()
    click(d, "Restore from a recovery file", "button")
    app.wait_node(d, "Restore your vault")
    shot(d, "restore-sign-in")
    click(d, "Connect Google Drive", "button")
    app.wait_node(d, "Open your recovery file")
    opened(d, urls, "https://example.invalid/oauth")
    time.sleep(1.0)
    d.wait_window("^Voult$", 10, focused=True)
    # The wrong account must not be a dead end: nothing else here signs out.
    click(d, "Use another account", "button")
    app.wait_node(d, "Restore your vault")
    d.wait(lambda: daemon.seen("disconnect_mailbox"), 5)
    click(d, "Connect Google Drive", "button")
    app.wait_node(d, "Open your recovery file")
    opened(d, urls, "https://example.invalid/oauth")
    time.sleep(1.0)
    d.wait_window("^Voult$", 10, focused=True)
    # An older file that can only remove restores nothing: say what to do.
    older = recovery_file(d, "older.pdf", "%PDF VOULT-RECOVERY-V2 VOULT-OLDER-FILE")
    click(d, "Choose recovery file…", "button")
    app.choose_file(d, older)
    said(d, "Use your newest one; without it, export from a computer")
    assert not app.find(d, "New master password", "password text")
    small(d)
    shot(d, "small-restore-older")
    for text, right in (("%PDF nothing", False), ("%PDF VOULT-RECOVERY-V2", True)):
        path = recovery_file(d, "r%d.pdf" % right, text)
        click(d, "Choose recovery file…", "button")
        app.choose_file(d, path)
        if not right:
            # The daemon's own reason, as soon as the file is chosen: a wrong
            # file, another vault and a replaced file are different mistakes.
            said(d, "That is not the recovery file for this vault.")
            assert not app.find(d, "New master password", "password text")
    secret(d, "New master password", NEW)
    secret(d, "Repeat new password", NEW)
    d.key("Return")
    app.wait_node(d, "Your vault was found")
    shot(d, "restore-found")
    d.key("Return")
    app.wait_node(d, "Lock", "button")
    assert daemon.state() == "unlocked"


# -- settings --------------------------------------------------------------


def test_sign_in(d, run):
    """The daemon says how far a sign-in is: browser, code, failure."""
    urls = fake_browser(d)
    daemon = settings(d, run)
    daemon.control("sign_in", mode="hang")
    click(d, "Connect Google Drive", "button")
    said(d, "Sign in to Google Drive in your browser")
    opened(d, urls, "https://example.invalid/oauth")
    d.wait_window("^Voult$", 10)
    shot(d, "sign-in-browser")
    assert not app.find(d, "Code")
    click(d, "Cancel", "button")
    d.wait(lambda: daemon.seen("cancel_sign_in"), 5)
    app.wait_node(d, "Connect Dropbox", "button")

    daemon.control("sign_in", mode="fail")
    click(d, "Connect Dropbox", "button")
    said(d, "Signing in to Dropbox did not work.")
    shot(d, "sign-in-failed")
    daemon.control("sign_in", mode="code")
    click(d, "Try again", "button")
    app.wait_node(d, "Code")
    d.type("AB12")
    shot(d, "sign-in-code")
    d.wait_window("^Voult$", 10)
    click(d, "Continue", "button")
    said(d, "Connected to Dropbox")
    assert daemon.seen("mailbox_code")


def test_settings(d, run):
    """Locking, clipboard, nearby sync, vault name and browsers."""
    daemon = settings(d, run)
    shot(d, "settings-top")
    said(d, "Clipboard history tools may keep their own copy")
    click(d, "Lock after 5 min")
    d.wait(lambda: daemon.seen("set_settings"), 5)
    assert daemon.seen("set_settings")[-1]["settings"]["idle_minutes"] == 5
    click(d, "Clear the clipboard after 60 seconds")
    d.wait(lambda: len(daemon.seen("set_settings")) == 2, 5)
    assert daemon.seen("set_settings")[-1]["settings"]["clear_clipboard_seconds"] == 60
    click(d, "Sync with my computers on the same network", "check box")
    d.wait(lambda: len(daemon.seen("set_settings")) == 3, 5)
    assert daemon.seen("set_settings")[-1]["settings"]["sync_nearby"] is False
    fill(d, "Name", "Home")
    d.key("Return")
    d.wait(lambda: daemon.seen("rename_vault") == [{"do": "rename_vault", "name": "Home"}], 5)
    click(d, "Remove Chrome", "button")
    app.wait_node(d, "Remove Chrome?")
    shot(d, "settings-remove-browser")
    d.key("Escape")
    app.gone(d, "Remove Chrome?")
    assert not daemon.seen("remove_browser")
    click(d, "Remove Chrome", "button")
    click(d, "Remove", "button")
    said(d, "No browser can use Voult yet")
    shot(d, "settings-bottom")


def test_mailbox(d, run):
    """Connect, see the state, sign in again, disconnect with a question."""
    urls = fake_browser(d)
    daemon = settings(d, run)
    click(d, "Connect Google Drive", "button")
    said(d, "Connected to Google Drive")
    opened(d, urls, "https://example.invalid/oauth")
    time.sleep(1.0)
    d.wait_window("^Voult$", 10, focused=True)
    click(d, "Sync now", "button")
    d.wait(lambda: daemon.seen("sync_now"), 5)
    daemon.control("sync", state="sign_in_needed")
    said(d, "The sign-in has expired.")
    # Given up, the account stays.
    daemon.control("sign_in", mode="hang")
    click(d, "Sign in again", "button")
    click(d, "Cancel", "button")
    app.wait_node(d, "Sign in again", "button")
    said(d, "Connected to Google Drive")
    assert daemon.seen("cancel_sign_in") and not daemon.seen("disconnect_mailbox")
    daemon.control("sign_in", mode="ok")
    click(d, "Sign in again", "button")
    said(d, "Connected to Google Drive")
    d.wait(lambda: len(daemon.seen("connect_mailbox")) == 3, 5)
    time.sleep(1.0)
    d.wait_window("^Voult$", 10, focused=True)
    shot(d, "settings-mailbox")
    click(d, "Disconnect", "button")
    app.wait_node(d, "Disconnect Google Drive?")
    app.wait_node(d, "Cancel", "button")
    # The one in the dialog; the one on the screen is behind it.
    d.key("Tab")
    d.key("Tab")
    d.key("Return")
    app.wait_node(d, "Connect Dropbox", "button")
    assert daemon.seen("disconnect_mailbox")


def test_password(d, run):
    """The current password is checked, the new one typed twice."""
    daemon = settings(d, run)
    click(d, "Change master password…", "button")
    app.wait_node(d, "Current master password")
    d.type("wrong")
    d.key("Return")
    d.type(NEW)
    d.key("Return")
    d.type(NEW)
    shot(d, "password")
    d.key("Return")
    said(d, "That is not your current password.")
    d.type(PASSWORD)  # focus is back, the wrong one selected
    d.key("Return")
    said(d, "Master password changed.")
    d.key("ctrl+l")
    app.wait_node(d, "Master password")
    d.type(NEW)
    d.key("Return")
    d.wait(lambda: daemon.state() == "unlocked", 5)


def test_replace_recovery(d, run):
    """With and without the old file; in use only after it was saved."""
    daemon = settings(d, run)
    bad = recovery_file(d, "other.pdf", "%PDF nothing")
    click(d, "Replace recovery file…", "button")
    app.wait_node(d, "I have it", "button")
    shot(d, "replace-ask")
    d.key("Return")
    app.wait_node(d, "Choose file…", "button")
    d.key("Return")
    app.choose_file(d, bad)
    said(d, "That is not the recovery file for this vault." if daemon.kind == "fake"
         else "That is not a PDF.")
    d.key("Escape")
    app.gone(d, "Choose file…")
    click(d, "Replace recovery file…", "button")
    click(d, "I don't have it", "button")
    app.wait_node(d, "Save recovery file…", "button")
    assert not daemon.seen("commit_recovery_file")
    d.key("Return")
    path = os.path.join(d.env["HOME"], "new.pdf")
    choose_save(d, path)
    app.wait_node(d, "New recovery file in use")
    assert daemon.seen("commit_recovery_file")
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    shot(d, "replace-done")
    d.key("Return")
    app.gone(d, "New recovery file in use")
    # What the old file did stays: the computers are shown.
    said(d, "This computer")
    app.wait_node(d, "Add a computer", "button")


def test_replace_cancel(d, run):
    """Closing before saving throws the new file away."""
    daemon = settings(d, run)
    click(d, "Replace recovery file…", "button")
    click(d, "I don't have it", "button")
    app.wait_node(d, "Save recovery file…", "button")
    d.key("Escape")
    app.gone(d, "Save recovery file…")
    d.wait(lambda: daemon.seen("cancel_recovery_file"), 5)
    assert not daemon.seen("commit_recovery_file")


def add_and_remove(daemon):
    """A second computer besides the desktop, then the desktop removed."""
    desk = daemon.request({"do": "devices"})[1]["id"]
    daemon.control("join")
    daemon.request({"do": "answer_join", "session": "s1", "allow": True})
    daemon.request({"do": "remove_device", "device": desk})
    return desk


def choose_recovery_file(d, path):
    app.wait_node(d, "Choose file…", "button")
    d.key("Return")
    app.choose_file(d, path)


def test_take_back(d, run):
    """The file, who stays, whose saved data counts again, the master password."""
    daemon = run("unlocked")
    desk = add_and_remove(daemon)
    daemon.app()
    app.wait_node(d, "Lock", "button")
    click(d, "Settings", "button")
    click(d, "Take back control…", "button")
    choose_recovery_file(d, recovery_file(d))
    app.wait_node(d, "Keep MacBook", "check box")
    said(d, "Leave a stolen computer unticked.")
    removed = "Count Desktop in the study, last synced 3 days ago"
    box = app.wait_node(d, removed, "check box")
    assert not box.get_state_set().contains(app.atspi(d).StateType.CHECKED)
    shot(d, "take-back")
    secret(d, "Master password", "wrong")
    d.key("Return")
    said(d, "Wrong password.")
    click(d, removed, "check box")
    secret(d, "Master password", PASSWORD)
    small(d)
    shot(d, "small-take-back")
    click(d, "Take back control", "button")
    said(d, "Your vault is yours again.")
    sent = daemon.seen("take_back_control")[-1]
    assert sent == {"do": "take_back_control", "keep": [], "history": [desk]}, sent


def test_take_back_alone(d, run):
    """One computer, also against the real daemon: the master password it has
    is the one asked for."""
    daemon = settings(d, run)
    if daemon.kind == "real":
        with app.Connection(daemon.direct) as c:  # the one that asked commits it
            made = c.request({"do": "prepare_recovery_file", "old": None})
            c.request({"do": "commit_recovery_file"})
        path = os.path.join(d.env["HOME"], "made.pdf")
        with open(path, "wb") as f:
            f.write(bytes(made["file"]))
    else:
        other = daemon.request({"do": "devices"})[1]["id"]
        daemon.request({"do": "remove_device", "device": other})
        path = recovery_file(d)
    click(d, "Take back control…", "button")
    choose_recovery_file(d, path)
    said(d, "Only this computer stays in your vault.")
    secret(d, "Master password", "not the password")
    d.key("Return")
    # Not just "password": the field's own label would end the wait at once,
    # while a real daemon is still checking.
    said(d, "Wrong password")
    assert app.find(d, "Take back control", "button")
    secret(d, "Master password", PASSWORD)
    d.key("Return")
    said(d, "Your vault is yours again.")
    app.gone(d, "Only this computer stays in your vault.")
    assert daemon.state() == "unlocked"


def test_removed_take_back(d, run):
    """A removed computer: the password lists the computers, then it comes back."""
    daemon = run("unlocked")
    daemon.app()
    app.wait_node(d, "Lock", "button")
    daemon.control("remove")
    app.wait_node(d, "This computer was removed from your vault")
    shot(d, "removed-offers-take-back")
    click(d, "Take back control…", "button")
    choose_recovery_file(d, recovery_file(d))
    said(d, "Enter your master password to see your computers.")
    shot(d, "removed-password")
    assert not daemon.seen("take_back_choices")
    d.type("wrong")
    d.key("Return")
    said(d, "Wrong password.")
    d.type(PASSWORD)
    d.key("Return")
    app.wait_node(d, "Keep Desktop in the study", "check box")
    click(d, "Keep Desktop in the study", "check box")
    small(d)
    shot(d, "small-removed-take-back")
    click(d, "Take back control", "button")
    said(d, "Your vault is yours again.")
    app.wait_node(d, "Lock", "button")
    assert daemon.seen("take_back_control")[-1]["keep"]


def test_take_back_undone(d, run):
    """Said until dismissed, after a restart too; leads to Devices and export."""
    text = "was undone, so your computers may have changed"
    daemon = run("unlocked")
    daemon.control("take_back_undone")
    daemon.app()
    said(d, text)
    shot(d, "undone")
    click(d, "Show devices", "button")
    app.wait_node(d, "Add a computer", "button")
    click(d, "Export…", "button")
    app.wait_node(d, "Encrypted file")
    d.key("Escape")
    app.gone(d, "Encrypted file")
    d.key("ctrl+l")
    app.wait_node(d, "Master password")
    d.type(PASSWORD)
    d.key("Return")
    said(d, text)
    small(d)
    shot(d, "small-undone")
    click(d, "Dismiss", "button")
    d.wait(lambda: daemon.seen("dismiss_take_back_undone"), 5)
    app.gone(d, "Show devices")
    daemon.control("take_back_undone")
    said(d, text)
    daemon.control("remove")
    app.wait_node(d, "This computer was removed from your vault")
    said(d, "was undone. Export a copy.")
    shot(d, "small-undone-removed")
    click(d, "Dismiss", "button")
    d.wait(lambda: len(daemon.seen("dismiss_take_back_undone")) == 2, 5)


def test_replaced_elsewhere(d, run):
    """Who replaced the file and when, what to do, and the computers."""
    daemon = run("unlocked")
    daemon.app()
    app.wait_node(d, "Lock", "button")
    daemon.control("notice", notice="recovery_file_replaced", device_name="Desk",
                   at_ms=app.fake_voultd.now_ms() - 120_000)
    said(d, "The recovery file was replaced on Desk (2 min ago). If this was not you, start a "
            "new vault from an export.")
    app.wait_node(d, "Add a computer", "button")
    shot(d, "replaced-elsewhere")
    small(d)
    shot(d, "small-replaced-elsewhere")
    app.wait_node(d, "Export…", "button")
    click(d, "Dismiss", "button")
    d.wait(lambda: daemon.seen("dismiss_notice"), 5)
    app.gone(d, "Show devices")


def test_export_no_key(d, run):
    """No recovery file works: the encrypted export says so and offers CSV."""
    daemon = settings(d, run)
    daemon.control("recovery_lost")
    said(d, "An older file may still be able to take over this vault.")
    click(d, "Export…", "button")
    secret(d, "Master password", PASSWORD)
    d.key("Return")
    choose_save(d, os.path.join(d.env["HOME"], "none.voult"))
    said(d, "No recovery file works for this vault now")
    small(d)
    shot(d, "small-export-no-key")
    click(d, "Export CSV instead", "button")
    said(d, "every password in plain text")
    d.type(PASSWORD)
    d.key("Return")
    path = os.path.join(d.env["HOME"], "instead.csv")
    choose_save(d, path)
    said(d, "Delete it as soon as you're done.")
    assert os.path.exists(path)


def test_import(d, run):
    """Preview first, then a reminder to delete the file."""
    daemon = settings(d, run)
    path = os.path.join(d.env["HOME"], "chrome.csv")
    with open(path, "w") as f:
        f.write("name,url,username,password\n")
    click(d, "Import…", "button")
    app.wait_node(d, "Choose file…", "button")
    d.key("Return")
    app.choose_file(d, path)
    said(d, "From Chrome: 12 logins and 1 note.")
    said(d, "2 of them are already in your vault.")
    said(d, "One-time code secrets: 3, not imported.")
    said(d, "Row 9: not readable")
    assert not daemon.seen("commit_import")
    shot(d, "import-preview")
    click(d, "Import 11 items", "button")
    said(d, "Imported 11 items.")
    said(d, "Now delete %s." % path)
    shot(d, "import-done")
    click(d, "Done", "button")
    app.gone(d, "Done")


def old_exports(d, run):
    """A .voult export of another vault, the CSV of it and its recovery file."""
    voult, csv = (os.path.join(d.env["HOME"], "old." + kind) for kind in ("voult", "csv"))
    old = run("none")
    if old.kind == "fake":
        with open(voult, "w") as f:
            f.write("VOULTEXP\x01 fake")
        return voult, None, recovery_file(d, "old.pdf")
    with app.Connection(old.direct) as c:
        file = c.request({"do": "prepare_vault", "name": "Old", "device_name": "Laptop",
                          "password": PASSWORD})["file"]
        c.request({"do": "commit_setup"})
        folder = c.request({"do": "save_folder", "folder": None, "name": "Old things"})
        for title, kind in (("Carried ü", "login"), ("Também", "login"), ("A note, too", "note")):
            fields = {"title": {"text": title}, "type": {"text": kind},
                      "notes": {"text": "one\n\"two\""}, "folder": {"folder": folder}}
            c.request({"do": "save", "item": None, "fields": fields})
        for kind, path in (("voult", voult), ("csv", csv)):
            c.request({"do": "export", "path": path, "kind": kind, "password": PASSWORD,
                       "overwrite": False})
    old.stop()
    recovery = os.path.join(d.env["HOME"], "old.pdf")
    with open(recovery, "wb") as f:
        f.write(bytes(file))
    return voult, csv, recovery


def test_import_export_file(d, run):
    """A new vault from an export: the file, then the recovery file made for it."""
    voult, csv, recovery = old_exports(d, run)
    daemon = settings(d, run)
    real = daemon.kind == "real"
    click(d, "Import…", "button")
    app.wait_node(d, "Choose file…", "button")
    d.key("Return")
    app.choose_file(d, voult)
    app.wait_node(d, "Choose recovery file…", "button")
    said(d, "This is an encrypted Voult export.")
    shot(d, "import-voult-recovery")
    d.key("Return")
    app.choose_file(d, recovery_file(d, "not.pdf", "%PDF nothing"))
    said(d, "That is not a recovery file.")
    if real:  # this vault's own file does not open the other one's export
        with app.Connection(daemon.direct) as c:
            own = c.request({"do": "prepare_recovery_file", "old": None})["file"]
            c.request({"do": "cancel_recovery_file"})
        wrong = os.path.join(d.env["HOME"], "own.pdf")
        with open(wrong, "wb") as f:
            f.write(bytes(own))
        click(d, "Choose recovery file…", "button")
        app.choose_file(d, wrong)
        said(d, "That recovery file does not open this export.")
    click(d, "Choose recovery file…", "button")
    app.choose_file(d, recovery)
    said(d, "From Voult: 2 logins and 1 note." if real else "From Voult: 12 logins and 1 note.")
    shot(d, "import-voult-preview")
    n = 3 if real else 11
    click(d, "Import %d items" % n, "button")
    said(d, "Imported %d items." % n)
    # Encrypted: nothing to tell the user to delete.
    assert not app.find(d, "Now delete %s." % voult)
    assert not any("plain text" in name for _, name, _ in app.nodes(d))
    click(d, "Done", "button")
    app.gone(d, "Done")
    if not real:
        return
    listed = daemon.request({"do": "list"})
    folder = next(f["id"] for f in listed["folders"] if f["name"] == "Old things")
    assert sum(i["folder"] == folder for i in listed["items"]) == 3
    # The CSV of the same vault is read as Voult's own: all of it is here already.
    click(d, "Import…", "button")
    app.wait_node(d, "Choose file…", "button")
    d.key("Return")
    app.choose_file(d, csv)
    said(d, "From Voult: 2 logins and 1 note.")
    said(d, "3 of them are already in your vault.")
    click(d, "Cancel", "button")
    app.gone(d, "Cancel")


def test_export(d, run):
    """CSV warns; both need the password."""
    daemon = settings(d, run)
    click(d, "Export…", "button")
    app.wait_node(d, "Encrypted file")
    said(d, "Import brings it into this vault or a new one.")
    click(d, "CSV, not encrypted")
    said(d, "every password in plain text")
    shot(d, "export-csv")
    secret(d, "Master password", "wrong")
    d.key("Return")
    path = os.path.join(d.env["HOME"], "out.csv")
    choose_save(d, path)
    said(d, "Wrong password.")
    assert not os.path.exists(path)
    d.type(PASSWORD)
    d.key("Return")
    choose_save(d, path)
    said(d, "Delete it as soon as you're done.")
    assert os.path.exists(path)
    assert daemon.seen("export")[-1]["kind"] == "csv"
    d.key("Return")
    app.gone(d, "Done")


def test_chooser_unanswered(d, run):
    """Export and Import stay cancellable while their chooser says nothing."""
    settings(d, run)
    time.sleep(1.0)
    portal = app.session_pid(d, "/xdg-desktop-portal")
    os.kill(portal, signal.SIGSTOP)
    try:
        click(d, "Export…", "button")
        app.wait_node(d, "Encrypted file")
        secret(d, "Master password", PASSWORD)
        d.key("Return")
        time.sleep(1.0)
        click(d, "Cancel", "button")
        app.gone(d, "Encrypted file")
        click(d, "Import…", "button")
        click(d, "Choose file…", "button")
        time.sleep(1.0)
        click(d, "Cancel", "button")
        app.gone(d, "Choose file…")
    finally:
        os.kill(portal, signal.SIGCONT)


def test_lock_dialog(d, run):
    """Ctrl+L with a dialog open leaves nothing of it behind."""
    daemon = settings(d, run)
    click(d, "Change master password…", "button")
    app.wait_node(d, "Current master password")
    d.type("half")
    d.key("ctrl+l")
    app.wait_node(d, "Master password")
    assert not app.find(d, "Current master password")
    d.type(PASSWORD)
    d.key("Return")
    d.wait(lambda: daemon.state() == "unlocked", 5)
    app.wait_node(d, "Lock", "button")


# -- devices ----------------------------------------------------------------


def test_devices(d, run):
    """This computer, rename, remove with what it means."""
    daemon = run("unlocked")
    daemon.app()
    click(d, "Devices", "button")
    said(d, "This computer")
    said(d, "Nearby now")
    shot(d, "devices")
    assert not app.find(d, "Remove Laptop")
    click(d, "Rename Desktop in the study", "button")
    app.wait_node(d, "Name", "entry")
    d.key("ctrl+a")
    d.type("Study")
    d.key("Return")
    app.wait_node(d, "Rename Study", "button")
    click(d, "Remove Study", "button")
    app.wait_node(d, "Remove Study?")
    said(d, "It keeps everything it already has.")
    said(d, "Last synced 3 days ago. Changes made on it since then are lost.")
    shot(d, "devices-remove")
    d.key("Escape")
    app.gone(d, "Remove Study?")
    assert not daemon.seen("remove_device")
    click(d, "Remove Study", "button")
    click(d, "Remove computer", "button")
    app.wait_node(d, "Study was removed")
    said(d, "Change these 36 passwords.")
    app.wait_node(d, "Change password for GitHub", "button")
    shot(d, "devices-removed")
    said(d, "change that as well")
    said(d, "If your recovery file was saved or opened on it")
    click(d, "Open GitHub", "button")
    app.wait_node(d, "GitHub", "label")
    app.wait_node(d, "Edit", "button")


def test_add_computer(d, run):
    """Discoverable with a countdown, until stopped."""
    daemon = run("unlocked")
    daemon.app()
    click(d, "Devices", "button")
    click(d, "Add a computer", "button")
    said(d, "This computer can be found for 9:5")
    shot(d, "devices-adding")
    click(d, "Stop", "button")
    app.wait_node(d, "Add a computer", "button")
    d.wait(lambda: [r["on"] for r in daemon.seen("allow_nearby")] == [True, False], 5)


def test_small_window(d, run):
    """640 x 480, long names."""
    daemon = run("unlocked", "--sync", "synced")
    daemon.request({"do": "rename_device", "device": daemon.request({"do": "devices"})[1]["id"],
                    "name": "An old computer with a name much too long to fit on one line " * 2})
    daemon.app()
    app.wait_node(d, "Lock", "button")
    small(d)
    click(d, "Settings", "button")
    app.wait_node(d, "Lock after 15 min")
    shot(d, "small-settings")
    click(d, "Devices", "button")
    said(d, "This computer")
    shot(d, "small-devices")
    d.key("ctrl+l")
    app.wait_node(d, "Master password")


def test_small_setup(d, run):
    """Every first-run page at 640 x 480."""
    daemon = run("none")
    daemon.app()
    app.wait_node(d, "Welcome to Voult")
    small(d)
    d.key("Return")
    app.wait_node(d, "Choose a master password")
    d.type(PASSWORD)
    shot(d, "small-password")
    d.key("Return")
    d.type(PASSWORD)
    d.key("Return")
    app.wait_node(d, "Save your recovery file")
    shot(d, "small-save")


# -- keyboard, timing and overlap -------------------------------------------


def focused(d):
    states = app.atspi(d).StateType
    for role, name, node in app.nodes(d):
        if node.get_state_set().contains(states.FOCUSED) and role != "frame":
            return role, name, node


def tab_to(d, name, most=60):
    """Tabs until the named control has focus."""
    for _ in range(most):
        now = focused(d)
        if now and now[1] == name:
            return now[2]
        d.key("Tab")
        time.sleep(0.15)
    raise AssertionError("Tab never reached %r" % name)


def on_screen(d, name):
    rect = extents(d, app.find(d, name))
    return rect.y > 60 and rect.y + rect.height <= d.window("^Voult$")["h"] + 40


def test_export_wrong_onto_taken(d, run):
    """A wrong password is called that, even when the name is taken too."""
    daemon = settings(d, run)
    taken = os.path.join(d.env["HOME"], "taken.voult")
    with open(taken, "w") as f:
        f.write("keep me")
    click(d, "Export…", "button")
    secret(d, "Master password", "wrong")
    d.key("Return")
    choose_save(d, taken, replace=True)
    said(d, "Wrong password.")
    assert not app.find(d, "A file named taken.voult is already there. Replace it?")


def test_sign_in_keys(d, run):
    """A sign-in done with the keyboard: focus stays by it, Enter sends the code."""
    fake_browser(d)
    daemon = settings(d, run)
    daemon.control("sign_in", mode="code")
    tab_to(d, "Connect Dropbox")
    d.key("Return")
    app.wait_node(d, "Code")
    d.wait_window("^Voult$", 10)
    time.sleep(1.0)
    d.type("AB12")
    d.key("Return")
    said(d, "Connected to Dropbox")
    assert daemon.seen("mailbox_code")


def test_sign_in_escape(d, run):
    """First run: after the sign-in buttons are replaced and back, Esc still works."""
    fake_browser(d)
    daemon = run("none")
    daemon.control("sign_in", mode="hang")
    daemon.app()
    click(d, "I already have Voult on another computer", "button")
    app.wait_node(d, "Add this computer")
    tab_to(d, "Connect Google Drive")
    d.key("Return")
    said(d, "Sign in to Google Drive in your browser")
    d.wait_window("^Voult$", 10)
    time.sleep(1.0)
    now = focused(d)
    assert now and now[1] == "Cancel", now
    d.key("Return")
    app.wait_node(d, "Connect Dropbox", "button")
    d.wait(lambda: daemon.seen("cancel_sign_in"), 5)
    time.sleep(0.5)
    d.key("Escape")
    app.wait_node(d, "Welcome to Voult")


def test_replace_warning(d, run):
    """Without the old file: a new one is no help against whoever holds it."""
    settings(d, run)
    click(d, "Replace recovery file…", "button")
    app.wait_node(d, "I have it", "button")
    said(d, "If you have it, the old file can no longer read new data or take back control, but "
            "with the synced folder it can still shut computers out.")
    said(d, "Without it, somebody with the old file and the synced folder can still take over "
            "this vault. If somebody else may have it, start a new vault from an export instead.")
    small(d)
    shot(d, "replace-ask")


def test_dialog_retry_keys(d, run):
    """A button that goes with its own press leaves the keyboard in the dialog."""
    daemon = settings(d, run)
    daemon.control("fail", do="take_back_choices", code="storage", message="The list did not load.")
    click(d, "Take back control…", "button")
    app.wait_node(d, "Choose file…", "button")
    d.key("Return")
    app.choose_file(d, recovery_file(d))
    said(d, "The list did not load.")
    daemon.control("fail", do="take_back_choices")
    tab_to(d, "Try again")
    d.key("Return")
    app.wait_node(d, "Keep Desktop in the study", "check box")
    time.sleep(0.5)
    d.key("Escape")
    app.gone(d, "Keep Desktop in the study")


def test_join_busy_cancel(d, run):
    """While the password is checked, Cancel does not pretend to work."""
    daemon = run("none")
    daemon.control("delay", do="finish_join", seconds=3)
    daemon.app()
    click(d, "I already have Voult on another computer", "button")
    reach_password(d)
    d.type(PASSWORD)
    d.key("Return")
    app.wait_node(d, "Unlocking…", "button")
    assert not enabled(d, "Cancel")
    app.wait_node(d, "Lock", "button")


def test_restore_incomplete(d, run):
    """Part of the vault is missing: warned first, and never a dead end."""
    urls = fake_browser(d)
    daemon = run("none")
    daemon.app()
    click(d, "Restore from a recovery file", "button")
    click(d, "Connect Google Drive", "button")
    app.wait_node(d, "Open your recovery file")
    opened(d, urls, "https://example.invalid/oauth")
    time.sleep(1.0)
    d.wait_window("^Voult$", 10, focused=True)
    path = recovery_file(d, "part.pdf", "%PDF VOULT-RECOVERY-V2 VOULT-INCOMPLETE")
    click(d, "Choose recovery file…", "button")
    app.choose_file(d, path)
    app.wait_node(d, "Part of your vault is missing")
    assert not app.find(d, "New master password", "password text")
    small(d)
    shot(d, "small-restore-incomplete")
    # Return is "Try again", never the choice that loses something.
    asked = len(daemon.seen("check_recovery_file"))
    d.key("Return")
    d.wait(lambda: len(daemon.seen("check_recovery_file")) > asked, 5)
    app.wait_node(d, "Try again", "button")
    click(d, "Restore what is here", "button")
    secret(d, "New master password", NEW)
    secret(d, "Repeat new password", NEW)
    d.key("Return")
    app.wait_node(d, "Your vault was found")
    d.key("Return")
    app.wait_node(d, "Lock", "button")
    assert daemon.state() == "unlocked"


def test_restore_keys(d, run):
    """Esc works on the restore pages, before and after signing in."""
    fake_browser(d)
    daemon = run("none")
    daemon.app()
    click(d, "Restore from a recovery file", "button")
    app.wait_node(d, "Restore your vault")
    time.sleep(0.5)
    d.key("Escape")
    app.wait_node(d, "Welcome to Voult")
    click(d, "Restore from a recovery file", "button")
    app.wait_node(d, "Restore your vault")
    tab_to(d, "Connect Google Drive")
    d.key("Return")
    app.wait_node(d, "Open your recovery file")
    d.wait_window("^Voult$", 10)
    time.sleep(1.0)
    now = focused(d)
    assert now and now[1] == "Choose recovery file…", now
    d.key("Escape")
    app.wait_node(d, "Welcome to Voult")


def test_keyboard_scroll(d, run):
    """640 x 480: what Tab reaches is scrolled into view."""
    daemon = settings(d, run)
    small(d)
    for name in ("Take back control…", "Remove Chrome", "Export…"):
        tab_to(d, name)
        time.sleep(0.4)
        shot(d, "tab-" + name.split()[0].lower())
        assert on_screen(d, name), "%s has focus off screen" % name


def test_prompt_over_dialog(d, run):
    """A join request arriving over a dialog is on top and can be answered."""
    daemon = settings(d, run)
    click(d, "Change master password…", "button")
    app.wait_node(d, "Current master password")
    daemon.control("join")
    app.wait_node(d, "Don't allow", "button")
    time.sleep(0.8)
    shot(d, "prompt-over-dialog")
    app.click(d, "Don't allow", "button")
    d.wait(lambda: daemon.seen("answer_join"), 5)
    d.type("x")  # back in the dialog
    app.wait_node(d, "Current master password")


def test_busy_keyboard(d, run):
    """While a dialog waits for a slow daemon the keyboard stays in it."""
    daemon = settings(d, run)
    daemon.control("delay", do="change_password", seconds=4)
    click(d, "Change master password…", "button")
    app.wait_node(d, "Current master password")
    d.type("wrong")
    d.key("Return")
    d.type(NEW)
    d.key("Return")
    d.type(NEW)
    tab_to(d, "Change password", 8)
    d.key("Return")
    time.sleep(0.5)
    d.key("Escape")
    d.type("x")
    time.sleep(0.5)
    assert app.find(d, "Current master password"), "the keys left the dialog"
    said(d, "That is not your current password.")
    d.type(PASSWORD)  # focus is in the current password, selected
    d.key("Return")
    said(d, "Master password changed.")


def test_lock_during_chooser(d, run):
    """Locked while choosing where to save: no file that was never taken into use."""
    daemon = settings(d, run)
    click(d, "Replace recovery file…", "button")
    click(d, "I don't have it", "button")
    app.wait_node(d, "Save recovery file…", "button")
    d.key("Return")
    d.wait_window("Save", 30, focused=True)
    daemon.control("lock")
    time.sleep(1.0)
    path = os.path.join(d.env["HOME"], "late.pdf")
    choose_save(d, path)
    time.sleep(1.0)
    assert not os.path.exists(path)


def test_take_back_unknown(d, run):
    """The computers must be listed before any can be removed; wrong file goes back."""
    daemon = settings(d, run)
    daemon.control("fail", do="take_back_choices", code="storage", message="The list did not load.")
    click(d, "Take back control…", "button")
    app.wait_node(d, "Choose file…", "button")
    d.key("Return")
    app.choose_file(d, recovery_file(d))
    said(d, "The list did not load.")
    assert not app.find(d, "Only this computer stays in your vault.")
    secret(d, "Master password", PASSWORD)
    d.key("Return")
    time.sleep(1.0)
    assert not daemon.seen("take_back_control")
    daemon.control("fail", do="take_back_choices")
    click(d, "Try again", "button")
    app.wait_node(d, "Keep Desktop in the study", "check box")
    daemon.control("fail", do="take_back_control", code="recovery_file",
                   message="Not this vault's file.")
    tab_to(d, "Take back control")
    d.key("Return")
    said(d, "Not this vault's file.")
    click(d, "Choose another file", "button")
    app.wait_node(d, "Choose file…", "button")


def test_removed_keyboard(d, run):
    """Every listed login can be reached without a pointer; one is one."""
    daemon = run("unlocked", "--items", "200")
    urls = fake_browser(d)
    daemon.app()
    click(d, "Devices", "button")
    click(d, "Remove Desktop in the study", "button")
    click(d, "Remove computer", "button")
    said(d, "Change these 200 passwords.")
    time.sleep(0.5)
    d.key("End")
    d.key("Return")
    opened(d, urls, "https://site199.example")
    time.sleep(1.0)
    d.wait_window("^Voult$", 10)
    d.key("ctrl+l")
    app.wait_node(d, "Master password")
    assert not any("Login 0" in n for n in app.names(d))


def test_removed_one(d, run):
    for items, words in (("1", "Change this password."), ("0", "It had no passwords to read.")):
        daemon = run("unlocked", "--items", items)
        app_ = daemon.app()
        click(d, "Devices", "button")
        click(d, "Remove Desktop in the study", "button")
        click(d, "Remove computer", "button")
        said(d, words)
        daemon.stop()
        d.wait(lambda: not d.window("^Voult$"), 10)


def test_join_password_forgotten(d, run):
    """A typed master password does not wait around for the next attempt."""
    daemon = run("none")
    daemon.app()
    click(d, "I already have Voult on another computer", "button")
    reach_password(d)
    d.type("half typed")
    daemon.control("joining", progress={"step": "failed", "reason": "offline"})
    app.wait_node(d, "This computer was not added")
    daemon.control("joining", progress={"step": "password"})
    app.wait_node(d, "Enter your master password")
    assert not enabled(d, "Finish")


def test_stale_sign_in(d, run):
    """A late answer to a cancelled sign-in opens nothing."""
    urls = fake_browser(d)
    daemon = settings(d, run)
    # Long enough that "Cancel" comes before the answer on a busy computer too.
    daemon.control("delay", do="connect_mailbox", seconds=6)
    daemon.control("sign_in", mode="hang")  # or it may be done before "Cancel"
    click(d, "Connect Google Drive", "button")
    click(d, "Cancel", "button")
    assert daemon.seen("cancel_sign_in")
    click(d, "Connect Dropbox", "button")
    time.sleep(9)
    assert len(open(urls).read().split()) == 1, open(urls).read()


def test_settings_retry(d, run):
    """Settings that did not load can be asked for again."""
    daemon = run("unlocked", "--error", "settings=storage:Settings did not load.")
    daemon.app()
    click(d, "Settings", "button")
    said(d, "Settings did not load.")
    daemon.control("fail", do="settings")
    click(d, "Try again", "button")
    app.wait_node(d, "Lock after 15 min")
    assert not app.find(d, "Settings did not load.")


def test_export_replace(d, run):
    """A file that is there is replaced only after saying so in Voult."""
    daemon = settings(d, run)
    taken = os.path.join(d.env["HOME"], "taken.voult")
    with open(taken, "w") as f:
        f.write("keep me")
    click(d, "Export…", "button")
    secret(d, "Master password", PASSWORD)
    d.key("Return")
    choose_save(d, taken, replace=True)
    said(d, "A file named taken.voult is already there. Replace it?")
    with open(taken) as f:
        assert f.read() == "keep me"
    click(d, "Replace", "button")
    said(d, "Your recovery file opens it.")
    with open(taken, "rb") as f:
        assert f.read() != b"keep me"
    assert [r["overwrite"] for r in daemon.seen("export")] == [False, True]


def test_recovery_lost(d, run):
    """A recovery file that stopped working: said in a banner and in Settings until replaced."""
    text = ("Your recovery file no longer works. Make a new one. An older file may still be "
            "able to take over this vault.")
    daemon = run("unlocked")
    daemon.app()
    app.wait_node(d, "Lock", "button")
    daemon.control("recovery_lost")
    said(d, text)
    shot(d, "recovery-lost-banner")
    click(d, "Make a new one", "button")
    app.wait_node(d, "I don't have it", "button")
    click(d, "Cancel", "button")
    app.wait_node(d, "Make a new recovery file…", "button")
    w = d.window("^Voult$")
    d.move(w["x"] + w["w"] * 2 // 3, w["y"] + w["h"] // 2)
    d.scroll(600)
    shot(d, "recovery-lost-settings")
    click(d, "Make a new recovery file…", "button")
    click(d, "I don't have it", "button")
    click(d, "Save recovery file…", "button")
    choose_save(d, os.path.join(d.env["HOME"], "after-loss.pdf"))
    click(d, "Done", "button")
    app.gone(d, text)
    app.wait_node(d, "Add a computer", "button")
    click(d, "Settings", "button")
    app.wait_node(d, "Replace recovery file…", "button")
    # This file was made while the other computer was a member.
    click(d, "Devices", "button")
    click(d, "Remove Desktop in the study", "button")
    click(d, "Remove computer", "button")
    said(d, "Your recovery file was made while Desktop in the study was in your vault.")
    shot(d, "removed-file-exposed")


def test_removed_here(d, run):
    """Removed elsewhere: export what is held, or start over behind a question."""
    daemon = run("unlocked")
    daemon.app()
    app.wait_node(d, "Lock", "button")
    daemon.control("remove")
    app.wait_node(d, "This computer was removed from your vault")
    assert not app.find(d, "GitHub, sam@example.com, two versions")
    shot(d, "removed-here")
    taken = os.path.join(d.env["HOME"], "taken.csv")
    with open(taken, "w") as f:
        f.write("keep me")
    click(d, "Export what it holds…", "button")
    click(d, "CSV, not encrypted")
    said(d, "cells that start with = + - @")
    secret(d, "Master password", PASSWORD)
    d.key("Return")
    choose_save(d, taken, replace=True)
    said(d, "A file named taken.csv is already there. Replace it?")
    shot(d, "export-taken")
    with open(taken) as f:
        assert f.read() == "keep me"
    d.key("Return")  # "Choose another…" has focus
    path = os.path.join(d.env["HOME"], "held.csv")
    choose_save(d, path)
    said(d, "Delete it as soon as you're done.")
    assert os.path.exists(path)
    d.key("Return")
    click(d, "Start over…", "button")
    said(d, "This deletes every login, note and folder still held on this computer")
    shot(d, "start-over")
    d.key("Return")  # "Cancel" has focus
    app.gone(d, "Start over?")
    assert not daemon.seen("start_over")
    click(d, "Start over…", "button")
    click(d, "Delete and start over", "button")
    app.wait_node(d, "Welcome to Voult")
    assert daemon.seen("start_over") and daemon.state() == "none"


def close_window(d, how):
    if how == "button":
        click(d, "Close", "button")
    else:  # what the compositor sends for Alt+F4 or the overview
        d.eval("global.get_window_actors()[0].meta_window.delete(global.get_current_time()); true")


def test_close_setup(d, run):
    """Closing in the middle of setup leaves no vault, and no question."""
    for how in ("button", "compositor"):
        daemon = run("none")
        daemon.app()
        app.wait_node(d, "Welcome to Voult")
        d.key("Return")
        app.wait_node(d, "Choose a master password")
        d.type(PASSWORD)
        d.key("Return")
        d.type(PASSWORD)
        d.key("Return")
        app.wait_node(d, "Save your recovery file")
        close_window(d, how)
        d.wait(lambda: not d.window("^Voult$"), 10)
        assert daemon.state() == "none" and not daemon.seen("commit_setup")
        daemon.app()
        app.wait_node(d, "Welcome to Voult")
        daemon.stop()
        d.wait(lambda: not d.window("^Voult$"), 10)


DRAG_SOURCE = """
import sys, gi
gi.require_version("Gtk", "4.0")
gi.require_version("Gdk", "4.0")
from gi.repository import Gdk, Gio, GLib, Gtk
application = Gtk.Application()
def activate(a):
    window = Gtk.ApplicationWindow(application=a, title="Drag source")
    window.set_default_size(200, 200)
    label = Gtk.Label(label="drag me")
    source = Gtk.DragSource()
    files = Gdk.FileList.new_from_list([Gio.File.new_for_path(sys.argv[1])])
    source.connect("prepare", lambda *_: Gdk.ContentProvider.new_for_value(files))
    label.add_controller(source)
    window.set_child(label)
    window.present()
application.connect("activate", activate)
application.run([])
"""


def drag_source(d, path):
    """A second window that offers `path` to be dragged, beside the app's."""
    script = os.path.join(d.root, "drag.py")
    with open(script, "w") as f:
        f.write(DRAG_SOURCE)
    p = d.spawn([sys.executable, "-B", script, path])
    d.wait_window("Drag source", 20)
    d.eval("global.get_window_actors().map(a => a.meta_window)"
           ".find(w => w.get_title() === 'Drag source').move_frame(true, 1040, 100); true")
    time.sleep(0.8)
    return p


def drop(d, path, x, y):
    """Drags `path` from another window onto the point of the screen."""
    source = drag_source(d, path)
    w = d.window("Drag source")
    d.move(w["x"] + w["w"] // 2, w["y"] + w["h"] // 2)
    d._input("NotifyPointerButton", "(ib)", 0x110, True)
    time.sleep(0.3)
    for step in range(1, 11):
        d.move(w["x"] + w["w"] // 2 + (x - w["x"] - w["w"] // 2) * step // 10,
               w["y"] + w["h"] // 2 + (y - w["y"] - w["h"] // 2) * step // 10)
        time.sleep(0.05)
    time.sleep(0.5)
    d._input("NotifyPointerButton", "(ib)", 0x110, False)
    time.sleep(0.8)
    source.terminate()
    source.wait(5)
    d.wait(lambda: not d.window("Drag source"), 10)


def test_drop(d, run):
    """A recovery file dragged onto the window: unlock, restore, Settings."""
    path = recovery_file(d, "dropped.pdf")
    # Inside the 640 x 480 window, away from any control.
    x, y = 100 + 120, 80 + 300
    daemon = run("locked")
    with open(path, "wb") as f:
        f.write(daemon.recovery_pdf())
    daemon.app()
    small(d)
    click(d, "Forgot password?", "button")
    click(d, "Use recovery file", "button")
    app.wait_node(d, "Choose file…", "button")
    drop(d, path, x, y)
    app.wait_node(d, "New master password")  # the file was read
    daemon.stop()
    d.wait(lambda: not d.window("^Voult$"), 10)

    daemon = run("none", "--sync", "synced")
    daemon.app()
    small(d)
    click(d, "Restore from a recovery file", "button")
    app.wait_node(d, "Choose recovery file…", "button")
    drop(d, path, x, y)
    said(d, "dropped.pdf")
    daemon.stop()
    d.wait(lambda: not d.window("^Voult$"), 10)

    daemon = settings(d, run)
    small(d)
    click(d, "Replace recovery file…", "button")
    click(d, "I have it", "button")
    app.wait_node(d, "Choose file…", "button")
    drop(d, path, x, y)
    d.wait(lambda: daemon.seen("prepare_recovery_file"), 10)
    app.wait_node(d, "Save recovery file…", "button")


def press(d, name):
    """Reaches the control with Tab alone and presses it."""
    tab_to(d, name)
    d.key("Return")


def test_keyboard_actions(d, run):
    """Every action of Settings and Devices, without a pointer."""
    daemon = settings(d, run, "--sync", "synced")
    for name, command in (("Lock after 5 min", "set_settings"),
                          ("Clear the clipboard after 60 seconds", "set_settings"),
                          ("Sync with my computers on the same network", "set_settings"),
                          ("Sync now", "sync_now")):
        before = len(daemon.seen(command))
        tab_to(d, name)
        d.key("space" if name.startswith("Sync with") else "Return")
        d.wait(lambda: len(daemon.seen(command)) > before, 5)
    tab_to(d, "Name")
    d.key("ctrl+a")
    d.type("Keys")
    press(d, "Rename")
    d.wait(lambda: daemon.seen("rename_vault"), 5)
    for name, title in (("Change master password…", "Current master password"),
                        ("Replace recovery file…", "I have it"),
                        ("Take back control…", "Choose file…"),
                        ("Import…", "Choose file…"),
                        ("Export…", "Encrypted file")):
        press(d, name)
        said(d, title)
        d.key("Escape")
        app.gone(d, title)
        assert focused(d)[1] == name, "%s: focus went to %r" % (name, focused(d))
    for name, question in (("Remove Chrome", "Remove Chrome?"),
                           ("Disconnect", "Disconnect Google Drive?")):
        press(d, name)
        app.wait_node(d, question)
        d.key("Escape")
        app.gone(d, question)

    click(d, "Devices", "button")
    press(d, "Add a computer")
    said(d, "This computer can be found for")
    press(d, "Stop")
    app.wait_node(d, "Add a computer", "button")
    press(d, "Rename Desktop in the study")
    app.wait_node(d, "Name", "entry")
    d.key("ctrl+a")
    d.type("Study")
    d.key("Return")
    app.wait_node(d, "Remove Study", "button")
    press(d, "Remove Study")
    press(d, "Remove computer")
    app.wait_node(d, "Study was removed")
    press(d, "Replace recovery file…")
    app.wait_node(d, "I have it", "button")
    d.key("Escape")
    app.gone(d, "I have it")
    press(d, "Done")
    app.wait_node(d, "Add a computer", "button")


def test_behind_dialog(d, run):
    """Nothing behind a dialog reacts, the title bar's search included."""
    daemon = settings(d, run)
    click(d, "All items, 39", "button")
    app.wait_node(d, "Lock", "button")
    click(d, "Settings", "button")
    click(d, "Export…", "button")
    app.wait_node(d, "Master password")
    d.type("abc")
    w = d.window("^Voult$")
    d.click(w["x"] + w["w"] // 2, w["y"] + 24)  # the search field's place
    time.sleep(0.3)
    d.type("def")
    time.sleep(0.5)
    now = focused(d)
    assert now and now[1] != "Search", now
    assert app.find(d, "Encrypted file"), "the dialog is gone"
    shot(d, "behind-dialog")


def box_height(path, x, y):
    """The height of the box around the point, by the colour of its fill."""
    import gi

    gi.require_version("GdkPixbuf", "2.0")
    from gi.repository import GdkPixbuf

    image = GdkPixbuf.Pixbuf.new_from_file(path)
    pixels, stride, size = image.get_pixels(), image.get_rowstride(), image.get_n_channels()

    def at(row):
        return pixels[row * stride + x * size:row * stride + x * size + 3]

    top = bottom = y
    while at(top - 1) == at(y):
        top -= 1
    while at(bottom + 1) == at(y):
        bottom += 1
    return bottom - top + 1 + 2  # and its border


def test_sandboxed_browsers(d, run):
    """A Snap or Flatpak browser is found by looking and named; none, nothing."""
    daemon = run("unlocked")
    system = os.path.join(d.root, "system")
    os.makedirs(os.path.join(system, "snap", "chromium"), exist_ok=True)
    os.makedirs(os.path.join(system, "var/lib/flatpak/app/com.brave.Browser"), exist_ok=True)
    for root, says in ((system, True), (os.path.join(d.root, "no-system"), False)):
        process = daemon.app(VOULT_SYSTEM_ROOT=root)
        click(d, "Settings", "button")
        said(d, "Browsers")
        found = [n for n in app.names(d) if "Cannot connect to Voult" in n]
        if says:
            assert found and "Chromium (Snap), Brave (Flatpak)." in found[0], found
            shot(d, "sandboxed")
        else:
            assert not found, found
        process.terminate()
        process.wait(10)


def test_field_heights(d, run):
    """Text fields are as high as the other controls. AT-SPI knows only the line
    of text, so the box is measured in the picture."""
    daemon = settings(d, run)
    w = d.window("^Voult$")
    path = OUT + "/field-heights.png"
    time.sleep(0.5)
    d.screenshot(path)
    for name, role in (("Name", "entry"), ("Search", None)):
        rect = extents(d, app.find(d, name, role))
        x = w["x"] + rect.x + rect.width - 3
        height = box_height(path, x, w["y"] + rect.y + rect.height // 2)
        assert height == 32, (name, height)


def test_busy_focus(d, run):
    """A button that becomes busy keeps the keyboard focus."""
    daemon = settings(d, run)
    daemon.control("delay", do="change_password", seconds=3)
    click(d, "Change master password…", "button")
    app.wait_node(d, "Current master password")
    d.type(PASSWORD)
    d.key("Return")
    d.type(NEW)
    d.key("Return")
    d.type(NEW)
    tab_to(d, "Change password", 8)
    d.key("Return")
    time.sleep(1.0)
    assert focused(d)[1] == "Changing…", focused(d)
    said(d, "Master password changed.")


def test_allow_waits_for_focus(d, run):
    """Allow's half second starts when the window has focus."""
    daemon = run("unlocked", "--join-prompt")
    daemon.app("--prompt", title="Voult request")
    app.wait_node(d, "4 8 2, 9 1 3")
    time.sleep(0.8)
    other = drag_source(d, recovery_file(d))
    d.eval("global.get_window_actors().map(a => a.meta_window)"
           ".find(w => w.get_title() === 'Drag source').activate(global.get_current_time()); true")
    d.wait_window("Drag source", 10, focused=True)
    time.sleep(1.0)
    d.eval("global.get_window_actors().map(a => a.meta_window)"
           ".find(w => w.get_title() === 'Voult request').activate(global.get_current_time()); true")
    d.wait_window("Voult request", 10, focused=True)
    app.click(d, "Allow", "button", window="Voult request")
    assert not daemon.seen("answer_join"), "Allow worked at once"
    time.sleep(0.8)
    app.click(d, "Allow", "button", window="Voult request")
    d.wait(lambda: daemon.seen("answer_join"), 5)
    other.terminate()
    other.wait(5)


# What the real daemon cannot be brought to on this machine alone.
SECOND = "needs a second computer; test_walkthrough.py pairs two real daemons"
CLOUD = "needs a cloud account and a vault in it"
FAKE_ONLY = {
    **dict.fromkeys(["join", "join_differs", "join_failures", "join_password_forgotten",
                     "devices", "add_computer", "take_back", "removed_keyboard",
                     "removed_one"], SECOND),
    **dict.fromkeys(["restore", "restore_keys", "restore_incomplete", "mailbox"], CLOUD),
    "import": "reads canned rows the daemon never parses; test_walkthrough.py imports real files",
}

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
                daemons.append(app.Daemon(d, args.daemon, state, list(extra)))
                return daemons[-1]

            try:
                if args.daemon == "real" and name in FAKE_ONLY:
                    raise app.Skip(FAKE_ONLY[name])
                TESTS[name](d, run)
                print("PASS", name, flush=True)
            except app.Skip as reason:
                print("SKIP", name, "(needs the fake daemon: %s)" % reason, flush=True)
            except Exception:
                failed.append(name)
                print("FAIL", name)
                traceback.print_exc()
                d.screenshot("%s/fail-%s.png" % (OUT, name))
            finally:
                for daemon in daemons:
                    daemon.stop()
                for window in d.windows():  # a chooser left open by a failure
                    if window["title"] != "Voult":
                        d.key("Escape")
                d.wait(lambda: not d.window("^Voult$"), 10)
    print("%d failed" % len(failed) if failed else "all passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
