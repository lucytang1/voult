#!/usr/bin/env python3
"""Plan walkthroughs 1 (first computer), 5 (forgotten password) and 2 (second
computer), the M3 import box and a log audit, with nothing faked but the cloud:
the real app, daemon, tray, browser host, extension and Chrome, from an empty
home directory, in one private GNOME session.

    cargo build -p voultd -p voult-app -p voult-tray -p voult-browser-host
    (cd apps/extension && npm run build)
    python3 -B scripts/test-desktop/test_walkthrough.py            # all
    python3 -B scripts/test-desktop/test_walkthrough.py first orca # in this order

The app is driven with the keyboard only. Stand-ins: scripts/test-sync/
fake_cloud.py for Google Drive (the "browser" that signs in only fetches the
address), the StatusNotifier host of test_tray.py (GNOME has none of its own),
and `Extensions.loadUnpacked` for installing from the store. Walkthroughs run one
after the other on the same vault, so later ones need `first`.
"""

import json
import os
import shutil
import signal
import subprocess
import sys
import time
import traceback
import urllib.request
import zipfile

sys.dont_write_bytecode = True
os.environ.setdefault("VOULT_TEST_OUT", "/tmp/claude-1000/voult/m3p2a/walkthrough")

import test_app as app  # noqa: E402
import test_items as items  # noqa: E402
import test_settings as screens  # noqa: E402
import test_tray as tray  # noqa: E402
from chrome import Chrome  # noqa: E402
from desktop import Desktop  # noqa: E402

OUT = app.OUT
ROOT = app.ROOT
APP = app.APP
TARGET = app.TARGET
PASSWORD = "walkthrough heron meadow 41"
NEW = "seven green ladders lean 9"
TITLE, USERNAME, SECRET, SITE = ("Quince Grocers", "marigold@example.net",
                                 "zq-Plum-Tart-7#", "quince-grocers.example")
COMPUTER_B = "Basalt-Desktop"
RECOVERY = "tamarisk-recovery.pdf"
IMPORTED = 500


def shot(d, name):
    time.sleep(0.4)
    d.screenshot("%s/%s.png" % (OUT, name))


def wrapper(path, program, log):
    """`program` with its output kept, so that the audit can read it."""
    with open(path, "w") as f:
        f.write('#!/bin/sh\nexec "%s" "$@" >> "%s" 2>&1\n' % (program, log))
    os.chmod(path, 0o700)
    return path


class Computer:
    """One computer: a runtime and data directory of its own, and its app."""

    def __init__(self, d, name, **env):
        self.d, self.name, self.process = d, name, None
        self.root = os.path.join(d.root, name)
        os.makedirs(self.root, exist_ok=True)
        self.run = env.get("XDG_RUNTIME_DIR", d.env["XDG_RUNTIME_DIR"])
        self.env = {
            "VOULT_DAEMON": wrapper(os.path.join(self.root, "start-voultd"),
                                    os.path.join(TARGET, "voultd"),
                                    os.path.join(OUT, name + "-voultd.log")),
            **env,
        }

    def open(self, *args, title="^Voult$"):
        log = open(os.path.join(OUT, self.name + "-app.log"), "a")
        self.process = self.d.spawn([APP, *args], env=self.env, stdout=log, stderr=log)
        self.d.wait(lambda: self.window(title), 30)
        self.use(title)
        time.sleep(0.8)
        return self

    def window(self, title="^Voult$"):
        w = self.d.window(title)
        return next((x for x in self.d.windows()
                     if x["pid"] == self.process.pid and x["title"] == (w or {}).get("title")), None)

    def use(self, title="^Voult$"):
        """Gives this computer's window the keyboard, as Alt+Tab would."""
        self.d.app_pid = self.process.pid
        self.d.eval("global.get_window_actors().map(a => a.meta_window)"
                    ".find(w => w.get_pid() === %d).activate(global.get_current_time()); true"
                    % self.process.pid)
        self.d.wait(lambda: (self.window(title) or {}).get("focused"), 10)
        time.sleep(0.3)

    def ask(self, do, **fields):
        """What a test may check behind the app's back."""
        with app.Connection(os.path.join(self.run, "voult", "daemon.sock")) as c:
            return c.request({"do": do, **fields})

    def state(self):
        return self.ask("status")["state"]

    def quit(self):
        """The daemon and everything it started."""
        if os.path.exists(os.path.join(self.run, "voult", "daemon.sock")):
            try:
                self.ask("quit")
            except (OSError, RuntimeError, StopIteration):
                pass
        if self.process and self.process.poll() is None:
            self.process.terminate()
            self.process.wait(10)


def press(d, name, timeout=20):
    """Tab to the named control and press it."""
    app.wait_node(d, name, timeout=timeout)
    items.tab_to(d, name)
    d.key("Return")
    time.sleep(0.3)


def focus(d, name):
    app.wait_node(d, name)
    items.tab_to(d, name)


def disk(data):
    return sorted(os.path.relpath(os.path.join(base, f), data)
                  for base, _, files in os.walk(data) for f in files)


def data_dir(d):
    return os.path.join(d.env["XDG_DATA_HOME"], "voult")


def to_recovery_step(d):
    app.wait_node(d, "Welcome to Voult")
    d.key("Return")
    app.wait_node(d, "Choose a master password")
    d.type(PASSWORD)
    d.key("Return")
    d.type(PASSWORD)
    d.key("Return")
    app.wait_node(d, "Save your recovery file")


def save_recovery(d, name):
    press(d, "Save recovery file…")
    path = os.path.join(d.env["HOME"], name)
    screens.choose_save(d, path)
    screens.said(d, "Saved and checked:")
    return path


# -- walkthroughs ----------------------------------------------------------


def test_quit_before_saving(d, world):
    """M3: quitting before Continue leaves nothing of a vault on disk."""
    a = world["a"]
    assert not os.path.exists(data_dir(d)), disk(data_dir(d))
    for step, saved in (("at-save", False), ("saved", True)):
        a.open()
        to_recovery_step(d)
        if saved:
            save_recovery(d, "never-used.pdf")
        shot(d, "quit-" + step)
        d.key("alt+F4")
        assert a.process.wait(10) == 0
        assert a.state() == "none"
        a.quit()
        d.wait(lambda: not os.path.exists(os.path.join(a.run, "voult", "daemon.sock")), 10)
        assert disk(data_dir(d)) == [], (step, disk(data_dir(d)))
    os.remove(os.path.join(d.env["HOME"], "never-used.pdf"))


def test_first(d, world):
    """Walkthrough 1: password, recovery file, Drive, browser extension."""
    a = world["a"]
    assert disk(data_dir(d)) == [], disk(data_dir(d))
    a.open()
    app.wait_node(d, "Welcome to Voult")
    shot(d, "1-welcome")
    d.key("Return")
    app.wait_node(d, "Choose a master password")
    shot(d, "2-password")
    d.type(PASSWORD)
    d.key("Return")
    d.type(PASSWORD)
    shot(d, "3-password-typed")
    d.key("Return")
    app.wait_node(d, "Save your recovery file")
    shot(d, "4-save")
    assert a.state() == "none"
    world["recovery"] = save_recovery(d, RECOVERY)
    shot(d, "5-saved")
    press(d, "Continue")
    app.wait_node(d, "Your vault is ready")
    shot(d, "6-ready")
    press(d, "Open Voult")
    app.wait_node(d, "Lock", "button")
    shot(d, "7-empty")
    assert a.state() == "unlocked"

    # The tray the daemon started shows the vault.
    watcher = world["watcher"]
    d.wait(lambda: watcher.items, 10)

    # A first item.
    d.key("ctrl+n")
    app.wait_node(d, "New item")
    for text in (TITLE, USERNAME, SECRET):
        d.type(text)
        d.key("Tab")
    focus(d, "Website 1")
    d.type(SITE)
    shot(d, "8-new-item")
    d.key("ctrl+s")
    app.wait_node(d, "All items, 1")
    shot(d, "9-item")

    # Drive, optional.
    press(d, "Settings")
    press(d, "Connect Google Drive")
    sign_in(d)
    a.use()
    screens.said(d, "Connected to Google Drive")
    d.wait(lambda: a.ask("status")["sync"]["state"] == "synced", 30, step=0.3)
    shot(d, "10-drive")

    # The extension, installed and asking.
    from test_extension import DIST

    chrome = world["chrome"]
    chrome.launch()
    chrome.load_extension(DIST)
    popup = world["popup"] = open_popup(chrome)
    popup.shows("Approve this browser in Voult", 30)
    asked = d.wait(lambda: a.ask("status")["browser"], 20)
    # What the daemon saw itself, not what the browser calls itself.
    program = os.path.realpath(chrome.binary)
    if program.endswith("google-chrome"):  # the package's wrapper script
        program = os.path.join(os.path.dirname(program), "chrome")
    assert asked["program"] == program, asked
    popup.shot("11-popup-asks")
    a.use()
    app.wait_node(d, "Allow", "button")
    shot(d, "12-approve")
    screens.said(d, "The program asking is " + program)
    screens.said(d, "Voult cannot check that")
    time.sleep(0.7)  # Allow counts only once the window has had focus
    press(d, "Allow")
    popup.shows(TITLE, 20)
    popup.shot("13-popup")


def open_popup(chrome):
    from test_extension import EXTENSION, Tab

    target = chrome.cdp("Target.createTarget",
                        {"url": "chrome-extension://%s/popup.html" % EXTENSION})["targetId"]
    tab = Tab(chrome, target)
    tab.cdp("Emulation.setDeviceMetricsOverride",
            {"width": 780, "height": 580, "deviceScaleFactor": 1, "mobile": False})
    return tab


def sign_in(d, urls=None):
    """What the user does in the browser the app opened."""
    urls = urls or os.path.join(d.root, "urls")
    d.wait(lambda: os.path.exists(urls) and open(urls).read().endswith("\n"), 20, step=0.2)
    with open(urls) as f:
        address = f.read().split()[-1]
    with urllib.request.urlopen(address, timeout=20) as page:
        page.read()
    os.remove(urls)
    time.sleep(0.5)


def test_forgotten(d, world):
    """Walkthrough 5: the recovery file and a new password, with no network."""
    a = world["a"]
    world["cloud"].pause()  # offline: nothing answers
    a.use()
    d.key("ctrl+l")
    app.wait_node(d, "Master password")
    shot(d, "5-1-locked")
    press(d, "Forgot password?")
    press(d, "Use recovery file")
    app.wait_node(d, "Choose file…", "button")
    shot(d, "5-2-choose")
    press(d, "Choose file…")
    app.choose_file(d, world["recovery"])
    app.wait_node(d, "New master password")
    d.type(NEW)
    d.key("Return")
    d.type(NEW)
    shot(d, "5-3-new-password")
    d.key("Return")
    app.wait_node(d, "Lock", "button", timeout=30)
    shot(d, "5-4-open")
    d.key("ctrl+l")
    app.wait_node(d, "Master password")
    d.type(PASSWORD)
    d.key("Return")
    screens.said(d, "Wrong password")
    assert a.state() == "locked"
    d.type(NEW)
    d.key("Return")
    app.wait_node(d, "Lock", "button")
    world["password"] = NEW
    world["cloud"].resume()


def test_orca(d, world):
    """M3: unlock, search and copy, as Orca says them."""
    a = world["a"]
    a.use()
    app.wait_node(d, "Lock", "button")
    debug = os.path.join(OUT, "orca-debug.log")
    log = open(os.path.join(OUT, "orca.stderr"), "w")
    # A speech system that does not exist and a dead speechd: nothing can sound.
    orca = d.spawn(["orca", "--replace", "--debug-file", debug, "--speech-system", "none"],
                   env={"SPEECHD_ADDRESS": "unix_socket:/nonexistent", "SPEECHD_CMD": "/bin/false"},
                   stdout=log, stderr=log)
    steps = []

    def step(label, action):
        steps.append((label, time.strftime("%H:%M:%S")))
        time.sleep(1.1)  # the log is split by whole seconds
        action()
        time.sleep(3)

    try:
        time.sleep(6)
        assert orca.poll() is None, "Orca did not start"
        step("field", lambda: d.key("ctrl+l"))
        app.wait_node(d, "Master password")
        step("typing", lambda: d.type(world["password"], delay=0.1))
        step("unlock", lambda: d.key("Return"))
        app.wait_node(d, "Lock", "button")
        step("search", lambda: d.type("quince", delay=0.2))
        step("result", lambda: d.key("Down"))
        step("copy", lambda: d.key("ctrl+c"))
        steps.append(("end", time.strftime("%H:%M:%S")))
    finally:
        orca.send_signal(2)
        orca.wait(20)
    spoken = []
    with open(debug, errors="replace") as f:
        for line in f:
            if "SPEECH OUTPUT: '" in line:
                spoken.append((line[:8], line.split("SPEECH OUTPUT: '", 1)[1].rsplit("' {", 1)[0]))
    os.remove(debug)  # holds everything on screen
    said = {label: [text for at, text in spoken if start <= at < end]
            for (label, start), (_, end) in zip(steps, steps[1:])}
    for label, texts in said.items():
        print("    orca %s: %s" % (label, texts))
    heard = lambda label, word: any(word.lower() in t.lower() for t in said[label])
    assert heard("field", "Master password"), "the password field is not announced"
    assert not any(world["password"] in t for _, t in spoken)
    assert heard("result", TITLE), "the found row is not announced"
    assert items.clipboard(d) == SECRET, "nothing was copied"
    assert heard("copy", "copied"), "Orca says nothing when the password is copied"
    d.key("Escape")
    d.key("Escape")


def test_second(d, world):
    """Walkthrough 2: sign in to Drive, compare a number, Allow, password."""
    a = world["a"]
    a.use()
    if not app.find(d, "Lock", "button"):
        d.type(world["password"])
        d.key("Return")
    app.wait_node(d, "Lock", "button")
    d.wait(lambda: a.ask("status")["sync"]["state"] == "synced", 60, step=0.5)

    run = os.path.join(d.root, "run-b")
    os.makedirs(run, mode=0o700)
    data = os.path.join(d.root, "data-b")
    b = world["b"] = Computer(
        d, "b", XDG_RUNTIME_DIR=run, VOULT_DATA_DIR=data, VOULT_TRAY="/bin/true",
        WAYLAND_DISPLAY=os.path.join(d.env["XDG_RUNTIME_DIR"], d.env["WAYLAND_DISPLAY"]))
    b.open()
    app.wait_node(d, "Welcome to Voult")
    press(d, "I already have Voult on another computer")
    app.wait_node(d, "Add this computer")
    focus(d, "This computer's name")
    d.key("ctrl+a")
    d.type(COMPUTER_B)
    shot(d, "2-1-b-add")
    press(d, "Connect Google Drive")
    sign_in(d)
    b.use()
    app.wait_node(d, "Looking for your other computer\u2026", timeout=30)
    shot(d, "2-2-b-looking")
    # "Open Voult on your other computer": the user turns to it.
    a.use()
    d.move(300, 400)  # using it is what makes it check at once
    d.move(360, 420)
    asked = time.monotonic()
    d.wait(lambda: a.ask("status")["join"], 150, step=0.5)
    waited = time.monotonic() - asked
    print("    the other computer asked after %d s" % waited)
    assert waited < 20, "turning to Voult did not make it look"
    b.use()
    on_b = d.wait(lambda: number(d), 60, step=0.3)
    shot(d, "2-3-b-number")
    a.use()
    app.wait_node(d, "Allow", "button")
    screens.said(d, "%s wants to join" % COMPUTER_B)
    on_a = number(d)
    shot(d, "2-4-a-asks")
    assert on_a and on_a == on_b, (on_a, on_b)
    time.sleep(0.7)
    press(d, "Allow")
    b.use()
    app.wait_node(d, "Yes, it matches", "button")
    press(d, "Yes, it matches")
    app.wait_node(d, "Enter your master password", timeout=120)
    shot(d, "2-5-b-password")
    assert not os.path.exists(os.path.join(data, "vault.db"))
    d.type(world["password"])
    d.key("Return")
    app.wait_node(d, "Lock", "button", timeout=60)
    app.wait_node(d, "All items, 1", timeout=60)
    shot(d, "2-6-b-vault")
    d.type("quince")
    d.key("Down")
    app.wait_node(d, TITLE, "label")
    d.key("ctrl+c")
    d.wait(lambda: items.clipboard(d) == SECRET, 5)
    shot(d, "2-7-b-item")
    a.use()
    press(d, "Devices")
    screens.said(d, COMPUTER_B)
    shot(d, "2-8-a-devices")
    b.quit()
    d.app_pid = a.process.pid


def number(d):
    """The six digits to compare, as the screen says them."""
    for name in app.names(d):
        if len(name) == 12 and name[5] == "," and name.replace(" ", "").replace(",", "").isdigit():
            return name


# -- imports ---------------------------------------------------------------


def rows(source):
    for i in range(IMPORTED):
        yield ("%s site %03d" % (source, i), "user%03d@%s.example" % (i, source),
               "pw-%s-%03d-Aq!" % (source, i), "https://%s-%03d.example/login" % (source, i))


def import_files(home):
    """A 500-login file of each kind Voult reads."""
    files = {}
    path = files["Chrome"] = os.path.join(home, "chrome.csv")
    with open(path, "w") as f:
        f.write("name,url,username,password,note\n")
        f.writelines("%s,%s,%s,%s,\n" % (t, u, n, p) for t, n, p, u in rows("chrome"))
    path = files["Bitwarden"] = os.path.join(home, "bitwarden.json")
    with open(path, "w") as f:
        json.dump({"encrypted": False, "folders": [], "items": [
            {"type": 1, "name": t, "login": {"username": n, "password": p, "uris": [{"uri": u}]}}
            for t, n, p, u in rows("bitwarden")]}, f)
    path = files["1Password .1pux"] = os.path.join(home, "onepassword.1pux")
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("export.data", json.dumps({"accounts": [{"vaults": [{
            "attrs": {"name": "Imported"}, "items": [
                {"categoryUuid": "001", "overview": {"title": t, "url": u},
                 "details": {"loginFields": [{"designation": "username", "value": n},
                                             {"designation": "password", "value": p}]}}
                for t, n, p, u in rows("pux")]}]}]}))
    path = files["1Password CSV"] = os.path.join(home, "onepassword.csv")
    with open(path, "w") as f:
        f.write("Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\n")
        f.writelines("%s,%s,%s,%s,,false,false,,\n" % (t, u, n, p) for t, n, p, u in rows("opcsv"))
    return files


def test_import(d, world):
    """M3: 500 items from each source arrive as the preview said."""
    a = world["a"]
    a.use()
    if app.find(d, "Master password"):
        d.type(world["password"])
        d.key("Return")
    app.wait_node(d, "Lock", "button")
    press(d, "Settings")
    total = len(a.ask("list")["items"])
    for n, (source, path) in enumerate(import_files(d.env["HOME"]).items()):
        press(d, "Import…")
        press(d, "Choose file…")
        app.choose_file(d, path)
        app.wait_node(d, "Import 500 items", "button", timeout=60)
        said = sorted(x for x in app.names(d) if x.startswith("From ") or "skipped" in x)
        print("    %s: preview %s" % (source, said))
        assert any("500 logins and 0 notes" in x for x in said), said
        shot(d, "import-%d-preview" % n)
        press(d, "Import 500 items")
        screens.said(d, "Imported 500 items.", 120)
        shot(d, "import-%d-done" % n)
        d.key("Escape")
        app.gone(d, "Import 500 items")
        total += IMPORTED
        listed = a.ask("list")["items"]
        assert len(listed) == total, (source, len(listed), total)
    by_title = {r["title"]: r for r in a.ask("list")["items"]}
    for source in ("chrome", "bitwarden", "pux", "opcsv"):
        title, username, password, url = list(rows(source))[-1]
        row = by_title[title]
        # Addresses are kept as origins.
        assert (row["username"], row["urls"]) == (username, [url.removesuffix("/login")]), row
        got = a.ask("reveal", item=row["id"], field="password", version=0)
        assert got == password, title
    press(d, "All items, %d" % total)
    shot(d, "import-list")


# -- windows ---------------------------------------------------------------


def test_close(d, world):
    """Alt+F4 and the shell's Super shortcuts in every state: the window goes, the
    daemon and the vault stay as they were."""
    a = world["a"]
    recovery = world["recovery"]

    def closes(state, title="^Voult$"):
        before = a.state()
        a.use(title)
        d.key("alt+F4")
        assert a.process.wait(10) is not None, state
        assert not d.window("^(Unlock Voult|Voult request|Voult)$"), (state, d.windows())
        if state != "join":
            assert a.state() == before, (state, before, a.state())
        print("    alt+F4: %s" % state)

    def main_window():
        if a.process.poll() is None:
            a.quit()
        a.open()
        if a.state() == "locked":
            d.type(world["password"])
            d.key("Return")
        app.wait_node(d, "Lock", "button")

    a.quit()
    main_window()
    closes("main window")
    main_window()
    d.key("ctrl+n")
    d.type("unsaved")
    # Unsaved text is asked about first: Esc keeps it, Discard closes.
    d.key("alt+F4")
    app.wait_node(d, "Discard your changes?")
    shot(d, "close-unsaved")
    d.key("Escape")
    app.gone(d, "Discard your changes?")
    assert a.process.poll() is None
    d.key("alt+F4")
    press(d, "Discard and close")
    assert a.process.wait(10) == 0
    print("    alt+F4: editor with unsaved text (asks first)")
    main_window()
    press(d, "Settings")
    closes("settings")
    main_window()
    press(d, "Settings")
    press(d, "Change master password…")
    closes("password dialog")
    main_window()
    press(d, "Settings")
    press(d, "Replace recovery file…")
    press(d, "I have it")
    press(d, "Choose file…")
    d.wait_window("Open File", 30, focused=True)
    d.key("Escape")
    d.wait(lambda: not d.window("Open File"), 10)
    closes("recovery dialog after the file chooser")
    main_window()
    press(d, "Devices")
    closes("devices")
    main_window()
    d.key("ctrl+l")
    app.wait_node(d, "Master password")
    d.type("half")
    closes("locked, half a password")
    a.open()
    press(d, "Forgot password?")
    press(d, "Use recovery file")
    closes("recovery screen")
    a.open("--unlock", title="Unlock Voult")
    closes("unlock window", "Unlock Voult")
    assert a.process.returncode == 1  # dismissed

    # The shell's own keys: the overview and hiding leave the window usable.
    main_window()
    d.key("super")
    d.wait(lambda: d.eval("Main.overview.visible && !Main.overview.animationInProgress"), 10)
    d.key("super")
    d.wait(lambda: not d.eval("Main.overview.visible"), 5)
    d.wait(lambda: a.window()["focused"], 5)
    d.key("super+h")  # hide
    d.wait(lambda: not a.window(), 5)
    a.use()
    d.key("ctrl+l")
    app.wait_node(d, "Master password")
    d.type(world["password"])
    d.key("Return")
    app.wait_node(d, "Lock", "button")
    print("    super, super+h: the window came back and took keys")
    assert os.path.exists(recovery)


# -- the log audit ---------------------------------------------------------


def audit(d, world):
    """Plan 12: no password, key, title, address, name or file name in any log."""
    values = [PASSWORD, NEW, SECRET, TITLE, USERNAME, SITE, COMPUTER_B, RECOVERY,
              "never-used.pdf", "onepassword", "bitwarden.json", "chrome.csv",
              "chrome-001", "pux-001", "pw-opcsv-", "bitwarden site"]
    logs = [os.path.join(OUT, f) for f in os.listdir(OUT) if f.endswith((".log", ".stderr"))]
    for extra in (os.path.join(d.root, "shell.log"), getattr(world["chrome"], "log_path", None)):
        if extra and os.path.exists(extra):
            shutil.copy(extra, os.path.join(OUT, os.path.basename(extra) + ".copy"))
            logs.append(os.path.join(OUT, os.path.basename(extra) + ".copy"))
    found = []
    size = 0
    for path in logs:
        with open(path, "rb") as f:
            data = f.read()
        size += len(data)
        found += [(os.path.basename(path), v) for v in values if v.encode() in data]
    print("    audited %d logs, %d kB" % (len(logs), size // 1024))
    assert not found, found


TESTS = {name[5:]: f for name, f in globals().items() if name.startswith("test_")}


class Cloud:
    """scripts/test-sync/fake_cloud.py, which can stop answering and return."""

    def __init__(self):
        program = os.path.join(ROOT, "scripts/test-sync/fake_cloud.py")
        # It ends when its standard input closes, so it cannot outlive this.
        self.process = subprocess.Popen([sys.executable, "-B", program],
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.port = int(self.process.stdout.readline())

    def pause(self):
        self.process.send_signal(signal.SIGSTOP)

    def resume(self):
        self.process.send_signal(signal.SIGCONT)

    def stop(self):
        self.resume()
        self.process.stdin.close()
        self.process.wait(10)


def main():
    names = sys.argv[1:] or list(TESTS)
    shutil.rmtree(OUT, ignore_errors=True)
    os.makedirs(OUT)
    failed = []
    with Desktop() as d:
        subprocess.run(["gdbus", "call", "--session", "--dest", "org.a11y.Bus", "--object-path",
                        "/org/a11y/bus", "--method", "org.freedesktop.DBus.Properties.Set",
                        "org.a11y.Status", "IsEnabled", "<true>"],
                       env=d.env, check=True, stdout=subprocess.DEVNULL)
        world = {"password": PASSWORD}
        cloud = world["cloud"] = Cloud()
        d.env.update(VOULT_LOG_LEVEL="debug", VOULT_CLOUD_URL="http://127.0.0.1:%d" % cloud.port,
                     VOULT_GOOGLE_CLIENT_ID="test-client",
                     VOULT_GOOGLE_CLIENT_SECRET="test-secret")
        screens.fake_browser(d)
        # The fake cloud is plain http: the same stand-in opens that too, or
        # the installed Chrome would.
        with open(os.path.join(d.env["XDG_CONFIG_HOME"], "mimeapps.list"), "a") as f:
            f.write("x-scheme-handler/http=voult-test-browser.desktop\n")
        entry = os.path.join(d.env["XDG_DATA_HOME"], "applications", "voult-test-browser.desktop")
        with open(entry) as f:
            text = f.read().replace("MimeType=", "MimeType=x-scheme-handler/http;")
        with open(entry, "w") as f:
            f.write(text)
        world["watcher"] = tray.Watcher(d.env["DBUS_SESSION_BUS_ADDRESS"])
        a = world["a"] = Computer(d, "a")
        d.env["VOULT_DAEMON"] = a.env["VOULT_DAEMON"]  # the browser host starts it too
        chrome = world["chrome"] = Chrome(d)
        from test_extension import EXTENSION, HOST

        chrome.install_native_host("app.voult.host", HOST, EXTENSION)
        try:
            for name in names:
                try:
                    TESTS[name](d, world)
                    print("PASS", name, flush=True)
                except Exception:
                    failed.append(name)
                    print("FAIL", name, flush=True)
                    traceback.print_exc()
                    d.screenshot("%s/fail-%s.png" % (OUT, name))
                    # Kept apart from the audited logs: the file chooser's own.
                    shutil.copy(os.path.join(d.root, "dbus.log"), OUT + "/dbus.txt")
                    break  # the next one starts where this one ends
        finally:
            for computer in ("b", "a"):
                if computer in world:
                    d.app_pid = None
                    world[computer].quit()
            try:
                audit(d, world)
                print("PASS log audit")
            except AssertionError as found:
                failed.append("audit")
                print("FAIL log audit", found)
            cloud.stop()
    print("%d failed" % len(failed) if failed else "all passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
