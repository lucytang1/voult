#!/usr/bin/env python3
"""The extension in real Chrome, in the private GNOME session, through the real
`voult-browser-host` to the real `voultd`, with `voult-app` for the unlock and
approval windows.

    cargo build -p voult-browser-host -p voultd -p voult-app && (cd apps/extension && npm run build)
    python3 -B scripts/test-desktop/test_extension.py            # all
    python3 -B scripts/test-desktop/test_extension.py fill sso   # some

Each test starts from a new vault. `native_tap.py` passes the native messages
through and notes them. The one fake left is `fake_browser_daemon.py` for
"This computer was removed", which takes a second computer to happen.

Web pages are served over HTTPS under real names, all resolved to 127.0.0.1, so
the daemon's Public Suffix List rules are the ones under test. Clicks and typing
in pages are CDP input events, which pages see as trusted. Our own UI sits in
closed shadow roots, which only the debugger can look into. Screenshots (in OUT)
are for people.
"""

import base64
import json
import os
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.dont_write_bytecode = True

from chrome import Chrome, CdpError  # noqa: E402
from desktop import Desktop  # noqa: E402
from test_host import App  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
HOST = os.path.join(ROOT, "target", "debug", "voult-browser-host")
DIST = os.path.join(ROOT, "apps", "extension", "dist")
TAP = os.path.join(HERE, "native_tap.py")
DAEMON = os.path.join(ROOT, "target", "debug", "voultd")
APP = os.path.join(ROOT, "target", "debug", "voult-app")
FAKE = os.path.join(HERE, "fake_browser_daemon.py")
PASSWORD = "correct horse battery staple"
OUT = os.environ.get("VOULT_TEST_OUT", "/tmp/claude-1000/voult/m3real-ext/shots")
EXTENSION = "bcbfnfgpmicbchfpnaidaefpncbpcjjj"
SECRET = "Sup3r-secret-pw!"

FORM = """<form method="post" action="{action}">{fields}<p><button id="go">Sign in</button></p></form>"""
USER = '<p><input id="u" name="username" autocomplete="username" placeholder="Email"></p>'
PASS = '<p><input id="p" name="password" type="password" placeholder="Password"></p>'
NEW = ('<p><input id="p" type="password" autocomplete="new-password" placeholder="New password"></p>'
       '<p><input id="p2" type="password" autocomplete="new-password" placeholder="Again"></p>')

HOSTILE = """<script>
window.attack = () => {
  for (const el of document.querySelectorAll('[popover]')) {
    el.click();
    el.dispatchEvent(new MouseEvent('click', {bubbles: true, clientX: 5, clientY: 5}));
  }
};
window.cover = () => {
  const d = document.createElement('div');
  d.style.cssText = 'position:fixed;inset:0;margin:0;border:0;width:100%;height:100%;'
    + 'background:#fff;pointer-events:none';
  d.popover = 'manual';
  document.body.append(d);
  d.showPopover();
};
window.fade = () => {
  const el = document.querySelector('[popover]');
  el.setAttribute('style', el.getAttribute('style') + ';opacity:0 !important;filter:opacity(0) !important;'
    + 'visibility:hidden !important;transform:scale(0) !important');
  const s = getComputedStyle(el);
  return [s.opacity, s.filter, s.visibility, s.transform].join(' ');
};
</script>"""


# No user gesture: the page focuses its own field, then fills and submits it.
PROBE = """<script>
window.probe = () => {
  const u = document.querySelector('#u'), p = document.querySelector('#p');
  document.querySelector('form').addEventListener('submit', (e) => e.preventDefault());
  u.value = 'sam@example.com';
  p.value = 'a-guess-1234';
  document.querySelector('form').requestSubmit();
  u.value = p.value = '';
  p.focus();
};
addEventListener('load', () => setTimeout(window.probe, 300));
</script>"""


def page(path, frame):
    if path == "/probe":
        return FORM.format(action="/done", fields=USER + PASS) + PROBE
    if path == "/autofocus":
        return FORM.format(action="/done", fields=USER + PASS.replace("<input ", "<input autofocus "))
    if path == "/login":
        return FORM.format(action="/done", fields=USER + PASS)
    if path == "/signup":
        return FORM.format(action="/done", fields=USER + NEW)
    if path == "/user":
        return FORM.format(action="/pass", fields=USER)
    if path == "/pass":
        return FORM.format(action="/done", fields=PASS)
    if path == "/redirect":
        return FORM.format(action="/moved", fields=USER + PASS)
    if path == "/nosso":
        return '<p><a role="button" id="go" href="/home" onclick="clicked=1">Continue with Google</a></p>'
    if path == "/nosso-login":
        return (FORM.format(action="/done", fields=USER + PASS) + '<button id="g" type="button" '
                'onclick="window.clicked=1">Continue with Google</button>')
    if path == "/sso":
        return '<p><a role="button" id="go" href="/home">Continue with Google</a></p>'
    if path == "/hostile":
        return FORM.format(action="/done", fields=USER + PASS) + HOSTILE
    if path == "/iframe":
        return '<iframe id="f" width="500" height="300" src="%s"></iframe>' % frame
    return "<p>Welcome.</p>"


class Site(BaseHTTPRequestHandler):
    def reply(self):
        path, _, query = self.path.partition("?")
        length = int(self.headers.get("content-length") or 0)
        self.rfile.read(length)
        dark = "dark" in query
        if path == "/moved":
            self.send_response(303)
            self.send_header("location", "/done")
            self.send_header("content-length", "0")
            self.end_headers()
            return
        body = ("<!doctype html><meta charset=utf-8><title>%s</title>"
                "<style>body{font:15px sans-serif;padding:40px;background:%s;color:%s}"
                "input{font:inherit;padding:8px;width:260px}</style>"
                "<h2>Example site</h2>%s") % (
                    path, "#111" if dark else "#fff", "#eee" if dark else "#111",
                    page(path, "https://other.example.org:%d/login" % self.server.server_port))
        data = body.encode()
        self.send_response(200)
        self.send_header("content-type", "text/html")
        self.send_header("content-length", str(len(data)))
        self.send_header("cache-control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = reply

    def log_message(self, *_):
        pass


def walk(node, inside=False):
    """Every node inside a closed shadow root, depth first."""
    if inside:
        yield node
    for shadow in node.get("shadowRoots", ()):
        if shadow.get("shadowRootType") == "closed":
            yield from walk(shadow, True)
    for child in node.get("children", ()):
        yield from walk(child, inside)
    if "contentDocument" in node:
        yield from walk(node["contentDocument"], inside)


def text_of(node):
    if node["nodeName"] == "#text":
        return node["nodeValue"] + " "
    if node["nodeName"] == "STYLE":
        return ""
    return "".join(text_of(c) for c in node.get("children", ()))


def scan(directory, values):
    """The files under `directory` holding any of `values`, as UTF-8 or UTF-16."""
    needles = [(v, v.encode()) for v in values] + [(v, v.encode("utf-16-le")) for v in values]
    found = []
    for base, _, names in os.walk(directory):
        for name in names:
            try:
                with open(os.path.join(base, name), "rb") as f:
                    data = f.read()
            except OSError:
                continue
            found += [(v, os.path.relpath(os.path.join(base, name), directory))
                      for v, needle in needles if needle in data]
    return found


def wait(cond, timeout=10, what="condition"):
    end = time.time() + timeout
    while True:
        try:
            value = cond()
        except (CdpError, OSError, KeyError):
            value = None
        if value:
            return value
        if time.time() > end:
            raise AssertionError("timed out: " + what)
        time.sleep(0.1)


class Tab:
    def __init__(self, chrome, target):
        self.chrome, self.target = chrome, target
        self.session = chrome.cdp("Target.attachToTarget", {"targetId": target, "flatten": True})["sessionId"]
        self.cdp("Emulation.setFocusEmulationEnabled", {"enabled": True})

    def cdp(self, method, params=None):
        return self.chrome.cdp(method, params, self.session)

    def js(self, expression):
        r = self.cdp("Runtime.evaluate",
                     {"expression": expression, "returnByValue": True, "awaitPromise": True})
        if "exceptionDetails" in r:
            raise CdpError(str(r["exceptionDetails"]))
        return r["result"].get("value")

    def go(self, url):
        self.cdp("Page.navigate", {"url": "about:blank"})
        wait(lambda: self.js("location.href") == "about:blank", what="blank")
        self.cdp("Page.navigate", {"url": url})
        wait(lambda: self.js("location.href != 'about:blank' && document.readyState") == "complete",
             what=url)
        time.sleep(0.4)  # the content script runs at document_idle

    def mouse(self, x, y):
        for kind in ("mousePressed", "mouseReleased"):
            self.cdp("Input.dispatchMouseEvent",
                     {"type": kind, "x": x, "y": y, "button": "left", "clickCount": 1})

    def click(self, selector):
        x, y = self.js("(() => { const r = document.querySelector(%s).getBoundingClientRect();"
                       "return [r.x + r.width / 2, r.y + r.height / 2] })()" % json.dumps(selector))
        self.mouse(x, y)

    def type(self, selector, text):
        self.click(selector)
        self.js("document.querySelector(%s).value = ''" % json.dumps(selector))
        self.cdp("Input.insertText", {"text": text})

    def value(self, selector):
        return self.js("document.querySelector(%s).value" % json.dumps(selector))

    def nodes(self):
        return list(walk(self.cdp("DOM.getDocument", {"depth": -1, "pierce": True})["root"]))

    def ui(self):
        """The text of our injected UI."""
        return " ".join("".join(text_of(n) for n in self.nodes() if n["nodeName"] == "DIV"
                                and "class" in n.get("attributes", [])).split())

    def see(self, text, timeout=10):
        wait(lambda: text in self.ui(), timeout, "UI text %r, have %r" % (text, self.ui()[:300]))

    def button(self, text):
        for n in self.nodes():
            attrs = dict(zip(n.get("attributes", [])[::2], n.get("attributes", [])[1::2]))
            if n["nodeName"] == "BUTTON" and text in text_of(n) + attrs.get("aria-label", ""):
                q = self.cdp("DOM.getContentQuads", {"backendNodeId": n["backendNodeId"]})["quads"][0]
                return (q[0] + q[4]) / 2, (q[1] + q[5]) / 2
        return None

    def press(self, text, settle=0.45):
        wait(lambda: self.button(text), what="button " + text)
        time.sleep(settle)  # a button counts only once it has been visible
        self.mouse(*self.button(text))

    def shot(self, name):
        data = self.cdp("Page.captureScreenshot")["data"]
        with open(os.path.join(OUT, name + ".png"), "wb") as f:
            f.write(base64.b64decode(data))

    # -- extension pages --

    def body(self):
        return " ".join((self.js("document.body?.innerText") or "").split())

    def shows(self, text, timeout=10):
        wait(lambda: text in self.body(), timeout, "page text %r, have %r" % (text, self.body()[:300]))

    def press_dom(self, label):
        """Clicks the button or row of an extension page by its text or label."""
        expr = ("(() => { const b = [...document.querySelectorAll('button')].find(b => "
                "(b.getAttribute('aria-label') || b.innerText).includes(%s));"
                "if (!b) return null; const r = b.getBoundingClientRect();"
                "return [r.x + r.width / 2, r.y + r.height / 2] })()") % json.dumps(label)
        self.mouse(*wait(lambda: self.js(expr), what="button " + label))


def pids(path):
    try:
        with open(path) as f:
            return [int(line) for line in f]
    except OSError:
        return []


def end(pid, program):
    """Ends one process this run started, if it is still that program."""
    try:
        with open("/proc/%d/cmdline" % pid, "rb") as f:
            if f.read().split(b"\0")[0].decode() != program:
                return
        os.kill(pid, signal.SIGKILL)
        wait(lambda: not os.path.exists("/proc/%d/cmdline" % pid)
             or open("/proc/%d/cmdline" % pid, "rb").read() == b"", what="end of %d" % pid)
    except OSError:
        pass


def script(path, text):
    with open(path, "w") as f:
        f.write("#!/bin/sh\n" + text)
    os.chmod(path, 0o700)
    return path


class World:
    def __init__(self, d, port):
        self.d, self.port = d, port
        self.run = os.path.join(d.env["XDG_RUNTIME_DIR"], "voult")
        self.dir = d.env["TAP_DIR"]
        self.data = d.env["VOULT_DATA_DIR"]
        self.app = None
        self.folders = {}
        os.makedirs(self.dir)
        at = lambda name: os.path.join(self.dir, name)
        # Both note their pid, so that only processes of this run are ended.
        script(d.env["VOULT_DAEMON"], 'echo $$ >> "%s"\nexec "%s" >> "%s" 2>&1\n'
               % (at("daemons"), DAEMON, at("daemon.log")))
        # A stand-in window, unless the test is about the real one.
        script(d.env["VOULT_APP"], 'echo "$*" >> "%s"\necho $$ >> "%s"\n'
               '[ -e "%s" ] && exec "%s" "$@" 2>> "%s"\necho focused\nexec sleep 3600\n'
               % (at("windows"), at("apps"), at("real-app"), APP, at("app.log")))

    def attach(self, chrome):
        self.chrome = chrome
        first = next(t for t in chrome.cdp("Target.getTargets")["targetInfos"] if t["type"] == "page")
        self.tab = Tab(chrome, first["targetId"])

    def url(self, path, host="shop.localhost"):
        return "https://%s:%d%s" % (host, self.port, path)

    def origin(self, host="shop.localhost"):
        return "https://%s:%d" % (host, self.port)

    def login(self, username="sam@example.com", password=SECRET, host="shop.localhost", **extra):
        return {"username": username, "password": password, "url": self.url("/login", host),
                "title": "Shop", **extra}

    def fake(self, cmd):
        with socket.socket(socket.AF_UNIX) as s:
            s.connect(os.path.join(self.run, "fake.sock"))
            with s.makefile("rw") as f:
                f.write(json.dumps({"cmd": cmd}) + "\n")
                f.flush()
                return json.loads(f.readline())

    # -- the daemon --

    def start_daemon(self):
        self.d.spawn([self.d.env["VOULT_DAEMON"]])

        def connected():
            try:
                self.app = App(self.d.env["XDG_RUNTIME_DIR"], subscribe=False)
                return True
            except (OSError, EOFError):
                return False
        wait(connected, what="voultd")

    def stop_daemon(self):
        for pid in pids(os.path.join(self.dir, "daemons")):
            end(pid, DAEMON)
        self.app = None

    def stop_windows(self):
        for pid in pids(os.path.join(self.dir, "apps")):
            end(pid, APP)
            end(pid, "sleep")

    def forget(self, *names):
        for name in names:
            try:
                os.remove(os.path.join(self.dir, name))
            except FileNotFoundError:
                pass

    def real_app(self):
        open(os.path.join(self.dir, "real-app"), "w").close()

    def ask(self, do, **fields):
        return self.app.ask(do, **fields).get("with")

    def vault_state(self):
        return self.ask("status")["state"]

    def new_vault(self, real_app=False):
        """A daemon with a new, unlocked vault that no browser may use yet."""
        self.stop_daemon()
        self.stop_windows()
        shutil.rmtree(self.data, ignore_errors=True)
        self.forget("real-app", "faults.json", "requests.jsonl", "windows")
        if real_app:
            self.real_app()  # before the browser can ask, which opens a window
        self.start_daemon()
        self.ask("prepare_vault", name="Test", device_name="Here", password=PASSWORD)
        self.ask("commit_setup")
        have = {f["name"]: f["id"] for f in self.ask("list")["folders"]}
        for name in ("Personal", "Work"):
            if name not in have:
                have[name] = self.ask("save_folder", folder=None, name=name)
        self.folders = have

    def approve(self):
        asked = wait(lambda: self.ask("status")["browser"], 20, "the browser asking for access")
        self.ask("answer_browser", browser=asked["browser"], allow=True)

    def ask_access(self, popup):
        """The popup of a browser that may not use this vault yet. It asked when
        it connected, unless that was before the vault was there."""
        popup.shows("Approve this browser in Voult")
        try:
            wait(lambda: self.ask("status")["browser"], 2)
        except AssertionError:
            popup.press_dom("Ask again")

    def fresh(self):
        self.new_vault()
        popup = self.popup_tab()
        self.ask_access(popup)
        self.approve()
        popup.shows("No logins yet")
        self.close(popup)
        old = self.tab
        target = self.chrome.cdp("Target.createTarget", {"url": "about:blank"})["targetId"]
        self.tab = Tab(self.chrome, target)
        self.chrome.cdp("Target.closeTarget", {"targetId": old.target})

    def save(self, username="", password="", url="", title=None, folder=None, sso=()):
        fields = {"type": {"text": "login"}, "urls": {"urls": [url]},
                  "title": {"text": title or url.split("//")[1].split("/")[0].split(":")[0]}}
        if username:
            fields["username"] = {"text": username}
        if password:
            fields["password"] = {"text": password}
        if folder:
            fields["folder"] = {"folder": self.folders[folder]}
        if sso:
            fields["sso"] = {"sso": list(sso)}
        return self.ask("save", item=None, fields=fields)

    def items(self):
        rows = self.ask("list")["items"]
        for row in rows:
            row["password"] = self.ask("reveal", item=row["id"], field="password",
                                       version=0) if row["has_password"] else ""
        return rows

    def set_state(self, state):
        if state == "locked":
            self.ask("lock")
        elif self.vault_state() != "unlocked":
            self.ask("unlock", password=PASSWORD)

    def seed(self, *items, state="unlocked"):
        """Replaces every item, and starts the request notes afresh."""
        self.set_state("unlocked")
        listed = self.ask("list")
        old = [r["id"] for r in listed["items"]]
        if old:
            self.ask("trash", items=old)
        old += [r["id"] for r in listed["trash"]]
        if old:
            self.ask("purge", items=old)
        for item in items:
            self.save(**item)
        self.forget("faults.json", "requests.jsonl")
        self.set_state(state)

    def seen(self, do=None):
        try:
            with open(os.path.join(self.dir, "requests.jsonl")) as f:
                sent = [json.loads(line) for line in f]
        except FileNotFoundError:
            return []
        return [r for r in sent if do in (None, r["do"])]

    def faults(self, **faults):
        with open(os.path.join(self.dir, "faults.json"), "w") as f:
            json.dump(faults, f)

    def unlock_in_app(self):
        """Types the master password into the unlock window that just opened."""
        self.d.wait_window("^Unlock Voult$", 20, focused=True)
        time.sleep(0.6)
        self.d.screenshot(os.path.join(OUT, "app-unlock.png"))
        self.d.type(PASSWORD)
        self.d.key("Return")
        wait(lambda: self.vault_state() == "unlocked", 20, "unlocked from the window")

    def kill_hosts(self):
        """Ends the native hosts of this session's Chrome, and nothing else.

        The host is not dumpable, so its own environment cannot be read: it is
        ours if its parent, the tap, has this session's."""
        mine = ("XDG_RUNTIME_DIR=" + self.d.env["XDG_RUNTIME_DIR"]).encode()
        killed = 0
        for pid in filter(str.isdigit, os.listdir("/proc")):
            try:
                with open("/proc/%s/cmdline" % pid, "rb") as f:
                    if f.read().split(b"\0")[0] != HOST.encode():
                        continue
                with open("/proc/%s/status" % pid) as f:
                    parent = next(line.split()[1] for line in f if line.startswith("PPid:"))
                with open("/proc/%s/environ" % parent, "rb") as f:
                    environ = f.read().split(b"\0")
            except OSError:
                continue
            if mine in environ:
                os.kill(int(pid), signal.SIGTERM)
                killed += 1
        assert killed, "found no native host to end"

    # -- extension pages --

    def popup_tab(self):
        target = self.chrome.cdp("Target.createTarget",
                                 {"url": "chrome-extension://%s/popup.html" % EXTENSION})["targetId"]
        tab = Tab(self.chrome, target)
        tab.cdp("Emulation.setDeviceMetricsOverride",
                {"width": 780, "height": 580, "deviceScaleFactor": 1, "mobile": False})
        return tab

    def close(self, tab):
        self.chrome.cdp("Target.closeTarget", {"targetId": tab.target})
        self.chrome.cdp("Target.activateTarget", {"targetId": self.tab.target})

    def action_popup(self):
        """The real toolbar popup over the current tab, which grants activeTab."""
        # The action wants the "tab" target around the page, not the page.
        tabs = self.chrome.cdp("Target.getTargets", {"filter": [{"type": "tab"}]})["targetInfos"]
        url = self.tab.js("location.href")
        # A popup still open would only be toggled shut.
        def popups():
            return [t for t in self.chrome.cdp("Target.getTargets")["targetInfos"]
                    if t["url"].endswith("/popup.html")]
        for t in popups():
            self.chrome.cdp("Target.closeTarget", {"targetId": t["targetId"]})
        wait(lambda: not popups(), what="old popup gone")
        self.chrome.cdp("Extensions.triggerAction",
                        {"id": EXTENSION, "targetId": next(t for t in tabs if t["url"] == url)["targetId"]})
        target = wait(lambda: next((t for t in self.chrome.cdp("Target.getTargets")["targetInfos"]
                                    if t["url"].endswith("/popup.html")), None), what="popup")
        return Tab(self.chrome, target["targetId"])

    def worker(self, expression):
        target = next(t for t in self.chrome.cdp("Target.getTargets")["targetInfos"]
                      if t["type"] == "service_worker" and EXTENSION in t["url"])
        session = self.chrome.cdp("Target.attachToTarget",
                                  {"targetId": target["targetId"], "flatten": True})["sessionId"]
        r = self.chrome.cdp("Runtime.evaluate", {"expression": expression, "awaitPromise": True,
                                                 "returnByValue": True}, session)
        return r["result"].get("value")

    def quiet(self, seconds=1.2):
        """No injected UI appears."""
        time.sleep(seconds)
        assert self.tab.ui() == "", self.tab.ui()


# -- tests ---------------------------------------------------------------

def test_states(w):
    """Every state of plan 10.5 with its one action (README check 1)."""
    manifest = os.path.join(w.chrome.profile, "NativeMessagingHosts", "app.voult.host.json")
    popup = w.popup_tab()
    popup.shows("No logins yet")
    w.seed(w.login(), state="locked")
    popup.shows("Voult is locked")
    popup.shot("popup-locked")
    w.real_app()
    popup.press_dom("Unlock")
    w.unlock_in_app()
    popup.shows("Shop")
    assert w.seen("request_unlock")
    w.close(popup)

    # Only a second computer can remove this one: the fake stands in.
    w.stop_daemon()
    w.d.spawn([sys.executable, "-B", FAKE], env={"FAKE_STATE": "removed"})
    popup = w.popup_tab()
    popup.shows("This computer was removed")
    popup.shot("popup-removed")
    popup.press_dom("Open Voult")
    wait(lambda: any(r["do"] == "open_app" for r in w.fake("log")), what="open_app when removed")
    w.close(popup)
    w.fake("quit")

    # A computer with no vault yet.
    w.stop_windows()
    w.forget("real-app", "windows", "requests.jsonl")
    shutil.rmtree(w.data)
    w.start_daemon()
    popup = w.popup_tab()
    popup.shows("Set up Voult first")
    popup.shot("popup-no-vault")
    popup.press_dom("Open Voult")
    wait(lambda: os.path.exists(os.path.join(w.dir, "windows")), what="the app was opened")
    w.close(popup)

    w.stop_daemon()
    popup = w.popup_tab()
    popup.shows("Voult isn't running")
    popup.shot("popup-daemon-down")
    w.close(popup)
    w.new_vault()
    popup = w.popup_tab()
    w.ask_access(popup)
    w.approve()
    popup.shows("No logins yet")
    w.stop_daemon()
    popup.shows("Voult isn't running")
    popup.press_dom("Open Voult")  # the host starts voultd, which comes up locked
    popup.shows("Voult is locked")
    w.close(popup)

    # A new profile, and the app asks whether to allow it.
    w.stop_windows()
    w.new_vault(real_app=True)
    popup = w.popup_tab()
    w.ask_access(popup)
    popup.shot("popup-approve")
    w.d.wait_window("^Voult request$", 20, focused=True)
    time.sleep(1.2)  # Allow is not ready the instant it appears
    w.d.screenshot(os.path.join(OUT, "app-approve.png"))
    for key in ("Tab", "Tab", "Return"):
        w.d.key(key)
    popup.shows("No logins yet")  # found by itself
    assert len(w.ask("browsers")) == 1
    w.close(popup)

    os.rename(manifest, manifest + ".off")
    try:
        w.kill_hosts()  # the open port closes, and no new one can start
        popup = w.popup_tab()
        popup.shows("isn't connected to this browser")
        popup.shows("Snap or Flatpak")
        popup.shot("popup-host-missing")
    finally:
        os.rename(manifest + ".off", manifest)
    # Opening the popup again connects at once, without waiting for the backoff.
    w.close(popup)
    popup = w.popup_tab()
    popup.shows("No logins yet", timeout=5)
    w.close(popup)


def test_first_contact(w):
    """A browser that had Voult's extension before there was a vault: the app
    asks as soon as one is made, with nothing to click in the browser."""
    w.stop_daemon()
    w.stop_windows()
    shutil.rmtree(w.data)
    w.start_daemon()
    popup = w.popup_tab()
    popup.shows("Set up Voult first")
    w.close(popup)
    w.ask("prepare_vault", name="Test", device_name="Here", password=PASSWORD)
    w.ask("commit_setup")
    w.approve()
    popup = w.popup_tab()
    popup.shows("No logins yet")
    w.close(popup)


def test_fill(w):
    """Walkthrough 4 (README check 2): nothing on load; locked shows one row;
    the unlock window; pick, fill; no submit."""
    w.seed(w.login(), w.login("work@example.com", "other-pw-123"), state="locked")
    w.tab.go(w.url("/login"))
    w.quiet(0.8)
    assert w.tab.value("#p") == ""
    w.tab.click("#u")
    w.tab.see("Unlock Voult")
    w.tab.shot("dropdown-locked-light")
    w.real_app()
    w.tab.press("Unlock Voult")
    w.unlock_in_app()
    w.tab.see("work@example.com")  # without another click
    under = w.tab.js("(() => { const r = document.querySelector('#u').getBoundingClientRect();"
                     "return r.bottom })()")
    # Either may be listed first: they are told apart by random ids.
    first = min(w.tab.button(name)[1] for name in ("sam@example.com", "work@example.com"))
    assert under < first < under + 80, "not under the field"
    assert w.tab.value("#p") == "" and not w.seen("fill")
    w.tab.shot("dropdown-light")
    w.tab.press("sam@example.com")
    wait(lambda: w.tab.value("#p") == SECRET, what="filled")
    assert w.tab.value("#u") == "sam@example.com"
    assert w.tab.js("location.pathname") == "/login", "submitted"
    assert [r["origin"] for r in w.seen("fill")] == [w.origin()]
    assert w.tab.js("document.documentElement.outerHTML.includes(%s)" % json.dumps(SECRET)) is False
    w.tab.go(w.url("/login?dark"))
    w.tab.click("#u")
    w.tab.see("work@example.com")
    w.tab.shot("dropdown-dark")


def test_strangers(w):
    """Lookalikes, a sibling github.io site, a cross-origin frame: nothing
    (README check 5). The daemon's matching, under real names."""
    w.seed(w.login(host="github.com"), w.login("pat", "pw-pages-1", host="a.github.io"))
    w.tab.go(w.url("/login", "a.github.io"))
    w.tab.click("#p")
    w.tab.see("pat")  # the control: these clicks do reach the daemon
    for host in ("githib.com", "github.com.evil.example", "github-com.example", "b.github.io"):
        w.tab.go(w.url("/login", host))
        w.tab.click("#p")
        wait(lambda: any(r["origin"] == w.origin(host) for r in w.seen("logins_for")), what=host)
        w.quiet()
    before = len(w.seen("logins_for"))
    w.tab.go(w.url("/iframe", "github.com"))
    x, y = w.tab.js("(() => { const r = document.querySelector('#f').getBoundingClientRect();"
                    "return [r.x + 100, r.y] })()")
    time.sleep(0.5)
    for dy in range(70, 200, 12):  # somewhere in there is a field of the frame
        w.tab.mouse(x, y + dy)
    # The clicks did reach the frame.
    assert w.tab.js("document.activeElement.tagName") == "IFRAME"
    w.quiet()
    assert len(w.seen("logins_for")) == before


def test_related(w):
    w.seed(w.login(host="github.com"))
    w.tab.go(w.url("/login", "accounts.github.com"))
    w.tab.click("#p")
    w.tab.see("Saved for github.com:%d. Use here?" % w.port)
    w.tab.see("This page: accounts.github.com:%d" % w.port)
    w.tab.shot("dropdown-related")
    assert not w.seen("link_origin") and not w.seen("fill")
    w.tab.press("Use here")
    wait(lambda: w.tab.value("#p") == SECRET, what="filled")
    assert [r["origin"] for r in w.seen("link_origin")] == [w.origin("accounts.github.com")]
    # Recorded: no question the next time.
    w.tab.go(w.url("/login", "accounts.github.com"))
    w.tab.click("#p")
    w.tab.see("sam@example.com")
    assert "Use here?" not in w.tab.ui()


def content_world(w):
    """Runs JavaScript where Voult's content script runs, as a page process that
    was taken over could. Returns a function that sends one of its messages."""
    w.chrome.events.clear()
    w.tab.cdp("Runtime.disable")
    w.tab.cdp("Runtime.enable")
    context = next(p["context"]["id"] for m, p, s in w.chrome.events
                   if m == "Runtime.executionContextCreated" and s == w.tab.session
                   and p["context"]["auxData"].get("type") == "isolated"
                   and p["context"]["origin"].endswith(EXTENSION))

    def send(message):
        r = w.tab.cdp("Runtime.evaluate", {
            "expression": "chrome.runtime.sendMessage(%s)" % json.dumps(message),
            "contextId": context, "awaitPromise": True, "returnByValue": True})
        return r["result"].get("value")

    return send


def test_forged_link(w):
    """"Use here?" without a click: only for a login just offered to that very
    document, and only while its tab is in front (README, known limits)."""
    w.seed(w.login(host="github.com"))
    item = w.ask("list")["items"][0]["id"]
    forged = {"page": "fill", "item": item, "link": True, "usernameOnly": False}
    w.tab.go(w.url("/login", "accounts.github.com"))
    send = content_world(w)
    assert send(forged)["ok"] is False, "never offered to this document"
    assert not w.seen("link_origin") and not w.seen("fill")
    assert send({"page": "suggest"})["state"] == "ready"
    other = w.chrome.cdp("Target.createTarget", {"url": "about:blank"})["targetId"]
    w.chrome.cdp("Target.activateTarget", {"targetId": other})
    time.sleep(0.5)
    assert send(forged)["ok"] is False, "filled a tab in the background"
    assert not w.seen("link_origin") and not w.seen("fill")
    w.chrome.cdp("Target.closeTarget", {"targetId": other})
    w.chrome.cdp("Target.activateTarget", {"targetId": w.tab.target})
    time.sleep(0.5)
    # The limit that stays: offered to it, in front, once.
    assert send(forged)["ok"] is True
    assert len(w.seen("link_origin")) == 1


def test_bidi(w):
    """Controls that reorder text are not shown, and what is filled keeps them."""
    name = "ada\u202egpj.exe"
    w.seed(w.login(name, title="Shop \u2067x\u2069"))
    w.tab.go(w.url("/login"))
    w.tab.click("#u")
    w.tab.see("adagpj.exe")
    assert "\u202e" not in w.tab.ui()
    w.tab.press("adagpj.exe")
    wait(lambda: w.tab.value("#p") == SECRET, what="filled")
    assert w.tab.value("#u") == name, "the filled value was altered"
    popup = w.popup_tab()
    popup.shows("adagpj.exe")
    popup.shows("Shop x")
    assert popup.js("[...document.querySelectorAll('*')].every(e => "
                    "![e.textContent, e.getAttribute('aria-label')].join('')"
                    ".match(/[\\u202A-\\u202E\\u2066-\\u2069]/))")
    popup.shot("popup-bidi")
    w.close(popup)


def test_username_first(w):
    w.seed(w.login("first@example.com", "pw-first-1"), w.login())
    w.tab.go(w.url("/user"))
    w.tab.click("#u")
    w.tab.press("sam@example.com")
    wait(lambda: w.tab.value("#u") == "sam@example.com", what="username")
    assert not w.seen("fill"), "password asked for too early"
    w.tab.click("#go")
    wait(lambda: w.tab.js("location.pathname") == "/pass", what="step two")
    time.sleep(0.4)
    w.tab.click("#p")
    w.tab.see("first@example.com")
    ui = w.tab.ui()
    assert ui.index("sam@example.com") < ui.index("first@example.com"), ui
    w.tab.press("sam@example.com")
    wait(lambda: w.tab.value("#p") == SECRET, what="password")


def sign_in(w, username, password, host="shop.localhost", path="/login"):
    w.tab.go(w.url(path, host))
    w.tab.type("#u", username)
    w.tab.type("#p", password)
    if path == "/signup":
        w.tab.type("#p2", password)
    w.tab.click("#go")
    wait(lambda: w.tab.js("location.pathname") == "/done", what="submitted")


def test_save(w):
    """Save after the redirect, then update, then never (README check 3)."""
    w.seed()
    sign_in(w, "new@example.com", "brand-new-pw-1", path="/redirect")
    w.tab.see("Save this login?")
    w.tab.see("new@example.com")
    assert "brand-new-pw-1" not in w.tab.ui()
    w.tab.shot("card-save-light")
    w.tab.press("Choose folder")
    w.tab.see("Work")
    w.tab.shot("card-folders")
    w.tab.press("Work")
    w.tab.press("Save")
    saved = wait(w.items, what="save")[0]
    assert saved["password"] == "brand-new-pw-1" and saved["folder"] == w.folders["Work"]
    assert saved["urls"] == [w.origin()] and saved["username"] == "new@example.com"
    wait(lambda: w.tab.ui() == "", what="card closed")

    sign_in(w, "new@example.com", "brand-new-pw-1")
    w.quiet()
    sign_in(w, "new@example.com", "changed-pw-2")
    w.tab.see("Update the password?")
    w.tab.shot("card-update")
    w.tab.press("Update")
    wait(lambda: [i["password"] for i in w.items()] == ["changed-pw-2"], what="updated")
    wait(lambda: w.tab.ui() == "", what="update accepted, card closed")

    w.seed()
    sign_in(w, "loose@example.com", "no-folder-pw-1")
    w.tab.press("Choose folder")
    w.tab.press("Unfiled")
    w.tab.press("Save")
    items = wait(w.items, what="saved")
    assert items[0]["folder"] is None, "Unfiled was filed in %s" % items[0]["folder"]

    w.seed()
    sign_in(w, "n@example.com", "never-pw-1")
    w.tab.press("More options")
    w.tab.press("Never for this site")
    wait(lambda: w.seen("never"), what="never")
    sign_in(w, "n@example.com", "never-pw-1")
    w.quiet()
    # For good: a restarted daemon still knows.
    w.stop_daemon()
    w.start_daemon()
    w.set_state("unlocked")
    popup = w.popup_tab()
    popup.shows("No logins yet")
    w.close(popup)
    before = len(w.seen("check_login"))
    sign_in(w, "n@example.com", "never-pw-1")
    wait(lambda: len(w.seen("check_login")) > before, what="asked again")
    w.quiet()
    assert not w.items()


def test_too_long(w):
    """What a page holds beyond the daemon's limits is never sent; at the limits it is saved."""
    w.seed()
    for username, password in (("u" * 1001, "long-user-pw"), ("long@example.com", "p" * 10001)):
        sign_in(w, username, password)
        w.quiet()
    assert not w.seen("check_login"), "an oversized login reached the host"
    sign_in(w, "u" * 1000, "p" * 10000)
    w.tab.see("Save this login?")
    w.tab.press("Save")
    saved = wait(w.items, what="save")[0]
    assert saved["username"] == "u" * 1000 and saved["password"] == "p" * 10000


def test_locked_save(w):
    w.seed(state="locked")
    sign_in(w, "late@example.com", "held-pw-123")
    w.quiet()
    assert w.worker("chrome.storage.local.get().then(JSON.stringify)").find("held-pw") < 0
    w.set_state("unlocked")
    w.tab.see("Save this login?")
    w.tab.shot("card-save-dark")
    w.tab.press("Save")
    wait(lambda: [i["password"] for i in w.items()] == ["held-pw-123"], what="saved")


def test_sso(w):
    """"Continue with Google" (README check 4)."""
    google = lambda account: [{"provider": "google", "account": account}]
    w.seed({"url": w.origin("mail.localhost"), "sso": google("sam@gmail.example")},
           {"url": w.origin("news.localhost"), "sso": google("w@work.example")})
    w.tab.go(w.url("/sso"))
    w.tab.click("#go")
    w.tab.see("Signed in with Google?")
    w.tab.shot("card-sso")
    w.tab.press("w@work.example")
    w.tab.press("Save")
    saved = wait(lambda: [i for i in w.items() if i["urls"] == [w.origin()]], what="saved")[0]
    assert saved["sso"] == google("w@work.example") and not saved["has_password"], saved
    w.tab.go(w.url("/sso"))
    w.tab.click("#go")
    wait(lambda: len(w.seen("check_sso")) >= 2, what="second check")
    w.quiet()

    # Without a password, the login points at the site's button and leaves it.
    w.tab.go(w.url("/nosso-login"))
    w.tab.click("#p")
    w.tab.press("w@work.example")
    wait(lambda: w.tab.js("document.activeElement.id") == "g", what="button pointed at")
    time.sleep(0.5)
    assert w.tab.js("window.clicked === undefined"), "Voult clicked the site's button"
    assert w.tab.value("#p") == "" and not w.seen("fill")


def test_generate(w):
    w.seed()
    w.tab.go(w.url("/signup"))
    w.tab.click("#p")
    w.tab.see("Generate a password")
    w.tab.shot("dropdown-generate")
    w.tab.press("Generate a password")
    generated = wait(lambda: w.tab.value("#p"), what="generated")
    assert len(generated) >= 16 and w.tab.value("#p2") == generated
    w.tab.type("#u", "gen@example.com")
    w.tab.click("#go")
    w.tab.see("Save this login?")
    w.tab.press("Save")
    assert wait(w.items, what="save")[0]["password"] == generated


def test_moved(w):
    """The page changes between the click and the fill: nothing arrives."""
    for destination in (w.url("/login", "evil.localhost"), w.url("/login")):
        w.seed(w.login())
        w.faults(delay={"fill": 1.5})
        w.tab.go(w.url("/login"))
        w.tab.click("#p")
        w.tab.press("sam@example.com")
        time.sleep(0.3)
        w.tab.cdp("Page.navigate", {"url": destination})
        wait(lambda: w.seen("fill"), what="fill asked")
        time.sleep(1.5)
        assert w.tab.value("#p") == "" and w.tab.value("#u") == ""


def test_hostile(w):
    """Script clicks, covering and fading get nothing out of our UI."""
    w.seed(w.login())
    for attack in ("attack", "cover"):
        w.tab.go(w.url("/hostile"))
        w.tab.click("#p")
        wait(lambda: w.tab.button("sam@example.com"), what="dropdown")
        time.sleep(0.4)
        where = w.tab.button("sam@example.com")
        w.tab.js("window.%s()" % attack)
        time.sleep(0.5)
        if attack != "attack":
            w.tab.mouse(*where)
        time.sleep(0.8)
        assert w.tab.value("#p") == "" and not w.seen("fill"), attack
    # It cannot be made invisible through its own style, and the same click
    # works when nothing interferes.
    w.tab.go(w.url("/hostile"))
    w.tab.click("#p")
    wait(lambda: w.tab.button("sam@example.com"), what="dropdown")
    assert w.tab.js("window.fade()") == "1 none visible none"
    w.tab.press("sam@example.com")
    wait(lambda: w.tab.value("#p") == SECRET, what="filled")


def test_popup(w):
    w.seed(w.login(host="github.com", folder="Personal"), w.login("other@example.com", "pw-other-1", "bank.localhost", title="Bank"),
           {"url": w.url("/", "news.localhost"), "title": "News",
            "sso": [{"provider": "google", "account": "sam@gmail.example"}]})
    popup = w.popup_tab()
    popup.shows("Bank")
    for text, hit, miss in (("google", "News", "Bank"), ("sam@gmail", "News", "Bank"), ("bank", "Bank", "News")):
        popup.type("input[type=search]", text)
        wait(lambda: hit in popup.body() and miss not in popup.body(), what="search " + text)
    w.close(popup)
    w.tab.go(w.url("/login", "github.com"))
    popup = w.action_popup()
    popup.shows("For this page")
    popup.shot("popup-list")
    popup.press_dom("Reveal password")
    popup.shows(SECRET)
    popup.press_dom("Copy password")
    popup.shows("Copied. Clears in 30 s")
    assert w.seen("copied")[-1]["text"] == SECRET
    popup.shot("popup-revealed")
    popup.press_dom("Bank")
    popup.shows("only on the site it is saved for")
    assert SECRET not in popup.body()
    popup.press_dom("Folder:")
    popup.press_dom("Work")
    popup.shows("No logins match")
    w.tab.click("#p")
    w.quiet()  # the folder filter scopes suggestions too
    popup = w.action_popup()
    popup.shows("No logins match")  # loaded: the toolbar popup has its size
    popup.press_dom("Folder:")
    popup.press_dom("All folders")
    popup.shows("For this page")
    popup.press_dom("Fill")
    wait(lambda: w.tab.value("#p") == SECRET, what="popup fill")

    w.tab.go(w.url("/login", "accounts.github.com"))
    popup = w.action_popup()
    popup.shows("Related")
    popup.press_dom("Use here?")
    popup.shows("This page: accounts.github.com")
    popup.shot("popup-use-here")
    popup.press_dom("Use here")
    wait(lambda: w.tab.value("#p") == SECRET, what="related fill")
    assert w.seen("link_origin")

    w.tab.go(w.url("/login", "github.com"))
    popup = w.action_popup()
    popup.press_dom("Lock Voult")
    popup.shows("Voult is locked")


def test_copy_clears(w):
    """README check 6: a password copied in the popup is gone from the clipboard
    after the set time."""
    w.seed(w.login())
    w.ask("set_settings", settings={"idle_minutes": 15, "sync_nearby": False,
                                    "clear_clipboard_seconds": 5})
    w.tab.go(w.url("/login"))

    def paste():
        r = subprocess.run(["wl-paste", "--no-newline"], env=w.d.env, capture_output=True, timeout=10)
        return r.stdout.decode() if r.returncode == 0 else ""

    popup = w.action_popup()
    popup.shows("For this page")
    # A real click: Wayland takes a copy only after input from the compositor.
    w.d.key("shift")
    popup.press_dom("Copy password")
    popup.shows("Copied. Clears in 5 s")
    assert paste() == SECRET
    wait(lambda: paste() == "", 20, "the clipboard cleared")


def test_one_computer_one_lock(w):
    """Walkthrough 3: unlocking the app unlocks the extension, and locking
    either locks both."""
    w.seed(w.login(), state="locked")
    popup = w.popup_tab()
    popup.shows("Voult is locked")
    w.real_app()
    w.d.spawn([w.d.env["VOULT_APP"]])
    w.d.wait_window("^Voult$", 20, focused=True)
    time.sleep(1)
    w.d.type(PASSWORD)
    w.d.key("Return")
    popup.shows("Shop")  # with nothing done in the browser
    time.sleep(0.8)
    w.d.screenshot(os.path.join(OUT, "walk3-app-unlocked.png"))
    w.d.key("ctrl+l")
    popup.shows("Voult is locked")
    w.d.type(PASSWORD)
    w.d.key("Return")
    popup.shows("Shop")
    w.close(popup)
    w.tab.go(w.url("/login"))
    toolbar = w.action_popup()
    toolbar.press_dom("Lock Voult")
    toolbar.shows("Voult is locked")
    assert w.vault_state() == "locked"
    time.sleep(0.8)
    w.d.screenshot(os.path.join(OUT, "walk3-app-locked.png"))


def test_shortcut(w):
    w.seed(w.login())
    # Chrome assigns suggested keys when installing, not when loading unpacked.
    w.tab.go("chrome://extensions/shortcuts")
    w.tab.js("chrome.developerPrivate.updateExtensionCommand({extensionId: '%s',"
             "commandName: 'fill-best-match', keybinding: 'Ctrl+Shift+L'})" % EXTENSION)
    w.tab.go(w.url("/login"))
    w.d.key("ctrl+shift+l")
    wait(lambda: w.tab.value("#p") == SECRET, what="shortcut fill")
    w.seed(w.login(), w.login("two@example.com", "pw-two-12"))
    w.tab.go(w.url("/login"))
    w.d.key("ctrl+shift+l")
    w.tab.see("two@example.com")
    assert w.tab.value("#p") == "" and not w.seen("fill")


def test_storage(w):
    """After use, nothing about the vault is stored anywhere."""
    folder = w.ask("save_folder", folder=None, name="Folder-Zq81")
    w.folders["Folder-Zq81"] = folder
    w.seed(w.login(title="Very-Private-Title", folder="Folder-Zq81"),
           w.login("unused-Zq81@example.com", "unused-pw-Zq81", "unused-zq81.localhost",
                   title="Unused-Zq81", folder="Folder-Zq81"))
    w.tab.go(w.url("/login"))
    w.tab.click("#p")
    w.tab.press("sam@example.com")
    wait(lambda: w.tab.value("#p") == SECRET, what="filled")
    sign_in(w, "keep@example.com", "stored-nowhere-1")
    w.tab.see("Save this login?")
    popup = w.popup_tab()
    popup.shows("Very-Private-Title")
    popup.press_dom("Folder:")
    popup.press_dom("Folder-Zq81")
    time.sleep(0.5)
    local = json.loads(w.worker("chrome.storage.local.get().then(JSON.stringify)"))
    session = json.loads(w.worker("chrome.storage.session.get().then(JSON.stringify)"))
    sync = json.loads(w.worker("chrome.storage.sync.get().then(JSON.stringify)"))
    assert list(local) == ["browserSecret"] and len(local["browserSecret"]) == 64, list(local)
    assert session == {"folder": folder} and sync == {}, (session, sync)
    assert w.worker("indexedDB.databases().then(d => d.length)") == 0
    assert w.worker("caches.keys().then(k => k.length)") == 0
    assert popup.js("localStorage.length + sessionStorage.length") == 0
    w.set_state("locked")
    popup.shows("Voult is locked")
    assert w.worker("chrome.storage.session.get().then(JSON.stringify)") == "{}"
    w.close(popup)
    time.sleep(2)  # Chrome writes its stores a moment later
    # The whole profile, for what only the popup saw and what only passed through.
    found = scan(w.chrome.profile, ["Very-Private-Title", "Folder-Zq81", "unused-Zq81", "Unused-Zq81",
                                    "unused-pw-Zq81", SECRET, "stored-nowhere-1"])
    assert not found, found


def test_no_gesture(w):
    """A page that focuses and submits by script learns and checks nothing."""
    w.seed(w.login(host="probe.localhost"))
    w.tab.go(w.url("/probe", "probe.localhost"))
    w.quiet(1.5)
    asked = [r for r in w.seen() if r.get("origin") == w.origin("probe.localhost")]
    assert not asked, asked
    # An autofocused field shows the suggestions on the first click, not before.
    w.tab.go(w.url("/autofocus", "probe.localhost"))
    w.quiet()
    w.tab.click("#p")
    w.tab.see("sam@example.com")


def test_moved_ui(w):
    """A page that moves our row under a click that was meant for itself."""
    w.seed(w.login())
    moves = {
        "custom properties": "const h = document.querySelector('[popover]');"
                             "h.style.setProperty('--top', '330px', 'important')",
        "anchor and a fake resize": "document.querySelector('#p').style.cssText ="
                                    "'position:fixed;left:40px;top:300px'; dispatchEvent(new Event('resize'))",
        "anchor and a scroll": "document.body.style.height = '3000px'; scrollTo(0, 100)",
        "zoom": "document.documentElement.style.zoom = '1.6'",
    }
    for name, script in moves.items():
        w.tab.go(w.url("/login"))
        w.tab.click("#p")
        wait(lambda: w.tab.button("sam@example.com"), what="dropdown")
        time.sleep(0.5)
        before = w.tab.button("sam@example.com")
        w.tab.js(script)
        time.sleep(0.05)
        # Neither the host's style nor the page's own events move our list.
        if name in ("custom properties", "anchor and a fake resize"):
            assert w.tab.button("sam@example.com") == before, "the page moved our list"
            continue
        assert w.tab.button("sam@example.com") != before, name + " moved nothing"
        # Wherever it is now, a click lands there at once.
        w.tab.mouse(*w.tab.button("sam@example.com"))
        time.sleep(0.8)
        assert w.tab.value("#p") == "" and not w.seen("fill"), "%s: %s -> filled" % (name, before)


def test_one_lock(w):
    """Locking takes the names off the page and out of the popup."""
    w.seed(w.login())
    w.tab.go(w.url("/login"))
    w.tab.click("#p")
    w.tab.see("sam@example.com")
    w.set_state("locked")
    wait(lambda: w.tab.ui() == "", 3, "dropdown closed on lock")
    w.set_state("unlocked")
    sign_in(w, "card@example.com", "card-pw-1234")
    w.tab.see("card@example.com")
    w.set_state("locked")
    wait(lambda: w.tab.ui() == "", 3, "card closed on lock")
    w.set_state("unlocked")
    w.tab.see("Save this login?")

    popup = w.popup_tab()
    popup.shows("Shop")
    w.set_state("locked")
    popup.shows("Voult is locked")
    time.sleep(0.5)
    assert "refused" not in popup.body(), popup.body()
    w.close(popup)


def test_copy_fails(w):
    """If Voult cannot be told about a copy, the clipboard is not left holding it."""
    w.seed(w.login())
    popup = w.popup_tab()
    popup.shows("Shop")
    popup.cdp("Runtime.evaluate", {"expression": "window.wrote = []; navigator.clipboard.writeText ="
                                   "async (t) => { wrote.push(t) }"})
    w.faults(fail=["copied"])
    popup.press_dom("Copy password")
    wait(lambda: popup.js("wrote.at(-1) === ''"), 5, "clipboard emptied")
    assert "Clears in" not in popup.body()
    w.close(popup)


def test_stuck(w):
    """A daemon that fails the greeting leaves a way out."""
    w.seed(w.login())
    w.faults(fail=["connect"])
    w.kill_hosts()
    popup = w.popup_tab()
    popup.shows("Connecting to Voult", timeout=15)
    w.faults()
    popup.press_dom("Try again")
    popup.shows("Shop")
    w.close(popup)


def stop_worker(w):
    for t in w.chrome.cdp("Target.getTargets")["targetInfos"]:
        if t["type"] == "service_worker" and EXTENSION in t["url"]:
            w.chrome.cdp("Target.closeTarget", {"targetId": t["targetId"]})
    time.sleep(0.5)


def test_restart(w):
    """The worker is stopped in the middle of fill, save and never."""
    w.seed(w.login())
    w.tab.go(w.url("/login"))
    w.tab.click("#p")
    wait(lambda: w.tab.button("sam@example.com"), what="dropdown")
    stop_worker(w)
    w.tab.press("sam@example.com")
    wait(lambda: w.tab.value("#p") == SECRET, what="filled after a restart")

    w.seed()
    sign_in(w, "r@example.com", "restart-pw-1")
    w.tab.see("Save this login?")
    stop_worker(w)
    w.tab.press("Save")
    w.tab.see("There is nothing to save any more.")

    sign_in(w, "r@example.com", "restart-pw-2")
    w.tab.see("Save this login?")
    stop_worker(w)
    w.tab.press("More options")
    w.tab.press("Never for this site")
    wait(lambda: w.seen("never"), what="never sent after a restart")
    sign_in(w, "r@example.com", "restart-pw-2")
    w.quiet()


def audit(w):
    """The logs of the whole run name no secret, account, title or address."""
    values = [PASSWORD, SECRET, "example.com", "github.com", "github.io", "localhost", "Very-Private-Title",
              "Folder-Zq81", "-pw-", "brand-new-pw", "stored-nowhere"]
    logs, leaks = {}, []
    for name in ("daemon.log", "app.log", "chrome.log"):
        path = os.path.join(w.d.root if name == "chrome.log" else w.dir, name)
        if not os.path.exists(path):
            continue  # no real window in this run
        with open(path, errors="replace") as f:
            lines = f.read().splitlines()
        if name == "chrome.log":  # Chrome's own lines name the pages it visits
            lines = [l for l in lines if "voult-browser-host" in l or "[voult]" in l]
        logs[name] = len(lines)
        bad = [l for l in lines if any(v in l for v in values)]
        leaks += ["%s: %d lines, such as %s" % (name, len(bad), bad[0])] if bad else []
    assert not leaks, leaks
    assert logs["daemon.log"] > 0
    print("ok   log audit %s" % logs)


def main():
    os.makedirs(OUT, exist_ok=True)
    tests = [(n[5:], f) for n, f in globals().items() if n.startswith("test_")]
    wanted = sys.argv[1:]
    failed = 0
    with Desktop(x11=True) as d:
        cert, key = os.path.join(d.root, "cert.pem"), os.path.join(d.root, "key.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=voult-test", "-keyout", key, "-out", cert],
                       check=True, capture_output=True)
        server = ThreadingHTTPServer(("127.0.0.1", 0), Site)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        tap = os.path.join(d.root, "tap")
        # Chrome passes its environment to the host, which starts voultd with it.
        d.env.update(TAP_DIR=tap, VOULT_DAEMON=os.path.join(tap, "voultd"),
                     VOULT_APP=os.path.join(tap, "voult-app"), VOULT_TRAY="/nonexistent",
                     VOULT_DATA_DIR=os.path.join(d.root, "data"), VOULT_LOG_LEVEL="debug")
        world = World(d, server.server_port)
        # Every name is this computer: no page of this run is outside it.
        chrome = Chrome(d, extra_args=["--host-resolver-rules=MAP * 127.0.0.1",
                                       "--ignore-certificate-errors"])
        chrome.install_native_host("app.voult.host", TAP, EXTENSION)
        d.move(600, 400)
        try:
            # Up before the extension looks for it.
            world.new_vault()
            chrome.launch()
            assert chrome.load_extension(DIST) == EXTENSION
            d.wait(lambda: d.windows(), 20)
            world.attach(chrome)
            world.approve()
            for name, test in tests:
                if wanted and name not in wanted:
                    continue
                started = time.time()
                try:
                    for t in chrome.cdp("Target.getTargets")["targetInfos"]:
                        if t["type"] == "page" and t["targetId"] != world.tab.target:
                            chrome.cdp("Target.closeTarget", {"targetId": t["targetId"]})
                    world.fresh()
                    test(world)
                    print("ok   %s (%.1fs)" % (name, time.time() - started), flush=True)
                except Exception:
                    failed += 1
                    print("FAIL %s" % name, flush=True)
                    traceback.print_exc()
                    try:
                        world.tab.shot("fail-" + name)
                        d.screenshot(os.path.join(OUT, "fail-%s-screen.png" % name))
                    except Exception:
                        pass
            try:
                audit(world)
            except Exception:
                failed += 1
                traceback.print_exc()
        finally:
            # A daemon the host started is in a session of its own.
            world.kill_hosts()
            world.stop_daemon()
            world.stop_windows()
    server.shutdown()
    print("failed: %d" % failed)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
