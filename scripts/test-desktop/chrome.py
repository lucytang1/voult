"""Launches a throwaway Chrome inside a `Desktop` and drives it over CDP.

Branded Chrome ignores --load-extension, so the extension is loaded with the
CDP method `Extensions.loadUnpacked`, which is only offered on the pipe
transport: Chrome reads NUL-terminated JSON on fd 3 and writes it on fd 4.
"""

import json
import os
import select
import shutil
import sys
import time

# Moves the two pipe ends to fds 3 and 4, then becomes Chrome.
_REMAP = (
    "import fcntl,os,sys\n"
    "r,w=(fcntl.fcntl(int(a),fcntl.F_DUPFD,10) for a in sys.argv[1:3])\n"
    "os.dup2(r,3); os.dup2(w,4); os.close(r); os.close(w)\n"
    "os.execv(sys.argv[3],sys.argv[3:])\n"
)


class CdpError(RuntimeError):
    pass


class Chrome:
    def __init__(self, desktop, binary=None, profile=None, extra_args=()):
        self.binary = binary or shutil.which("google-chrome")
        self.profile = profile or os.path.join(desktop.root, "chrome-profile")
        self.log_path = os.path.join(desktop.root, "chrome.log")
        self.desktop = desktop
        self.extra_args = list(extra_args)
        self.buffer = b""
        self.next_id = 0
        self.events = []  # (method, params, session), as they arrive

    def install_native_host(self, name, host_path, extension_id):
        """User-level manifest inside the throwaway profile, never in HOME."""
        directory = os.path.join(self.profile, "NativeMessagingHosts")
        os.makedirs(directory, exist_ok=True)
        with open(os.path.join(directory, name + ".json"), "w") as f:
            json.dump({
                "name": name, "description": name, "path": os.path.abspath(host_path),
                "type": "stdio",
                "allowed_origins": [f"chrome-extension://{extension_id}/"],
            }, f)

    def launch(self):
        to_chrome, self.tx = os.pipe()
        self.rx, from_chrome = os.pipe()
        self.log = open(self.log_path, "w")
        self.proc = self.desktop.spawn(
            [sys.executable, "-c", _REMAP, str(to_chrome), str(from_chrome),
             os.path.realpath(self.binary),
             f"--user-data-dir={self.profile}", "--ozone-platform=wayland",
             "--no-first-run", "--no-default-browser-check",
             "--password-store=basic", "--disable-sync",
             "--disable-background-networking", "--disable-component-update",
             "--remote-debugging-pipe", "--enable-unsafe-extension-debugging",
             "--enable-logging=stderr", *self.extra_args, "about:blank"],
            pass_fds=(to_chrome, from_chrome), stdout=self.log, stderr=self.log,
        )
        os.close(to_chrome)
        os.close(from_chrome)
        return self

    def cdp(self, method, params=None, session=None, timeout=20):
        self.next_id += 1
        message = {"id": self.next_id, "method": method, "params": params or {}}
        if session:
            message["sessionId"] = session
        os.write(self.tx, json.dumps(message).encode() + b"\0")
        end = time.time() + timeout
        while True:
            while b"\0" in self.buffer:
                raw, self.buffer = self.buffer.split(b"\0", 1)
                reply = json.loads(raw)
                if reply.get("id") != self.next_id:
                    if "method" in reply:
                        self.events.append((reply["method"], reply["params"], reply.get("sessionId")))
                    continue
                if "error" in reply:
                    raise CdpError(f"{method}: {reply['error']}")
                return reply["result"]
            if not select.select([self.rx], [], [], max(0, end - time.time()))[0]:
                raise CdpError(f"{method}: no reply in {timeout}s")
            chunk = os.read(self.rx, 65536)
            if not chunk:
                raise CdpError(f"{method}: Chrome closed the pipe, see {self.log_path}")
            self.buffer += chunk

    def load_extension(self, path):
        return self.cdp("Extensions.loadUnpacked", {"path": os.path.abspath(path)})["id"]

    def open_page(self, url):
        """Navigates the first tab to url and returns (targetId, sessionId)."""
        target = next(t for t in self.cdp("Target.getTargets")["targetInfos"]
                      if t["type"] == "page")["targetId"]
        session = self.cdp("Target.attachToTarget",
                           {"targetId": target, "flatten": True})["sessionId"]
        self.cdp("Page.navigate", {"url": url}, session)
        return target, session

    def evaluate(self, session, expression):
        r = self.cdp("Runtime.evaluate",
                     {"expression": expression, "returnByValue": True}, session)
        if "exceptionDetails" in r:
            raise CdpError(r["exceptionDetails"]["text"])
        return r["result"].get("value")

    def set_window_state(self, target, state):
        window = self.cdp("Browser.getWindowForTarget", {"targetId": target})["windowId"]
        self.cdp("Browser.setWindowBounds",
                 {"windowId": window, "bounds": {"windowState": state}})
