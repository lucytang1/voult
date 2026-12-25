#!/usr/bin/env python3
"""Local stand-in for the parts of Google Drive and Dropbox that Voult uses,
including the browser's authorize step. For tests only.

Prints its port on the first line. `POST /_ctl` sets behaviour and returns the
state. A `hold` parks one matching request for good, so that a test can kill the
daemon there: `before` the request has any effect, or `after` it, without a
reply. It exits when its standard input closes, so it cannot outlive a test.
"""

import base64
import hashlib
import json
import os
import re
import secrets
import sys
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlsplit

CLIENT_ID = "test-client"
CLIENT_SECRET = "test-secret"
SCOPE = "https://www.googleapis.com/auth/drive.appdata"

LOCK = threading.Lock()
FILES = {}  # id -> {name, data, modified, space}
CODES = {}  # code -> (challenge, redirect_uri, provider)
REFRESH = {}  # refresh token -> provider
ACCESS = {}  # access token -> provider
SESSIONS = {}  # upload session -> {meta, data, total}
FAULTS = []  # {match, status, headers, body, times}
LOG = []  # "METHOD path"
# {match (a regex), when: "before" | "after", skip, uploads}
HOLDS = []
UPLOAD = "POST /upload/drive/v3/files"
PARKED = []  # "METHOD path" of every request a hold caught
SAVED = {}  # name -> a copy of FILES
ISSUED = []  # refresh tokens, in the order they were given out
ACCESS_OF = {}  # access token -> the refresh token it came from
SETTINGS = {"page": 1000, "deny": False, "scope": SCOPE, "cut": 0}


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def new_file(name, data):
    ident = "id_" + secrets.token_hex(8)
    FILES[ident] = {"name": name, "data": data, "modified": now()}
    return ident


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    mute = False

    def log_message(self, *args):
        pass

    def park(self, line):
        """Never answers. The connection ends with the daemon that made it."""
        with LOCK:
            PARKED.append(line)
        self.close_connection = True
        try:
            while self.connection.recv(65536):
                pass
        except OSError:
            pass

    def reply(self, status, body=b"", headers=None):
        if self.mute:
            return
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        self.send_response(status)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        try:
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True  # a test killed the daemon

    def body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def do_GET(self):
        self.route("GET")

    def do_POST(self):
        self.route("POST")

    def do_PUT(self):
        self.route("PUT")

    def do_DELETE(self):
        self.route("DELETE")

    def route(self, method):
        url = urlsplit(self.path)
        path = url.path
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        body = self.body()
        line = f"{method} {path}"
        self.mute, hold = False, None
        with LOCK:
            for candidate in HOLDS:
                # `uploads`: only once that many went through since it was set.
                armed = LOG.count(UPLOAD) - candidate["from"] >= candidate["uploads"]
                if armed and re.search(candidate["match"], line):
                    if candidate["skip"]:
                        candidate["skip"] -= 1
                    else:
                        hold = candidate["when"]
                        HOLDS.remove(candidate)
                    break
        if hold == "before":
            return self.park(line)
        self.mute = hold == "after"
        self.answer(method, url, path, query, body)
        if self.mute:
            self.park(line)

    def answer(self, method, url, path, query, body):
        with LOCK:
            if path == "/_ctl":
                return self.control(json.loads(body or b"{}"))
            LOG.append(f"{method} {path}")
            for fault in FAULTS:
                if fault["times"] > 0 and fault["match"] in f"{method} {path}":
                    fault["times"] -= 1
                    return self.reply(
                        fault["status"], fault.get("body", {}), fault.get("headers")
                    )
            if path in ("/o/oauth2/v2/auth", "/oauth2/authorize"):
                return self.authorize(path, query)
            if path in ("/token", "/oauth2/token"):
                return self.token(path, {k: v[0] for k, v in parse_qs(body.decode()).items()})
            bearer = self.headers.get("Authorization", "").removeprefix("Bearer ")
            drive = path.startswith(("/drive/", "/upload/"))
            if ACCESS.get(bearer) != ("drive" if drive else "dropbox"):
                return self.reply(401, {"error_summary": "expired_access_token/"})
            if drive:
                return self.drive(method, path, query, body)
            return self.dropbox(path, body)

    def control(self, command):
        if "set" in command:
            SETTINGS.update(command["set"])
        if "fault" in command:
            FAULTS.append({"times": 1, **command["fault"]})
        if command.get("revoke"):
            REFRESH.clear()
            ACCESS.clear()
        if "revoke_one" in command:
            # One computer's sign-in expires; the others keep theirs.
            refresh = ISSUED[command["revoke_one"]]
            del REFRESH[refresh]
            for access in [a for a, r in ACCESS_OF.items() if r == refresh]:
                ACCESS.pop(access, None)
        if "hold" in command:
            HOLDS.append({"when": "before", "skip": 0, "uploads": 0, **command["hold"],
                          "from": LOG.count(UPLOAD)})
        if command.get("release"):
            HOLDS.clear()
        if command.get("wipe"):
            FILES.clear()
        if "save" in command:
            SAVED[command["save"]] = dict(FILES)
        if "load" in command:
            FILES.clear()
            FILES.update(SAVED[command["load"]])
        if command.get("expire_access"):
            ACCESS.clear()
        for name in command.get("add", []):
            new_file(name, b"")
        self.reply(
            200,
            {
                "files": sorted(f["name"] for f in FILES.values()),
                "log": LOG,
                "parked": PARKED,
                "issued": len(ISSUED),
            },
        )

    def authorize(self, path, query):
        provider = "drive" if path.startswith("/o/") else "dropbox"
        wanted = {
            "client_id": CLIENT_ID,
            "response_type": "code",
            "code_challenge_method": "S256",
        }
        if provider == "drive":
            wanted |= {"scope": SCOPE, "access_type": "offline", "prompt": "consent"}
        else:
            wanted |= {"token_access_type": "offline"}
        if any(query.get(k) != v for k, v in wanted.items()):
            return self.reply(400, {"error": "bad authorize request"})
        code = secrets.token_urlsafe(16)
        redirect = query.get("redirect_uri")
        CODES[code] = (query["code_challenge"], redirect, provider)
        if redirect is None:
            # Dropbox shows the code for the user to copy.
            return self.reply(200, code.encode())
        if not re.fullmatch(r"http://127\.0\.0\.1:\d+/callback", redirect):
            return self.reply(400, {"error": "redirect_uri_mismatch"})
        answer = {"state": query["state"]}
        answer |= {"error": "access_denied"} if SETTINGS["deny"] else {"code": code}
        self.reply(302, headers={"Location": f"{redirect}?{urlencode(answer)}"})

    def token(self, path, form):
        provider = "drive" if path == "/token" else "dropbox"
        secret = CLIENT_SECRET if provider == "drive" else None
        if form.get("client_id") != CLIENT_ID or form.get("client_secret") != secret:
            return self.reply(401, {"error": "invalid_client"})
        grant = {"error": "invalid_grant"}
        reply = {"token_type": "bearer", "expires_in": 3600}
        if form.get("grant_type") == "authorization_code":
            code = CODES.pop(form.get("code"), None)
            if code is None:
                return self.reply(400, grant)
            digest = hashlib.sha256(form.get("code_verifier", "").encode()).digest()
            challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
            if code != (challenge, form.get("redirect_uri"), provider):
                return self.reply(400, grant)
            refresh = "refresh-" + secrets.token_hex(12)
            REFRESH[refresh] = provider
            ISSUED.append(refresh)
            reply["refresh_token"] = refresh
            if provider == "drive":
                reply["scope"] = SETTINGS["scope"]
        elif form.get("grant_type") != "refresh_token":
            return self.reply(400, {"error": "unsupported_grant_type"})
        elif REFRESH.get(form.get("refresh_token")) != provider:
            return self.reply(400, grant)
        access = "access-" + secrets.token_hex(12)
        ACCESS[access] = provider
        ACCESS_OF[access] = reply.get("refresh_token") or form.get("refresh_token")
        self.reply(200, reply | {"access_token": access})

    # -- Drive

    def drive(self, method, path, query, body):
        if path == "/upload/drive/v3/files":
            return self.drive_upload(method, query, body)
        if path == "/drive/v3/files":
            if query.get("spaces") != "appDataFolder":
                return self.reply(400)
            ids = sorted(FILES)
            start = int(query.get("pageToken", "0"))
            size = min(int(query["pageSize"]), SETTINGS["page"])
            page = {
                "files": [
                    {
                        "id": i,
                        "name": FILES[i]["name"],
                        "size": str(len(FILES[i]["data"])),
                        "modifiedTime": FILES[i]["modified"],
                    }
                    for i in ids[start : start + size]
                ]
            }
            if start + size < len(ids):
                page["nextPageToken"] = str(start + size)
            return self.reply(200, page)
        ident = path.rsplit("/", 1)[1]
        if ident not in FILES:
            return self.reply(404, {"error": {"errors": [{"reason": "notFound"}]}})
        if method == "DELETE":
            del FILES[ident]
            return self.reply(204)
        if query.get("alt") != "media":
            return self.reply(400)
        self.reply(200, FILES[ident]["data"])

    def drive_upload(self, method, query, body):
        if method == "POST" and query.get("uploadType") == "multipart":
            kind = self.headers["Content-Type"]
            if not kind.startswith("multipart/related; boundary="):
                return self.reply(400)
            mark = b"--" + kind.split("=", 1)[1].encode()
            parts = body.split(mark)
            if len(parts) != 4 or not parts[3].startswith(b"--") or len(body) > 5_300_000:
                return self.reply(400)
            meta = json.loads(parts[1].split(b"\r\n\r\n", 1)[1])
            data = parts[2].split(b"\r\n\r\n", 1)[1].removesuffix(b"\r\n")
            if meta["parents"] != ["appDataFolder"]:
                return self.reply(400)
            return self.reply(200, {"id": new_file(meta["name"], data)})
        if method == "POST" and query.get("uploadType") == "resumable":
            session = secrets.token_hex(8)
            SESSIONS[session] = {
                "meta": json.loads(body),
                "data": b"",
                "total": int(self.headers["X-Upload-Content-Length"]),
            }
            here = f"http://{self.headers['Host']}/upload/drive/v3/files"
            return self.reply(200, headers={"Location": f"{here}?upload_id={session}"})
        upload = SESSIONS.get(query.get("upload_id"))
        if method != "PUT" or upload is None:
            return self.reply(404)
        span = self.headers["Content-Range"]
        found = re.fullmatch(r"bytes (\d+)-(\d+)/(\d+)", span)
        if found:
            if int(found[1]) != len(upload["data"]) or int(found[3]) != upload["total"]:
                return self.reply(400)
            if SETTINGS["cut"]:
                # The connection dies part way: some bytes arrived, no reply.
                SETTINGS["cut"] -= 1
                upload["data"] += body[: len(body) // 2]
                self.close_connection = True
                return None
            upload["data"] += body
        if len(upload["data"]) == upload["total"]:
            return self.reply(200, {"id": new_file(upload["meta"]["name"], upload["data"])})
        have = len(upload["data"])
        self.reply(308, headers={"Range": f"bytes=0-{have - 1}"} if have else {})

    # -- Dropbox

    def conflict(self, summary):
        self.reply(409, {"error_summary": summary})

    def dropbox(self, path, body):
        if path.startswith("/2/files/list_folder"):
            args = json.loads(body)
            if path.endswith("continue"):
                start = int(args["cursor"])
            elif args["path"] == "":
                start = 0
            else:
                return self.conflict("path/not_found/")
            ids = sorted(FILES)
            end = start + SETTINGS["page"]
            entries = [
                {
                    ".tag": "file",
                    "id": i,
                    "name": FILES[i]["name"],
                    "size": len(FILES[i]["data"]),
                    "server_modified": FILES[i]["modified"].replace(".000", ""),
                }
                for i in ids[start:end]
            ]
            return self.reply(
                200, {"entries": entries, "cursor": str(end), "has_more": end < len(ids)}
            )
        if path == "/2/files/delete_v2":
            if FILES.pop(json.loads(body)["path"], None) is None:
                return self.conflict("path_lookup/not_found/")
            return self.reply(200, {"metadata": {}})
        args = json.loads(self.headers["Dropbox-API-Arg"])
        if path == "/2/files/download":
            if args["path"] not in FILES:
                return self.conflict("path/not_found/")
            return self.reply(200, FILES[args["path"]]["data"])
        if path == "/2/files/upload" and args["mode"] == "add":
            if self.headers["Content-Type"] != "application/octet-stream":
                return self.reply(400)
            name = args["path"].removeprefix("/")
            return self.reply(200, {"id": new_file(name, body), "name": name})
        self.reply(404)


def main():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    print(server.server_address[1], flush=True)
    while os.read(sys.stdin.fileno(), 1024):
        pass


if __name__ == "__main__":
    main()
