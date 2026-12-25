#!/usr/bin/env python3
"""Sits between Chrome and `voult-browser-host`, both ways unchanged, so that
`test_extension.py` can see what the extension asked and inject the faults a
real daemon cannot be told to have.

`$TAP_DIR/requests.jsonl` gets one request body per line (test data only).
`$TAP_DIR/faults.json`: {"delay": {"fill": 1.5}} holds back the answers to a
request, {"fail": ["copied"]} answers `internal` without forwarding.
"""

import json
import os
import struct
import subprocess
import sys
import threading
import time

HOST = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                    "target", "debug", "voult-browser-host")


def frames(stream):
    while len(head := stream.read(4)) == 4:
        yield stream.read(struct.unpack("=I", head)[0])


def main():
    directory = os.environ["TAP_DIR"]
    host = subprocess.Popen([HOST, *sys.argv[1:]], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    writing = threading.Lock()
    delayed = {}  # request id -> seconds

    def write(stream, body):
        with writing:
            stream.write(struct.pack("=I", len(body)) + body)
            stream.flush()

    def faults():
        try:
            with open(os.path.join(directory, "faults.json")) as f:
                return json.load(f)
        except (OSError, ValueError):
            return {}

    def answer(body):
        wait = delayed.pop(json.loads(body).get("reply", {}).get("id"), 0)
        time.sleep(wait)
        write(sys.stdout.buffer, body)

    def from_host():
        for body in frames(host.stdout):
            if b'"reply"' in body and delayed:
                threading.Thread(target=answer, args=(body,)).start()
            else:
                write(sys.stdout.buffer, body)
        os._exit(host.wait())

    threading.Thread(target=from_host, daemon=True).start()
    for body in frames(sys.stdin.buffer):
        message = json.loads(body)
        if "id" in message:
            do = message["body"]["do"]
            with open(os.path.join(directory, "requests.jsonl"), "a") as log:
                log.write(json.dumps(message["body"]) + "\n")
            now = faults()
            if do in now.get("fail", ()):
                error = {"code": "internal", "message": "Voult refused (internal)."}
                write(sys.stdout.buffer, json.dumps(
                    {"reply": {"id": message["id"], "result": {"Err": error}}}).encode())
                continue
            if do in now.get("delay", {}):
                delayed[message["id"]] = now["delay"][do]
        host.stdin.write(struct.pack("=I", len(body)) + body)
        host.stdin.flush()
    host.stdin.close()
    host.wait()


if __name__ == "__main__":
    main()
