#!/usr/bin/env python3
"""Writes the licence texts of every Rust crate linked into the packaged
programs to standard output.

    python3 licenses.py REPOSITORY

The crates come from `cargo metadata` for this computer's target: what the
four programs depend on, without build and test dependencies and macros. Their
licence and notice files are copied as they ship them; identical texts appear
once. A crate that ships none gets the text of one of the licences it names,
and one that names only licences this has no text for stops the build.
"""

import json
import re
import subprocess
import sys
from pathlib import Path

SHIPPED = ("voultd", "voult-app", "voult-tray", "voult-browser-host")
FILES = re.compile(r"(licen[cs]e|copying|copyright|notice|unlicense)", re.I)

MIT = """Copyright (c) {authors}

Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal in
the Software without restriction, including without limitation the rights to
use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software is furnished to do so,
subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE."""

APACHE = """Apache License, Version 2.0. The full text is in
/usr/share/common-licenses/Apache-2.0."""


def linked(root):
    host = subprocess.run(["rustc", "-vV"], capture_output=True, text=True, check=True, cwd=root)
    target = re.search(r"^host: (.+)$", host.stdout, re.M)[1]
    meta = json.loads(subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", target],
        capture_output=True, text=True, check=True, cwd=root).stdout)
    packages = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    queue = [i for i, p in packages.items() if p["source"] is None and p["name"] in SHIPPED]
    assert len(queue) == len(SHIPPED), "a packaged program is missing from the workspace"
    seen = set()
    while queue:
        ident = queue.pop()
        if ident in seen:
            continue
        seen.add(ident)
        for dep in nodes[ident]["deps"]:
            macro = any("proc-macro" in t["kind"] for t in packages[dep["pkg"]]["targets"])
            if not macro and any(k["kind"] is None for k in dep["dep_kinds"]):
                queue.append(dep["pkg"])
    # Our own crates have no source.
    return sorted((packages[i] for i in seen if packages[i]["source"]),
                  key=lambda p: (p["name"], p["version"]))


def shipped_texts(package):
    root = Path(package["manifest_path"]).parent
    found = []
    for entry in sorted(root.iterdir()):
        if FILES.match(entry.name):
            found += sorted(entry.rglob("*")) if entry.is_dir() else [entry]
    if package["license_file"]:
        found.append(root / package["license_file"])
    return [p.read_text(errors="replace") for p in dict.fromkeys(found)
            if p.is_file() and p.suffix != ".rs"]


def standard_text(package):
    named = package["license"] or ""
    # An "AND" asks for both, so one standard text would not do.
    if " AND " not in named:
        if "Apache-2.0" in named:
            return APACHE
        if re.search(r"\bMIT\b", named):
            return MIT.format(authors=", ".join(package["authors"]) or f"the {package['name']} authors")
    sys.exit(f"{package['name']} ships no licence text and its licence is {named!r}: add one here")


def main():
    crates = linked(Path(sys.argv[1]))
    texts = {}  # text without its layout -> (text, crates)
    listing = []
    for package in crates:
        name = f"{package['name']} {package['version']}"
        listing.append(f"{package['name']} {package['version']}: {package['license']}, "
                       f"{package['repository'] or 'https://crates.io/crates/' + package['name']}")
        for text in shipped_texts(package) or [standard_text(package)]:
            texts.setdefault(" ".join(text.split()), (text.strip(), []))[1].append(name)

    out = sys.stdout
    out.write("Rust libraries linked into the Voult programs, and the Rust standard library\n"
              "(MIT or Apache-2.0, https://github.com/rust-lang/rust). Where a library offers\n"
              "a choice of licences, Voult takes Apache-2.0 or MIT. The source of each, also\n"
              "of those under the MPL-2.0, is at the address beside it.\n\n")
    out.write("\n".join(listing) + "\n")
    for text, names in sorted(texts.values(), key=lambda t: t[1]):
        out.write(f"\n{'=' * 79}\n" + "\n".join(f"For {n}" for n in names) + f"\n\n{text}\n")
    print(f"{len(crates)} crates, {len(texts)} texts", file=sys.stderr)


if __name__ == "__main__":
    main()
