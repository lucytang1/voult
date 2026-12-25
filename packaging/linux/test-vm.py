#!/usr/bin/env python3
"""Installs, upgrades, removes and purges the package in a throwaway Ubuntu VM.

    packaging/linux/test-vm.py OLD.deb NEW.deb path/to/voult-cli [--image FILE]

Needs qemu with KVM, no root. The guest is a copy-on-write overlay of the Ubuntu
cloud image (downloaded once, checksum checked) and has outbound network only to
fetch the package's dependencies. It reads its test script over HTTP from this
program and reports on a serial port; the boot log is kept in
~/.cache/voult-test-deb/console.log.
"""

import argparse
import functools
import hashlib
import http.server
import shutil
import subprocess
import sys
import tempfile
import threading
import urllib.request
from pathlib import Path

RELEASE = "https://cloud-images.ubuntu.com/minimal/releases/resolute/release"
IMAGE = "ubuntu-26.04-minimal-cloudimg-amd64.img"
CACHE = Path.home() / ".cache/voult-test-deb"

GUEST = r"""#!/bin/bash
# The second serial port: the login prompt on the first one hangs it up.
exec >/dev/ttyS1 2>&1
set -u
export DEBIAN_FRONTEND=noninteractive
failed=0
check() { # description, command...
    local what=$1; shift
    if "$@" >/tmp/check.out 2>&1; then echo "PASS $what"
    else echo "FAIL $what"; cat /tmp/check.out; failed=1; fi
}
finish() { [ $failed = 0 ] && echo "VOULT-TEST PASS" || echo "VOULT-TEST FAIL"; poweroff; exit; }
cd /tmp
for f in old.deb new.deb voult-cli; do curl -sSfO http://10.0.2.2:@PORT@/$f || { echo "FAIL fetch $f"; failed=1; finish; }; done
chmod 755 voult-cli; cp voult-cli /usr/local/bin/
apt-get update -qq
check "install" apt-get install -y --no-install-recommends ./old.deb
[ $failed = 0 ] || finish
for b in voultd voult-app voult-tray voult-browser-host; do
    check "$b has all its libraries" bash -c "! ldd /usr/bin/$b | grep 'not found'"
done
check "the run-time loaded libraries are there" bash -c 'ldconfig -p | grep -q libvulkan.so.1 && ldconfig -p | grep -q libwayland-client.so.0'
check "the service is enabled" test -L /usr/lib/systemd/user/graphical-session.target.wants/voultd.service
check "a first install starts nothing" bash -c '! pgrep -x voultd'

for u in alice bob; do
    useradd -m -s /bin/bash $u
    loginctl enable-linger $u
done
A=$(id -u alice); B=$(id -u bob)
for i in $(seq 100); do [ -S /run/user/$A/systemd/private ] && [ -S /run/user/$B/systemd/private ] && break; sleep 0.2; done
as() { local u=$1; shift; runuser -u $u -- env XDG_RUNTIME_DIR=/run/user/$(id -u $u) HOME=/home/$u "$@"; }
# The pipe is made by the account itself, so that it may reopen it as /proc/self/fd/0.
with_password() { local u=$1; shift; as $u sh -c 'echo "$0" | voult-cli --password-fd 0 "$@"' 'correct horse battery staple ubuntu walrus' "$@"; }
check "the unit verifies" as alice systemd-analyze --user --man=no verify /usr/lib/systemd/user/voultd.service
# alice runs the service; bob's daemon was started the way the app starts it.
check "alice starts the service" as alice systemctl --user start voultd.service
as bob setsid voultd >/tmp/bob.log 2>&1 &
for i in $(seq 100); do as alice voult-cli status >/dev/null 2>&1 && as bob voult-cli status >/dev/null 2>&1 && break; sleep 0.2; done
for u in alice bob; do
    check "$u makes a vault" with_password $u create --name V --device D --recovery-file /home/$u/recovery.pdf
done
pid_of() { pgrep -u $1 -x voultd; }
old_a=$(pid_of alice); old_b=$(pid_of bob)

# Upgrade while alice's vault is being written to without a pause.
: >/tmp/acknowledged
(n=0; while as alice voult-cli add --title "write-$n" --username u >/dev/null 2>&1; do echo "write-$n" >>/tmp/acknowledged; n=$((n+1)); done) &
writer=$!
for i in $(seq 100); do [ $(wc -l </tmp/acknowledged) -ge 20 ] && break; sleep 0.2; done
before=$(wc -l </tmp/acknowledged)
check "upgrade" apt-get install -y --no-install-recommends ./new.deb
grep '^voult:' /tmp/check.out
wait $writer
echo "writes acknowledged: $before before the upgrade, $(wc -l </tmp/acknowledged) in all"
check "writes were running during the upgrade" test $before -ge 20
for u in alice bob; do
    old=$([ $u = alice ] && echo $old_a || echo $old_b)
    for i in $(seq 100); do pid=$(pid_of $u) && break; sleep 0.2; done
    check "$u has one new daemon" bash -c "[ -n '$pid' ] && [ '$pid' != '$old' ] && [ \$(pgrep -u $u -cx voultd) = 1 ]"
    check "$u's daemon is the installed program" test "$(readlink /proc/$pid/exe)" = /usr/bin/voultd
    check "$u's daemon runs as the service" grep -q voultd.service /proc/$pid/cgroup
    check "$u's vault is locked" bash -c "runuser -u $u -- env XDG_RUNTIME_DIR=/run/user/\$(id -u $u) voult-cli status | grep -qi '\"locked\"'"
done
check "alice unlocks" with_password alice unlock
as alice voult-cli list >/tmp/list
missing=0
while read -r t; do grep -q "\"$t\"" /tmp/list || missing=$((missing+1)); done </tmp/acknowledged
check "no acknowledged write is lost ($missing missing)" test $missing = 0
as alice voult-cli lock >/dev/null

# What the vault holds, not the database file: the daemon may still write to it.
data() { sha256sum /home/alice/recovery.pdf /home/bob/recovery.pdf; ls /home/alice/.local/share/voult/vault.db /home/bob/.local/share/voult/vault.db; }
check "both vaults are on disk" data
data >/tmp/data.before
check "remove" apt-get remove -y voult
cp /tmp/check.out /tmp/remove.out
check "removal says the data stays" grep -q 'vaults were NOT deleted' /tmp/remove.out
check "removal stops the daemons" bash -c '! pgrep -x voultd && ! pgrep -x voult-tray'
check "removal takes the programs" bash -c '! ls /usr/bin/voult* /usr/lib/systemd/user/voultd.service /usr/lib/systemd/user/graphical-session.target.wants/voultd.service 2>/dev/null | grep .'
check "data is untouched after removal" bash -c "$(declare -f data); data | diff /tmp/data.before -"
db_hash() { sha256sum /home/alice/.local/share/voult/* /home/bob/.local/share/voult/*; }
db_hash >/tmp/db.before
check "purge" apt-get purge -y voult
cp /tmp/check.out /tmp/purge.out
check "purge says the data stays" grep -q 'vaults were NOT deleted' /tmp/purge.out
check "purge takes the manifests" bash -c '! ls /etc/chromium/native-messaging-hosts/app.voult.host.json /etc/opt/chrome/native-messaging-hosts/app.voult.host.json 2>/dev/null | grep .'
check "data is untouched after purge" bash -c "$(declare -f db_hash); db_hash | diff /tmp/db.before -"
# The linters this computer may not have.
check "linters install" apt-get install -y --no-install-recommends lintian shellcheck
check "lintian" lintian --allow-root --fail-on error,warning new.deb
cat /tmp/check.out
dpkg-deb -e new.deb control
check "shellcheck" shellcheck control/postinst control/prerm control/postrm
finish
"""


def image():
    CACHE.mkdir(parents=True, exist_ok=True)
    path = CACHE / IMAGE
    if not path.exists():
        urllib.request.urlretrieve(f"{RELEASE}/{IMAGE}", path.with_suffix(".part"))
        sums = urllib.request.urlopen(f"{RELEASE}/SHA256SUMS").read().decode()
        want = next(l.split()[0] for l in sums.splitlines() if l.endswith("*" + IMAGE))
        with path.with_suffix(".part").open("rb") as f:
            got = hashlib.file_digest(f, "sha256").hexdigest()
        if got != want:
            sys.exit(f"checksum mismatch for {IMAGE}")
        path.with_suffix(".part").rename(path)
    return path


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    for name in ("old_deb", "new_deb", "cli"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--image", type=Path, help="an already downloaded cloud image")
    args = parser.parse_args()
    base = (args.image or image()).resolve()

    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        web = work / "web"
        web.mkdir()
        for source, name in ((args.old_deb, "old.deb"), (args.new_deb, "new.deb"), (args.cli, "voult-cli")):
            shutil.copy(source, web / name)
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=web))
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        # cloud-init's NoCloud source: a user-data that is a script runs as root.
        (web / "user-data").write_text(GUEST.replace("@PORT@", str(port)))
        (web / "meta-data").write_text("instance-id: voult-test\nlocal-hostname: voult-test\n")
        (web / "vendor-data").write_text("")
        disk = work / "disk.qcow2"
        subprocess.run(
            ["qemu-img", "create", "-q", "-f", "qcow2", "-b", base, "-F", "qcow2", disk, "8G"], check=True
        )
        console, report = work / "console.log", work / "report.log"
        try:
            subprocess.run(
                [
                    "qemu-system-x86_64", "-accel", "kvm", "-cpu", "host", "-m", "2048", "-smp", "2",
                    "-nodefaults", "-nographic", "-serial", f"file:{console}", "-serial", f"file:{report}",
                    "-drive", f"file={disk},if=virtio",
                    "-netdev", "user,id=n0", "-device", "virtio-net-pci,netdev=n0,romfile=",
                    "-smbios", f"type=1,serial=ds=nocloud;s=http://10.0.2.2:{port}/",
                ],
                timeout=900,
                check=True,
            )
        except subprocess.TimeoutExpired:
            print("the guest did not finish in time")
        finally:
            server.shutdown()
        read = lambda p: p.read_text(errors="replace") if p.exists() else ""
        log = read(report)
        CACHE.mkdir(parents=True, exist_ok=True)
        (CACHE / "console.log").write_text(read(console))
    # The report, or the end of the boot log if there is none.
    print(log or "\n".join(read(CACHE / "console.log").splitlines()[-60:]))
    sys.exit(0 if "VOULT-TEST PASS" in log else 1)


if __name__ == "__main__":
    main()
