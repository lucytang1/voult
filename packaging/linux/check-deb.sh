#!/usr/bin/env bash
# Checks a built package without installing it: unpacks into a temporary
# directory and validates what is there.
#   packaging/linux/check-deb.sh path/to/voult.deb
set -euo pipefail

deb=$(readlink -f -- "${1:?usage: check-deb.sh FILE.deb}")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

dpkg-deb -I "$deb"
dpkg-deb -c "$deb"
dpkg-deb -R "$deb" "$work/root"
root="$work/root"

[ -z "$(dpkg-deb --fsys-tarfile "$deb" | tar -tv --numeric-owner | awk '$2 != "0/0"')" ] ||
    fail "files not owned by root"
[ -z "$(find "$root" -perm /022 ! -type l)" ] || fail "group or world writable files"
for name in voultd voult-app voult-tray voult-browser-host; do
    [ -x "$root/usr/bin/$name" ] || fail "no usr/bin/$name"
done
(cd "$root" && md5sum --quiet -c DEBIAN/md5sums) || fail "md5sums"
for script in postinst prerm postrm; do
    sh -n "$root/DEBIAN/$script" || fail "$script does not parse"
    if grep -q '#COMMON#' "$root/DEBIAN/$script"; then fail "$script: functions not filled in"; fi
done
if command -v shellcheck >/dev/null; then shellcheck "$root"/DEBIAN/p*; else echo "not run: shellcheck (not installed)"; fi

licences="$root/usr/share/doc/voult/THIRD-PARTY-LICENSES.gz"
[ -f "$licences" ] || fail "no licence texts of the linked libraries"
for name in gpui iroh rusqlite reqwest; do
    # Not -q: zcat would be cut off, which pipefail counts as failing.
    zcat "$licences" | grep "^$name " >/dev/null || fail "no licence entry for $name"
done

desktop-file-validate "$root/usr/share/applications/dev.voult.app.desktop"

# The unit names /usr/bin/voultd, which is not installed here: verify a copy
# that points at the unpacked program.
mkdir "$work/units"
sed "s|/usr/bin/voultd|$root/usr/bin/voultd|" "$root/usr/lib/systemd/user/voultd.service" \
    >"$work/units/voultd.service"
verify=$(XDG_RUNTIME_DIR="$work" systemd-analyze --user --man=no verify "$work/units/voultd.service" 2>&1) ||
    fail "systemd-analyze: $verify"
# It also checks this computer's own units; only complaints about ours count.
if grep -i voult <<<"$verify"; then fail "systemd-analyze"; fi

python3 -I - "$root" <<'PY'
import json, sys
for place in ("etc/opt/chrome", "etc/chromium"):
    m = json.load(open(f"{sys.argv[1]}/{place}/native-messaging-hosts/app.voult.host.json"))
    assert m["name"] == "app.voult.host" and m["type"] == "stdio", m
    assert m["path"] == "/usr/bin/voult-browser-host", m
    assert m["allowed_origins"] and all(
        o.startswith("chrome-extension://") and o.endswith("/") and "*" not in o
        for o in m["allowed_origins"]
    ), m
PY

if command -v lintian >/dev/null; then
    lintian --fail-on error,warning "$deb"
else
    echo "not run: lintian (not installed)"
fi
echo "OK: $deb"
