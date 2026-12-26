#!/usr/bin/env bash
# Builds voult_<version>_<arch>.deb from release binaries that are already built:
#   cargo build --release -p voultd -p voult-app -p voult-tray -p voult-browser-host
#   packaging/linux/build-deb.sh [--bin-dir DIR] [--out DIR] [--release]
# Needs dpkg-dev (dpkg-deb, dpkg-shlibdeps), python3, cargo with the crates of
# Cargo.lock fetched (for their licences) and, if present, uses strip.
# VOULT_VERSION and VOULT_MAINTAINER override the defaults. --release insists on
# a real VOULT_MAINTAINER.
# The package needs a libc at least as new as the one the binaries were built on.
set -euo pipefail
umask 022

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
bin_dir="$root/target/release"
out="$root/target/deb"
release=
while [ $# -gt 0 ]; do
    case "$1" in
    --bin-dir) bin_dir="$2"; shift ;;
    --out) out="$2"; shift ;;
    --release) release=1 ;;
    *) echo "usage: build-deb.sh [--bin-dir DIR] [--out DIR] [--release]" >&2; exit 2 ;;
    esac
    shift
done
if [ -n "$release" ]; then
    case "${VOULT_MAINTAINER:-}" in
    *.invalid* | "") reach= ;;
    *" <"*@*">") reach=1 ;;
    *) reach= ;;
    esac
    [ -n "$reach" ] || { echo "a release needs VOULT_MAINTAINER='Name <address>'" >&2; exit 1; }
fi

binaries=(voultd voult-app voult-tray voult-browser-host)
for name in "${binaries[@]}"; do
    [ -x "$bin_dir/$name" ] || { echo "missing $bin_dir/$name: build it first" >&2; exit 1; }
done

# The shipped crates carry the version; they must agree.
versions=$(for dir in crates/voultd apps/desktop apps/tray crates/voult-browser-host; do
    sed -n 's/^version = "\(.*\)"$/\1/p' "$root/$dir/Cargo.toml" | head -n 1
done | sort -u)
[ "$(wc -l <<<"$versions")" = 1 ] && [ -n "$versions" ] ||
    { echo "the crates disagree on the version: $versions" >&2; exit 1; }
version="${VOULT_VERSION:-$versions}"
maintainer="${VOULT_MAINTAINER:-Voult maintainers <maintainers@voult.invalid>}"
arch=$(dpkg --print-architecture)
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$root" log -1 --format=%ct 2>/dev/null || date +%s)}"

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
pkg="$work/pkg"

for name in "${binaries[@]}"; do
    install -Dm755 "$bin_dir/$name" "$pkg/usr/bin/$name"
    if command -v strip >/dev/null; then strip --strip-unneeded "$pkg/usr/bin/$name"; fi
    install -Dm644 "$here/man/$name.1" "$pkg/usr/share/man/man1/$name.1"
    gzip -9n "$pkg/usr/share/man/man1/$name.1"
done
install -Dm644 "$here/dev.voult.app.desktop" "$pkg/usr/share/applications/dev.voult.app.desktop"
install -Dm644 "$here/voult.svg" "$pkg/usr/share/icons/hicolor/scalable/apps/voult.svg"
install -Dm644 "$here/voultd.service" "$pkg/usr/lib/systemd/user/voultd.service"
# Enabled for every user by the package itself; it goes when the package goes.
# A user opts out with `systemctl --user mask voultd.service`.
mkdir -p "$pkg/usr/lib/systemd/user/graphical-session.target.wants"
ln -s ../voultd.service "$pkg/usr/lib/systemd/user/graphical-session.target.wants/voultd.service"

# The host writes its own manifest, so the allowed extension ids are the ones it
# accepts. Only the path changes.
mkdir "$work/home" "$work/browser"
env -i HOME="$work/home" "$bin_dir/voult-browser-host" --install --browser-dir "$work/browser" >/dev/null
sed 's|^\( *"path": \)".*"|\1"/usr/bin/voult-browser-host"|' \
    "$work/browser/NativeMessagingHosts/app.voult.host.json" >"$work/app.voult.host.json"
grep -q '"/usr/bin/voult-browser-host"' "$work/app.voult.host.json"
for dir in etc/opt/chrome etc/chromium; do
    install -Dm644 "$work/app.voult.host.json" "$pkg/$dir/native-messaging-hosts/app.voult.host.json"
done

install -Dm644 "$here/lintian-overrides" "$pkg/usr/share/lintian/overrides/voult"

doc="$pkg/usr/share/doc/voult"
install -Dm644 "$here/copyright" "$doc/copyright"
python3 -I "$here/licenses.py" "$root" | gzip -9n >"$doc/THIRD-PARTY-LICENSES.gz"
printf 'voult (%s) unstable; urgency=medium\n\n  * Release %s.\n\n -- %s  %s\n' \
    "$version" "$version" "$maintainer" "$(LC_ALL=C date -u -R -d "@$SOURCE_DATE_EPOCH")" |
    gzip -9n >"$doc/changelog.gz"

# Libraries the binaries link to.
mkdir -p "$work/shlibs/debian"
printf 'Source: voult\n\nPackage: voult\nArchitecture: any\n' >"$work/shlibs/debian/control"
depends=$(cd "$work/shlibs" && dpkg-shlibdeps -O "${binaries[@]/#/$pkg/usr/bin/}" |
    sed -n 's/^shlibs:Depends=//p')
[ -n "$depends" ] || { echo "dpkg-shlibdeps found no dependencies" >&2; exit 1; }
# GPUI loads these at run time, so dpkg-shlibdeps cannot see them.
depends="$depends, libvulkan1, libwayland-client0"

mkdir "$pkg/DEBIAN"
for script in postinst prerm postrm; do
    # `#COMMON#` is replaced by the shared shell functions.
    sed -e "/^#COMMON#\$/{r $here/maintainer/common.sh" -e 'd}' \
        "$here/maintainer/$script" >"$pkg/DEBIAN/$script"
    chmod 755 "$pkg/DEBIAN/$script"
done
printf '/etc/%s/native-messaging-hosts/app.voult.host.json\n' chromium opt/chrome >"$pkg/DEBIAN/conffiles"
cat >"$pkg/DEBIAN/control" <<CONTROL
Package: voult
Version: $version
Architecture: $arch
Maintainer: $maintainer
Installed-Size: $(du -k -s --exclude=DEBIAN "$pkg" | cut -f1)
Depends: $depends
Recommends: mesa-vulkan-drivers | vulkan-icd, libegl1, libwayland-egl1, xdg-utils
Suggests: gnome-shell-extension-appindicator
Section: utils
Priority: optional
Description: password manager that keeps the vault on your own computers
 Voult stores logins and notes encrypted on this computer, fills them into
 Chrome and Chromium through an extension, and can sync between your computers
 over the local network or through your own Drive or Dropbox.
CONTROL
(cd "$pkg" && find . -type f ! -path './DEBIAN/*' -printf '%P\0' | LC_ALL=C sort -z |
    xargs -0 md5sum) >"$pkg/DEBIAN/md5sums"

mkdir -p "$out"
deb="$out/voult_${version}_$arch.deb"
dpkg-deb --root-owner-group --build "$pkg" "$deb" >/dev/null
echo "$deb"
