#!/usr/bin/env bash
# Writes SHA256SUMS for the given release files, signs it, and puts the public
# key beside it. All files must be in one directory, which gets the output.
#   VOULT_SIGNING_KEY         armored private key (required)
#   VOULT_SIGNING_PASSPHRASE  its passphrase, if it has one
# Users check with:  gpg --verify SHA256SUMS.asc SHA256SUMS && sha256sum -c SHA256SUMS
set -euo pipefail
umask 022

[ $# -gt 0 ] || { echo "usage: sign.sh FILE..." >&2; exit 2; }
[ -n "${VOULT_SIGNING_KEY:-}" ] || { echo "VOULT_SIGNING_KEY is not set: refusing to sign" >&2; exit 1; }
dir=$(dirname -- "$1")
names=()
for file in "$@"; do
    [ -f "$file" ] && [ "$(dirname -- "$file")" = "$dir" ] ||
        { echo "not a file in $dir: $file" >&2; exit 1; }
    names+=("$(basename -- "$file")")
done

# A keyring of its own, gone afterwards together with its agent.
GNUPGHOME=$(mktemp -d)
export GNUPGHOME
work=$(mktemp -d)
trap 'gpgconf --kill all >/dev/null 2>&1 || true; rm -rf -- "$GNUPGHOME" "$work"' EXIT

printf '%s\n' "$VOULT_SIGNING_KEY" | gpg --batch --quiet --import
keys=$(gpg --batch --with-colons --list-secret-keys | grep -c '^sec:' || true)
[ "$keys" = 1 ] || { echo "VOULT_SIGNING_KEY must hold exactly one private key, found $keys" >&2; exit 1; }

(cd "$dir" && sha256sum -- "${names[@]}") >"$work/SHA256SUMS"
# The passphrase goes through a descriptor, never the command line.
gpg --batch --quiet --pinentry-mode loopback --passphrase-fd 3 \
    --armor --detach-sign --output "$work/SHA256SUMS.asc" "$work/SHA256SUMS" \
    3<<<"${VOULT_SIGNING_PASSPHRASE:-}"
gpg --batch --quiet --verify "$work/SHA256SUMS.asc" "$work/SHA256SUMS" 2>/dev/null
gpg --batch --armor --export >"$work/voult-release-key.asc"
install -m644 "$work/SHA256SUMS" "$work/SHA256SUMS.asc" "$work/voult-release-key.asc" "$dir/"
echo "signed $dir/SHA256SUMS"
