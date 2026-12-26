#!/usr/bin/env python3
"""Known-answer vectors for voult-core, -store and -sync, computed without any of
their code.

Run `python3 tests/vectors.py` (needs `cryptography` 44 or newer) and compare the
output with the constants in voult-core's src/{crypto_tests,frame_tests,fold_tests,import/tests}.rs,
voult-store's src/keys.rs and voult-sync's src/lib.rs and src/join_tests.rs. With
`--write` it also writes testdata/export-v1.voult. The core formats are those of
DESIGN.md sections 1 and 2. XChaCha20 and HPKE are written
out here from their specifications, and checked against the published vectors
before anything is printed.
"""

import hashlib
import hmac
import json
import pathlib
import struct
import sys
import unicodedata

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id


def sha256(*parts):
    return hashlib.sha256(b"".join(parts)).digest()


def extract(salt, ikm):
    return hmac.new(salt or bytes(32), ikm, hashlib.sha256).digest()


def expand(prk, info, length):
    out, block = b"", b""
    counter = 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def hkdf32(ikm, info):
    return expand(extract(b"", ikm), info.encode(), 32)


def derive(key, label):
    return hkdf32(key, "voult/1/" + label)


def hchacha20(key, nonce):
    """draft-irtf-cfrg-xchacha section 2.2."""
    state = list(struct.unpack("<4I", b"expand 32-byte k"))
    state += struct.unpack("<8I", key)
    state += struct.unpack("<4I", nonce)

    def rotl(v, n):
        return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF

    def quarter(a, b, c, d):
        for x, y, z, n in ((a, b, d, 16), (c, d, b, 12), (a, b, d, 8), (c, d, b, 7)):
            state[x] = (state[x] + state[y]) & 0xFFFFFFFF
            state[z] = rotl(state[z] ^ state[x], n)

    for _ in range(10):
        for column in range(4):
            quarter(column, 4 + column, 8 + column, 12 + column)
        for i in range(4):
            quarter(i, 4 + (i + 1) % 4, 8 + (i + 2) % 4, 12 + (i + 3) % 4)
    return struct.pack("<8I", *(state[:4] + state[12:]))


def xchacha_seal(key, nonce, aad, plain):
    """nonce || ciphertext || tag"""
    subkey = hchacha20(key, nonce[:16])
    return nonce + ChaCha20Poly1305(subkey).encrypt(bytes(4) + nonce[16:], plain, aad)


def x25519_public(private):
    return X25519PrivateKey.from_private_bytes(private).public_key().public_bytes_raw()


def ed25519_public(seed):
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()


def hpke_seal(recipient, ephemeral, info, aad, plain):
    """RFC 9180 base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305."""

    def labeled_extract(suite, salt, label, ikm):
        return extract(salt, b"HPKE-v1" + suite + label + ikm)

    def labeled_expand(suite, prk, label, context, length):
        return expand(prk, struct.pack(">H", length) + b"HPKE-v1" + suite + label + context, length)

    kem = b"KEM" + struct.pack(">H", 0x20)
    enc = x25519_public(ephemeral)
    dh = X25519PrivateKey.from_private_bytes(ephemeral).exchange(X25519PublicKey.from_public_bytes(recipient))
    eae = labeled_extract(kem, b"", b"eae_prk", dh)
    shared = labeled_expand(kem, eae, b"shared_secret", enc + recipient, 32)

    suite = b"HPKE" + struct.pack(">HHH", 0x20, 0x01, 0x03)
    context = b"\x00"
    context += labeled_extract(suite, b"", b"psk_id_hash", b"")
    context += labeled_extract(suite, b"", b"info_hash", info)
    secret = labeled_extract(suite, shared, b"secret", b"")
    key = labeled_expand(suite, secret, b"key", context, 32)
    nonce = labeled_expand(suite, secret, b"base_nonce", context, 12)
    return enc + ChaCha20Poly1305(key).encrypt(nonce, plain, aad)


def check_published_vectors():
    # draft-irtf-cfrg-xchacha-03, appendix A.3.1
    sealed = xchacha_seal(
        bytes(range(0x80, 0xA0)),
        bytes(range(0x40, 0x58)),
        bytes.fromhex("50515253c0c1c2c3c4c5c6c7"),
        b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip "
        b"for the future, sunscreen would be it.",
    )
    assert sealed[24:40].hex() == "bd6d179d3e83d43b9576579493c0e939"
    assert sealed[-16:].hex() == "c0875924c1c7987947deafd8780acf49"

    # RFC 9180, appendix A.2.1
    out = hpke_seal(
        bytes.fromhex("4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a"),
        bytes.fromhex("f4ec9b33b792c372c1d2c2063507b684ef925b8c75a42dbcbf57d63ccd381600"),
        b"Ode on a Grecian Urn",
        b"Count-0",
        b"Beauty is truth, truth beauty",
    )
    assert out[:32].hex() == "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a"
    assert out[32:].hex() == (
        "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db"
        "21993c62ce81883d2dd1b51a28"
    )


# -- fixed inputs, repeated in the Rust tests ---------------------------------

SIGN, KEM, NET = bytes([1]) * 32, bytes([2]) * 32, bytes([3]) * 32
EPOCH_KEY = bytes([4]) * 32
NONCE = bytes([5]) * 24
RECOVERY_SECRET = bytes(range(20))
PASSWORD = "Pässwörd \ufb01 \u2460 \uff21"
SALT = bytes(range(16))


def show(name, value):
    print(f"{name} = {value.hex() if isinstance(value, bytes) else value}")


def varint(n):
    out = b""
    while n >= 0x80:
        out += bytes([n & 0x7F | 0x80])
        n >>= 7
    return out + bytes([n])


def frame(vault_id, kind, author, parents, depth, epoch, created_ms, body_of):
    header = bytes([1]) + vault_id + varint(kind) + author
    header += varint(len(parents)) + b"".join(parents) + varint(depth)
    header += b"\x00" if epoch is None else b"\x01" + epoch
    header += varint(created_ms)
    body = body_of(header)
    signed = header + varint(len(body)) + body
    signature = Ed25519PrivateKey.from_private_bytes(SIGN).sign(b"voult/1/frame" + signed)
    return signed + signature


def join_vectors(pubs):
    session, r_n = bytes([0x11]) * 16, bytes([9]) * 32
    name = "Läptop".encode()
    commitment = sha256(b"voult/1/join-commit", session, *pubs, struct.pack("<I", len(name)), name, r_n)
    show("join commitment", commitment)
    # postcard: variant 0, the version byte, then both arrays as they are.
    hello = bytes([0, 1]) + session + commitment
    show("join hello", hello)

    def number(reveal):
        digest = sha256(b"voult/1/join-number", hello, b"reply", reveal)
        return f"{int.from_bytes(digest[:8], 'big') % 1_000_000:06d}"

    show("join number(hello, 'reply', 'reveal')", number(b"reveal"))
    n = next(n for n in range(10_000) if number(f"reveal {n}".encode())[0] == "0")
    show(f"join number(hello, 'reply', 'reveal {n}')", number(f"reveal {n}".encode()))


def export_file():
    """A .voult export of one item in one folder, for the fixed recovery secret."""
    recovery_kem = x25519_public(hkdf32(RECOVERY_SECRET, "voult/1/recovery-kem"))
    folder = (bytes([7]) * 16).hex()
    item = {
        "kind": "login",
        "title": "Example",
        "username": "ada",
        "password": "correct horse",
        "urls": ["https://example.com"],
        "sso": [{"provider": "github", "account": "ada"}],
        "notes": "a note, [with] {marks}",
        "folder": folder,
        "favicon": "",
        "created_ms": 1_700_000_000_000,
        "modified_ms": 1_700_000_000_001,
    }
    plain = json.dumps({"items": [item], "folders": [[folder, "Work"]]}).encode()
    header = b"VOULTEXP\x01" + bytes([6]) * 32
    key = bytes([12]) * 32
    sealed = hpke_seal(recovery_kem, bytes([9]) * 32, b"voult/1/export-key", header, key)
    out = header + struct.pack("<H", len(sealed)) + sealed
    return out + xchacha_seal(key, NONCE, out, plain)


def store_vectors(device, device_id):
    """The rows of voult-store's `local` table for a fixed local root."""
    root, vault_id = bytes([13]) * 32, bytes([6]) * 32
    params = (64 * 1024, 3, 1)
    raw = Argon2id(salt=SALT, length=32, iterations=params[1], lanes=params[2], memory_cost=params[0]).derive(
        unicodedata.normalize("NFKD", PASSWORD).encode()
    )
    aad = b"voult/1/password-slot" + SALT + struct.pack("<III", *params)
    sealed = xchacha_seal(derive(raw, "password-slot"), NONCE, aad, root)
    # postcard: the salt, three varints, then the length-prefixed sealed root.
    show("password slot", SALT + b"".join(map(varint, params)) + varint(len(sealed)) + sealed)

    recovery_kem = x25519_public(hkdf32(RECOVERY_SECRET, "voult/1/recovery-kem"))
    show("recovery slot", hpke_seal(recovery_kem, bytes([9]) * 32, b"voult/1/recovery-slot", device_id, root))
    show("device pubs", b"".join(device))
    show("device keys", xchacha_seal(derive(root, "device-keys"), NONCE, vault_id, SIGN + KEM + NET))
    show("secret/token", xchacha_seal(derive(root, "local-secret"), NONCE, b"token", b"s3cret"))


def main():
    check_published_vectors()

    show("derive(EPOCH_KEY, label)", derive(EPOCH_KEY, "label"))

    nfkd = unicodedata.normalize("NFKD", PASSWORD).encode()
    for name, memory, passes, lanes in (("MIN", 64 * 1024, 3, 1), ("DEFAULT", 256 * 1024, 3, 4)):
        raw = Argon2id(salt=SALT, length=32, iterations=passes, lanes=lanes, memory_cost=memory).derive(nfkd)
        show(f"password key ({name})", derive(raw, "password-slot"))

    device = (ed25519_public(SIGN), x25519_public(KEM), ed25519_public(NET))
    device_id = sha256(b"voult/1/device", *device)
    show("device sign pub", device[0])
    show("device kem pub", device[1])
    show("device net pub", device[2])
    show("device id", device_id)

    recovery_sign = hkdf32(RECOVERY_SECRET, "voult/1/recovery-sign")
    recovery_kem = hkdf32(RECOVERY_SECRET, "voult/1/recovery-kem")
    recovery = (ed25519_public(recovery_sign), x25519_public(recovery_kem))
    show("recovery sign pub", recovery[0])
    show("recovery kem pub", recovery[1])
    show("recovery id", sha256(b"voult/1/recovery-id", *recovery))

    epoch_id = sha256(b"voult/1/epoch", EPOCH_KEY)
    show("epoch id", epoch_id)
    show("data key", derive(EPOCH_KEY, "data"))
    show("device tag", sha256(b"voult/1/device-tag", device_id)[:8])

    # vault, old, new, author, then SHA-256 of the two parent hashes.
    cosign = b"".join(bytes([n]) * 32 for n in (6, 7, 8, 9))
    cosign += sha256(bytes([10]) * 32, bytes([11]) * 32)
    show("cosign message", cosign)
    show(
        "cosign signature",
        Ed25519PrivateKey.from_private_bytes(recovery_sign).sign(b"voult/1/cosign" + cosign),
    )
    show("seal(EPOCH_KEY, NONCE, 'aad', 'plain')", xchacha_seal(EPOCH_KEY, NONCE, b"aad", b"plain"))
    show(
        "sealed epoch key",
        hpke_seal(device[1], bytes([9]) * 32, b"voult/1/epoch-seal", epoch_id + device_id, EPOCH_KEY),
    )

    def data_body(header):
        plain = b"hello"
        padded = (struct.pack("<I", len(plain)) + plain).ljust(256, b"\x00")
        return xchacha_seal(derive(EPOCH_KEY, "data"), NONCE, header, padded)

    data = frame(
        bytes([6]) * 32, 1, device_id, [bytes([7]) * 32], 1, epoch_id, 1_700_000_000_000, data_body
    )
    show("data frame", data)
    show("data frame hash", sha256(data))

    member = frame(bytes(32), 0, device_id, [], 0, None, 0, lambda _: b"abc")
    show("genesis frame", member)
    show("genesis frame hash", sha256(member))

    join_vectors(device)
    show("sync vault tag", sha256(b"voult/1/tag", bytes([6]) * 32)[:8])
    show("sync device tag", sha256(b"voult/1/tag", bytes([6]) * 32, device_id)[:8])
    for n in (0, 258):
        show(f"copy id({n})", sha256(b"voult/1/copy", bytes([9]) * 16, struct.pack("<Q", n))[:16])
    export = export_file()
    show("export sha256", sha256(export))
    if "--write" in sys.argv[1:]:
        (pathlib.Path(__file__).parent.parent / "testdata" / "export-v1.voult").write_bytes(export)
    store_vectors(device, device_id)


if __name__ == "__main__":
    main()
