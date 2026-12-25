#!/usr/bin/env python3
"""Known-answer vectors for the join number check, computed without the Rust code.

Run `python3 tests/vectors.py` and compare with the constants in
src/join/tests.rs. The formats are those of DESIGN.md section 4; the message
bytes are postcard written out by hand.
"""

import hashlib
import struct


def sha256(*parts):
    return hashlib.sha256(b"".join(parts)).digest()


def varint(n):
    out = bytearray()
    while n >= 0x80:
        out.append(n & 0x7F | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)


session = bytes([0x11]) * 16
n_pubs = bytes([1]) * 32 + bytes([2]) * 32 + bytes([3]) * 32
e_pubs = bytes([4]) * 32 + bytes([5]) * 32 + bytes([6]) * 32
vault_id = bytes([7]) * 32
r_e = bytes([8]) * 32
r_n = bytes([9]) * 32
# Longer than 127 bytes would need a two byte length; this one has multi-byte letters.
name = "Zoë's laptop".encode()

commitment = sha256(
    b"voult/1/join-commit", session, n_pubs, struct.pack("<I", len(name)), name, r_n
)

# Variant index, then the fields in order.
hello = varint(0) + bytes([1]) + session + commitment
reply = varint(1) + session + vault_id + e_pubs + r_e
reveal = varint(2) + session + n_pubs + varint(len(name)) + name + r_n


def number(transcript):
    first = sha256(b"voult/1/join-number", transcript)[:8]
    return "%06d" % (int.from_bytes(first, "big") % 1_000_000)


print("commitment", commitment.hex())
print("number", number(hello + reply + reveal))

# A second transcript whose number starts with zeros: only r_e changes.
for i in range(10_000):
    other = reply[:-32] + struct.pack("<I", i) + bytes(28)
    n = number(hello + other + reveal)
    if n.startswith("00"):
        print("leading_zeros r_e_counter", i, "number", n)
        break
