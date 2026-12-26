"""Every M2 feature used once, with recognisable secrets. Shared by `memory.py`
(in a VM) and `disk.py` (on the host).

The `world` that runs it provides `ask(role, do, **body)`, `refused(role, code,
do, **body)`, `file(name, bytes) -> path`, `path(name)`, and
`checkpoint(label, hold=None)`, where `hold` is a request to leave half sent while
the checkpoint looks.
"""

import hashlib
import hmac
import re
import secrets

from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

# Long enough that each half is still at least 8 bytes, and unlike anything else.
MASTER_1 = "Mstr1-qZ7vKp93LmXw-Glasswing"
MASTER_2 = "Mstr2-hT4nRd58BcYj-Kestrel"
WRONG = "Wrng0-pV6sJf21NaQe-Pangolin"
BROWSER_SECRET = "browsersecret-" + "d3Fk9QzL7wXp2mRt-" * 2
CODE = re.compile(rb"[0-9A-HJKMNP-TV-Z]{4}(?:-[0-9A-HJKMNP-TV-Z]{4}){7}")
ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def recovery_secret(code):
    bits = 0
    for c in code.replace("-", ""):
        bits = bits * 32 + ALPHABET.index(c)
    return bits.to_bytes(20, "big")


def hkdf32(ikm, info):
    prk = hmac.new(bytes(32), ikm, hashlib.sha256).digest()
    return hmac.new(prk, info.encode() + b"\x01", hashlib.sha256).digest()


def ed25519_expanded(seed):
    """What signing derives from a seed, and as good as the seed to sign with."""
    wide = bytearray(hashlib.sha512(seed).digest())
    wide[0] &= 248
    wide[31] = wide[31] & 127 | 64
    return bytes(wide[:32]), bytes(wide[32:])


ED25519_ORDER = 2**252 + 27742317777372353535851937790883648493
SHA256_K = [int(x, 16) for x in """
428a2f98 71374491 b5c0fbcf e9b5dba5 3956c25b 59f111f1 923f82a4 ab1c5ed5 d807aa98 12835b01
243185be 550c7dc3 72be5d74 80deb1fe 9bdc06a7 c19bf174 e49b69c1 efbe4786 0fc19dc6 240ca1cc
2de92c6f 4a7484aa 5cb0a9dc 76f988da 983e5152 a831c66d b00327c8 bf597fc7 c6e00bf3 d5a79147
06ca6351 14292967 27b70a85 2e1b2138 4d2c6dfc 53380d13 650a7354 766a0abb 81c2c92e 92722c85
a2bfe8a1 a81a664b c24b8b70 c76c51a3 d192e819 d6990624 f40e3585 106aa070 19a4c116 1e376c08
2748774c 34b0bcb5 391c0cb3 4ed8aa4a 5b9cca4f 682e6ff3 748f82ee 78a5636f 84c87814 8cc70208
90befffa a4506ceb bef9a3f7 c67178f2""".split()]
SHA256_IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
             0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]


def sha256_state(block):
    """The chaining value after one block, as it lies in memory: what an HMAC
    object holds instead of its key, and as good as the key."""
    ror = lambda x, n: (x >> n | x << (32 - n)) & 0xffffffff
    w = [int.from_bytes(block[i:i + 4], "big") for i in range(0, 64, 4)]
    for i in range(16, 64):
        a, b = w[i - 15], w[i - 2]
        w.append((w[i - 16] + (ror(a, 7) ^ ror(a, 18) ^ a >> 3) + w[i - 7]
                  + (ror(b, 17) ^ ror(b, 19) ^ b >> 10)) & 0xffffffff)
    a, b, c, d, e, f, g, h = SHA256_IV
    for k, word in zip(SHA256_K, w):
        one = h + (ror(e, 6) ^ ror(e, 11) ^ ror(e, 25)) + (e & f ^ ~e & g) + k + word
        two = (ror(a, 2) ^ ror(a, 13) ^ ror(a, 22)) + (a & b ^ a & c ^ b & c)
        a, b, c, d, e, f, g, h = ((one + two) & 0xffffffff, a, b, c,
                                  (d + one) & 0xffffffff, e, f, g)
    return b"".join(((x + y) & 0xffffffff).to_bytes(4, "little")
                    for x, y in zip(SHA256_IV, (a, b, c, d, e, f, g, h)))


def swapped(data, word):
    return b"".join(data[i:i + word][::-1] for i in range(0, len(data), word))


def derived_forms(name, value):
    """The other shapes a binary secret takes while it is used."""
    forms = {}
    # HKDF input: its PRK, and the HMAC states made from it, give every key
    # derived from the secret.
    if name.startswith(("local-root", "epoch-key", "argon2id")) or " raw" in name:
        prk = hmac.new(bytes(32), value, hashlib.sha256).digest()
        forms["prk"] = prk
        for pad, byte in (("ipad", 0x36), ("opad", 0x5c)):
            block = bytes(x ^ byte for x in prk.ljust(64, b"\0"))
            forms[f"prk {pad}"] = block[:32]
            forms[f"prk {pad} state"] = sha256_state(block)
    if len(value) == 32:
        # A hash state holds its output as native words.
        forms["sha words"] = swapped(value, 4)
        clamped = bytearray(value)
        clamped[0] &= 248
        clamped[31] = clamped[31] & 127 | 64
        if "kem" in name and bytes(clamped) != value:
            forms["clamped"] = bytes(clamped)
        if "sign" in name and "expanded" not in name:
            scalar = int.from_bytes(ed25519_expanded(value)[0], "little") % ED25519_ORDER
            forms["reduced scalar"] = scalar.to_bytes(32, "little")
            forms["sha512 words"] = swapped(hashlib.sha512(value).digest(), 8)
    return forms


class Secrets(dict):
    """name -> str or bytes that must not survive."""

    def new(self, name, prefix):
        self[name] = f"{prefix}-{secrets.token_hex(12)}-{name.replace(' ', '')}"
        return self[name]

    def recovery(self, name, file):
        code = CODE.search(bytes(file)).group().decode()
        raw = recovery_secret(code)
        self[f"{name} raw"] = raw
        self[f"{name} code"] = code
        self[f"{name} code without dashes"] = code.replace("-", "")
        for use in ("sign", "kem"):
            self[f"{name} {use} key"] = hkdf32(raw, f"voult/1/recovery-{use}")
        for part, value in zip("sn", ed25519_expanded(self[f"{name} sign key"])):
            self[f"{name} sign expanded {part}"] = value


def patterns(values):
    """(name, form, bytes) for every way each secret might be written: UTF-8 and
    UTF-16, whole and both halves; for keys also what using them makes of them
    (`derived_forms`) and every 8 byte word, which finds a partial copy. No
    pattern is shorter than 8 bytes."""
    for name, value in values:
        if isinstance(value, str):
            forms = {"utf8": value.encode(), "utf16le": value.encode("utf-16-le"),
                     "utf16be": value.encode("utf-16-be")}
            if name.endswith(" code"):  # how a file travels in a message
                forms["decimal"] = ",".join(str(b) for b in value.encode()).encode()
        else:
            forms = {"raw": value, **derived_forms(name, value)}
        for form, data in forms.items():
            half = len(data) // 2
            for part, piece in (("whole", data), ("first", data[:half]), ("second", data[half:])):
                assert len(piece) >= 8, (name, form)
                yield name, f"{form} {part}", piece
            if not isinstance(value, str):
                for at in range(0, len(data) - 7, 8):
                    yield name, f"{form} word at {at}", data[at:at + 8]


def stored_keys(tool_output, password):
    """The raw keys from `m2_tool keys`, and what derives from them."""
    values = {name: bytes.fromhex(value) for name, value in
              (line.split() for line in tool_output.split("\n") if line)}
    salt = values.pop("password-salt")
    values["argon2id output"] = Argon2id(
        salt=salt, length=32, iterations=3, lanes=4, memory_cost=256 * 1024
    ).derive(password.encode())
    for part, value in zip("sn", ed25519_expanded(values["device-sign"])):
        values[f"device-sign expanded {part}"] = value
    return values


def add_keys(known, fresh):
    """Keeps every distinct key; a changed one gets " (later)"."""
    for name, value in fresh.items():
        if value not in known.values():
            while name in known:
                name += " (later)"
            known[name] = value


def text(value):
    return {"text": value}


def run(world, found):
    """Fills `found` (a `Secrets`) while using the daemon, then leaves it unlocked.
    Returns the recovery file that is current at the end."""
    ask, refused = world.ask, world.refused
    found["master password 1"], found["master password 2"] = MASTER_1, MASTER_2
    found["wrong password"], found["browser secret"] = WRONG, BROWSER_SECRET

    ask("app", "subscribe")  # an app that shows prompts itself

    # -- create
    made = ask("app", "prepare_vault", name=found.new("vault name", "Vlt"),
               device_name=found.new("device name", "Dev"), password=MASTER_1)
    first_file = made["file"]
    found.recovery("recovery 1", first_file)
    world.checkpoint("setup pending")
    ask("app", "commit_setup")
    world.checkpoint("created", keys=MASTER_1)

    # -- items
    folder = ask("app", "save_folder", folder=None, name=found.new("folder name", "Fld"))
    login = ask("app", "save", item=None, fields={
        "title": text(found.new("title", "Ttl")),
        "username": text(found.new("username", "Usr")),
        "password": text(found.new("item password", "Pwd")),
        "notes": text(found.new("notes", "Nts")),
        "urls": {"urls": ["https://bank.example.com"]},
        "folder": {"folder": folder},
    })
    note = ask("app", "save", item=None, fields={
        "type": text("note"), "title": text(found.new("note title", "Ttl2")),
        "notes": text(found.new("note body", "Nts2")),
    })
    doomed = ask("app", "save", item=None, fields={
        "title": text(found.new("deleted title", "Ttl3")),
        "username": text(found.new("deleted username", "Usr3")),
        "password": text(found.new("deleted password", "Pwd3")),
    })
    ask("app", "list")
    ask("app", "item", item=login)
    for field in ("password", "notes"):
        ask("app", "reveal", item=login, field=field, version=0)
    found["generated password"] = ask("app", "generate", options={"length": 40})
    ask("app", "strength", password=found["item password"], context=[found["username"]])
    ask("app", "copied", text=found["item password"])
    ask("app", "save", item=login,
        fields={"password": text(found.new("edited password", "Pwd4"))})
    ask("app", "reveal", item=login, field="password", version=1)
    ask("app", "use_version", item=login, field="password", version=1)
    ask("app", "use_version", item=login, field="password", version=1)
    ask("app", "trash", items=[doomed])
    ask("app", "restore", items=[doomed])
    ask("app", "trash", items=[doomed])
    ask("app", "purge", items=[doomed])
    ask("app", "move_items", items=[note], folder=folder)
    ask("app", "rename_vault", name=found.new("new vault name", "Vlt2"))

    # -- the browser: approval, search, fill, reveal, save, update
    refused("browser", "needs_approval", "connect", secret=BROWSER_SECRET,
            browser=getattr(world, "browser_name", "Chrome"))
    prompt = ask("app", "status")["browser"]
    ask("app", "answer_browser", browser=prompt["browser"], allow=True)
    site = "https://bank.example.com"
    ask("browser", "logins_for", origin=site)
    ask("browser", "fill", item=login, origin=site)
    ask("browser", "search", text=found["title"], page=0)
    ask("browser", "reveal", item=login, field="password")
    ask("browser", "copied", text=found["edited password"])
    shop = "https://shop.example.com"
    user, password = found.new("browser username", "Usr5"), found.new("browser password", "Pwd5")
    ask("browser", "check_login", origin=shop, username=user, password=password)
    saved = ask("browser", "save", origin=shop, username=user, password=password,
                title=found.new("browser title", "Ttl5"), folder=None, favicon=None)
    ask("browser", "update", item=saved, origin=shop,
        password=found.new("updated password", "Pwd6"))
    ask("browser", "folders")

    # -- import and export
    row = [found.new(f"imported {n}", p) for n, p in
           (("title", "Ttl7"), ("username", "Usr7"), ("password", "Pwd7"), ("notes", "Nts7"))]
    path = world.file("import.csv", ("name,url,username,password,note\n"
                      f"{row[0]},https://imp.example.com,{row[1]},{row[2]},{row[3]}\n").encode())
    ask("app", "preview_import", path=path)
    ask("app", "commit_import", include_duplicates=False)
    ask("app", "export", path=world.path("out.voult"), kind="voult", password=MASTER_1, overwrite=False)
    ask("app", "export", path=world.path("out.csv"), kind="csv", password=MASTER_1, overwrite=False)

    # -- wrong passwords
    refused("app", "wrong_password", "export", path=world.path("no.csv"), kind="csv",
            password=WRONG, overwrite=False)
    refused("app", "wrong_password", "change_password", current=WRONG, new=MASTER_2)
    ask("app", "lock")
    refused("app", "wrong_password", "unlock", password=WRONG)
    world.checkpoint("unlock request half sent", hold=("unlock", {"password": MASTER_1}))

    # -- password change: finishing the held request makes it
    world.checkpoint("password change half sent",
                     hold=("change_password", {"current": MASTER_1, "new": MASTER_2}))
    refused("app", "wrong_password", "change_password", current=MASTER_1, new=MASTER_2)

    # -- a new recovery file
    world.checkpoint("old recovery file half sent",
                     hold=("prepare_recovery_file", {"old": first_file}))
    second = ask("app", "prepare_recovery_file", old=first_file)  # replaces that one
    found.recovery("recovery 2", second["file"])
    world.checkpoint("new recovery file pending")
    ask("app", "commit_recovery_file")
    ask("app", "lock")
    ask("app", "reset_password", file=second["file"], new=MASTER_2)
    ask("app", "list")
    ask("app", "item", item=login)
    ask("app", "reveal", item=login, field="password", version=0)
    ask("browser", "fill", item=login, origin=site)
    world.checkpoint("unlocked after all use", keys=MASTER_2)
    return second["file"]
