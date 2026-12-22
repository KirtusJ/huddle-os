"""Collect the Emperor programs that ship with Huddle, after both of Emperor's
receivers accept each one.

gather.py EMPEROR_CHECKOUT EMPEROR_FOLD SPLENDIDA_FOLD SEARCHED OUTPUT
"""
from pathlib import Path
from subprocess import run
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import handmade  # noqa: E402
import policies  # noqa: E402

FOLD = "languages/x86-64/fold"
NAMES = {"members": "json", "mbox": "mail"}
APPS = {"members": "members/members", "utf8": "utf8/scalars", "mbox": "mbox/starts", "frames": "frames/spans", "blocks": "blocks/blocks"}
# Shorter names for typing. The first program for a policy is its usual one.
TASKS = {"words": "words", "numbers": "numbers", "csv": "csv-records", "hex": "hex-prefix", "slip": "slip-packets",
         "comments": "line-comments", "strings": "c-strings", "percent": "percent-codes", "ansi": "ansi-sequences",
         "blank": "blank-lines", "base64": "base64-groups", "nulls": "null-words"}


def main(emperor, typed, agrees, searched, out):
    base = emperor / FOLD
    items = []  # name, policy file, image, map
    for n in policies.POLICIES:
        if n != "keys":
            items.append((n, searched / f"{n}.ft01", searched / n / "sysv.bin", searched / n / "sysv.sf01"))
    for n, d in TASKS.items():
        p = base / "synthesis/programs" / d
        items.append((n, p / "policy.ft01", p / "sysv.bin", p / "sysv.sf01"))
    for n, d in APPS.items():
        folder, policy = base / "applications" / d.split("/")[0], base / "applications" / (d + ".ft01")
        made = base / "synthesis/programs" / n
        if made.is_dir():
            items.append((NAMES.get(n, n), policy, made / "sysv.bin", made / "sysv.sf01"))
        if n in ("members", "frames", "mbox", "utf8"):
            items.append((n if n == "utf8" else NAMES.get(n, n) + ".old", policy, folder / "sysv.bin", folder / "sysv.sf01"))
    (out / "keys").mkdir(parents=True, exist_ok=True)
    (out / "keys/policy.ft01").write_bytes(policies.table(*policies.POLICIES["keys"]))
    (out / "keys/image.er01").write_bytes(handmade.image(handmade.KEYS))
    (out / "keys/map.sf01").write_bytes(b"SF01\x01\x07" + bytes(range(8)))
    for name, policy, image, proof in items:
        d = out / name
        d.mkdir(exist_ok=True)
        for to, source in (("policy.ft01", policy), ("image.er01", image), ("map.sf01", proof)):
            (d / to).write_bytes(source.read_bytes())
    count = 0
    for d in sorted(p for p in out.iterdir() if p.is_dir()):
        code = (d / "image.er01").read_bytes()
        a = run([typed, "check", "er01", "sysv"], input=code, capture_output=True)
        b = run([agrees, "check", "er01", "sysv", d / "policy.ft01", d / "image.er01"], input=(d / "map.sf01").read_bytes(), capture_output=True)
        if a.returncode or a.stdout != code or b.returncode:
            raise ValueError((d.name, a.returncode, a.stderr, b.returncode, b.stderr))
        count += 1
    print(count, "programs accepted by Emperor and Splendida")


if __name__ == "__main__":
    main(*map(Path, sys.argv[1:]))
