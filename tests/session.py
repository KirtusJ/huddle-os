"""Use Huddle as a person would, in QEMU, and check what it says and shows.

Every expected number comes from the policy tables or from an ordinary Python
expression, never from Huddle.   session.py [SEED]
"""
from pathlib import Path
import random
import re
import shutil
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "pen")]
import art  # noqa: E402
from gdb import Gdb  # noqa: E402
from machine import Machine  # noqa: E402

IMAGE = ROOT / "out/huddle.img"
EGG = 2040 * 512
FACE = art.face()


def need(ok, *what):
    if not ok:
        raise SystemExit(f"FAILED: {what}")


def table(name):
    raw, rows = (ROOT / "programs" / name / "policy.ft01").read_bytes(), []
    at = 5
    for _ in range(raw[4] + 1):
        row = []
        while len(row) < 256:
            last, to, event = raw[at:at + 3]
            row += [(to, event)] * (last + 1 - len(row))
            at += 3
        rows.append(row)
    return rows


TABLES = {p.name: table(p.name) for p in (ROOT / "programs").iterdir()}


def run(name, data, q=0):
    n, t = 0, TABLES[name]
    for b in data:
        q, e = t[q][b]
        n += e
    return n, q


def picture(m):
    path = m.dir / "screen.ppm"
    m.look(path)
    raw = path.read_bytes()
    need(raw[:15] == b"P6\n1024 768\n255", raw[:20])
    return raw[-1024 * 768 * 3:]


def colour(raw, x, y):
    i = (y * 1024 + x) * 3
    return int.from_bytes(raw[i:i + 3], "big")


def text_at(raw, row, text):
    """Is this line of the console on the screen, dot for dot?"""
    for col, ch in enumerate(text):
        for y in range(16):
            bits = FACE[ord(ch) * 16 + y]
            for x in range(8):
                lit = colour(raw, 16 + col * 8 + x, 48 + row * 16 + y) != art.COLOURS[0]
                if lit != bool(bits >> 7 - x & 1):
                    return False
    return True


def pages(m):
    """No page is writable and executable, and the pages match the policy."""
    want = {}
    policy = (ROOT / "out/huddle.policy").read_text()
    kinds = {"text": "x", "image": "r", "programs": "x", "nest": "w", "memory": "w", "scene": "w", "screen": "w", "stack": "w"}
    for w in map(str.split, policy.splitlines()):
        name = w[1] if w[:1] == ["region"] else w[0] if w[:1] in (["text"], ["stack"]) else None
        if name in kinds:
            at, n = (int(x, 0) for x in (w[2:4] if w[0] == "region" else w[1:3]))
            for a in range(at & -4096, at + n, 4096):
                want[a] = kinds[name]
    got = {}
    for line in m.tell("info tlb").splitlines():
        if f := re.match(r"([0-9a-f]{16}): ([0-9a-f]{16}) (\S+)", line):
            flags = f[3]
            need("X" in flags or "W" not in flags, "writable and executable", line)
            for a in range(512 if "P" in flags else 1):  # A large page is 512 small ones.
                got[int(f[1], 16) + a * 4096] = "w" if "W" in flags else "r" if "X" in flags else "x"
    wrong = {hex(a): (k, got.get(a)) for a, k in want.items() if got.get(a) != k}
    need(not wrong, "pages differ from the policy", dict(list(wrong.items())[:5]))
    more = sorted(set(got) - set(want))
    # What the policy does not name: the boot code, the ledger, and memory past
    # the scene. The page under the stack must have nothing.
    need(0x3F7000 not in got, "the guard page is there")
    rest = [a for a in more if not (0x7000 <= a < 0x9000 or a == 0x3F6000 or 0x600000 <= a < 0x800000)]
    need(not rest, "pages nobody asked for", list(map(hex, rest[:5])))
    return len(got)


def main(seed):
    draw = random.Random(seed)
    files = {}
    for f in (ROOT / "shelf").iterdir():
        files[f.name] = f.read_bytes()
    print("start")
    m = Machine(IMAGE, "-gdb", "tcp:127.0.0.1:4471")
    m.wait("reason.")
    m.wait("\x7f ")
    names = sorted(TABLES)
    need(f"Hatched: {len(names)}." in m.text(), "hatched")
    need("This is winter 1." in m.text(), "winter")
    print(f"  {len(names)} programs hatched, {pages(m)} pages as the policy says, none both writable and executable")

    every = "".join(map(chr, range(32, 127)))
    for part in (every[1:50], every[50:]):
        at = len(m.text())
        m.type(part)
        m.wait(part, at)
        need(m.text()[at:] == part, "keyboard", m.text()[at:], part)
        m.type("\n")
        m.wait("\x7f ", at + 50)
    print("  every printable key arrives")

    pairs = [("letters.mbox", "mail"), ("letters.mbox", "mail.old"), ("catalog.json", "json"), ("catalog.json", "json.old"), ("birds.csv", "csv"),
             ("tick.c", "blocks"), ("tick.c", "strings"), ("tick.c", "comments"), ("tick.c", "hex"), ("words.txt", "utf8"), ("request.txt", "percent"),
             ("request.txt", "base64"), ("radio.raw", "frames"), ("radio.raw", "frames.old"), ("colour.ansi", "ansi"), ("winter.txt", "words"), ("winter.txt", "lines")]
    pairs += [(draw.choice(sorted(files)), draw.choice(names)) for _ in range(23)]
    for f, p in pairs:
        n, q = run(p, files[f])
        said = m.ask(f"count {f} {p}")
        need(f"  {n} events of {p} in {len(files[f])} bytes. State {q} at the end." in said, f, p, n, q, said)
    n = run("frames", files["radio.raw"])[0]
    # A frame that ends in the middle of an escape was given up.
    whole = [s for s in files["radio.raw"].split(b"~")[1:-1] if re.fullmatch(rb"(?:[^\x7d]|\x7d.)*", s, re.S)]
    decoded = [re.sub(rb"\x7d(.)", lambda x: bytes([x[1][0] ^ 32]), s, flags=re.S) for s in whole]
    need(n == sum(len(s) >= 4 for s in decoded), "frames", n, decoded)
    need(run("utf8", files["words.txt"])[0] == len(files["words.txt"].decode()), "utf8")
    need(run("words", files["winter.txt"])[0] == len(files["winter.txt"].split()), "words")
    print(f"  {len(pairs)} counts are right")

    said = m.ask("scan verse.txt")
    need([int(l.split()[-1]) for l in said.splitlines() if l.strip()] == [5, 7, 5] * 3, said)
    m.ask("clear")
    m.ask("cat verse.txt")
    time.sleep(.3)
    raw = picture(m)
    for row, line in enumerate(["\x7f cat verse.txt", *files["verse.txt"].decode().splitlines()]):
        need(text_at(raw, row, line), "the screen differs at row", row, line)
    print("  the screen shows what the serial line says, dot for dot")

    # A job changes its code six times on the way. The count must not notice.
    m.ask("pace 1")
    laps = 700
    m.ask(f"send catalog.json json.old {laps}")
    m.ask(f"send radio.raw frames {laps}")
    for a, b in [("json", "frames.old"), ("json.old", "frames")] * 3:
        need("New feathers" in m.ask(f"moult 1 {a}"), "moult")
        need("New feathers" in m.ask(f"moult 2 {b}"), "moult")
    need("different policy" in m.ask("moult 1 csv"), "a job took another policy")
    m.ask("pace 200")
    for _ in range(100):
        said = m.ask("jobs")
        if said.count("done") == 2:
            break
    want = [run("json", files["catalog.json"] * laps), run("frames", files["radio.raw"] * laps)]
    got = [l.split() for l in said.splitlines() if "done" in l]
    need([int(g[3]) for g in got] == [w[0] for w in want], got, want)
    need(all("moulted" in g for g in got), got)
    print(f"  two jobs of {laps} laps kept their counts, {want[0][0]} and {want[1][0]}, through six new programs each")

    for rule in (30, 90, 110, 150):
        at = len(m.text())
        m.type(f"snow rule{rule}\n")
        for _ in range(60):
            time.sleep(.3)
            raw = picture(m)
            if any(colour(raw, x, 48 + 350 * 2) != art.COLOURS[0] for x in range(16, 656)):
                break
        time.sleep(.3)
        raw = picture(m)
        cells = [0] * 322
        cells[161] = 1
        for y in range(352):
            seen = [int(colour(raw, 16 + 2 * x, 48 + 2 * y) != art.COLOURS[0]) for x in range(320)]
            need(seen == cells[1:321], f"rule {rule}, row {y}")
            cells = [0] + [rule >> (cells[x - 1] << 2 | cells[x] << 1 | cells[x + 1]) & 1 for x in range(1, 321)] + [0]
        m.type(" ")
        m.wait("\x7f ", at + 5)
    print("  four automata, 450560 cells, all right")

    # Write a program by hand, wrong at first.
    m.type("lay csv\n")
    body = "4589c34180f80a410f94c04180fb22410f94c34531da4539d0410f97c04401c0"
    m.type(body[:-6] + "4401c3")  # Emits with a register that is no rule.
    at = len(m.text())
    m.type("\n")
    time.sleep(.2)
    need("hatched" not in m.text()[at:], "it hatched a refused program")
    m.type("\b\b\b4401c0")
    at = len(m.text())
    m.type("\n")
    m.wait("\x7f ", at)
    need("Its name is csv.a." in m.text()[at:], m.text()[at:])
    need("  5 events of csv.a" in m.ask("count birds.csv csv.a"), "csv.a")
    m.type("lay csv\n")
    m.type(body.replace("22", "27"))
    at = len(m.text())
    m.type("\n")
    m.wait("\x7f ", at)
    need("does not follow the policy" in m.text()[at:], m.text()[at:])
    print("  a program typed in hexadecimal is refused, then corrected, then runs")

    g = Gdb(4471)
    g.ask("?")
    g.jump(0x200000)
    g.go()
    m.wait("The ice cracked.")
    m.wait("address 0000000000200000")
    m.stop()
    print("  data does not run as code. The fault screen says where")

    # ---- The egg, over several winters ----------------------------------
    folder = Path(tempfile.mkdtemp())
    disk = folder / "disk.img"
    shutil.copy(IMAGE, disk)

    def winter(*lines):
        m = Machine(disk, snapshot=False)
        m.wait("reason.")
        m.wait("\x7f ")
        said = [m.text(), *(m.ask(l) for l in lines)]
        time.sleep(.2)
        m.stop()
        return said

    m = Machine(disk, snapshot=False)
    m.wait("reason.")
    m.type("lay csv\n" + body)
    at = len(m.text())
    m.type("\n")
    m.wait("\x7f ", at)
    m.ask("keep the wind reads it all")
    m.ask("brood csv.a")
    time.sleep(.2)
    m.stop()
    said = winter("count birds.csv csv.a", "keep twice")
    need("winter 2" in said[0] and "the wind reads it all" in said[0] and "Its name is csv.a." in said[0], said)
    need("  5 events" in said[1], said)
    d = bytearray(disk.read_bytes())
    clean = IMAGE.read_bytes()
    need(d[:EGG] == clean[:EGG] and d[EGG + 512:] == clean[EGG + 512:], "it wrote outside the egg")
    need(d[EGG:EGG + 16] == b"ONE EGG " + (2).to_bytes(4, "little") + (27).to_bytes(4, "little"), bytes(d[EGG:EGG + 16]))
    # A program on a disk is worth what the checks say, whoever changed it.
    for where, value, words in ((278, 0x0B, "does not follow the policy"), (272, 0x48, "Refused. This is no rule that I know.")):
        d[EGG + where] = value
        disk.write_bytes(d)
        need(words in winter()[0], words)
        d = bytearray(disk.read_bytes())
    d[EGG + 256] = 255
    d[EGG + 12:EGG + 16] = b"\xff" * 4
    disk.write_bytes(d)
    need("The egg holds 0 of" in winter("egg")[1], "wild sizes")
    # Without the mark, nothing may be written.
    d = bytearray(disk.read_bytes())
    d[EGG] ^= 1
    disk.write_bytes(d)
    said = winter("keep this", "egg", "egg fresh", "brood csv")
    need("I found no egg" in said[0] and all("no egg on this disk" in s for s in said[1:]), said)
    need(disk.read_bytes() == d, "it wrote to a disk without an egg")
    # Started from a USB stick, beside somebody else's disk.
    theirs = folder / "theirs.img"
    theirs.write_bytes(random.Random(3).randbytes(1 << 20))
    m = Machine(None, "-drive", f"format=raw,file={theirs},if=ide", "-usb", "-device", "usb-ehci", "-drive", f"if=none,id=stick,format=raw,file={IMAGE},snapshot=on", "-device", "usb-storage,drive=stick,bootindex=0")
    m.wait("I found no egg")
    m.wait("\x7f ")
    need("no egg on this disk" in m.ask("keep this"), "keep")
    time.sleep(.2)
    m.stop()
    need(theirs.read_bytes() == random.Random(3).randbytes(1 << 20), "it wrote to another disk")
    shutil.rmtree(folder)
    print("  the egg lasts, its program is judged at every start, and nothing else is written, on this disk or another")
    print("all well")


if __name__ == "__main__":
    main(int((sys.argv + ["58"])[1]))
