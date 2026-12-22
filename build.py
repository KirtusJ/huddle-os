"""Build Huddle: tables, two passes of the pen, the policy, and the disk.

build.py [OUTPUT]   needs the receiver built in receiver/target
"""
from pathlib import Path
import math
import random
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
for part in ("pen", "boot", "tools"):
    sys.path.insert(0, str(ROOT / part))
import art  # noqa: E402
import pen  # noqa: E402
import set as boot  # noqa: E402

TEXT = 0x10000
PAGE = 4096
CELLS, LEDGER, GUARD_PAGE = 0x200000, 0x3F6000, 0x3F7000
STACK, STACK_END = 0x3F8000, 0x400000
SCENE, SCENE_END = 0x400000, 0x600000
NEST, NEST_IN, NEST_SIZE = 0x110000, 0x120000, 0x4000
SCREEN, SCREEN_SIZE = 0x40000000, 0x800000
DISK, EGG_SECTOR = 1 << 20, 2040
RIGHT, WIDE, HIGH, SKYLINE = 672, 352, 240, 150

# The nine templates of ER01, as its receiver states them. `..` is a free byte.
SHAPES = [
    "49 89 f9 44 0f b6 d2 89 f2 31 c0 85 d2 0f 84",
    "45 0f b6 01",
    "49 ff c1 ff ca 0f 85",
    "49 c1 e2 20 4c 09 d0 c3",
    "41 bb 00 00 00 00",
    "41 80 f8 .. 48 b9 .. .. .. .. .. .. .. .. 4c 0f 43 d9",
    "44 89 c1 c1 e1 02 49 d3 eb 41 83 e3 0f",
    "44 89 c1 81 e9 .. 00 00 00 81 f9 .. .. 00 00 45 19 c0 41 81 e0 .. .. .. .. c1 e9 .. c1 e1 03 "
    "41 d3 e8 44 89 d1 83 e1 07 41 0f a3 c8 41 0f .. c0 45 0f b6 c0",
    "44 89 d1 c1 e1 02 41 ba .. .. .. .. 41 d3 ea 41 83 e2 0f",
]

COMMANDS = [
    ("help", "", "this list"),
    ("about", "", "why it is called Huddle"),
    ("ls", "", "the files on this disk"),
    ("cat", "file", "print a file"),
    ("programs", "", "the Emperor programs, and the policies they follow"),
    ("paint", "file program", "a file in the colours of a program's states"),
    ("count", "file program", "how many events a program finds"),
    ("send", "file program times", "start a job in the background"),
    ("jobs", "", "who is working"),
    ("moult", "job program", "new code for a working job"),
    ("pace", "turns", "how hard they work, 1 to 4096"),
    ("rules", "program", "read a program's machine code as rules"),
    ("lay", "policy", "write a program in machine code"),
    ("snow", "program", "let a program draw. Try rule30 or rule90"),
    ("scan", "file", "count the vowel groups of a verse"),
    ("sing", "", "a call, if the machine has a speaker"),
    ("keep", "words", "put a line in the egg, which stays"),
    ("brood", "program", "put a program in the egg. It hatches at each start"),
    ("egg", "", "what the egg holds. egg fresh empties it"),
    ("powers", "", "which part of the kernel may do what"),
    ("clear", "", "an empty page"),
]
FILE_NOTES = {
    "about.txt": "start here", "winter.txt": "where the names come from", "verse.txt": "three small ones, for scan",
    "laying.txt": "how to write a program here", "powers.txt": "written by the build from the policy", "catalog.json": "for json", "birds.csv": "for csv, with a line break inside a field",
    "letters.mbox": "for mail and blank", "tick.c": "for comments, strings, blocks and hex", "words.txt": "for utf8",
    "request.txt": "for percent and base64", "radio.raw": "for frames", "colour.ansi": "for ansi",
}
POLICY_NOTES = {
    "json": "members of objects at every depth", "mail": "lines that begin with From", "frames": "radio frames of four bytes or more",
    "blocks": "finished /* comments */", "utf8": "Unicode characters, damaged or not", "words": "words, as wc counts them", "numbers": "runs of digits",
    "csv": "records, not line breaks in quotes", "hex": "0x and 0X", "slip": "packets on a serial line", "comments": "comments that begin with //",
    "strings": "strings that end", "percent": "bytes written as %41", "ansi": "colour codes and their kin", "blank": "empty lines, and CRLF ones",
    "base64": "groups of four", "nulls": "the word null", "lines": "line ends", "vowels": "groups of vowels", "keys": "key presses. I use this one",
    "rule30": "Wolfram's rule 30, three cells to one", "rule90": "rule 90, exclusive or", "rule110": "rule 110", "rule150": "rule 150, parity",
}
REASONS = [
    "", "Too short, or too long. A body has 6 to 192 bytes.", "The head is not the fixed one.", "The loop does not close.",
    "A distance is wrong.", "The end is not the fixed one.", "This is no rule that I know.", "The last rule is not finished.",
    "This reads a value that nothing has set.", "Only a bit can be emitted.", "It emits twice.", "It never emits.",
]
FAULTS = {
    0: "A division had no answer.", 6: "An instruction does not exist.", 8: "A fault while reporting a fault.", 13: "Something was not permitted.",
    14: "An address has no page, or the wrong kind.",
}
FLOCK_X = [18, 52, 88, 124, 160, 196, 232, 34, 70, 106, 142, 178, 214, 250]
FLOCK_Y = [151] * 7 + [173] * 7
# Which place in the huddle a bird stands for. The rest only keep warm.
FLOCK_JOB = [255, 6, 255, 5, 255, 7, 255, 255, 0, 1, 2, 3, 4, 255]


def need(ok, what):
    if not ok:
        raise SystemExit(f"build: {what}")


class Tables:
    """Read-only data. Every offset is from IMAGE."""

    def __init__(self):
        self.out, self.names, self.guards, self.const = bytearray(), {}, [], {}

    def place(self, data, align=1):
        self.out += bytes(-len(self.out) % align)
        self.out += data
        return len(self.out) - len(data)

    def add(self, name, width, values, limit=None):
        values = list(values)
        at = self.place(b"".join(v.to_bytes(width, "little") for v in values), max(width, 16))
        self.names[name] = at
        if limit is not None:
            self.guards.append((name, at, width, len(values), limit))
        return at

    def words(self, name, items, limit):
        """Short names in rows of twelve bytes."""
        need(all(len(i) <= 12 for i in items), f"{name}: a name is too long")
        self.add(name, 1, b"".join(i.encode().ljust(12, b"\0") for i in items))

    def notes(self, name, items, limit):
        texts = [i.encode("latin-1") for i in items]
        ats = [self.place(t) for t in texts]
        self.add(name, 4, ats, limit)
        self.add(name + "_SIZE", 1, map(len, texts))


def keymaps():
    near, far = bytearray(256), bytearray(128)
    rows = [(0x02, "1234567890-=", "!@#$%^&*()_+"), (0x10, "qwertyuiop[]", "QWERTYUIOP{}"), (0x1E, "asdfghjkl;'`", 'ASDFGHJKL:"~'),
            (0x2B, "\\zxcvbnm,./", "|ZXCVBNM<>?"), (0x39, " ", " ")]
    for at, low, high in rows:
        near[at:at + len(low)] = low.encode()
        near[128 + at:128 + at + len(high)] = high.encode()
    for shift in (0, 128):
        for code, key in ((0x01, 27), (0x0E, 8), (0x0F, 9), (0x1C, 10)):
            near[shift + code] = key
        near[shift + 0x37] = ord("*")
        near[shift + 0x4A], near[shift + 0x4E] = ord("-"), ord("+")
        for code, key in zip(range(0x47, 0x54), "789\0" + "456\0" + "1230."):
            near[shift + code] = ord(key)
    for code, key in ((0x48, 128), (0x50, 129), (0x4B, 130), (0x4D, 131), (0x47, 132), (0x4F, 133), (0x1C, 10), (0x35, ord("/")), (0x53, 8)):
        far[code] = key
    return near, far


def mix(a, b, t):
    return sum(round((a >> s & 255) * (1 - t) + (b >> s & 255) * t) << s for s in (0, 8, 16))


def picture(t):
    draw = random.Random(58)
    ridge = []
    for x in range(WIDE):
        h = 17 + 9 * math.sin(x / 41 + 1) + 6 * math.sin(x / 17.3) + 3 * math.sin(x / 6.1 + 2)
        h += 26 * max(0, 1 - abs(x - 262) / 58) + 16 * max(0, 1 - abs(x - 70) / 44)
        ridge.append(max(3, round(h + draw.uniform(-.7, .7))))
    t.add("RIDGE", 1, ridge, 80)
    night = [mix(0x070D18, 0x1B3350, (y / SKYLINE) ** 1.6) for y in range(SKYLINE)]
    ground = [mix(0x6C8BA6, 0xC9D9E6, min(1, (y / 60) ** .8)) for y in range(HIGH - SKYLINE)]
    t.add("NIGHT", 4, night)
    t.add("GROUND", 4, ground)
    t.add("WAVE", 1, [round(127.5 + 127.5 * math.sin(2 * math.pi * i / 256)) for i in range(256)])

    def light(colour, high, reach):
        out = []
        for level in range(16):
            for d in range(128):  # The distance above the lower edge.
                k = min(1, d / 5) * math.exp(-d / reach) * (0.25 + level / 15 * 0.75)
                hue = mix(colour, high, min(1, d / 90))
                out.append(sum(int((hue >> s & 255) * k) << s for s in (0, 8, 16)))
        return out
    curtain, veil = light(0x2AA878, 0x1C6A7C, 34), light(0x1A4A44, 0x5A2C68, 22)
    for s in (0, 8, 16):
        top = sum(max(c >> s & 255 for c in table) for table in (night, curtain, veil))
        need(top < 256, f"light adds up to {top}")
    t.add("CURTAIN", 4, curtain)
    t.add("VEIL", 4, veil)
    stars = set()
    while len(stars) < 70:
        x, y = draw.randrange(WIDE), draw.randrange(4, 128)
        if y < SKYLINE - ridge[x] - 3:
            stars.add(y * WIDE + x)
    t.add("STAR_AT", 4, sorted(stars, key=lambda _: draw.random()), WIDE * HIGH - 1)
    t.const["STARS"] = len(stars)
    # A step of two dots, there and back, once in every 256 eighths.
    t.add("SHUFFLE", 1, [0] * 4 + [1, 2, 2, 3, 3, 4, 4, 4, 4, 4, 3, 3, 2, 2, 1, 1] + [0] * 108 + [0] * 4 + [1, 2, 2, 3, 3, 4, 4, 4, 4, 4, 3, 3, 2, 2, 1, 1] + [0] * 108, 4)
    t.add("FLOCK_X", 2, FLOCK_X, 300)
    t.add("FLOCK_Y", 1, FLOCK_Y, 180)
    t.add("FLOCK_JOB", 1, FLOCK_JOB)
    t.const["FLOCK"] = len(FLOCK_X)
    names, pixels = art.birds()
    need(names == ["facing", "turned", "bowed", "keeping"], names)
    # The far row is the turned bird with some of the ice in front of it.
    pixels += [c and mix(c, 0x9DB6CB, .3) for c in pixels[384:768]]
    t.add("BIRDS", 4, pixels)
    t.add("FROST", 4, [mix(0xFFFFFF, 0x24507A, y / 351) for y in range(352)])


def shapes(t):
    rows, fixed, sizes = [], [], []
    for shape in SHAPES + [""] * 7:
        places = shape.split()
        rows.append(bytes(0 if p == ".." else int(p, 16) for p in places).ljust(64, b"\0"))
        fixed.append(bytes(p != ".." for p in places).ljust(64, b"\0"))
        sizes.append(len(places))
    t.add("SHAPE", 1, b"".join(rows))
    t.add("SHAPE_FIXED", 1, b"".join(fixed))
    t.add("SHAPE_SIZE", 1, sizes, 64)
    head, read, turn, tail = (bytes.fromhex(SHAPES[i]) for i in range(4))
    t.add("FRAME", 1, head + bytes(4) + read + turn + bytes(4) + tail)


def song():
    """Two voices a little apart, so that they beat. In hundredths."""
    notes = []
    for hz, times in ((392, 9), (440, 9), (494, 14), (0, 5), (392, 6), (494, 6), (587, 22), (0, 6), (523, 9), (494, 9), (440, 9), (392, 30)):
        notes.append((hz, hz * 1.03 if hz else 0, times * 2))
    return notes


def tables(files, last):
    """Everything in the image except strings and the interrupt table."""
    t = Tables()
    t.add("FACE", 1, art.face())
    t.add("INK", 4, art.COLOURS)
    t.add("HEX", 1, b"0123456789abcdef")
    t.add("LANE", 1, [0, 3, 1, 2, 3, 3, 3, 3], 3)
    t.add("LANE_NAME", 1, b"XYZ?")
    t.add("COMPARISON", 1, b" <   >=  ==  !=  <=  >  " + b" ?  " * 2)
    t.add("FRESH", 1, b"fresh".ljust(12, b"\0"))
    t.add("TINT", 1, [1, 5, 8, 7, 4, 6, 3, 2, 0xB1, 0xB5, 0xB8, 0xB7, 0xB4, 0xB6, 0xB3, 0xB2])
    near, far = keymaps()
    t.add("NEAR_KEYS", 1, near)
    t.add("FAR_KEYS", 1, far)
    shapes(t)
    notes = song()
    t.add("NOTE", 2, [round(1193182 / hz) if hz else 0 for n in notes for hz in n[:2]])
    t.add("NOTE_TIME", 1, [n[2] for n in notes])
    t.const["NOTES"] = len(notes)
    picture(t)

    # Programs and the policies they follow. A name with a dot is another
    # program for the same policy.
    folders = sorted((d for d in (ROOT / "programs").iterdir()), key=lambda d: d.name)
    names = [d.name for d in folders]
    policies = [n for n in names if "." not in n]
    need(len(names) <= 48, "more programs than places")
    need(set(policies) == set(POLICY_NOTES), set(policies) ^ set(POLICY_NOTES))
    images = [(d / "image.er01").read_bytes() for d in folders]
    t.add("PROGRAM_AT", 4, [t.place(i.ljust(256, b"\xcc")) for i in images], last)
    t.add("PROGRAM_SIZE", 1, map(len, images), 234)
    t.words("PROGRAM_NAME", names, last)
    t.add("PROGRAM_POLICY", 1, [policies.index(n.split(".")[0]) for n in names], 63)
    texts = [(ROOT / "programs" / n / "policy.ft01").read_bytes() for n in policies]
    need(all(x[:4] == b"FT01" and x[4] < 16 for x in texts), "policy")
    t.add("POLICY_AT", 4, [t.place(x) for x in texts], last)
    t.add("POLICY_STATES", 1, [x[4] + 1 for x in texts], 16)
    t.words("POLICY_NAME", policies, last)
    t.notes("POLICY_NOTE", [POLICY_NOTES[n] for n in policies], last)
    t.const |= dict(PROGRAMS=len(names), POLICIES=len(policies), KEYS=names.index("keys"), WORDS=names.index("words"), VOWELS=names.index("vowels"), RULE30=names.index("rule30"))

    t.words("COMMAND_NAME", [c[0] for c in COMMANDS], last)
    t.notes("COMMAND_USE", [c[1] for c in COMMANDS], last)
    t.notes("COMMAND_NOTE", [c[2] for c in COMMANDS], last)
    t.const |= {"C_" + c[0].upper(): i for i, c in enumerate(COMMANDS)} | {"COMMANDS": len(COMMANDS)}
    t.notes("REASON", REASONS, last)
    t.notes("FAULT_NOTE", [FAULTS.get(n, f"The processor raised exception {n}.") for n in range(32)], last)

    t.add("FILE_AT", 4, [t.place(b) for b in files.values()], last)
    t.add("FILE_SIZE", 4, map(len, files.values()), 0x8000)
    t.words("FILE_NAME", files, last)
    need(set(files) == set(FILE_NOTES), set(files) ^ set(FILE_NOTES))
    t.notes("FILE_NOTE", [FILE_NOTES[f] for f in files], last)
    t.const |= dict(FILES=len(files), F_ABOUT=list(files).index("about.txt"), F_POWERS=list(files).index("powers.txt"))
    return t


def stubs():
    """The first instructions after each processor exception."""
    out = []
    for n in range(32):
        code = n in (8, 10, 11, 12, 13, 14, 17, 21, 29, 30)
        at, what = ("u64[rsp + 8]", "u64[rsp]") if code else ("u64[rsp]", "0")
        out.append(f"fn fault_{n}() fault {{\n    edi = {n}\n    rsi = {at}\n    {'rdx' if code else 'edx'} = {what}\n    crack\n}}\n")
    return "\n".join(out)


def describe(p, text_size, image_at, image_size, t):
    """The policy: what the receiver must demand of the text."""
    ranges = lambda rs: ",".join(f"{r}:{lo:#x}:{hi:#x}" for r, lo, hi in rs) or "-"
    out = ["# EK01 policy for Huddle. Written by build.py from the drafts' headings.",
           f"text {TEXT:#x} {text_size:#x}",
           f"stack {STACK:#x} {STACK_END - STACK:#x}",
           f"region image {image_at:#x} {image_size:#x} read anyone",
           f"region programs {NEST:#x} {NEST_SIZE:#x} read anyone",
           f"region nest {NEST_IN:#x} {NEST_SIZE:#x} write named",
           f"region memory {CELLS:#x} {LEDGER - CELLS:#x} write anyone",
           f"region ledger {LEDGER:#x} 0x40 write sealed",
           f"region scene {SCENE:#x} {SCENE_END - SCENE:#x} write anyone",
           f"region screen {SCREEN:#x} {SCREEN_SIZE:#x} write anyone"]
    for name, at, width, count, limit in p.cells:
        if limit is not None:
            out.append(f"guard {name} {at:#x} {width} {count} {limit}")
    for name, at, width, count, limit in t.guards:
        out.append(f"guard {name} {image_at + at:#x} {width} {count} {limit}")
    for f in p.functions.values():
        may = ",".join(f"port:{m[1]:#x}:{m[2]:#x}" if isinstance(m, tuple) else m for m in f.may) or "-"
        out.append(f"fn {f.name} {f.entry:#x} {f.size:#x} {f.kind} {ranges(f.args)} {ranges(f.outs)} {may}")
    return out


def interrupts(p):
    """256 gates of 16 bytes. Every one turns interrupts off."""
    out = b""
    for n in range(256):
        to = p.functions[f"fault_{n}" if n < 32 else {32: "on_tick", 33: "on_key"}.get(n, "on_other")].entry
        out += struct.pack("<HHBBHII", to & 0xFFFF, 0x18, 0, 0x8E, to >> 16 & 0xFFFF, to >> 32, 0)
    return out


def assemble(files):
    drafts = [(f.name, f.read_text()) for f in sorted((ROOT / "kernel").glob("*.floe"))]
    drafts.append(("faults", stubs()))
    image_at, strings, size = 0x20000, {}, 0x20000
    for _ in range(6):
        t = tables(files, size - PAGE)
        symbols = {n: image_at + at for n, at in t.names.items()} | t.const
        symbols |= dict(IMAGE=image_at, LAST=image_at + size - PAGE, MEMORY=CELLS, MEMORY_LAST=LEDGER - PAGE, typed=LEDGER, EGG_SECTOR=EGG_SECTOR)
        p = pen.Pen(symbols, CELLS)
        p.string_at = {s: image_at + at for s, at in strings.items()}
        for name, text in drafts:
            p.draft(text, name)
        need(p.cells_at <= LEDGER, "too many cells")
        text = p.bind(TEXT)
        # Tables, then strings, then the interrupt table, then a page of zeros.
        fresh = {}
        for s in p.strings:
            fresh[s] = t.place(s)
        idt = t.place(interrupts(p), PAGE)
        t.place(bytes(PAGE), PAGE)
        now = (-(-(TEXT + len(text)) // PAGE) * PAGE, fresh, len(t.out))
        if now == (image_at, strings, size):
            break
        image_at, strings, size = now
    else:
        raise SystemExit("build: the layout did not settle")
    return p, t, text, image_at, image_at + idt


def receive(policy, payload, *more):
    out = ROOT / "out"
    (out / "huddle.policy").write_text("\n".join(policy) + "\n")
    (out / "huddle.payload").write_bytes(payload)
    r = subprocess.run([ROOT / "receiver/target/release/receive", out / "huddle.policy", f"{TEXT:#x}", out / "huddle.payload", *more], capture_output=True, text=True)
    return r.returncode, (r.stdout + r.stderr).strip()


def where(p, address):
    """A name for an address, for messages about refusals."""
    for f in p.functions.values():
        if f.entry <= address < f.entry + f.size:
            return f"{f.name}+{address - f.entry:#x}"
    return hex(address)


def powers(p, report):
    """Say in words what the policy permits. This text goes on the disk."""
    def who(test):
        return ", ".join(f.name for f in p.functions.values() if any(test(m) for m in f.may))
    port = lambda lo, hi: lambda m: isinstance(m, tuple) and lo <= m[1] <= hi
    lines = ["What the kernel may do", "",
             "The receiver read every instruction of the kernel before this disk was",
             "made. Only the functions named here can do these things. The build fails",
             "if any other one tries.", "",
             f"  call a program         {who(lambda m: m == 'gate')}",
             f"  write machine code     {who(lambda m: m == 'nest')}",
             f"  let interrupts in      {who(lambda m: m == 'sti')}",
             f"  stop the processor     {who(lambda m: m == 'hlt')}",
             f"  talk to the disk       {who(port(0x1F0, 0x1F7))}",
             f"  interrupt controller   {who(port(0x20, 0x21))}",
             f"  keyboard port          {who(port(0x60, 0x60))}",
             f"  battery clock          {who(port(0x70, 0x71))}",
             f"  serial line            {who(port(0x3F8, 0x3FF))}",
             f"  speaker                {who(port(0x61, 0x61))}", ""]
    w = report.split()
    if w[:1] == ["accepted"]:
        lines += [f"  {w[1]} functions, {w[3]} instructions, {w[11]} calls",
                  f"  {w[5]} reads and {w[7]} writes, each inside one region",
                  f"  {w[9][1:]} writes that keep a number within its limit",
                  f"  at most {w[20]} of {w[22]} bytes of stack, interrupts included", ""]
    lines += ["This covers the kernel, not the first eight sectors, which start the",
              "machine. It says that the kernel stays inside its lines. It does not say",
              "that the kernel is right. For that there are tests.", ""]
    return "\n".join(lines)


def edition(p, text):
    """The kernel text as bytes, each run beside the line of the draft it came
    from. The hexadecimal column alone rebuilds the text."""
    out, at = ["# Huddle's kernel text. The bytes on the left are the program."], TEXT
    byte = lambda a, b: text[a - TEXT:b - TEXT].hex(" ")
    for f in p.functions.values():
        if f.entry > at:
            out.append(byte(at, f.entry))
        out += ["", f"# {f.entry:#x} {f.name}"]
        marks = [m for i, m in enumerate(f.lines) if not i or m[1] != f.lines[i - 1][1]] + [(f.size, "")]
        for (a, line), (b, _) in zip(marks, marks[1:]):
            code = byte(f.entry + a, f.entry + b)
            out.append(f"{code:<47} | {line}" if code else f"{'':<47} | {line}")
        at = f.entry + f.size
    return "\n".join(out) + "\n"


def main():
    out = ROOT / "out"
    out.mkdir(exist_ok=True)
    files = {n: (ROOT / "shelf" / n).read_bytes() if n != "powers.txt" else b"" for n in FILE_NOTES}
    report = ""
    for _ in range(5):
        p, t, text, image_at, idt = assemble(files)
        payload = text.ljust(image_at - TEXT, b"\0") + bytes(t.out)
        policy = describe(p, len(text), image_at, len(t.out), t)
        gate = p.functions["gate"]
        # The one function that the receiver cannot follow is fixed here.
        literal = bytes.fromhex(
            "4180b9" + LEDGER.to_bytes(4, "little").hex() + "00"  # cmp byte [r9 + typed], 0
            "0f8507000000" "89d0" "48c1e020" "c3"                 # equal: return the state, no events
            "41c1e108" "4181c1" + NEST.to_bytes(4, "little").hex()  # r9 = NEST + 256 * slot
            + "41ffd1" "c3")                                      # call r9
        policy = [f"{l} {literal.hex()}" if l.startswith("fn gate ") else l for l in policy]
        need(gate.size == len(literal), "the gate changed")
        code, said = receive(policy, payload)
        if code:
            at = next((int(w.rstrip(":"), 16) for w in said.split() if w.startswith("0x")), 0)
            print(where(p, at))
            raise SystemExit(said)
        text_now = powers(p, said).encode()
        if (said, files["powers.txt"]) == (report, text_now):
            break
        report, files["powers.txt"] = said, text_now
    else:
        raise SystemExit("build: the numbers did not settle")
    need(len(payload) <= 0x80000, "too large for the first 640 KiB")
    sectors = -(-len(payload) // 512)
    need(8 + sectors <= EGG_SECTOR, "the egg is in the way")
    first = boot.set_type(dict(sectors=sectors, text_pages=(image_at - TEXT) // PAGE, read_pages=len(t.out) // PAGE, idt=idt, entry=p.functions["start"].entry))
    egg = b"ONE EGG " + bytes(504)
    disk = bytearray(DISK)
    disk[:PAGE] = first
    disk[PAGE:PAGE + len(payload)] = payload
    disk[EGG_SECTOR * 512:EGG_SECTOR * 512 + 512] = egg
    (out / "huddle.img").write_bytes(disk)
    (out / "huddle.map").write_text("".join(f"{f.entry:#x} {f.size} {f.name}\n" for f in p.functions.values())
                                    + "".join(f"{a:#x} {w * c} {n}\n" for n, a, w, c, _ in p.cells)
                                    + "".join(f"{image_at + at:#x} 0 {n}\n" for n, at in t.names.items()))
    (out / "kernel.hex").write_text(edition(p, text))
    print(report)
    print(f"text {len(text)} bytes, tables and files {len(t.out)}, disk {len(disk)}")


if __name__ == "__main__":
    try:
        main()
    except pen.Slip as e:
        raise SystemExit(f"pen: {e}")
