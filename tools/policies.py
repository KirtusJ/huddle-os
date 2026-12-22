"""Policies written for Huddle. Each has a reference written another way."""
import itertools
from pathlib import Path
import random
import re
import sys

VOWELS = b"aeiouyAEIOUY"
SHIFT, CTRL, EXTENDED = 1, 2, 4


def keys(q, b):
    """PS/2 set 1. The state is which modifiers are down, plus an E0 prefix.
    The event says that the byte is the press of a key that is not a modifier."""
    held = q & 3
    if b == 0xE0:
        return held | EXTENDED, 0
    if b == 0x60:  # Not a key in this set. It is the prefix without its top bit.
        return held | EXTENDED, 0
    for down, bit in ((0x2A, SHIFT), (0x36, SHIFT), (0x1D, CTRL)):
        if b == down:
            return held | bit, 0
        if b == down | 0x80:
            return held & ~bit, 0
    return held, int(b < 0x80)


def rule(number):
    """The state is the last two cells. The event is the new middle cell."""
    def step(q, b):
        n = (q << 1 | (b != 0)) & 7
        return n & 3, number >> n & 1
    return step


POLICIES = {
    "lines": (1, lambda q, b: (0, b == 10)),
    "vowels": (2, lambda q, b: (int(b in VOWELS), q == 0 and b in VOWELS)),
    "keys": (8, keys),
    "rule30": (4, rule(30)),
    "rule90": (4, rule(90)),
    "rule110": (4, rule(110)),
    "rule150": (4, rule(150)),
}


def table(states, step):
    out = bytearray(b"FT01") + bytes([states - 1])
    for q in range(states):
        row = [tuple(map(int, step(q, b))) for b in range(256)]
        out += b"".join(bytes([b, *row[b]]) for b in range(256) if b == 255 or row[b] != row[b + 1])
    return bytes(out)


def run(step, data):
    q, events = 0, []
    for b in data:
        q, e = step(q, b)
        events.append(int(e))
    return q, events


def demand(ok, *what):
    """An assert that -O cannot remove."""
    if not ok:
        raise ValueError(what)


def check():
    draw = random.Random(1911)
    for _ in range(4000):
        d = bytes(draw.choice(b"aeiou xyz\n\0\xff") for _ in range(draw.randrange(60)))
        demand(sum(run(POLICIES["lines"][1], d)[1]) == d.count(b"\n"))
        demand(sum(run(POLICIES["vowels"][1], d)[1]) == len(re.findall(rb"[aeiouyAEIOUY]+", d)))
        row = [draw.randrange(2) for _ in range(draw.randrange(3, 60))]
        for n in (30, 90, 110, 150):
            # Pad with one zero on each side. Event i + 1 is new cell i.
            padded = [0, *row, 0]
            want = [n >> (padded[i - 1] << 2 | padded[i] << 1 | padded[i + 1]) & 1 for i in range(1, len(row) + 1)]
            demand(run(POLICIES[f"rule{n}"][1], bytes(padded[1:]))[1][1:] == want[0:len(row)], n)
        # A keyboard, simulated by a set of keys that are down.
        down, stream, presses = set(), bytearray(), 0
        for _ in range(draw.randrange(40)):
            k = draw.choice([0x2A, 0x1D, 0x1E, 0x39, 0xE048])
            if k in down:
                down.discard(k)
                stream += bytes([0xE0, 0xC8]) if k == 0xE048 else bytes([k | 0x80])
            else:
                down.add(k)
                stream += bytes([0xE0, 0x48]) if k == 0xE048 else bytes([k])
                presses += k not in (0x2A, 0x1D)
        q, events = run(keys, stream)
        demand(sum(events) == presses and q == (0x2A in down) * SHIFT + (0x1D in down) * CTRL)
    print("references agree")


if __name__ == "__main__":
    check()
    for name, (states, step) in POLICIES.items():
        Path(sys.argv[1], name + ".ft01").write_bytes(table(states, step))
