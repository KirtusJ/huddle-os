"""Read the hand-drawn face and birds, and the colours they are painted in."""
from pathlib import Path

DESIGN = Path(__file__).resolve().parents[1] / "design"
# The night, the ice, and the bird. Index zero is the page.
COLOURS = [0x0A111D, 0xD5E1EC, 0x6D8196, 0xF3B84B, 0xE57F8E, 0x8ED2F2, 0x5CCFB0, 0xB4A0F2,
           0xA7D08C, 0x1C2A40, 0x33475F, 0xFFFFFF, 0xF7DFA5, 0x2F7F86, 0x4A3A66, 0x121C2C]
# Marks at 16 to 31, seven by thirteen like the letters.
MARKS = {
    16: "....... ....... ....... ....... ..##... .####.. .####.. ..##... ....... ....... ....... ....... .......",
    17: "....... ....... ....... ...#... ....#.. ######. ....#.. ...#... ....... ....... ....... ....... .......",
    18: "....... ....... ....... ..#.... .#..... ######. .#..... ..#.... ....... ....... ....... ....... .......",
    19: "....... ...#... ..###.. .#.#.#. ...#... ...#... ...#... ...#... ...#... ....... ....... ....... .......",
    20: "....... ...#... ...#... ...#... ...#... ...#... .#.#.#. ..###.. ...#... ....... ....... ....... .......",
    29: "....... ....... ......# .....#. .....#. #...#.. #...#.. .#.#... .#.#... ..#.... ....... ....... .......",
    30: "....... ....... #....#. .#..#.. .#..#.. ..##... ..##... .#..#.. .#..#.. #....#. ....... ....... .......",
    31: "....... ...#... #..#..# .#.#.#. ..###.. ####### ..###.. .#.#.#. #..#..# ...#... ....... ....... .......",
    127: "...#... ..###.. ..###.. .#####. .#####. .#####. ####### ####### ####### ####### .#####. ..###.. .......",
}


def blocks(name):
    key, rows = None, []
    for line in (DESIGN / name).read_text().splitlines():
        if line.startswith("= ") or line == "= ":
            if key is not None:
                yield key, rows
            key, rows = line[2:], []
        elif key is not None and line and line[:2] != "# ":
            rows.append(line)
    yield key, rows


def face():
    """256 glyphs of 16 bytes, leftmost pixel in the high bit."""
    out = [bytearray(16) for _ in range(256)]
    for key, rows in blocks("face.txt"):
        if len(rows) != 13:
            raise ValueError(f"face {key!r}: {len(rows)} rows")
        for y, row in enumerate(rows):
            cells = row.split(" ")
            if len(cells) != len(key) or any(len(c) != 7 for c in cells):
                raise ValueError(f"face {key!r} row {y}: {row!r}")
            for ch, c in zip(key, cells):
                out[ord(ch)][y + 2] = int(c.replace(".", "0").replace("#", "1"), 2) << 1
    for n, art in MARKS.items():
        for y, c in enumerate(art.split(" ")):
            out[n][y + 2] = int(c.replace(".", "0").replace("#", "1"), 2) << 1
    # Lines and blocks fill the whole cell, so that neighbours join.
    for y in range(16):
        out[21][y] = 0xFF
        out[22][y] = 0xAA if y % 2 else 0x55
        out[23][y] = 0xFF if y == 8 else 0
        out[24][y] = 0x10
        out[25][y] = 0x10 if y > 9 else {8: 0x0F, 9: 0x10}.get(y, 0)
        out[26][y] = 0x10 if y > 9 else {8: 0xE0, 9: 0x10}.get(y, 0)
        out[27][y] = 0x10 if y < 7 else {7: 0x10, 8: 0x0F}.get(y, 0)
        out[28][y] = 0x10 if y < 7 else {7: 0x10, 8: 0xE0}.get(y, 0)
    # A byte without a glyph is a small square.
    for n in range(128, 256):
        out[n][7:10] = b"\x38\x28\x38"
    missing = [chr(n) for n in range(33, 127) if not any(out[n])]
    if missing:
        raise ValueError(f"no glyph for {missing}")
    return b"".join(out)


FEATHERS = {"k": 0x1B2432, "d": 0x3A4860, "w": 0xEDF2F6, "c": 0xFBF3DC, "g": 0xF3B32F, "o": 0xF8DB8E,
            "b": 0x2B2B38, "r": 0xE57F8E, "e": 0x0A0D12, "f": 0x2A2F3A, "s": 0xBFCBD8, "h": 0xDCEBE6}


def birds():
    """Pictures of 384 pixels. Zero is transparent."""
    out, names = [], []
    for key, rows in blocks("birds.txt"):
        if len(rows) != 24 or any(len(r) != 16 for r in rows):
            raise ValueError(key)
        names.append(key)
        out += [0 if c == "." else FEATHERS[c] for r in rows for c in r]
    return names, out


if __name__ == "__main__":
    # A proof sheet.
    import struct
    import sys
    import zlib
    f, w, h = face(), 16 * 9 * 3, 600
    names, b = birds()
    px = [[COLOURS[0]] * w for _ in range(h)]
    for n in range(256):
        if n < 128:
            for y in range(16):
                for x in range(8):
                    if f[n * 16 + y] >> (7 - x) & 1:
                        for dy in range(2):
                            for dx in range(2):
                                px[(n // 24) * 38 + y * 2 + dy + 4][(n % 24) * 18 + x * 2 + dx] = COLOURS[1]
    for i in range(len(names)):
        for k in range(384):
            c = b[i * 384 + k]
            for dy in range(5):
                for dx in range(5):
                    px[280 + (k // 16) * 5 + dy][i * 100 + (k % 16) * 5 + dx + 10] = c or COLOURS[9]
    text = "Huddle takes turns in the cold. {0x3F} (a+b)*c == [d] ~ quick brown fox jumps"
    for i, ch in enumerate(text[:54]):
        for y in range(16):
            for x in range(8):
                if f[ord(ch) * 16 + y] >> (7 - x) & 1:
                    px[430 + y][i * 8 + x] = COLOURS[3]
    raw = b"".join(b"\0" + b"".join(struct.pack(">I", p)[1:] for p in r) for r in px)
    chunk = lambda t, d: struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
    open(sys.argv[1], "wb").write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))
