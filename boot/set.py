"""Set the type: turn boot.hex into 4,096 bytes. No instruction knowledge here."""
from pathlib import Path
import re
import struct

ORIGIN = 0x7C00
TOKEN = re.compile(r'"[^"]*"|\{[^}]*\}|[0-9a-f]{2}')


def set_type(values, listing=None):
    lines = [l for l in Path(__file__).with_name("boot.hex").read_text().splitlines() if l.strip() and l[0] != "#"]
    labels = {}
    for final in (False, True):
        out, bits = bytearray(), 16
        for line in lines:
            code, _, note = line.partition("|")
            code = code.strip()
            if m := re.fullmatch(r"bits (\d+)", code):
                bits = int(m[1])
            elif m := re.fullmatch(r"at (\w+)", code):
                gap = int(m[1], 0) - len(out)
                if gap < 0:
                    raise ValueError(f"{line}: {-gap} bytes too late")
                out += bytes(gap)
            elif m := re.fullmatch(r"align (\d+)", code):
                out += bytes(-len(out) % int(m[1]))
            elif m := re.fullmatch(r"(\w+):", code):
                labels[m[1]] = ORIGIN + len(out)
            else:
                start = len(out)
                for t in TOKEN.findall(code):
                    if t[0] == '"':
                        out += t[1:-1].replace("\\0", "\0").encode("ascii")
                    elif t[0] == "{":
                        kind, _, name = t[1:-1].rpartition(":")
                        if not kind:
                            out += struct.pack("<H" if name == "sectors" else "<I", values[name])
                            continue
                        to, size = labels.get(name, ORIGIN + len(out)), int(kind[1:]) // 8
                        v = to - (ORIGIN + len(out) + size) if kind[0] == "r" else to
                        if final and size == 1 and not -128 <= v < 128:
                            raise ValueError(f"{line}: {v} is too far")
                        out += (v & (1 << 8 * size) - 1).to_bytes(size, "little")
                    else:
                        out.append(int(t, 16))
                if final and listing is not None and note:
                    listing.append((ORIGIN + start, bits, bytes(out[start:]), note.strip(), dict(labels)))
    return bytes(out)
