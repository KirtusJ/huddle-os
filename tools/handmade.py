"""Programs written by hand in Emperor's ER01. X is the input, Y the state, Z scratch."""
import struct

X, Y, Z = 0, 2, 3
m = lambda x, y: 0xC0 + 8 * y + x
copy = lambda x, y: bytes([0x45, 0x89, m(x, y)])
or_ = lambda x, y: bytes([0x45, 0x09, m(x, y)])
and_ = lambda x, y: bytes([0x45, 0x21, m(x, y)])
xor = lambda x, y: bytes([0x45, 0x31, m(x, y)])
keep = lambda x, k: bytes([0x41, 0x80, m(x, 4), k])
neg = lambda x: bytes([0x41, 0xF6, m(x, 3)])
test = lambda x, cc, k, z: bytes([0x41, 0x80, m(x, 7), k, 0x41, 0x0F, {"<": 0x92, ">=": 0x93, "==": 0x94}[cc], m(z, 0)])
emit = lambda y: bytes([0x44, 0x01, m(0, y)])


def bank(*rows):
    out = b"\x41\xbb\0\0\0\0"
    for cut, word in rows:
        out += bytes([0x41, 0x80, 0xF8, cut, 0x48, 0xB9]) + struct.pack("<Q", word) + b"\x4c\x0f\x43\xd9"
    return out + b"\x44\x89\xc1\xc1\xe1\x02\x49\xd3\xeb\x41\x83\xe3\x0f"


# The search failed on this one. Eight table rows do not fit beside the rest.
# Stripping the release bit first lets a press and a release share a row.
KEYS = b"".join([
    keep(Y, 0x03),                  # Forget an old prefix.
    copy(Z, X), keep(Z, 0x80), or_(Y, Z),   # Remember "release" in the state.
    keep(X, 0x7F),
    # 1D is Ctrl, 2A and 36 are Shift, 60 is the prefix.
    bank((0x1D, 2 << 52 | 1 << 40), (0x2D, 1 << 24), (0x46, 0), (0x60, 4), (0x70, 0)),
    copy(X, Y), keep(X, 0x80), or_(X, Z), test(X, "==", 0, X), emit(X),  # A press, and no modifier.
    or_(Y, Z),                      # Take the modifier.
    test(Z, "<", 4, X), neg(X), and_(X, Z),
    test(Y, ">=", 0x80, Z), neg(Z), and_(X, Z),
    xor(Y, X),                      # Give it back if this was a release.
    keep(Y, 0x07),
])


def image(body):
    d = 15 + len(body)
    return (bytes.fromhex("4989f9440fb6d289f2 31c085d20f84") + struct.pack("<i", d) + bytes.fromhex("450fb601") + body
            + bytes.fromhex("49ffc1ffca0f85") + struct.pack("<i", -d) + bytes.fromhex("49c1e2204c09d0c3"))
