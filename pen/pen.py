"""The pen. It turns drafts in the Floe notation into x86-64 bytes.

Nothing trusts this file. The receiver reads the bytes and the policy, never
the draft. Almost every line of Floe is one instruction. There is no register
allocator, optimizer or hidden temporary.
"""
import re
import struct

R64 = "rax rcx rdx rbx rsp rbp rsi rdi r8 r9 r10 r11 r12 r13 r14 r15".split()
R32 = "eax ecx edx ebx esp ebp esi edi r8d r9d r10d r11d r12d r13d r14d r15d".split()
REG = {n: (i, 8) for i, n in enumerate(R64)} | {n: (i, 4) for i, n in enumerate(R32)}
SIZE = {"u8": 1, "u16": 2, "u32": 4, "u64": 8}
CC = {"<": 2, ">=": 3, "==": 4, "!=": 5, "<=": 6, ">": 7}
NOT = {"<": ">=", ">=": "<", "==": "!=", "!=": "==", "<=": ">", ">": "<="}
ALU = {"+=": 0, "|=": 1, "&=": 4, "-=": 5, "^=": 6}
WORDS = {"cli": "fa", "sti": "fb", "hlt": "f4", "pause": "f390", "rdtsc": "0f31",
         "fill8": "f3aa", "fill32": "f3ab", "copy8": "f3a4", "copy32": "f3a5",
         "insw": "66f36d", "outsw": "66f36f", "out": "ee", "in": "ec0fb6c0"}
# Colours inside text. Bytes 1 to 15 select one while printing. 10 is the line end.
INK = dict(ink=1, dim=2, gold=3, rose=4, ice=5, teal=6, violet=7, leaf=8, deep=9, snow=11)

TOKEN = re.compile(r"""[ \t\r]*(?:(//[^\n]*)|(\n)|([@#]?"(?:\\.|[^"\\])*")|('(?:\\.|[^'\\])')|(0x[0-9a-fA-F_]+|\d[\d_]*)
    |(\.?[A-Za-z_][A-Za-z_0-9]*)|(<<=|>>=|\.\.|->|&&|\|\||[-+*/&|^]=|[<>=!]=|<<|>>|[-+*/&|^<>=!(){}\[\],:;]))""", re.X)


class Slip(Exception):
    """A mistake in a draft."""


def lex(text, name):
    out, at, line = [], 0, 1
    text = text.rstrip() + "\n"
    while at < len(text):
        if not text[at:].strip():
            break
        m = TOKEN.match(text, at)
        if not m:
            raise Slip(f"{name}:{line}: {text[at:at + 20]!r}")
        at = m.end()
        comment, newline, string, char, number, word, mark = m.groups()
        if newline:
            line += 1
            if out and out[-1][0] != ";":
                out.append((";", ";", line - 1))
        elif string:
            out.append(("str", string, line))
        elif char:
            out.append(("num", ord(char[1:-1].encode().decode("unicode_escape")), line))
        elif number:
            out.append(("num", int(number.replace("_", ""), 0), line))
        elif word:
            out.append(("name", word, line))
        elif mark:
            out.append((mark, mark, line))
    return out


def text_bytes(token):
    """Escapes, and {colour} marks."""
    s = token[token.index('"') + 1:-1].encode("latin-1").decode("unicode_escape")
    return re.sub(r"\{(\w+)\}", lambda m: chr(INK[m[1]]) if m[1] in INK else m[0], s).encode("latin-1")


class Function:
    def __init__(self, name):
        self.name, self.args, self.outs, self.may, self.kind = name, [], [], [], "plain"
        self.items, self.size, self.labels, self.keep = [], 0, {}, []
        self.entry = None
        self.lines = []  # (offset, text of the draft), for the listing

    def add(self, *item):
        self.items.append((self.size, *item))
        self.size += {"bytes": lambda: len(item[1]), "jump": lambda: 5 if item[1] is None else 6,
                      "call": lambda: 5}[item[0]]()


class Pen:
    def __init__(self, symbols=None, cells_at=0):
        self.const = dict(symbols or {})
        self.cells_at, self.cells = cells_at, []
        self.functions, self.strings, self.string_at = {}, {}, {}
        self.fresh = 0

    # ---- reading ---------------------------------------------------------
    def draft(self, text, name):
        self.t, self.i, self.name = lex(text, name), 0, name
        self.source = [l.split("//")[0].strip() for l in text.splitlines()]
        try:
            while self.i < len(self.t):
                if self.take(";"):
                    continue
                kind = self.word()
                getattr(self, "top_" + kind, lambda: self.slip(f"unknown {kind}"))()
        except Slip:
            raise
        except (KeyError, ValueError, IndexError, struct.error) as e:
            line = self.t[min(self.i, len(self.t) - 1)][2]
            raise Slip(f"{name}:{line}: {type(e).__name__} {e}") from e

    def slip(self, why):
        t = self.t[min(self.i, len(self.t) - 1)]
        raise Slip(f"{self.name}:{t[2]}: {why} near {t[1]!r}")

    def peek(self, k=0):
        return self.t[self.i + k][0] if self.i + k < len(self.t) else None

    def take(self, kind, value=None):
        if self.peek() == kind and (value is None or self.t[self.i][1] == value):
            self.i += 1
            return self.t[self.i - 1][1]
        return None

    def need(self, kind, value=None):
        got = self.take(kind, value)
        if got is None:
            self.slip(f"wanted {value or kind}")
        return got

    def word(self):
        return self.need("name")

    def number(self, level=0):
        """A constant expression. Precedence: | then & then shifts then + then *."""
        ops = [("|",), ("&",), ("<<", ">>"), ("+", "-"), ("*", "/")]
        if level == len(ops):
            if self.take("-"):
                return -self.number(level)
            if self.take("("):
                v = self.number()
                self.need(")")
                return v
            if self.peek() == "num":
                return self.need("num")
            if self.peek() == "str":
                s = self.need("str")
                b = text_bytes(s)
                if s[0] == "@":
                    return self.string(b)
                if s[0] == "#":
                    return len(b)
                if len(b) > 8:
                    self.slip("a word holds eight bytes")
                return int.from_bytes(b, "little")
            n = self.word()
            if n not in self.const:
                self.slip(f"unknown {n}")
            return self.const[n]
        v = self.number(level + 1)
        while self.peek() in ops[level]:
            op = self.need(self.peek())
            w = self.number(level + 1)
            v = {"|": v | w, "&": v & w, "<<": v << w, ">>": v >> w, "+": v + w, "-": v - w,
                 "*": v * w, "/": v // w if w else 0}[op]
        return v

    def string(self, b):
        self.strings.setdefault(b, len(self.strings))
        return self.string_at.get(b, 0x7000_0000)

    def top_const(self):
        n = self.word()
        self.need("=")
        self.const[n] = self.number()

    def top_cell(self, count=1):
        n = self.word()
        self.need(":")
        width = SIZE[self.word()]
        if self.take("["):
            count = self.number()
            self.need("]")
        limit = self.number() if self.take("<=") else None
        align = max(width, 64 if count * width >= 64 else width)
        self.cells_at = -(-self.cells_at // align) * align
        self.const[n] = self.cells_at
        self.cells.append((n, self.cells_at, width, count, limit))
        self.cells_at += width * count

    top_array = top_cell

    def ranges(self, stop):
        out = []
        while self.peek() == "name" and self.t[self.i][1] in REG:
            r = REG[self.word()]
            lo = self.number()
            hi = self.number() if self.take("..") else lo
            out.append((r[0], lo, hi))
            if not self.take(","):
                break
        return out

    def top_fn(self):
        f = self.f = Function(self.word())
        if f.name in self.functions:
            self.slip("defined twice")
        self.need("(")
        f.args = self.ranges(")")
        self.need(")")
        if self.take("->"):
            f.outs = self.ranges("{")
        while not self.take("{"):
            w = self.word()
            if w == "may":
                while True:
                    what = self.word()
                    if what == "port":
                        lo = self.number()
                        what = ("port", lo, self.number() if self.take("..") else lo)
                    f.may.append(what)
                    if not self.take(","):
                        break
            else:
                f.kind = w
        self.loops = []
        self.block()
        # One mark for each address, with every line that belongs there.
        marks = {}
        for at, line in f.lines or [(0, 1)]:
            marks.setdefault(at, []).append(self.source[line - 1])
        f.lines = [(at, " ".join(dict.fromkeys(x))) for at, x in sorted(marks.items())]
        self.functions[f.name] = f
        missing = {i[3] for i in f.items if i[1] == "jump"} - set(f.labels)
        if missing:
            self.slip(f"no label {missing} in {f.name}")

    # ---- statements ------------------------------------------------------
    def block(self):
        while not self.take("}"):
            if not self.take(";"):
                self.statement()

    def label(self):
        self.fresh += 1
        return f"~{self.fresh}"

    def here(self, n):
        if n in self.f.labels:
            self.slip(f"label {n} twice")
        self.f.labels[n] = self.f.size

    def emit(self, *b):
        self.f.add("bytes", b"".join(bytes([x]) if isinstance(x, int) else bytes.fromhex(x) if isinstance(x, str) else x for x in b))

    def jump(self, n, cc=None):
        self.f.add("jump", cc, n)

    def leave(self):
        for r in reversed(self.f.keep):
            self.pushpop(0x58, r)
        self.emit("48cf" if self.f.kind == "interrupt" else "c3")

    def pushpop(self, op, r):
        self.emit(*([0x41] if r > 7 else []), op + (r & 7))

    def statement(self):
        kind, v, line = self.t[self.i]
        if self.f.lines[-1:] != [(self.f.size, line)]:
            self.f.lines.append((self.f.size, line))
        if kind == "name" and v not in REG and v not in SIZE:
            self.i += 1
            if v[0] == ".":
                self.need(":")
                return self.here(v)
            if v in WORDS:
                return self.emit(WORDS[v])
            special = getattr(self, "do_" + v, None)
            return special() if special else self.call(v)
        return self.assign()

    def do_keep(self):
        while self.peek() == "name":
            r = REG[self.word()][0]
            self.f.keep.append(r)
            self.pushpop(0x50, r)

    def do_push(self):
        self.pushpop(0x50, REG[self.word()][0])

    def do_pop(self):
        self.pushpop(0x58, REG[self.word()][0])

    def do_return(self):
        self.leave()

    def do_goto(self):
        self.jump(self.word())

    def do_break(self):
        self.jump(self.loops[-1][1])

    def do_continue(self):
        self.jump(self.loops[-1][0])

    def do_if(self):
        no, end = self.label(), None
        self.condition(no)
        self.need("{")
        self.block()
        while self.peek() == ";" and self.peek(1) == "name" and self.t[self.i + 1][1] == "else":
            self.i += 1
        if self.take("name", "else"):
            end = self.label()
            if not self.dead():
                self.jump(end)
            self.here(no)
            if self.take("name", "if"):
                self.do_if()
            else:
                self.need("{")
                self.block()
            if end in {i[3] for i in self.f.items if i[1] == "jump"}:
                self.here(end)
        else:
            self.here(no)

    def dead(self):
        """Did the last statement end the path? Then no jump is needed."""
        if self.f.size in self.f.labels.values() or not self.f.items:
            return False
        last = self.f.items[-1]
        if last[1] == "jump":
            return last[2] is None
        if last[1] == "call":
            g = self.functions.get(last[2])
            return bool(g and g.kind == "noreturn")
        return last[2] in (b"\xc3", b"\x48\xcf")

    def do_while(self):
        top, end = self.label(), self.label()
        self.here(top)
        self.condition(end)
        self.need("{")
        self.loops.append((top, end))
        self.block()
        self.loops.pop()
        if not self.dead():
            self.jump(top)
        self.here(end)

    def do_forever(self):
        top, end = self.label(), self.label()
        self.here(top)
        self.need("{")
        self.loops.append((top, end))
        self.block()
        self.loops.pop()
        if not self.dead():
            self.jump(top)
        if end in {i[3] for i in self.f.items if i[1] == "jump"}:
            self.here(end)

    def do_say(self):
        b = text_bytes(self.need("str"))
        self.move((7, 4), self.string(b))
        self.move((6, 4), len(b))
        self.f.add("call", "print")

    def do_div(self):
        r, w = REG[self.word()]
        self.modrm([0xF7], 6, ("reg", r), w)

    def do_neg(self):
        r, w = REG[self.word()]
        self.modrm([0xF7], 3, ("reg", r), w)

    def do_not(self):
        r, w = REG[self.word()]
        self.modrm([0xF7], 2, ("reg", r), w)

    def do_fault_address(self):
        self.emit("0f20d0")  # rax = cr2

    def do_trap(self):
        self.emit("0f0b")

    def do_bytes(self):
        """Literal bytes, for the one function whose exact image is the policy."""
        while self.peek() == "num":
            self.emit(self.need("num"))

    def call(self, name):
        if self.take("("):
            while not self.take(")"):
                r = REG[self.word()]
                self.need("=")
                self.set(r)
                self.take(",")
        self.f.add("call", name)

    # ---- conditions ------------------------------------------------------
    def condition(self, no):
        """Fall through when true. Jump to `no` when false."""
        self.need("(")
        parts = [[self.test()]]
        while self.peek() in ("&&", "||"):
            if self.take("&&"):
                parts[-1].append(self.test())
            else:
                self.need("||")
                parts.append([self.test()])
        self.need(")")
        yes = self.label()
        for i, group in enumerate(parts):
            last = i == len(parts) - 1
            fail = no if last else self.label()
            for j, (code, cc) in enumerate(group):
                self.emit(code)
                if j == len(group) - 1 and not last:
                    self.jump(yes, CC[cc])
                else:
                    self.jump(fail, CC[NOT[cc]])
            if not last:
                self.here(fail)
        if len(parts) > 1:
            self.here(yes)

    def test(self):
        """One comparison, as bytes and the condition for true."""
        hold, self.f = self.f, Function("?")
        negate = bool(self.take("!"))
        if negate:
            self.need("(")
        left = self.operand()
        if self.take("&"):
            r, w = left[1:]
            k = self.number()
            self.modrm([0xF7], 0, ("reg", r), 4, struct.pack("<I", k))
            cc = "!="
        else:
            cc = self.need(self.peek())
            right = self.operand()
            if left[0] == "mem":
                width = left[1]
                k = right[1]
                if width == 1:
                    self.modrm([0x80], 7, left[2], 4, bytes([k]))
                else:
                    self.modrm([0x83 if k < 128 else 0x81], 7, left[2], width, bytes([k]) if k < 128 else struct.pack("<I", k), wide16=width == 2)
            elif right[0] == "reg":
                self.modrm([0x39], right[1], ("reg", left[1]), left[2])
            elif right[1] == 0 and cc in ("==", "!="):
                self.modrm([0x85], left[1], ("reg", left[1]), left[2])
            else:
                self.alu(7, left[1:], right[1])
        if negate:
            self.need(")")
            cc = NOT[cc]
        code = b"".join(i[2] for i in self.f.items)
        self.f = hold
        return code, cc

    # ---- operands and moves ----------------------------------------------
    def address(self):
        """[constant + reg + reg*scale] in any order."""
        self.need("[")
        base = index = None
        scale, disp, sign = 1, 0, 1
        while True:
            if self.peek() == "name" and self.t[self.i][1] in REG:
                r = REG[self.word()][0]
                if self.take("*"):
                    k = self.need("num")
                    if index is not None:
                        self.slip("two scaled registers")
                    index, scale = r, k
                elif base is None:
                    base = r
                elif index is None:
                    index = r
                else:
                    self.slip("three registers")
            else:
                disp += sign * self.number(4)
            if self.take("+"):
                sign = 1
            elif self.take("-"):
                sign = -1
            else:
                break
        self.need("]")
        return ("mem", base, index, scale, disp)

    def operand(self):
        if self.peek() == "name":
            w = self.t[self.i][1]
            if w in REG:
                self.i += 1
                return ("reg", *REG[w])
            if w in SIZE:
                self.i += 1
                return ("mem", SIZE[w], self.address())
        return ("imm", self.number())

    def modrm(self, op, reg, rm, w, tail=b"", byte_reg=None, wide16=False):
        """REX, opcode, ModRM, SIB, displacement and immediate."""
        rex = 0x48 if w == 8 else 0x40
        rex |= (reg >> 3) << 2
        if rm[0] == "reg":
            rex |= rm[1] >> 3
            mod = bytes([0xC0 | (reg & 7) << 3 | rm[1] & 7])
        else:
            _, base, index, scale, disp = rm
            rex |= (0 if base is None else base >> 3) | (0 if index is None else index >> 3) << 1
            if index == 4:
                self.slip("rsp cannot be an index")
            small = base is not None and -128 <= disp < 128 and (disp or base & 7 == 5)
            shape = 0 if base is None or not disp and base & 7 != 5 else 1 if small else 2
            offset = b"" if shape == 0 and base is not None else struct.pack("<b", disp) if shape == 1 else struct.pack("<i", disp)
            if index is None and base is not None and base & 7 != 4:
                mod = bytes([shape << 6 | (reg & 7) << 3 | base & 7]) + offset
            else:
                sib = {1: 0, 2: 1, 4: 2, 8: 3}[scale] << 6 | (4 if index is None else index & 7) << 3 | (5 if base is None else base & 7)
                mod = bytes([shape << 6 | (reg & 7) << 3 | 4, sib]) + offset
        need = byte_reg is not None and byte_reg in (4, 5, 6, 7)
        self.emit(b"\x66" if wide16 else b"", bytes([rex]) if rex != 0x40 or need else b"", bytes(op), mod, tail)

    def move(self, dst, k):
        r, w = dst
        k &= 0xFFFF_FFFF_FFFF_FFFF if w == 8 else 0xFFFF_FFFF
        if k < 1 << 32:
            self.emit(*([0x41] if r > 7 else []), 0xB8 + (r & 7), struct.pack("<I", k))
        else:
            self.emit(0x49 if r > 7 else 0x48, 0xB8 + (r & 7), struct.pack("<Q", k))

    def alu(self, k, dst, v):
        r, w = dst
        if w == 8 and not -(1 << 31) <= v < 1 << 31:
            self.slip("immediate too large")
        if -128 <= v < 128:
            self.modrm([0x83], k, ("reg", r), w, struct.pack("<b", v))
        else:
            self.modrm([0x81], k, ("reg", r), w, struct.pack("<I", v & 0xFFFF_FFFF))

    def set(self, dst):
        r, w = dst
        if self.take("&"):  # lea
            return self.modrm([0x8D], r, self.address(), 8)
        a = self.operand()
        if a[0] == "imm":
            return self.move(dst, a[1])
        if a[0] == "reg":
            if a[2] != w:
                self.slip("width mismatch")
            return self.modrm([0x89], a[1], ("reg", r), w)
        size, m = a[1:]
        if size < 4:
            if w != 4:
                self.slip("load into a 32-bit name")
            return self.modrm([0x0F, 0xB6 + (size == 2)], r, m, 4)
        if size != w:
            self.slip("width mismatch")
        self.modrm([0x8B], r, m, w)

    def assign(self):
        d = self.operand()
        op = self.need(self.peek())
        if d[0] == "imm":
            self.slip("cannot assign")
        if d[0] == "mem":
            size, m = d[1:]
            if op != "=":
                self.slip("only plain stores")
            s = self.operand()
            if s[0] == "reg":
                return self.modrm([0x88 if size == 1 else 0x89], s[1], m, 8 if size == 8 else 4,
                                  byte_reg=s[1] if size == 1 else None, wide16=size == 2)
            if s[0] != "imm":
                self.slip("no move from memory to memory")
            v = s[1]
            tail = {1: "<B", 2: "<H", 4: "<I", 8: "<I"}[size]
            return self.modrm([0xC6 if size == 1 else 0xC7], 0, m, 8 if size == 8 else 4, struct.pack(tail, v), wide16=size == 2)
        dst = r, w = d[1:]
        if op == "=":
            return self.set(dst)
        s = self.operand()
        if op in ALU:
            if s[0] == "imm":
                return self.alu(ALU[op], dst, s[1])
            if s[0] == "reg":
                return self.modrm([ALU[op] * 8 + 1], s[1], ("reg", r), w)
        elif op in ("<<=", ">>="):
            k = 4 if op == "<<=" else 5
            if s[0] == "imm":
                return self.modrm([0xC1], k, ("reg", r), w, bytes([s[1]]))
            if s[1] == 1:
                return self.modrm([0xD3], k, ("reg", r), w)
            self.slip("shift by ecx or a constant")
        elif op == "*=":
            if s[0] == "imm":
                return self.modrm([0x69], r, ("reg", r), w, struct.pack("<i", s[1]))
            if s[0] == "reg":
                return self.modrm([0x0F, 0xAF], r, ("reg", s[1]), w)
        self.slip(f"cannot write {op} here")

    # ---- layout ----------------------------------------------------------
    def bind(self, text_at):
        """Place every function and resolve jumps and calls."""
        at = text_at
        for f in self.functions.values():
            at = -(-at // 16) * 16
            f.entry = at
            at += f.size
        out = bytearray()
        for f in self.functions.values():
            out += b"\xcc" * (f.entry - text_at - len(out))
            for where, kind, *v in f.items:
                if kind == "bytes":
                    out += v[0]
                    continue
                if kind == "call":
                    if v[0] not in self.functions:
                        raise Slip(f"{f.name} calls unknown {v[0]}")
                    op, to = b"\xe8", self.functions[v[0]].entry
                else:
                    op, to = b"\xe9" if v[0] is None else bytes([0x0F, 0x80 + v[0]]), f.entry + f.labels[v[1]]
                end = f.entry + where + len(op) + 4
                out += op + struct.pack("<i", to - end)
        return bytes(out)
