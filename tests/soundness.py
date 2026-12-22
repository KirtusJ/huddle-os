"""Does the processor do what the receiver says it can only do?

For every function, start from random arguments and random memory that the
policy allows, run it in Unicorn, and compare each step with the report:
registers against their ranges, addresses against regions and grants, stores
against guards, ports against grants. Then change bytes of the kernel at
random, and do the same for every changed kernel that is still accepted.

soundness.py [RUNS_PER_FUNCTION] [CHANGES] [SEED]
"""
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import time

import capstone
from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_HOOK_INSN, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MODE_64, Uc, UcError
from unicorn import x86_const as x86

sys.path.insert(0, str(Path(__file__).resolve().parent))
from machine import Machine  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
RECEIVE = ROOT / "receiver/target/release/receive"
TEXT, SCREEN = 0x10000, 0x40000000
NAMES = "RAX RCX RDX RBX RSP RBP RSI RDI R8 R9 R10 R11 R12 R13 R14 R15".split()
REGS = [getattr(x86, f"UC_X86_REG_{n}") for n in NAMES]
VOLATILE = {0, 1, 2, 6, 7, 8, 9, 10, 11}
STEPS = 1500


class Policy:
    def __init__(self, text):
        self.regions, self.guards, self.functions = [], [], []
        for w in (l.split("#")[0].split() for l in text.splitlines()):
            if w[:1] == ["region"]:
                self.regions.append((w[1], int(w[2], 0), int(w[2], 0) + int(w[3], 0), w[4] == "write", w[5]))
            elif w[:1] == ["guard"]:
                self.guards.append((w[1], int(w[2], 0), *map(int, w[3:6])))
            elif w[:1] == ["fn"]:
                ranges = [[tuple(int(x, 0) for x in r.split(":")) for r in s.split(",") if r != "-"] for s in w[5:7]]
                may = [m for m in w[7].split(",") if m != "-"]
                ports = [tuple(int(x, 0) for x in m.split(":")[1:]) for m in may if m.startswith("port:")]
                self.functions.append((w[1], int(w[2], 0), int(w[3], 0), w[4], *ranges, may, ports))


def memory_at_the_prompt():
    """All of memory, once the real machine waits for a line."""
    m = Machine(ROOT / "out/huddle.img")
    m.wait("reason.")
    time.sleep(.5)
    path = m.dir / "memory"
    m.tell(f"pmemsave 0 0x800000 \"{path}\"")
    time.sleep(.3)
    m.stop()
    return path.read_bytes()


def receive(policy, payload):
    with tempfile.NamedTemporaryFile() as f:
        f.write(payload)
        f.flush()
        r = subprocess.run([RECEIVE, policy, hex(TEXT), f.name, "--facts"], capture_output=True, text=True)
    if r.returncode:
        return None
    facts = {}
    for line in r.stdout.splitlines()[1:]:
        at, reg, lo, hi = line.split()
        facts.setdefault(int(at, 16), []).append((int(reg), int(lo, 16), int(hi, 16)))
    return facts


class Bench:
    def __init__(self, policy, base, draw):
        self.p, self.base, self.draw = policy, base, draw
        self.owner = {}
        for f in policy.functions:
            for a in range(f[1], f[1] + f[2]):
                self.owner[a] = f
        self.wrong, self.steps, self.at = None, 0, 0
        self.cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        u = self.u = Uc(UC_ARCH_X86, UC_MODE_64)
        u.mem_map(0, 0x800000)
        u.mem_map(SCREEN, 0x800000)
        u.hook_add(UC_HOOK_CODE, self.on_step)
        u.hook_add(UC_HOOK_MEM_READ, self.on_read)
        u.hook_add(UC_HOOK_MEM_WRITE, self.on_write)
        u.hook_add(UC_HOOK_INSN, self.on_in, None, 1, 0, x86.UC_X86_INS_IN)
        u.hook_add(UC_HOOK_INSN, self.on_out, None, 1, 0, x86.UC_X86_INS_OUT)
        self.guard_of = {}
        for g in policy.guards:
            for a in range(g[1], g[1] + g[2] * g[3]):
                self.guard_of[a] = g

    def load(self, payload, facts):
        self.facts, self.payload = facts, payload
        self.u.mem_write(0, self.base)
        self.u.mem_write(TEXT, payload)
        self.u.ctl_flush_tb()

    def fail(self, why):
        if not self.wrong:
            at = self.u.reg_read(x86.UC_X86_REG_RIP)
            f = self.owner.get(at)
            self.wrong = f"{f[0] if f else '?'} at {at:#x}: {why}"
        self.u.emu_stop()

    def on_step(self, u, at, size, _):
        self.steps += 1
        if at == self.at and self.payload[at - TEXT:at - TEXT + 1] in (b"\xf3", b"\x66"):
            return  # Another turn of the same REP instruction.
        self.at = at
        if 0x110000 <= at < 0x114000:
            return  # An accepted program. Its own reads are still watched.
        got = u.reg_read_batch(REGS)
        if at == self.top[1] and self.first:
            self.first = False
        facts = self.facts.get(at)
        f = self.owner.get(at)
        if f is None or facts is None and f[3] != "gate" and self.boundaries is not None and at not in self.boundaries:
            return self.fail("leaves the listed instructions")
        for r, lo, hi in facts or ():
            if not lo <= got[r] <= hi:
                return self.fail(f"{NAMES[r]} is {got[r]:#x}, promised {lo:#x} to {hi:#x}")
        if size <= 2 and got[4] == self.rsp:
            code = self.payload[at - TEXT:at - TEXT + size]
            if code in (b"\xc3", b"\x48\xcf"):
                self.finish(got, code)

    def finish(self, got, code):
        for r in range(16):
            if r != 4 and (code != b"\xc3" or r not in VOLATILE) and got[r] != self.saved[r]:
                return self.fail(f"{NAMES[r]} was not restored")
        for r, lo, hi in self.top[5]:
            if not lo <= got[r] <= hi:
                return self.fail(f"returns {got[r]:#x} in {NAMES[r]}")
        self.done = True
        self.u.emu_stop()

    def region(self, a, n):
        return next((r for r in self.p.regions if r[1] <= a and a + n <= r[2]), None)

    def on_read(self, u, _, a, n, v, __):
        if 0x3F8000 <= a < 0x400000:
            return
        r = self.region(a, n)
        f = self.owner.get(self.at)
        if r is None or r[4] == "named" and r[0] not in (f[6] if f else ()):
            self.fail(f"reads {n} at {a:#x}")

    def on_write(self, u, _, a, n, v, __):
        if 0x3F8000 <= a < 0x400000:
            if a >= self.rsp or a < self.rsp - 2000:
                self.fail(f"writes the stack at {a:#x}")
            return
        r = self.region(a, n)
        f = self.owner.get(self.at)
        if r is None or not r[3] or r[4] != "anyone" and r[0] not in (f[6] if f else ()):
            return self.fail(f"writes {n} at {a:#x}")
        g = self.guard_of.get(a) or self.guard_of.get(a + n - 1)
        if g:
            v &= (1 << 8 * n) - 1
            # A block of zeros may be written in larger elements.
            if (n != g[2] or (a - g[1]) % g[2] or v > g[4]) and v:
                self.fail(f"writes {v} of {n} bytes into {g[0]}")

    def port(self, port):
        f = self.owner.get(self.at)
        if not f or not any(a <= port <= b for a, b in f[7]):
            self.fail(f"uses port {port:#x}")

    def on_in(self, u, port, size, _):
        self.port(port)
        return self.draw.randrange(256) if self.draw.random() < .9 else self.draw.choice([0x40, 0x58, 0x20])

    def on_out(self, u, port, size, value, _):
        self.port(port)

    def pick(self, lo, hi):
        x = self.draw.random()
        if x < .25:
            return lo
        if x < .5:
            return hi
        if x < .75:
            return min(hi, lo + self.draw.randrange(64))
        return self.draw.randint(lo, hi)

    def scramble(self):
        """Memory may hold anything that the guards allow."""
        d = self.draw
        noise = d.choice([b"\0", b"\xff", b"A ", d.randbytes(4096)])
        area = bytearray((noise * (0x4000 // len(noise) + 1))[:0x4000])
        for name, at, w, n, top in self.p.guards:
            if at < 0x200000:
                continue
            values = b"".join((self.pick(0, top) if n < 4000 else d.randrange(top + 1)).to_bytes(w, "little") for _ in range(n))
            if at - 0x200000 + len(values) > len(area):
                area += bytes(at - 0x200000 + len(values) - len(area))
            area[at - 0x200000:at - 0x200000 + len(values)] = values
        self.u.mem_write(0x200000, bytes(area))

    def run(self, f):
        """One run of one function. Returns a complaint or nothing."""
        d, u = self.draw, self.u
        self.top, self.first, self.done, self.wrong = f, True, False, None
        self.scramble()
        self.at = 0
        self.saved = [d.getrandbits(64) for _ in range(16)]
        for r, lo, hi in f[4]:
            self.saved[r] = self.pick(lo, hi)
        self.rsp = 0x3FFF00 - 8 * d.randrange(4)
        self.saved[4] = self.rsp
        u.mem_write(self.rsp, d.randbytes(64))
        for r, v in zip(REGS, self.saved):
            u.reg_write(r, v)
        u.reg_write(x86.UC_X86_REG_EFLAGS, 2)
        at, left = f[1], STEPS
        while left > 0 and not self.done:
            before = self.steps
            try:
                u.emu_start(at, 0, count=left)
            except UcError as e:
                return self.wrong or f"{self.owner.get(self.at, '?')[0]} at {self.at:#x}: {e}"
            if self.wrong:
                return self.wrong
            left -= max(1, self.steps - before)
            at = u.reg_read(x86.UC_X86_REG_RIP)  # Past a HLT, as an interrupt would.
        return None


def boundaries(cs, payload, functions):
    out = set()
    for f in functions:
        out |= {i.address for i in cs.disasm(payload[f[1] - TEXT:f[1] - TEXT + f[2]], f[1])}
    return out


def main(runs, changes, seed):
    draw = random.Random(seed)
    policy_path = ROOT / "out/huddle.policy"
    policy, payload = Policy(policy_path.read_text()), (ROOT / "out/huddle.payload").read_bytes()
    bench = Bench(policy, memory_at_the_prompt(), draw)
    facts = receive(policy_path, payload)
    if facts is None:
        raise SystemExit("the kernel is not accepted")
    bench.load(payload, facts)
    bench.boundaries = boundaries(bench.cs, payload, policy.functions)
    ended = 0
    for f in policy.functions:
        # CR2 and the gate's own bytes are outside this test.
        if f[3] == "gate" or f[0] == "crack":
            continue
        for _ in range(runs):
            wrong = bench.run(f)
            if wrong:
                raise SystemExit(f"UNSOUND: {f[0]}: {wrong}")
            ended += bench.done
    print(f"the kernel: {len(policy.functions) - 2} functions, {runs} runs each, {ended} returned, {bench.steps} instructions compared", flush=True)

    # Changed kernels.
    accepted = tried = refused_runs = 0
    start = bench.steps
    big = [f for f in policy.functions if f[3] not in ("gate", "fault") and f[0] != "crack"]
    weights = [f[2] for f in big]
    for _ in range(changes):
        f = draw.choices(big, weights)[0]
        code = bytearray(payload)
        at = f[1] - TEXT + draw.randrange(f[2])
        for k in range(draw.choice([1, 1, 1, 2])):
            code[at + k] = draw.choice([code[at + k] ^ 1 << draw.randrange(8), draw.randrange(256)])
        if code == payload:
            continue
        tried += 1
        facts = receive(policy_path, bytes(code))
        if facts is None:
            refused_runs += 1
            continue
        accepted += 1
        bench.load(bytes(code), facts)
        bench.boundaries = boundaries(bench.cs, bytes(code), [f]) | bench.boundaries
        for _ in range(4):
            wrong = bench.run(f)
            if wrong:
                Path("/tmp/unsound.payload").write_bytes(code)
                raise SystemExit(f"UNSOUND after a change at {at + TEXT:#x} in {f[0]}: {wrong}")
    print(f"changed kernels: {tried} tried, {refused_runs} refused, {accepted} accepted and run, {bench.steps - start} instructions compared")


if __name__ == "__main__":
    a = [int(x) for x in sys.argv[1:]]
    main(*(a + [20, 1000, 58][len(a):]))
