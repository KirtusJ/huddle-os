//! EK01. A static receiver for the kernel text of Huddle.
//!
//! Input: the exact bytes and a policy. Output: a report, or the first
//! instruction that does not meet its obligations. The bytes are never run.
//!
//! For every path through every function this establishes, in the model of
//! `decode` and `step`:
//! * every byte belongs to one decoded, reachable instruction or to padding,
//! * control goes only to instructions of the same function, to the entry of a
//!   listed function whose argument ranges hold, or back to the caller,
//! * every load and store lies inside one permitted region,
//! * every guarded element keeps its declared maximum,
//! * preserved registers are restored and the stack has a fixed deepest point,
//! * ports and special regions are used only by functions granted them.
#![forbid(unsafe_code)]

pub mod decode;
pub mod policy;

use decode::{decode, Alu, Cond, Insn, Mem, Src};
use policy::{Function, Guard, Kind, Open, Policy};
use std::collections::{BTreeMap, BTreeSet};

const FULL: u64 = u64::MAX;
const LOW: u64 = 0xffff_ffff;
const RSP: u8 = 4;
/// Registers a function may change without restoring them.
const VOLATILE: [u8; 9] = [0, 1, 2, 6, 7, 8, 9, 10, 11];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Val {
    /// No permitted use.
    Unset,
    /// An unsigned 64-bit number in this range.
    Num(u64, u64),
    /// The value that this register had on entry.
    Saved(u8),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Flags {
    Unset,
    /// Defined, but no fact follows from a branch.
    Plain,
    Compare { wide: bool, a: u8, b: Src },
    /// Zero exactly when this register is zero.
    Zero(u8),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct State {
    r: [Val; 16],
    stack: Vec<Val>,
    flags: Flags,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub function: String,
    pub address: u64,
    pub why: String,
}

#[derive(Default, Clone, Debug)]
pub struct Report {
    pub functions: usize,
    pub instructions: usize,
    pub loads: usize,
    pub stores: usize,
    pub guarded: usize,
    pub calls: usize,
    pub branches: usize,
    /// Deepest stack in bytes for the main path, an interrupt, and both.
    pub stack: (u64, u64, u64),
    pub per_function: Vec<(String, usize, u64)>,
    /// Before the instruction at an address, a register lies in a range.
    pub facts: Vec<(u64, u8, u64, u64)>,
}

struct Walk<'a> {
    p: &'a Policy,
    f: &'a Function,
    image: &'a dyn Fn(u64, u64) -> Option<u64>,
    code: BTreeMap<u64, (Insn, u64)>,
    limits: Vec<u64>,
    heads: BTreeMap<u64, u16>,
    counted: BTreeSet<(u64, u8)>,
    report: Report,
    /// Callee entry and the depth in words at the call.
    calls: BTreeSet<(u64, u64)>,
    deepest: u64,
}

fn hull(a: Val, b: Val) -> Val {
    match (a, b) {
        (Val::Num(a, b), Val::Num(c, d)) => Val::Num(a.min(c), b.max(d)),
        (a, b) if a == b => a,
        _ => Val::Unset,
    }
}

fn mask(wide: bool) -> u64 {
    if wide { FULL } else { LOW }
}

/// All ones up to the highest bit of `x`.
fn ones(x: u64) -> u64 {
    if x == 0 { 0 } else { FULL >> x.leading_zeros() }
}

fn cut(v: (u64, u64), m: u64) -> (u64, u64) {
    if v.1 <= m { v } else { (0, m) }
}

type Step<T> = Result<T, String>;

impl<'a> Walk<'a> {
    fn num(&self, s: &State, r: u8, wide: bool) -> Step<(u64, u64)> {
        match s.r[r as usize] {
            Val::Num(a, b) => Ok(cut((a, b), mask(wide))),
            Val::Unset => Err(format!("reads register {r} before it has a value")),
            Val::Saved(_) => Err(format!("computes with the caller's register {r}")),
        }
    }
    fn src(&self, s: &State, v: Src, wide: bool) -> Step<(u64, u64)> {
        match v {
            Src::Reg(r) => self.num(s, r, wide),
            Src::Imm(k) => Ok((k, k)),
        }
    }
    fn put(&self, s: &mut State, r: u8, v: (u64, u64)) -> Step<()> {
        if r == RSP {
            return Err("writes the stack pointer".into());
        }
        s.r[r as usize] = Val::Num(v.0, v.1);
        self.forget(s, r);
        Ok(())
    }
    /// A comparison says nothing about a register that has since changed.
    fn forget(&self, s: &mut State, r: u8) {
        let stale = match s.flags {
            Flags::Compare { a, b, .. } => a == r || b == Src::Reg(r),
            Flags::Zero(a) => a == r,
            _ => false,
        };
        if stale {
            s.flags = Flags::Plain;
        }
    }
    fn address(&self, s: &State, m: Mem) -> Step<(u64, u64)> {
        let mut v = (0u128, 0u128);
        for (r, k) in m.base.map(|b| (b, 1)).into_iter().chain(m.index) {
            if r == RSP {
                return Err("addresses memory through the stack pointer".into());
            }
            let (a, b) = self.num(s, r, true)?;
            v = (v.0 + u128::from(a) * u128::from(k), v.1 + u128::from(b) * u128::from(k));
        }
        let d = i128::from(m.disp);
        let (lo, hi) = (v.0 as i128 + d, v.1 as i128 + d);
        if lo < 0 || hi > i128::from(u64::MAX) {
            return Err("address may wrap".into());
        }
        Ok((lo as u64, hi as u64))
    }
    /// A fixed start plus an index whose scale is a multiple of the width.
    fn aligned(&self, s: &State, m: Mem, g: &Guard) -> bool {
        if g.width == 1 {
            return true;
        }
        let mut fixed = i128::from(m.disp);
        let mut parts = vec![];
        parts.extend(m.base.map(|b| (b, 1)));
        parts.extend(m.index);
        for (r, k) in parts {
            match s.r[r as usize] {
                Val::Num(a, b) if a == b => fixed += i128::from(a) * i128::from(k),
                _ if u64::from(k) % g.width == 0 => {}
                _ => return false,
            }
        }
        (fixed - i128::from(g.start)).rem_euclid(i128::from(g.width)) == 0
    }
    /// The access [lo, hi + bytes) in one region this function may use.
    fn permit(&self, lo: u64, hi: u64, bytes: u64, write: bool) -> Step<()> {
        let end = hi.checked_add(bytes).ok_or("address may wrap")?;
        let what = if write { "store" } else { "load" };
        let Some(r) = self.p.regions.iter().find(|r| r.start <= lo && end <= r.end) else {
            return Err(format!("{what} of {bytes} at {lo:#x}..={hi:#x} is not inside one region"));
        };
        if write && !r.write {
            return Err(format!("store into {}, which is read-only", r.name));
        }
        if (r.open == Open::Named || r.open == Open::Sealed && write) && !self.f.may.contains(&r.name) {
            return Err(format!("{what} in {} without a grant", r.name));
        }
        Ok(())
    }
    fn load(&mut self, s: &State, m: Mem, bytes: u64) -> Step<(u64, u64)> {
        let (lo, hi) = self.address(s, m)?;
        self.permit(lo, hi, bytes, false)?;
        for g in &self.p.guards {
            if g.start <= lo && hi + bytes <= g.start + g.width * g.count && g.width == bytes && self.aligned(s, m, g) {
                return Ok((0, g.max));
            }
        }
        Ok((0, FULL >> (64 - 8 * bytes)))
    }
    fn store(&mut self, s: &State, m: Mem, bytes: u64, v: Src) -> Step<bool> {
        let (lo, hi) = self.address(s, m)?;
        self.permit(lo, hi, bytes, true)?;
        let v = match v {
            Src::Reg(r) if matches!(s.r[r as usize], Val::Saved(_)) => return Err("stores the caller's register".into()),
            v => cut(self.src(s, v, true)?, FULL >> (64 - 8 * bytes)),
        };
        let mut guarded = false;
        for g in &self.p.guards {
            let end = g.start + g.width * g.count;
            if hi + bytes <= g.start || end <= lo {
                continue;
            }
            if lo < g.start || hi + bytes > end || g.width != bytes || !self.aligned(s, m, g) {
                return Err(format!("store may split an element of {}", g.name));
            }
            if v.1 > g.max {
                return Err(format!("stores up to {} into {}, whose maximum is {}", v.1, g.name, g.max));
            }
            guarded = true;
        }
        Ok(guarded)
    }
    /// A run of bytes at rdi, written with `value` at most in each element.
    fn run(&self, s: &State, r: u8, bytes: u64, write: Option<(u64, u64)>) -> Step<(u64, u64)> {
        let (lo, hi) = self.num(s, r, true)?;
        let (_, n) = self.num(s, 1, true)?;
        let len = n.checked_mul(bytes).ok_or("length may wrap")?;
        let end = hi.checked_add(len).ok_or("address may wrap")?;
        if n > 0 {
            self.permit(lo, end - 1, 1, write.is_some())?;
            if let Some(v) = write {
                for g in &self.p.guards {
                    let apart = end <= g.start || g.start + g.width * g.count <= lo;
                    // Zero is a legal element of every guard.
                    if !apart && v != (0, 0) {
                        return Err(format!("a block write may reach {}", g.name));
                    }
                }
            }
        }
        Ok((lo, end))
    }
    fn port(&self, s: &State) -> Step<()> {
        let (lo, hi) = self.num(s, 2, false)?;
        if self.f.ports.iter().any(|&(a, b)| a <= lo && hi <= b) {
            Ok(())
        } else {
            Err(format!("uses port {lo:#x}..={hi:#x} without a grant"))
        }
    }
    fn granted(&self, what: &str) -> Step<()> {
        if self.f.may.iter().any(|m| m == what) { Ok(()) } else { Err(format!("{what} without a grant")) }
    }

    /// Restrict a state by the outcome of a branch. None means impossible.
    fn assume(&self, s: &State, c: Cond) -> Step<Option<State>> {
        let mut t = s.clone();
        let mut limit = |r: u8, wide: bool, lo: u64, hi: u64| -> bool {
            let Val::Num(a, b) = t.r[r as usize] else { return true };
            // A 32-bit comparison describes the register when it fits.
            if !wide && b > LOW {
                return true;
            }
            let (a, b) = (a.max(lo), b.min(hi));
            t.r[r as usize] = Val::Num(a, b);
            a <= b
        };
        let possible = match s.flags {
            Flags::Unset => return Err("branches on flags that no instruction set".into()),
            Flags::Plain => true,
            Flags::Zero(r) => match c {
                Cond::Equal => limit(r, false, 0, 0),
                Cond::Unequal => limit(r, false, 1, FULL),
                _ => true,
            },
            Flags::Compare { wide, a, b } => {
                let (alo, ahi) = self.num(s, a, wide)?;
                let (blo, bhi) = self.src(s, b, wide)?;
                let top = mask(wide);
                // Ranges for a, then for b.
                let (x, y) = match c {
                    Cond::Below => ((0, bhi.checked_sub(1)), (alo.checked_add(1).filter(|v| *v <= top), top)),
                    Cond::AtLeast => ((blo, Some(top)), (Some(0), ahi)),
                    Cond::AtMost => ((0, Some(bhi)), (Some(alo), top)),
                    Cond::Above => ((blo.checked_add(1).filter(|v| *v <= top).unwrap_or(FULL), if blo == top { None } else { Some(top) }), (Some(0), ahi.saturating_sub(1))),
                    Cond::Equal => ((blo, Some(bhi)), (Some(alo), ahi)),
                    Cond::Unequal => {
                        // Useful only at the end of a range.
                        let mut lo = 0;
                        let mut hi = top;
                        if blo == bhi {
                            if alo == blo { lo = alo.saturating_add(1) }
                            if ahi == blo { hi = ahi.wrapping_sub(1) }
                            if alo == ahi && alo == blo { return Ok(None) }
                        }
                        ((lo, Some(hi)), (Some(0), top))
                    }
                };
                let (Some(xh), Some(yl)) = (x.1, y.0) else { return Ok(None) };
                let mut ok = limit(a, wide, x.0, xh);
                if let Src::Reg(b) = b {
                    ok &= limit(b, wide, yl, y.1);
                } else {
                    ok &= yl <= bhi && blo <= y.1;
                }
                ok
            }
        };
        Ok(possible.then_some(t))
    }

    fn arithmetic(&self, op: Alu, wide: bool, a: (u64, u64), b: (u64, u64), same: bool) -> (u64, u64) {
        let m = mask(wide);
        let size = u128::from(m) + 1;
        match op {
            Alu::Add => {
                let (lo, hi) = (u128::from(a.0) + u128::from(b.0), u128::from(a.1) + u128::from(b.1));
                if hi < size {
                    (lo as u64, hi as u64)
                } else if lo >= size {
                    ((lo - size) as u64, (hi - size) as u64)
                } else {
                    (0, m)
                }
            }
            Alu::Sub | Alu::Cmp => {
                if same {
                    (0, 0)
                } else if a.0 >= b.1 {
                    (a.0 - b.1, a.1 - b.0)
                } else if a.1 < b.0 {
                    ((size + u128::from(a.0) - u128::from(b.1)) as u64, (size + u128::from(a.1) - u128::from(b.0)) as u64)
                } else {
                    (0, m)
                }
            }
            _ if a.0 == a.1 && b.0 == b.1 => {
                let v = match op {
                    Alu::And => a.0 & b.0,
                    Alu::Or => a.0 | b.0,
                    _ => a.0 ^ b.0,
                };
                (v, v)
            }
            Alu::And => (0, a.1.min(b.1)),
            Alu::Or => (a.0.max(b.0), ones(a.1 | b.1)),
            Alu::Xor => if same { (0, 0) } else { (0, ones(a.1 | b.1)) },
        }
    }

    fn count(&mut self, at: u64, kind: u8) {
        if self.counted.insert((at, kind)) {
            match kind {
                0 => self.report.loads += 1,
                1 => self.report.stores += 1,
                2 => self.report.guarded += 1,
                3 => self.report.calls += 1,
                _ => self.report.branches += 1,
            }
        }
    }

    /// Successor states of one instruction, with their addresses.
    fn step(&mut self, at: u64, i: Insn, next: u64, s: &State) -> Step<Vec<(u64, State)>> {
        let mut t = s.clone();
        let entry_words = if self.f.kind == Kind::Fault { 4 } else { 0 };
        match i {
            Insn::Alu { op, wide, dst, src } => {
                let (a, b) = (self.num(s, dst, wide)?, self.src(s, src, wide)?);
                if op == Alu::Cmp {
                    t.flags = Flags::Compare { wide, a: dst, b: src };
                } else {
                    let v = self.arithmetic(op, wide, a, b, src == Src::Reg(dst));
                    self.put(&mut t, dst, v)?;
                    t.flags = if wide { Flags::Plain } else { Flags::Zero(dst) };
                }
            }
            Insn::CmpMem { bytes, mem, .. } => {
                self.load(s, mem, u64::from(bytes))?;
                self.count(at, 0);
                t.flags = Flags::Plain;
            }
            Insn::Test { wide, a, src } => {
                self.num(s, a, wide)?;
                self.src(s, src, wide)?;
                let fits = self.num(s, a, true)?.1 <= mask(wide);
                t.flags = if src == Src::Reg(a) && fits {
                    // Compare with zero gives both directions.
                    Flags::Compare { wide, a, b: Src::Imm(0) }
                } else {
                    Flags::Plain
                };
            }
            Insn::Move { wide: true, dst, src: Src::Reg(src) } => {
                if dst == RSP || src == RSP {
                    return Err("copies the stack pointer".into());
                }
                if s.r[src as usize] == Val::Unset {
                    return Err(format!("copies register {src} before it has a value"));
                }
                t.r[dst as usize] = s.r[src as usize];
                self.forget(&mut t, dst);
            }
            Insn::Move { wide, dst, src } => {
                let v = self.src(s, src, wide)?;
                self.put(&mut t, dst, v)?;
            }
            Insn::Load { bytes, dst, mem } => {
                // A fault entry may read the frame that the processor pushed.
                if self.f.kind == Kind::Fault && mem.base == Some(RSP) && mem.index.is_none() && s.stack.is_empty() {
                    if bytes != 8 || mem.disp < 0 || mem.disp % 8 != 0 || i64::from(mem.disp) >= 8 * entry_words {
                        return Err("reads outside the fault frame".into());
                    }
                    self.put(&mut t, dst, (0, FULL))?;
                } else {
                    let v = self.load(s, mem, u64::from(bytes))?;
                    self.put(&mut t, dst, v)?;
                }
                self.count(at, 0);
            }
            Insn::Low { bytes, dst, src } => {
                let v = cut(self.num(s, src, true)?, FULL >> (64 - 8 * u32::from(bytes)));
                self.put(&mut t, dst, v)?;
            }
            Insn::Store { bytes, mem, src } => {
                let guarded = self.store(s, mem, u64::from(bytes), src)?;
                self.count(at, 1);
                if guarded {
                    self.count(at, 2);
                }
            }
            Insn::Lea { dst, mem } => {
                let v = self.address(s, mem).unwrap_or((0, FULL));
                for r in mem.base.into_iter().chain(mem.index.map(|x| x.0)) {
                    self.num(s, r, true)?;
                }
                self.put(&mut t, dst, v)?;
            }
            Insn::Shift { left, wide, dst, count } => {
                let a = self.num(s, dst, wide)?;
                let top = if wide { 63 } else { 31 };
                let (c, d) = match self.src(s, count, true)? {
                    (c, d) if d <= top => (c, d),
                    _ => (0, top),
                };
                let v = if !left {
                    (a.0 >> d, a.1 >> c)
                } else if u128::from(a.1) << d <= u128::from(mask(wide)) {
                    (a.0 << c, a.1 << d)
                } else {
                    (0, mask(wide))
                };
                self.put(&mut t, dst, v)?;
                // A zero count leaves the flags alone. Do not rely on them.
                t.flags = Flags::Plain;
            }
            Insn::Mul { wide, dst, a, src } => {
                let (a, b) = (self.num(s, a, wide)?, self.src(s, src, wide)?);
                let hi = u128::from(a.1) * u128::from(b.1);
                let v = if hi <= u128::from(mask(wide)) { (a.0 * b.0, hi as u64) } else { (0, mask(wide)) };
                self.put(&mut t, dst, v)?;
                t.flags = Flags::Plain;
            }
            Insn::Div { wide, by } => {
                let (a, d, h) = (self.num(s, 0, wide)?, self.num(s, by, wide)?, self.num(s, 2, wide)?);
                if d.0 == 0 {
                    return Err("may divide by zero".into());
                }
                if h != (0, 0) {
                    return Err("divides without clearing the high half".into());
                }
                self.put(&mut t, 0, (a.0 / d.1, a.1 / d.0))?;
                self.put(&mut t, 2, (0, (d.1 - 1).min(a.1)))?;
                t.flags = Flags::Plain;
            }
            Insn::Neg { wide, dst } => {
                let a = self.num(s, dst, wide)?;
                let v = self.arithmetic(Alu::Sub, wide, (0, 0), a, false);
                self.put(&mut t, dst, v)?;
                t.flags = Flags::Plain;
            }
            Insn::Not { wide, dst } => {
                let a = self.num(s, dst, wide)?;
                self.put(&mut t, dst, (mask(wide) - a.1, mask(wide) - a.0))?;
            }
            Insn::Push(r) => {
                if r == RSP || s.r[r as usize] == Val::Unset {
                    return Err(format!("pushes register {r} before it has a value"));
                }
                t.stack.push(s.r[r as usize]);
                self.deepest = self.deepest.max(t.stack.len() as u64);
            }
            Insn::Pop(r) => {
                if r == RSP {
                    return Err("pops the stack pointer".into());
                }
                t.r[r as usize] = t.stack.pop().ok_or("pops an empty stack")?;
                self.forget(&mut t, r);
            }
            Insn::Jump(d) => {
                self.count(at, 4);
                return Ok(vec![(self.target(next, d)?, t)]);
            }
            Insn::Branch(c, d) => {
                self.count(at, 4);
                let to = self.target(next, d)?;
                let not = match c {
                    Cond::Below => Cond::AtLeast,
                    Cond::AtLeast => Cond::Below,
                    Cond::Equal => Cond::Unequal,
                    Cond::Unequal => Cond::Equal,
                    Cond::AtMost => Cond::Above,
                    Cond::Above => Cond::AtMost,
                };
                let mut out = vec![];
                out.extend(self.assume(s, c)?.map(|t| (to, t)));
                out.extend(self.assume(s, not)?.map(|t| (next, t)));
                return Ok(out);
            }
            Insn::Call(d) => {
                self.count(at, 3);
                let to = next.wrapping_add(d as u64);
                let g = self.p.functions.get(&to).ok_or_else(|| format!("calls {to:#x}, which is no entry"))?;
                if matches!(g.kind, Kind::Interrupt | Kind::Fault) {
                    return Err(format!("calls {}, an entry for the processor", g.name));
                }
                for &(r, lo, hi) in &g.args {
                    let (a, b) = self.num(s, r, true).map_err(|e| format!("calls {}: {e}", g.name))?;
                    if a < lo || b > hi {
                        return Err(format!("calls {} with register {r} in {a:#x}..={b:#x}, wanted {lo:#x}..={hi:#x}", g.name));
                    }
                }
                if g.kind == Kind::Gate {
                    self.granted("gate")?;
                    // The program will read rsi bytes at rdi and nothing else.
                    let (lo, hi) = self.num(s, 7, true)?;
                    let (_, n) = self.num(s, 6, true)?;
                    if n > 0 {
                        self.permit(lo, hi.checked_add(n - 1).ok_or("address may wrap")?, 1, false)?;
                    }
                }
                self.calls.insert((to, s.stack.len() as u64));
                if g.kind == Kind::NoReturn {
                    return Ok(vec![]);
                }
                for r in VOLATILE {
                    t.r[r as usize] = Val::Unset;
                }
                for &(r, lo, hi) in &g.outs {
                    t.r[r as usize] = Val::Num(lo, hi);
                }
                t.flags = Flags::Unset;
            }
            Insn::Ret | Insn::Iret => {
                let wanted = if i == Insn::Ret { Kind::Plain } else { Kind::Interrupt };
                if self.f.kind != wanted {
                    return Err(format!("returns from a function of kind {:?}", self.f.kind));
                }
                if !s.stack.is_empty() {
                    return Err(format!("returns with {} words on the stack", s.stack.len()));
                }
                for r in 0..16u8 {
                    let keep = r != RSP && (i == Insn::Iret || !VOLATILE.contains(&r));
                    if keep && s.r[r as usize] != Val::Saved(r) {
                        return Err(format!("returns without restoring register {r}"));
                    }
                }
                for &(r, lo, hi) in &self.f.outs {
                    let (a, b) = self.num(s, r, true)?;
                    if a < lo || b > hi {
                        return Err(format!("returns register {r} in {a:#x}..={b:#x}, promised {lo:#x}..={hi:#x}"));
                    }
                }
                return Ok(vec![]);
            }
            Insn::Fill { bytes } => {
                let v = cut(self.num(s, 0, true)?, FULL >> (64 - 8 * u32::from(bytes)));
                let to = self.run(s, 7, u64::from(bytes), Some(v))?;
                self.count(at, 1);
                self.put(&mut t, 7, to)?;
                self.put(&mut t, 1, (0, 0))?;
            }
            Insn::Copy { bytes } => {
                let from = self.run(s, 6, u64::from(bytes), None)?;
                let to = self.run(s, 7, u64::from(bytes), Some((0, FULL)))?;
                self.count(at, 0);
                self.count(at, 1);
                self.put(&mut t, 6, from)?;
                self.put(&mut t, 7, to)?;
                self.put(&mut t, 1, (0, 0))?;
            }
            Insn::PortFill => {
                self.port(s)?;
                let to = self.run(s, 7, 2, Some((0, FULL)))?;
                self.count(at, 1);
                self.put(&mut t, 7, to)?;
                self.put(&mut t, 1, (0, 0))?;
            }
            Insn::PortDrain => {
                self.port(s)?;
                let from = self.run(s, 6, 2, None)?;
                self.count(at, 0);
                self.put(&mut t, 6, from)?;
                self.put(&mut t, 1, (0, 0))?;
            }
            Insn::In => {
                self.port(s)?;
                self.put(&mut t, 0, (0, 255))?;
            }
            Insn::Out => {
                self.port(s)?;
                self.num(s, 0, true)?;
            }
            Insn::Cli => self.granted("cli")?,
            Insn::Sti => self.granted("sti")?,
            Insn::Hlt => self.granted("hlt")?,
            Insn::Pause => {}
            Insn::Clock => {
                self.put(&mut t, 0, (0, LOW))?;
                self.put(&mut t, 2, (0, LOW))?;
            }
            Insn::FaultAddress => {
                self.granted("fault_address")?;
                self.put(&mut t, 0, (0, FULL))?;
            }
            Insn::Trap => return Err("a trap is reachable".into()),
        }
        Ok(vec![(next, t)])
    }

    fn target(&self, next: u64, d: i64) -> Step<u64> {
        let to = next.wrapping_add(d as u64);
        if self.code.contains_key(&to) { Ok(to) } else { Err(format!("jumps to {to:#x}, which starts no instruction here")) }
    }

    /// Is every machine state that `a` describes also one of `b`?
    fn within(a: &State, b: &State) -> bool {
        let val = |a: &Val, b: &Val| match (*a, *b) {
            (_, Val::Unset) => true,
            (Val::Num(a, b), Val::Num(c, d)) => c <= a && b <= d,
            (a, b) => a == b,
        };
        a.stack.len() == b.stack.len()
            && a.r.iter().zip(&b.r).all(|(a, b)| val(a, b))
            && a.stack.iter().zip(&b.stack).all(|(a, b)| val(a, b))
            && (a.flags == b.flags || b.flags == Flags::Unset || b.flags == Flags::Plain && a.flags != Flags::Unset)
    }

    /// At the head of a loop, move a bound that keeps growing to the next
    /// number that the code or the policy mentions. A register that the loop
    /// never writes keeps the hull of what came in.
    fn widen(&self, at: u64, old: &State, new: &State) -> State {
        let mut t = new.clone();
        let Some(written) = self.heads.get(&at) else { return t };
        for (r, (o, n)) in old.r.iter().zip(t.r.iter_mut()).enumerate() {
            if let (true, Val::Num(a, b), Val::Num(c, d)) = (written >> r & 1 == 1, *o, *n) {
                let lo = if c < a { *self.limits.iter().rev().find(|&&l| l <= c).unwrap_or(&0) } else { c };
                let hi = if d > b { *self.limits.iter().find(|&&l| l >= d).unwrap_or(&FULL) } else { d };
                *n = Val::Num(lo, hi);
            }
        }
        t
    }

    /// Loop heads, with the registers that the loop may write.
    fn find_heads(&mut self) {
        let mut ends: BTreeMap<u64, u64> = BTreeMap::new();
        for (&at, &(i, next)) in &self.code {
            if let Insn::Jump(d) | Insn::Branch(_, d) = i {
                let to = next.wrapping_add(d as u64);
                if to <= at {
                    let e = ends.entry(to).or_default();
                    *e = at.max(*e);
                }
            }
        }
        for (head, end) in ends {
            let mut written = 0u16;
            for (i, _) in self.code.range(head..=end).map(|c| c.1) {
                written |= match *i {
                    Insn::Alu { op: Alu::Cmp, .. } => 0,
                    Insn::Alu { dst, .. }
                    | Insn::Move { dst, .. }
                    | Insn::Load { dst, .. }
                    | Insn::Low { dst, .. }
                    | Insn::Lea { dst, .. }
                    | Insn::Shift { dst, .. }
                    | Insn::Mul { dst, .. }
                    | Insn::Neg { dst, .. }
                    | Insn::Not { dst, .. }
                    | Insn::Pop(dst) => 1 << dst,
                    Insn::Div { .. } | Insn::Clock => 1 | 1 << 2,
                    Insn::In | Insn::FaultAddress => 1,
                    Insn::Call(_) => VOLATILE.iter().fold(0, |m, r| m | 1 << r),
                    Insn::Fill { .. } | Insn::PortFill => 1 << 1 | 1 << 7,
                    Insn::Copy { .. } => 1 << 1 | 1 << 6 | 1 << 7,
                    Insn::PortDrain => 1 << 1 | 1 << 6,
                    _ => 0,
                };
            }
            self.heads.insert(head, written);
        }
    }

    fn solve(&mut self) -> Result<(), Refusal> {
        let refuse = |at: u64, why: String| Refusal { function: self.f.name.clone(), address: at, why };
        // Decode first. Later checks may assume that every boundary is known.
        let mut at = self.f.entry;
        while at < self.f.end {
            let bytes: Vec<u8> = (at..self.f.end.min(at + 15)).map_while(|a| (self.image)(a, 1).map(|b| b as u8)).collect();
            let (i, n) = decode(&bytes).ok_or_else(|| refuse(at, format!("not in the profile: {:02x?}", &bytes[..bytes.len().min(8)])))?;
            let next = at + n as u64;
            if next > self.f.end {
                return Err(refuse(at, "runs past the end of the function".into()));
            }
            self.code.insert(at, (i, next));
            at = next;
        }
        // Bounds worth trying when a loop does not settle.
        let mut limits = BTreeSet::from([0, 1, 0xff, 0xffff, 0x7fff_ffff, LOW, FULL]);
        for (i, _) in self.code.values() {
            let k = match i {
                Insn::Alu { src: Src::Imm(k), .. } | Insn::Move { src: Src::Imm(k), .. } => *k,
                _ => continue,
            };
            limits.extend([k.saturating_sub(1), k, k.saturating_add(1)]);
        }
        limits.extend(self.p.guards.iter().flat_map(|g| [g.max, g.max.saturating_add(1), g.count - 1, g.count]));
        self.limits = limits.into_iter().collect();

        self.find_heads();

        let mut first = State { r: [Val::Unset; 16], stack: vec![], flags: Flags::Unset };
        for r in 0..16u8 {
            if r != RSP && (matches!(self.f.kind, Kind::Interrupt) || !VOLATILE.contains(&r) && self.f.kind == Kind::Plain) {
                first.r[r as usize] = Val::Saved(r);
            }
        }
        for &(r, lo, hi) in &self.f.args {
            first.r[r as usize] = Val::Num(lo, hi);
        }
        // First, look for a description of every point that covers all paths.
        let mut seen: BTreeMap<u64, (State, u32)> = BTreeMap::new();
        let mut work = vec![(self.f.entry, first.clone())];
        while let Some((at, s)) = work.pop() {
            let s = match seen.get(&at) {
                None => s,
                Some((old, visits)) => {
                    if old.stack.len() != s.stack.len() {
                        return Err(refuse(at, "is reached with two stack depths".into()));
                    }
                    let mut j = old.clone();
                    j.r.iter_mut().zip(&s.r).chain(j.stack.iter_mut().zip(&s.stack)).for_each(|(a, b)| *a = hull(*a, *b));
                    if j.flags != s.flags {
                        j.flags = if j.flags == Flags::Unset || s.flags == Flags::Unset { Flags::Unset } else { Flags::Plain };
                    }
                    if j == *old {
                        continue;
                    }
                    if *visits > 5000 {
                        return Err(refuse(at, "no bound settles here".into()));
                    }
                    if *visits > 4 { self.widen(at, old, &j) } else { j }
                }
            };
            let visits = seen.get(&at).map_or(0, |v| v.1) + 1;
            seen.insert(at, (s.clone(), visits));
            let Some(&(i, next)) = self.code.get(&at) else {
                return Err(refuse(at, "falls past the end of the function".into()));
            };
            let out = self.step(at, i, next, &s).map_err(|e| refuse(at, format!("{e} [{i:?}]")))?;
            work.extend(out);
        }
        if let Some(at) = self.code.keys().find(|a| !seen.contains_key(a)) {
            return Err(refuse(*at, "cannot be reached, so nothing about it was checked".into()));
        }
        // Then check it, whatever way it was found. It covers the entry, and one
        // step from any covered state is permitted and leads to a covered state.
        (self.calls, self.counted, self.report, self.deepest) = Default::default();
        if !Self::within(&first, &seen[&self.f.entry].0) {
            return Err(refuse(self.f.entry, "the description does not cover the entry".into()));
        }
        for (&at, (s, _)) in &seen {
            let (i, next) = self.code[&at];
            for (to, t) in self.step(at, i, next, s).map_err(|e| refuse(at, format!("{e} [{i:?}]")))? {
                if !seen.get(&to).is_some_and(|(u, _)| Self::within(&t, u)) {
                    return Err(refuse(at, format!("a step to {to:#x} leaves the description")));
                }
            }
        }
        self.report.instructions = self.code.len();
        for (&at, (s, _)) in &seen {
            for (r, v) in s.r.iter().enumerate() {
                if let Val::Num(lo, hi) = *v {
                    self.report.facts.push((at, r as u8, lo, hi));
                }
            }
        }
        Ok(())
    }
}

/// The loaded image: consecutive bytes from one address.
pub struct Image<'a> {
    pub at: u64,
    pub bytes: &'a [u8],
}

impl Image<'_> {
    /// A little-endian element, when it lies inside.
    pub fn read(&self, at: u64, width: u64) -> Option<u64> {
        let i = usize::try_from(at.checked_sub(self.at)?).ok()?;
        let b = self.bytes.get(i..i.checked_add(width as usize)?)?;
        Some(b.iter().rev().fold(0, |v, &b| v << 8 | u64::from(b)))
    }
}

pub fn check(p: &Policy, image: &Image<'_>) -> Result<Report, Refusal> {
    let global = |at: u64, why: String| Refusal { function: "-".into(), address: at, why };
    // Functions tile the text. Only INT3 lies between them.
    let mut at = p.text.0;
    for f in p.functions.values() {
        for a in at..f.entry {
            if image.read(a, 1) != Some(0xcc) {
                return Err(global(a, "a byte belongs to no function".into()));
            }
        }
        if f.entry < at || f.end <= f.entry || f.end > p.text.1 {
            return Err(global(f.entry, format!("{} overlaps or leaves the text", f.name)));
        }
        at = f.end;
    }
    if at != p.text.1 {
        return Err(global(at, "bytes after the last function".into()));
    }
    if p.regions.iter().any(|r| r.write && r.start < p.text.1 && p.text.0 < r.end) {
        return Err(global(p.text.0, "the policy makes the text writable".into()));
    }
    // A table in the image is read once here. Elsewhere memory starts at zero,
    // which every guard admits.
    for g in &p.guards {
        let inside = p.regions.iter().find(|r| r.start <= g.start && g.start + g.width * g.count <= r.end);
        match inside {
            None => return Err(global(g.start, format!("guard {} is not inside one region", g.name))),
            Some(r) if !r.write => {
                for i in 0..g.count {
                    let a = g.start + i * g.width;
                    match image.read(a, g.width) {
                        Some(v) if v <= g.max => {}
                        v => return Err(global(a, format!("{}[{i}] is {v:x?}, maximum {}", g.name, g.max))),
                    }
                }
            }
            Some(_) => {}
        }
    }

    let mut total = Report::default();
    let mut graph: BTreeMap<u64, (u64, BTreeSet<(u64, u64)>)> = BTreeMap::new();
    let read = |a: u64, n: u64| image.read(a, n);
    for f in p.functions.values() {
        let mut w = Walk {
            p,
            f,
            image: &read,
            code: BTreeMap::new(),
            limits: vec![],
            heads: BTreeMap::new(),
            counted: BTreeSet::new(),
            report: Report::default(),
            calls: BTreeSet::new(),
            deepest: 0,
        };
        if f.kind == Kind::Gate {
            let exact: Option<Vec<u8>> = (f.entry..f.end).map(|a| read(a, 1).map(|b| b as u8)).collect();
            if f.literal.is_none() || exact != f.literal {
                return Err(Refusal { function: f.name.clone(), address: f.entry, why: "the gate differs from its literal".into() });
            }
            // One return address for the program. It pushes nothing.
            w.deepest = 1;
        } else {
            w.solve()?;
        }
        total.functions += 1;
        total.instructions += w.report.instructions;
        total.loads += w.report.loads;
        total.stores += w.report.stores;
        total.guarded += w.report.guarded;
        total.calls += w.report.calls;
        total.branches += w.report.branches;
        total.facts.append(&mut w.report.facts);
        graph.insert(f.entry, (w.deepest, w.calls));
        total.per_function.push((f.name.clone(), w.report.instructions, 0));
    }

    // Depth in words, without the return address. A cycle has no bound.
    fn depth(at: u64, g: &BTreeMap<u64, (u64, BTreeSet<(u64, u64)>)>, done: &mut BTreeMap<u64, Option<u64>>) -> Option<u64> {
        if let Some(d) = done.get(&at) {
            return *d;
        }
        done.insert(at, None);
        let (own, calls) = &g[&at];
        let mut d = *own;
        for (to, here) in calls {
            d = d.max(here + 1 + depth(*to, g, done)?);
        }
        done.insert(at, Some(d));
        Some(d)
    }
    let mut done = BTreeMap::new();
    let (mut main, mut interrupt) = (0, 0);
    for (n, f) in p.functions.values().enumerate() {
        let d = depth(f.entry, &graph, &mut done).ok_or_else(|| global(f.entry, format!("{} can call itself", f.name)))?;
        total.per_function[n].2 = 8 * d;
        match f.kind {
            Kind::Interrupt => interrupt = interrupt.max(8 * d),
            // A fault never returns, so it may use what is left.
            Kind::Fault => {}
            _ => main = main.max(8 * d),
        }
    }
    // An interrupt handler runs with interrupts off, and must stay that way.
    for f in p.functions.values().filter(|f| f.kind == Kind::Interrupt) {
        let mut todo = vec![f.entry];
        let mut seen = BTreeSet::new();
        while let Some(a) = todo.pop() {
            if seen.insert(a) {
                let g = &p.functions[&a];
                if g.may.iter().any(|m| m == "sti" || m == "hlt") {
                    return Err(global(a, format!("{} reaches {}, which may enable interrupts", f.name, g.name)));
                }
                todo.extend(graph[&a].1.iter().map(|c| c.0));
            }
        }
    }
    // Five words from the processor, after aligning the stack to sixteen.
    let both = main + interrupt + 5 * 8 + 8;
    if both > p.stack {
        return Err(global(0, format!("needs {both} bytes of stack, has {}", p.stack)));
    }
    total.stack = (main, interrupt, both);
    Ok(total)
}
