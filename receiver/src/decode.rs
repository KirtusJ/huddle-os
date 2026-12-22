//! A decoder for the part of x86-64 that EK01 admits. Anything else is refused.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mem {
    pub base: Option<u8>,
    pub index: Option<(u8, u8)>,
    pub disp: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rm {
    Reg(u8),
    Mem(Mem),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Src {
    Reg(u8),
    Imm(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alu {
    Add,
    Or,
    And,
    Sub,
    Xor,
    Cmp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cond {
    Below,
    AtLeast,
    Equal,
    Unequal,
    AtMost,
    Above,
}

/// `wide` means a 64-bit operation. Every other result clears bits 32 to 63.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Insn {
    Alu { op: Alu, wide: bool, dst: u8, src: Src },
    CmpMem { bytes: u8, mem: Mem, imm: u64 },
    Test { wide: bool, a: u8, src: Src },
    Move { wide: bool, dst: u8, src: Src },
    Load { bytes: u8, dst: u8, mem: Mem },
    Low { bytes: u8, dst: u8, src: u8 },
    Store { bytes: u8, mem: Mem, src: Src },
    Lea { dst: u8, mem: Mem },
    Shift { left: bool, wide: bool, dst: u8, count: Src },
    Mul { wide: bool, dst: u8, a: u8, src: Src },
    Div { wide: bool, by: u8 },
    Neg { wide: bool, dst: u8 },
    Not { wide: bool, dst: u8 },
    Push(u8),
    Pop(u8),
    Jump(i64),
    Branch(Cond, i64),
    Call(i64),
    Ret,
    Iret,
    Fill { bytes: u8 },
    Copy { bytes: u8 },
    PortFill,
    PortDrain,
    In,
    Out,
    Cli,
    Sti,
    Hlt,
    Pause,
    Clock,
    FaultAddress,
    Trap,
}

struct Bytes<'a> {
    code: &'a [u8],
    at: usize,
}

impl Bytes<'_> {
    fn u8(&mut self) -> Option<u8> {
        let b = *self.code.get(self.at)?;
        self.at += 1;
        Some(b)
    }
    fn i8(&mut self) -> Option<i64> {
        Some(i64::from(self.u8()? as i8))
    }
    fn i32(&mut self) -> Option<i64> {
        let b = self.code.get(self.at..self.at + 4)?;
        self.at += 4;
        Some(i64::from(i32::from_le_bytes(b.try_into().ok()?)))
    }
    /// ModRM, SIB and displacement. Returns the reg field and the operand.
    fn modrm(&mut self, rex: u8) -> Option<(u8, Rm)> {
        let m = self.u8()?;
        let reg = m >> 3 & 7 | (rex & 4) << 1;
        let low = m & 7;
        if m >> 6 == 3 {
            return Some((reg, Rm::Reg(low | (rex & 1) << 3)));
        }
        let mode = m >> 6;
        let (mut base, mut index) = (Some(low | (rex & 1) << 3), None);
        if low == 4 {
            let s = self.u8()?;
            let i = s >> 3 & 7 | (rex & 2) << 2;
            // Index four without REX.X means no index.
            if i != 4 {
                index = Some((i, 1 << (s >> 6)));
            }
            base = Some(s & 7 | (rex & 1) << 3);
            if s & 7 == 5 && mode == 0 {
                base = None;
            }
        } else if low == 5 && mode == 0 {
            return None; // Relative to RIP. The profile uses fixed addresses.
        }
        let disp = match mode {
            0 if base.is_some() => 0,
            1 => self.i8()?,
            _ => self.i32()?,
        } as i32;
        Some((reg, Rm::Mem(Mem { base, index, disp })))
    }
}

fn condition(n: u8) -> Option<Cond> {
    Some(match n {
        2 => Cond::Below,
        3 => Cond::AtLeast,
        4 => Cond::Equal,
        5 => Cond::Unequal,
        6 => Cond::AtMost,
        7 => Cond::Above,
        _ => return None,
    })
}

fn alu(n: u8) -> Option<Alu> {
    Some(match n {
        0 => Alu::Add,
        1 => Alu::Or,
        4 => Alu::And,
        5 => Alu::Sub,
        6 => Alu::Xor,
        7 => Alu::Cmp,
        _ => return None,
    })
}

/// One instruction and its length. Relative targets stay relative.
pub fn decode(code: &[u8]) -> Option<(Insn, usize)> {
    let mut b = Bytes { code, at: 0 };
    let mut op = b.u8()?;
    // The operand-size and repeat prefixes appear only in these exact forms.
    if op == 0xf3 {
        let i = match b.u8()? {
            0xaa => Insn::Fill { bytes: 1 },
            0xab => Insn::Fill { bytes: 4 },
            0xa4 => Insn::Copy { bytes: 1 },
            0xa5 => Insn::Copy { bytes: 4 },
            0x90 => Insn::Pause,
            _ => return None,
        };
        return Some((i, 2));
    }
    let half = op == 0x66;
    if half {
        op = b.u8()?;
        if op == 0xf3 {
            return match b.u8()? {
                0x6d => Some((Insn::PortFill, 3)),
                0x6f => Some((Insn::PortDrain, 3)),
                _ => None,
            };
        }
    }
    let rex = if op >> 4 == 4 { std::mem::replace(&mut op, b.u8()?) } else { 0 };
    let wide = rex & 8 != 0;
    let long = |n: i64| if wide { n as u64 } else { n as u32 as u64 };
    let rexb = (rex & 1) << 3;
    if half && !matches!(op, 0x89 | 0xc7 | 0x83 | 0x81) {
        return None;
    }
    let i = match op {
        0x01 | 0x09 | 0x21 | 0x29 | 0x31 | 0x39 => {
            let (src, Rm::Reg(dst)) = b.modrm(rex)? else { return None };
            Insn::Alu { op: alu(op >> 3)?, wide, dst, src: Src::Reg(src) }
        }
        0x80 | 0x81 | 0x83 => {
            let (digit, rm) = b.modrm(rex & 3 | rex & 8)?;
            let digit = digit & 7;
            match rm {
                Rm::Reg(dst) if op != 0x80 && !half => {
                    let v = if op == 0x83 { b.i8()? } else { b.i32()? };
                    Insn::Alu { op: alu(digit)?, wide, dst, src: Src::Imm(long(v)) }
                }
                Rm::Mem(mem) if digit == 7 && !wide => {
                    let bytes = if op == 0x80 { 1 } else if half { 2 } else { 4 };
                    if half && op == 0x81 {
                        return None;
                    }
                    let v = if op == 0x81 { b.i32()? } else { b.i8()? };
                    let mask = u64::MAX >> (64 - 8 * u32::from(bytes));
                    Insn::CmpMem { bytes, mem, imm: v as u64 & mask }
                }
                _ => return None,
            }
        }
        0x85 => {
            let (src, Rm::Reg(a)) = b.modrm(rex)? else { return None };
            Insn::Test { wide, a, src: Src::Reg(src) }
        }
        0xf7 => {
            let (digit, Rm::Reg(r)) = b.modrm(rex & !4)? else { return None };
            match digit {
                0 if !wide => Insn::Test { wide, a: r, src: Src::Imm(b.i32()? as u32 as u64) },
                2 => Insn::Not { wide, dst: r },
                3 => Insn::Neg { wide, dst: r },
                6 => Insn::Div { wide, by: r },
                _ => return None,
            }
        }
        0x88 | 0x89 => {
            let (src, rm) = b.modrm(rex)?;
            match rm {
                Rm::Reg(dst) if op == 0x89 && !half => Insn::Move { wide, dst, src: Src::Reg(src) },
                Rm::Mem(mem) => {
                    // Without REX, registers four to seven would mean AH to BH.
                    if op == 0x88 && rex == 0 && src > 3 || op == 0x88 && wide || half && wide {
                        return None;
                    }
                    let bytes = if op == 0x88 { 1 } else if half { 2 } else if wide { 8 } else { 4 };
                    Insn::Store { bytes, mem, src: Src::Reg(src) }
                }
                _ => return None,
            }
        }
        0xc6 | 0xc7 => {
            let (0, Rm::Mem(mem)) = b.modrm(rex & !4)? else { return None };
            if op == 0xc6 && wide || half && wide {
                return None;
            }
            let (bytes, v) = if op == 0xc6 {
                (1, u64::from(b.u8()?))
            } else if half {
                (2, u64::from(u16::from_le_bytes([b.u8()?, b.u8()?])))
            } else if wide {
                (8, b.i32()? as u64)
            } else {
                (4, b.i32()? as u32 as u64)
            };
            Insn::Store { bytes, mem, src: Src::Imm(v) }
        }
        0x8b => {
            let (dst, Rm::Mem(mem)) = b.modrm(rex)? else { return None };
            Insn::Load { bytes: if wide { 8 } else { 4 }, dst, mem }
        }
        0x8d if wide => {
            let (dst, Rm::Mem(mem)) = b.modrm(rex)? else { return None };
            Insn::Lea { dst, mem }
        }
        0x69 => {
            let (dst, Rm::Reg(a)) = b.modrm(rex)? else { return None };
            Insn::Mul { wide, dst, a, src: Src::Imm(long(b.i32()?)) }
        }
        0xc1 | 0xd3 => {
            let (digit, Rm::Reg(dst)) = b.modrm(rex & !4)? else { return None };
            let left = match digit {
                4 => true,
                5 => false,
                _ => return None,
            };
            let count = if op == 0xd3 {
                Src::Reg(1)
            } else {
                let n = b.u8()?;
                if n == 0 || n >= if wide { 64 } else { 32 } {
                    return None;
                }
                Src::Imm(u64::from(n))
            };
            Insn::Shift { left, wide, dst, count }
        }
        0x50..=0x57 if rex & !1 == 0 || rex == 0x41 => Insn::Push(op & 7 | rexb),
        0x58..=0x5f if rex & !1 == 0 || rex == 0x41 => Insn::Pop(op & 7 | rexb),
        0xb8..=0xbf => {
            let v = if wide {
                let w = b.code.get(b.at..b.at + 8)?;
                b.at += 8;
                u64::from_le_bytes(w.try_into().ok()?)
            } else {
                b.i32()? as u32 as u64
            };
            Insn::Move { wide, dst: op & 7 | rexb, src: Src::Imm(v) }
        }
        0x0f => match b.u8()? {
            x @ (0xb6 | 0xb7) if !wide => {
                let bytes = x - 0xb5;
                match b.modrm(rex)? {
                    (dst, Rm::Mem(mem)) => Insn::Load { bytes, dst, mem },
                    (dst, Rm::Reg(src)) => {
                        if bytes == 1 && rex == 0 && src > 3 {
                            return None;
                        }
                        Insn::Low { bytes, dst, src }
                    }
                }
            }
            0xaf => {
                let (dst, Rm::Reg(src)) = b.modrm(rex)? else { return None };
                Insn::Mul { wide, dst, a: dst, src: Src::Reg(src) }
            }
            x @ 0x80..=0x8f if rex == 0 => Insn::Branch(condition(x - 0x80)?, b.i32()?),
            0x31 if rex == 0 => Insn::Clock,
            0x0b if rex == 0 => Insn::Trap,
            0x20 if rex == 0 && b.u8()? == 0xd0 => Insn::FaultAddress,
            _ => return None,
        },
        0xe9 if rex == 0 => Insn::Jump(b.i32()?),
        0xe8 if rex == 0 => Insn::Call(b.i32()?),
        0xc3 if rex == 0 => Insn::Ret,
        0xcf if rex == 0x48 => Insn::Iret,
        0xfa if rex == 0 => Insn::Cli,
        0xfb if rex == 0 => Insn::Sti,
        0xf4 if rex == 0 => Insn::Hlt,
        0xee if rex == 0 => Insn::Out,
        // IN writes only AL. The profile admits it with its zero extension.
        0xec if rex == 0 && b.code.get(b.at..b.at + 3)? == [0x0f, 0xb6, 0xc0] => {
            b.at += 3;
            Insn::In
        }
        _ => return None,
    };
    Some((i, b.at))
}
