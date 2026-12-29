//! Turns x86-64 machine code into `Insn`.

use crate::memory::{Fault, Memory};
use crate::sse::Vop;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alu {
    Add,
    Or,
    Adc,
    Sbb,
    And,
    Sub,
    Xor,
    Cmp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shift {
    Rol,
    Ror,
    Shl,
    Shr,
    Sar,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bit {
    Test,
    Set,
    Reset,
    Flip,
}

/// What to do. `a` is the destination, `b` the source, unless said otherwise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Alu(Alu),
    Test,
    Mov,
    Movzx,
    Movsx,
    Lea,
    Xchg,
    Xadd,
    Cmpxchg,
    Not,
    Neg,
    Inc,
    Dec,
    /// rdx:rax by `a`
    Mul,
    Imul1,
    Div,
    Idiv,
    /// `a` = `b` * `c`
    Imul,
    Shift(Shift),
    /// bits come from `b`, the count from `c`
    Shld,
    Shrd,
    Bit(Bit),
    Bsf,
    Bsr,
    Bswap,
    /// cbw, cwde, cdqe
    WidenA,
    /// cwd, cdq, cqo
    SignToD,
    Push,
    Pop,
    Leave,
    Call,
    Jmp,
    Ret,
    Jcc,
    Setcc,
    Cmov,
    Movs,
    Stos,
    Nop,
    Rdtsc,
    Clc,
    Stc,
    Cmc,
    Cld,
    Std,
    /// a vector register or memory gets `vop(a, b, imm)`
    Vector(Vop),
    /// a whole 16-byte move
    VMov,
    /// the low `size` bytes of `b` to vector `a`, the rest zero
    VLoad,
    /// the low `size` bytes of vector `b` to `a`
    VStore,
    /// the low `size` bytes of vector `b` to vector `a`, the rest kept
    VMerge,
    Pinsrw,
    Pextrw,
    Pmovmskb,
}

pub const NONE: u8 = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Address {
    pub base: u8,
    pub index: u8,
    pub scale: u8,
    pub offset: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Loc {
    None,
    /// an ordinary or a vector register, depending on the instruction
    Reg(u8),
    /// ah, ch, dh, bh
    High(u8),
    Mem(Address),
    Imm(u64),
}

#[derive(Clone, Copy, Debug)]
pub struct Insn {
    pub op: Op,
    pub a: Loc,
    pub b: Loc,
    pub c: Loc,
    pub size: u8,
    /// the source's size for movzx and movsx
    pub from: u8,
    /// condition for jcc, setcc, cmovcc
    pub cc: u8,
    pub imm: u8,
    pub rep: bool,
    pub len: u8,
}

pub enum DecodeError {
    Fault(Fault),
    Unsupported,
}

struct Reader<'a> {
    mem: &'a Memory,
    start: u64,
    len: u8,
}

type R<T> = Result<T, DecodeError>;
const NO: DecodeError = DecodeError::Unsupported;

impl Reader<'_> {
    fn u8(&mut self) -> R<u8> {
        if self.len == 15 {
            return Err(NO);
        }
        let b = self.mem.r8(self.start.wrapping_add(self.len as u64)).map_err(DecodeError::Fault)?;
        self.len += 1;
        Ok(b)
    }

    fn i8(&mut self) -> R<u64> {
        Ok(self.u8()? as i8 as u64)
    }

    fn u16(&mut self) -> R<u64> {
        Ok(self.u8()? as u64 | (self.u8()? as u64) << 8)
    }

    fn i32(&mut self) -> R<u64> {
        let v = self.u16()? | self.u16()? << 16;
        Ok(v as i32 as u64)
    }

    /// An immediate of at most 4 bytes, sign-extended.
    fn imm(&mut self, size: u8) -> R<u64> {
        match size {
            1 => self.i8(),
            2 => Ok(self.u16()? as i16 as u64),
            _ => self.i32(),
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Pre {
    Plain,
    P66,
    F2,
    F3,
}

struct ModRm {
    /// the register field with its REX bit
    reg: u8,
    /// the register field without it
    group: u8,
    rm: Loc,
}

struct Decoder<'a> {
    r: Reader<'a>,
    rex: Option<u8>,
    pre: Pre,
    p66: bool,
    rip_relative: bool,
}

pub fn decode(mem: &Memory, rip: u64) -> R<Insn> {
    let mut d = Decoder {
        r: Reader { mem, start: rip, len: 0 },
        rex: None,
        pre: Pre::Plain,
        p66: false,
        rip_relative: false,
    };
    let mut i = d.insn()?;
    i.len = d.r.len;
    let next = rip.wrapping_add(i.len as u64);
    if d.rip_relative {
        for loc in [&mut i.a, &mut i.b] {
            if let Loc::Mem(m) = loc {
                m.offset = m.offset.wrapping_add(next);
            }
        }
    }
    if matches!(i.op, Op::Jcc | Op::Jmp | Op::Call)
        && let Loc::Imm(v) = &mut i.a
    {
        *v = v.wrapping_add(next);
    }
    Ok(i)
}

fn new(op: Op, size: u8, a: Loc, b: Loc) -> Insn {
    Insn { op, a, b, c: Loc::None, size, from: 0, cc: 0, imm: 0, rep: false, len: 0 }
}

const ALU: [Alu; 8] =
    [Alu::Add, Alu::Or, Alu::Adc, Alu::Sbb, Alu::And, Alu::Sub, Alu::Xor, Alu::Cmp];

impl Decoder<'_> {
    fn rex(&self, bit: u8) -> u8 {
        (self.rex.unwrap_or(0) >> bit & 1) << 3
    }

    fn wide(&self) -> bool {
        self.rex.unwrap_or(0) & 8 != 0
    }

    /// The operand size for an instruction whose size may vary.
    fn size(&self) -> u8 {
        if self.wide() {
            8
        } else if self.p66 {
            2
        } else {
            4
        }
    }

    fn reg(&self, n: u8, size: u8) -> Loc {
        if size == 1 && self.rex.is_none() && (4..8).contains(&n) { Loc::High(n - 4) } else { Loc::Reg(n) }
    }

    fn modrm(&mut self, size: u8) -> R<ModRm> {
        let b = self.r.u8()?;
        let (mode, group, low) = (b >> 6, b >> 3 & 7, b & 7);
        let reg = group | self.rex(2);
        if mode == 3 {
            return Ok(ModRm { reg, group, rm: self.reg(low | self.rex(0), size) });
        }
        let mut m = Address { base: low | self.rex(0), index: NONE, scale: 0, offset: 0 };
        let mut wide_offset = mode == 2;
        if low == 4 {
            let s = self.r.u8()?;
            m.scale = s >> 6;
            m.index = (s >> 3 & 7) | self.rex(1);
            if m.index == 4 {
                m.index = NONE;
            }
            m.base = (s & 7) | self.rex(0);
            if s & 7 == 5 && mode == 0 {
                m.base = NONE;
                wide_offset = true;
            }
        } else if low == 5 && mode == 0 {
            m.base = NONE;
            wide_offset = true;
            self.rip_relative = true;
        }
        if mode == 1 {
            m.offset = self.r.i8()?;
        } else if wide_offset {
            m.offset = self.r.i32()?;
        }
        Ok(ModRm { reg, group, rm: Loc::Mem(m) })
    }

    fn insn(&mut self) -> R<Insn> {
        let mut op;
        let mut lock = false;
        loop {
            op = self.r.u8()?;
            match op {
                0x66 => self.p66 = true,
                0xF2 => self.pre = Pre::F2,
                0xF3 => self.pre = Pre::F3,
                0xF0 => lock = true,
                0x2E | 0x36 | 0x3E | 0x26 => {}
                0x64 | 0x65 | 0x67 => return Err(NO),
                0x40..=0x4F => {
                    self.rex = Some(op & 15);
                    op = self.r.u8()?;
                    break;
                }
                _ => break,
            }
        }
        if self.pre == Pre::Plain && self.p66 {
            self.pre = Pre::P66;
        }
        let i = if op == 0x0F { self.two()? } else { self.one(op)? };
        if lock && !matches!(i.a, Loc::Mem(_)) {
            return Err(NO);
        }
        Ok(i)
    }

    fn one(&mut self, op: u8) -> R<Insn> {
        let v = if op & 1 == 0 { 1 } else { self.size() };
        let low = (op & 7) | self.rex(0);
        // Only string instructions, nop and ret take a repeat prefix here.
        if matches!(self.pre, Pre::F2 | Pre::F3)
            && !matches!(op, 0x90 | 0xA4 | 0xA5 | 0xAA | 0xAB | 0xC3 | 0xE8 | 0xE9 | 0x70..=0x7F | 0xFF)
        {
            return Err(NO);
        }
        Ok(match op {
            0x00..=0x3F if op & 7 < 6 => {
                let alu = Op::Alu(ALU[(op >> 3) as usize]);
                match op & 7 {
                    0 | 1 => {
                        let m = self.modrm(v)?;
                        new(alu, v, m.rm, self.reg(m.reg, v))
                    }
                    2 | 3 => {
                        let m = self.modrm(v)?;
                        new(alu, v, self.reg(m.reg, v), m.rm)
                    }
                    _ => new(alu, v, Loc::Reg(0), Loc::Imm(self.r.imm(v)?)),
                }
            }
            0x50..=0x57 if !self.p66 => new(Op::Push, 8, Loc::None, Loc::Reg(low)),
            0x58..=0x5F if !self.p66 => new(Op::Pop, 8, Loc::Reg(low), Loc::None),
            0x63 => {
                let m = self.modrm(4)?;
                let mut i = new(Op::Movsx, self.size(), Loc::Reg(m.reg), m.rm);
                i.from = i.size.min(4);
                i
            }
            0x68 if !self.p66 => new(Op::Push, 8, Loc::None, Loc::Imm(self.r.i32()?)),
            0x6A if !self.p66 => new(Op::Push, 8, Loc::None, Loc::Imm(self.r.i8()?)),
            0x69 | 0x6B => {
                let size = self.size();
                let m = self.modrm(size)?;
                let mut i = new(Op::Imul, size, Loc::Reg(m.reg), m.rm);
                i.c = Loc::Imm(self.r.imm(if op == 0x6B { 1 } else { size })?);
                i
            }
            0x70..=0x7F => {
                let mut i = new(Op::Jcc, 8, Loc::Imm(self.r.i8()?), Loc::None);
                i.cc = op & 15;
                i
            }
            0x80 | 0x81 | 0x83 => {
                let m = self.modrm(v)?;
                let imm = self.r.imm(if op == 0x81 { v } else { 1 })?;
                new(Op::Alu(ALU[m.group as usize]), v, m.rm, Loc::Imm(imm))
            }
            0x84..=0x89 => {
                let m = self.modrm(v)?;
                let what = [Op::Test, Op::Xchg, Op::Mov][(op as usize - 0x84) / 2];
                new(what, v, m.rm, self.reg(m.reg, v))
            }
            0x8A | 0x8B => {
                let m = self.modrm(v)?;
                new(Op::Mov, v, self.reg(m.reg, v), m.rm)
            }
            0x8D => {
                let size = self.size();
                let m = self.modrm(size)?;
                if !matches!(m.rm, Loc::Mem(_)) {
                    return Err(NO);
                }
                new(Op::Lea, size, Loc::Reg(m.reg), m.rm)
            }
            0x8F if !self.p66 => {
                let m = self.modrm(8)?;
                if m.group != 0 {
                    return Err(NO);
                }
                new(Op::Pop, 8, m.rm, Loc::None)
            }
            0x90 if low == 0 => new(Op::Nop, 0, Loc::None, Loc::None),
            0x90..=0x97 => new(Op::Xchg, self.size(), Loc::Reg(low), Loc::Reg(0)),
            0x98 => new(Op::WidenA, self.size(), Loc::None, Loc::None),
            0x99 => new(Op::SignToD, self.size(), Loc::None, Loc::None),
            0xA4 | 0xA5 | 0xAA | 0xAB => {
                if self.pre == Pre::F2 {
                    return Err(NO);
                }
                let what = if op < 0xA8 { Op::Movs } else { Op::Stos };
                let mut i = new(what, v, Loc::None, Loc::None);
                i.rep = self.pre == Pre::F3;
                i
            }
            0xA8 | 0xA9 => new(Op::Test, v, Loc::Reg(0), Loc::Imm(self.r.imm(v)?)),
            0xB0..=0xB7 => new(Op::Mov, 1, self.reg(low, 1), Loc::Imm(self.r.i8()?)),
            0xB8..=0xBF => {
                let size = self.size();
                let mut imm = self.r.imm(size)?;
                if size == 8 {
                    imm = imm & 0xFFFF_FFFF | self.r.i32()? << 32;
                }
                new(Op::Mov, size, Loc::Reg(low), Loc::Imm(imm))
            }
            0xC0 | 0xC1 | 0xD0..=0xD3 => {
                let m = self.modrm(v)?;
                let count = match op {
                    0xC0 | 0xC1 => Loc::Imm(self.r.u8()? as u64),
                    0xD0 | 0xD1 => Loc::Imm(1),
                    _ => Loc::Reg(1),
                };
                let s = match m.group {
                    0 => Shift::Rol,
                    1 => Shift::Ror,
                    4 | 6 => Shift::Shl,
                    5 => Shift::Shr,
                    7 => Shift::Sar,
                    _ => return Err(NO),
                };
                new(Op::Shift(s), v, m.rm, count)
            }
            0xC2 => new(Op::Ret, 8, Loc::None, Loc::Imm(self.r.u16()?)),
            0xC3 => new(Op::Ret, 8, Loc::None, Loc::Imm(0)),
            0xC6 | 0xC7 => {
                let m = self.modrm(v)?;
                if m.group != 0 {
                    return Err(NO);
                }
                new(Op::Mov, v, m.rm, Loc::Imm(self.r.imm(v)?))
            }
            0xC9 if !self.p66 => new(Op::Leave, 8, Loc::None, Loc::None),
            0xE8 | 0xE9 if !self.p66 => {
                let to = Loc::Imm(self.r.i32()?);
                new(if op == 0xE8 { Op::Call } else { Op::Jmp }, 8, to, Loc::None)
            }
            0xEB => new(Op::Jmp, 8, Loc::Imm(self.r.i8()?), Loc::None),
            0xF5 => new(Op::Cmc, 0, Loc::None, Loc::None),
            0xF8 => new(Op::Clc, 0, Loc::None, Loc::None),
            0xF9 => new(Op::Stc, 0, Loc::None, Loc::None),
            0xFC => new(Op::Cld, 0, Loc::None, Loc::None),
            0xFD => new(Op::Std, 0, Loc::None, Loc::None),
            0xF6 | 0xF7 => {
                let m = self.modrm(v)?;
                match m.group {
                    0 | 1 => new(Op::Test, v, m.rm, Loc::Imm(self.r.imm(v)?)),
                    g => {
                        let ops = [Op::Not, Op::Neg, Op::Mul, Op::Imul1, Op::Div, Op::Idiv];
                        new(ops[g as usize - 2], v, m.rm, Loc::None)
                    }
                }
            }
            0xFE | 0xFF => {
                let m = self.modrm(v)?;
                match (op, m.group) {
                    (_, 0) => new(Op::Inc, v, m.rm, Loc::None),
                    (_, 1) => new(Op::Dec, v, m.rm, Loc::None),
                    (0xFF, 2) if !self.p66 => new(Op::Call, 8, m.rm, Loc::None),
                    (0xFF, 4) if !self.p66 => new(Op::Jmp, 8, m.rm, Loc::None),
                    (0xFF, 6) if !self.p66 => new(Op::Push, 8, Loc::None, m.rm),
                    _ => return Err(NO),
                }
            }
            _ => return Err(NO),
        })
    }

    fn two(&mut self) -> R<Insn> {
        let op = self.r.u8()?;
        let v = if op & 1 == 0 { 1 } else { self.size() };
        Ok(match op {
            0x1E if self.pre == Pre::F3 => {
                self.modrm(8)?; // endbr64
                new(Op::Nop, 0, Loc::None, Loc::None)
            }
            0x0D | 0x18 | 0x1F => {
                self.modrm(8)?;
                self.rip_relative = false;
                new(Op::Nop, 0, Loc::None, Loc::None)
            }
            0x31 => new(Op::Rdtsc, 0, Loc::None, Loc::None),
            0x40..=0x4F => {
                let size = self.size();
                let m = self.modrm(size)?;
                let mut i = new(Op::Cmov, size, Loc::Reg(m.reg), m.rm);
                i.cc = op & 15;
                i
            }
            0x80..=0x8F => {
                let mut i = new(Op::Jcc, 8, Loc::Imm(self.r.i32()?), Loc::None);
                i.cc = op & 15;
                i
            }
            0x90..=0x9F => {
                let m = self.modrm(1)?;
                let mut i = new(Op::Setcc, 1, m.rm, Loc::None);
                i.cc = op & 15;
                i
            }
            0xA3 | 0xAB | 0xB3 | 0xBB => {
                let size = self.size();
                let m = self.modrm(size)?;
                // With memory the bit number reaches beyond the operand; not needed so far.
                if matches!(m.rm, Loc::Mem(_)) {
                    return Err(NO);
                }
                let b = [Bit::Test, Bit::Set, Bit::Reset, Bit::Flip][(op as usize >> 3) & 3];
                new(Op::Bit(b), size, m.rm, Loc::Reg(m.reg))
            }
            0xBA => {
                let size = self.size();
                let m = self.modrm(size)?;
                if m.group < 4 {
                    return Err(NO);
                }
                let b = [Bit::Test, Bit::Set, Bit::Reset, Bit::Flip][m.group as usize - 4];
                new(Op::Bit(b), size, m.rm, Loc::Imm(self.r.u8()? as u64))
            }
            0xA4 | 0xA5 | 0xAC | 0xAD => {
                let size = self.size();
                let m = self.modrm(size)?;
                let what = if op < 0xA8 { Op::Shld } else { Op::Shrd };
                let mut i = new(what, size, m.rm, Loc::Reg(m.reg));
                i.c = if op & 1 == 0 { Loc::Imm(self.r.u8()? as u64) } else { Loc::Reg(1) };
                i
            }
            0xAF => {
                let m = self.modrm(v)?;
                let mut i = new(Op::Imul, v, Loc::Reg(m.reg), Loc::Reg(m.reg));
                i.b = m.rm;
                i.c = Loc::Reg(m.reg);
                i
            }
            0xB0 | 0xB1 | 0xC0 | 0xC1 => {
                let m = self.modrm(v)?;
                let what = if op < 0xC0 { Op::Cmpxchg } else { Op::Xadd };
                new(what, v, m.rm, self.reg(m.reg, v))
            }
            0xB6 | 0xB7 | 0xBE | 0xBF => {
                let from = if op & 1 == 0 { 1 } else { 2 };
                let m = self.modrm(from)?;
                let what = if op < 0xB8 { Op::Movzx } else { Op::Movsx };
                let mut i = new(what, self.size(), Loc::Reg(m.reg), m.rm);
                i.from = from;
                i
            }
            0xBC | 0xBD if self.pre != Pre::F3 && self.pre != Pre::F2 => {
                let size = self.size();
                let m = self.modrm(size)?;
                new(if op == 0xBC { Op::Bsf } else { Op::Bsr }, size, Loc::Reg(m.reg), m.rm)
            }
            0xC8..=0xCF if !self.p66 => {
                new(Op::Bswap, self.size(), Loc::Reg((op & 7) | self.rex(0)), Loc::None)
            }
            _ => return self.vector(op),
        })
    }

    fn vector(&mut self, op: u8) -> R<Insn> {
        use Pre::*;
        let third = match op {
            0x38 | 0x3A => Some(self.r.u8()?),
            _ => None,
        };
        let m = self.modrm(16)?;
        let reg = Loc::Reg(m.reg);
        let simple = |v: Vop| Ok(new(Op::Vector(v), 16, reg, m.rm));
        if let Some(third) = third {
            return match (op, third, self.pre) {
                (0x38, 0x00, P66) => simple(Vop::Pshufb),
                (0x3A, 0x0F, P66) => {
                    let mut i = new(Op::Vector(Vop::Palignr), 16, reg, m.rm);
                    i.imm = self.r.u8()?;
                    Ok(i)
                }
                _ => Err(NO),
            };
        }
        let memory = matches!(m.rm, Loc::Mem(_));
        let shuffle = |s: &mut Self, v: Vop| {
            let mut i = new(Op::Vector(v), 16, reg, m.rm);
            i.imm = s.r.u8()?;
            Ok(i)
        };
        match (self.pre, op) {
            (Plain | P66, 0x10 | 0x28) | (P66 | F3, 0x6F) => Ok(new(Op::VMov, 16, reg, m.rm)),
            (Plain | P66, 0x11 | 0x29) | (P66 | F3, 0x7F) => Ok(new(Op::VMov, 16, m.rm, reg)),
            (Plain | P66, 0x2B) | (P66, 0xE7) if memory => Ok(new(Op::VMov, 16, m.rm, reg)),
            (F2 | F3, 0x10) => {
                let n = if self.pre == F2 { 8 } else { 4 };
                Ok(new(if memory { Op::VLoad } else { Op::VMerge }, n, reg, m.rm))
            }
            (F2 | F3, 0x11) => {
                let n = if self.pre == F2 { 8 } else { 4 };
                Ok(new(if memory { Op::VStore } else { Op::VMerge }, n, m.rm, reg))
            }
            (Plain | P66, 0x54) => simple(Vop::Pand),
            (Plain | P66, 0x55) => simple(Vop::Pandn),
            (Plain | P66, 0x56) => simple(Vop::Por),
            (Plain | P66, 0x57) => simple(Vop::Pxor),
            (P66, 0x6E) => {
                Ok(new(Op::VLoad, if self.wide() { 8 } else { 4 }, reg, m.rm))
            }
            (P66, 0x7E) => {
                Ok(new(Op::VStore, if self.wide() { 8 } else { 4 }, m.rm, reg))
            }
            (F3, 0x7E) => Ok(new(if memory { Op::VLoad } else { Op::Vector(Vop::Movq) }, 8, reg, m.rm)),
            (P66, 0xD6) if memory => Ok(new(Op::VStore, 8, m.rm, reg)),
            (P66, 0xD6) => Ok(new(Op::Vector(Vop::Movq), 8, m.rm, reg)),
            (P66, 0x70) => shuffle(self, Vop::Pshufd),
            (F2, 0x70) => shuffle(self, Vop::Pshuflw),
            (F3, 0x70) => shuffle(self, Vop::Pshufhw),
            (Plain, 0xC6) => shuffle(self, Vop::Shufps),
            (P66, 0xC4) => {
                let mut i = new(Op::Pinsrw, 2, reg, m.rm);
                i.imm = self.r.u8()?;
                Ok(i)
            }
            (P66, 0xC5) if !memory => {
                let mut i = new(Op::Pextrw, 4, reg, m.rm);
                i.imm = self.r.u8()?;
                Ok(i)
            }
            (P66, 0xD7) if !memory => Ok(new(Op::Pmovmskb, 4, reg, m.rm)),
            (P66, 0x71..=0x73) if !memory => {
                let v = match (op, m.group) {
                    (0x71, 2) => Vop::Psrlw,
                    (0x71, 4) => Vop::Psraw,
                    (0x71, 6) => Vop::Psllw,
                    (0x72, 2) => Vop::Psrld,
                    (0x72, 4) => Vop::Psrad,
                    (0x72, 6) => Vop::Pslld,
                    (0x73, 2) => Vop::Psrlq,
                    (0x73, 3) => Vop::Psrldq,
                    (0x73, 6) => Vop::Psllq,
                    (0x73, 7) => Vop::Pslldq,
                    _ => return Err(NO),
                };
                let count = self.r.u8()? as u64;
                Ok(new(Op::Vector(v), 16, m.rm, Loc::Imm(count)))
            }
            (P66, _) => simple(match op {
                0x60 => Vop::Punpcklbw,
                0x61 => Vop::Punpcklwd,
                0x62 => Vop::Punpckldq,
                0x63 => Vop::Packsswb,
                0x64 => Vop::Pcmpgtb,
                0x65 => Vop::Pcmpgtw,
                0x66 => Vop::Pcmpgtd,
                0x67 => Vop::Packuswb,
                0x68 => Vop::Punpckhbw,
                0x69 => Vop::Punpckhwd,
                0x6A => Vop::Punpckhdq,
                0x6B => Vop::Packssdw,
                0x6C => Vop::Punpcklqdq,
                0x6D => Vop::Punpckhqdq,
                0x74 => Vop::Pcmpeqb,
                0x75 => Vop::Pcmpeqw,
                0x76 => Vop::Pcmpeqd,
                0xD1 => Vop::Psrlw,
                0xD2 => Vop::Psrld,
                0xD3 => Vop::Psrlq,
                0xD4 => Vop::Paddq,
                0xD5 => Vop::Pmullw,
                0xDB => Vop::Pand,
                0xDF => Vop::Pandn,
                0xE1 => Vop::Psraw,
                0xE2 => Vop::Psrad,
                0xEB => Vop::Por,
                0xEF => Vop::Pxor,
                0xF1 => Vop::Psllw,
                0xF2 => Vop::Pslld,
                0xF3 => Vop::Psllq,
                0xF4 => Vop::Pmuludq,
                0xF8 => Vop::Psubb,
                0xF9 => Vop::Psubw,
                0xFA => Vop::Psubd,
                0xFB => Vop::Psubq,
                0xFC => Vop::Paddb,
                0xFD => Vop::Paddw,
                0xFE => Vop::Paddd,
                _ => return Err(NO),
            }),
            _ => Err(NO),
        }
    }
}
