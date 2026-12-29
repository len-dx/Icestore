//! The processor: registers, flags and one step at a time.

use crate::decode::{Address, Alu, Bit, DecodeError, Insn, Loc, NONE, Op, Shift, decode};
use crate::memory::{Fault, Memory};
use crate::sse;

pub const CF: u64 = 1;
pub const PF: u64 = 4;
pub const AF: u64 = 0x10;
pub const ZF: u64 = 0x40;
pub const SF: u64 = 0x80;
pub const DF: u64 = 0x400;
pub const OF: u64 = 0x800;
const STATUS: u64 = CF | PF | AF | ZF | SF | OF;

pub const RAX: usize = 0;
pub const RCX: usize = 1;
pub const RDX: usize = 2;
pub const RSP: usize = 4;
pub const RBP: usize = 5;
pub const RSI: usize = 6;
pub const RDI: usize = 7;

const DECODED: usize = 1 << 15;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    Fault(Fault),
    Unsupported { rip: u64, bytes: [u8; 15] },
    DivideError { rip: u64 },
    Limit,
}

impl From<Fault> for Stop {
    fn from(f: Fault) -> Self {
        Stop::Fault(f)
    }
}

type R<T> = Result<T, Stop>;

pub struct Cpu {
    pub gpr: [u64; 16],
    pub rip: u64,
    pub flags: u64,
    pub xmm: [u128; 16],
    pub executed: u64,
    /// What the time stamp counter started from.
    pub counter: u64,
    decoded: Vec<Option<(u64, Insn)>>,
    code_version: u64,
}

impl Default for Cpu {
    fn default() -> Self {
        Self::new()
    }
}

#[inline]
fn mask(size: u8) -> u64 {
    u64::MAX >> (64 - 8 * size as u32)
}

#[inline]
fn sign(size: u8) -> u64 {
    1 << (8 * size as u32 - 1)
}

#[inline]
fn extend(v: u64, size: u8) -> i64 {
    let s = 64 - 8 * size as u32;
    (v << s) as i64 >> s
}

/// Sign, zero and parity flags of a result.
#[inline]
fn szp(v: u64, size: u8) -> u64 {
    let v = v & mask(size);
    (if v == 0 { ZF } else { 0 })
        | (if v & sign(size) != 0 { SF } else { 0 })
        | (if (v as u8).count_ones() & 1 == 0 { PF } else { 0 })
}

#[inline]
fn when(yes: bool, flag: u64) -> u64 {
    if yes { flag } else { 0 }
}

impl Cpu {
    pub fn new() -> Self {
        Self::with_cache(DECODED)
    }

    /// Remembers up to `entries` decoded instructions; at least 1.
    pub fn with_cache(entries: usize) -> Self {
        Self {
            gpr: [0; 16],
            rip: 0,
            flags: 2,
            xmm: [0; 16],
            executed: 0,
            counter: 0,
            decoded: vec![None; entries.max(1)],
            code_version: 0,
        }
    }

    pub fn step(&mut self, mem: &mut Memory) -> R<()> {
        if self.code_version != mem.code_version() {
            self.decoded.fill(None);
            self.code_version = mem.code_version();
        }
        let slot = self.rip as usize % self.decoded.len();
        let i = match self.decoded[slot] {
            Some((at, i)) if at == self.rip => i,
            _ => {
                let i = decode(mem, self.rip).map_err(|e| match e {
                    DecodeError::Fault(f) => Stop::Fault(f),
                    DecodeError::Unsupported => self.unsupported(mem),
                })?;
                mem.mark_code(self.rip, i.len as usize);
                self.decoded[slot] = Some((self.rip, i));
                i
            }
        };
        self.executed += 1;
        self.run(&i, mem)
    }

    fn unsupported(&self, mem: &Memory) -> Stop {
        let mut bytes = [0; 15];
        for (n, b) in bytes.iter_mut().enumerate() {
            *b = mem.r8(self.rip.wrapping_add(n as u64)).unwrap_or(0);
        }
        Stop::Unsupported { rip: self.rip, bytes }
    }

    #[inline]
    fn address(&self, m: &Address) -> u64 {
        let mut a = m.offset;
        if m.base != NONE {
            a = a.wrapping_add(self.gpr[m.base as usize]);
        }
        if m.index != NONE {
            a = a.wrapping_add(self.gpr[m.index as usize] << m.scale);
        }
        a
    }

    #[inline]
    fn get(&self, mem: &Memory, l: &Loc, size: u8) -> R<u64> {
        Ok(match l {
            Loc::Reg(r) => self.gpr[*r as usize] & mask(size),
            Loc::High(r) => self.gpr[*r as usize] >> 8 & 0xFF,
            Loc::Imm(v) => v & mask(size),
            Loc::Mem(m) => {
                let a = self.address(m);
                match size {
                    1 => mem.r8(a)? as u64,
                    2 => mem.r16(a)? as u64,
                    4 => mem.r32(a)? as u64,
                    _ => mem.r64(a)?,
                }
            }
            Loc::None => 0,
        })
    }

    #[inline]
    fn set(&mut self, mem: &mut Memory, l: &Loc, size: u8, v: u64) -> R<()> {
        match l {
            Loc::Reg(r) => {
                let g = &mut self.gpr[*r as usize];
                *g = match size {
                    8 => v,
                    4 => v & 0xFFFF_FFFF, // a 32-bit result clears the upper half
                    _ => *g & !mask(size) | v & mask(size),
                };
            }
            Loc::High(r) => {
                let g = &mut self.gpr[*r as usize];
                *g = *g & !0xFF00 | (v & 0xFF) << 8;
            }
            Loc::Mem(m) => {
                let a = self.address(m);
                match size {
                    1 => mem.w8(a, v as u8)?,
                    2 => mem.w16(a, v as u16)?,
                    4 => mem.w32(a, v as u32)?,
                    _ => mem.w64(a, v)?,
                }
            }
            Loc::Imm(_) | Loc::None => {}
        }
        Ok(())
    }

    fn vget(&self, mem: &Memory, l: &Loc) -> R<u128> {
        Ok(match l {
            Loc::Reg(r) => self.xmm[*r as usize],
            Loc::Mem(m) => mem.r128(self.address(m))?,
            Loc::Imm(v) => *v as u128,
            _ => 0,
        })
    }

    fn vset(&mut self, mem: &mut Memory, l: &Loc, v: u128) -> R<()> {
        match l {
            Loc::Reg(r) => self.xmm[*r as usize] = v,
            Loc::Mem(m) => mem.w128(self.address(m), v)?,
            _ => {}
        }
        Ok(())
    }

    #[inline]
    fn status(&mut self, change: u64, to: u64) {
        self.flags = self.flags & !change | to;
    }

    pub fn condition(&self, cc: u8) -> bool {
        let f = |x| self.flags & x != 0;
        let v = match cc >> 1 {
            0 => f(OF),
            1 => f(CF),
            2 => f(ZF),
            3 => f(CF | ZF),
            4 => f(SF),
            5 => f(PF),
            6 => f(SF) != f(OF),
            _ => f(ZF) || f(SF) != f(OF),
        };
        v != (cc & 1 == 1)
    }

    pub fn push(&mut self, mem: &mut Memory, v: u64) -> R<()> {
        let sp = self.gpr[RSP].wrapping_sub(8);
        mem.w64(sp, v)?;
        self.gpr[RSP] = sp;
        Ok(())
    }

    fn pop(&mut self, mem: &Memory) -> R<u64> {
        let v = mem.r64(self.gpr[RSP])?;
        self.gpr[RSP] = self.gpr[RSP].wrapping_add(8);
        Ok(v)
    }

    /// The result and its status flags.
    #[inline]
    fn alu(&self, op: Alu, a: u64, b: u64, size: u8) -> (u64, u64) {
        let m = mask(size);
        let carry = self.flags & CF;
        match op {
            Alu::Add | Alu::Adc => {
                let c = if op == Alu::Adc { carry } else { 0 };
                let wide = a as u128 + b as u128 + c as u128;
                let v = wide as u64 & m;
                let f = szp(v, size)
                    | when(wide > m as u128, CF)
                    | when((a ^ v) & (b ^ v) & sign(size) != 0, OF)
                    | (a ^ b ^ v) & AF;
                (v, f)
            }
            Alu::Sub | Alu::Sbb | Alu::Cmp => {
                let c = if op == Alu::Sbb { carry } else { 0 };
                let v = a.wrapping_sub(b).wrapping_sub(c) & m;
                let f = szp(v, size)
                    | when((a as u128) < b as u128 + c as u128, CF)
                    | when((a ^ b) & (a ^ v) & sign(size) != 0, OF)
                    | (a ^ b ^ v) & AF;
                (v, f)
            }
            Alu::And => (a & b, szp(a & b, size)),
            Alu::Or => (a | b, szp(a | b, size)),
            Alu::Xor => (a ^ b, szp(a ^ b, size)),
        }
    }

    fn run(&mut self, i: &Insn, mem: &mut Memory) -> R<()> {
        let at = self.rip;
        let next = at.wrapping_add(i.len as u64);
        let (size, bits) = (i.size, 8 * i.size as u32);
        let mut to = next;
        match i.op {
            Op::Mov => {
                let v = self.get(mem, &i.b, size)?;
                self.set(mem, &i.a, size, v)?;
            }
            Op::Alu(op) => {
                let (a, b) = (self.get(mem, &i.a, size)?, self.get(mem, &i.b, size)?);
                let (v, f) = self.alu(op, a, b, size);
                if op != Alu::Cmp {
                    self.set(mem, &i.a, size, v)?;
                }
                self.status(STATUS, f);
            }
            Op::Test => {
                let v = self.get(mem, &i.a, size)? & self.get(mem, &i.b, size)?;
                self.status(STATUS, szp(v, size));
            }
            Op::Movzx => {
                let v = self.get(mem, &i.b, i.from)?;
                self.set(mem, &i.a, size, v)?;
            }
            Op::Movsx => {
                let v = extend(self.get(mem, &i.b, i.from)?, i.from) as u64;
                self.set(mem, &i.a, size, v)?;
            }
            Op::Lea => {
                if let Loc::Mem(m) = &i.b {
                    let v = self.address(m);
                    self.set(mem, &i.a, size, v)?;
                }
            }
            Op::Jcc => {
                if self.condition(i.cc)
                    && let Loc::Imm(t) = i.a
                {
                    to = t;
                }
            }
            Op::Jmp => to = self.get(mem, &i.a, 8)?,
            Op::Call => {
                to = self.get(mem, &i.a, 8)?;
                self.push(mem, next)?;
            }
            Op::Ret => {
                to = self.pop(mem)?;
                self.gpr[RSP] = self.gpr[RSP].wrapping_add(self.get(mem, &i.b, 8)?);
            }
            Op::Push => {
                let v = self.get(mem, &i.b, 8)?;
                self.push(mem, v)?;
            }
            Op::Pop => {
                let old = self.gpr[RSP];
                let v = self.pop(mem)?;
                // An address based on rsp is worked out after rsp has moved.
                if let Err(e) = self.set(mem, &i.a, 8, v) {
                    self.gpr[RSP] = old;
                    return Err(e);
                }
            }
            Op::Leave => {
                let v = mem.r64(self.gpr[RBP])?;
                self.gpr[RSP] = self.gpr[RBP].wrapping_add(8);
                self.gpr[RBP] = v;
            }
            Op::Setcc => {
                let v = self.condition(i.cc) as u64;
                self.set(mem, &i.a, 1, v)?;
            }
            Op::Cmov => {
                let from = if self.condition(i.cc) { &i.b } else { &i.a };
                self.get(mem, &i.b, size)?; // memory is read either way
                let v = self.get(mem, from, size)?;
                self.set(mem, &i.a, size, v)?;
            }
            Op::Xchg => {
                let (a, b) = (self.get(mem, &i.a, size)?, self.get(mem, &i.b, size)?);
                self.set(mem, &i.a, size, b)?;
                self.set(mem, &i.b, size, a)?;
            }
            Op::Xadd => {
                let (a, b) = (self.get(mem, &i.a, size)?, self.get(mem, &i.b, size)?);
                let (v, f) = self.alu(Alu::Add, a, b, size);
                if matches!(i.a, Loc::Mem(_)) {
                    self.set(mem, &i.a, size, v)?;
                    self.set(mem, &i.b, size, a)?;
                } else {
                    self.set(mem, &i.b, size, a)?;
                    self.set(mem, &i.a, size, v)?;
                }
                self.status(STATUS, f);
            }
            Op::Cmpxchg => {
                let have = self.gpr[RAX] & mask(size);
                let (a, b) = (self.get(mem, &i.a, size)?, self.get(mem, &i.b, size)?);
                let (_, f) = self.alu(Alu::Cmp, have, a, size);
                if have == a {
                    self.set(mem, &i.a, size, b)?;
                } else {
                    self.set(mem, &Loc::Reg(RAX as u8), size, a)?;
                }
                self.status(STATUS, f);
            }
            Op::Not => {
                let v = !self.get(mem, &i.a, size)?;
                self.set(mem, &i.a, size, v)?;
            }
            Op::Neg => {
                let a = self.get(mem, &i.a, size)?;
                let (v, f) = self.alu(Alu::Sub, 0, a, size);
                self.set(mem, &i.a, size, v)?;
                self.status(STATUS, f);
            }
            Op::Inc | Op::Dec => {
                let a = self.get(mem, &i.a, size)?;
                let op = if i.op == Op::Inc { Alu::Add } else { Alu::Sub };
                let (v, f) = self.alu(op, a, 1, size);
                self.set(mem, &i.a, size, v)?;
                self.status(STATUS & !CF, f & !CF);
            }
            Op::Mul | Op::Imul1 => {
                let a = self.gpr[RAX] & mask(size);
                let b = self.get(mem, &i.a, size)?;
                let signed = i.op == Op::Imul1;
                let p = if signed {
                    (extend(a, size) as i128 * extend(b, size) as i128) as u128
                } else {
                    a as u128 * b as u128
                };
                let (low, high) = (p as u64 & mask(size), (p >> bits) as u64 & mask(size));
                let over = if signed {
                    high != (extend(low, size) >> 63) as u64 & mask(size)
                } else {
                    high != 0
                };
                if size == 1 {
                    self.set(mem, &Loc::Reg(0), 2, high << 8 | low)?;
                } else {
                    self.set(mem, &Loc::Reg(RAX as u8), size, low)?;
                    self.set(mem, &Loc::Reg(RDX as u8), size, high)?;
                }
                self.status(CF | OF, when(over, CF | OF));
            }
            Op::Imul => {
                let b = extend(self.get(mem, &i.b, size)?, size) as i128;
                let c = extend(self.get(mem, &i.c, size)?, size) as i128;
                let p = b * c;
                let v = p as u64 & mask(size);
                self.set(mem, &i.a, size, v)?;
                self.status(CF | OF, when(extend(v, size) as i128 != p, CF | OF));
            }
            Op::Div | Op::Idiv => {
                let d = self.get(mem, &i.a, size)?;
                let error = Stop::DivideError { rip: at };
                if d == 0 {
                    return Err(error);
                }
                let (low, high) = if size == 1 {
                    (self.gpr[RAX] & 0xFF, self.gpr[RAX] >> 8 & 0xFF)
                } else {
                    (self.gpr[RAX] & mask(size), self.gpr[RDX] & mask(size))
                };
                let n = (high as u128) << bits | low as u128;
                let (q, r) = if i.op == Op::Div {
                    let (q, r) = (n / d as u128, n % d as u128);
                    if q > mask(size) as u128 {
                        return Err(error);
                    }
                    (q as u64, r as u64)
                } else {
                    let s = 128 - 2 * bits;
                    let n = (n << s) as i128 >> s;
                    let d = extend(d, size) as i128;
                    let q = n.checked_div(d).ok_or(error)?;
                    if q != extend(q as u64, size) as i128 {
                        return Err(error);
                    }
                    (q as u64, (n % d) as u64)
                };
                if size == 1 {
                    self.set(mem, &Loc::Reg(0), 2, (r & 0xFF) << 8 | q & 0xFF)?;
                } else {
                    self.set(mem, &Loc::Reg(RAX as u8), size, q)?;
                    self.set(mem, &Loc::Reg(RDX as u8), size, r)?;
                }
            }
            Op::Shift(kind) => {
                let count = self.get(mem, &i.b, 1)? as u32 & if size == 8 { 63 } else { 31 };
                let a = self.get(mem, &i.a, size)?;
                let (v, f, change) = shift(kind, a, count, size);
                self.set(mem, &i.a, size, v)?;
                if count != 0 {
                    self.status(change, f);
                }
            }
            Op::Shld | Op::Shrd => {
                let count = self.get(mem, &i.c, 1)? as u32 & if size == 8 { 63 } else { 31 };
                let (a, b) = (self.get(mem, &i.a, size)?, self.get(mem, &i.b, size)?);
                if count == 0 {
                    self.set(mem, &i.a, size, a)?;
                } else if count > bits {
                    return Err(self.unsupported(mem)); // Intel leaves the result undefined
                } else {
                    let (v, carry) = if i.op == Op::Shld {
                        let w = (a as u128) << bits | b as u128;
                        ((w << count >> bits) as u64 & mask(size), a >> (bits - count) & 1)
                    } else {
                        let w = (b as u128) << bits | a as u128;
                        ((w >> count) as u64 & mask(size), a >> (count - 1) & 1)
                    };
                    self.set(mem, &i.a, size, v)?;
                    let over = when((a ^ v) & sign(size) != 0, OF);
                    self.status(STATUS & !AF, szp(v, size) | carry | over);
                }
            }
            Op::Bit(kind) => {
                let n = self.get(mem, &i.b, size)? as u32 % bits;
                let a = self.get(mem, &i.a, size)?;
                let v = match kind {
                    Bit::Test => a,
                    Bit::Set => a | 1 << n,
                    Bit::Reset => a & !(1 << n),
                    Bit::Flip => a ^ 1 << n,
                };
                if kind != Bit::Test {
                    self.set(mem, &i.a, size, v)?;
                }
                self.status(CF, a >> n & 1);
            }
            Op::Bsf | Op::Bsr => {
                let b = self.get(mem, &i.b, size)?;
                if b != 0 {
                    let v = if i.op == Op::Bsf { b.trailing_zeros() } else { 63 - b.leading_zeros() };
                    self.set(mem, &i.a, size, v as u64)?;
                }
                self.status(ZF, when(b == 0, ZF));
            }
            Op::Bswap => {
                let a = self.get(mem, &i.a, size)?;
                let v = if size == 8 { a.swap_bytes() } else { (a as u32).swap_bytes() as u64 };
                self.set(mem, &i.a, size, v)?;
            }
            Op::WidenA => {
                let v = extend(self.gpr[RAX], size / 2) as u64;
                self.set(mem, &Loc::Reg(RAX as u8), size, v)?;
            }
            Op::SignToD => {
                let v = (extend(self.gpr[RAX], size) >> 63) as u64;
                self.set(mem, &Loc::Reg(RDX as u8), size, v)?;
            }
            Op::Movs | Op::Stos => self.string(i, mem)?,
            Op::Nop => {}
            Op::Rdtsc => {
                let now = self.counter.wrapping_add(self.executed);
                self.gpr[RAX] = now & 0xFFFF_FFFF;
                self.gpr[RDX] = now >> 32;
            }
            Op::Clc => self.status(CF, 0),
            Op::Stc => self.status(CF, CF),
            Op::Cmc => self.flags ^= CF,
            Op::Cld => self.status(DF, 0),
            Op::Std => self.status(DF, DF),
            Op::Vector(op) => {
                let (a, b) = (self.vget(mem, &i.a)?, self.vget(mem, &i.b)?);
                self.vset(mem, &i.a, sse::apply(op, a, b, i.imm))?;
            }
            Op::VMov => {
                let v = self.vget(mem, &i.b)?;
                self.vset(mem, &i.a, v)?;
            }
            Op::VLoad => {
                let v = self.get(mem, &i.b, size)?;
                self.vset(mem, &i.a, v as u128)?;
            }
            Op::VStore => {
                let v = self.vget(mem, &i.b)? as u64;
                self.set(mem, &i.a, size, v)?;
            }
            Op::VMerge => {
                let (a, b) = (self.vget(mem, &i.a)?, self.vget(mem, &i.b)?);
                let m = mask(size) as u128;
                self.vset(mem, &i.a, a & !m | b & m)?;
            }
            Op::Pinsrw => {
                let v = self.get(mem, &i.b, 2)? as u128;
                let a = self.vget(mem, &i.a)?;
                let s = 16 * (i.imm & 7) as u32;
                self.vset(mem, &i.a, a & !(0xFFFF << s) | v << s)?;
            }
            Op::Pextrw => {
                let v = self.vget(mem, &i.b)? >> (16 * (i.imm & 7) as u32);
                self.set(mem, &i.a, 4, v as u64 & 0xFFFF)?;
            }
            Op::Pmovmskb => {
                let v = self.vget(mem, &i.b)?.to_le_bytes();
                let bits = v.iter().enumerate().fold(0, |m, (n, b)| m | ((b >> 7) as u64) << n);
                self.set(mem, &i.a, 4, bits)?;
            }
        }
        self.rip = to;
        Ok(())
    }

    fn string(&mut self, i: &Insn, mem: &mut Memory) -> R<()> {
        let by = if self.flags & DF == 0 { i.size as u64 } else { (i.size as u64).wrapping_neg() };
        while !i.rep || self.gpr[RCX] != 0 {
            let v = if i.op == Op::Movs {
                let from = Address { base: RSI as u8, index: NONE, scale: 0, offset: 0 };
                self.get(mem, &Loc::Mem(from), i.size)?
            } else {
                self.gpr[RAX]
            };
            let dest = Address { base: RDI as u8, index: NONE, scale: 0, offset: 0 };
            self.set(mem, &Loc::Mem(dest), i.size, v)?;
            self.gpr[RDI] = self.gpr[RDI].wrapping_add(by);
            if i.op == Op::Movs {
                self.gpr[RSI] = self.gpr[RSI].wrapping_add(by);
            }
            if !i.rep {
                break;
            }
            self.gpr[RCX] = self.gpr[RCX].wrapping_sub(1);
        }
        Ok(())
    }
}

/// The result, the flags, and which flags change when `count` is not 0.
fn shift(kind: Shift, a: u64, count: u32, size: u8) -> (u64, u64, u64) {
    let bits = 8 * size as u32;
    let top = |v: u64| v & sign(size) != 0;
    if count == 0 {
        return (a, 0, 0);
    }
    match kind {
        Shift::Rol | Shift::Ror => {
            let n = count % bits;
            let left = if kind == Shift::Rol { n } else { (bits - n) % bits };
            let v = if left == 0 { a } else { (a << left | a >> (bits - left)) & mask(size) };
            let f = if kind == Shift::Rol {
                v & 1 | when(top(v) != (v & 1 == 1), OF)
            } else {
                when(top(v), CF) | when(top(v) != top(v << 1), OF)
            };
            (v, f, CF | OF)
        }
        Shift::Shl => {
            let w = (a as u128) << count;
            let v = w as u64 & mask(size);
            let carry = w >> bits & 1 == 1;
            (v, szp(v, size) | when(carry, CF) | when(top(v) != carry, OF), STATUS)
        }
        Shift::Shr => {
            let v = (a as u128 >> count) as u64;
            let carry = a as u128 >> (count - 1) & 1 == 1;
            (v, szp(v, size) | when(carry, CF) | when(top(a), OF), STATUS)
        }
        Shift::Sar => {
            let s = extend(a, size);
            let v = (s >> count.min(63)) as u64 & mask(size);
            let carry = s >> (count - 1).min(63) & 1 == 1;
            (v, szp(v, size) | when(carry, CF), STATUS)
        }
    }
}
