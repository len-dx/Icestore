//! Vector instructions as plain functions of 16-byte values.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Vop {
    Punpcklbw,
    Punpcklwd,
    Punpckldq,
    Punpcklqdq,
    Punpckhbw,
    Punpckhwd,
    Punpckhdq,
    Punpckhqdq,
    Packsswb,
    Packssdw,
    Packuswb,
    Pcmpgtb,
    Pcmpgtw,
    Pcmpgtd,
    Pcmpeqb,
    Pcmpeqw,
    Pcmpeqd,
    Psrlw,
    Psrld,
    Psrlq,
    Psllw,
    Pslld,
    Psllq,
    Psraw,
    Psrad,
    Psrldq,
    Pslldq,
    Paddb,
    Paddw,
    Paddd,
    Paddq,
    Psubb,
    Psubw,
    Psubd,
    Psubq,
    Pmullw,
    Pmuludq,
    Pand,
    Pandn,
    Por,
    Pxor,
    Pshufd,
    Pshuflw,
    Pshufhw,
    Shufps,
    Pshufb,
    Palignr,
    Movq,
}

macro_rules! lanes {
    ($to:ident, $from:ident, $zip:ident, $each:ident, $t:ty, $n:expr) => {
        fn $to(v: u128) -> [$t; $n] {
            let b = v.to_le_bytes();
            std::array::from_fn(|i| {
                const S: usize = size_of::<$t>();
                let mut x = [0; S];
                x.copy_from_slice(&b[i * S..i * S + S]);
                <$t>::from_le_bytes(x)
            })
        }
        fn $from(v: [$t; $n]) -> u128 {
            let mut b = [0; 16];
            for (c, x) in b.chunks_exact_mut(size_of::<$t>()).zip(v) {
                c.copy_from_slice(&x.to_le_bytes());
            }
            u128::from_le_bytes(b)
        }
        fn $zip(a: u128, b: u128, f: impl Fn($t, $t) -> $t) -> u128 {
            let (a, b) = ($to(a), $to(b));
            $from(std::array::from_fn(|i| f(a[i], b[i])))
        }
        fn $each(a: u128, b: u128, high: bool) -> u128 {
            let (a, b) = ($to(a), $to(b));
            let at = if high { $n / 2 } else { 0 };
            $from(std::array::from_fn(|i| if i % 2 == 0 { a[at + i / 2] } else { b[at + i / 2] }))
        }
    };
}
lanes!(b_of, of_b, b_zip, b_mix, u8, 16);
lanes!(w_of, of_w, w_zip, w_mix, u16, 8);
lanes!(d_of, of_d, d_zip, d_mix, u32, 4);
lanes!(q_of, of_q, q_zip, q_mix, u64, 2);

fn all<T: Default + std::ops::Not<Output = T>>(yes: bool) -> T {
    if yes { !T::default() } else { T::default() }
}

/// For the shifts `b` holds the count in its low 8 bytes.
pub fn apply(op: Vop, a: u128, b: u128, imm: u8) -> u128 {
    use Vop::*;
    let n = b as u64;
    let pick = |v: [u32; 4], i: u8| v[(imm >> (2 * i) & 3) as usize];
    let shuffle_words = |at: usize| {
        let v = w_of(b);
        let mut out = v;
        for i in 0..4 {
            out[at + i] = v[at + (imm >> (2 * i) & 3) as usize];
        }
        of_w(out)
    };
    match op {
        Punpcklbw => b_mix(a, b, false),
        Punpcklwd => w_mix(a, b, false),
        Punpckldq => d_mix(a, b, false),
        Punpcklqdq => q_mix(a, b, false),
        Punpckhbw => b_mix(a, b, true),
        Punpckhwd => w_mix(a, b, true),
        Punpckhdq => d_mix(a, b, true),
        Punpckhqdq => q_mix(a, b, true),
        Packsswb | Packuswb => {
            let (a, b) = (w_of(a), w_of(b));
            of_b(std::array::from_fn(|i| {
                let v = if i < 8 { a[i] } else { b[i - 8] } as i16;
                if op == Packuswb { v.clamp(0, 255) as u8 } else { v.clamp(-128, 127) as u8 }
            }))
        }
        Packssdw => {
            let (a, b) = (d_of(a), d_of(b));
            of_w(std::array::from_fn(|i| {
                (if i < 4 { a[i] } else { b[i - 4] } as i32).clamp(-32768, 32767) as u16
            }))
        }
        Pcmpgtb => b_zip(a, b, |x, y| all(x as i8 > y as i8)),
        Pcmpgtw => w_zip(a, b, |x, y| all(x as i16 > y as i16)),
        Pcmpgtd => d_zip(a, b, |x, y| all(x as i32 > y as i32)),
        Pcmpeqb => b_zip(a, b, |x, y| all(x == y)),
        Pcmpeqw => w_zip(a, b, |x, y| all(x == y)),
        Pcmpeqd => d_zip(a, b, |x, y| all(x == y)),
        Psrlw => w_zip(a, 0, |x, _| if n > 15 { 0 } else { x >> n }),
        Psrld => d_zip(a, 0, |x, _| if n > 31 { 0 } else { x >> n }),
        Psrlq => q_zip(a, 0, |x, _| if n > 63 { 0 } else { x >> n }),
        Psllw => w_zip(a, 0, |x, _| if n > 15 { 0 } else { x << n }),
        Pslld => d_zip(a, 0, |x, _| if n > 31 { 0 } else { x << n }),
        Psllq => q_zip(a, 0, |x, _| if n > 63 { 0 } else { x << n }),
        Psraw => w_zip(a, 0, |x, _| (x as i16 >> n.min(15)) as u16),
        Psrad => d_zip(a, 0, |x, _| (x as i32 >> n.min(31)) as u32),
        Psrldq => if n > 15 { 0 } else { a >> (8 * n) },
        Pslldq => if n > 15 { 0 } else { a << (8 * n) },
        Paddb => b_zip(a, b, u8::wrapping_add),
        Paddw => w_zip(a, b, u16::wrapping_add),
        Paddd => d_zip(a, b, u32::wrapping_add),
        Paddq => q_zip(a, b, u64::wrapping_add),
        Psubb => b_zip(a, b, u8::wrapping_sub),
        Psubw => w_zip(a, b, u16::wrapping_sub),
        Psubd => d_zip(a, b, u32::wrapping_sub),
        Psubq => q_zip(a, b, u64::wrapping_sub),
        Pmullw => w_zip(a, b, u16::wrapping_mul),
        Pmuludq => q_zip(a, b, |x, y| (x & 0xFFFF_FFFF) * (y & 0xFFFF_FFFF)),
        Pand => a & b,
        Pandn => !a & b,
        Por => a | b,
        Pxor => a ^ b,
        Pshufd => {
            let v = d_of(b);
            of_d([pick(v, 0), pick(v, 1), pick(v, 2), pick(v, 3)])
        }
        Shufps => {
            let (x, y) = (d_of(a), d_of(b));
            of_d([pick(x, 0), pick(x, 1), pick(y, 2), pick(y, 3)])
        }
        Pshuflw => shuffle_words(0),
        Pshufhw => shuffle_words(4),
        Pshufb => {
            let v = b_of(a);
            b_zip(b, 0, |i, _| if i & 0x80 != 0 { 0 } else { v[(i & 15) as usize] })
        }
        Palignr => match imm {
            0 => b,
            1..=15 => b >> (8 * imm) | a << (128 - 8 * imm as u32),
            16 => a,
            17..=31 => a >> (8 * (imm - 16)),
            _ => 0,
        },
        Movq => b & u64::MAX as u128,
    }
}
