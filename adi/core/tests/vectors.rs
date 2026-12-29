//! The interpreter against states recorded from Unicorn by tools/dev/fuzz_insns.py.

use adi_core::cpu::{CF, Cpu, Stop};
use adi_core::memory::Memory;

const CODE: u64 = 0x100000;
const WINDOW: u64 = 0x200F80;
const STATUS: u64 = 0x8D5;

struct Mix(u64);

impl Mix {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

fn state(seed: u64) -> (Cpu, Vec<u8>) {
    let mut g = Mix(seed);
    let mut cpu = Cpu::with_cache(1);
    for r in &mut cpu.gpr {
        let kind = g.next() & 7;
        let v = g.next();
        *r = [0, 1, u64::MAX, 0x8000_0000_8000_8080, v & 0xFF, v, v, v][kind as usize];
    }
    cpu.gpr[4] = 0x200FE0;
    cpu.gpr[3] = 0x200FA0 + g.next() % 64;
    cpu.flags = g.next() & STATUS | 2;
    for i in 0..16 {
        let (lo, hi) = (g.next(), g.next());
        cpu.xmm[i] = if i > 0 && hi & 3 == 0 {
            cpu.xmm[i - 1] ^ (lo & 0xFF00) as u128
        } else {
            (hi as u128) << 64 | lo as u128
        };
    }
    (cpu, (0..32).flat_map(|_| g.next().to_le_bytes()).collect())
}

struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn take(&mut self, n: usize) -> &'a [u8] {
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        a
    }
    fn n<const N: usize>(&mut self) -> [u8; N] {
        self.take(N).try_into().unwrap()
    }
}

fn check(data: &[u8]) {
    let mut d = Bytes(data);
    let (mut total, mut bad) = (0, Vec::new());
    let mut kinds = std::collections::BTreeMap::new();
    while !d.0.is_empty() {
        let len = d.take(1)[0] as usize;
        let code = d.take(len);
        let seed = u64::from_le_bytes(d.n());
        let (mut cpu, memory) = state(seed);
        for _ in 0..d.take(1)[0] {
            let r = d.take(1)[0] as usize;
            cpu.gpr[r] = u64::from_le_bytes(d.n());
        }
        let ignore = u32::from_le_bytes(d.n()) as u64;
        let rip = CODE.wrapping_add(i32::from_le_bytes(d.n()) as u64);
        let flags = u32::from_le_bytes(d.n()) as u64;
        let (mut gpr, mut xmm) = (cpu.gpr, cpu.xmm);
        let changed = u16::from_le_bytes(d.n());
        for i in (0..16).filter(|i| changed >> i & 1 == 1) {
            gpr[i] = u64::from_le_bytes(d.n());
        }
        let changed = u16::from_le_bytes(d.n());
        for i in (0..16).filter(|i| changed >> i & 1 == 1) {
            xmm[i] = u128::from_le_bytes(d.n());
        }
        let after = if d.take(1)[0] == 1 { d.take(256).to_vec() } else { memory.clone() };

        let mut mem = Memory::new();
        mem.map(CODE, 0x1000).unwrap();
        mem.map(0x200000, 0x2000).unwrap();
        mem.write(CODE, code).unwrap();
        mem.write(WINDOW, &memory).unwrap();
        cpu.rip = CODE;
        let before = cpu.flags;
        let r = cpu.step(&mut mem);
        total += 1;
        let why = if r.is_err() {
            format!("{r:x?}")
        } else if cpu.rip != rip {
            format!("rip {:x} not {rip:x}", cpu.rip)
        } else if let Some(i) = (0..16).find(|&i| cpu.gpr[i] != gpr[i]) {
            format!("r{i} {:x} not {:x}", cpu.gpr[i], gpr[i])
        } else if (cpu.flags ^ flags) & !ignore != 0 {
            format!("flags {:x} not {flags:x}, before {before:x}", cpu.flags)
        } else if let Some(i) = (0..16).find(|&i| cpu.xmm[i] != xmm[i]) {
            format!("xmm{i} {:x} not {:x}", cpu.xmm[i], xmm[i])
        } else if mem.bytes(WINDOW, 256).unwrap() != after {
            "memory".into()
        } else {
            continue;
        };
        let op: Vec<_> = code.iter().take(4).map(|b| format!("{b:02x}")).collect();
        *kinds.entry(why.split(' ').next().unwrap().to_string()).or_insert(0) += 1;
        bad.push(format!("{} (seed {seed}): {why}", op.join(" ")));
    }
    assert!(total > 1000);
    assert!(bad.is_empty(), "{} of {total} differ {kinds:?}\n{}", bad.len(), {
        let step = bad.len().div_ceil(40);
        bad.iter().step_by(step).cloned().collect::<Vec<_>>().join("\n")
    });
}

#[test]
fn all_vectors_match() {
    check(include_bytes!("vectors.bin"));
}

/// The long list (200 cases per form), made with
/// `python tools/dev/fuzz_insns.py OUT 200`. vectors.bin is a short one, to keep the repository small.
#[test]
#[ignore = "needs ICESTORE_VECTORS"]
fn long_vectors_match() {
    let path = std::env::var("ICESTORE_VECTORS").expect("ICESTORE_VECTORS is not set");
    check(&std::fs::read(path).unwrap());
}

fn machine(code: &[u8]) -> (Cpu, Memory) {
    let mut mem = Memory::new();
    mem.map(CODE, 0x1000).unwrap();
    mem.write(CODE, code).unwrap();
    let mut cpu = Cpu::new();
    cpu.rip = CODE;
    (cpu, mem)
}

#[test]
fn unknown_opcode_reports_rip_and_bytes() {
    for code in [&[0x0F, 0x0B][..], &[0xD9, 0xC0], &[0x64, 0x8B, 0x03], &[0xC5, 0xF8, 0x77], &[0xCC],
        &[0x0F, 0xE7, 0x03], &[0x66, 0x0F, 0xE7, 0xC1], &[0x0F, 0x2B, 0xC1]] {
        let (mut cpu, mut mem) = machine(code);
        let Err(Stop::Unsupported { rip, bytes }) = cpu.step(&mut mem) else { panic!("{code:x?}") };
        assert_eq!((rip, &bytes[..code.len()], cpu.rip), (CODE, code, CODE));
    }
}

#[test]
fn divide_by_zero_stops() {
    let (mut cpu, mut mem) = machine(&[0xF7, 0xF1]); // div ecx
    assert_eq!(cpu.step(&mut mem), Err(Stop::DivideError { rip: CODE }));
    let (mut cpu, mut mem) = machine(&[0x48, 0xF7, 0xF9]); // idiv rcx: i64::MIN / -1
    (cpu.gpr[0], cpu.gpr[1], cpu.gpr[2]) = (1 << 63, u64::MAX, u64::MAX);
    assert_eq!(cpu.step(&mut mem), Err(Stop::DivideError { rip: CODE }));
}

#[test]
fn writing_32_bit_register_clears_upper_half() {
    let (mut cpu, mut mem) = machine(&[0x89, 0xC8, 0x66, 0x89, 0xC2]); // mov eax,ecx; mov dx,ax
    (cpu.gpr[0], cpu.gpr[1], cpu.gpr[2]) = (u64::MAX, 5, u64::MAX);
    cpu.step(&mut mem).unwrap();
    cpu.step(&mut mem).unwrap();
    assert_eq!((cpu.gpr[0], cpu.gpr[2]), (5, 0xFFFF_FFFF_FFFF_0005));
}

#[test]
fn shift_by_zero_keeps_flags() {
    let (mut cpu, mut mem) = machine(&[0xD3, 0xE0]); // shl eax,cl
    cpu.flags = STATUS | 2;
    cpu.gpr[1] = 32;
    cpu.step(&mut mem).unwrap();
    assert_eq!(cpu.flags, STATUS | 2);
}

#[test]
fn self_modified_code_is_decoded_again() {
    let (mut cpu, mut mem) = machine(&[0xF9]); // stc
    cpu.step(&mut mem).unwrap();
    assert_eq!(cpu.flags & CF, CF);
    mem.w8(CODE, 0xF8).unwrap(); // clc
    cpu.rip = CODE;
    cpu.step(&mut mem).unwrap();
    assert_eq!(cpu.flags & CF, 0);
}

#[test]
fn running_into_unmapped_memory_is_a_fault() {
    let (mut cpu, mut mem) = machine(&[]);
    cpu.rip = 0x5000;
    assert!(matches!(cpu.step(&mut mem), Err(Stop::Fault(f)) if f.address == 0x5000 && !f.write));
}

#[test]
fn return_takes_the_address_and_frees_arguments() {
    let (mut cpu, mut mem) = machine(&[0xC2, 0x10, 0x00]); // ret 16
    mem.w64(CODE + 0x100, 0x1234).unwrap();
    cpu.gpr[4] = CODE + 0x100;
    cpu.step(&mut mem).unwrap();
    assert_eq!((cpu.rip, cpu.gpr[4]), (0x1234, CODE + 0x118));
}

/// Values from a real Intel processor; Unicorn differs here.
#[test]
fn upper_halves_are_kept_like_on_hardware() {
    const H: u64 = 0xAAAA_BBBB_0000_0000;
    let run = |code: &[u8], rax, rcx| {
        let (mut cpu, mut mem) = machine(code);
        (cpu.gpr[0], cpu.gpr[1], cpu.gpr[2]) = (rax, rcx, if code[1] == 0xB1 { 9 } else { 0 });
        cpu.step(&mut mem).unwrap();
        (cpu.gpr[0], cpu.gpr[1])
    };
    let cmpxchg = &[0x0F, 0xB1, 0xD1]; // cmpxchg ecx,edx
    assert_eq!(run(cmpxchg, H | 5, H | 5), (H | 5, 9));
    assert_eq!(run(cmpxchg, H | 5, H | 6), (6, H | 6));
    assert_eq!(run(&[0x0F, 0xBC, 0xCA], 0, H | 7), (0, H | 7)); // bsf ecx,edx
    assert_eq!(run(&[0x0F, 0xBD, 0xCA], 0, H | 7), (0, H | 7)); // bsr ecx,edx
}
