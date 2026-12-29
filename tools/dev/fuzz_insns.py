"""Writes CPU test vectors: random instructions run in Unicorn (development only).

    python tools/dev/fuzz_insns.py OUT [CASES_PER_FORM]

Record, little-endian: code length u8, code, seed u64, fixes u8 x (register u8,
value u64), ignored flags u32, end rip u32 (from the code's start), flags u32,
changed registers u16 + values u64, changed xmm u16 + values u128, memory
changed u8 + 256 bytes when 1. The state before comes from the seed; see `state`."""

import random
import struct
import sys

from unicorn import UC_ARCH_X86, UC_MODE_64, Uc, UcError
from unicorn import x86_const as x

M64 = (1 << 64) - 1
CODE, WINDOW = 0x100000, 0x200F80
CF, PF, AF, ZF, SF, OF = 1, 4, 0x10, 0x40, 0x80, 0x800
ALL = CF | PF | AF | ZF | SF | OF
GPR = [getattr(x, "UC_X86_REG_" + n) for n in
       "RAX RCX RDX RBX RSP RBP RSI RDI R8 R9 R10 R11 R12 R13 R14 R15".split()]
XMM = [getattr(x, "UC_X86_REG_XMM%d" % i) for i in range(16)]


def splitmix(seed):
    while True:
        seed = (seed + 0x9E3779B97F4A7C15) & M64
        z = seed
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & M64
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & M64
        yield z ^ (z >> 31)


def state(seed):
    g = splitmix(seed)
    regs = []
    for _ in range(16):
        r = next(g)
        kind = r & 7
        v = next(g)
        regs.append([0, 1, M64, 0x8000000080008080, v & 0xFF, v, v, v][kind])
    regs[4] = 0x200FE0
    regs[3] = 0x200FA0 + next(g) % 64
    flags = next(g) & ALL | 2
    xmm = []
    for i in range(16):
        lo, hi = next(g), next(g)
        xmm.append(xmm[-1] ^ (lo & 0xFF00) if i and hi & 3 == 0 else hi << 64 | lo)
    memory = b"".join(struct.pack("<Q", next(g)) for _ in range(32))
    return regs, flags, xmm, memory


R = random.Random(1)


def modrm(reg, mem, tail=0, byte=False, plain=False):
    """(rex bits, bytes after the opcode, fixes) for register field `reg` (None: random).
    `tail`: immediate bytes behind it, for rip-relative addresses."""
    rex = 0
    if reg is None:
        reg = R.randrange(16)
    if reg > 7:
        rex |= 4
    f = (reg & 7) << 3
    if not mem:
        rm = R.randrange(16)
        if rm > 7:
            rex |= 1
        return rex, bytes([0xC0 | f | rm & 7]), []
    kind = R.randrange(7)
    if kind == 0:
        return rex, bytes([f | 3]), []                                              # [rbx]
    if kind == 1:
        return rex, bytes([0x40 | f | 3, R.randrange(-32, 32) & 0xFF]), []          # [rbx+d8]
    if kind == 2:                                                                  # [rbx+rsi*s+d32]
        s = R.randrange(4)
        return rex, bytes([0x80 | f | 4, s << 6 | 6 << 3 | 3]) + struct.pack("<i", R.randrange(-16, 16)), \
            [(6, R.randrange(-2, 3) & M64)]
    if kind == 3:                                                                  # [rip+d32]
        return rex, ("rip", f | 5, tail), []
    if kind == 4:
        return rex, bytes([0x40 | f | 4, 0x24, R.randrange(-32, 16) & 0xFF]), []    # [rsp+d8]
    if kind == 5:                                                                  # [d32]
        return rex, bytes([f | 4, 0x25]) + struct.pack("<i", WINDOW + R.randrange(200)), []
    s = R.randrange(4)                                                             # [r12+r13*s+d8]
    return rex | 3, bytes([0x40 | f | 4, s << 6 | 5 << 3 | 4, 8]), \
        [(12, 0x200FA0 + R.randrange(64)), (13, R.randrange(4))]


def ins(prefix, rex, opcode, rm, imm=b"", rex_w=False, force_rex=False):
    if rex_w:
        rex |= 8
    head = prefix + (bytes([0x40 | rex]) if rex or force_rex else b"") + opcode
    if isinstance(rm, tuple):
        _, m, tail = rm
        assert tail == len(imm)
        length = len(head) + 5 + tail
        rm = bytes([m]) + struct.pack("<i", WINDOW + R.randrange(200) - (CODE + length))
    return head + rm + imm


FORMS = []


def form(f):
    FORMS.append(f)


def imm(n):
    v = R.choice([0, 1, 0x7F, 0x80, 0xFF, R.getrandbits(32), R.getrandbits(32)])
    return (v & ((1 << 8 * n) - 1)).to_bytes(n, "little")


SIZES = [(b"", False, 4), (b"\x66", False, 2), (b"", True, 8)]
FIX = {}


def rm_form(opcode, group=None, size=None, imm_bytes=0, mem=(False, True), ignore=0, fixes=(), prefix=None,
            imm_of=imm, rip=True):
    """An instruction with ModRM. size "b": one byte; "v": 2, 4, 8; None: `prefix` as given."""
    for with_mem in mem:
        for pre, w, n in ([(b"", False, 1)] if size == "b" else SIZES if size == "v" else [(prefix or b"", False, 0)]):
            def make(with_mem=with_mem, pre=pre, w=w, n=n):
                k = min(n, 4) if imm_bytes == "z" else imm_bytes
                i = imm_of(k) if k else b""
                rex, rm, fx = modrm(group, with_mem, len(i))
                while not rip and isinstance(rm, tuple):
                    rex, rm, fx = modrm(group, with_mem, len(i))
                out = ins(pre, rex, opcode, rm, i, w, size == "b" and R.random() < .5)
                fx = fx + [f(n) if callable(f) else f for f in fixes]
                return out, fx, ignore(n, i, fx) if callable(ignore) else ignore
            form(make)


for op in range(8):                                                 # add or adc sbb and sub xor cmp
    skip = AF if op in (1, 4, 6) else 0
    for k, size in ((0, "b"), (1, "v"), (2, "b"), (3, "v")):
        rm_form(bytes([op << 3 | k]), size=size, ignore=skip)
    form(lambda op=op, skip=skip: (bytes([op << 3 | 4]) + imm(1), [], skip))
    for pre, w, n in SIZES:
        form(lambda op=op, pre=pre, w=w, n=n, skip=skip:
             (pre + (b"\x48" if w else b"") + bytes([op << 3 | 5]) + imm(min(n, 4)), [], skip))
    rm_form(b"\x80", op, "b", 1, ignore=skip)
    rm_form(b"\x81", op, "v", "z", ignore=skip)
    rm_form(b"\x83", op, "v", 1, ignore=skip)
for opcode in (b"\x84", b"\x85"):
    rm_form(opcode, size="b" if opcode == b"\x84" else "v", ignore=AF)
rm_form(b"\xF6", 0, "b", 1, ignore=AF)
rm_form(b"\xF7", 0, "v", "z", ignore=AF)
for g in (2, 3):                                                    # not neg
    rm_form(b"\xF6", g, "b")
    rm_form(b"\xF7", g, "v")
for g in (4, 5):                                                    # mul imul
    rm_form(b"\xF6", g, "b", ignore=SF | ZF | AF | PF)
    rm_form(b"\xF7", g, "v", ignore=SF | ZF | AF | PF)
for g in (6, 7):                                                    # div idiv
    rm_form(b"\xF6", g, "b", ignore=ALL, fixes=[lambda n: (0, R.getrandbits(9))])
    rm_form(b"\xF7", g, "v", ignore=ALL, fixes=[lambda n: (2, R.choice([0, 0, 1, M64, 5]))])
for g in (0, 1):                                                    # inc dec
    rm_form(b"\xFE", g, "b")
    rm_form(b"\xFF", g, "v")
rm_form(b"\x0F\xAF", size="v", ignore=SF | ZF | AF | PF)
rm_form(b"\x69", size="v", imm_bytes="z", ignore=SF | ZF | AF | PF)
rm_form(b"\x6B", size="v", imm_bytes=1, ignore=SF | ZF | AF | PF)


def count_flags(rotate, double=False):
    def f(n, i, fx):
        c = (i[0] if i else dict(fx).get(1, 1)) & (63 if n == 8 else 31)
        if c == 0:
            return 0
        skip = 0 if rotate else AF
        if c != 1:
            skip |= OF
        if not rotate and c >= 8 * n:
            skip |= CF
        if double and c > 8 * n:
            return None                                             # result undefined: not a case
        return skip
    return f


small = lambda n: bytes([R.choice([0, 1, 2, 7, 8, 15, 16, 31, 32, 33, 63, 64, R.randrange(256)])])
CL = lambda n: (1, R.getrandbits(56) << 8 | small(1)[0])
for g in (0, 1, 4, 5, 7):                                           # rol ror shl shr sar
    fl = count_flags(g < 2)
    rm_form(b"\xC0", g, "b", 1, ignore=fl, imm_of=small)
    rm_form(b"\xC1", g, "v", 1, ignore=fl, imm_of=small)
    rm_form(b"\xD0", g, "b", ignore=0 if g < 2 else AF)
    rm_form(b"\xD1", g, "v", ignore=0 if g < 2 else AF)
    rm_form(b"\xD2", g, "b", ignore=fl, fixes=[CL])
    rm_form(b"\xD3", g, "v", ignore=fl, fixes=[CL])
for o in (0xA4, 0xAC):                                              # shld shrd
    # Unicorn 2.1 forgets the immediate when it works out a rip-relative address here (one byte too low)
    rm_form(bytes([0x0F, o]), size="v", imm_bytes=1, ignore=count_flags(False, True), imm_of=small, rip=False)
    rm_form(bytes([0x0F, o + 1]), size="v", ignore=count_flags(False, True), fixes=[CL])

for o, s in ((0x88, "b"), (0x89, "v"), (0x8A, "b"), (0x8B, "v"), (0x86, "b"), (0x87, "v")):
    rm_form(bytes([o]), size=s)
rm_form(b"\xC6", 0, "b", 1)
rm_form(b"\xC7", 0, "v", "z")
rm_form(b"\x8D", size="v", mem=(True,))
rm_form(b"\x63", size="v")
for o in (0xB6, 0xB7, 0xBE, 0xBF):
    rm_form(bytes([0x0F, o]), size="v")
for c in range(16):
    rm_form(bytes([0x0F, 0x40 | c]), size="v")
    rm_form(bytes([0x0F, 0x90 | c]), 0, "b")
    form(lambda c=c: (bytes([0x70 | c]) + imm(1), [], 0))
    form(lambda c=c: (bytes([0x0F, 0x80 | c]) + struct.pack("<i", R.randrange(-5000, 5000)), [], 0))
form(lambda: (b"\xE9" + struct.pack("<i", R.randrange(-5000, 5000)), [], 0))
form(lambda: (b"\xEB" + imm(1), [], 0))
form(lambda: (b"\xE8" + struct.pack("<i", R.randrange(-5000, 5000)), [], 0))
for g in (2, 4):                                                    # call jmp through a register
    form(lambda g=g: (bytes([0xFF, 0xC0 | g << 3 | 0]), [(0, CODE + R.randrange(4096))], 0))
for r in range(16):
    p = b"\x41" if r > 7 else b""
    form(lambda r=r, p=p: (p + bytes([0x50 | r & 7]), [], 0))
    form(lambda r=r, p=p: (p + bytes([0x58 | r & 7]), [], 0))
    form(lambda r=r: (bytes([0x48 | r >> 3, 0xB8 | r & 7]) + R.randbytes(8), [], 0))
    form(lambda r=r, p=p: (p + bytes([0xB8 | r & 7]) + imm(4), [], 0))
    form(lambda r=r, p=p: (p + bytes([0xB0 | r & 7]) + imm(1), [], 0))
    form(lambda r=r: (bytes([0x48 | r >> 3, 0x90 | r & 7]), [], 0))
    for w in (0x40, 0x48):
        form(lambda r=r, w=w: (bytes([w | r >> 3, 0x0F, 0xC8 | r & 7]), [], 0))
form(lambda: (b"\x6A" + imm(1), [], 0))
form(lambda: (b"\x68" + imm(4), [], 0))
rm_form(b"\xFF", 6, None)
rm_form(b"\x8F", 0, None, mem=(True,))
form(lambda: (b"\xC9", [(5, WINDOW + 8 * R.randrange(20))], 0))
for pre in (b"", b"\x66", b"\x48"):
    form(lambda pre=pre: (pre + b"\x98", [], 0))
    form(lambda pre=pre: (pre + b"\x99", [], 0))
    form(lambda pre=pre: (pre + b"\xA9" + imm(2 if pre == b"\x66" else 4), [], AF))
for b in (b"\xA8\x55", b"\xF8", b"\xF9", b"\xF5", b"\x90", b"\x66\x90", b"\x0F\x1F\x40\x00", b"\xF3\x90"):
    form(lambda b=b: (b, [], AF if b[0] == 0xA8 else 0))
BT = SF | AF | PF | OF
for g in (4, 5, 6, 7):
    rm_form(b"\x0F\xBA", g, "v", 1, ignore=BT)
    rm_form(bytes([0x0F, 0xA3 | (g - 4) << 3]), size="v", mem=(False,), ignore=BT)
for o in (0xBC, 0xBD):
    rm_form(bytes([0x0F, o]), size="v", ignore=ALL & ~ZF)
for o, s in ((0xC0, "b"), (0xC1, "v"), (0xB0, "b"), (0xB1, "v")):
    rm_form(bytes([0x0F, o]), size=s)
STR = [lambda n: (6, WINDOW + R.randrange(64)), lambda n: (7, WINDOW + 128 + R.randrange(32))]
for pre in (b"", b"\xF3"):
    for o, p in ((0xA4, b""), (0xA5, b""), (0xA5, b"\x66"), (0xA5, b"\x48"), (0xAA, b""), (0xAB, b""), (0xAB, b"\x48")):
        form(lambda pre=pre, o=o, p=p: ((p + pre if p == b"\x66" else pre + p) + bytes([o]),
                                        [f(0) for f in STR] + [(1, R.randrange(8))], 0))

P = b"\x66"
for o in (0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x74, 0x75, 0x76,
          0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xDB, 0xDF, 0xE1, 0xE2, 0xEB, 0xEF, 0xF1, 0xF2, 0xF3, 0xF4, 0xF8, 0xF9,
          0xFA, 0xFB, 0xFC, 0xFD, 0xFE):
    # pand and the like need an aligned address; the generator drops cases that fault
    rm_form(bytes([0x0F, o]), prefix=P)
for pre in (b"", P):
    for o in (0x10, 0x11, 0x28, 0x29, 0x54, 0x55, 0x56, 0x57):
        rm_form(bytes([0x0F, o]), prefix=pre)
for pre in (P, b"\xF3"):
    for o in (0x6F, 0x7F):
        rm_form(bytes([0x0F, o]), prefix=pre)
for pre in (P, b"\xF2", b"\xF3"):
    rm_form(b"\x0F\x70", prefix=pre, imm_bytes=1)
rm_form(b"\x0F\x7E", prefix=b"\xF3")
rm_form(b"\x0F\xD6", prefix=P)
rm_form(b"\x0F\xC6", prefix=b"", imm_bytes=1)
rm_form(b"\x0F\xD7", prefix=P, mem=(False,))
rm_form(b"\x0F\xC4", prefix=P, imm_bytes=1)
rm_form(b"\x0F\xC5", prefix=P, imm_bytes=1, mem=(False,))
rm_form(b"\x0F\x38\x00", prefix=P)
rm_form(b"\x0F\x3A\x0F", prefix=P, imm_bytes=1)
for o, gs in ((0x71, (2, 4, 6)), (0x72, (2, 4, 6)), (0x73, (2, 3, 6, 7))):
    for g in gs:
        rm_form(bytes([0x0F, o]), g, prefix=P, imm_bytes=1, mem=(False,), imm_of=lambda n: bytes([R.randrange(70)]))
for w in (False, True):                                             # movd movq
    for o in (0x6E, 0x7E):
        for with_mem in (False, True):
            def movd(w=w, o=o, with_mem=with_mem):
                rex, rm, fx = modrm(None, with_mem)
                return ins(P, rex, bytes([0x0F, o]), rm, b"", w), fx, 0
            form(movd)


def repeats(fixes):
    """Only the string forms set rsi, rdi and rcx."""
    return {1, 6, 7} <= {r for r, _ in fixes}


def run(uc, code, fixes, seed):
    regs, flags, xmm, memory = state(seed)
    for r, v in fixes:
        regs[r] = v & M64
    uc.mem_write(CODE, code + b"\x90" * 16)
    uc.ctl_flush_tb()                                               # else Unicorn runs the previous code
    uc.mem_write(0x200000, bytes(0x2000))
    uc.mem_write(WINDOW, memory)
    for r, v in zip(GPR, regs):
        uc.reg_write(r, v)
    for r, v in zip(XMM, xmm):
        uc.reg_write(r, v)
    uc.reg_write(x.UC_X86_REG_EFLAGS, flags)
    if repeats(fixes):
        uc.emu_start(CODE, CODE + len(code))
    else:
        uc.emu_start(CODE, M64, count=1)
    if uc.reg_read(x.UC_X86_REG_RIP) == CODE:
        return None                                                 # a fault Unicorn did not report
    whole = bytes(uc.mem_read(0x200000, 0x2000))
    at = WINDOW - 0x200000
    if any(whole[:at]) or any(whole[at + 256:]):
        return None                                                 # wrote outside the window
    return (regs, xmm, memory, [uc.reg_read(r) for r in GPR], [uc.reg_read(r) for r in XMM],
            uc.reg_read(x.UC_X86_REG_EFLAGS) & (ALL | 2), uc.reg_read(x.UC_X86_REG_RIP), whole[at:at + 256])


def differs_from_hardware(code, flags):
    """32-bit forms where Unicorn 2.1 clears an upper half that a real Intel processor keeps:
    cmpxchg on registers, bsf and bsr of zero. tests/vectors.rs has the real values."""
    at = 1 if code[0] & 0xF0 == 0x40 else 0
    if code[0] & 0xF8 == 0x48 or code[at] != 0x0F:
        return False
    op = code[at + 1]
    return op == 0xB1 and code[at + 2] >= 0xC0 or op in (0xBC, 0xBD) and flags & ZF != 0


def main():
    out, cases = sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 200
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    uc.mem_map(CODE - 0x2000, 0x6000)
    uc.mem_map(0x200000, 0x2000)
    seed = total = 0
    with open(out, "wb") as f:
        for number, make in enumerate(FORMS):
            good = tries = 0
            while good < cases and tries < cases * 20:
                tries += 1
                seed += 1
                code, fixes, ignore = make()
                if ignore is None:
                    continue
                try:
                    r = run(uc, code, fixes, seed)
                except UcError:
                    continue
                if r is None:
                    continue
                regs, xmm, memory, regs2, xmm2, flags, rip, memory2 = r
                if differs_from_hardware(code, flags):
                    continue
                rec = bytes([len(code)]) + code + struct.pack("<QB", seed, len(fixes))
                for reg, v in fixes:
                    rec += struct.pack("<BQ", reg, v & M64)
                rec += struct.pack("<IiI", ignore, rip - CODE, flags)
                rec += struct.pack("<H", sum(1 << i for i in range(16) if regs[i] != regs2[i]))
                rec += b"".join(struct.pack("<Q", regs2[i]) for i in range(16) if regs[i] != regs2[i])
                rec += struct.pack("<H", sum(1 << i for i in range(16) if xmm[i] != xmm2[i]))
                rec += b"".join(xmm2[i].to_bytes(16, "little") for i in range(16) if xmm[i] != xmm2[i])
                rec += b"\x01" + memory2 if memory != memory2 else b"\x00"
                f.write(rec)
                good += 1
            total += good
            if good < min(cases, 10):
                print("few cases: form", number, code.hex(), good)
    print(len(FORMS), "forms,", total, "cases")


if __name__ == "__main__":
    main()
