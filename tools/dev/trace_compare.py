"""Compares our interpreter with Unicorn while both run Apple's CoreADI (development only).

    python tools/dev/trace_compare.py PATH_TO_OS_FINDMY_E COREADI

Unicorn runs inside os-findmy-e's `tools/machoadi`, an independent implementation; clock, random
bytes and a few made-up addresses are set to ours. Every 1000 instructions both sides hash all
registers. At the first difference the registers of that stretch are compared one by one."""

import os
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
M64 = (1 << 64) - 1


def ours(library, window=""):
    env = dict(os.environ, ICESTORE_COREADI=str(library), ICESTORE_TRACE=window)
    out = subprocess.run(
        ["cargo", "test", "--release", "-q", "--features", "trace", "--test", "offline", "fresh", "--", "--nocapture"],
        cwd=ROOT / "adi" / "core", env=env, capture_output=True, text=True)
    if out.returncode:
        raise SystemExit(out.stdout[-2000:] + out.stderr[-4000:])
    hashes, registers = {}, {}
    for line in out.stdout.splitlines():
        kind, *rest = line.split(" ", 3)
        if kind == "H":
            hashes[int(rest[0])] = rest[1]
        elif kind == "R":
            registers[int(rest[0])] = [int(rest[1], 16)] + [int(v, 16) for v in rest[2].strip("[]").split(", ")]
    return hashes, registers


def checksum(data):
    h = 0xCBF29CE484222325
    for b in data:
        h = (h ^ b) * 0x100000001B3 & M64
    return h


def reference(folder, library, window=(0, 0)):
    sys.path.insert(0, str(folder))
    import adi_run
    from unicorn import UC_HOOK_CODE
    from unicorn import x86_const as x

    gpr = [getattr(x, "UC_X86_REG_" + n) for n in
           "RAX RCX RDX RBX RSP RBP RSI RDI R8 R9 R10 R11 R12 R13 R14 R15".split()]
    adi = adi_run.CoreADI(Path(library))
    h, s = adi.harness, adi.stubs
    entropy = bytearray((i * 7 + 3) & 0xFF for i in range(4096))

    def random(_):
        v = struct.unpack("<I", entropy[:4])[0]
        del entropy[:4]
        return v

    def clock(_):
        at = h.uc.reg_read(x.UC_X86_REG_RDI)
        h.mem_write(at, struct.pack("<QQ", 1700000000, 0))
        return 0

    def inode(path):
        v = 0x811C9DC5
        for b in path.encode():
            v = (v ^ b) * 0x01000193 & 0xFFFFFFFF
        return 0x10000 + (v & 0xFFFFF)

    def message(hh):
        return 0x60088000 if h.read_cstr(h.uc.reg_read(x.UC_X86_REG_RSI)) == "processInfo" else s.objc_msgSend(hh)

    s._inode = inode
    s._next_url = 0x60090000 - 0x10
    s.home = "/Users/user"
    for name, f in (("arc4random", random), ("gettimeofday", clock), ("objc_msgSend", message)):
        h.register(name, f)
    counter = int.from_bytes(entropy[-6:], "big")
    count, hashes, registers, was_rdtsc = [0], {}, {}, [False]

    def step(uc, address, size, _):
        n = count[0]
        count[0] += 1
        if was_rdtsc[0]:                        # Unicorn gave this PC's own counter
            uc.reg_write(gpr[0], counter + n & 0xFFFFFFFF)
            uc.reg_write(gpr[2], counter + n >> 32)
        was_rdtsc[0] = size == 2 and bytes(uc.mem_read(address, 2)) == b"\x0F\x31"
        if window[0] <= n < window[1]:
            registers[n] = [address] + [uc.reg_read(r) for r in gpr]
        elif n % 1000 == 0:
            values = [uc.reg_read(r) for r in gpr] + [address]
            hashes[n] = "%016x" % checksum(struct.pack("<17Q", *values))

    h.uc.hook_add(UC_HOOK_CODE, step)
    junk = bytes(range(256)) * 2
    for call in (adi.initialize, lambda: adi.is_machine_provisioned(-2), lambda: adi.request_otp(-2),
                 lambda: adi.provisioning_start(-2), lambda: adi.provisioning_start(-2, junk),
                 lambda: adi.synchronize(-2, bytes(36)), lambda: adi.set_routing(-2, 17106176)):
        call()
    return hashes, registers, count[0]


def main():
    folder = Path(sys.argv[1]).resolve() / "tools" / "machoadi"
    library = Path(sys.argv[2]).resolve()
    a, _ = ours(library)
    b, _, total = reference(folder, library)
    first = next((n for n in sorted(a.keys() | b.keys()) if a.get(n) != b.get(n)), None)
    if first is None:
        print("equal: %d hashes over %d instructions" % (len(a), total))
        return
    print("first different hash at instruction", first)
    window = (max(first - 1000, 0), first + 1)
    _, ra = ours(library, "%d,%d" % window)
    _, rb, _ = reference(folder, library, window)
    names = "rip rax rcx rdx rbx rsp rbp rsi rdi r8 r9 r10 r11 r12 r13 r14 r15".split()
    before = None
    for n in range(*window):
        if ra.get(n) != rb.get(n):
            print("instruction", n, "after the one at", before and hex(before))
            for name, p, q in zip(names, ra.get(n, []), rb.get(n, [])):
                if p != q:
                    print("  %s ours %x reference %x" % (name, p, q))
            break
        before = ra[n][0]
    raise SystemExit(1)


if __name__ == "__main__":
    main()
