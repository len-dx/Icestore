"""SipHash-2-4, which iOS uses to recognise a computer it paired with."""

import struct

MASK = (1 << 64) - 1


def siphash24(key: bytes, data: bytes) -> bytes:
    k0, k1 = struct.unpack("<QQ", key)
    v = [k0 ^ 0x736F6D6570736575, k1 ^ 0x646F72616E646F6D, k0 ^ 0x6C7967656E657261, k1 ^ 0x7465646279746573]
    padded = data + bytes(7 - len(data) % 8) + bytes((len(data) & 0xFF,))
    for (m,) in struct.iter_unpack("<Q", padded):
        v[3] ^= m
        _rounds(v, 2)
        v[0] ^= m
    v[2] ^= 0xFF
    _rounds(v, 4)
    return struct.pack("<Q", v[0] ^ v[1] ^ v[2] ^ v[3])


def _rounds(v: list[int], n: int) -> None:
    a, b, c, d = v
    for _ in range(n):
        a = (a + b) & MASK
        b = _left(b, 13) ^ a
        a = _left(a, 32)
        c = (c + d) & MASK
        d = _left(d, 16) ^ c
        a = (a + d) & MASK
        d = _left(d, 21) ^ a
        c = (c + b) & MASK
        b = _left(b, 17) ^ c
        c = _left(c, 32)
    v[:] = a, b, c, d


def _left(x: int, n: int) -> int:
    return (x << n | x >> (64 - n)) & MASK
