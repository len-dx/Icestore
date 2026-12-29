"""OPACK, Apple's compact encoding: bool, int, float, str, bytes, list, dict.

Each integer with a size of its own, float, text and data is remembered when it first appears, and later
ones may point back to it. iOS does so when the device's name equals its model."""

import struct

MAX_DEPTH = 16
END = 0x03


def encode(value) -> bytes:
    if value is None:
        return b"\x04"
    if isinstance(value, bool):
        return b"\x01" if value else b"\x02"
    if isinstance(value, int):
        if 0 <= value <= 0x27:
            return bytes((8 + value,))
        for i in range(4):
            if 0 <= value < 1 << (8 << i):
                return bytes((0x30 + i,)) + value.to_bytes(1 << i, "little")
        raise ValueError("this number does not fit")
    if isinstance(value, float):
        return b"\x36" + struct.pack("<d", value)
    if isinstance(value, str):
        data = value.encode()
        return _sized(0x40, len(data)) + data
    if isinstance(value, bytes):
        return _sized(0x70, len(value)) + value
    if isinstance(value, dict):
        base, parts = 0xE0, [x for pair in value.items() for x in pair]
    elif isinstance(value, list):
        base, parts = 0xD0, value
    else:
        raise TypeError(type(value).__name__)
    few = len(value) < 15
    return bytes((base + (len(value) if few else 15),)) + b"".join(map(encode, parts)) + (b"" if few else bytes((END,)))


def _sized(base: int, n: int) -> bytes:
    if n <= 0x20:
        return bytes((base + n,))
    for i in range(4):
        if n < 1 << (8 << i):
            return bytes((base + 0x21 + i,)) + n.to_bytes(1 << i, "little")
    raise ValueError("too long")


def decode(data: bytes):
    """Raises ValueError."""
    r = _Reader(data)
    value = r.value(0)
    if r.at != len(data):
        raise ValueError("there is more after the OPACK value")
    return value


class _Reader:
    def __init__(self, data: bytes):
        self.data, self.at = data, 0
        self.seen: list = []

    def take(self, n: int) -> bytes:
        if n > len(self.data) - self.at:
            raise ValueError("the OPACK data is cut off")
        self.at += n
        return self.data[self.at - n:self.at]

    def number(self, i: int) -> int:
        return int.from_bytes(self.take(1 << i), "little")

    def new(self, value):
        if not any(type(value) is type(s) and value == s for s in self.seen):
            self.seen.append(value)
        return value

    def size(self, tag: int, base: int) -> int:
        return tag - base if tag <= base + 0x20 else self.number(tag - base - 0x21)

    def value(self, depth: int):
        if depth > MAX_DEPTH:
            raise ValueError("the OPACK data is nested too deeply")
        tag = self.take(1)[0]
        if tag in (1, 2):
            return tag == 1
        if tag == 4:
            return None
        if 0x08 <= tag <= 0x2F:
            return tag - 8
        if 0x30 <= tag <= 0x33:
            return self.new(self.number(tag - 0x30))
        if tag in (0x35, 0x36):
            return self.new(struct.unpack("<f", self.take(4))[0] if tag == 0x35 else struct.unpack("<d", self.take(8))[0])
        if 0x40 <= tag <= 0x64:
            return self.new(self.take(self.size(tag, 0x40)).decode())
        if 0x70 <= tag <= 0x94:
            return self.new(self.take(self.size(tag, 0x70)))
        if 0xA0 <= tag <= 0xC4:
            at = self.size(tag, 0xA0)
            if at >= len(self.seen):
                raise ValueError("the OPACK data points to nothing")
            return self.seen[at]
        if 0xD0 <= tag <= 0xDF:
            return [self.value(depth + 1) for _ in self.count(tag & 15)]
        if tag >= 0xE0 and tag <= 0xEF:
            result = {}
            for _ in self.count(tag & 15):
                key = self.value(depth + 1)
                if not isinstance(key, str):
                    raise ValueError("an OPACK key is not a text")
                result[key] = self.value(depth + 1)
            return result
        raise ValueError("unknown OPACK tag %#x" % tag)

    def count(self, n: int):
        """15 stands for "until the end mark"."""
        if n < 15:
            yield from range(n)
            return
        while self.data[self.at:self.at + 1] != bytes((END,)):
            yield
        self.at += 1
