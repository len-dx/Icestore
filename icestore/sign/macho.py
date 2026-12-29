"""Mach-O, the format of iOS programs and libraries: reads and changes what signing needs.

Only the start of a file (its head) is kept in memory; the code itself streams past."""

import struct
from dataclasses import dataclass

THIN, FAT, FAT_64 = b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"
ARM64 = 0x0100000C
SEGMENT, SIGNATURE, UUID = 0x19, 0x1D, 0x1B
ENCRYPTION = (0x21, 0x2C)
LOAD, LOAD_WEAK = 0xC, 0x80000018
LIBRARIES = (LOAD, LOAD_WEAK, 0x8000001F, 0x80000023)  # also re-exported and upward ones
# Commands that hold the place and size of one piece of __LINKEDIT.
PIECES = (0x1E, 0x26, 0x29, 0x2B, 0x2E, 0x80000033, 0x80000034, 0x36)
SYMBOLS, DYNAMIC_SYMBOLS, DYLD_INFO = 0x2, 0xB, (0x22, 0x80000022)
EXECUTE = 2
LOADABLE = (EXECUTE, 6, 8)  # programs, libraries, plug-ins
PAGE = 16384
MAX_HEAD = 4 << 20
ROOM = 8192


class BadMachO(ValueError):
    pass


@dataclass
class Slice:
    offset: int
    size: int
    cpu: int
    subtype: int


@dataclass
class Segment:
    at: int  # of its load command
    vmsize: int
    offset: int
    size: int


@dataclass
class Library:
    name: str
    weak: bool


def is_code(start: bytes) -> bool:
    """Whether a file with these first bytes may be something iOS loads. A Java class starts like a fat
    file, but has its version where the number of slices is."""
    if len(start) < 16:
        return False
    if start[:4] in (FAT, FAT_64):
        return 0 < struct.unpack_from(">I", start, 4)[0] <= 16
    return start[:4] == THIN and struct.unpack_from("<I", start, 12)[0] in LOADABLE


def slices(f, size: int) -> list[Slice]:
    """`f` is at the start and is read as far as needed."""
    start = read_exact(f, 8)
    if start[:4] not in (FAT, FAT_64):
        cpu, subtype = struct.unpack("<II", start[4:] + read_exact(f, 4)) if start[:4] == THIN else (0, 0)
        return [Slice(0, size, cpu, subtype)]
    form, step = (">5I", 20) if start[:4] == FAT else (">IIQQII", 32)
    count = struct.unpack_from(">I", start, 4)[0]
    if not 0 < count <= 16:
        raise BadMachO("bad fat header")
    table = read_exact(f, count * step)
    found = [Slice(offset, length, cpu, subtype) for cpu, subtype, offset, length, *_ in struct.iter_unpack(form, table)]
    if any(s.offset < 8 + count * step or s.offset + s.size > size for s in found):
        raise BadMachO("a slice lies outside the file")
    return found


def best(found: list[Slice]) -> Slice | None:
    """The code iPhones run: plain arm64 before arm64e."""
    return min((s for s in found if s.cpu == ARM64), key=lambda s: s.subtype & 0xFFFFFF, default=None)


def read_exact(f, n: int) -> bytes:
    parts, left = [], n
    while left:
        part = f.read(left)
        if not part:
            raise BadMachO("the file is cut off")
        parts.append(part)
        left -= len(part)
    return b"".join(parts)


def read_head(f, size: int) -> bytes:
    """`f` is at the start of a thin file of `size` bytes."""
    head = read_exact(f, min(size, PAGE))
    if len(head) < 32:
        raise BadMachO("the file is cut off")
    want = min(size, 32 + struct.unpack_from("<I", head, 20)[0] + ROOM, MAX_HEAD)
    return head + (read_exact(f, want - len(head)) if want > len(head) else b"")


class Thin:
    """One architecture, by its head and whole size."""

    def __init__(self, head: bytes, size: int):
        if len(head) < 32 or head[:4] != THIN:
            raise BadMachO("not 64-bit code")
        self.head, self.size = head, size
        self.cpu, _, self.kind, count, length = struct.unpack_from("<5I", head, 4)
        self.commands_end = 32 + length
        if self.commands_end > len(head):
            raise BadMachO("the load commands are cut off")
        self.commands: list[tuple[int, int, int]] = []  # (command, place, size)
        at = 32
        for _ in range(count):
            if at + 8 > self.commands_end:
                raise BadMachO("the load commands are cut off")
            command, n = struct.unpack_from("<II", head, at)
            if n < 8 or at + n > self.commands_end:
                raise BadMachO("a load command has a wrong size")
            self.commands.append((command, at, n))
            at += n
        self.first_section = size
        self.signature: tuple[int, int, int] | None = None  # (place of the command, offset, size)
        self.uuid = ""
        self.encrypted = False
        segments = {}
        for command, at, n in self.commands:
            if command == SEGMENT and n >= 72:
                segments[head[at + 8:at + 24].rstrip(b"\0")] = self._segment(at, n)
            elif command == SIGNATURE and n >= 16:
                self.signature = (at, *struct.unpack_from("<II", head, at + 8))
            elif command == UUID and n >= 24:
                self.uuid = head[at + 8:at + 24].hex().upper()
            elif command in ENCRYPTION and n >= 20:
                self.encrypted = struct.unpack_from("<I", head, at + 16)[0] != 0
        if b"__TEXT" not in segments or b"__LINKEDIT" not in segments:
            raise BadMachO("a segment is missing")
        self.text: Segment = segments[b"__TEXT"]
        self.linkedit: Segment = segments[b"__LINKEDIT"]
        if any(s.size and s.offset > self.linkedit.offset for s in segments.values()):
            raise BadMachO("__LINKEDIT is not the last segment")

    def _segment(self, at: int, n: int) -> Segment:
        vmsize, offset, size = struct.unpack_from("<QQQ", self.head, at + 32)
        for i in range(min(struct.unpack_from("<I", self.head, at + 64)[0], (n - 72) // 80)):
            if place := struct.unpack_from("<I", self.head, at + 72 + i * 80 + 48)[0]:
                self.first_section = min(self.first_section, place)
        return Segment(at, vmsize, offset, size)

    @property
    def is_executable(self) -> bool:
        return self.kind == EXECUTE

    @property
    def code_end(self) -> int:
        """Where the new signature may go. Tools that change libraries often leave the old one in disorder, so
        what matters is that nothing else lies behind it."""
        used = self._used()
        if self.signature and max(used, self.linkedit.offset) <= self.signature[1] <= self.size:
            return self.signature[1]
        end = max(used, self.linkedit.offset + self.linkedit.size)
        if end > self.size:
            raise BadMachO("the file is cut off")
        return end

    def _used(self) -> int:
        """Where the last piece ends that a load command names, besides the signature."""
        end = 0
        for command, at, n in self.commands:
            v = struct.unpack_from("<%dI" % (n // 4), self.head, at)
            pieces = []
            if command in PIECES and len(v) >= 4:
                pieces = [(v[2], v[3])]
            elif command == SYMBOLS and len(v) >= 6:
                pieces = [(v[2], v[3] * 16), (v[4], v[5])]
            elif command == DYNAMIC_SYMBOLS and len(v) >= 20:
                pieces = [(v[i], v[i + 1] * each) for i, each in ((8, 8), (10, 56), (12, 4), (14, 4), (16, 8), (18, 8))]
            elif command in DYLD_INFO and len(v) >= 12:
                pieces = [(v[i], v[i + 1]) for i in range(2, 12, 2)]
            end = max([end] + [place + size for place, size in pieces if place and size])
        return end

    def libraries(self) -> list[Library]:
        found = []
        for command, at, n in self.commands:
            if command in LIBRARIES and n > 24:
                name = self.head[at + struct.unpack_from("<I", self.head, at + 8)[0]:at + n].partition(b"\0")[0]
                found.append(Library(name.decode("utf-8", "replace"), command == LOAD_WEAK))
        return found

    def with_signature(self, offset: int, size: int) -> bytes:
        """The head for a file whose signature is there."""
        head = bytearray(self.head)
        if self.signature:
            struct.pack_into("<II", head, self.signature[0] + 8, offset, size)
        else:
            head = self._added(struct.pack("<IIII", SIGNATURE, 16, offset, size))
        used = offset + size - self.linkedit.offset
        struct.pack_into("<Q", head, self.linkedit.at + 32, max(self.linkedit.vmsize, -(-used // PAGE) * PAGE))
        struct.pack_into("<Q", head, self.linkedit.at + 48, used)
        return bytes(head)

    def with_library(self, name: str, weak: bool = True) -> bytes:
        """The head of a file that also loads this library. It asks for no version, or iOS would refuse tweaks,
        which have none."""
        text = name.encode() + b"\0"
        text += bytes(-len(text) % 8)
        return bytes(self._added(struct.pack("<6I", LOAD_WEAK if weak else LOAD, 24 + len(text), 24, 2, 0x10000, 0) + text,
                                 0 if self.signature else 16))

    def _added(self, command: bytes, spare: int = 0) -> bytearray:
        end = self.commands_end + len(command)
        if end + spare > min(self.first_section, len(self.head)) or any(self.head[self.commands_end:end]):
            raise BadMachO("no room for another load command")
        head = bytearray(self.head)
        head[self.commands_end:end] = command
        struct.pack_into("<II", head, 16, len(self.commands) + 1, end - 32)
        return head
