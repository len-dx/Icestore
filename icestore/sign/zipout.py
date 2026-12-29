"""Writes a zip file. Python's own `zipfile` cannot take over a file from another zip as it is compressed there."""

import os
import struct
import time
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path

MAX_16, MAX_32 = 0xFFFF, 0xFFFFFFFF
FILE, LINK = 0o100000, 0o120000
CHUNK = 1 << 20
UTF8 = 0x800


@dataclass
class _Entry:
    name: bytes
    mode: int
    method: int
    when: tuple[int, int]
    flags: int = 0
    crc: int = 0
    packed: int = 0
    size: int = 0
    at: int = 0


class ZipOut:
    """The file gets its name when it is finished; until then it is NAME.part."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self._part = self.path.with_name(self.path.name + ".part")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._f = open(self._part, "wb", buffering=CHUNK)
        self._entries: list[_Entry] = []
        t = time.localtime()
        self._now = _dos((max(t.tm_year, 1980), *t[1:6]))

    def add(self, name: str, data: bytes, mode: int = 0o644) -> None:
        with self.stream(name, mode) as w:
            w.write(data)

    def stream(self, name: str, mode: int = 0o644) -> "_Writer":
        e = _Entry(name.encode(), FILE | mode & 0o777, 8, self._now)
        self._start(e)
        return _Writer(self, e)

    def link(self, name: str, target: bytes) -> None:
        e = _Entry(name.encode(), LINK | 0o777, 0, self._now, crc=zlib.crc32(target), packed=len(target),
                   size=len(target))
        self._start(e)
        self._f.write(target)
        self._entries.append(e)

    def copy(self, source, info: zipfile.ZipInfo) -> None:
        """Takes over a file as it is compressed in the zip opened as `source`."""
        source.seek(info.header_offset)
        head = source.read(30)
        if len(head) != 30 or head[:4] != b"PK\3\4":
            raise zipfile.BadZipFile("bad local header")
        source.seek(sum(struct.unpack_from("<HH", head, 26)), 1)
        # Zips made on Windows have no modes.
        mode = FILE | (info.external_attr >> 16 & 0o777 or 0o644)
        e = _Entry(info.filename.encode(), mode, info.compress_type, _dos(info.date_time), info.flag_bits & 6, info.CRC,
                   info.compress_size, info.file_size)
        self._start(e)
        left = e.packed
        while left:
            data = source.read(min(left, CHUNK))
            if not data:
                raise zipfile.BadZipFile("the file is cut off")
            self._f.write(data)
            left -= len(data)
        self._entries.append(e)

    def finish(self) -> None:
        start = self._f.tell()
        for e in self._entries:
            big = [n for n in (e.size, e.packed, e.at) if n >= MAX_32]
            extra = struct.pack("<HH%dQ" % len(big), 1, 8 * len(big), *big) if big else b""
            version = 45 if big else 20
            self._f.write(struct.pack("<4s6H3I5H2I", b"PK\1\2", 3 << 8 | version, version, e.flags, e.method, *e.when,
                                      e.crc, min(e.packed, MAX_32), min(e.size, MAX_32), len(e.name), len(extra), 0, 0,
                                      0, e.mode << 16, min(e.at, MAX_32)) + e.name + extra)
        end, count = self._f.tell(), len(self._entries)
        if count >= MAX_16 or end >= MAX_32:
            self._f.write(struct.pack("<4sQ2H2I4Q", b"PK\6\6", 44, 3 << 8 | 45, 45, 0, 0, count, count, end - start, start))
            self._f.write(struct.pack("<4sIQI", b"PK\6\7", 0, end, 1))
        self._f.write(struct.pack("<4s4H2IH", b"PK\5\6", 0, 0, min(count, MAX_16), min(count, MAX_16),
                                  min(end - start, MAX_32), min(start, MAX_32), 0))
        self._f.flush()
        os.fsync(self._f.fileno())
        self._f.close()
        os.replace(self._part, self.path)

    def abort(self) -> None:
        try:
            self._f.close()
        except OSError:  # what was not written yet did not fit
            pass
        self._part.unlink(missing_ok=True)

    def _start(self, e: _Entry) -> None:
        """Every size has room for 64 bits, as a streamed one is not known yet."""
        e.at = self._f.tell()
        e.flags |= 0 if e.name.isascii() else UTF8
        self._f.write(self._head(e))

    @staticmethod
    def _head(e: _Entry) -> bytes:
        big = max(e.size, e.packed) >= MAX_32
        extra = struct.pack("<HHQQ", 1, 16, e.size, e.packed) if big else struct.pack("<HH16x", 0xFFFF, 16)
        sizes = (MAX_32, MAX_32) if big else (e.packed, e.size)
        return struct.pack("<4s5H3I2H", b"PK\3\4", 45 if big else 20, e.flags, e.method, *e.when, e.crc, *sizes,
                           len(e.name), len(extra)) + e.name + extra

    def _end(self, e: _Entry) -> None:
        end = self._f.tell()
        self._f.seek(e.at)
        self._f.write(self._head(e))
        self._f.seek(end)
        self._entries.append(e)


class _Writer:
    def __init__(self, zip_out: ZipOut, e: _Entry):
        self._zip, self._e = zip_out, e
        self._deflate = zlib.compressobj(1, zlib.DEFLATED, -15)

    def write(self, data: bytes) -> None:
        self._e.crc = zlib.crc32(data, self._e.crc)
        self._e.size += len(data)
        self._put(self._deflate.compress(data))

    def _put(self, data: bytes) -> None:
        self._e.packed += len(data)
        self._zip._f.write(data)

    def __enter__(self) -> "_Writer":
        return self

    def __exit__(self, kind, *_) -> None:
        if kind is None:
            self._put(self._deflate.flush())
            self._zip._end(self._e)


def _dos(t: tuple) -> tuple[int, int]:
    return t[3] << 11 | t[4] << 5 | t[5] // 2, max(t[0] - 1980, 0) << 9 | t[1] << 5 | t[2]
