"""Apple's CoreADI library, fetched from Apple's own iTunes download.

Only the few megabytes that hold it are downloaded. Both the download and the
extracted library must match pinned hashes before anything is written."""

import hashlib
import os
import struct
import zlib
from pathlib import Path
from typing import Callable

URL = ("https://secure-appldnld.apple.com/itunes12/041-56365-20210413-"
       "79A5AC6D-6B0A-46EC-B399-5A381183E3BE/iTunes12.8.3.dmg")
FIRST = 184678769
LAST = 188150363
PAYLOAD_SHA256 = "8a6c068c95036326eb2d2885fa60912ed0f7229d0939ae92934a70a3bb6cf025"
LIBRARY_SHA256 = "2eafc3c79c7f41a8afbfbeaaf23ee5dab5ad5bda55ec8e54dbc0ddf1d20ce630"
DISPATCH = 0x979A0
FILE_NAME = "CoreADI-4.19-x86_64"
MEMBER = "CoreADI.framework/Versions/A/CoreADI"
MAX_UNPACKED = 64 << 20
CPU_X86_64 = 0x01000007


class CoreAdiError(Exception):
    pass


def extract(payload: bytes) -> bytes:
    """The x86-64 library inside the gzip'd cpio archive `payload`."""
    try:
        unpacker = zlib.decompressobj(31)
        archive = unpacker.decompress(payload, MAX_UNPACKED + 1)
    except zlib.error as e:
        raise CoreAdiError("the CoreADI download is not a gzip archive") from e
    if len(archive) > MAX_UNPACKED:
        raise CoreAdiError("the CoreADI archive is too large")
    return _x86_64(_member(archive))


def _member(archive: bytes) -> bytes:
    at = 0
    while archive[at:at + 6] == b"070707":
        try:
            name_size = int(archive[at + 59:at + 65], 8)
            size = int(archive[at + 65:at + 76], 8)
        except ValueError as e:
            raise CoreAdiError("the CoreADI archive is damaged") from e
        start = at + 76 + name_size
        if name_size < 1 or size < 0 or start + size > len(archive):
            raise CoreAdiError("the CoreADI archive is cut off")
        name = archive[at + 76:start - 1]
        if name.endswith(MEMBER.encode()) and size:
            return archive[start:start + size]
        if name == b"TRAILER!!!":
            break
        at = start + size
    raise CoreAdiError("the archive holds no CoreADI")


def _x86_64(fat: bytes) -> bytes:
    if len(fat) >= 8:
        magic, count = struct.unpack_from(">II", fat)
        if magic == 0xCAFEBABE and count <= 16 and len(fat) >= 8 + 20 * count:
            for i in range(count):
                cpu, _, offset, size, _ = struct.unpack_from(">5I", fat, 8 + 20 * i)
                if cpu == CPU_X86_64 and offset + size <= len(fat):
                    return fat[offset:offset + size]
    raise CoreAdiError("CoreADI has no x86-64 part")


def ensure(folder: Path, fetch: Callable[[str, int, int], bytes]) -> Path:
    """The verified library in `folder`, downloaded when it is not there.
    `fetch(url, first, last)` returns those bytes, both ends included."""
    path = Path(folder) / FILE_NAME
    if path.is_file() and _sha256(path.read_bytes()) == LIBRARY_SHA256:
        return path
    payload = fetch(URL, FIRST, LAST)
    if len(payload) != LAST - FIRST + 1:
        raise CoreAdiError("the CoreADI download is incomplete; try again")
    if _sha256(payload) != PAYLOAD_SHA256:
        raise CoreAdiError("the CoreADI download is not the expected file")
    library = extract(payload)
    if _sha256(library) != LIBRARY_SHA256:
        raise CoreAdiError("the extracted CoreADI is not the expected file")
    part = path.with_name(path.name + ".part")
    try:
        part.write_bytes(library)
        os.replace(part, path)
    finally:
        part.unlink(missing_ok=True)
    return path


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
