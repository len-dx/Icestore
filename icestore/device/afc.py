"""AFC, the device's file service: its media folder, or one app's files."""

import struct
from pathlib import Path
from typing import Callable

from .service import Plist, ServiceError
from .session import Session

MAGIC = b"CFA6LPAA"
STATUS, DATA, LIST, REMOVE, MAKE_FOLDER, OPEN, OPENED, READ, WRITE, CLOSE = 1, 2, 3, 8, 9, 13, 14, 15, 16, 20
FOR_READING, FOR_WRITING = 1, 3
PIECE = 1 << 20
MAX_ANSWER = 64 << 20
NOT_FOUND, EXISTS, NO_SPACE = 8, 16, 18
ERRORS = {NOT_FOUND: "there is no such file", 10: "not allowed", EXISTS: "it exists already", NO_SPACE: "no free space"}


class AfcError(ServiceError):
    def __init__(self, code: int, what: str):
        super().__init__("%s: %s" % (what, ERRORS.get(code, "error %d" % code)))
        self.code = code


class Afc:
    def __init__(self, service: Plist):
        self._s, self._count = service, 0

    @classmethod
    def open(cls, session: Session) -> "Afc":
        return cls(Plist.open(session, "com.apple.afc.shim.remote"))

    @classmethod
    def container(cls, session: Session, identifier: str, documents: bool = True) -> "Afc":
        """An app's files: those it shares with the user, or all of an app signed for development."""
        s = Plist.open(session, "com.apple.mobile.house_arrest.shim.remote")
        try:
            answer = s.ask({"Command": "VendDocuments" if documents else "VendContainer", "Identifier": identifier})
            if answer.get("Status") != "Complete":
                raise ServiceError("the files of %s are closed: %s" % (identifier, answer.get("Error")))
            return cls(s)
        except BaseException:
            s.close()
            raise

    def close(self) -> None:
        self._s.close()

    def __enter__(self) -> "Afc":
        return self

    def __exit__(self, *_) -> None:
        self.close()

    def _do(self, action: int, head: bytes, data: bytes = b"", what: str = "") -> bytes:
        c = self._s.connection
        first = 40 + len(head)
        c.write(b"".join((MAGIC, struct.pack("<4Q", first + len(data), first, self._count, action), head, data)))
        self._count += 1
        magic, size, _, _, kind = struct.unpack("<8s4Q", c.read_exact(40))
        if magic != MAGIC or not 40 <= size <= MAX_ANSWER:
            raise ServiceError("the file service's answer cannot be read")
        body = c.read_exact(size - 40)
        if kind == STATUS:
            code = int.from_bytes(body[:8], "little")
            if code:
                raise AfcError(code, what)
            return b""
        if kind not in (DATA, OPENED):
            raise ServiceError("the file service gave an unknown answer")
        return body

    def mkdir(self, path: str) -> None:
        self._do(MAKE_FOLDER, path.encode() + b"\0", what=path)

    def remove(self, path: str) -> None:
        self._do(REMOVE, path.encode() + b"\0", what=path)

    def list(self, path: str) -> list[str]:
        names = self._do(LIST, path.encode() + b"\0", what=path).decode("utf-8", "replace").split("\0")
        return [n for n in names if n not in ("", ".", "..")]

    def info(self, path: str) -> dict[str, str]:
        fields = self._do(10, path.encode() + b"\0", what="file information").decode().split("\0")
        return dict(zip(fields[::2], fields[1::2]))

    def _open(self, path: str, mode: int) -> bytes:
        handle = self._do(OPEN, struct.pack("<Q", mode) + path.encode() + b"\0", what=path)
        if len(handle) != 8:
            raise ServiceError("the file service gave an unknown answer")
        return handle

    def write_file(self, path: str, local: Path, progress: Callable[[int, int], None] = lambda done, total: None) -> None:
        """`progress` may raise to stop. What was written until then stays for the caller to remove."""
        total = local.stat().st_size
        with open(local, "rb") as f:
            handle, done = self._open(path, FOR_WRITING), 0
            while data := f.read(PIECE):
                progress(done, total)
                self._do(WRITE, handle, data, path)
                done += len(data)
            self._do(CLOSE, handle, what=path)
            progress(done, total)

    def write(self, path: str, data: bytes) -> None:
        handle = self._open(path, FOR_WRITING)
        for at in range(0, len(data), PIECE):
            self._do(WRITE, handle, data[at:at + PIECE], path)
        self._do(CLOSE, handle, what=path)

    def read_file(self, path: str, limit: int) -> bytes:
        handle, parts, left = self._open(path, FOR_READING), [], limit
        while left and (data := self._do(READ, handle + struct.pack("<Q", min(left, PIECE)), what=path)):
            parts.append(data)
            left -= len(data)
        self._do(CLOSE, handle, what=path)
        return b"".join(parts)
