"""RemoteXPC: Apple's messages between processes, sent over a very plain kind of HTTP/2.

Every connection has two lasting streams, 1 and 3. Large files get streams of their own, from 5 on."""

import struct
import uuid
from dataclasses import dataclass

from icestore.core.tasks import DeviceError

from .tcp import Connection

PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
DATA, HEADERS, RESET, SETTINGS, PING, GOAWAY, WINDOW = 0, 1, 3, 4, 6, 7, 8
END_STREAM, IS_ANSWER, END_HEADERS = 1, 1, 4
MAIN, REPLIES, FIRST_FILE = 1, 3, 5
FRAME = 16384
MAX_MESSAGE = 16 << 20
MAX_DEPTH = 32

WRAPPER, PAYLOAD = 0x29B00B92, 0x42133742
ALWAYS, HAS_DATA, WANTS_REPLY, OPENS_FILE, OPENS_REPLIES = 0x1, 0x100, 0x10000, 0x100000, 0x400000

NULL, BOOL, INT, UINT, DOUBLE, DATE, BYTES, STRING, UUID, ARRAY, DICT, FILE = (
    0x1000, 0x2000, 0x3000, 0x4000, 0x5000, 0x7000, 0x8000, 0x9000, 0xA000, 0xE000, 0xF000, 0x1A000)


class XpcError(DeviceError):
    pass


@dataclass
class File:
    """Stands in a message for a file sent after it."""

    id: int
    size: int


class Signed(int):
    """A number that has to go as a signed one. The others go unsigned when they can."""


def encode(value) -> bytes:
    return struct.pack("<II", PAYLOAD, 5) + _encode(value)


def _encode(v) -> bytes:
    def as_(kind: int, data: bytes) -> bytes:
        return struct.pack("<I", kind) + data

    def sized(kind: int, data: bytes) -> bytes:
        return as_(kind, struct.pack("<I", len(data)) + data + bytes(-len(data) % 4))

    if v is None:
        return as_(NULL, b"")
    if isinstance(v, bool):
        return as_(BOOL, struct.pack("<I", v))
    if isinstance(v, int):
        if isinstance(v, Signed) or v < 0:
            return as_(INT, struct.pack("<q", v))
        return as_(UINT, struct.pack("<Q", v))
    if isinstance(v, float):
        return as_(DOUBLE, struct.pack("<d", v))
    if isinstance(v, bytes):
        return sized(BYTES, v)
    if isinstance(v, str):
        return sized(STRING, v.encode() + b"\0")
    if isinstance(v, uuid.UUID):
        return as_(UUID, v.bytes)
    if isinstance(v, File):
        return as_(FILE, struct.pack("<Q", v.id) + _encode({"s": v.size}))
    if isinstance(v, list):
        return sized(ARRAY, struct.pack("<I", len(v)) + b"".join(map(_encode, v)))
    if isinstance(v, dict):
        parts = [struct.pack("<I", len(v))]
        for key, item in v.items():
            name = key.encode() + b"\0"
            parts += name + bytes(-len(name) % 4), _encode(item)
        return sized(DICT, b"".join(parts))
    raise TypeError(type(v).__name__)


def decode(data: bytes):
    """Raises XpcError."""
    if len(data) < 8 or struct.unpack_from("<I", data)[0] != PAYLOAD:
        raise XpcError("this is not an XPC message")
    try:
        return _Reader(data).value(0)
    except (struct.error, UnicodeDecodeError) as e:
        raise XpcError("the XPC message is damaged") from e


class _Reader:
    def __init__(self, data: bytes):
        self.data, self.at = data, 8

    def unpack(self, form: str):
        value = struct.unpack_from(form, self.data, self.at)[0]
        self.at += struct.calcsize(form)
        return value

    def take(self, n: int) -> bytes:
        """`n` bytes, and what fills them up to a multiple of 4."""
        data = self.data[self.at:self.at + n]
        if len(data) < n:
            raise XpcError("the XPC message is cut off")
        self.at += n + -n % 4
        return data

    def value(self, depth: int):
        if depth > MAX_DEPTH:
            raise XpcError("the XPC message is nested too deeply")
        kind = self.unpack("<I")
        if kind == NULL:
            return None
        if kind == BOOL:
            return self.unpack("<I") & 0xFF != 0
        if kind in (INT, UINT, DOUBLE, DATE):
            return self.unpack({INT: "<q", DOUBLE: "<d"}.get(kind, "<Q"))
        if kind == BYTES:
            return self.take(self.unpack("<I"))
        if kind == STRING:
            return self.take(self.unpack("<I")).partition(b"\0")[0].decode()
        if kind == UUID:
            return uuid.UUID(bytes=self.take(16))
        if kind == FILE:
            number, about = self.unpack("<Q"), self.value(depth + 1)
            return File(number, about.get("s", 0) if isinstance(about, dict) else 0)
        if kind == ARRAY:
            self.unpack("<I")
            return [self.value(depth + 1) for _ in range(self.unpack("<I"))]
        if kind == DICT:
            self.unpack("<I")
            result = {}
            for _ in range(self.unpack("<I")):
                end = self.data.find(b"\0", self.at)
                if end < 0:
                    raise XpcError("the XPC message is cut off")
                key = self.take(end + 1 - self.at)[:-1].decode()
                result[key] = self.value(depth + 1)
            return result
        raise XpcError("unknown XPC type %#x" % kind)


def wrap(flags: int, body: bytes = b"", number: int = 0) -> bytes:
    return struct.pack("<IIQQ", WRAPPER, flags | ALWAYS, len(body), number) + body


class RemoteXpc:
    def __init__(self, connection: Connection):
        self._c = connection
        self._in = {MAIN: bytearray(), REPLIES: bytearray()}
        self._first_window = 65535
        self._windows = {0: 65535}  # what the device still takes, in all (0) and by stream
        self._next_file = FIRST_FILE
        connection.write(PREFACE)
        self._frame(SETTINGS, 0, 0, struct.pack(">HIHI", 3, 100, 4, 1 << 20))
        self._frame(WINDOW, 0, 0, struct.pack(">I", (1 << 20) - 65535))
        self._frame(HEADERS, END_HEADERS, MAIN)
        self._data(MAIN, wrap(0, encode({}), 1))
        self._frame(HEADERS, END_HEADERS, REPLIES)
        self._data(REPLIES, wrap(OPENS_REPLIES, number=1))
        self._data(MAIN, wrap(0x200, number=1))

    def close(self) -> None:
        self._c.close()

    def send(self, message: dict, reply: bool = False) -> None:
        self._data(MAIN, wrap(HAS_DATA | (WANTS_REPLY if reply else 0), encode(message), 1))

    def send_file(self, number: int, data) -> None:
        """The bytes of the `File` with this number in the message before. `data` gives them in pieces."""
        stream = self._next_file
        self._next_file += 2
        self._frame(HEADERS, END_HEADERS, stream)
        self._data(stream, wrap(OPENS_FILE, number=number))
        for piece in data:
            self._data(stream, piece)
        self._frame(DATA, END_STREAM, stream)

    def receive(self, timeout: float = 60) -> dict:
        """The next message that says something."""
        while True:
            for waiting in self._in.values():
                while len(waiting) >= 24:
                    magic, _, size, _ = struct.unpack_from("<IIQQ", waiting)
                    if magic != WRAPPER or size > MAX_MESSAGE:
                        raise XpcError("this is not an XPC message")
                    if len(waiting) < 24 + size:
                        break
                    body = bytes(waiting[24:24 + size])
                    del waiting[:24 + size]
                    message = decode(body) if body else None
                    if message:
                        if not isinstance(message, dict):
                            raise XpcError("the XPC message has an unknown form")
                        return message
            self._take_frame(timeout)

    def _frame(self, kind: int, flags: int, stream: int, data: bytes = b"") -> None:
        self._c.write(struct.pack(">I", len(data))[1:] + struct.pack(">BBI", kind, flags, stream) + data)

    def _data(self, stream: int, data: bytes) -> None:
        self._windows.setdefault(stream, self._first_window)
        view = memoryview(data)
        while view:
            n = min(len(view), FRAME, self._windows[0], self._windows[stream])
            if n <= 0:
                self._take_frame(60)
                continue
            self._windows[0] -= n
            self._windows[stream] -= n
            self._frame(DATA, 0, stream, bytes(view[:n]))
            view = view[n:]

    def _take_frame(self, timeout: float) -> None:
        head = self._c.read_exact(9, timeout)
        size, (kind, flags, stream) = int.from_bytes(head[:3], "big"), struct.unpack_from(">BBI", head, 3)
        if size > MAX_MESSAGE:
            raise XpcError("an HTTP/2 frame is too long")
        body = self._c.read_exact(size, timeout)
        if kind == DATA and body:
            for s in (0, stream):
                self._frame(WINDOW, 0, s, struct.pack(">I", len(body)))
            if stream in self._in:
                self._in[stream] += body
                if len(self._in[stream]) > MAX_MESSAGE + (1 << 20):
                    raise XpcError("an XPC message is too long")
        elif kind == SETTINGS and not flags & IS_ANSWER:
            for key, value in struct.iter_unpack(">HI", body[:len(body) // 6 * 6]):
                if key == 4:
                    for s in self._windows.keys() - {0}:
                        self._windows[s] += value - self._first_window
                    self._first_window = value
            self._frame(SETTINGS, IS_ANSWER, 0)
        elif kind == WINDOW and size == 4:
            self._windows.setdefault(stream, self._first_window)
            self._windows[stream] += int.from_bytes(body, "big") & 0x7FFFFFFF
        elif kind == PING and not flags & IS_ANSWER:
            self._frame(PING, IS_ANSWER, 0, body)
        elif kind == RESET and stream < FIRST_FILE:  # those of files end this way when all went well
            raise XpcError("the device ended the XPC connection")
        elif kind == GOAWAY:
            raise XpcError("the device closed the XPC connection: %s" % body[8:].decode("utf-8", "replace"))
