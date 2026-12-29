"""A small WebSocket client (RFC 6455) for text messages."""

import base64
import hashlib
import os
import socket
import ssl
import struct
from urllib.parse import urlsplit

MAX_MESSAGE = 1 << 20
MAX_HEAD = 16 << 10
TEXT, CLOSE, PING, PONG = 1, 8, 9, 10


class WebSocketError(OSError):
    pass


class WebSocket:
    def __init__(self, sock: socket.socket, rest: bytes = b""):
        self._sock = sock
        self._rest = rest

    @classmethod
    def connect(cls, url: str, timeout: float, context: ssl.SSLContext | None = None) -> "WebSocket":
        u = urlsplit(url)
        if u.scheme not in ("ws", "wss") or not u.hostname:
            raise WebSocketError("not a WebSocket address")
        secure = u.scheme == "wss"
        sock = socket.create_connection((u.hostname, u.port or (443 if secure else 80)), timeout)
        try:
            if secure:
                context = context or ssl.create_default_context()
                sock = context.wrap_socket(sock, server_hostname=u.hostname)
            key = base64.b64encode(os.urandom(16)).decode()
            path = (u.path or "/") + ("?" + u.query if u.query else "")
            sock.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                          "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n"
                          % (path, u.netloc.rpartition("@")[2], key)).encode("ascii"))
            head = b""
            while b"\r\n\r\n" not in head:
                part = sock.recv(4096)
                if not part or len(head) > MAX_HEAD:
                    raise WebSocketError("the server did not answer as a WebSocket")
                head += part
            head, _, rest = head.partition(b"\r\n\r\n")
            lines = head.decode("latin-1").split("\r\n")
            fields = {n.strip().lower(): v.strip() for n, _, v in (line.partition(":") for line in lines[1:])}
            digest = hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
            if lines[0].split(" ")[1:2] != ["101"] or \
                    fields.get("sec-websocket-accept") != base64.b64encode(digest).decode():
                raise WebSocketError("the server did not answer as a WebSocket")
            return cls(sock, rest)
        except BaseException:
            sock.close()
            raise

    def receive(self) -> str | None:
        """The next text message; None when the server has closed."""
        message = b""
        started = False
        while True:
            first, second = self._take(2)
            final, code, length = first & 0x80, first & 0x0F, second & 0x7F
            if first & 0x70 or second & 0x80:
                raise WebSocketError("broken WebSocket frame")
            if code >= 8 and (length > 125 or not final):
                raise WebSocketError("broken WebSocket frame")
            if length == 126:
                length, = struct.unpack(">H", self._take(2))
            elif length == 127:
                length, = struct.unpack(">Q", self._take(8))
            if length + len(message) > MAX_MESSAGE:
                raise WebSocketError("the server's message is too long")
            data = self._take(length)
            if code == PING:
                self._frame(PONG, data)
            elif code == CLOSE:
                return None
            elif code == PONG:
                pass
            elif code == (0 if started else TEXT):
                message += data
                started = True
                if final:
                    try:
                        return message.decode()
                    except UnicodeDecodeError as e:
                        raise WebSocketError("the server's message is not text") from e
            else:
                raise WebSocketError("unexpected WebSocket frame")

    def send(self, text: str) -> None:
        self._frame(TEXT, text.encode())

    def close(self) -> None:
        try:
            self._frame(CLOSE, struct.pack(">H", 1000))
        except OSError:
            pass
        self._sock.close()

    def _take(self, n: int) -> bytes:
        parts, have = [self._rest], len(self._rest)
        while have < n:
            part = self._sock.recv(min(65536, n - have))
            if not part:
                raise WebSocketError("the server ended the connection")
            parts.append(part)
            have += len(part)
        data = b"".join(parts)
        self._rest = data[n:]
        return data[:n]

    def _frame(self, code: int, data: bytes) -> None:
        n = len(data)
        head = bytes([0x80 | code])
        if n < 126:
            head += bytes([0x80 | n])
        elif n < 1 << 16:
            head += b"\xFE" + struct.pack(">H", n)
        else:
            head += b"\xFF" + struct.pack(">Q", n)
        mask = os.urandom(4)
        self._sock.sendall(head + mask + bytes(b ^ mask[i & 3] for i, b in enumerate(data)))
