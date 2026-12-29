"""TLS 1.2 with a shared key (RFC 4279), the client side, with the two suites iOS takes for its tunnel."""

import hashlib
import hmac
import os
import socket
import struct

from icestore.core import crypto

VERSION = b"\3\3"
CHANGE, ALERT, HANDSHAKE, DATA = 20, 21, 22, 23
CLIENT_HELLO, SERVER_HELLO, SERVER_DONE, KEY_EXCHANGE, FINISHED = 1, 2, 14, 16, 20
MAX_PLAIN = 16384
MAX_RECORD = MAX_PLAIN + 2048
SUITES = {0x00AF: (32, "sha384", "sha384"), 0x008C: (16, "sha1", "sha256")}  # AES key, MAC, key derivation
ALERTS = {0: "it closed the tunnel", 20: "bad record", 40: "no common settings", 47: "illegal parameter",
          51: "wrong key", 70: "other TLS version", 80: "internal error", 115: "unknown key"}


class TlsError(Exception):
    pass


class Keys:
    """One direction."""

    def __init__(self, suite: int, mac_key: bytes, key: bytes):
        self._mac_name = SUITES[suite][1]
        self._mac_size = len(mac_key)
        self._mac_key, self._key = mac_key, key
        self._count = 0

    def _mac(self, kind: int, plain: bytes) -> bytes:
        head = struct.pack(">QB2sH", self._count, kind, VERSION, len(plain))
        return hmac.digest(self._mac_key, head + plain, self._mac_name)

    def seal(self, kind: int, data: bytes) -> bytes:
        out = []
        for at in range(0, len(data), MAX_PLAIN):
            plain = data[at:at + MAX_PLAIN]
            body = plain + self._mac(kind, plain)
            self._count += 1
            pad = 16 - len(body) % 16
            iv = os.urandom(16)
            sealed = crypto.aes_cbc_encrypt(self._key, iv, body + bytes((pad - 1,)) * pad)
            out += struct.pack(">B2sH", kind, VERSION, 16 + len(sealed)), iv, sealed
        return b"".join(out)

    def open(self, kind: int, body: bytes) -> bytes:
        if len(body) % 16 or len(body) < 16 + self._mac_size + 1:
            raise TlsError("a record has a wrong length")
        data = crypto.aes_cbc_decrypt(self._key, body[:16], body[16:])
        pad = data[-1] + 1
        padded = pad + self._mac_size <= len(data) and data[-pad:] == bytes((pad - 1,)) * pad
        end = len(data) - self._mac_size - (pad if padded else 1)
        plain = data[:end]
        # Compared in both cases, so that the time does not tell which of the two was wrong.
        if not crypto.same(data[end:end + self._mac_size], self._mac(kind, plain)) or not padded:
            raise TlsError("a record was changed on the way")
        self._count += 1
        return plain


class Reader:
    def __init__(self, sock: socket.socket):
        self._file = sock.makefile("rb", 1 << 18)
        self.keys: Keys | None = None

    def record(self) -> tuple[int, bytes]:
        kind, size = struct.unpack(">BxxH", self._take(5))
        if size > MAX_RECORD:
            raise TlsError("a record is too long")
        body = self._take(size)
        if self.keys and kind != CHANGE:
            body = self.keys.open(kind, body)
        if kind == ALERT:
            code = body[1] if len(body) > 1 else -1
            raise TlsError("the device ended TLS: %s" % ALERTS.get(code, "alert %d" % code))
        return kind, body

    def _take(self, n: int) -> bytes:
        try:
            data = self._file.read(n)
        except (OSError, ValueError) as e:
            raise TlsError("no answer: %s" % e) from e
        if len(data) < n:
            raise TlsError("the connection was closed")
        return data

    def read(self) -> bytes:
        """The next data, never empty."""
        while True:
            kind, body = self.record()
            if kind == DATA and body:
                return body


class Writer:
    def __init__(self, sock: socket.socket):
        self._sock = sock
        self.keys: Keys | None = None

    def write(self, data: bytes) -> None:
        self.send(self.keys.seal(DATA, data))

    def send(self, records: bytes) -> None:
        try:
            self._sock.sendall(records)
        except OSError as e:
            raise TlsError("not sent: %s" % e) from e


def prf(name: str, secret: bytes, label: bytes, seed: bytes, n: int) -> bytes:
    out, a, seed = b"", label + seed, label + seed
    while len(out) < n:
        a = hmac.digest(secret, a, name)
        out += hmac.digest(secret, a + seed, name)
    return out[:n]


def derive(suite: int, psk: bytes, client_random: bytes, server_random: bytes) -> tuple[bytes, Keys, Keys]:
    """The master secret, and the keys of client and server."""
    key_size, mac, name = SUITES[suite]
    n = struct.pack(">H", len(psk))
    master = prf(name, n + bytes(len(psk)) + n + psk, b"master secret", client_random + server_random, 48)
    m = hashlib.new(mac).digest_size
    block = prf(name, master, b"key expansion", server_random + client_random, 2 * (m + key_size))
    macs, keys = block[:2 * m], block[2 * m:]
    return master, Keys(suite, macs[:m], keys[:key_size]), Keys(suite, macs[m:], keys[key_size:])


def message(kind: int, body: bytes) -> bytes:
    return bytes((kind,)) + len(body).to_bytes(3, "big") + body


def plain_record(kind: int, body: bytes) -> bytes:
    return struct.pack(">B2sH", kind, VERSION, len(body)) + body


def connect(sock: socket.socket, psk: bytes) -> tuple[Reader, Writer]:
    """Raises TlsError. The two halves can be used in two threads."""
    reader, writer = Reader(sock), Writer(sock)
    ours = os.urandom(32)
    suites = b"".join(struct.pack(">H", s) for s in SUITES)
    talk = message(CLIENT_HELLO, VERSION + ours + b"\0" + struct.pack(">H", len(suites)) + suites + b"\1\0")
    writer.send(plain_record(HANDSHAKE, talk))

    theirs, suite, pending, done = b"", 0, b"", False
    while not done:
        kind, body = reader.record()
        if kind != HANDSHAKE or len(talk) > 1 << 16:
            raise TlsError("an unexpected answer")
        talk += body
        pending += body
        while len(pending) >= 4 and len(pending) >= (end := 4 + int.from_bytes(pending[1:4], "big")):
            kind, body, pending = pending[0], pending[4:end], pending[end:]
            if kind == SERVER_HELLO:
                if len(body) < 38 or len(body) < 37 + body[34]:
                    raise TlsError("the greeting is cut off")
                theirs = body[2:34]
                suite = int.from_bytes(body[35 + body[34]:37 + body[34]], "big")
                if suite not in SUITES:
                    raise TlsError("the device chose an unknown cipher %#x" % suite)
            done = done or kind == SERVER_DONE
    if not theirs:
        raise TlsError("no greeting")

    name = SUITES[suite][2]
    master, to_server, from_server = derive(suite, psk, ours, theirs)
    exchange = message(KEY_EXCHANGE, b"\0\0")
    talk += exchange
    finished = message(FINISHED, prf(name, master, b"client finished", hashlib.new(name, talk).digest(), 12))
    writer.send(plain_record(HANDSHAKE, exchange) + plain_record(CHANGE, b"\1") + to_server.seal(HANDSHAKE, finished))
    talk += finished
    if reader.record()[0] != CHANGE:
        raise TlsError("an unexpected answer")
    reader.keys, writer.keys = from_server, to_server
    expected = message(FINISHED, prf(name, master, b"server finished", hashlib.new(name, talk).digest(), 12))
    kind, body = reader.record()
    if kind != HANDSHAKE or not crypto.same(body, expected):
        raise TlsError("the device has another key")
    return reader, writer
