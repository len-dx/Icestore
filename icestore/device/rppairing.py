"""The frames iOS uses for pairing and for the control channel: b"RPPairing", a length, and JSON."""

import base64
import json
import socket

from . import tlv8

MAGIC = b"RPPairing"
MAX_BODY = 0xFFFF


class BadFrame(Exception):
    """The other side does not speak this protocol, or hung up."""


def read_exact(sock: socket.socket, n: int) -> bytes:
    data = bytearray()
    while len(data) < n:
        try:
            more = sock.recv(n - len(data))
        except OSError as e:
            raise BadFrame("no answer: %s" % (e.strerror or e)) from e
        if not more:
            raise BadFrame("the connection was closed")
        data += more
    return bytes(data)


def dig(value, *path: str):
    """What lies at `path` in nested dictionaries, or None."""
    for key in path:
        value = value.get(key) if isinstance(value, dict) else None
    return value


class Channel:
    """`role` is what our frames say they come from. The pairable host says "device" as well."""

    def __init__(self, sock: socket.socket, role: str):
        self.sock, self.role = sock, role
        self.sent = 0

    def send(self, message: dict) -> None:
        body = json.dumps({"message": message, "originatedBy": self.role, "sequenceNumber": self.sent},
                          separators=(",", ":"), sort_keys=True).encode()
        if len(body) > MAX_BODY:
            raise BadFrame("a message is too long")
        self.sent += 1
        try:
            self.sock.sendall(MAGIC + len(body).to_bytes(2, "big") + body)
        except OSError as e:
            raise BadFrame("not sent: %s" % (e.strerror or e)) from e

    def receive(self) -> dict:
        head = read_exact(self.sock, len(MAGIC) + 2)
        if not head.startswith(MAGIC):
            raise BadFrame("the answer is not from the pairing service")
        try:
            message = json.loads(read_exact(self.sock, int.from_bytes(head[-2:], "big")))["message"]
        except (ValueError, KeyError, TypeError, RecursionError) as e:
            raise BadFrame("the answer cannot be read") from e
        return message if isinstance(message, dict) else {}

    def send_plain(self, value: dict) -> None:
        self.send({"plain": {"_0": value}})

    def receive_plain(self):
        return dig(self.receive(), "plain", "_0")

    def send_pairing(self, kind: str, items: list[tuple[int, bytes]], new: bool = False) -> None:
        self.send_plain({"event": {"_0": {"pairingData": {"_0": {
            "data": base64.b64encode(tlv8.encode(items)).decode(), "startNewSession": new, "kind": kind}}}}})

    def receive_pairing(self) -> dict[int, bytes]:
        while True:
            event = dig(self.receive_plain(), "event", "_0")
            if dig(event, "awaitingUserConsent") is not None:
                continue
            data = dig(event, "pairingData", "_0", "data")
            if not isinstance(data, str):
                raise BadFrame("the device ended pairing: %s" %
                               (", ".join(event) if isinstance(event, dict) else "no data"))
            try:
                return tlv8.decode(base64.b64decode(data))
            except ValueError as e:
                raise BadFrame("the pairing data cannot be read") from e
