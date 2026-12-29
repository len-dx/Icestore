"""The tunnel to the device: control channel, TLS with the secret from it, and IPv6 packets inside."""

import json
import queue
import socket
import threading

from icestore.core import log

from .control import Control, ControlError
from .packets import Splitter
from .record import PairingRecord
from .rppairing import dig
from .tcp import Stack
from .tlspsk import Reader, TlsError, Writer, connect

MAGIC = b"CDTunnel"
MTU = 16000
BATCH = 256 << 10


class Tunnel:
    def __init__(self, control: Control, sock: socket.socket, reader: Reader, writer: Writer):
        self._control, self._sock = control, sock
        self._out: queue.SimpleQueue[bytes | None] = queue.SimpleQueue()
        hello, rest = _greet(reader, writer)
        try:
            local, remote = (socket.inet_pton(socket.AF_INET6, a.partition("/")[0]) for a in
                             (dig(hello, "clientParameters", "address"), hello["serverAddress"]))
            self.rsd_port = int(hello["serverRSDPort"])
            mtu = int(dig(hello, "clientParameters", "mtu") or 1280)
        except (KeyError, TypeError, ValueError, AttributeError, OSError) as e:
            raise ControlError("the device's tunnel answer is not complete") from e
        sock.settimeout(None)  # from here on the stack notices when the device is silent
        self.stack = Stack(local, remote, mtu, self._out.put, self.close)
        threading.Thread(target=self._read, args=(reader, rest), name="tunnel-in", daemon=True).start()
        threading.Thread(target=self._write, args=(writer,), name="tunnel-out", daemon=True).start()

    @classmethod
    def open(cls, address: str, port: int, record: PairingRecord) -> "Tunnel":
        """Raises NotPaired or ControlError."""
        control = Control.open(address, port, record)
        sock = None
        try:
            sock = socket.create_connection((address, control.create_listener()), 15)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.settimeout(30)
            return cls(control, sock, *connect(sock, control.secret))
        except BaseException as e:
            if sock:
                sock.close()
            control.close()
            if isinstance(e, (OSError, TlsError)):
                raise ControlError("no tunnel: %s" % e) from e
            raise

    def close(self) -> None:
        self.stack.link_down("the connection to the device is closed")
        self._out.put(None)
        try:
            self._sock.shutdown(socket.SHUT_RDWR)  # wakes the threads that use it
        except OSError:
            pass
        self._sock.close()
        self._control.close()

    def _read(self, reader: Reader, rest: bytes) -> None:
        splitter = Splitter()
        try:
            while True:
                for packet in splitter.add(rest):
                    self.stack.deliver(packet)
                rest = reader.read()
        except TlsError as e:
            if not self.stack.down:
                log.line("tunnel: %s" % e)
            self.stack.link_down("the connection to the device was lost")

    def _write(self, writer: Writer) -> None:
        packet = self._out.get()
        while packet:
            batch, size = [packet], len(packet)
            while size < BATCH and not self._out.empty() and (packet := self._out.get()):
                batch.append(packet)
                size += len(packet)
            try:
                writer.write(b"".join(batch))
            except TlsError as e:
                if not self.stack.down:
                    log.line("tunnel: %s" % e)
                self.stack.link_down("the connection to the device was lost")
                return
            if packet:
                packet = self._out.get()


def _greet(reader: Reader, writer: Writer) -> tuple[dict, bytes]:
    """The device's answer, and what already came after it."""
    ask = json.dumps({"mtu": MTU, "type": "clientHandshakeRequest"}, separators=(",", ":")).encode()
    writer.write(MAGIC + len(ask).to_bytes(2, "big") + ask)
    got = b""
    while len(got) < 10 or len(got) < 10 + int.from_bytes(got[8:10], "big"):
        got += reader.read()
        if not got.startswith(MAGIC[:len(got)]):
            raise ControlError("the device opened no tunnel")
    end = 10 + int.from_bytes(got[8:10], "big")
    try:
        hello = json.loads(got[10:end])
    except ValueError as e:
        raise ControlError("the device's tunnel answer cannot be read") from e
    return hello if isinstance(hello, dict) else {}, got[end:]
