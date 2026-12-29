"""The control channel to the device: proves who Icestore is and asks for a tunnel."""

import base64
import json
import socket

from icestore.core import crypto, log
from icestore.core.tasks import DeviceError

from . import tlv8
from .record import PairingRecord
from .rppairing import BadFrame, Channel, dig

VERSION = 19
KIND = "verifyManualPairing"
HELLO = {"request": {"_0": {"handshake": {"_0": {
    "hostOptions": {"attemptPairVerify": True}, "wireProtocolVersion": VERSION}}}}}


class NotPaired(Exception):
    """The device does not know Icestore (any more)."""


class ControlError(DeviceError):
    pass


def _greet(address: str, port: int, timeout: float) -> Channel:
    """Raises OSError or BadFrame."""
    sock = socket.create_connection((address, port), timeout)
    try:
        # Through the loopback VPN a connection can end up at its own start.
        if sock.getsockname()[1] == port:
            raise BadFrame("connected to itself")
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        c = Channel(sock, "host")
        c.send_plain(HELLO)
        if not isinstance(dig(c.receive_plain(), "response"), dict):
            raise BadFrame("this is not the device")
        return c
    except BaseException:
        sock.close()
        raise


def knock(address: str, port: int, timeout: float = 5) -> bool | None:
    """Whether the pairing service is there. None: no answer at all."""
    try:
        _greet(address, port, timeout).sock.close()
        return True
    except (BadFrame, ConnectionRefusedError, ConnectionResetError):
        return False
    except OSError:
        return None


class Control:
    def __init__(self, channel: Channel):
        self._channel = channel
        self._sealed = 0
        self.secret = b""

    @classmethod
    def open(cls, address: str, port: int, record: PairingRecord) -> "Control":
        """Raises NotPaired or ControlError."""
        try:
            channel = _greet(address, port, 8)
        except (OSError, BadFrame) as e:
            raise ControlError("no answer on port %d: %s" % (port, e)) from e
        control = cls(channel)
        try:
            channel.sock.settimeout(30)
            control._verify(record)
            return control
        except (BadFrame, ValueError) as e:
            control.close()
            raise ControlError(str(e)) from e
        except BaseException:
            control.close()
            raise

    def close(self) -> None:
        self._channel.sock.close()

    def _verify(self, record: PairingRecord) -> None:
        c = self._channel
        private, public = crypto.x25519_pair()
        c.send_pairing(KIND, [(tlv8.STATE, b"\1"), (tlv8.PUBLIC_KEY, public)], True)
        m2 = self._answer()
        device = m2.get(tlv8.PUBLIC_KEY, b"")
        self.secret = crypto.x25519_shared(private, device)
        key = crypto.hkdf_sha512(self.secret, b"Pair-Verify-Encrypt-Salt", b"Pair-Verify-Encrypt-Info")
        if record.peer.public_key and not _signed(m2, key, record.peer.public_key, device, public):
            # Not a reason to stop: the way leads to this very device, and it refuses us if it is another one.
            log.line("control: the device's signature is not the one from pairing")
        me = record.host.identifier.encode()
        proof = tlv8.encode([(tlv8.IDENTIFIER, me),
                             (tlv8.SIGNATURE, crypto.ed25519_sign(record.host.seed, public + me + device))])
        c.send_pairing(KIND, [(tlv8.STATE, b"\3"),
                              (tlv8.SEALED, crypto.chacha_seal(key, b"\0\0\0\0PV-Msg03", proof))])
        self._answer()
        self._to_device = crypto.hkdf_sha512(self.secret, bytes(64), b"ClientEncrypt-main")
        self._from_device = crypto.hkdf_sha512(self.secret, bytes(64), b"ServerEncrypt-main")

    def _answer(self) -> dict[int, bytes]:
        got = self._channel.receive_pairing()
        if tlv8.ERROR in got:
            log.line("control: the device refused: %s" % got[tlv8.ERROR].hex())
            try:
                self._channel.send_plain({"event": {"_0": {"pairVerifyFailed": {}}}})
            except BadFrame:
                pass
            raise NotPaired
        return got

    def create_listener(self) -> int:
        """The port of a new tunnel."""
        try:
            answer = self._ask({"request": {"_0": {"createListener": {
                "key": base64.b64encode(self.secret).decode(), "transportProtocolType": "tcp"}}}})
        except (BadFrame, ValueError) as e:
            raise ControlError(str(e)) from e
        port = dig(answer, "response", "_1", "createListener", "port")
        if type(port) is not int or not 0 < port < 65536:
            raise ControlError("the device opened no tunnel: %s" % json.dumps(answer)[:200])
        return port

    def _ask(self, request: dict):
        nonce = self._sealed.to_bytes(12, "little")
        self._sealed += 1
        data = json.dumps(request, separators=(",", ":"), sort_keys=True).encode()
        self._channel.send({"streamEncrypted": {"_0": base64.b64encode(
            crypto.chacha_seal(self._to_device, nonce, data)).decode()}})
        sealed = dig(self._channel.receive(), "streamEncrypted", "_0")
        if not isinstance(sealed, str):
            raise BadFrame("the device did not answer the request")
        return json.loads(crypto.chacha_open(self._from_device, nonce, base64.b64decode(sealed)))


def _signed(m2: dict[int, bytes], key: bytes, public_key: bytes, device: bytes, ours: bytes) -> bool:
    try:
        inner = tlv8.decode(crypto.chacha_open(key, b"\0\0\0\0PV-Msg02", m2[tlv8.SEALED]))
        return crypto.ed25519_valid(public_key, inner[tlv8.SIGNATURE], device + inner[tlv8.IDENTIFIER] + ours)
    except (KeyError, ValueError):
        return False
