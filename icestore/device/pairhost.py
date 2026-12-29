"""Pairs with the device Icestore runs on: Settings, Privacy & Security, Developer Mode, "Pair with Icestore".

For iOS, Icestore is a computer that can be paired with. The device connects, asks for pairing, and the user types
the code Icestore shows into Settings."""

import json
import os
import random
import secrets
import select
import socket
import threading
import time
from typing import Callable, Literal

from icestore.core import crypto, log, srp
from icestore.core.store import Store

from . import mdns, netinfo, opack, tlv8
from .announce import Announcer, err_text, withdraw_leftover
from .netinfo import Interface
from .record import MODEL, PROTOCOL, HostIdentity, PairingRecord, Peer
from .rppairing import BadFrame, Channel, dig

NAME = "Icestore"
TTL = 120          # an entry that could not be taken back is gone after this
FAST_FOR = 30
SUSPENDED = 3.5    # when one round took longer, iOS had stopped us and taken the sockets
TRIES = 3
KIND = "setupManualPairing"
MAC = bytes.fromhex("112233445566")

State = Literal["announcing", "connected", "code", "wrong_code", "paired", "failed"]


class WrongCode(Exception):
    pass


class Pairing:
    """`network` gives the Wi-Fi interface as it is now. `on_state` is called with each new state."""

    def __init__(self, store: Store, network: Callable[[], Interface | None], on_state: Callable[[State], None],
                 clock: Callable[[], float] = time.time):
        self.store, self.network, self.on_state, self.clock = store, network, on_state, clock
        self.identity = HostIdentity.new()  # iOS does not list one it already knows
        self.state: State | None = None
        self.code = ""
        self.reason = ""
        self.record: PairingRecord | None = None
        self.port = 0
        self.suspended = False
        self._tries = 0
        self._wrong = 0
        self._listener: socket.socket | None = None
        self._session: socket.socket | None = None
        self._ended = threading.Event()
        self._announcer = Announcer(store, self._packet)
        self._thread = threading.Thread(target=self._loop, name="pairing", daemon=True)

    def start(self) -> None:
        wifi = self.network()
        if not wifi:
            return self._fail("Pairing needs Wi-Fi. Join a Wi-Fi network and try again.")
        withdraw_leftover(self.store, wifi)
        if not self._announcer.open(wifi):
            return self._fail("Pairing does not work in this Wi-Fi network. Try another one.")
        try:
            self._listen()
        except OSError as e:
            log.line("pairing: cannot listen: %s" % err_text(e))
            self._announcer.withdraw()
            return self._fail("Pairing could not start: no port is free.")
        family = "IPv6 dual-stack" if self._listener.family == socket.AF_INET6 else "IPv4"
        log.line("pairing: waiting for Settings on %s:%d (%s, %s idx=%d, v6=%s) through %s; A %s, TTL %d s" % (
            netinfo.shown(self._listener.getsockname()[0]), self.port, family, wifi.name, wifi.ifindex,
            netinfo.shown(wifi.ipv6) if wifi.ipv6 else "none", ", ".join(self._announcer.way_names),
            netinfo.shown(wifi.ipv4), TTL))
        self._probe_listener(wifi.ipv4)
        self._set("announcing")
        self._thread.start()

    def _probe_listener(self, ip: str) -> None:
        """Checks whether this device can reach the pairing port on its own Wi-Fi IPv4 address."""
        try:
            with socket.create_connection((ip, self.port), timeout=1.0):
                pass
            if not select.select([self._listener], [], [], 0.2)[0]:
                log.line("pairing: self-probe connected, listener not readable")
                return
            probe, addr = self._listener.accept()
            probe.close()
            log.line("pairing: self-probe ok (%s -> %s)" % (netinfo.shown(addr[0]), netinfo.shown(ip)))
        except OSError as e:
            log.line("pairing: self-probe failed: %s" % err_text(e))

    def wait(self, timeout: float) -> bool:
        """Whether it has ended: then there is a `record`, or a `reason` why not."""
        if not self._ended.wait(timeout):
            return False
        self._join()
        return True

    def stop(self) -> None:
        self._ended.set()
        self._hang_up()
        self._join()

    def _join(self) -> None:
        if self._thread.is_alive():
            self._thread.join(5)

    def _set(self, state: State) -> None:
        self.state = state
        if state != "code":
            self.code = ""
        self.on_state(state)

    def _fail(self, reason: str) -> None:
        self.reason = reason
        self._set("failed")
        self._ended.set()

    # announcing

    def _packet(self, address: str, ttl: int) -> bytes:
        return mdns.announcement(self.identity, NAME, address, self.port, ttl)

    def _listen(self) -> None:
        wanted = [self.port] if self.port else []
        for port in wanted + [random.randint(49200, 61199) for _ in range(30)]:
            for family, address in ((socket.AF_INET6, "::"), (socket.AF_INET, "0.0.0.0")):
                s = None
                try:
                    s = socket.socket(family, socket.SOCK_STREAM)
                    if os.name != "nt":  # there it lets two programs share a port
                        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    if family == socket.AF_INET6:
                        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                    s.bind((address, port))
                    s.listen(4)
                    s.setblocking(False)
                    self._listener, self.port = s, port
                    return
                except OSError as e:
                    problem = e
                    if s:
                        s.close()
        raise problem

    def _loop(self) -> None:
        seen = self.clock()
        due, check, fast_until, lost = seen, seen + 5, seen + FAST_FOR, False
        try:
            while not self._ended.is_set():
                now = self.clock()
                if now - seen > SUSPENDED:
                    log.line("pairing: iOS stopped Icestore for %d seconds" % (now - seen))
                    self.suspended = True
                    lost, check = True, now
                if (lost or now >= check) and self.state in ("announcing", "wrong_code"):
                    check = now + 5
                    if self._renew(lost):
                        due, fast_until, lost = now, now + FAST_FOR, False
                    now = self.clock()  # asking for the network takes a while
                seen = now
                if now >= due:
                    self._announcer.send(TTL)
                    due = now + (1 if now < fast_until else 3)
                lost = not self._accept() or lost
        finally:
            log.line("pairing: ended (state=%s, sent=%d, failed=%d, suspended=%s)" % (
                self.state, self._announcer.sent, self._announcer.failed, self.suspended))
            self._announcer.withdraw()
            if self._listener:
                try:
                    self._listener.close()
                except OSError:
                    pass

    @staticmethod
    def _net_key(wifi: Interface | None) -> tuple | None:
        return (wifi.ipv4, wifi.broadcast, wifi.ipv6, wifi.ifindex) if wifi else None

    def _renew(self, lost: bool) -> bool:
        """New sockets after a stop, or when the Wi-Fi network changed. Whether that was done."""
        wifi = self.network()
        moved = self._net_key(wifi) != self._net_key(self._announcer.wifi)
        if not wifi or not (lost or moved):
            return False
        try:
            if not self._announcer.replace(wifi, goodbye=moved):
                return False
            if lost:
                if self._listener:
                    try:
                        self._listener.close()
                    except OSError:
                        pass
                self._listen()
            log.line("pairing: %s, announcing on %s, port %d" % (
                "Wi-Fi changed" if moved else "sockets opened again", netinfo.shown(wifi.ipv4), self.port))
            return True
        except (OSError, ValueError) as e:
            log.line("pairing: no new sockets: %s" % (err_text(e) if isinstance(e, OSError) else e))
            return False

    def _accept(self) -> bool:
        """False when the listener is gone."""
        try:
            if not select.select([self._listener], [], [], 0.2)[0]:
                return True
            sock, _ = self._listener.accept()
        except BlockingIOError:
            return True
        except (OSError, ValueError) as e:
            log.line("pairing: %s" % e)
            self._ended.wait(0.2)
            return False
        log.line("pairing: the device connected")
        self._hang_up()
        self._session = sock
        self._set("connected")
        threading.Thread(target=self._talk, args=(sock,), name="pairing-session", daemon=True).start()
        return True

    def _hang_up(self) -> None:
        if self._session:
            try:
                self._session.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    # the conversation

    def _talk(self, sock: socket.socket) -> None:
        try:
            sock.setblocking(True)
            sock.settimeout(300)
            peer = self._pair(Channel(sock, "device"))
        except WrongCode:
            log.line("pairing: wrong code")
            self._wrong += 1
            if self._wrong >= TRIES:
                self._fail("The code was wrong three times. Start pairing again.")
            elif not self._ended.is_set():
                self._set("wrong_code")
        except (BadFrame, ValueError, OSError) as e:
            if not self._ended.is_set():
                log.line("pairing: %s" % e)
                if self._session is sock and self.state in ("connected", "code"):
                    self._set("announcing")
        except Exception as e:
            if not self._ended.is_set():
                log.line("pairing: unexpected error: %s: %s" % (type(e).__name__, e))
                if self._session is sock and self.state in ("connected", "code"):
                    self._set("announcing")
        else:
            if not self._ended.is_set():
                self.record = PairingRecord(self.identity, peer)
                self._set("paired")
                self._ended.set()
        finally:
            sock.close()

    def _pair(self, c: Channel) -> Peer:
        hello = dig(c.receive_plain(), "request", "_0", "handshake", "_0")
        if hello is None:
            raise BadFrame("no greeting")
        log.line("pairing: handshake wire %s options %s" % (
            hello.get("wireProtocolVersion"), json.dumps(hello.get("hostOptions"))))
        if dig(hello, "hostOptions", "attemptPairVerify") is True:
            raise BadFrame("the device believes that it is paired already")
        c.send_plain({"response": {"forRequestIdentifier": 0, "_1": {"handshake": {"_0": {
            "wireProtocolVersion": PROTOCOL, "minimumSupportedWireProtocolVersion": 8,
            "deviceOptions": {"allowsPairSetup": True, "allowsPinlessPairing": False,
                              "allowsIncomingTunnelConnections": False, "allowsUpgradeOfLockdownPairings": False,
                              "allowsSharingSensitiveInfo": False},
            "peerDeviceInfo": {"udid": "", "deviceKVSIncludesSensitiveInfo": False, "name": NAME, "model": MODEL,
                               "identifier": self.identity.identifier}}}}}})
        self._step(c, 1)
        code = self._new_code().encode()

        salt = os.urandom(16)
        server = srp.Server(srp.PAIRING, b"Pair-Setup", salt, srp.x_user(srp.PAIRING, salt, b"Pair-Setup", code))
        c.send_pairing(KIND, [(tlv8.STATE, b"\2"), (tlv8.SALT, salt), (tlv8.PUBLIC_KEY, server.public)])
        m3 = self._step(c, 3, tlv8.PUBLIC_KEY, tlv8.PROOF)
        keys = server.finish(m3[tlv8.PUBLIC_KEY])
        if not crypto.same(keys.proof, m3[tlv8.PROOF]):
            c.send_pairing(KIND, [(tlv8.STATE, b"\4"), (tlv8.ERROR, b"\2")])
            raise WrongCode
        c.send_pairing(KIND, [(tlv8.STATE, b"\4"), (tlv8.PROOF, keys.server_proof)])

        key = crypto.hkdf_sha512(keys.session, b"Pair-Setup-Encrypt-Salt", b"Pair-Setup-Encrypt-Info")
        m5 = self._step(c, 5, tlv8.SEALED)
        try:
            plain = crypto.chacha_open(key, b"\0\0\0\0PS-Msg05", m5[tlv8.SEALED])
        except ValueError:
            raise BadFrame("cannot decrypt M5")
        # The device also signs this. Knowing the code already proved more than that signature would.
        peer = _peer(tlv8.decode(plain))
        me, public = self.identity.identifier.encode(), self.identity.public
        signed = crypto.hkdf_sha512(keys.session, b"Pair-Setup-Accessory-Sign-Salt", b"Pair-Setup-Accessory-Sign-Info")
        about = opack.encode({
            "altIRK": self.identity.alt_irk, "btAddr": "11:22:33:44:55:66", "mac": MAC,
            "remotepairing_serial_number": "AAAAAAAAAAAA", "accountID": self.identity.identifier,
            "remotepairing_udid": "", "model": MODEL, "name": NAME})
        answer = tlv8.encode([
            (tlv8.IDENTIFIER, me), (tlv8.PUBLIC_KEY, public),
            (tlv8.SIGNATURE, crypto.ed25519_sign(self.identity.seed, signed + me + public)), (tlv8.INFO, about)])
        c.send_pairing(KIND, [(tlv8.SEALED, crypto.chacha_seal(key, b"\0\0\0\0PS-Msg06", answer)),
                              (tlv8.STATE, b"\6")])
        log.line("pairing: M6 sent: paired")
        return peer

    def _new_code(self) -> str:
        """Only made when the device asks for it at pair-setup M1."""
        self._tries += 1
        self.code = "%06d" % secrets.randbelow(1_000_000)
        log.secret(self.code)
        log.line("pairing: code ready (try %d)" % self._tries)
        self._set("code")
        return self.code

    @staticmethod
    def _step(c: Channel, state: int, *needed: int) -> dict[int, bytes]:
        got = c.receive_pairing()
        if tlv8.ERROR in got:
            raise BadFrame("the device refused step %d: %s" % (state, got[tlv8.ERROR].hex()))
        if got.get(tlv8.STATE) != bytes((state,)) or not got.keys() >= set(needed):
            raise BadFrame("step %d is missing" % state)
        log.line("pairing: M%d received" % state)
        return got


def _peer(m5: dict[int, bytes]) -> Peer:
    """What the device says about itself. Icestore can do without all of it."""
    try:
        info = opack.decode(m5.get(tlv8.INFO, b""))
    except ValueError as e:
        log.line("pairing: the device's description cannot be read: %s" % e)
        info = {}

    def get(key, kind=str):
        value = dig(info, key)
        return value if isinstance(value, kind) else kind()
    return Peer(get("remotepairing_udid"), get("accountID"), get("name"), get("model"), get("altIRK", bytes),
                m5.get(tlv8.PUBLIC_KEY, b""))
