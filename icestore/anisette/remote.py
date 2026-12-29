"""Anisette from a server the user chose (protocol V3), for when this device cannot make it.

The server sees no Apple ID and no password, but the user must trust it: it stands in for the
device towards Apple."""

import base64
import hashlib
import ipaddress
import json
import os
import threading
import time
import uuid
from typing import Callable
from urllib.parse import urlsplit

from icestore.core.websocket import WebSocket

from .engine import Machine
from .midservice import AppleRefused, MidService, Send, https_send
from .provider import AnisetteError, Headers, Identity, check_clock, client_time, explain

STORE = "adi_pb"
MAX_STEPS = 12


def check_address(url: str) -> str:
    """The server's address without a slash at the end. http only inside the home network."""
    url = url.strip()
    try:
        u = urlsplit(url)
        host = (u.hostname or "").lower()
        usable = url.isascii() and url.isprintable() and " " not in url and u.port != 0
        host.encode("idna")  # refuses parts that are empty or too long
    except ValueError:
        usable = False
    if not usable or u.scheme not in ("http", "https") or not host or u.username or u.query or u.fragment:
        raise ValueError("Enter a server address like https://example.com")
    if u.scheme == "http" and not _is_private(host):
        raise ValueError("This server needs an https address")
    return "%s://%s%s" % (u.scheme, u.netloc, u.path.rstrip("/"))


def _is_private(host: str) -> bool:
    if host == "localhost" or host.endswith(".local"):
        return True
    try:
        return ipaddress.ip_address(host).is_private
    except ValueError:
        return False


class RemoteProvider:
    def __init__(self, url: str, service: MidService, load: Callable[[], bytes | None],
                 save: Callable[[bytes], None], now=time.time, send: Send | None = None):
        self.url = check_address(url)
        self.service = service
        self.identity = Identity(load, save, now)
        self.now = now
        self.send = send or https_send(plain=self.url.startswith("http:"))
        self._machine: Machine | None = None
        self._lock = threading.RLock()

    def headers(self) -> Headers:
        with self._lock:
            if self._machine is None:
                saved = self.identity.read()
                self._machine = saved if saved and STORE in saved.store else self._register()
            m = self._machine
            r = self._json("POST", "/v3/get_headers", {
                "identifier": _b64(bytes.fromhex(m.host_uuid)), "adi_pb": _b64(m.store[STORE])})
            if r.get("result") == "GetHeadersError":
                raise _server_error(r)
            try:
                return Headers(
                    machine_id=_text(r, "X-Apple-I-MD-M"),
                    otp=_text(r, "X-Apple-I-MD"),
                    routing=int(_text(r, "X-Apple-I-MD-RINFO")),
                    device_id=m.device_id,
                    local_user=m.local_user,
                    client_info=m.client_info,
                    user_agent=m.user_agent,
                    serial=m.serial,
                    time=client_time(self.now()),
                )
            except ValueError as e:
                raise AnisetteError("network", "The Anisette server gave an unreadable answer") from e

    def resync(self, sim: bytes) -> Headers:
        """V3 has no way to synchronize, so a new machine takes over."""
        with self._lock:
            self.new_identity()
            return self.headers()

    def new_identity(self) -> None:
        with self._lock:
            self._machine = None
            self.identity.forget()

    def _register(self) -> Machine:
        self.identity.check_limit()
        info = self._json("GET", "/v3/client_info", None)
        identifier = os.urandom(16)
        try:
            m = Machine(
                device_id=str(uuid.UUID(bytes=identifier)).upper(),
                local_user=hashlib.sha256(identifier).hexdigest().upper(),
                host_uuid=identifier.hex(),
                serial="0",
                client_info=_text(info, "client_info"),
                user_agent=_text(info, "user_agent"),
            )
        except ValueError as e:
            raise AnisetteError("network", "This is not an Anisette V3 server") from e
        try:
            return self._provision(m, identifier)
        except OSError as e:
            raise _unreachable(e) from e

    def _provision(self, m: Machine, identifier: bytes) -> Machine:
        socket = WebSocket.connect("ws" + self.url[4:] + "/v3/provisioning_session", 30)
        try:
            for _ in range(MAX_STEPS):
                text = socket.receive()
                if text is None:
                    break
                r = _object(text)
                match r.get("result"):
                    case "GiveIdentifier":
                        socket.send(json.dumps({"identifier": _b64(identifier)}))
                    case "GiveStartProvisioningData":
                        spim = self._apple(self.service.start, m)
                        check_clock(self.service.server_time, self.now())
                        socket.send(json.dumps({"spim": _b64(spim)}))
                    case "GiveEndProvisioningData":
                        cpim = _bytes(r, "cpim")
                        self.identity.registering(m)
                        done = self._apple(self.service.finish, m, cpim)
                        socket.send(json.dumps({"ptm": _b64(done.ptm), "tk": _b64(done.tk)}))
                    case "ProvisioningSuccess":
                        m.store = {STORE: _bytes(r, "adi_pb")}
                        m.provisioned_at = self.now()
                        self.identity.write(m)
                        return m
                    case _:
                        raise _server_error(r)
        finally:
            socket.close()
        raise AnisetteError("network", "The Anisette server stopped before it was done")

    def _apple(self, call: Callable, *args):
        try:
            return call(*args)
        except (AppleRefused, OSError) as e:
            raise explain(e, self.now()) from e

    def _json(self, method: str, path: str, body: dict | None) -> dict:
        data = None if body is None else json.dumps(body).encode()
        headers = {"Content-Type": "application/json", "Accept": "application/json", "User-Agent": "Icestore"}
        try:
            http, _, answer = self.send(method, self.url + path, headers, data)
        except OSError as e:
            raise _unreachable(e) from e
        if http != 200:
            raise AnisetteError("network", "The Anisette server answered HTTP %d" % http)
        return _object(answer)


def _unreachable(e: OSError) -> AnisetteError:
    return AnisetteError("network", "The Anisette server cannot be reached: %s" % e)


def _server_error(r: dict) -> AnisetteError:
    said = r.get("message") or r.get("result") or "nothing readable"
    return AnisetteError("refused", "The Anisette server says: %s" % str(said)[:200])


def _object(data: str | bytes) -> dict:
    try:
        value = json.loads(data)
    except (ValueError, RecursionError):
        value = None
    if not isinstance(value, dict):
        raise AnisetteError("network", "The Anisette server gave an unreadable answer")
    return value


def _text(r: dict, name: str) -> str:
    """A header value: one printable line."""
    value = r.get(name)
    if not isinstance(value, str) or not value or not value.isascii() or not value.isprintable():
        raise ValueError(name)
    return value


def _bytes(r: dict, name: str) -> bytes:
    try:
        return base64.b64decode(r[name], validate=True)
    except (KeyError, TypeError, ValueError) as e:
        raise AnisetteError("network", "The Anisette server gave no %s" % name) from e


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()
