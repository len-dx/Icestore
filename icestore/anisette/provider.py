"""Gives out Anisette headers, registering this device with Apple the first time."""

import base64
import json
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, Literal, Protocol

from .engine import AdiError, Engine, Machine
from .midservice import AppleRefused, MidService

Reason = Literal["throttled", "refused", "clock", "unsupported", "network"]
ALREADY_USED = -29002  # Apple knows this device ID already
NOT_PROVISIONED = -45061
MAX_CLOCK_ERROR = 60


class AnisetteError(Exception):
    def __init__(self, reason: Reason, detail: str):
        super().__init__(detail)
        self.reason = reason


@dataclass(repr=False)
class Headers:
    """Valid for about a minute. Secret: never log them."""

    machine_id: str
    otp: str
    routing: int
    device_id: str
    local_user: str
    client_info: str
    user_agent: str
    serial: str
    time: str

    def http(self) -> dict[str, str]:
        return {
            "X-Apple-I-Client-Time": self.time,
            "X-Apple-I-MD": self.otp,
            "X-Apple-I-MD-LU": self.local_user,
            "X-Apple-I-MD-M": self.machine_id,
            "X-Apple-I-MD-RINFO": str(self.routing),
            "X-Apple-I-SRL-NO": self.serial,
            "X-Apple-I-TimeZone": "UTC",
            "X-Apple-Locale": "en_US",
            "X-MMe-Client-Info": self.client_info,
            "X-Mme-Device-Id": self.device_id,
        }

    def cpd(self) -> dict:
        """The `cpd` part of a sign-in request."""
        return {**self.http(), "bootstrap": True, "icscrec": True, "loc": "en_US", "pbe": False,
                "prkgen": True, "svct": "iCloud"}


class Provider(Protocol):
    def headers(self) -> Headers: ...

    def resync(self, sim: bytes) -> Headers:
        """Answers Apple's request (HTTP 434) to synchronize this machine."""

    def new_identity(self) -> None:
        """Forgets this machine; the next headers come from a new one."""


def client_time(now: float) -> str:
    return datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def explain(e: Exception) -> AnisetteError:
    """The reason to show for an error of the engine or of Apple's service."""
    if isinstance(e, AppleRefused):
        if e.http == 429:
            return AnisetteError("throttled", "Apple asks to wait. Try again in about an hour.")
        return AnisetteError("refused", str(e))
    if isinstance(e, AdiError):
        return AnisetteError("unsupported", str(e))
    return AnisetteError("network", "Apple cannot be reached: %s" % e)


def check_clock(server_time: float | None, now: float) -> None:
    if server_time is not None and abs(server_time - now) > MAX_CLOCK_ERROR:
        raise AnisetteError("clock", "This device's clock is wrong by more than a minute. "
                                     "Turn on Set Automatically in Date & Time.")


class LocalProvider:
    """Anisette made on this device. `load` and `save` keep the identity between runs."""

    def __init__(self, engine: Engine, service: MidService, load: Callable[[], bytes | None],
                 save: Callable[[bytes], None], now=time.time):
        self.engine = engine
        self.service = service
        self.load = load
        self.save = save
        self.now = now
        self._machine: Machine | None = None
        self._lock = threading.RLock()

    def headers(self) -> Headers:
        with self._lock:
            try:
                m = self._ready()
                try:
                    o = self.engine.otp(m)
                except AdiError as e:
                    if e.code != NOT_PROVISIONED:
                        raise
                    self.new_identity()  # the saved store is of no use any more
                    m = self._ready()
                    o = self.engine.otp(m)
                now = self.now()
                self._keep(m)
            except (AdiError, AppleRefused, OSError) as e:
                raise explain(e) from e
            return Headers(
                machine_id=base64.b64encode(o.mid).decode(),
                otp=base64.b64encode(o.otp).decode(),
                routing=o.routing if m.routing is None else m.routing,
                device_id=m.device_id,
                local_user=base64.b64encode(m.local_user.encode()).decode(),
                client_info=m.client_info,
                user_agent=m.user_agent,
                serial=m.serial,
                time=client_time(now),
            )

    def resync(self, sim: bytes) -> Headers:
        with self._lock:
            try:
                m = self._ready()
                mid, srm = self.engine.sync(m, sim)
                self._keep(m)
                routing = self.service.sync(m, mid, srm, m.routing)
                if routing is not None:
                    m.routing = routing
                self._keep(m)
            except (AdiError, AppleRefused, OSError) as e:
                raise explain(e) from e
            return self.headers()

    def new_identity(self) -> None:
        with self._lock:
            self._machine = None
            self.save(b"")

    def _keep(self, m: Machine, pending: bool = False) -> None:
        self.save(json.dumps({"pending": pending, "machine": m.to_json()}).encode())
        self._machine = None if pending else m

    def _ready(self) -> Machine:
        if self._machine is None:
            self._machine = self._saved() or self._provision()
        return self._machine

    def _saved(self) -> Machine | None:
        """The saved machine. One that was cut off while registering cannot be used again."""
        data = self.load()
        if not data:
            return None
        try:
            saved = json.loads(data)
            return None if saved["pending"] else Machine.from_json(saved["machine"])
        except (ValueError, KeyError, TypeError):
            return None

    def _provision(self) -> Machine:
        try:
            return self._register(Machine.new())
        except AppleRefused as e:
            if e.code != ALREADY_USED:
                raise
        return self._register(Machine.new())

    def _register(self, m: Machine) -> Machine:
        try:
            spim = self.service.start(m)
        except AppleRefused as e:
            check_clock(e.server_time, self.now())
            raise
        check_clock(self.service.server_time, self.now())
        self._keep(m, pending=True)
        cpim, session = self.engine.begin(m, spim)
        try:
            done = self.service.finish(m, cpim)
        except BaseException:
            try:
                self.engine.destroy(m, session)
            except AdiError:
                pass
            raise
        self.engine.end(m, session, done.ptm, done.tk, done.routing)
        m.routing = done.routing
        m.provisioned_at = self.now()
        self._keep(m)
        return m
