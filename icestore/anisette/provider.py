"""Gives out Anisette headers, registering this device with Apple the first time."""

import base64
import json
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, Literal, Protocol

from icestore.core.tasks import UserError

from .engine import AdiError, Engine, Machine
from .midservice import AppleRefused, MidService

Reason = Literal["throttled", "refused", "clock", "unsupported", "network", "storage"]
ALREADY_USED = -29002  # Apple knows this device ID already
NOT_PROVISIONED = -45061
MAX_CLOCK_ERROR = 60
DAY = 86400
MACHINES_PER_DAY = 5


class AnisetteError(UserError):
    def __init__(self, reason: Reason, detail: str):
        super().__init__(detail, "log")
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


def explain(e: Exception, now: float) -> AnisetteError:
    """The reason to show for an error of the engine or of Apple's service."""
    if isinstance(e, AppleRefused):
        if e.http == 429:
            return AnisetteError("throttled", "Apple asks to wait. Try again in about an hour.")
        if _clock_is_wrong(e.server_time, now):
            return _clock_error()
        return AnisetteError("refused", str(e))
    if isinstance(e, AdiError):
        if e.kind == "files":
            return AnisetteError("storage", str(e))
        return AnisetteError("unsupported", str(e))
    return AnisetteError("network", "Apple cannot be reached: %s" % e)


def check_clock(server_time: float | None, now: float) -> None:
    if _clock_is_wrong(server_time, now):
        raise _clock_error()


def _clock_is_wrong(server_time: float | None, now: float) -> bool:
    return server_time is not None and abs(server_time - now) > MAX_CLOCK_ERROR


def _clock_error() -> AnisetteError:
    return AnisetteError("clock", "This device's clock is wrong by more than a minute. "
                                  "Turn on Set Automatically in Date & Time.")


class Identity:
    """The saved machine, and when machines were registered: Apple may block who makes too many."""

    def __init__(self, load: Callable[[], bytes | None], save: Callable[[bytes], None], now: Callable[[], float]):
        self._load = load
        self._save = save
        self._now = now
        self._made: list[float] = []

    def read(self) -> Machine | None:
        """None without a machine, or with one that was cut off while registering."""
        try:
            data = self._load()
        except OSError as e:
            raise AnisetteError("storage", "The Anisette identity cannot be read: %s" % e) from e
        try:
            saved = json.loads(data or b"{}")
            self._made = [float(t) for t in saved.get("made", [])]
            return None if saved["pending"] else Machine.from_json(saved["machine"])
        except (ValueError, KeyError, TypeError, AttributeError):
            return None

    def write(self, m: Machine | None, pending: bool = False) -> None:
        data = {"made": self._made, "pending": pending or m is None, "machine": m and m.to_json()}
        try:
            self._save(json.dumps(data).encode())
        except OSError as e:
            raise AnisetteError("storage", "The Anisette identity cannot be saved: %s" % e) from e

    def forget(self) -> None:
        self.read()
        self.write(None)

    def check_limit(self) -> None:
        self._made = [t for t in self._made if abs(self._now() - t) < DAY]
        if len(self._made) >= MACHINES_PER_DAY:
            raise AnisetteError("throttled", "Icestore has registered with Apple %d times in a day without lasting "
                                             "success. Try again tomorrow." % len(self._made))

    def registering(self, m: Machine) -> None:
        """Call before Apple is asked to accept the machine."""
        self.check_limit()
        self._made.append(self._now())
        self.write(m, pending=True)


class LocalProvider:
    """Anisette made on this device. `load` and `save` keep the identity between runs."""

    def __init__(self, engine: Engine, service: MidService, load: Callable[[], bytes | None],
                 save: Callable[[bytes], None], now=time.time):
        self.engine = engine
        self.service = service
        self.identity = Identity(load, save, now)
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
                self.identity.write(m)
            except (AdiError, AppleRefused, OSError) as e:
                raise explain(e, self.now()) from e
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
                self.identity.write(m)
                routing = self.service.sync(m, mid, srm, m.routing)
                if routing is not None:
                    m.routing = routing
                self.identity.write(m)
            except (AdiError, AppleRefused, OSError) as e:
                raise explain(e, self.now()) from e
            return self.headers()

    def new_identity(self) -> None:
        with self._lock:
            self._machine = None
            self.identity.forget()

    def _ready(self) -> Machine:
        if self._machine is None:
            self._machine = self.identity.read() or self._provision()
        return self._machine

    def _provision(self) -> Machine:
        try:
            return self._register(Machine.new())
        except AppleRefused as e:
            if e.code != ALREADY_USED:
                raise
        return self._register(Machine.new())

    def _register(self, m: Machine) -> Machine:
        self.identity.check_limit()
        spim = self.service.start(m)
        check_clock(self.service.server_time, self.now())
        self.identity.registering(m)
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
        self.identity.write(m)
        return m
