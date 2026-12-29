"""The device's older services. They speak in property lists with their length in front."""

import plistlib
import struct

from icestore.core.tasks import DeviceError

from .session import Session
from .tcp import Connection

MAX_ANSWER = 64 << 20
LOCKDOWN = "com.apple.mobile.lockdown.remote.trusted"


class ServiceError(DeviceError):
    pass


class Plist:
    def __init__(self, connection: Connection):
        self.connection = connection

    @classmethod
    def open(cls, session: Session, name: str) -> "Plist":
        s = cls(session.connect(name))
        try:
            s.send({"Label": "Icestore", "ProtocolVersion": "2", "Request": "RSDCheckin"})
            if s.receive().get("Request") != "RSDCheckin":
                raise ServiceError("%s did not greet" % name)
            started = s.receive()
            if started.get("Request") != "StartService" or "Error" in started:
                raise ServiceError("%s did not start: %s" % (name, started.get("Error")))
            return s
        except BaseException:
            s.close()
            raise

    def close(self) -> None:
        self.connection.close()

    def __enter__(self) -> "Plist":
        return self

    def __exit__(self, *_) -> None:
        self.close()

    def send(self, message: dict) -> None:
        body = plistlib.dumps(message)
        self.connection.write(struct.pack(">I", len(body)) + body)

    def receive(self, timeout: float = 60) -> dict:
        size = int.from_bytes(self.connection.read_exact(4, timeout), "big")
        if not 0 < size <= MAX_ANSWER:
            raise ServiceError("an answer has a wrong length")
        try:
            message = plistlib.loads(self.connection.read_exact(size, timeout))
        except Exception as e:  # plistlib lets several kinds through
            if isinstance(e, DeviceError):
                raise
            raise ServiceError("an answer cannot be read") from e
        if not isinstance(message, dict):
            raise ServiceError("an answer has an unknown form")
        return message

    def ask(self, message: dict) -> dict:
        self.send(message)
        return self.receive()


def lockdown(session: Session, key: str, domain: str | None = None):
    """One of the device's own values, None when it does not say."""
    with Plist.open(session, LOCKDOWN) as s:
        return s.ask({"Label": "Icestore", "Request": "GetValue", "Key": key,
                      **({"Domain": domain} if domain else {})}).get("Value")


def developer_mode(session: Session) -> bool | None:
    value = lockdown(session, "DeveloperModeStatus", "com.apple.security.mac.amfi")
    return value if isinstance(value, bool) else None
