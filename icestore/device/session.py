"""A connection to the device with the list of its services."""

import uuid

from icestore.core import log
from icestore.core.store import Store
from icestore.core.tasks import UserError

from .record import PairingRecord
from .route import LOOPBACK
from .rppairing import dig
from .tcp import Connection, ConnectionLost
from .tunnel import Tunnel
from .xpc import RemoteXpc, XpcError

HOST_ID = "host-id.json"


class Session:
    def __init__(self, tunnel: Tunnel, host_id: uuid.UUID):
        self._tunnel = tunnel
        xpc = RemoteXpc(tunnel.stack.connect(tunnel.rsd_port))
        try:
            xpc.send({"MessageType": "Handshake", "MessagingProtocolVersion": 7, "UUID": host_id,
                      "Properties": {"RemoteXPCVersionFlags": 0x100000000000006, "SensitivePropertiesVisible": True},
                      "Services": {}})
            hello = xpc.receive()
        finally:
            xpc.close()
        services, properties = hello.get("Services"), hello.get("Properties")
        if not isinstance(services, dict):
            raise XpcError("the device named no services")
        self.properties = properties if isinstance(properties, dict) else {}
        self.services = {}
        for name, about in services.items():
            port = str(dig(about, "Port"))  # iOS sends these as text
            if port.isdecimal() and 0 < int(port) < 65536:
                self.services[name] = int(port)
        self.udid = str(self.properties.get("UniqueDeviceID") or "")
        log.secret(self.udid)
        log.line("device: iOS %s, %d services" % (self.properties.get("OSVersion", "?"), len(self.services)))

    @classmethod
    def open(cls, store: Store, record: PairingRecord, port: int, address: str = LOOPBACK) -> "Session":
        """Raises NotPaired or DeviceError."""
        host_id = _host_id(store)
        tunnel = Tunnel.open(address, port, record)
        try:
            return cls(tunnel, host_id)
        except BaseException:
            tunnel.close()
            raise

    def connect(self, service: str) -> Connection:
        port = self.services.get(service)
        if not port:
            log.line("device: no service %s" % service)
            raise UserError("The device does not offer what Icestore needs. Check that Developer Mode is on: "
                            "Settings, Privacy & Security, Developer Mode.", "setup")
        return self._tunnel.stack.connect(port)

    def alive(self) -> bool:
        try:
            self._tunnel.stack.connect(self._tunnel.rsd_port, 3).close()
            return True
        except ConnectionLost:
            return False

    def close(self) -> None:
        self._tunnel.close()

    def __enter__(self) -> "Session":
        return self

    def __exit__(self, *_) -> None:
        self.close()


def _host_id(store: Store) -> uuid.UUID:
    """Always the same: iOS closes the services of one host when another seems to come."""
    try:
        return uuid.UUID(store.read_json(HOST_ID, None))
    except (ValueError, TypeError, AttributeError):
        new = uuid.uuid4()
        store.write_json(HOST_ID, str(new))
        return new
