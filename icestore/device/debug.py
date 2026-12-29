"""Launches apps, and talks to Apple's debugserver on the device. Both need the developer image, see ddi.py."""

import plistlib
import re
import uuid
from dataclasses import dataclass, field

from icestore.core import log
from icestore.core.tasks import DeviceError, UserError

from .rppairing import dig
from .session import Session
from .tcp import Connection
from .xpc import RemoteXpc, Signed

LAUNCHER = "com.apple.coredevice.appservice"
DEBUGGER = "com.apple.internal.dt.remote.debugproxy"
PC = 0x20
MAX_PACKET = 1 << 20
AT_ONCE = 128       # writes that are sent before their answers are read
ANSWER = 20         # seconds
FOREVER = 7 * 86400
OWN_FAULTS = "EXC_BAD_ACCESS|EXC_BAD_INSTRUCTION|EXC_ARITHMETIC"


class DebugError(DeviceError):
    pass


class NotDebuggable(UserError):
    pass


def launch(session: Session, identifier: str, stopped: bool, arguments: list[str] = ()) -> int:
    """Starts the app anew and returns its process number. `stopped`: before its first instruction."""
    x = RemoteXpc(session.connect(LAUNCHER))
    try:
        x.send({
            "CoreDevice.CoreDeviceDDIProtocolVersion": Signed(0), "CoreDevice.action": {},
            "CoreDevice.coreDeviceVersion": {"originalComponentsCount": Signed(2), "components": [629, 3],
                                             "stringValue": "629.3"},
            "CoreDevice.deviceIdentifier": str(uuid.uuid4()), "CoreDevice.invocationIdentifier": str(uuid.uuid4()),
            "CoreDevice.featureIdentifier": "com.apple.coredevice.feature.launchapplication",
            "CoreDevice.input": {
                "applicationSpecifier": {"bundleIdentifier": {"_0": identifier}}, "standardIOIdentifiers": {},
                "options": {"arguments": list(arguments), "environmentVariables": {}, "startStopped": stopped,
                            "standardIOUsesPseudoterminals": True, "terminateExisting": True, "user": {"active": True},
                            "platformSpecificOptions": plistlib.dumps({})}}}, reply=True)
        reply = x.receive()
    finally:
        x.close()
    number = dig(reply, "CoreDevice.output", "processToken", "processIdentifier")
    if type(number) is not int:
        why = _reason(reply.get("CoreDevice.error"))
        log.line("launch: %s" % (why or reply))
        raise UserError("iOS did not start the app%s Unlock the device and check that the app opens by itself."
                        % (": %s" % why if why else "."), "log")
    return number


def _reason(value, depth: int = 0) -> str:
    """The innermost explanation: the outer ones only say that something failed."""
    if not isinstance(value, dict) or depth > 8:
        return ""
    for inner in value.values():
        if found := _reason(inner, depth + 1):
            return found
    text = value.get("NSLocalizedDescription") or value.get("NSLocalizedFailureReason")
    return text if isinstance(text, str) else ""


@dataclass
class Stop:
    signal: int = 0
    thread: str = ""
    registers: dict[int, int] = field(default_factory=dict)
    exited: bool = False

    @property
    def pc(self) -> int | None:
        return self.registers.get(PC)

    def x(self, number: int) -> int:
        return self.registers.get(number, 0)


def _stop(answer: str) -> Stop:
    if answer[:1] in ("W", "X"):
        return Stop(exited=True)
    if not re.match("[TS][0-9a-fA-F]{2}", answer):
        raise DebugError("the debugger gave an unknown answer: %s" % answer[:40])
    stop = Stop(int(answer[1:3], 16))
    for part in answer[3:].split(";"):
        name, _, value = part.partition(":")
        if name == "thread":
            stop.thread = value
        elif re.fullmatch("[0-9a-fA-F]{2}", name) and re.fullmatch("[0-9a-fA-F]{16}", value):
            stop.registers[int(name, 16)] = int.from_bytes(bytes.fromhex(value), "little")
    return stop


def _packet(text: str) -> bytes:
    data = text.encode()
    return b"$%s#%02x" % (data, sum(data) & 0xFF)


class Debugger:
    """GDB's remote protocol. Closing the connection without `detach` may end the app."""

    def __init__(self, connection: Connection):
        self._c, self._confirm = connection, True
        if self.ask("QStartNoAckMode") == "OK":
            self._confirm = False

    @classmethod
    def open(cls, session: Session) -> "Debugger":
        c = session.connect(DEBUGGER)
        try:
            return cls(c)
        except BaseException:
            c.close()
            raise

    def close(self) -> None:
        self._c.close()

    def ask(self, text: str, timeout: float = ANSWER) -> str:
        self._c.write(_packet(text))
        return self._answer(timeout)

    def _answer(self, timeout: float) -> str:
        def byte() -> int:
            return self._c.read_exact(1, timeout)[0]
        while byte() != 0x24:  # confirmations before the $
            pass
        out, total = bytearray(), 0
        while (b := byte()) != 0x23:
            total += b
            if b == 0x7D:  # the next one is changed
                b = byte()
                total += b
                out.append(b ^ 0x20)
            elif b == 0x2A and out:  # the last one, that many times more
                b = byte()
                total += b
                out += out[-1:] * max(0, b - 29)
            else:
                out.append(b)
            if len(out) > MAX_PACKET:
                raise DebugError("the debugger's answer is too long")
        if self._confirm:
            if self._c.read_exact(2, timeout).lower() != b"%02x" % (total & 0xFF):
                raise DebugError("the debugger's answer is damaged")
            self._c.write(b"+")
        else:
            self._c.read_exact(2, timeout)
        return out.decode("latin-1")

    def _ok(self, text: str) -> None:
        answer = self.ask(text)
        if answer != "OK":
            raise DebugError("the debugger refused %s: %s" % (text[:1], answer[:40] or "unknown"))

    def attach(self, process: int) -> Stop:
        self.ask("QSetIgnoredExceptions:" + OWN_FAULTS)  # emulators handle these themselves; older iOS says no
        answer = self.ask("vAttach;%x" % process, 60)
        if answer.startswith("E") or not answer:
            log.line("attach: %s" % answer)
            raise NotDebuggable("iOS does not let Icestore debug this app. JIT works only for apps that were signed for "
                                "development: install it with Icestore first.")
        return _stop(answer)

    def resume(self, stop: Stop | None = None, timeout: float = FOREVER) -> Stop:
        """Waits until the app stops again. `stop`: gives its signal back to the app."""
        return _stop(self.ask("vCont;C%02x:%s;c" % (stop.signal, stop.thread) if stop and stop.signal else "c", timeout))

    def read(self, address: int, size: int) -> bytes:
        try:
            return bytes.fromhex(self.ask("m%x,%x" % (address, size)))
        except ValueError:  # an error, such as E08
            return b""

    def touch(self, addresses) -> None:
        """Writes one byte at each address. Many at once, as there may be thousands."""
        addresses = iter(addresses)
        while batch := [a for _, a in zip(range(AT_ONCE), addresses)]:
            self._c.write(b"".join(_packet("M%x,1:69" % a) for a in batch))
            answers = [self._answer(ANSWER) for _ in batch]
            if any(a != "OK" for a in answers):
                raise DebugError("the app's memory could not be written")

    def allocate(self, size: int) -> int:
        """Executable memory in the app."""
        answer = self.ask("_M%x,rx" % size)
        try:
            return int(answer, 16)
        except ValueError:
            raise DebugError("the app got no memory: %s" % answer[:40]) from None

    def set_register(self, number: int, value: int, thread: str) -> None:
        self._ok("P%02x=%s;thread:%s;" % (number, value.to_bytes(8, "little").hex(), thread))

    def detach(self) -> None:
        self._ok("D")
