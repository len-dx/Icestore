"""TCP inside the tunnel. iOS does not let an app hand packets to the system's own TCP.

Only what connections to the device's services need. Positions in the stream are counted from 0 without end;
only on the wire they are 32 bits wide."""

import os
import random
import struct
import threading
import time
from typing import Callable

from icestore.core.tasks import DeviceError

from .packets import ACK, FIN, MSS_OPTION, PSH, RST, SCALE_OPTION, SYN, Segment, build, parse

UNSENT = 1 << 20        # at most this much waits for the device
RECEIVE = 1 << 20
SCALE = 5               # our window is given in units of 32 bytes
MAX_MSS = 8192 - 60
TICK = 0.05
SILENCE = 30            # the device has to say something in this time while we wait for it
FIRST_RETRY, SHORTEST_RETRY, LONGEST_RETRY = 0.4, 0.3, 5.0
WORD = 1 << 32


class ConnectionLost(DeviceError):
    pass


class LinkDown(ConnectionLost):
    """The whole tunnel is gone."""


def _distance(a: int, b: int) -> int:
    """a - b for 32-bit positions, negative when a comes first."""
    return (a - b + WORD // 2) % WORD - WORD // 2


class Connection:
    """One thread may read while another writes."""

    def __init__(self, stack: "Stack", local: int, remote: int):
        self._stack, self._local, self._remote = stack, local, remote
        self._changed = threading.Condition(stack.lock)
        self._error: ConnectionLost | None = None
        self._open = False
        self._mss, self._shift, self._window = 1220, 0, 0
        self._start = int.from_bytes(os.urandom(4), "big")
        self._out = bytearray()   # from position _acked on
        self._acked = self._sent = self._highest = 0
        self._repeats = 0         # equal answers in a row: something in between was lost
        self._recover = 0         # while _acked is below, every answer names the next gap
        self._retry, self._due = FIRST_RETRY, 0.0
        self._smooth, self._spread = 0.0, 0.0
        self._timed: tuple[int, float] | None = None  # a position and when it was sent
        self._heard = 0.0
        self._peer_start = 0
        self._received = 0
        self._in = bytearray()
        self._early: dict[int, bytes] = {}
        self._told_window = RECEIVE
        self._ended = False       # the device will send nothing more

    # for the services

    def write(self, data: bytes, timeout: float = 120) -> None:
        clock, view = self._stack.clock, memoryview(data)
        with self._stack.lock:
            end = clock() + timeout
            while view:
                self._check()
                room = UNSENT - len(self._out)
                if room > 0:
                    self._out += view[:room]
                    view = view[room:]
                    self._pump()
                    end = clock() + timeout
                elif not self._wait(end):
                    raise ConnectionLost("the device takes no more data")

    def read(self, n: int, timeout: float = 60) -> bytes:
        """1 to `n` bytes, or b"" when the device has closed its side."""
        with self._stack.lock:
            end = self._stack.clock() + timeout
            while not self._in:
                if self._ended:
                    return b""
                self._check()
                if not self._wait(end):
                    raise ConnectionLost("the device did not answer in %d seconds" % timeout)
            data = bytes(self._in[:n])
            del self._in[:n]
            if self._open and self._told_window < RECEIVE // 4 and self._room() > RECEIVE // 2:
                self._answer()
            return data

    def read_exact(self, n: int, timeout: float = 60) -> bytes:
        """`timeout` counts from the last data."""
        parts, left = [], n
        while left:
            data = self.read(left, timeout)
            if not data:
                raise ConnectionLost("the device closed the connection")
            parts.append(data)
            left -= len(data)
        return b"".join(parts)

    def close(self, timeout: float = 5) -> None:
        """What was written still arrives."""
        with self._stack.lock:
            end = self._stack.clock() + timeout
            while self._open and self._out and not self._error and self._wait(end):
                pass
            if self._open and not self._error:
                self._send(FIN | ACK, self._sent)
            self._fail(ConnectionLost("the connection is closed"))

    def _check(self) -> None:
        if self._error:
            raise self._error

    def _wait(self, end: float) -> bool:
        left = end - self._stack.clock()
        if left <= 0:
            return False
        self._changed.wait(min(left, 1))
        return True

    # called with the stack's lock held

    def _fail(self, error: ConnectionLost) -> None:
        self._error = self._error or error
        self._open = False
        self._out.clear()
        self._stack.forget(self._local)
        self._changed.notify_all()

    def _dial(self) -> None:
        self._heard = self._stack.clock()
        self._syn()

    def _syn(self) -> None:
        self._due = self._stack.clock() + 1
        options = struct.pack(">BBHBBBB", MSS_OPTION, 4, self._stack.mss, 1, SCALE_OPTION, 3, SCALE)
        self._stack.send_segment(Segment(self._local, self._remote, self._start, 0, SYN, 0xFFFF, options=options))

    def _room(self) -> int:
        return max(0, RECEIVE - len(self._in))

    def _send(self, flags: int, at: int, data: bytes = b"") -> None:
        self._told_window = self._room()
        self._stack.send_segment(Segment(
            self._local, self._remote, (self._start + 1 + at) % WORD, (self._peer_start + self._received) % WORD,
            flags, self._told_window >> SCALE, data))

    def _answer(self) -> None:
        self._send(ACK, self._sent)

    def _piece(self, at: int) -> bytes:
        """What goes into the segment at `at`."""
        start = at - self._acked
        return bytes(self._out[start:start + self._mss])

    def _pump(self) -> None:
        """Sends what the device's window allows."""
        now = self._stack.clock()
        if self._acked == self._highest:
            self._heard = now  # nothing was awaited until now
        moved = False
        while (room := min(self._window, UNSENT) - (self._sent - self._acked)) > 0:
            data = self._piece(self._sent)[:room]
            if not data:
                break
            self._send(ACK | PSH, self._sent, data)
            if not self._timed:
                self._timed = self._sent, now
            self._sent += len(data)
            self._highest = max(self._highest, self._sent)
            moved = True
        if moved:
            self._due = now + self._retry

    def _again(self) -> None:
        """The oldest segment without an answer, once more."""
        self._timed = None  # an answer now would not tell which of the two it is for
        data = self._piece(self._acked)[:max(1, self._sent - self._acked)]
        if data:
            self._send(ACK | PSH, self._acked, data)
            self._highest = max(self._highest, self._acked + len(data))
        self._due = self._stack.clock() + self._retry

    def _tick(self, now: float) -> None:
        if not self._open:
            if now >= self._due:
                self._syn()
        elif self._out and now >= self._due:
            # Also asks a device whose window is closed whether it is open again.
            self._retry = min(self._retry * 2, LONGEST_RETRY)
            self._recover = self._sent
            self._again()

    @property
    def _waits(self) -> bool:
        return not self._open or bool(self._out)

    def _take(self, s: Segment) -> None:
        self._heard = self._stack.clock()
        if s.flags & RST:
            return self._fail(ConnectionLost("the device refused or reset the connection"))
        if not self._open:
            if s.flags & SYN and s.flags & ACK and s.ack == (self._start + 1) % WORD:
                self._mss = min(max(s.option(MSS_OPTION) or 1220, 536), self._stack.mss)
                self._shift = min(s.option(SCALE_OPTION) or 0, 14)
                self._peer_start, self._window, self._open = (s.seq + 1) % WORD, s.window, True
                self._answer()
                self._changed.notify_all()
            return
        if s.flags & ACK:
            self._take_answer(s)
        self._take_data(s)
        self._pump()

    def _take_answer(self, s: Segment) -> None:
        position = self._acked + _distance(s.ack, (self._start + 1 + self._acked) % WORD)
        if not self._acked <= position <= self._highest:
            return
        window = s.window << self._shift
        if position > self._acked:
            del self._out[:position - self._acked]
            self._acked, self._sent, self._repeats = position, max(self._sent, position), 0
            if self._timed and position > self._timed[0]:
                self._measure(self._heard - self._timed[1])
                self._timed = None
            self._due = self._heard + self._retry
            if position < self._recover:
                self._again()
            self._changed.notify_all()
        elif self._sent > self._acked and not s.data and window == self._window:
            self._repeats += 1
            if self._repeats == 3 and self._acked >= self._recover:
                self._recover = self._sent
                self._again()
        self._window = window

    def _measure(self, took: float) -> None:
        """How long to wait for an answer, as RFC 6298 says."""
        if self._smooth:
            self._spread += (abs(took - self._smooth) - self._spread) / 4
            self._smooth += (took - self._smooth) / 8
        else:
            self._smooth, self._spread = took, took / 2
        self._retry = min(max(self._smooth + 4 * self._spread, SHORTEST_RETRY), LONGEST_RETRY)

    def _take_data(self, s: Segment) -> None:
        at = self._received + _distance(s.seq, (self._peer_start + self._received) % WORD)
        end = at + len(s.data) + bool(s.flags & FIN)
        if end == at:
            if at < self._received:  # iOS asks whether we are still there
                self._answer()
            return
        if s.data and at < self._received + self._room() and end > self._received:
            self._early[at] = s.data
        if s.flags & FIN:
            self._early.setdefault(end - 1, b"")
        while found := [p for p in self._early if p <= self._received]:
            for p in found:
                data = self._early.pop(p)
                if data:
                    self._in += data[self._received - p:]
                    self._received = max(self._received, p + len(data))
                elif p == self._received and not self._ended:
                    self._ended = True
                    self._received += 1
        self._answer()
        self._changed.notify_all()


class Stack:
    """`send` takes a packet for the tunnel, `deliver` one from it. `on_down` is called once when the device fell silent."""

    def __init__(self, local: bytes, remote: bytes, mtu: int, send: Callable[[bytes], None],
                 on_down: Callable[[], None] = lambda: None, clock: Callable[[], float] = time.monotonic):
        self._addresses = local, remote
        self.mss = min(max(mtu, 1280) - 60, MAX_MSS)
        self.lock = threading.RLock()
        self.clock = clock
        self._send, self._on_down = send, on_down
        self._connections: dict[int, Connection] = {}
        self._down: LinkDown | None = None
        threading.Thread(target=self._watch, name="tcp", daemon=True).start()

    def connect(self, port: int, timeout: float = 15) -> Connection:
        with self.lock:
            if self._down:
                raise self._down
            local = random.choice([p for p in range(40000, 60000) if p not in self._connections])
            c = self._connections[local] = Connection(self, local, port)
            c._dial()
            end = self.clock() + timeout
            while not c._open:
                c._check()
                if not c._wait(end):
                    c._fail(ConnectionLost("the device did not answer on port %d" % port))
            return c

    def deliver(self, packet: bytes) -> None:
        s = parse(packet, self._addresses[0])
        if s:
            with self.lock:
                c = self._connections.get(s.target)
                if c and c._remote == s.source:
                    c._take(s)

    def link_down(self, reason: str) -> None:
        with self.lock:
            self._down = self._down or LinkDown(reason)
            for c in list(self._connections.values()):
                c._fail(self._down)

    @property
    def down(self) -> bool:
        return self._down is not None

    def send_segment(self, s: Segment) -> None:
        self._send(build(*self._addresses, s))

    def forget(self, local: int) -> None:
        self._connections.pop(local, None)

    def _watch(self) -> None:
        last = self.clock()
        while not self._down:
            time.sleep(TICK)
            with self.lock:
                now = self.clock()
                stopped, last = now - last, now
                silent = False
                for c in list(self._connections.values()):
                    if stopped > 3:  # iOS had stopped Icestore: that is not the device's silence
                        c._heard += stopped
                    if c._waits and now - c._heard > SILENCE:
                        silent = True
                    c._tick(now)
                if silent:
                    self.link_down("the device stopped answering")
        self._on_down()
