"""The device's TCP, simple and written apart from Icestore's: it goes back to the first lost byte and sends all again."""

import random
import struct
import threading
import time

WORD = 1 << 32
FIN, SYN, RST, PSH, ACK = 1, 2, 4, 8, 16


def checksum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(">%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total ^ 0xFFFF


class MockConnection:
    def __init__(self, stack, ports, start):
        self.stack, self.ports = stack, ports
        self.first = stack.first
        self.una = self.next = 0
        self.expected = start
        self.inbox, self.early, self.out = bytearray(), {}, bytearray()
        self.peer_window, self.mss = 65535, 1220
        self.window = 1 << 20
        self.closed = self.fin = False
        self.moved = time.monotonic()

    def send(self, flags, seq, data=b"", options=b""):
        a, b = self.stack.addresses
        head = struct.pack(">HHIIBBHHH", *self.ports, seq % WORD, self.expected, (5 + len(options) // 4) << 4, flags,
                           min(0xFFFF, max(0, self.window - len(self.inbox)) >> (0 if flags & SYN else 4)), 0, 0) + options + data
        if self.stack.exact:
            c = checksum(a + b + struct.pack(">II", len(head), 6) + head)
            head = head[:16] + struct.pack(">H", c) + head[18:]
        self.stack.transmit(struct.pack(">IHBB", 6 << 28, len(head), 6, 64) + a + b + head)

    def take(self, seq, ack, flags, window, data):
        if flags & RST:
            self.closed = True
            return
        if flags & ACK:
            n = (ack - self.first - 1 - self.una) % WORD
            if n <= len(self.out):
                del self.out[:n]
                self.una += n
                self.next = max(self.next, self.una)
                if n:
                    self.moved = time.monotonic()
            self.peer_window = window << 5
        distance = (seq - self.expected + WORD // 2) % WORD - WORD // 2
        if data or flags & FIN:
            if len(self.inbox) < self.window:
                self.early[distance + self.position] = data, flags & FIN
            while self.position in self.early:
                data, fin = self.early.pop(self.position)
                self.inbox += data
                self.expected = (self.expected + len(data) + bool(fin)) % WORD
                self.position += len(data) + bool(fin)
                self.closed = self.closed or bool(fin)
            self.early = {k: v for k, v in self.early.items() if k > self.position}
            self.send(ACK, self.first + 1 + self.next)
        elif distance < 0:
            self.send(ACK, self.first + 1 + self.next)
        self.pump()

    position = 0

    def pump(self):
        while self.next - self.una < min(len(self.out), self.peer_window, 256 << 10):
            at = self.next - self.una
            data = bytes(self.out[at:at + min(self.mss, self.peer_window - at)])
            self.send(ACK | PSH, self.first + 1 + self.next, data)
            self.next += len(data)
            if at == 0:
                self.moved = time.monotonic()

    # for the mock services

    def write(self, data):
        with self.stack.changed:
            self.out += data
            self.pump()
            while len(self.out) > 1 << 20 and not self.stack.stopped and not self.closed:
                self.stack.changed.wait(0.1)

    def read_exact(self, n, timeout=20):
        end = time.monotonic() + timeout
        with self.stack.changed:
            data = b""
            while True:
                full = len(self.inbox) > self.window - 20_000
                part = bytes(self.inbox[:n - len(data)])
                del self.inbox[:len(part)]
                data += part
                if full and part:
                    self.send(ACK, self.first + 1 + self.next)
                if len(data) == n:
                    return data
                if self.closed or self.stack.stopped or time.monotonic() > end:
                    raise EOFError
                self.stack.changed.wait(0.1)

    def close(self):
        with self.stack.changed:
            end = time.monotonic() + 5
            while self.out and not self.stack.stopped and not self.closed and time.monotonic() < end:
                self.stack.changed.wait(0.1)
            if not self.fin:
                self.fin = True
                self.send(FIN | ACK, self.first + 1 + self.next)

    def reset(self):
        with self.stack.changed:
            self.send(RST | ACK, self.first + 1 + self.next)


class MockStack:
    """`link`: takes a packet for Icestore. `services`: port -> function(connection), run in a thread."""

    def __init__(self, local, remote, link, services, loss=0.0, shuffle=0.0, first=None, exact=True, seed=1):
        self.addresses, self.link, self.services = (local, remote), link, services
        self.loss, self.shuffle, self.exact = loss, shuffle, exact
        self.first = random.randrange(WORD) if first is None else first
        self.random = random.Random(seed)
        self.changed = threading.Condition(threading.RLock())
        self.connections, self.held = {}, None
        self.stopped = self.silent = False
        threading.Thread(target=self._timer, daemon=True).start()

    def transmit(self, packet):
        if self.silent or self.random.random() < self.loss:
            return
        if self.random.random() < self.shuffle and self.held is None:
            self.held = packet  # overtaken by the next one, and sent twice
            return
        self.link(packet)
        if self.held:
            held, self.held = self.held, None
            self.link(held)
            self.link(held)

    def deliver(self, packet):
        if self.silent or self.random.random() < self.loss:
            return
        assert packet[8:40] == self.addresses[1] + self.addresses[0] and packet[6] == 6
        tcp = packet[40:]
        assert len(tcp) == struct.unpack_from(">H", packet, 4)[0]
        assert not self.exact or checksum(packet[8:40] + struct.pack(">II", len(tcp), 6) + tcp) == 0
        source, port, seq, ack, start, flags, window = struct.unpack_from(">HHIIBBH", tcp)
        data = tcp[(start >> 4) * 4:]
        with self.changed:
            key = source, port
            c = self.connections.get(key)
            if flags & SYN:
                if port not in self.services:
                    dead = MockConnection(self, (port, source), (seq + 1) % WORD)
                    dead.send(RST | ACK, 0)
                    return
                if not c:
                    c = self.connections[key] = MockConnection(self, (port, source), (seq + 1) % WORD)
                    c.mss = struct.unpack_from(">H", tcp, 22)[0]
                    threading.Thread(target=self._serve, args=(self.services[port], c), daemon=True).start()
                c.send(SYN | ACK, self.first, options=struct.pack(">BBHBBBB", 2, 4, c.mss, 1, 3, 3, 4))
            elif c:
                c.take(seq, ack, flags, window, data)
            self.changed.notify_all()

    def _serve(self, service, c):
        try:
            service(c)
        except EOFError:
            pass
        c.close()

    def _timer(self):
        while not self.stopped:
            time.sleep(0.02)
            with self.changed:
                for c in self.connections.values():
                    if c.out and time.monotonic() - c.moved > 0.1:
                        c.moved = time.monotonic()
                        c.next = c.una
                        c.pump()

    def stop(self):
        with self.changed:
            self.stopped = True
            self.changed.notify_all()
