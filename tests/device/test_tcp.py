import os
import queue
import threading
import time
from types import SimpleNamespace

import pytest

from icestore.device import packets
from icestore.device.packets import Splitter
from icestore.device.tcp import ConnectionLost, LinkDown, Stack
from tests.mock.tcp import MockStack

US, DEVICE = b"\xfd" + b"\1" * 15, b"\xfd" + b"\2" * 15


class Link:
    def __init__(self, services, clock=time.monotonic, **more):
        self.queue = queue.SimpleQueue()
        self.back = queue.SimpleQueue()
        self.stack = Stack(US, DEVICE, 16000, self.queue.put, clock=clock)
        self.mock = MockStack(DEVICE, US, self.back.put, services, **more)
        for q, to in ((self.queue, self.mock), (self.back, self.stack)):
            threading.Thread(target=self.run, args=(q, to), daemon=True).start()

    @staticmethod
    def run(q, to):
        while (packet := q.get()) is not None:
            to.deliver(packet)

    def close(self):
        self.stack.link_down("test ended")
        self.mock.stop()
        self.queue.put(None)
        self.back.put(None)


@pytest.fixture
def link():
    links = []

    def make(service, **more):
        links.append(Link({7: service}, **more))
        return links[-1]
    yield make
    for x in links:
        x.close()


def echo(c):
    while True:
        n = int.from_bytes(c.read_exact(4), "big")
        c.write(c.read_exact(n))


def both_ways(link, size):
    c = link.stack.connect(7)
    data = os.urandom(size)
    sender = threading.Thread(target=c.write, args=(len(data).to_bytes(4, "big") + data,))
    sender.start()
    assert c.read_exact(size, 20) == data
    sender.join(5)
    c.close()


def test_10_MB_both_ways(link):
    both_ways(link(echo), 10 << 20)


def test_loss_5_percent(link):
    both_ways(link(echo, loss=0.05), 1 << 20)


def test_reordered_and_duplicate_segments(link):
    both_ways(link(echo, shuffle=0.3), 2 << 20)


def test_sequence_number_wrap(link, monkeypatch):
    monkeypatch.setattr("icestore.device.tcp.os", SimpleNamespace(urandom=lambda n: (0xFFFFFFFF - 5000).to_bytes(n, "big")))
    both_ways(link(echo, first=0xFFFFFFFF - 5000), 1 << 20)


def test_zero_window_then_update(link):
    go = threading.Event()

    def slow(c):
        c.window = 100_000
        go.wait(10)
        c.write(c.read_exact(1_000_000))
    x = link(slow)
    c = x.stack.connect(7)
    t = threading.Thread(target=c.write, args=(b"z" * 1_000_000,))
    t.start()
    time.sleep(1)
    go.set()
    assert c.read_exact(1_000_000) == b"z" * 1_000_000
    t.join(5)


def test_slow_reader_stops_the_device(link):
    x = link(lambda c: c.write(b"q" * (4 << 20)))
    c = x.stack.connect(7)
    time.sleep(0.5)
    assert len(c._in) <= 1 << 20
    assert c.read_exact(4 << 20) == b"q" * (4 << 20)
    assert c.read(1) == b""


def test_reset_raises(link):
    x = link(lambda c: (c.read_exact(1), c.reset(), time.sleep(1)))
    c = x.stack.connect(7)
    c.write(b"x")
    with pytest.raises(ConnectionLost, match="reset"):
        c.read(1)
    with pytest.raises(ConnectionLost, match="refused"):
        x.stack.connect(8)


def test_device_closes_after_its_answer(link):
    x = link(lambda c: c.write(b"bye"))
    c = x.stack.connect(7)
    assert c.read_exact(3) == b"bye"
    with pytest.raises(ConnectionLost, match="closed"):
        c.read_exact(1)


def test_silent_peer_fails_in_30_s(link):
    now = [0.0]
    x = link(echo, clock=lambda: now[0])
    c = x.stack.connect(7)
    x.mock.silent = True
    c.write(b"anyone?")
    failed = []

    def read():
        with pytest.raises(LinkDown, match="stopped answering"):
            c.read(1, 1000)
        failed.append(now[0])
    t = threading.Thread(target=read)
    t.start()
    while t.is_alive() and now[0] < 100:
        now[0] += 1
        time.sleep(0.06)
    assert 30 <= failed[0] <= 36
    with pytest.raises(LinkDown):
        x.stack.connect(7)


def test_a_stop_by_ios_is_not_silence(link):
    now = [0.0]
    x = link(echo, clock=lambda: now[0])
    c = x.stack.connect(7)
    x.mock.silent = True
    c.write(b"\0\0\0\2ab")
    time.sleep(0.2)
    now[0] += 1000
    time.sleep(0.2)
    x.mock.silent = False
    for _ in range(20):
        now[0] += 0.5
        time.sleep(0.02)
    assert c.read_exact(2) == b"ab"


def test_quiet_connection_stays(link):
    now = [0.0]
    x = link(echo, clock=lambda: now[0])
    c = x.stack.connect(7)
    for _ in range(50):
        now[0] += 2
        time.sleep(0.005)
    c.write(b"\0\0\0\2ab")
    assert c.read_exact(2) == b"ab"


def test_link_down_wakes_all_readers(link):
    x = link(echo)
    ended = []

    def read(c):
        with pytest.raises(LinkDown, match="gone"):
            c.read(1)
        ended.append(1)
    readers = [threading.Thread(target=read, args=(x.stack.connect(7),)) for _ in range(5)]
    for t in readers:
        t.start()
    time.sleep(0.1)
    x.stack.link_down("gone")
    for t in readers:
        t.join(2)
    assert len(ended) == 5


def test_split_and_joined_packets():
    s = packets.Segment(1, 2, 3, 4, packets.ACK, 5, b"data!")
    data = b"".join(packets.build(DEVICE, US, s) for _ in range(5))
    for n in (1, 7, 64, 65, 66, 1000):
        splitter, found = Splitter(), []
        for at in range(0, len(data), n):
            found += splitter.add(data[at:at + n])
        assert [packets.parse(p, US) for p in found] == [s] * 5


def test_other_packets_are_dropped():
    good = packets.build(DEVICE, US, packets.Segment(1, 2, 3, 4, packets.ACK, 5, b"data!"))
    assert packets.parse(good, US) and packets.parse(good, DEVICE) is None
    for at, value in ((0, 0x45), (6, 17), (52, 0x40), (52, 0xF0)):  # IPv4, UDP, impossible header lengths
        bad = bytearray(good)
        bad[at] = value
        assert packets.parse(bytes(bad), US) is None
    for n in range(60):
        assert packets.parse(good[:n], US) is None
