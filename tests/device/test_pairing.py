import socket
import threading

import pytest

from icestore.core.store import Store
from icestore.device import announce, mdns, pairhost
from icestore.device.netinfo import Interface
from icestore.device.pairhost import Pairing
from icestore.device.record import HostIdentity
from tests.mock import settings
from tests.mock.settings import until

WIFI = Interface("en0", True, "127.0.0.1", "255.255.255.255")


class Bonjour:
    """Listens as iOS does on port 5353, here on another one."""

    def __init__(self, monkeypatch):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(5)
        monkeypatch.setattr(mdns, "PORT", self.sock.getsockname()[1])

    def next(self):
        return mdns.parse(self.sock.recv(4096))

    def all(self):
        self.sock.settimeout(0.2)
        found = []
        try:
            while True:
                found.append(self.next())
        except TimeoutError:
            return found


@pytest.fixture
def bonjour(monkeypatch):
    b = Bonjour(monkeypatch)
    yield b
    b.sock.close()


@pytest.fixture
def make(tmp_path, bonjour):
    made = []

    def new(wifi=lambda: WIFI, **more):
        states = []
        p = Pairing(Store(tmp_path), wifi, states.append, **more)
        p.states = states
        made.append(p)
        p.start()
        return p
    yield new
    for p in made:
        p.stop()


def shown(p):
    until(lambda: p.state == "code")
    return p.code


def test_full_pairing_with_mock_settings(make, bonjour):
    p = make()
    assert p.state == "code" and len(p.code) == 6  # visible before Settings connects
    records = bonjour.next()
    port = next(r.port for r in records if r.kind == mdns.SRV)
    assert settings.pair(port, lambda: shown(p)) == "paired"
    assert p.wait(5) and p.states == ["code", "paired"]
    r = p.record
    assert (r.peer.udid, r.peer.name, r.peer.model) == (settings.UDID, "iPhone18,4", "iPhone18,4")
    assert len(r.peer.public_key) == 32 and r.host.identifier in records[0].target


def test_goodbye_sent(make, bonjour, tmp_path):
    p = make()
    until(lambda: p._thread.is_alive())
    first = bonjour.next()
    p.stop()
    assert first[0].ttl == 120 and [r[0].ttl for r in bonjour.all()][-2:] == [0, 0]
    assert not (tmp_path / announce.LEFT).exists() and p.wait(1)


def test_wrong_code_then_right(make):
    p = make()
    assert settings.pair(p.port, lambda: "%06d" % ((int(shown(p)) + 1) % 1000000)) == "wrong"
    until(lambda: p.state == "wrong_code")
    assert settings.pair(p.port, lambda: shown(p)) == "paired"
    assert p.wait(5) and p.record and p.states == ["code", "wrong_code", "code", "paired"]


def test_three_wrong_codes_fail(make):
    p = make()
    for _ in range(3):
        assert settings.pair(p.port, lambda: shown(p) and "x") == "wrong"
        until(lambda: p.state != "code")
    assert p.wait(5) and p.record is None and "three times" in p.reason


def test_attempt_pair_verify_true_is_refused(make):
    p = make()
    with pytest.raises(Exception):
        settings.pair(p.port, lambda: "", verify=True)
    assert p.state == "code"


def test_nonsense_does_not_end_it(make):
    p = make()
    for data in (b"GET / HTTP/1.1\r\n\r\n", b"RPPairing\0\2[]", b""):
        with socket.create_connection(("127.0.0.1", p.port), 5) as s:
            s.sendall(data)
            s.shutdown(socket.SHUT_WR)
            try:
                while s.recv(100):
                    pass
            except ConnectionError:
                pass
    assert settings.pair(p.port, lambda: shown(p)) == "paired"


def test_stop_while_code_is_shown(make):
    p = make()
    go = threading.Event()

    def device():
        with pytest.raises(Exception):
            settings.pair(p.port, lambda: go.wait(10) and p.code)
    t = threading.Thread(target=device)
    t.start()
    until(lambda: p._code_used)
    p.stop()
    go.set()
    t.join(5)
    assert not t.is_alive() and p.record is None and p.wait(0)


def test_one_target_failing_does_not_stop_others(make, bonjour, monkeypatch):
    ways = announce._ways

    class Broken:
        def sendto(self, *a):
            raise OSError(65, "No route to host")

        def close(self):
            pass
    monkeypatch.setattr(announce, "_ways", lambda wifi: [("broken", Broken(), ())] + ways(wifi))
    make()
    assert bonjour.next()


def test_suspension_reopens_sockets(make, bonjour):
    now = [1000.0]
    p = make(clock=lambda: now[0])
    bonjour.next()
    old, port = p._listener, p.port
    now[0] += 60
    until(lambda: p._listener is not old)
    assert old.fileno() == -1 and p.port == port
    assert settings.pair(p.port, lambda: shown(p)) == "paired"


def test_lost_listener_comes_back(make):
    p = make()
    p._listener.close()
    until(lambda: p._listener.fileno() != -1)
    assert settings.pair(p.port, lambda: shown(p)) == "paired"


def test_leftover_announcement_withdrawn_at_start(make, bonjour, tmp_path):
    old = HostIdentity.new()
    Store(tmp_path).write(announce.LEFT, mdns.announcement(old, "Icestore", "127.0.0.1", 5, 0))
    make()
    first = bonjour.next()
    assert old.identifier in first[0].target and first[0].ttl == 0


def test_no_wifi(make):
    p = make(wifi=lambda: None)
    assert p.wait(0) and "Wi-Fi" in p.reason


def test_other_devices_are_refused():
    assert pairhost._is_ours(("127.0.0.1", 5)) and pairhost._is_ours(("::ffff:127.0.0.1", 5, 0, 0))
    assert pairhost._is_ours(("::1", 5, 0, 0))
    assert not pairhost._is_ours(("203.0.113.9", 5)) and not pairhost._is_ours(("2001:db8::1", 5, 0, 0))
