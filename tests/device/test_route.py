import socket
import struct
import threading
import time
from types import SimpleNamespace

import pytest

from icestore.core.tasks import UserError
from icestore.device import mdns, route

WIFI = "en0: flags=1<UP>\n\tinet 192.168.1.5 netmask 0xffffff00\n"
MOBILE = "pdp_ip0: flags=1<UP>\n\tinet 10.1.1.1 netmask 0xffffffff\n"
VPN = "utun3: flags=1<UP>\n\tinet 10.7.1.1 netmask 0xffffff00\n"


def host(text):
    return SimpleNamespace(interfaces=lambda: text)


@pytest.fixture
def loop(monkeypatch):
    """This computer's own loopback does what the VPN does."""
    monkeypatch.setattr(route, "LOOPBACK", "127.0.0.1")


@pytest.fixture
def no_loop(monkeypatch):
    monkeypatch.setattr(route, "_comes_back", lambda wait: False)


@pytest.mark.parametrize("text, kind", [(WIFI, "no_vpn"), (MOBILE, "no_vpn"), ("", "no_vpn"), (WIFI + VPN, "other_vpn"),
                                        ("lo0: flags=1<UP>\n", "no_network")])
def test_no_vpn(no_loop, text, kind):
    assert route.check(host(text), 0) == kind
    assert route.PROBLEMS[kind]


@pytest.mark.parametrize("text, kind", [(MOBILE + VPN, "mobile_data"), (VPN, "ready"), (WIFI + VPN, "ready"),
                                        (WIFI + MOBILE + VPN, "ready"), ("", "ready")])
def test_loopback(loop, text, kind):
    assert route.check(host(text)) == kind


@pytest.mark.parametrize("way", ["_udp", "_tcp"])
def test_one_way_is_enough(loop, monkeypatch, way):
    monkeypatch.setattr(route, way, lambda *a: None)
    assert route._comes_back(1)


def test_an_answer_from_elsewhere_is_no_loopback(monkeypatch):
    monkeypatch.setattr(route, "LOOPBACK", "192.0.2.1")
    started = time.monotonic()
    assert not route._comes_back(0.3) and time.monotonic() - started < 1


def test_require(no_loop, monkeypatch):
    monkeypatch.setattr(route, "check", lambda h: "mobile_data")
    with pytest.raises(UserError, match="Airplane Mode"):
        route.require(None)


def test_saved_port_first(loop, device):
    assert route.find_port(host(WIFI), device.port) == device.port


def test_silence_is_not_a_reason_to_search(loop, monkeypatch):
    monkeypatch.setattr(route, "knock", lambda *a: None)
    with pytest.raises(UserError, match="does not answer"):
        route.find_port(host(WIFI), None)


def test_no_search_in_airplane_mode(loop, monkeypatch):
    monkeypatch.setattr(route, "knock", lambda *a: False)
    with pytest.raises(UserError, match="Join Wi-Fi"):
        route.find_port(host(VPN), None)


def test_port_from_bonjour(device, monkeypatch):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        s.settimeout(5)
        monkeypatch.setattr(mdns, "PORT", s.getsockname()[1])
        full = "abc." + mdns.DEVICE

        def answer():
            for record in (mdns._record(mdns.DEVICE, mdns.PTR, 1, 10, mdns._name(full)),
                           mdns._record(full, mdns.SRV, 1, 10, struct.pack(">HHH", 0, 0, device.port) + mdns._name("x.local"))):
                _, who = s.recvfrom(1000)
                s.sendto(b"junk", who)
                s.sendto(struct.pack(">6H", 0, 0x8400, 0, 1, 0, 0) + record, who)
        threading.Thread(target=answer).start()
        assert route._advertised("127.0.0.1") == [device.port]


def test_search(loop, device):
    seen = []
    with socket.socket() as other:
        other.bind(("127.0.0.1", 0))
        other.listen(5)
        ports = [other.getsockname()[1], device.port]

        def close():
            while True:
                try:
                    other.accept()[0].close()
                except OSError:
                    return
        threading.Thread(target=close, daemon=True).start()
        assert route._search(ports, lambda a, b: seen.append((a, b))) == device.port
    assert seen[-1] == (2, 2)


def test_search_without_any_answer(monkeypatch):
    monkeypatch.setattr(route, "LOOPBACK", "192.0.2.1")
    with pytest.raises(UserError, match="does not answer"):
        route._search([50000, 50001], lambda a, b: None, 0.1)


def test_search_rate_limit(loop, monkeypatch):
    started = []

    class Fast(socket.socket):
        def connect_ex(self, address):
            started.append(time.monotonic())
            return route.errno.ECONNREFUSED
    monkeypatch.setattr(route.socket, "socket", Fast)
    assert all(open_ is False for _, open_ in route._connect(list(range(50000, 50200)), 250, 1, lambda n: None))
    assert started[-1] - started[0] > (200 - 25 - 5) / 250


def test_own_socket_is_not_the_device(monkeypatch):
    """A connection whose own port is the one it goes to reaches itself."""
    a, b = socket.socketpair()
    with a, b:
        from icestore.device import control
        fake = SimpleNamespace(getsockname=lambda: ("127.0.0.1", 50000), close=lambda: None)
        monkeypatch.setattr(control.socket, "create_connection", lambda *x: fake)
        assert control.knock("127.0.0.1", 50000) is False


def test_echo_is_not_the_device():
    from icestore.device.control import knock
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        s.listen(1)

        def echo():
            c, _ = s.accept()
            c.sendall(c.recv(1000))
            c.close()
        threading.Thread(target=echo, daemon=True).start()
        assert knock("127.0.0.1", s.getsockname()[1]) is False
