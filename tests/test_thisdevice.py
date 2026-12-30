import plistlib
import urllib.request
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest

from icestore.app import App
from icestore.core import log
from icestore.core.store import Store
from icestore.core.tasks import UserError
from icestore.device import mdns, route
from icestore.device.netinfo import Interface
from icestore.device.record import HostIdentity, PairingRecord, Peer
from icestore.device.session import Session
from icestore.web.server import LOOPBACK_FILE, Server
from tests.mock import settings
from tests.mock.device import UDID, MockDevice
from tests.mock.settings import until
from tests.test_app import FakeClient, FakeHost


class Host(FakeHost):
    ios = (27, 0)

    def __init__(self, folder):
        super().__init__(folder)
        self.opened, self.saved, self.opens = [], {}, True

    def ios_version(self):
        return self.ios

    def open_url(self, url):
        self.opened.append(url)
        return self.opens

    def save(self, name, data):
        self.saved[name] = data
        return name


@pytest.fixture
def device(monkeypatch):
    d = MockDevice()
    monkeypatch.setattr(route, "LOOPBACK", "127.0.0.1")
    monkeypatch.setattr(Session.open.__func__, "__defaults__", ("127.0.0.1",))
    monkeypatch.setattr(route, "USUAL", d.port)
    yield d
    d.close()


@pytest.fixture
def app(tmp_path, monkeypatch):
    monkeypatch.setattr(mdns, "PORT", 9)
    monkeypatch.setattr("icestore.thisdevice.DevicePart._network",
                        lambda self: Interface("en0", True, "127.0.0.1", "255.255.255.255"))
    a = App(Host(tmp_path), Store(tmp_path), FakeClient())
    yield a
    for t in a.tasks.active():
        t.cancel()
    log._file = None


def start(app, path, data=None):
    r = SimpleNamespace(params={}, json={}, body_file=None)
    if data is not None:
        r.body_file = app.store.path("upload")
        r.body_file.write_bytes(data)
    return app.tasks.get(app.api.find("POST", path)[0].call(r)["id"])


def test_pair_from_settings_then_check(app, device):
    device.known = SimpleNamespace(get=lambda name, other: app.device.record.host.public)
    t = start(app, "pair")
    until(lambda: "Pair with Icestore" in t.text)
    assert app.state()["device"]["pairing"] == {"state": "announcing", "code": ""}

    def code():
        until(lambda: app.state()["device"]["pairing"]["state"] == "code")
        until(lambda: app.device.pairing.code in t.text)
        return app.device.pairing.code
    assert settings.pair(app.device.pairing.port, code) == "paired"
    assert t.wait(20) and t.state == "done" and "iOS 27.0.1" in t.result["text"]
    s = app.state()["device"]
    assert s["pairing_result"] == "paired"
    assert s["paired"] and s["vpn"] and s["pairing"] is None and s["ios"] == "27.0.1" and app.device.udid == UDID
    again = App(app.host, Store(app.host.data_dir), FakeClient())
    assert again.device.udid == UDID and again.state()["device"]["paired"]
    assert all(x["done"] for x in again.state()["setup"][-2:])


def test_pairing_can_be_stopped(app, monkeypatch):
    monkeypatch.setattr(app.host, "notify", lambda *args: False)
    t = start(app, "pair")
    until(lambda: "Pair with Icestore" in t.text)
    assert not app.host.kept and app.state()["device"]["pairing"]["code"] == ""
    app.device.pairing.suspended = True
    until(lambda: app.host.kept)
    t.cancel()
    assert t.wait(10) and t.state == "cancelled" and app.device.pairing is None
    assert not app.host.kept and app.state()["device"]["pairing"] is None
    assert app.state()["device"]["pairing_result"] == "cancelled"


def test_wrong_code_clears_and_next_attempt_gets_a_new_code(app, monkeypatch):
    monkeypatch.setattr(app.host, "notify", lambda *args: False)
    t = start(app, "pair")
    until(lambda: app.state()["device"]["pairing"] is not None)
    p = app.device.pairing
    assert app.state()["device"]["pairing"] == {"state": "announcing", "code": ""}
    first, second = [], []

    def wrong(seen):
        until(lambda: p.state == "code")
        seen.append(p.code)
        return "%06d" % ((int(seen[0]) + 1) % 1000000)

    assert settings.pair(p.port, lambda: wrong(first)) == "wrong"
    until(lambda: p.state == "wrong_code")
    assert app.state()["device"]["pairing"] == {"state": "wrong_code", "code": ""}
    until(lambda: "not the code" in t.text and p.code == "")
    assert settings.pair(p.port, lambda: wrong(second)) == "wrong"
    until(lambda: p.state == "wrong_code")
    assert len(first[0]) == 6 and len(second[0]) == 6 and second[0] != first[0]
    t.cancel()
    assert t.wait(10) and app.device.pairing is None


def test_no_wifi(app, monkeypatch):
    monkeypatch.setattr("icestore.thisdevice.DevicePart._network", lambda self: None)
    t = start(app, "pair")
    assert t.wait(10) and "Wi-Fi" in t.error["text"]
    assert app.state()["device"]["pairing_result"] == "failed"


def test_local_network_refused_message(app, monkeypatch):
    monkeypatch.setattr("icestore.thisdevice.LOCAL_NETWORK_WAIT", 0)
    monkeypatch.setattr("icestore.device.announce.Announcer.send", lambda self, ttl: None)
    t = start(app, "pair")
    assert t.wait(10) and "Local Network" in t.error["text"]


def test_ios_26_needs_a_file(tmp_path):
    host = Host(tmp_path)
    host.ios = (26, 4)
    app = App(host, Store(tmp_path), FakeClient())
    assert not app.state()["device"]["can_pair"] and "idevice_pair" in app.state()["setup"][-1]["text"]
    t = start(app, "pair")
    assert t.wait(5) and "file" in t.error["text"]


def test_import_checks_and_learns_the_udid(app, device):
    data = device.record.to_plist(with_peer=False)
    t = start(app, "pairing/import", data)
    assert t.wait(20) and "The file is in use. The connection works" in t.result["text"]
    assert app.device.udid == UDID
    with pytest.raises(UserError, match="not a pairing file"):
        start(app, "pairing/import", b"hello")


def test_import_without_vpn_is_kept(app, monkeypatch):
    monkeypatch.setattr(route, "check", lambda host: "no_vpn")
    d = MockDevice()
    d.close()
    t = start(app, "pairing/import", d.record.to_plist())
    assert t.wait(10) and t.state == "done" and "loopback VPN is off" in t.result["text"] and app.device.record


def test_forgotten_pairing(app, device):
    device.known.clear()
    app.device._keep(device.record)
    t = start(app, "device/check")
    assert t.wait(10) and "Pair again" in t.error["text"] and t.error["action"] == "setup"


def test_developer_mode_off(app, device):
    device.developer_mode = False
    app.device._keep(device.record)
    t = start(app, "device/check")
    assert t.wait(10) and "Developer Mode is off" in t.error["text"]


def test_export_warns_what_the_file_allows(app):
    app.device._keep(PairingRecord(HostIdentity.new(), Peer(UDID, "X", "iPhone")))
    t = start(app, "pairing/export")
    until(lambda: t.question)
    assert "install and control apps" in t.question.text and app.host.saved == {}
    t.answer(t.question.id, {"button": "ok"})
    assert t.wait(5) and set(plistlib.loads(app.host.saved["Icestore pairing.plist"])) == {
        "public_key", "private_key", "identifier", "alt_irk"}


def test_vpn_setup(app, monkeypatch):
    kinds = ["no_vpn", "mobile_data"]
    monkeypatch.setattr(route, "check", lambda host: kinds.pop(0))
    server = Server(app.api, app.store)
    server.start()
    app.address = server.address
    t = start(app, "vpn")

    def press(button):
        until(lambda: t.question)
        q = t.question
        t.answer(q.id, {"button": button})
        until(lambda: t.ended or t.question and t.question.id != q.id)
    press("get")
    assert "apps.apple.com" in app.host.opened[0]
    press("add")
    url = parse_qs(urlsplit(app.host.opened[1]).query)["url"][0]
    assert server.key not in url and url.endswith(LOOPBACK_FILE)
    assert b"10.7.0.1" in urllib.request.urlopen(url).read()
    app.host.opens = False
    press("add")
    assert "Clash Mi did not open" in t.question.text
    press("save")
    assert b"loopback-address" in app.host.saved["Icestore loopback.yaml"]
    press("check")
    assert "VPN is off" in t.question.text
    press("check")
    assert t.wait(5) and t.state == "done" and app.state()["device"]["vpn"]
    server.stop()
