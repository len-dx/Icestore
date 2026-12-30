import threading
import time

import pytest

from icestore import __main__ as command
from icestore import app as app_module
from icestore.anisette import coreadi
from icestore.anisette.provider import AnisetteError
from icestore.app import App
from icestore.core import log
from icestore.core.net import NetError
from icestore.core.store import Store
from icestore.core.tasks import UserError
from icestore.host.base import MainThread
from icestore.web.api import Request


class FakeHost:
    name, version, own_identifier = "test", "1", ""

    def notify(self, title, text):
        return False

    def remind(self, moments):
        self.reminders = moments

    def __init__(self, folder):
        self.kept = False
        self.data_dir, self.main, self.shown = folder, MainThread(), []

    def show_page(self, url):
        self.shown.append(url)
        return True

    def copy(self, text):
        return True

    def adi_runner(self, store):
        return None

    def ios_version(self):
        return (27, 0)

    def keep_running(self, on):
        self.kept = on

    def interfaces(self):
        return ""


class FakeClient:
    def __init__(self):
        self.asked = []

    def range(self, url, first, last):
        self.asked.append(url)
        raise NetError("offline", "no connection")


@pytest.fixture
def host(tmp_path):
    yield FakeHost(tmp_path)
    log._file = None


@pytest.fixture
def app(host):
    return App(host, Store(host.data_dir), FakeClient())


def until(test):
    end = time.monotonic() + 8
    while not test():
        assert time.monotonic() < end, "waited too long"
        time.sleep(0.01)


def run(app, path, button="ok"):
    route, _ = app.api.find("POST", path)
    task = app.tasks.get(route.call(None)["id"])
    until(lambda: task.ended or task.state == "asking")
    if not task.ended:
        assert app.client.asked == []
        assert task.answer(task.question.id, {"button": button})
    assert task.wait(5)
    return task


def test_first_run_downloads_coreadi_after_consent(app, monkeypatch):
    assert run(app, "anisette/setup", "no").state == "cancelled" and app.client.asked == []
    t = run(app, "anisette/setup")
    assert t.state == "failed" and "no connection" in t.error["text"] and app.client.asked == [coreadi.URL]
    assert not app.state()["setup"][0]["done"]
    app.client.asked.clear()
    monkeypatch.setattr(coreadi, "ensure", lambda folder, fetch: folder)
    assert run(app, "anisette/setup").state == "done" and app.state()["setup"][0]["done"]


class Codes:
    def __init__(self, *otps):
        self.otps = list(otps)

    def headers(self):
        otp = self.otps.pop(0) if len(self.otps) > 1 else self.otps[0]
        if isinstance(otp, Exception):
            raise otp
        return type("H", (), {"otp": otp})


def test_anisette_test(app, monkeypatch):
    monkeypatch.setattr(coreadi, "ensure", lambda folder, fetch: folder)
    now = [1000.0]
    monkeypatch.setattr(app_module.time, "time", lambda: now[0])
    app.anisette = Codes("a")
    assert "Anisette works" in run(app, "anisette/test").result["text"] and app.state()["anisette"]["registered"]
    now[0] += 50
    assert "normal" in run(app, "anisette/test").result["text"]
    now[0] += 50
    assert "did not change" in run(app, "anisette/test").error["text"]
    app.anisette = Codes("b")
    assert "new one" in run(app, "anisette/test").result["text"]
    app.anisette = Codes(AnisetteError("clock", "The clock is wrong."))
    assert run(app, "anisette/test").error["text"] == "The clock is wrong."


def test_memory_settings_default_persist_and_validate(app, host):
    assert app.state()["memory_enhancements"] == {
        "increased_memory": False, "extended_virtual_addressing": False}
    for name in ("increased_memory", "extended_virtual_addressing"):
        route, params = app.api.find("POST", "settings/memory/" + name)
        route.call(Request(params=params, json={"enabled": True}))
    assert app.state()["memory_enhancements"] == {
        "increased_memory": True, "extended_virtual_addressing": True}
    route, params = app.api.find("POST", "settings/memory/increased_memory")
    route.call(Request(params=params, json={"enabled": False}))
    saved = App(host, Store(host.data_dir), FakeClient())
    assert saved.state()["memory_enhancements"] == {
        "increased_memory": False, "extended_virtual_addressing": True}
    bad, params = app.api.find("POST", "settings/memory/unknown")
    with pytest.raises(UserError, match="memory enhancement"):
        bad.call(Request(params=params, json={"enabled": True}))
    route, params = app.api.find("POST", "settings/memory/increased_memory")
    with pytest.raises(UserError, match="memory enhancement"):
        route.call(Request(params=params, json={"enabled": "true"}))


@pytest.fixture
def start(host, monkeypatch):
    monkeypatch.setattr(command, "detect", lambda: host)
    monkeypatch.setattr(command.App, "__init__", _with_fake_client(command.App.__init__))
    threads = []

    def go(*argv):
        t = threading.Thread(target=command.main, args=(list(argv),), daemon=True)
        t.start()
        threads.append(t)
        return t
    yield go
    command.main(["stop"])
    for t in threads:
        t.join(5)


def _with_fake_client(real):
    def init(self, host, store, page=True):
        real(self, host, store, FakeClient())
    return init


def test_second_start_opens_running_page(host, start, capsys):
    first = start()
    until(lambda: host.shown)
    assert command.main([]) == 0
    assert len(host.shown) == 2 and host.shown[0] == host.shown[1] and first.is_alive()
    command.main(["status"])
    assert "is running" in capsys.readouterr().out
    command.main(["stop"])
    first.join(5)
    assert not first.is_alive()
    command.main(["status"])
    assert "not running" in capsys.readouterr().out
    start()
    until(lambda: len(host.shown) == 3)
    assert host.shown[2] == host.shown[0]  # a page left open goes on working


@pytest.mark.parametrize("saved", [b"{", b"[]", b'{"port": 1, "key": "k"}', b'{"port": 99999, "key": "kkkkkkkkkkkkkkkkkkkkkk"}',
                                   b'{"port": "x", "key": 5}'])
def test_stale_running_file_is_ignored(host, start, saved):
    (host.data_dir / "running.json").write_bytes(saved)
    start()
    until(lambda: host.shown)
    until(lambda: command.Running(Store(host.data_dir)).version())


def test_port_taken_by_another_app_gets_a_new_key(host, start):
    import http.server
    other = http.server.HTTPServer(("127.0.0.1", 0), http.server.BaseHTTPRequestHandler)
    threading.Thread(target=other.serve_forever, daemon=True).start()
    key = "k" * 22
    (host.data_dir / "running.json").write_text('{"port": %d, "key": "%s"}' % (other.server_port, key))
    start()
    until(lambda: host.shown)
    other.shutdown()
    other.server_close()
    assert key not in host.shown[0] and str(other.server_port) not in host.shown[0]


def test_unknown_command_shows_usage(capsys):
    assert command.main(["nope"]) == 2 and "icestore status" in capsys.readouterr().out
