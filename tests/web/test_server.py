import errno
import http.client
import json
import socket
import struct
import sys
import time
import tracemalloc

import pytest

from icestore.core import log
from icestore.core.store import Store
from icestore.core.tasks import Field, Question, Tasks, UserError
from icestore.web.api import Api, File
from icestore.web.server import Server


class Rig:
    def __init__(self, tmp_path):
        self.store = Store(tmp_path / "data")
        self.tasks = Tasks(self.store)
        self.api = Api(self.tasks)
        self.server = Server(self.api, self.store)
        self.server.start()
        self.home = "127.0.0.1:%d" % self.server.port

    def ask(self, method, path, value=None, headers=None, key=None, body=None):
        c = http.client.HTTPConnection("127.0.0.1", self.server.port, timeout=10)
        fields = {"Host": self.home, "Origin": "http://" + self.home, **(headers or {})}
        c.request(method, "/%s/%s" % (key or self.server.key, path),
                  json.dumps(value).encode() if value is not None else body,
                  {k: v for k, v in fields.items() if v is not None})
        r = c.getresponse()
        data = r.read()
        c.close()
        return r, data

    def json(self, *a, **k):
        r, data = self.ask(*a, **k)
        return r.status, json.loads(data)


@pytest.fixture
def rig(tmp_path):
    r = Rig(tmp_path)
    yield r
    r.server.stop()


def test_page_is_served_with_strict_headers(rig):
    r, data = rig.ask("GET", "")
    assert r.status == 200 and b"<html" in data
    assert r.headers["Cache-Control"] == "no-store" and "script-src 'self'" in r.headers["Content-Security-Policy"]
    assert "unsafe" not in r.headers["Content-Security-Policy"]
    assert "Python" not in r.headers["Server"]


def test_wrong_key_404(rig):
    for key in ("x", rig.server.key[:-1], rig.server.key + "x", "%00", "%C3%A9"):
        r, data = rig.ask("GET", "api/state", key=key)
        assert r.status == 404 and rig.server.key.encode() not in data


def test_other_host_header_403(rig):
    for host in ("evil.example", "localhost:%d" % rig.server.port, "127.0.0.1", ""):
        assert rig.ask("GET", "api/state", headers={"Host": host})[0].status == 403


def test_cross_origin_post_403(rig):
    called = []
    rig.api.route("POST", "do")(called.append)
    for origin in ("https://evil.example", "null", None, "http://127.0.0.1:1"):
        assert rig.ask("POST", "api/do", {}, {"Origin": origin})[0].status == 403
    assert called == [] and rig.ask("POST", "api/do", {})[0].status == 200 and len(called) == 1


def test_binds_loopback_only(rig):
    assert rig.server._http.server_address[0] == "127.0.0.1"


@pytest.mark.parametrize("path", ["../server.py", "..%2fserver.py", "%2e%2e/server.py", "/etc/passwd", "page/index.html",
                                  "..\\server.py", "api/../index.html", "nope.js", "api/nope", "api/"])
def test_path_traversal_404(rig, path):
    assert rig.ask("GET", path)[0].status == 404


def test_dropped_connection_does_not_print_traceback(rig, capfd):
    big = rig.store.path("big")
    big.write_bytes(bytes(5_000_000))
    rig.api.route("GET", "big")(lambda r: File(big, "big"))
    for sent in (b"GET /%s/api/big HTTP/1.1\r\nHost: %s\r\n\r\n", b"GET /", b"", b"\xff\xfe\r\n\r\n"):
        s = socket.create_connection(("127.0.0.1", rig.server.port))
        if b"%s" in sent:
            sent %= (rig.server.key.encode(), rig.home.encode())
        s.sendall(sent)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,  # close with a reset
                     struct.pack("hh" if sys.platform == "win32" else "ii", 1, 0))
        s.close()
    time.sleep(0.3)
    assert rig.ask("GET", "api/state")[0].status == 200
    assert capfd.readouterr().err == ""


def test_upload_streams_to_disk(rig):
    kept = []

    @rig.api.route("POST", "ipas", upload=True)
    def take(r):
        r.body_file.rename(rig.store.path("kept"))
        kept.append(r.query)
        return {"ok": True}

    class Body:
        left = 10 << 20

        def read(self, n):
            n = min(n, self.left)
            self.left -= n
            return b"x" * n
    tracemalloc.start()
    r, data = rig.ask("POST", "api/ipas?name=a%20b", body=Body(), headers={"Content-Length": str(10 << 20)})
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert r.status == 200 and kept == [{"name": "a b"}] and peak < 4 << 20
    assert rig.store.path("kept").stat().st_size == 10 << 20
    assert list(rig.store.path("uploads").iterdir()) == []


def test_upload_that_breaks_off_leaves_nothing(rig):
    called = []
    rig.api.route("POST", "ipas", upload=True)(called.append)
    s = socket.create_connection(("127.0.0.1", rig.server.port))
    s.sendall(("POST /%s/api/ipas HTTP/1.1\r\nHost: %s\r\nOrigin: http://%s\r\nContent-Length: 999\r\n\r\nabc"
               % (rig.server.key, rig.home, rig.home)).encode())
    s.shutdown(socket.SHUT_WR)
    s.recv(10)
    s.close()
    time.sleep(0.2)
    assert called == [] and list(rig.store.path("uploads").iterdir()) == []


def test_bad_bodies(rig):
    rig.api.route("POST", "do")(lambda r: r.json)
    assert rig.ask("POST", "api/do", body=b"{")[0].status == 400
    assert rig.ask("POST", "api/do", body=b"[]")[0].status == 400
    assert rig.ask("POST", "api/do", body=b"[" * 100000)[0].status == 400
    assert rig.ask("POST", "api/do", body=b"", headers={"Content-Length": str(2 << 20)})[0].status == 413
    assert rig.ask("POST", "api/do", body=b"", headers={"Content-Length": "-5"})[0].status == 400
    assert rig.json("POST", "api/do", {"a": "\u00e9"}) == (200, {"a": "\u00e9"})


def test_errors_are_told_plainly(rig):
    @rig.api.route("GET", "user")
    def user(r):
        raise UserError("Turn on Wi-Fi", "retry")

    @rig.api.route("GET", "bug/{x}")
    def bug(r):
        raise RuntimeError("detail " + r.params["x"])
    assert rig.json("GET", "api/user") == (400, {"error": {"text": "Turn on Wi-Fi", "action": "retry"}})
    status, answer = rig.json("GET", "api/bug/42")
    assert status == 500 and "42" not in json.dumps(answer) and any("detail 42" in x for x in log.tail())


def test_question_through_the_api(rig):
    task = rig.tasks.start("x", {}, lambda t: t.ask(Question("Code", fields=[Field("code", "Code", "code")]))["code"])
    end = time.monotonic() + 5
    while task.state != "asking" and time.monotonic() < end:
        time.sleep(0.01)
    q = rig.json("GET", "api/state")[1]["tasks"][0]["question"]
    path = "api/tasks/%s/answer" % task.id
    assert rig.json("POST", path, {"question": "no", "values": {}})[0] == 400
    assert rig.json("POST", path, {"question": q["id"], "values": {"code": "123456"}})[0] == 200
    assert task.wait(5) and task.result == "123456"
    assert rig.ask("POST", "api/tasks/nope/cancel", {})[0].status == 404


def test_state_has_no_secret(rig):
    log.secret("top-secret-value")

    def work(t):
        t.keep["token"] = "top-secret-value"
        t.step("a", "Working")
        raise RuntimeError("top-secret-value")
    rig.tasks.start("x", {"hidden": "top-secret-value"}, work).wait(5)
    rig.store.write_json("tasks/old.json", {"id": "old", "kind": "k", "args": {"p": "top-secret-value"}, "stage": "s",
                                            "keep": {}})
    rig.api.tasks._old = rig.tasks._left_over()
    for path in ("api/state", "api/log"):
        r, data = rig.ask("GET", path)
        assert r.status == 200 and b"top-secret-value" not in data
    assert rig.server.key.encode() not in rig.ask("GET", "api/state")[1]


def test_file_name_is_encoded(rig):
    rig.store.write("f", b"data")
    rig.api.route("GET", "f")(lambda r: File(rig.store.path("f"), 'a"\r\nX: 1 \u00e9.p12'))
    r, data = rig.ask("GET", "api/f")
    assert data == b"data" and r.headers["X"] is None
    assert r.headers["Content-Disposition"] == "attachment; filename*=UTF-8''a%22%0D%0AX%3A%201%20%C3%A9.p12"


def test_disconnected_socket_after_resume_is_quiet(rig, monkeypatch):
    lines = []
    monkeypatch.setattr(log, "line", lines.append)
    for code in (errno.ENOTCONN, errno.EIO):
        try:
            raise OSError(code, "socket")
        except OSError:
            rig.server._http.handle_error(None, None)
    assert len(lines) == 1 and "OSError" in lines[0]


def test_lost_port_is_opened_again(rig):
    url = rig.server.url
    rig.server._http.shutdown()
    rig.server._http.server_close()
    assert not rig.server.answers()
    rig.server.repair()
    assert rig.server.url == url and rig.ask("GET", "api/state")[0].status == 200
    before = rig.server._http
    rig.server.repair()
    assert rig.server._http is before
