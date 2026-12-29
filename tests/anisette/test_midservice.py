import plistlib
import socket
import ssl
import threading

import pytest

from icestore.anisette import midservice
from icestore.anisette.engine import Machine
from icestore.anisette.midservice import AppleRefused, MidService
from tests.mock.midservice import MockApple


@pytest.fixture
def apple():
    return MockApple()


def test_start_and_finish(apple):
    s, m = MidService(apple), Machine.new()
    assert s.start(m) == b"SPIM"
    f = s.finish(m, b"CPIM")
    assert (f.ptm, f.tk, f.routing) == (b"PTM", b"TK", 17106176)
    assert [r[0] for r in apple.requests] == ["lookup", "midStartProvisioning", "midFinishProvisioning"]
    assert apple.requests[2][2] == {"cpim": "Q1BJTQ=="}


def test_headers_name_the_same_machine_every_time(apple):
    s, m = MidService(apple), Machine.new()
    s.finish(m, b"")
    for _, headers, _ in apple.requests:
        assert headers["X-Mme-Device-Id"] == m.device_id
        assert headers["X-Apple-I-SRL-NO"] == m.serial
        assert headers["X-Apple-I-MD-LU"] == m.local_user


@pytest.mark.parametrize("http, code", [(433, -29002), (200, -22406), (503, 0)])
def test_refusals_become_AppleRefused(apple, http, code):
    apple.fail["midFinishProvisioning"] = [(http, code)]
    with pytest.raises(AppleRefused) as e:
        MidService(apple).finish(Machine.new(), b"")
    assert (e.value.http, e.value.code) == (http, code) and e.value.server_time


def test_429_is_not_retried(apple):
    apple.fail["midStartProvisioning"] = [(429, 0)]
    with pytest.raises(AppleRefused) as e:
        MidService(apple).start(Machine.new())
    assert e.value.http == 429 and len(apple.named("midStartProvisioning")) == 1


@pytest.mark.parametrize("body", [b"", b"<html>", plistlib.dumps([1]), plistlib.dumps({"Response": 1}),
                                  plistlib.dumps({"Response": {"spim": 5}}), b"bplist00" + b"\xff" * 40,
                                  b'<?xml version="1.0" encoding="nope"?><plist/>'])
def test_junk_answers_become_AppleRefused(body):
    s = MidService(lambda *a: (200, {}, body))
    s.urls = {"midStartProvisioning": "https://x/"}
    with pytest.raises(AppleRefused):
        s.start(Machine.new())


def test_sync_sends_mid_srm_and_routing(apple):
    s, m = MidService(apple), Machine.new()
    assert s.sync(m, b"MID", b"SRM", 5) is None
    assert apple.named("midSyncMachine")[0][2] == {"srm": "U1JN", "X-Apple-I-MD-M": "TUlE", "X-Apple-I-MD-RINFO": 5}
    apple.sync_answer = {"X-Apple-I-MD-RINFO": "84215040"}
    assert s.sync(m, b"MID", b"SRM", None) == 84215040


def test_tls_checks_certificates_and_trusts_apple():
    context = midservice.tls_context()
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
    names = {dict(x[0] for x in c["subject"]).get("commonName") for c in context.get_ca_certs()}
    assert {"Apple Root CA", "Apple Root CA - G3"} <= names


def test_plain_http_is_refused():
    with pytest.raises(OSError, match="https"):
        midservice.https_send()("GET", "http://gsa.apple.com/", {}, None)


@pytest.mark.parametrize("reply", [b"garbage\r\n\r\n", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nff\r\nabc",
                                   b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\nabc", b""])
def test_broken_http_is_an_OSError(reply):
    listener = socket.create_server(("127.0.0.1", 0))

    def serve():
        sock, _ = listener.accept()
        with sock:
            sock.recv(4096)
            sock.sendall(reply)
    threading.Thread(target=serve, daemon=True).start()
    with listener, pytest.raises(OSError):
        midservice.https_send(5, plain=True)("GET", "http://127.0.0.1:%d/" % listener.getsockname()[1], {}, None)
