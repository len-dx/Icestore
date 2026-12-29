import base64
import hashlib
import time
import uuid

import pytest

from icestore.anisette.midservice import MidService, https_send
from icestore.anisette.provider import AnisetteError
from icestore.anisette.remote import RemoteProvider, check_address
from tests.mock.anisette_v3 import Server, frame
from tests.mock.midservice import MockApple


class Rig:
    def __init__(self):
        self.apple = MockApple()
        self.server = Server()
        self.saved = None

    def save(self, data):
        self.saved = data

    def provider(self, **more):
        return RemoteProvider(self.server.url, MidService(self.apple), lambda: self.saved, self.save, **more)


@pytest.fixture
def rig():
    r = Rig()
    yield r
    r.server.close()


def failure(call):
    with pytest.raises(AnisetteError) as e:
        call()
    return e.value


def test_full_provisioning_against_mock(rig):
    h = rig.provider().headers()
    identifier = base64.b64decode(rig.server.given["identifier"])
    assert h.device_id == str(uuid.UUID(bytes=identifier)).upper()
    assert h.local_user == hashlib.sha256(identifier).hexdigest().upper()
    assert (h.machine_id, h.otp, h.routing) == ("TUlE", "T1RQ", 17106176)
    given = {k: v for k, v in rig.server.given.items() if k != "identifier"}
    assert given == {"spim": "U1BJTQ==", "ptm": "UFRN", "tk": "VEs=", "adi_pb": "QURJ"}
    sent = rig.apple.named("midFinishProvisioning")[0]
    assert sent[2] == {"cpim": "Q1BJTQ=="}
    assert sent[1]["X-Mme-Device-Id"] == h.device_id
    assert sent[1]["X-MMe-Client-Info"] == h.client_info == rig.server.info["client_info"]
    assert rig.provider().headers().device_id == h.device_id and rig.server.sessions == 1


def test_resync_takes_a_new_machine(rig):
    p = rig.provider()
    assert p.resync(b"SIM").device_id != rig.provider().resync(b"SIM").device_id
    assert rig.server.sessions == 2


@pytest.mark.parametrize("url", ["https://ani.example.com/", "http://192.168.1.5:6969", "http://localhost:80",
                                 "http://10.0.0.2/x/", "http://mac.local", "http://[::1]:5"])
def test_good_addresses(url):
    assert check_address(url) == url.rstrip("/")


@pytest.mark.parametrize("url", ["http://ani.example.com", "http://8.8.8.8", "ftp://x", "", "example.com",
                                 "https://a:b@example.com", "file:///etc/passwd", "https://", "https://x/?a=1",
                                 "https://example.com:69x", "https://a b.com", "https://%s.com" % ("a" * 64),
                                 "https://a..b", "https://[::1", "https://x/\u00e9", "https://x:99999"])
def test_http_url_is_refused_except_private_addresses(url):
    with pytest.raises(ValueError):
        check_address(url)


def test_server_error_has_readable_reason(rig):
    rig.server.script = lambda c: c.text({"result": "StartProvisioningError", "message": "no luck today"})
    e = failure(rig.provider().headers)
    assert e.reason == "refused" and "no luck today" in str(e)
    assert not rig.saved
    rig.server.script = rig.server.provision
    rig.server.headers = {"result": "GetHeadersError", "message": "bad adi_pb"}
    assert "bad adi_pb" in str(failure(rig.provider().headers))


@pytest.mark.parametrize("headers", [{}, {"X-Apple-I-MD-M": "a\r\nCookie: x", "X-Apple-I-MD": "b", "X-Apple-I-MD-RINFO": "1"},
                                     {"X-Apple-I-MD-M": "a", "X-Apple-I-MD": "b", "X-Apple-I-MD-RINFO": "x"}, []])
def test_unusable_headers_are_refused(rig, headers):
    rig.server.headers = headers
    assert failure(rig.provider().headers).reason == "network"


def test_other_servers_are_recognized(rig):
    rig.server.info = {"hello": 1}
    assert "V3" in str(failure(rig.provider().headers))


def test_server_that_never_finishes(rig):
    def forever(c):
        while True:
            c.text({"result": "GiveIdentifier"})
            c.json()
    rig.server.script = forever
    assert failure(rig.provider().headers).reason == "network"


def test_server_that_hangs_up(rig):
    rig.server.script = lambda c: None
    assert failure(rig.provider().headers).reason == "network"


def test_wrong_clock_is_said(rig):
    assert failure(rig.provider(now=lambda: time.time() + 120).headers).reason == "clock"


def test_unreachable_server(rig):
    rig.server.close()
    assert failure(rig.provider().headers).reason == "network"


def test_redirects_are_not_followed(rig):
    http, _, _ = https_send(plain=True)("GET", rig.server.url + "/moved", {}, None)
    assert http == 302


def test_refused_start_with_a_wrong_clock_blames_the_clock(rig):
    rig.apple.fail["midStartProvisioning"] = [(433, -1)]
    assert failure(rig.provider(now=lambda: time.time() + 3600).headers).reason == "clock"


def test_deeply_nested_answer_is_refused(rig):
    rig.server.script = lambda c: c.sock.sendall(frame(1, b"[" * 200000))
    assert failure(rig.provider().headers).reason == "network"


def test_server_that_fails_after_apple_accepts_is_limited(rig):
    def script(c):
        c.text({"result": "GiveEndProvisioningData", "cpim": "Q1BJTQ=="})
        c.json()
        c.text({"result": "EndProvisioningError"})
    rig.server.script = script
    reasons = [failure(rig.provider().headers).reason for _ in range(7)]
    assert len(rig.apple.named("midFinishProvisioning")) == 5 and reasons[-1] == "throttled"


def test_only_the_unreachable_one_is_named(rig):
    def send(*a):
        raise OSError("no route")
    p = RemoteProvider(rig.server.url, MidService(send), lambda: None, rig.save)
    assert "Apple cannot" in str(failure(p.headers))
    rig.server.close()
    assert "Anisette server cannot" in str(failure(rig.provider().headers))
