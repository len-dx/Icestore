import os
import shutil
import socket
import subprocess
import threading
import time

import pytest

from icestore.device import tlspsk
from icestore.device.tlspsk import ALERT, DATA, TlsError, connect, plain_record
from tests.mock import tls

PSK = os.urandom(32)


@pytest.fixture
def pair():
    a, b = socket.socketpair()
    for s in (a, b):
        s.settimeout(10)
    yield a, b
    a.close()
    b.close()


def talk(pair, server):
    """Client and server side of a finished handshake, or the client's error."""
    a, b = pair
    result = []

    def run():
        try:
            result.append(server(b))
        except Exception as e:
            result.append(e)
            b.close()
    t = threading.Thread(target=run)
    t.start()
    try:
        return connect(a, PSK), result, t
    except TlsError:
        a.shutdown(socket.SHUT_RDWR)  # the server need not wait any longer
        raise
    finally:
        t.join(10)


@pytest.mark.parametrize("suite", tlspsk.SUITES)
def test_both_suites(pair, suite):
    (r, w), [(sr, sw)], _ = talk(pair, lambda s: tls.accept(s, PSK, suite))
    w.write(b"hello")
    assert sr.read() == b"hello"
    for n in (1, 11, 12, 27, 28, 16384):
        sw.write(b"x" * n)
        assert r.read() == b"x" * n


def test_large_write_is_split(pair):
    (r, w), [(sr, _)], _ = talk(pair, lambda s: tls.accept(s, PSK))
    data = os.urandom(100_000)
    t = threading.Thread(target=w.write, args=(data,))
    t.start()
    got = []
    while sum(map(len, got)) < len(data):
        got.append(sr.read())
    t.join()
    assert b"".join(got) == data and max(map(len, got)) == 16384


@pytest.mark.parametrize("at", [5, 25, -1])
def test_changed_record_refused(pair, at):
    (r, w), [(_, sw)], _ = talk(pair, lambda s: tls.accept(s, PSK))
    record = bytearray(sw.keys.seal(DATA, b"data" * 10))
    record[at] ^= 1
    pair[1].sendall(record)
    with pytest.raises(TlsError, match="changed"):
        r.read()


def test_repeated_record_refused(pair):
    (r, w), [(_, sw)], _ = talk(pair, lambda s: tls.accept(s, PSK))
    record = sw.keys.seal(DATA, b"data")
    pair[1].sendall(record + record)
    assert r.read() == b"data"
    with pytest.raises(TlsError, match="changed"):
        r.read()


def test_wrong_psk_is_clear_error(pair):
    with pytest.raises(TlsError, match="closed|no answer"):
        talk(pair, lambda s: tls.accept(s, b"other" * 6))


def test_server_must_prove_the_key(pair):
    with pytest.raises(TlsError, match="another key"):
        talk(pair, lambda s: tls.accept(s, PSK, finished=tlspsk.message(20, bytes(12))))


def test_alert_text(pair):
    with pytest.raises(TlsError, match="unknown key"):
        talk(pair, lambda s: tls.accept(s, PSK, before_done=plain_record(ALERT, b"\2\x73")))


def test_unoffered_suite_refused(pair, monkeypatch):
    def server(s):
        s.recv(1000)
        hello = tlspsk.message(2, tlspsk.VERSION + bytes(32) + b"\0\0\x2f\0")
        s.sendall(plain_record(22, hello + tlspsk.message(14, b"")))
    with pytest.raises(TlsError, match="unknown cipher"):
        talk(pair, server)


@pytest.mark.parametrize("data", [b"\x16\3\3\xff\xff", plain_record(23, b"x"), plain_record(22, b"\2\0\0\1x"),
                                  plain_record(22, b"\x0e\0\0\0"), b""])
def test_nonsense(pair, data):
    def server(s):
        s.recv(1000)
        s.sendall(data)
        s.close()
    with pytest.raises(TlsError):
        talk(pair, server)


@pytest.mark.skipif(not shutil.which("openssl"), reason="no openssl")
@pytest.mark.parametrize("cipher", ["PSK-AES256-CBC-SHA384", "PSK-AES128-CBC-SHA"])
def test_against_openssl(cipher):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = subprocess.Popen(["openssl", "s_server", "-accept", str(port), "-psk", PSK.hex(), "-nocert", "-tls1_2",
                               "-cipher", cipher + ":@SECLEVEL=0", "-rev", "-quiet"], stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        for _ in range(100):
            try:
                sock = socket.create_connection(("127.0.0.1", port), 5)
                break
            except OSError:
                if server.poll() is not None:
                    pytest.skip("this openssl has no such cipher")
                time.sleep(0.05)
        with sock:
            r, w = connect(sock, PSK)
            for word in (b"icestore", b"a" * 5000):
                w.write(word + b"\n")
                got = b""
                while len(got) < len(word) + 1:
                    got += r.read()
                assert got == word[::-1] + b"\n"
    finally:
        server.kill()
        server.communicate()
