import socket
import struct
import threading
import time

import pytest

from icestore.core.websocket import MAX_MESSAGE, WebSocket, WebSocketError
from tests.mock.anisette_v3 import Server, frame


@pytest.fixture
def talk():
    servers, clients = [], []

    def start(script):
        s = Server(script)
        servers.append(s)
        w = WebSocket.connect("ws" + s.url[4:] + "/x?y=1", 5)
        clients.append(w)
        return w

    yield start
    [w.close() for w in clients]
    [s.close() for s in servers]


@pytest.mark.parametrize("n", [0, 1, 125, 126, 65535, 65536, 200000])
def test_messages_of_every_size_come_back(talk, n):
    def echo(c):
        code, data = c.read()
        c.sock.sendall(frame(code, data))
    w = talk(echo)
    w.send("é" * (n // 2) + "x" * (n % 2))
    assert w.receive() == "é" * (n // 2) + "x" * (n % 2)


def test_fragmented_and_ping_frames(talk):
    pongs = []

    def script(c):
        c.sock.sendall(frame(1, b"he", False) + frame(9, b"hi") + frame(0, b"ll", False) + frame(10, b"")
                       + frame(0, b"o") + frame(8, b"\x03\xe8"))
        pongs.append(c.read())
        done.set()
    done = threading.Event()
    w = talk(script)
    assert w.receive() == "hello"
    assert w.receive() is None
    assert done.wait(5) and pongs == [(10, b"hi")]


@pytest.mark.parametrize("data", [
    b"\x81\x7F" + struct.pack(">Q", MAX_MESSAGE + 1),   # too long
    b"\x81\x7F" + struct.pack(">Q", (1 << 64) - 1),
    frame(1, b"a" * MAX_MESSAGE, False) + frame(0, b"b"),  # too long in parts
    frame(0, b"x"),                                     # goes on with nothing
    frame(1, b"x", False) + frame(1, b"y"),             # starts twice
    frame(2, b"x"),                                     # not text
    frame(1, b"\xff"),
    b"\xC1\x01x",                                       # reserved bit
    b"\x81\x81abcdx",                                   # masked by the server
    b"\x89\x7E\x00\x80" + bytes(128),                   # long ping
    b"\x81\x05he",                                      # cut off
])
def test_oversized_and_broken_frames_are_refused(talk, data):
    w = talk(lambda c: c.sock.sendall(data))
    with pytest.raises(WebSocketError):
        w.receive()


@pytest.mark.parametrize("reply", [
    b"HTTP/1.1 404 Not Found\r\n\r\n",
    b"HTTP/1.1 101 OK\r\nSec-WebSocket-Accept: wrong\r\n\r\n",
    b"",
    b"x" * 40000,
])
def test_servers_without_websocket_are_refused(reply):
    listener = socket.create_server(("127.0.0.1", 0))

    def serve():
        sock, _ = listener.accept()
        with sock:
            sock.recv(4096)
            sock.sendall(reply)
            sock.shutdown(socket.SHUT_WR)
            sock.settimeout(5)
            try:
                sock.recv(4096)
            except OSError:
                pass
    threading.Thread(target=serve, daemon=True).start()
    with listener, pytest.raises(OSError):
        WebSocket.connect("ws://127.0.0.1:%d/" % listener.getsockname()[1], 5)


def test_other_addresses_are_refused():
    with pytest.raises(WebSocketError):
        WebSocket.connect("http://127.0.0.1/", 1)


def test_server_that_only_pings_is_given_up():
    def script(c):
        while True:
            c.sock.sendall(frame(9, b""))
            time.sleep(0.05)
    s = Server(script)
    w = WebSocket.connect("ws" + s.url[4:], 0.5)
    start = time.monotonic()
    with pytest.raises(OSError):
        w.receive()
    assert time.monotonic() - start < 3
    w.close()
    s.close()
