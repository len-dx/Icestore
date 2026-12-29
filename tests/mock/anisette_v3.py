"""A small Anisette V3 server on this computer."""

import base64
import hashlib
import json
import socket
import struct
import threading


def frame(code, data, final=True):
    n = len(data)
    size = bytes([n]) if n < 126 else b"\x7E" + struct.pack(">H", n) if n < 65536 else b"\x7F" + struct.pack(">Q", n)
    return bytes([(0x80 if final else 0) | code]) + size + data


class Connection:
    def __init__(self, sock):
        self.sock = sock
        self.file = sock.makefile("rb")

    def text(self, value):
        self.sock.sendall(frame(1, json.dumps(value).encode()))

    def read(self):
        first, second = self.file.read(2)
        assert second & 0x80, "a client must mask its frames"
        n = second & 0x7F
        if n == 126:
            n, = struct.unpack(">H", self.file.read(2))
        elif n == 127:
            n, = struct.unpack(">Q", self.file.read(8))
        mask = self.file.read(4)
        return first & 15, bytes(b ^ mask[i % 4] for i, b in enumerate(self.file.read(n)))

    def json(self):
        code, data = self.read()
        assert code == 1
        return json.loads(data)


class Server:
    """`script(connection)` runs for each WebSocket."""

    def __init__(self, script=None):
        self.script = script or self.provision
        self.given = {}
        self.headers = {"result": "Headers", "X-Apple-I-MD-M": "TUlE", "X-Apple-I-MD": "T1RQ",
                        "X-Apple-I-MD-RINFO": "17106176"}
        self.info = {"client_info": "<iMac11,3> <Mac OS X;10.15.6;19G2021>", "user_agent": "akd/1.0"}
        self.sessions = 0
        self.socket = socket.create_server(("127.0.0.1", 0))
        self.url = "http://127.0.0.1:%d" % self.socket.getsockname()[1]
        threading.Thread(target=self.serve, daemon=True).start()

    def close(self):
        self.socket.close()

    def serve(self):
        while True:
            try:
                sock, _ = self.socket.accept()
            except OSError:
                return
            threading.Thread(target=self.handle, args=(sock,), daemon=True).start()

    def handle(self, sock):
        with sock:
            c = Connection(sock)
            line = c.file.readline().decode().split()
            fields = {}
            while (h := c.file.readline().strip()):
                name, _, value = h.decode().partition(":")
                fields[name.lower()] = value.strip()
            body = c.file.read(int(fields.get("content-length", 0)))
            if "sec-websocket-key" in fields:
                self.sessions += 1
                key = fields["sec-websocket-key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
                accept = base64.b64encode(hashlib.sha1(key.encode()).digest()).decode()
                sock.sendall(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                              "Sec-WebSocket-Accept: %s\r\n\r\n" % accept).encode())
                try:
                    self.script(c)
                except (OSError, ValueError, AssertionError):
                    pass
                return
            if line[1] == "/v3/get_headers":
                self.given.update(json.loads(body))
                answer = self.headers
            else:
                answer = self.info
            data = json.dumps(answer).encode()
            if line[1] == "/moved":
                sock.sendall(b"HTTP/1.1 302 Found\r\nLocation: /v3/get_headers\r\nContent-Length: 0\r\n\r\n")
                return
            sock.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: %d\r\n\r\n" % len(data) + data)

    def provision(self, c):
        for ask, more in (("GiveIdentifier", {}), ("GiveStartProvisioningData", {}),
                          ("GiveEndProvisioningData", {"cpim": "Q1BJTQ=="})):
            c.text({"result": ask, **more})
            self.given.update(c.json())
        c.text({"result": "ProvisioningSuccess", "adi_pb": "QURJ"})
