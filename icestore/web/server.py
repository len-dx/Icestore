"""Serves the page and its API to this device only.

Other apps can reach this port too, so every request needs a random key in its path, the right
Host (against DNS rebinding) and, when it changes something, the right Origin."""

import errno
import hmac
import json
import secrets
import shutil
import socket
import sys
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from urllib.parse import parse_qsl, quote, unquote, urlsplit

from icestore.core import log
from icestore.core.store import StorageFull, Store
from icestore.core.tasks import UNKNOWN, UserError

from .api import Api, File, Missing, Request

MAX_JSON = 1 << 20
MAX_UPLOAD = 8 << 30
CHUNK = 256 << 10
UPLOADS = "uploads"
LOOPBACK_FILE = "/loopback.yaml"  # for the VPN app: holds nothing secret and needs no key
TYPES = {"html": "text/html; charset=utf-8", "css": "text/css; charset=utf-8",
         "js": "text/javascript; charset=utf-8", "svg": "image/svg+xml", "png": "image/png"}
HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Content-Security-Policy": "default-src 'self'; img-src 'self' data: blob:; media-src blob:; style-src 'self'; "
                               "script-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; "
                               "frame-ancestors 'none'",
}


def loopback_profile() -> bytes:
    return (resources.files(__package__) / LOOPBACK_FILE[1:]).read_bytes()


class Server:
    """`port` and `key` are those of the last run, so that a page left open goes on working."""

    def __init__(self, api: Api, store: Store, port: int = 0, key: str = ""):
        self.api = api
        self.store = store
        self.key = key if len(key) >= 20 else secrets.token_urlsafe(16)
        self.port = port
        self.page = {p.name: p.read_bytes() for p in (resources.files(__package__) / "page").iterdir()
                     if p.name.rpartition(".")[2] in TYPES}
        self._http: ThreadingHTTPServer | None = None
        self.closing = threading.Event()
        self._lock = threading.Lock()
        log.secret(self.key)

    @property
    def address(self) -> str:
        return "http://127.0.0.1:%d" % self.port

    @property
    def url(self) -> str:
        return "%s/%s/" % (self.address, self.key)

    def start(self) -> str:
        if (folder := self.store.path(UPLOADS)).is_dir():
            self.store.remove_tree(folder)  # what a killed run left
        try:
            self._listen()
        except (OSError, OverflowError):  # another app has the port and may have seen the key
            self.port, self.key = 0, secrets.token_urlsafe(16)
            log.secret(self.key)
            self._listen()
        threading.Thread(target=self._watch, name="server-watch", daemon=True).start()
        return self.url

    def stop(self) -> None:
        self.closing.set()
        with self._lock:
            self._http.shutdown()
            self._http.server_close()

    def _listen(self) -> None:
        self._http = _Http(("127.0.0.1", self.port), self)
        self.port = self._http.server_port
        threading.Thread(target=self._http.serve_forever, name="server", daemon=True).start()

    def answers(self) -> bool:
        try:
            with socket.create_connection(("127.0.0.1", self.port), 2) as s:
                s.sendall(b"GET /ping HTTP/1.0\r\n\r\n")
                return s.recv(16).startswith(b"HTTP/")
        except OSError:
            return False

    def _watch(self) -> None:
        """iOS takes the port away from an app it suspends. Listens again on the same one."""
        last, count = time.monotonic(), 0
        while not self.closing.wait(1):
            now, count = time.monotonic(), count + 1
            slept, last = now - last > 3, now
            if slept or count % 5 == 0:
                self.repair()

    def repair(self) -> None:
        with self._lock:
            if self.closing.is_set() or self.answers():
                return
            log.line("the page's port was lost; listening again")
            try:
                self._http.shutdown()
                self._http.server_close()
                self._listen()
            except OSError as e:
                log.line("listening again failed: %s" % e)


class _Http(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False
    # On Windows this would let another program share the port.
    allow_reuse_address = sys.platform != "win32"

    def __init__(self, address, owner: Server):
        self.owner = owner
        super().__init__(address, _Handler)

    def handle_error(self, request, address):
        e = sys.exception()
        if isinstance(e, OSError) and e.errno == errno.ENOTCONN:
            return  # iOS disconnected a page socket during suspension
        if not isinstance(e, (ConnectionError, TimeoutError)):  # the page was closed or reloaded
            log.line("server: %s" % traceback.format_exc())


class _Refused(Exception):
    def __init__(self, status: int):
        self.status = status


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "Icestore"
    sys_version = ""
    timeout = 60
    server: _Http

    def log_message(self, *args):
        pass

    def _handle(self):
        self._left = 0
        if self.server.owner.closing.is_set():  # a connection from before the end
            self.close_connection = True
            return
        try:
            self._answer()
        except _Refused as e:
            self._send(e.status, {"error": {"text": "Not allowed" if e.status == 403 else "Not found",
                                            "action": None}})

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _handle

    def _answer(self):
        owner = self.server.owner
        home = "127.0.0.1:%d" % owner.port
        try:
            self._left = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            self._left = -1
        if self._left < 0 or self.headers.get("Transfer-Encoding"):
            self.close_connection = True
            raise _Refused(400)
        if self.headers.get_all("Host") != [home]:
            raise _Refused(403)
        url = urlsplit(self.path)
        if url.path == LOOPBACK_FILE and self.command == "GET":
            return self._send_bytes(200, loopback_profile(), "application/yaml")
        _, key, *rest = url.path.split("/", 2) + [""]
        if not hmac.compare_digest(key.encode(), owner.key.encode()):
            raise _Refused(404)
        if self.command != "GET" and self.headers.get("Origin") != "http://" + home:
            raise _Refused(403)
        path = unquote(rest[0])
        if path.startswith("api/"):
            return self._api(path[4:], dict(parse_qsl(url.query, keep_blank_values=True)))
        name = path or "index.html"
        if self.command != "GET" or name not in owner.page:
            raise _Refused(404)
        self._send_bytes(200, owner.page[name], TYPES[name.rpartition(".")[2]])

    def _api(self, path: str, query: dict):
        owner = self.server.owner
        found = owner.api.find(self.command, path)
        if not found:
            raise _Refused(404)
        route, params = found
        request = Request(params, query)
        try:
            if route.memory_limit:
                if self._left > route.memory_limit:
                    raise _Refused(413)
                request.data = self.rfile.read(self._left)
                if len(request.data) != self._left:
                    raise ConnectionResetError
                self._left = 0
            elif route.upload:
                request.body_file = owner.store.path(UPLOADS, secrets.token_hex(8))
                self._receive(request.body_file)
            elif self._left:
                request.json = self._json()
            answer, status = route.call(request), 200
        except Missing:
            raise _Refused(404) from None
        except UserError as e:
            answer, status = {"error": {"text": e.text, "action": e.action}}, 400
        except StorageFull as e:
            answer, status = {"error": {"text": str(e), "action": None}}, 400
        except (_Refused, ConnectionError, TimeoutError):
            raise
        except Exception:
            log.line("%s %s: %s" % (self.command, path, traceback.format_exc()))
            answer, status = {"error": {"text": UNKNOWN, "action": "log"}}, 500
        finally:
            if request.body_file:
                request.body_file.unlink(missing_ok=True)
        if isinstance(answer, File):
            self._send_file(answer)
        else:
            self._send(status, answer)

    def _json(self) -> dict:
        if self._left > MAX_JSON:
            raise _Refused(413)
        data = self.rfile.read(self._left)
        self._left = 0
        try:
            value = json.loads(data)
        except (ValueError, RecursionError):
            value = None
        if not isinstance(value, dict):
            raise _Refused(400)
        return value

    def _receive(self, path):
        if self._left > MAX_UPLOAD:
            raise _Refused(413)
        if self._left + (64 << 20) > self.server.owner.store.free_bytes():
            raise StorageFull
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "wb") as f:
            while self._left:
                data = self.rfile.read(min(CHUNK, self._left))
                if not data:
                    raise ConnectionResetError
                f.write(data)
                self._left -= len(data)

    def _send(self, status: int, value):
        self._send_bytes(status, json.dumps(value, ensure_ascii=False).encode(), "application/json; charset=utf-8")

    def _send_bytes(self, status: int, data: bytes, kind: str):
        self._head(status, len(data), kind)
        self.wfile.write(data)

    def _send_file(self, file: File):
        with open(file.path, "rb") as f:
            size = f.seek(0, 2)
            f.seek(0)
            self._head(200, size, file.type, file.name)
            shutil.copyfileobj(f, self.wfile, CHUNK)

    def _head(self, status: int, size: int, kind: str, name: str | None = None):
        if 0 < self._left <= CHUNK:  # closing with unread data would destroy the answer on its way
            self.rfile.read(self._left)
            self._left = 0
        if self._left:  # a body nobody read would be taken for the next request
            self.close_connection = True
        self.send_response(status)
        for k, v in HEADERS.items():
            self.send_header(k, v)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(size))
        if name:
            self.send_header("Content-Disposition", "attachment; filename*=UTF-8''" + quote(name, ""))
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
