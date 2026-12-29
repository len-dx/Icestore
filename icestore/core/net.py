"""HTTPS requests and downloads that go on where they were cut off."""

import hashlib
import http.client
import ipaddress
import json
import os
import ssl
import time
from dataclasses import dataclass
from email.message import Message
from importlib import resources
from pathlib import Path
from typing import Callable, Literal
from urllib.parse import quote, urljoin, urlsplit

from .store import StorageFull, is_full

CERTS = ("AppleRootCA.cer", "AppleRootCA-G3.cer")
MAX_REDIRECTS = 5
CHUNK = 256 << 10
# What another host may see after a redirect. Everything else could identify the user.
HARMLESS = {"accept", "accept-encoding", "user-agent", "range", "if-range", "content-type"}

Kind = Literal["offline", "timeout", "tls", "refused", "http", "cancelled", "mismatch"]


class NetError(OSError):
    def __init__(self, kind: Kind, text: str, status: int = 0):
        super().__init__(text)
        self.kind = kind
        self.status = status


@dataclass(repr=False)
class Response:
    status: int
    headers: Message
    body: bytes


def tls_context() -> ssl.SSLContext:
    """The system's certificate authorities and Apple's own, which gsa.apple.com uses."""
    context = ssl.create_default_context()
    folder = resources.files(__package__) / "certs"  # also works inside a .pyz
    for name in CERTS:
        context.load_verify_locations(cadata=(folder / name).read_bytes())
    return context


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class Client:
    """`plain` also allows http to other hosts than this device."""

    def __init__(self, user_agent: str, context: ssl.SSLContext | None = None, plain: bool = False):
        self.user_agent = user_agent
        self.plain = plain
        self._context = context or tls_context()

    def request(self, method: str, url: str, headers: dict | None = None, body: bytes | None = None,
                timeout: float = 30, limit: int = 32 << 20, redirects: int = MAX_REDIRECTS) -> Response:
        """Any HTTP status is an answer; NetError means there was none."""
        end = time.monotonic() + max(4 * timeout, 60)
        with _errors(), self._open(method, url, headers, body, timeout, redirects) as reply:
            parts, size = [], 0
            while part := reply.read1(CHUNK):
                parts.append(part)
                size += len(part)
                if size > limit:
                    raise NetError("refused", "the answer is too long")
                if time.monotonic() > end:
                    raise NetError("timeout", "the server took too long")
            _check_complete(reply)
            return Response(reply.status, reply.headers, b"".join(parts))

    def range(self, url: str, first: int, last: int) -> bytes:
        """These bytes of a file, both ends included."""
        size = last - first + 1
        r = self.request("GET", url, {"Range": "bytes=%d-%d" % (first, last)}, limit=size)
        if r.status != 206 or len(r.body) != size:
            raise NetError("http", "the server did not send the wanted part (HTTP %d)" % r.status, r.status)
        return r.body

    def download(self, url: str, dest: Path, progress: Callable[[int, int | None], None],
                 cancelled: Callable[[], bool], sha256: str | None = None, size: int | None = None) -> None:
        """Writes `dest` once it is complete. Until then it is DEST.part, which a later call goes on with."""
        dest = Path(dest)
        part, note = dest.with_name(dest.name + ".part"), dest.with_name(dest.name + ".part.json")
        try:
            with _errors():
                self._fill(url, part, note, progress, cancelled, size)
            if size is not None and part.stat().st_size != size or \
                    sha256 is not None and _sha256(part) != sha256.lower():
                part.unlink()
                note.unlink(missing_ok=True)
                raise NetError("mismatch", "the downloaded file is not the expected one")
            os.replace(part, dest)
            note.unlink(missing_ok=True)
        except NetError:
            raise
        except OSError as e:
            if is_full(e):
                raise StorageFull from e
            raise

    def _fill(self, url, part: Path, note: Path, progress, cancelled, size) -> None:
        have, tag = _resume_point(url, part, note)
        headers = {"Range": "bytes=%d-" % have, "If-Range": tag} if have else {}
        with self._open("GET", url, headers, None, 30, MAX_REDIRECTS) as reply:
            if reply.status == 206 and have and \
                    (reply.headers.get("Content-Range") or "").startswith("bytes %d-" % have):
                mode = "ab"
            elif reply.status == 200:
                have, mode = 0, "wb"
            else:
                if have and reply.status in (206, 416):
                    note.unlink()  # the next attempt starts again
                raise NetError("http", "the server answered HTTP %d" % reply.status, reply.status)
            total = have + reply.length if reply.length is not None else None
            if size is not None and total is not None and total != size:
                raise NetError("mismatch", "the file on the server has another size than expected")
            part.parent.mkdir(parents=True, exist_ok=True)
            note.unlink(missing_ok=True)
            with open(part, mode) as f:
                if tag := _tag(reply.headers):
                    note.write_text(json.dumps({"url": url, "tag": tag}), encoding="utf-8")
                progress(have, total)
                while True:
                    if cancelled():
                        raise NetError("cancelled", "the download was stopped")
                    data = reply.read1(CHUNK)
                    if not data:
                        break
                    f.write(data)
                    have += len(data)
                    if size is not None and have > size:
                        raise NetError("mismatch", "the file on the server is longer than expected")
                    progress(have, total)
                f.flush()
                os.fsync(f.fileno())
            _check_complete(reply)

    def _open(self, method, url, headers, body, timeout, redirects) -> "_Reply":
        fields = {k.lower(): v for k, v in (headers or {}).items()}
        fields.setdefault("user-agent", self.user_agent)
        fields.setdefault("accept", "*/*")
        fields["accept-encoding"] = "identity"
        for _ in range(redirects + 1):
            u, target = self._address(url)
            if u.scheme == "https":
                connection = http.client.HTTPSConnection(u.hostname, u.port, timeout=timeout, context=self._context)
            else:
                connection = http.client.HTTPConnection(u.hostname, u.port, timeout=timeout)
            try:
                connection.request(method, target, body, fields)
                reply = connection.getresponse()
            except BaseException:
                connection.close()
                raise
            place = reply.headers.get("Location")
            if reply.status not in (301, 302, 303, 307, 308) or not place or not redirects:
                return _Reply(connection, reply)
            connection.close()
            after = urljoin(url, place)
            v, _ = self._address(after)
            if u.scheme == "https" and v.scheme != "https":
                raise NetError("refused", "the server leads to an address without https")
            if (u.scheme, u.hostname, u.port) != (v.scheme, v.hostname, v.port):
                fields = {k: x for k, x in fields.items() if k in HARMLESS}
                if body is not None and reply.status in (307, 308):
                    raise NetError("refused", "the server wants the data sent somewhere else")
            if reply.status == 303 or reply.status in (301, 302) and method == "POST":
                method, body = "GET", None
                fields.pop("content-type", None)
            url = after
        raise NetError("refused", "the server leads from address to address")

    def _address(self, url: str):
        try:
            u = urlsplit(url)
            host = (u.hostname or "").encode("idna").decode()
            u.port
        except ValueError:
            host = ""
        if not host or u.scheme not in ("https", "http") or u.username is not None:
            raise NetError("refused", "this is not a usable web address")
        if u.scheme == "http" and not self.plain and not is_loopback(host):
            raise NetError("refused", "this address has no https")
        safe = "%/:@!$&'()*+,;=~"
        u = u._replace(netloc="%s%s" % ("[%s]" % host if ":" in host else host, ":%d" % u.port if u.port else ""))
        return u, (quote(u.path, safe) or "/") + ("?" + quote(u.query, safe + "?") if u.query else "")


class _Reply:
    """The answer together with its connection, for `with`."""

    def __init__(self, connection, reply):
        self._connection, self._reply = connection, reply

    def __enter__(self) -> http.client.HTTPResponse:
        return self._reply

    def __exit__(self, *_):
        self._reply.close()
        self._connection.close()


class _errors:
    """Turns everything that can go wrong on the way into NetError."""

    def __enter__(self):
        return self

    def __exit__(self, _, e, trace):
        if e is None or isinstance(e, NetError):
            return
        if isinstance(e, ssl.SSLError):
            raise NetError("tls", "the connection is not secure: %s" % (e.reason or e)) from e
        if isinstance(e, TimeoutError):
            raise NetError("timeout", "the server does not answer") from e
        if isinstance(e, OSError):
            if is_full(e):
                raise StorageFull from e
            raise NetError("offline", "no connection: %s" % (e.strerror or e)) from e
        if isinstance(e, (http.client.HTTPException, ValueError)):
            raise NetError("http", "broken answer: %r" % e) from e


def _check_complete(reply: http.client.HTTPResponse) -> None:
    if reply.length:  # what is still missing
        raise NetError("offline", "the connection ended too early")


def _tag(headers: Message) -> str | None:
    """What shows later that the file is still the same one."""
    tag = headers.get("ETag")
    return tag if tag and not tag.startswith("W/") else headers.get("Last-Modified")


def _resume_point(url: str, part: Path, note: Path) -> tuple[int, str | None]:
    try:
        saved = json.loads(note.read_bytes())
        if saved["url"] == url:
            return part.stat().st_size, saved["tag"]
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return 0, None


def _sha256(path: Path) -> str:
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()
