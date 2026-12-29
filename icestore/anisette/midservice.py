"""Apple's service that turns an invented Mac into one Apple accepts Anisette data from."""

import base64
import http.client
import plistlib
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from importlib import resources
from typing import Callable
from xml.parsers.expat import ExpatError

from .engine import Machine

LOOKUP = "https://gsa.apple.com/grandslam/GsService2/lookup"
CERTS = ("AppleRootCA.cer", "AppleRootCA-G3.cer")
MAX_REPLY = 4 << 20

Send = Callable[[str, str, dict, bytes | None], tuple[int, dict, bytes]]


class AppleRefused(Exception):
    """Apple answered, but with a refusal. `code` is Apple's number, 0 when it gave none."""

    def __init__(self, http: int, code: int = 0, message: str = "", server_time: float | None = None):
        super().__init__("Apple refused (HTTP %d, code %d) %s" % (http, code, message))
        self.http = http
        self.code = code
        self.server_time = server_time


@dataclass(repr=False)
class Finish:
    ptm: bytes
    tk: bytes
    routing: int


def tls_context() -> ssl.SSLContext:
    """The system's certificate authorities and Apple's own, which gsa.apple.com uses."""
    context = ssl.create_default_context()
    folder = resources.files(__package__) / "certs"  # also works inside a .pyz
    for name in CERTS:
        context.load_verify_locations(cadata=(folder / name).read_bytes())
    return context


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """The headers identify this device, so they go only to the address that was asked for."""

    def redirect_request(self, *args):
        return None


def https_send(timeout: float = 30, plain: bool = False) -> Send:
    """`plain` also allows http, for servers inside the home network."""
    opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=tls_context()))

    def send(method: str, url: str, headers: dict, body: bytes | None) -> tuple[int, dict, bytes]:
        if not url.startswith(("https://", "http://") if plain else "https://"):
            raise OSError("refusing an address without https")
        request = urllib.request.Request(url, body, headers, method=method)
        try:
            try:
                reply = opener.open(request, timeout=timeout)
            except urllib.error.HTTPError as e:
                reply = e
            with reply:
                data = reply.read(MAX_REPLY + 1)
        except (http.client.HTTPException, ValueError) as e:
            raise OSError("broken answer: %r" % e) from e
        if len(data) > MAX_REPLY:
            raise OSError("the answer is too long")
        if getattr(reply, "length", None):  # what is still missing
            raise OSError("the answer was cut off")
        return reply.status, dict(reply.headers), data

    return send


class MidService:
    def __init__(self, send: Send):
        self.send = send
        self.urls: dict[str, str] = {}
        self.server_time: float | None = None

    def lookup(self, m: Machine) -> dict[str, str]:
        if not self.urls:
            urls = self._ask("GET", LOOKUP, m, None).get("urls")
            if not isinstance(urls, dict):
                raise AppleRefused(200, message="the list of addresses is missing")
            self.urls = urls
        return self.urls

    def start(self, m: Machine) -> bytes:
        return _data(self._post(m, "midStartProvisioning", {}), "spim")

    def finish(self, m: Machine, cpim: bytes) -> Finish:
        r = self._post(m, "midFinishProvisioning", {"cpim": base64.b64encode(cpim).decode()})
        return Finish(_data(r, "ptm"), _data(r, "tk"), _routing(r) or 0)

    def sync(self, m: Machine, mid: bytes, srm: bytes, routing: int | None) -> int | None:
        """Answers Apple's wish to synchronize. Returns new routing information if Apple gives any."""
        request = {"srm": base64.b64encode(srm).decode(), "X-Apple-I-MD-M": base64.b64encode(mid).decode()}
        if routing is not None:
            request["X-Apple-I-MD-RINFO"] = routing
        return _routing(self._post(m, "midSyncMachine", request))

    def _post(self, m: Machine, name: str, request: dict) -> dict:
        url = self.lookup(m).get(name)
        if not isinstance(url, str):
            raise AppleRefused(200, message="Apple lists no address for " + name)
        body = plistlib.dumps({"Header": {}, "Request": request})
        response = self._ask("POST", url, m, body).get("Response")
        if not isinstance(response, dict):
            raise AppleRefused(200, message="the answer has no response")
        return response

    def _ask(self, method: str, url: str, m: Machine, body: bytes | None) -> dict:
        headers = {
            "User-Agent": m.user_agent,
            "Content-Type": "application/x-www-form-urlencoded",  # what akd sends with its XML
            "Accept": "*/*",
            "X-Mme-Device-Id": m.device_id,
            "X-MMe-Client-Info": m.client_info,
            "X-Apple-I-MD-LU": m.local_user,
            "X-Apple-Client-App-Name": "Setup",
            "X-Apple-I-SRL-NO": m.serial,
        }
        if body is not None:
            headers["X-Apple-I-Client-Time"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        status_code, reply_headers, data = self.send(method, url, headers, body)
        self.server_time = _date(reply_headers)
        try:
            answer = plistlib.loads(data)
        except (plistlib.InvalidFileException, ExpatError, ValueError, OverflowError, AttributeError, LookupError,
                RecursionError):
            answer = None
        if not isinstance(answer, dict):
            answer = None
        response = (answer or {}).get("Response")
        status = response.get("Status") if isinstance(response, dict) else None
        status = status if isinstance(status, dict) else {}
        code = status.get("ec", 0)
        if status_code != 200 or code != 0 or answer is None:
            message = status.get("em") or ("" if answer is not None else "unreadable answer")
            raise AppleRefused(status_code, code if type(code) is int else 0, str(message)[:200], self.server_time)
        return answer


def _date(headers: dict) -> float | None:
    for name, value in headers.items():
        if name.lower() == "date":
            try:
                return parsedate_to_datetime(value).timestamp()
            except ValueError:
                return None
    return None


def _data(response: dict, name: str) -> bytes:
    value = response.get(name)
    try:
        return value if isinstance(value, bytes) else base64.b64decode(value, validate=True)
    except (TypeError, ValueError) as e:
        raise AppleRefused(200, message="the answer has no " + name) from e


def _routing(response: dict) -> int | None:
    value = response.get("X-Apple-I-MD-RINFO")
    try:
        return None if value in (None, "") else int(value)
    except (TypeError, ValueError):
        return None
