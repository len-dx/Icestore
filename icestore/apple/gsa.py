"""GrandSlam, Apple's sign-in service. The password never leaves this device: SRP proves it."""

import base64
import hashlib
import hmac
import json
import plistlib
from dataclasses import dataclass, field
from typing import NamedTuple
from xml.parsers.expat import ExpatError

from icestore.anisette.midservice import LOOKUP
from icestore.anisette.provider import Headers, Provider
from icestore.core import crypto, log, srp
from icestore.core.net import Client, Response

from .errors import AppleError, IdentityRefused, SessionEnded, Throttled, WrongCode, service_error

XCODE_APP = "com.apple.gs.xcode.auth"
XCODE = {"X-Xcode-Version": "14.2 (14C18)", "X-Apple-App-Info": XCODE_APP}
# Without a name for the app Apple answers -20970, whatever the account.
OUR_NAME = {"X-Apple-I-Client-Bundle-Id": "app.icestore", "X-Apple-Client-App-Name": "Icestore"}
AUTH = "https://gsa.apple.com/auth"
PHONE = AUTH + "/verify/phone"
MAX_ITERATIONS = 1_000_000
MAX_REPLY = 4 << 20
NEW_IDENTITIES = 3
MISMATCH = -29004
STILL_VALID = (-22979, -22981)  # codes were sent a moment ago
TOO_STRANGE = (plistlib.InvalidFileException, ExpatError, ValueError, OverflowError, AttributeError, LookupError,
               TypeError, RecursionError)


@dataclass(repr=False)
class Session:
    email: str
    adsid: str
    idms_token: str
    session_key: bytes
    c: bytes
    first_name: str = ""
    last_name: str = ""


@dataclass(repr=False)
class SignedIn:
    session: Session


@dataclass(repr=False)
class NeedsCode:
    """`devices`: Apple wants a code from the trusted devices, not from a phone number."""

    session: Session
    devices: bool


Step = SignedIn | NeedsCode


class Way(NamedTuple):
    """How a code reaches the user: "devices", "sms" or "voice"."""

    kind: str
    number: int = 0


@dataclass
class Number:
    id: int
    shown: str
    voice_only: bool = False


@dataclass
class Ways:
    devices: bool = True
    numbers: list[Number] = field(default_factory=list)

    def all(self) -> list[tuple[Way, str]]:
        """Every way with its label."""
        ways = [(Way("devices"), "Show it on my Apple devices")] if self.devices else []
        for n in self.numbers:
            if not n.voice_only:
                ways.append((Way("sms", n.id), "Text " + n.shown))
            ways.append((Way("voice", n.id), "Call " + n.shown))
        return ways


@dataclass(repr=False)
class Token:
    value: str
    expires: float


class GrandSlam:
    def __init__(self, client: Client, provider: Provider):
        self.client = client
        self.provider = provider
        self._urls: dict[str, str] = {}

    # signing in

    def login(self, email: str, password: str) -> Step:
        """A wrong password is asked about only once: more attempts could lock the account."""
        for left in range(NEW_IDENTITIES, -1, -1):
            try:
                return self._login(email, password)
            except IdentityRefused as e:
                if e.code != MISMATCH or not left:
                    raise
                log.line("sign-in: Apple refused the Anisette identity; making a new one")
                self.provider.new_identity()

    def _login(self, email: str, password: str) -> Step:
        client = srp.Client(srp.GRANDSLAM)
        headers = self.provider.headers()

        def first(h: Headers) -> dict:
            return self._ask(h, {"A2k": client.public, "cpd": h.cpd(), "o": "init", "ps": ["s2k", "s2k_fo"],
                                 "u": email}, OUR_NAME)

        r = first(headers)
        if (sim := _resync_wanted(r)) is not None:
            log.line("sign-in: Apple asks to synchronize Anisette")
            headers = self.provider.resync(sim)
            r = first(headers)
        _check(r, "starting sign-in")
        salt, public, count, c = _get(r, "s", bytes), _get(r, "B", bytes), _get(r, "i", int), _get(r, "c", str)
        kind = r.get("sp", "s2k")
        if not 1 <= count <= MAX_ITERATIONS or kind not in ("s2k", "s2k_fo"):
            raise AppleError(0, "Apple's sign-in works differently now. Icestore needs an update.")
        digest = hashlib.sha256(password.encode()).digest()
        secret = hashlib.pbkdf2_hmac("sha256", digest.hex().encode() if kind == "s2k_fo" else digest, salt, count, 32)
        try:
            keys = client.finish(email.encode(), salt, public, srp.x_plain(srp.GRANDSLAM, salt, secret))
        except ValueError as e:
            raise _strange() from e

        r = self._ask(headers, {"M1": keys.proof, "c": c, "cpd": headers.cpd(), "o": "complete", "u": email}, OUR_NAME)
        _check(r, "completing sign-in")
        if not crypto.same(_get(r, "M2", bytes), keys.server_proof):
            raise AppleError(0, "The server could not prove that it is Apple's. Nothing was signed in.")
        session = _session(email, _get(r, "spd", bytes), (keys.session, keys.premaster))
        status = r.get("Status") if isinstance(r.get("Status"), dict) else {}
        step = status.get("au")
        log.line("sign-in: password accepted, next step %s, hsc %s" % (step, status.get("hsc")))
        if step == "secondaryAuth":
            return NeedsCode(session, False)
        # "repair" means that the account has no second factor, whatever else is said.
        # A challenge may have only hsc 409. It doesn't confirm code delivery.
        if step == "trustedDeviceSecondaryAuth" or status.get("hsc") == 409 and step != "repair":
            return NeedsCode(session, True)
        return SignedIn(session)

    # second factor; after a code was accepted `login` is called again

    def ways(self, session: Session) -> Ways:
        reply = _json(self._auth(session, "GET", AUTH))
        ways = Ways(reply.get("noTrustedDevices") is not True, _numbers(reply))
        if not ways.all():
            raise AppleError(0, "This Apple ID has no way to receive a code. Add a trusted phone number at "
                                "account.apple.com, then try again.", None)
        return ways

    def send_code(self, session: Session, way: Way) -> Way:
        """Returns the way the code really takes: Apple may expect another number."""
        if way.kind == "devices":
            r = self._auth(session, "GET", self._url("trustedDeviceSecondaryAuth"), plist=True)
            log.line("code: devices, HTTP %d" % r.status)
            if not 200 <= r.status < 300:
                raise AppleError(r.status, "Apple did not confirm the device code request (HTTP %d)." % r.status)
            if reply := _plist(r.body):
                _check(reply, "requesting a device code")
            return way
        for second in (False, True):
            r = self._auth(session, "PUT", PHONE, {"phoneNumber": {"id": way.number}, "mode": way.kind})
            reply = _json(r)
            code, text = _service_error(reply)
            log.line("code: %s, HTTP %d, %s" % (way.kind, r.status, code))
            if 200 <= r.status < 300 or code in STILL_VALID:
                return way
            expected = _numbers(reply)
            if r.status == 412 and not second and expected and expected[0].id != way.number:
                way = way._replace(number=expected[0].id)
                continue
            break
        raise AppleError(code, "Apple did not send a code this way: %s" % (text or "HTTP %d" % r.status), None)

    def check_code(self, session: Session, way: Way, code: str) -> None:
        code = "".join(c for c in code if c not in " -\u00a0")
        if len(code) != 6 or not code.isascii() or not code.isdigit():
            raise WrongCode(0, "The code has 6 digits.", None)
        log.secret(code)
        if way.kind == "devices":
            r = self._auth(session, "GET", self._url("validateCode"), plist=True, more={"security-code": code})
            answer = _plist(r.body)
            if answer is None:
                raise AppleError(r.status, "Apple did not check the code (HTTP %d). Try again." % r.status, None)
            _check(answer, "checking verification code")
            return
        r = self._auth(session, "POST", PHONE + "/securitycode",
                       {"phoneNumber": {"id": way.number}, "mode": way.kind, "securityCode": {"code": code}})
        if 200 <= r.status < 300:
            return
        number, text = _service_error(_json(r))
        if number not in (0, -21669) or r.status >= 500:
            raise AppleError(number, "Apple did not accept the code: %s" % (text or "HTTP %d" % r.status), None)
        raise service_error(-21669, "")

    # the token for the developer services

    def app_token(self, session: Session) -> Token:
        h = self.provider.headers()
        checksum = hmac.new(session.session_key, ("apptokens" + session.adsid + XCODE_APP).encode(), "sha256").digest()
        r = self._ask(h, {"app": [XCODE_APP], "c": session.c, "checksum": checksum, "cpd": h.cpd(), "o": "apptokens",
                          "u": session.adsid, "t": session.idms_token})
        try:
            _check(r, "requesting developer access")
        except IdentityRefused:
            raise
        except AppleError as e:
            raise SessionEnded(e.code) from e
        sealed = _get(r, "et", bytes)
        try:
            if sealed[:3] != b"XYZ":
                raise ValueError("unknown form")
            answer = _plist(crypto.aes_gcm_open(session.session_key, sealed[3:19], sealed[19:], sealed[:3]))
            if answer["status-code"] != 200:
                raise SessionEnded(answer["status-code"])
            entry = answer["t"][XCODE_APP]
            return Token(_get(entry, "token", str), _get(entry, "expiry", int) / 1000)
        except (ValueError, KeyError, TypeError) as e:
            raise _strange() from e

    # requests

    def _base(self, h: Headers, kind: str) -> dict[str, str]:
        return {"Content-Type": kind, "Accept": kind, "X-Mme-Client-Info": h.client_info, "User-Agent": h.user_agent,
                **XCODE}

    def _url(self, name: str) -> str:
        if not self._urls:
            r = self.client.request("GET", LOOKUP, self._base(self.provider.headers(), "text/x-xml-plist"),
                                    limit=MAX_REPLY, redirects=0)
            _throttle(r)
            urls = (_plist(r.body) or {}).get("urls")
            if r.status != 200 or not isinstance(urls, dict):
                raise AppleError(r.status, "Apple's sign-in is not available now (HTTP %d). Try again later." % r.status)
            self._urls = {k: v for k, v in urls.items() if isinstance(v, str) and v.startswith("https://")}
        if name not in self._urls:
            raise _strange()
        return self._urls[name]

    def _ask(self, h: Headers, request: dict, more: dict | None = None) -> dict:
        r = self.client.request("POST", self._url("gsService"), {**self._base(h, "text/x-xml-plist"), **(more or {})},
                                plistlib.dumps({"Header": {"Version": "1.0.1"}, "Request": request}), 60, MAX_REPLY, 0)
        _throttle(r)
        answer = _plist(r.body)
        response = answer.get("Response") if answer else None
        # Refusals can come with HTTP 4xx and an explanation.
        if not isinstance(response, dict) or r.status != 200 and "Status" not in response:
            raise AppleError(r.status, "Apple's sign-in is not available now (HTTP %d). Try again later." % r.status)
        return response

    def _auth(self, session: Session, method: str, url: str, body: dict | None = None, plist: bool = False,
              more: dict | None = None) -> Response:
        h = self.provider.headers()
        who = base64.b64encode(("%s:%s" % (session.adsid, session.idms_token)).encode()).decode()
        r = self.client.request(method, url, {
            **self._base(h, "text/x-xml-plist" if plist else "application/json"), **h.http(),
            "X-Apple-Identity-Token": who, **(more or {})},
            json.dumps(body).encode() if body is not None else None, limit=MAX_REPLY, redirects=0)
        _throttle(r)
        return r


def _strange() -> AppleError:
    return AppleError(0, "Apple gave an answer that Icestore does not understand. It may need an update.")


def _throttle(r: Response) -> None:
    if r.status == 429:
        wait = r.headers.get("Retry-After") or ""
        raise Throttled(int(wait) if wait.isdecimal() and len(wait) < 7 else None)


def _check(response: dict, stage: str) -> None:
    status = response.get("Status")
    code = status.get("ec", 0) if isinstance(status, dict) else 0
    if code:
        log.line("sign-in: %s: Apple's code %s" % (stage, code if type(code) is int else "unknown"))
        if code == -332000 and not status.get("em"):
            raise AppleError(code, "Apple refused the request while %s (-332000) without giving a reason. "
                             "Check your account at account.apple.com in Safari before trying again." % stage)
        raise service_error(code if type(code) is int else 0, str(status.get("em") or "")[:200])


def _get(d: dict, name: str, kind: type):
    value = d.get(name)
    if type(value) is not kind:
        raise _strange()
    return value


def _plist(data: bytes) -> dict | None:
    """Also when Apple leaves the outer <plist> out."""
    if data.lstrip()[:5] == b"<dict":
        data = b"<plist version='1.0'>" + data + b"</plist>"
    try:
        value = plistlib.loads(data)
    except TOO_STRANGE:
        return None
    return value if isinstance(value, dict) else None


def _json(r: Response) -> dict:
    try:
        value = json.loads(r.body)
    except (ValueError, RecursionError):
        return {}
    return value if isinstance(value, dict) else {}


def _service_error(reply: dict) -> tuple[int, str]:
    errors = reply.get("serviceErrors")
    e = errors[0] if isinstance(errors, list) and errors and isinstance(errors[0], dict) else {}
    try:
        code = int(e.get("code") or 0)
    except (TypeError, ValueError):
        code = 0
    return code, str(e.get("message") or e.get("title") or "")[:300]


def _numbers(reply: dict) -> list[Number]:
    listed = reply.get("trustedPhoneNumbers")
    return [Number(n["id"], str(n.get("numberWithDialCode") or "my phone number"), n.get("pushMode") == "voice")
            for n in (listed if isinstance(listed, list) else [])
            if isinstance(n, dict) and type(n.get("id")) is int]


def _resync_wanted(response: dict) -> bytes | None:
    status = response.get("Status")
    if not isinstance(status, dict) or status.get("hsc") != 434:
        return None
    data = status.get("X-Apple-I-MD-DATA")
    try:
        return data if isinstance(data, bytes) else base64.b64decode(data, validate=True)
    except (TypeError, ValueError) as e:
        raise _strange() from e


def _session(email: str, sealed: bytes, keys: tuple[bytes, ...]) -> Session:
    """Clients differ in which of SRP's two results opens this; the padding tells."""
    d = None
    for key in keys:
        aes, iv = (hmac.new(key, label, "sha256").digest() for label in (b"extra data key:", b"extra data iv:"))
        try:
            d = d or _plist(crypto.pkcs7_unpad(crypto.aes_cbc_decrypt(aes, iv[:16], sealed)))
        except ValueError:
            pass
    if d is None:
        raise _strange()
    s = Session(email, _get(d, "adsid", str), _get(d, "GsIdmsToken", str), _get(d, "sk", bytes), _get(d, "c", bytes),
                str(d.get("fn") or ""), str(d.get("ln") or ""))
    log.secret(s.idms_token)
    log.secret(s.adsid)
    return s
