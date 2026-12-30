"""The developer services Xcode uses: teams, devices, certificates, App IDs and profiles."""

import json
import plistlib
import threading
import time
import uuid
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable

from icestore.anisette.provider import Headers, Provider
from icestore.core import log
from icestore.core.net import Client, NetError, Response

from .accounts import Accounts
from .errors import PortalError, SessionEnded, Throttled
from .gsa import MAX_REPLY, XCODE, _plist

BASE = "https://developerservices2.apple.com/services/"
CLIENT_ID = "XABBG36SBA"
XCODE_INFO = "<%s> <Mac OS X;13.1;22C65> <com.apple.AuthKit/1 (com.apple.dt.Xcode/3594.4.19)>"
WAITS = (1, 3)
REUSE = 30
EXPIRED = 1100
APP_GROUPS = "APG3427HIY"
INCREASED_MEMORY_LIMIT = "INCREASED_MEMORY_LIMIT"
EXTENDED_VIRTUAL_ADDRESSING = "EXTENDED_VIRTUAL_ADDRESSING"
MEMORY = (INCREASED_MEMORY_LIMIT, EXTENDED_VIRTUAL_ADDRESSING)


@dataclass
class Team:
    id: str
    name: str
    free: bool


@dataclass
class Cert:
    serial: str
    name: str
    machine_name: str
    machine_id: str
    expires: datetime | None
    der: bytes = field(repr=False)


@dataclass
class AppId:
    id: str
    identifier: str
    name: str
    features: dict = field(default_factory=dict)
    expires: datetime | None = None


class Portal:
    """`sign_in` is called when Apple ended the session; afterwards the same request is made again."""

    def __init__(self, client: Client, provider: Provider, accounts: Accounts, account_id: str,
                 sign_in: Callable[[], None] | None = None, sleep=time.sleep):
        self.client = client
        self.provider = provider
        self.accounts = accounts
        self.account_id = account_id
        self.sign_in = sign_in
        self._sleep = sleep
        self._recent: tuple[float, Headers] | None = None
        self._lock = threading.Lock()

    def teams(self) -> list[Team]:
        rows = self._call("listTeams", None, {}, read=True).get("teams")
        teams = [Team(_s(t, "teamId"), _s(t, "name"), _is_free(t))
                 for t in rows if isinstance(t, dict) and _s(t, "teamId")] if isinstance(rows, list) else []
        if not teams and rows != []:
            log.line("team: invalid list")
            raise PortalError(0, "Apple returned an unrecognized team list. Try Check team again later.")
        return teams

    def devices(self, team: str) -> list[str]:
        """The UDIDs."""
        return [_s(d, "deviceNumber") for d in self._list("listDevices", team, "devices")]

    def add_device(self, team: str, udid: str, name: str) -> bool:
        """False when the team already has it."""
        def there():
            return any(_plain(d) == _plain(udid) for d in self.devices(team))
        if there():
            return False
        self._create("addDevice", team, {"deviceNumber": udid, "name": clean(name)}, lambda: there() or None)
        return True

    def certificates(self, team: str) -> list[Cert]:
        return [Cert(_s(c, "serialNumber") or _s(c, "serialNum"), _s(c, "name"), _s(c, "machineName"),
                     _s(c, "machineId"), _date(c.get("expirationDate")), _b(c, "certContent"))
                for c in self._list("listAllDevelopmentCerts", team, "certificates")]

    def submit_csr(self, team: str, csr: str, machine_name: str, machine_id: str) -> Cert | None:
        """None while Apple does not list the new certificate yet."""
        def made():
            return next((c for c in self.certificates(team) if c.machine_id == machine_id), None)
        answer = self._create("submitDevelopmentCSR", team, {
            "csrContent": csr, "machineName": machine_name, "machineId": machine_id}, made)
        return answer if isinstance(answer, Cert) else made()

    def revoke(self, team: str, serial: str) -> None:
        self._call("revokeDevelopmentCert", team, {"serialNumber": serial})

    def app_ids(self, team: str) -> list[AppId]:
        return [_app_id(d) for d in self._list("listAppIds", team, "appIds")]

    def add_app_id(self, team: str, identifier: str, name: str) -> AppId:
        answer = self._create("addAppId", team, {"identifier": identifier, "name": clean(name)}, lambda: next(
            (a for a in self.app_ids(team) if a.identifier == identifier), None))
        return answer if isinstance(answer, AppId) else _app_id(_d(answer, "appId"))

    def set_features(self, team: str, app: AppId, features: dict) -> AppId:
        answer = _d(self._call("updateAppId", team, {**features, "appIdId": app.id}), "appId")
        return _app_id(answer) if answer else app

    def groups(self, team: str) -> dict[str, str]:
        """identifier -> Apple's id"""
        return {_s(g, "identifier"): _s(g, "applicationGroup")
                for g in self._list("listApplicationGroups", team, "applicationGroupList")}

    def add_group(self, team: str, identifier: str, name: str) -> str:
        answer = self._create("addApplicationGroup", team, {"identifier": identifier, "name": clean(name)},
                              lambda: self.groups(team).get(identifier))
        return answer if isinstance(answer, str) else _s(_d(answer, "applicationGroup"), "applicationGroup")

    def assign_groups(self, team: str, app: AppId, group_ids: list[str]) -> None:
        self._call("assignApplicationGroupToAppId", team, {"appIdId": app.id, "applicationGroups": group_ids})

    def profile(self, team: str, app: AppId) -> bytes:
        data = _b(_d(self._call("downloadTeamProvisioningProfile", team, {"appIdId": app.id}, read=True),
                     "provisioningProfile"), "encodedProfile")
        if not data:
            raise PortalError(0, "Apple sent no provisioning profile. Try again.")
        return data

    def add_memory_limit(self, team: str, app: AppId) -> None:
        self.add_memory_capabilities(team, app, increased=True, extended=True)

    def add_memory_capabilities(self, team: str, app: AppId, *, increased: bool, extended: bool) -> None:
        """Requests only selected Apple capabilities; free teams may allow increased memory alone."""
        requested = tuple(name for name, enabled in (
            (INCREASED_MEMORY_LIMIT, increased), (EXTENDED_VIRTUAL_ADDRESSING, extended)) if enabled)
        if not requested:
            return
        attempts = [requested]
        if requested == MEMORY:
            attempts.append((INCREASED_MEMORY_LIMIT,))
        for names in attempts:
            status = self._patch_capabilities(team, app, names)
            if 200 <= status < 300:
                return
            log.line("portal: memory capabilities %s: HTTP %d" % (", ".join(names), status))
        raise PortalError(status, "Apple refused the higher memory limit for this app (HTTP %d)." % status)

    def _patch_capabilities(self, team: str, app: AppId, names: tuple[str, ...]) -> int:
        body = {"data": {
            "type": "bundleIds", "id": app.id,
            "attributes": {"identifier": app.identifier, "name": app.name, "seedId": team, "teamId": team,
                           "bundleType": "bundle", "hasExclusiveManagedCapabilities": False},
            "relationships": {"bundleIdCapabilities": {"data": [{
                "type": "bundleIdCapabilities", "attributes": {"enabled": True, "settings": []},
                "relationships": {"capability": {"data": {"type": "capabilities", "id": n}}}} for n in names]}}}}
        kind = "application/vnd.api+json"
        return self._signed_in(lambda: self._send("PATCH", BASE + "v1/bundleIds/" + app.id, json.dumps(body).encode(),
                                                  {"Content-Type": kind, "Accept": kind})).status

    # requests

    def _list(self, endpoint: str, team: str | None, name: str) -> list[dict]:
        value = self._call(endpoint, team, {}, read=True).get(name)
        return [d for d in value if isinstance(d, dict)] if isinstance(value, list) else []

    def _create(self, endpoint: str, team: str, body: dict, find: Callable[[], object]):
        """If the answer gets lost, looks whether Apple did it anyway before asking again."""
        try:
            return self._call(endpoint, team, body)
        except NetError as e:
            log.line("portal: %s: answer lost (%s); looking it up" % (endpoint, e.kind))
            return find() or self._call(endpoint, team, body)

    def _call(self, endpoint: str, team: str | None, body: dict, read: bool = False) -> dict:
        url = BASE + "QH65B2/%s%s.action?clientId=%s" % ("" if endpoint == "listTeams" else "ios/", endpoint, CLIENT_ID)

        def once() -> dict:
            values = {**body, "clientId": CLIENT_ID, "protocolVersion": "QH65B2",
                      "requestId": str(uuid.uuid4()).upper(), "userLocale": ["en_US"]}
            if team:
                values["teamId"] = team
            r = self._send("POST", url, plistlib.dumps(values),
                           {"Content-Type": "text/x-xml-plist", "Accept": "text/x-xml-plist"})
            if r.status >= 500:
                raise PortalError(r.status, "Apple's developer service is not available now (HTTP %d). Try again later."
                                  % r.status)
            answer = _portal_reply(endpoint, r)
            code = answer.get("resultCode", 0)
            if code:
                text = _s(answer, "userString") or _s(answer, "resultString")
                log.line("portal: %s: code %s %s" % (endpoint, code, text))
                if code == EXPIRED:
                    raise SessionEnded(code)
                raise PortalError(code if type(code) is int else 0, "Apple refused: %s (%s)" % (text or endpoint, code))
            return answer

        for wait in WAITS if read else ():
            try:
                return self._signed_in(once)
            except (NetError, PortalError) as e:
                if isinstance(e, PortalError) and not 500 <= e.code < 600:
                    raise
                log.line("portal: %s: %s; again in %d s" % (endpoint, e, wait))
                self._sleep(wait)
        return self._signed_in(once)

    def _signed_in(self, work: Callable):
        """First tries a new token, then a new sign-in."""
        used = self._token()
        try:
            return work()
        except SessionEnded:
            log.line("portal: the session ended")
        try:
            self.accounts.token(self.account_id, refused=used)
            return work()
        except SessionEnded:
            if not self.sign_in:
                raise
        self.sign_in()
        return work()

    def _token(self) -> str:
        try:
            return self.accounts.token(self.account_id).value
        except SessionEnded:
            if not self.sign_in:
                raise
            self.sign_in()
            return self.accounts.token(self.account_id).value

    def _send(self, method: str, url: str, body: bytes, more: dict):
        h = self._headers()
        account = self.accounts.get(self.account_id)
        model = h.client_info.partition(">")[0].lstrip("<")
        r = self.client.request(method, url, {
            **h.http(), **XCODE, "User-Agent": "Xcode", "X-MMe-Client-Info": XCODE_INFO % model,
            "X-Apple-GS-Token": self.accounts.token(self.account_id).value,
            "X-Apple-I-Identity-Id": account.session.adsid, **more}, body, 60, MAX_REPLY * 4, 0)
        if r.status == 401:
            raise SessionEnded(401)
        if r.status == 429:
            raise Throttled()
        return r

    def _headers(self) -> Headers:
        with self._lock:
            if not self._recent or not 0 <= time.monotonic() - self._recent[0] < REUSE:
                self._recent = time.monotonic(), self.provider.headers()
            return self._recent[1]


def _portal_reply(endpoint: str, response: Response) -> dict:
    """Keep the original byte limit after decompression. Never log response contents."""
    data = response.body
    encoding = response.headers.get("Content-Encoding", "").strip().lower()

    def unreadable(kind: str) -> PortalError:
        detail = "%s: HTTP %d, %s, %d bytes" % (endpoint, response.status, kind, len(response.body))
        log.line("portal: " + detail)
        return PortalError(response.status, "Icestore could not read Apple's developer response (%s)." % detail)

    if data.startswith(b"\x1f\x8b") or encoding in ("gzip", "x-gzip", "deflate"):
        decoder = zlib.decompressobj(47)
        limit = MAX_REPLY * 4
        try:
            data = decoder.decompress(data, limit + 1)
        except zlib.error:
            raise unreadable("invalid compressed reply") from None
        if len(data) > limit:
            raise unreadable("expanded reply too large")
        if not decoder.eof or decoder.unused_data:
            raise unreadable("incomplete or unexpected compressed reply")
    elif encoding not in ("", "identity"):
        raise unreadable("unsupported compression")

    data = data.lstrip().removeprefix(b"\xef\xbb\xbf").lstrip()
    answer = _plist(data)
    if answer is not None:
        return answer
    if not data:
        raise unreadable("empty")
    if data[:32].lower().startswith((b"<html", b"<!doctype html")):
        raise unreadable("HTML")
    if data.startswith((b"{", b"[")):
        raise unreadable("JSON")
    if data.startswith(b"<"):
        raise unreadable("invalid XML property list")
    raise unreadable("invalid binary property list" if data.startswith(b"bplist") else "unknown format")


def clean(name: str) -> str:
    """Apple takes only letters, digits and spaces."""
    return " ".join("".join(c if c.isascii() and c.isalnum() else " " for c in name).split())[:50] or "Icestore App"


def _plain(udid: str) -> str:
    return udid.replace("-", "").lower()


def _s(d: dict, name: str) -> str:
    value = d.get(name)
    return value if isinstance(value, str) else ""


def _b(d: dict, name: str) -> bytes:
    value = d.get(name)
    return value if isinstance(value, bytes) else b""


def _d(d: dict, name: str) -> dict:
    value = d.get(name)
    return value if isinstance(value, dict) else {}


def _date(value) -> datetime | None:
    if isinstance(value, datetime):
        return value.replace(tzinfo=timezone.utc)
    return None


def _app_id(d: dict) -> AppId:
    if not _s(d, "appIdId"):
        raise PortalError(0, "Apple did not create the App ID. Try again.")
    return AppId(_s(d, "appIdId"), _s(d, "identifier"), _s(d, "name"), dict(_d(d, "features")),
                 _date(d.get("expirationDate")))


def _is_free(t: dict) -> bool:
    """An individual whose only membership is Apple's free one."""
    if _s(t, "type") in ("Company/Organization", "In-House"):
        return False
    members = t.get("memberships")
    names = [_s(m, "name").lower() for m in members if isinstance(m, dict)] if isinstance(members, list) else []
    return not names or len(names) == 1 and "free" in names[0]
