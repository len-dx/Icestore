"""Reads an app source in AltStore's format. Everything in it is untrusted: what is wrong is left out."""

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit

MAX_SIZE = 32 << 20
MAX_APPS = 20_000
MAX_VERSIONS = 500
MAX_TEXT = 20_000
MAX_LINE = 300
MAX_LINK = 4000
IDENTIFIER = re.compile(r"[A-Za-z0-9][\w.-]{0,199}", re.ASCII)
# Control characters, and signs that turn the writing direction.
HIDDEN = re.compile("[\0-\x08\x0b-\x1f\x7f\u202a-\u202e\u2066-\u2069\ud800-\udfff]")


class BadSource(Exception):
    """Shown to the user as it is."""


@dataclass
class Version:
    version: str
    build: str
    date: float  # 0 when unknown
    notes: str
    url: str
    size: int    # 0 when unknown
    sha256: str
    min_os: str
    max_os: str


@dataclass
class StoreApp:
    identifier: str
    name: str
    developer: str
    subtitle: str
    description: str
    icon: str
    category: str
    screenshots: list[str]
    versions: list[Version]  # in the source's order, which is newest first
    permissions: list[tuple[str, str]]  # name, why
    beta: bool = False


@dataclass
class News:
    title: str
    caption: str
    date: float
    image: str
    url: str
    app: str


@dataclass
class Source:
    url: str
    identifier: str
    name: str
    subtitle: str
    icon: str
    website: str
    apps: list[StoreApp] = field(default_factory=list)
    news: list[News] = field(default_factory=list)
    skipped: int = 0  # apps that could not be read


def parse(data: bytes, url: str) -> Source:
    if len(data) > MAX_SIZE:
        raise BadSource("This source is too big.")
    try:
        d = json.loads(data.decode("utf-8-sig"))
    except (ValueError, RecursionError):
        raise BadSource("This address leads to a web page, not to a source." if data.lstrip()[:1] == b"<" else
                        "This is not a source: it cannot be read.") from None
    if not isinstance(d, dict) or not isinstance(d.get("apps"), list):
        raise BadSource("This is not a source: it has no list of apps.")

    def link(value) -> str:
        return https(value, url)
    source = Source(url, line(d.get("identifier")), line(d.get("name")) or urlsplit(url).hostname or url,
                    line(d.get("subtitle")), link(d.get("iconURL")), link(d.get("website")))
    seen = set()
    for a in d["apps"][:MAX_APPS]:
        app = _app(a, link) if isinstance(a, dict) else None
        if app and app.identifier not in seen:
            seen.add(app.identifier)
            source.apps.append(app)
        else:
            source.skipped += 1
    source.skipped += max(0, len(d["apps"]) - MAX_APPS)
    for n in _list(d.get("news"))[:200]:
        if isinstance(n, dict) and line(n.get("title")):
            source.news.append(News(line(n["title"]), text(n.get("caption")), when(n.get("date")),
                                    link(n.get("imageURL")), link(n.get("url")), line(n.get("appID"))))
    return source


def _app(a: dict, link) -> StoreApp | None:
    identifier, name = line(a.get("bundleIdentifier")), line(a.get("name"))
    versions = [v for x in _list(a.get("versions"))[:MAX_VERSIONS] if isinstance(x, dict) and (v := _version(x, link))]
    if not versions and (old := _version({  # the older form holds one version in the app itself
            "version": a.get("version"), "date": a.get("versionDate"), "downloadURL": a.get("downloadURL"),
            "localizedDescription": a.get("versionDescription"), "size": a.get("size"), "sha256": a.get("sha256"),
            "minOSVersion": a.get("minOSVersion")}, link)):
        versions = [old]
    if not IDENTIFIER.fullmatch(identifier) or not name or not versions:
        return None
    return StoreApp(identifier, name, line(a.get("developerName")), line(a.get("subtitle")),
                    text(a.get("localizedDescription")), link(a.get("iconURL")), line(a.get("category")).lower(),
                    _screenshots(a, link), versions, _permissions(a), a.get("beta") is True)


def _version(v: dict, link) -> Version | None:
    number, url = line(v.get("version")), link(v.get("downloadURL"))
    if not number or not url:
        return None
    size, digest = v.get("size"), line(v.get("sha256")).lower()
    return Version(number, line(v.get("buildVersion")), when(v.get("date")), text(v.get("localizedDescription")), url,
                   int(size) if type(size) in (int, float) and 0 < size < 1 << 40 else 0,
                   digest if re.fullmatch("[0-9a-f]{64}", digest) else "", line(v.get("minOSVersion")),
                   line(v.get("maxOSVersion")))


def _screenshots(a: dict, link) -> list[str]:
    found = a.get("screenshots") or a.get("screenshotURLs")
    if isinstance(found, dict):  # a list for each kind of device
        found = found.get("iphone") or found.get("ipad")
    links = [link(s.get("imageURL") if isinstance(s, dict) else s) for s in _list(found)[:20]]
    return [s for s in links if s]


def _permissions(a: dict) -> list[tuple[str, str]]:
    new = a.get("appPermissions")
    if isinstance(new, dict):
        privacy = new.get("privacy")
        pairs = list(privacy.items()) if isinstance(privacy, dict) else [
            (p.get("name"), p.get("usageDescription")) for p in _list(privacy) if isinstance(p, dict)]
    else:
        pairs = [(p.get("type"), p.get("usageDescription")) for p in _list(a.get("permissions")) if isinstance(p, dict)]
    result = []
    for name, why in pairs[:50]:
        name = re.sub(r"^NS|UsageDescription$", "", line(name))
        if name:
            result.append((re.sub(r"(?<=[a-z])(?=[A-Z])", " ", name).replace("-", " ").lower(), text(why)))
    return result


def _list(value) -> list:
    return value if isinstance(value, list) else []


def text(value, limit: int = MAX_TEXT) -> str:
    """Numbers become text; what could deceive the reader goes."""
    if type(value) in (int, float):
        value = str(value)
    if not isinstance(value, str):
        return ""
    return HIDDEN.sub("", value[:limit].replace("\r\n", "\n")).strip()


def line(value) -> str:
    return " ".join(text(value, MAX_LINE).split())


def https(value, base: str = "") -> str:
    """A usable https address, or ""."""
    if not isinstance(value, str) or not value.strip() or len(value) > MAX_LINK:
        return ""
    try:
        full = urljoin(base, value.strip())
        u = urlsplit(full)
        return full if u.scheme == "https" and u.hostname and u.username is None and u.port != 0 else ""
    except ValueError:
        return ""


def when(value) -> float:
    if not isinstance(value, str):
        return 0
    try:
        date = datetime.fromisoformat(value.strip())
        return (date if date.tzinfo else date.replace(tzinfo=timezone.utc)).timestamp()
    except (ValueError, OverflowError, OSError):
        return 0
