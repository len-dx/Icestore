"""The user's sources. Of each the last good copy is kept, so the store also opens offline."""

import hashlib
import re
import threading
import time
import unicodedata
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, fields
from pathlib import Path
from urllib.parse import parse_qs, urlsplit, urlunsplit

from icestore.core import log
from icestore.core.net import Client, NetError
from icestore.core.store import StorageFull, Store

from .source import MAX_SIZE, BadSource, News, Source, StoreApp, https, parse

FILE = "sources.json"
COPIES = "sources"
ICONS = "icons"
ICONS_SIZE = 100 << 20
MAX_ICON = 10 << 20
AT_ONCE = 4
MAX_SOURCES = 500
SCHEMES = ("altstore", "altstore-classic", "sidestore", "feather", "icestore")
PICTURES = {b"\x89PNG\r\n\x1a\n": "image/png", b"\xff\xd8\xff": "image/jpeg", b"GIF8": "image/gif"}


@dataclass
class SourceState:
    id: str
    url: str
    name: str = ""
    enabled: bool = True
    checked: float = 0   # when the copy was made or confirmed
    error: str = ""      # why the last attempt failed
    tag: str = ""        # what the server calls this copy
    icon: str = ""


@dataclass
class Listing:
    app: StoreApp
    source: SourceState


def _same(url: str) -> str:
    """Two ways to write one address give the same text."""
    u = urlsplit(url)
    return urlunsplit((u.scheme, u.netloc.lower(), u.path.rstrip("/"), u.query, ""))


def source_id(url: str) -> str:
    return hashlib.sha256(_same(url).encode()).hexdigest()[:12]


def links(text: str) -> list[str]:
    """The addresses in what the user entered: one or many, also as links of other stores or as JSON."""
    found: dict[str, str] = {}
    for word in re.split(r"[\s,;<>\"'\[\]{}]+", text):
        if word.partition("://")[0].lower() in SCHEMES:
            word = (parse_qs(word.partition("?")[2]).get("url") or [""])[0]
        elif "://" not in word and re.fullmatch(r"[\w-]+(\.[\w-]+)+(/\S*)?", word):
            word = "https://" + word
        if url := https(word.partition("#")[0]):
            found.setdefault(source_id(url), url)
    return list(found.values())[:MAX_SOURCES]


class Catalog:
    def __init__(self, store: Store, client: Client):
        self._store, self._client = store, client
        self._lock = threading.RLock()
        self._read: dict[str, Source | None] = {}
        self.revision = 0  # changes whenever something here does
        self.busy = False
        self._pictures: tuple[int, set[str]] = (-1, set())
        self._sources: list[SourceState] = []
        saved = store.read_json(FILE, [])
        for d in saved if isinstance(saved, list) else []:
            s = _load(d)
            if s and not self._get(s.id):
                self._sources.append(s)

    # sources

    def sources(self) -> list[SourceState]:
        with self._lock:
            return list(self._sources)

    def _get(self, ident: str) -> SourceState | None:
        return next((s for s in self._sources if s.id == ident), None)

    def _save(self) -> None:
        self.revision += 1
        self._store.write_json(FILE, [asdict(s) for s in self._sources])

    def preview(self, url: str) -> tuple[Source, bytes, str]:
        """The source, its text and its tag; nothing is kept. Raises BadSource or NetError."""
        r = self._client.request("GET", url, {"Accept": "application/json"}, limit=MAX_SIZE)
        if r.status != 200:
            raise BadSource("The server answered HTTP %d." % r.status)
        return parse(r.body, url), r.body, r.headers.get("ETag") or ""

    def add(self, source: Source, data: bytes, tag: str) -> None:
        with self._lock:
            ident = source_id(source.url)
            if self._get(ident) or len(self._sources) >= MAX_SOURCES:
                return
            self._store.write(_copy(ident), data)
            self._sources.append(SourceState(ident, source.url, source.name, True, time.time(), "", tag, source.icon))
            self._read[ident] = source
            self._save()

    def unknown(self, sources: list[dict]) -> list[SourceState]:
        """Those of another Icestore that are not here yet."""
        found = [s for d in sources if (s := _load({"id": "", **d})) and not self._get(s.id)]
        return list({s.id: s for s in found}.values())

    def restore(self, sources: list[dict]) -> None:
        with self._lock:
            self._sources = (self._sources + self.unknown(sources))[:MAX_SOURCES]
            self._save()
        self.start_refresh()

    def remove(self, ident: str) -> None:
        with self._lock:
            if s := self._get(ident):
                self._sources.remove(s)
                self._read.pop(ident, None)
                self._save()
                self._store.remove(_copy(ident))

    def enable(self, ident: str, on: bool) -> None:
        with self._lock:
            if s := self._get(ident):
                s.enabled = on
                self._save()

    def move(self, ident: str, by: int) -> None:
        with self._lock:
            if s := self._get(ident):
                at = self._sources.index(s)
                self._sources.pop(at)
                self._sources.insert(max(0, at + by), s)
                self._save()

    def source(self, ident: str) -> Source | None:
        """The kept copy."""
        with self._lock:
            state = self._get(ident)
            if not state:
                return None
            if ident not in self._read:
                data = self._store.read(_copy(ident))
                try:
                    self._read[ident] = parse(data, state.url) if data else None
                except BadSource as e:
                    log.line("source: %s: %s" % (state.url, e))
                    self._read[ident] = None
            return self._read[ident]

    # keeping them up to date

    def start_refresh(self, older_than: float = 0) -> None:
        """In the background: nobody has to wait, the old copies are there."""
        with self._lock:
            due = [s for s in self._sources if s.enabled and time.time() - s.checked > older_than]
            if self.busy or not due:
                return
            self.busy = True
            self.revision += 1
        threading.Thread(target=self._refresh, args=(due,), name="sources", daemon=True).start()

    def refresh(self) -> None:
        self._refresh([s for s in self.sources() if s.enabled])

    def _refresh(self, due: list[SourceState]) -> None:
        try:
            with ThreadPoolExecutor(AT_ONCE, "source") as pool:
                list(pool.map(self._fetch, due))
        finally:
            with self._lock:
                self.busy = False
                try:
                    self._save()
                except StorageFull as e:
                    log.line("sources: %s" % e)

    def _fetch(self, state: SourceState) -> None:
        try:
            headers = {"Accept": "application/json"}
            if state.tag and self.source(state.id):
                headers["If-None-Match"] = state.tag
            r = self._client.request("GET", state.url, headers, limit=MAX_SIZE)
            source = None
            if r.status == 200:
                source = parse(r.body, state.url)
            elif r.status != 304 or "If-None-Match" not in headers:
                raise BadSource("The server answered HTTP %d." % r.status)
            with self._lock:
                if not self._get(state.id):  # removed in the meantime
                    return
                if source:
                    self._store.write(_copy(state.id), r.body)
                    self._read[state.id] = source
                    state.name, state.tag = source.name, r.headers.get("ETag") or ""
                    state.icon = source.icon
                state.checked, state.error = time.time(), ""
        except (BadSource, NetError, StorageFull) as e:
            log.line("source: %s: %s" % (state.url, e))
            state.error = str(e)

    # what is in them

    def _enabled(self) -> list[tuple[SourceState, Source]]:
        return [(s, c) for s in self.sources() if s.enabled and (c := self.source(s.id))]

    def search(self, text: str = "", category: str = "", source: str = "") -> list[Listing]:
        words = plain(text).split()
        found = []
        for state, copy in self._enabled():
            if source and state.id != source:
                continue
            for a in copy.apps:
                if category and a.category != category:
                    continue
                name, rank = "", 0
                if words:
                    name = plain(a.name)
                    everything = " ".join((name, plain(a.developer), plain(a.subtitle), a.identifier.lower()))
                    if not all(w in everything for w in words):
                        continue
                    rank = 0 if name.startswith(words[0]) else 1 if words[0] in name else 2
                found.append((rank, name, Listing(a, state)))
        return [f[2] for f in sorted(found, key=lambda f: f[:2])]

    def categories(self) -> list[str]:
        return sorted({a.category for _, c in self._enabled() for a in c.apps if a.category})

    def app(self, source: str, identifier: str) -> StoreApp | None:
        copy = self.source(source)
        return next((a for a in copy.apps if a.identifier == identifier), None) if copy else None

    def offers(self, identifier: str) -> list[Listing]:
        """The same app in all sources, in the user's order."""
        return [Listing(a, s) for s, c in self._enabled() for a in c.apps if a.identifier == identifier]

    def news(self) -> list[tuple[News, SourceState]]:
        found = [(n, s) for s, c in self._enabled() for n in c.news]
        return sorted(found, key=lambda f: -f[0].date)[:100]

    # pictures

    def picture(self, url: str) -> tuple[Path, str] | None:
        """A picture that one of the sources names, and its type. The page only gets pictures from here."""
        if url not in self._known_pictures():
            return None
        name = "%s/%s" % (ICONS, hashlib.sha256(url.encode()).hexdigest())
        path = self._store.path(name)
        try:
            with open(path, "rb") as f:
                kind = picture_type(f.read(16))
            path.touch()
            if kind:
                return path, kind
        except FileNotFoundError:
            pass
        r = self._client.request("GET", url, {"Accept": "image/*"}, timeout=15, limit=MAX_ICON)
        kind = picture_type(r.body[:16])
        if r.status != 200 or not kind:
            return None
        self._store.write(name, r.body)
        self._trim()
        return path, kind

    def _known_pictures(self) -> set[str]:
        with self._lock:
            if self._pictures[0] != self.revision:
                known = set()
                for s in self._sources:
                    if c := self.source(s.id):
                        known.update((c.icon, *(n.image for n in c.news)))
                        for a in c.apps:
                            known.update((a.icon, *a.screenshots))
                self._pictures = self.revision, known - {""}
            return self._pictures[1]

    def _trim(self) -> None:
        """Forgets the pictures that were not shown for the longest time."""
        files = []
        for p in self._store.path(ICONS).iterdir():
            try:
                files.append((p.stat().st_mtime, p.stat().st_size, p))
            except FileNotFoundError:
                pass
        left = sum(size for _, size, _ in files)
        for _, size, p in sorted(files, key=lambda f: f[0]):
            if left <= ICONS_SIZE:
                break
            p.unlink(missing_ok=True)
            left -= size


def _copy(ident: str) -> str:
    return "%s/%s.json" % (COPIES, ident)


def _load(d) -> SourceState | None:
    try:
        s = SourceState(**{f.name: d[f.name] for f in fields(SourceState) if f.name in d})
        url = https(s.url)
        return SourceState(source_id(url), url, str(s.name), s.enabled is not False, float(s.checked), str(s.error),
                           str(s.tag), https(s.icon) or "") if url else None
    except (TypeError, ValueError, KeyError):
        return None


def picture_type(head: bytes) -> str | None:
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "image/webp"
    return next((kind for start, kind in PICTURES.items() if head.startswith(start)), None)


def plain(text: str) -> str:
    """Without capitals and accents."""
    return "".join(c for c in unicodedata.normalize("NFKD", text.casefold()) if not unicodedata.combining(c))
