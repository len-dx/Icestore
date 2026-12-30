"""Reads apps from IPA files without unpacking them."""

import plistlib
import posixpath
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from icestore.core.tasks import UserError

from . import codesign, macho

MAX_FILES = 200_000
MAX_SIZE = 16 << 30
MAX_PLIST = 8 << 20
MAX_ICON = 4 << 20
MAX_LINK = 1024
KINDS = {".app": "app", ".appex": "extension", ".framework": "framework"}
BROKEN = (zipfile.BadZipFile, zlib.error, EOFError, NotImplementedError)
ENCRYPTED = "This app is still encrypted by the App Store and cannot be signed."


class BadIpa(UserError):
    pass


@dataclass
class Entry:
    name: str
    size: int
    mode: int
    link: bool
    info: zipfile.ZipInfo = field(repr=False)


@dataclass
class Bundle:
    folder: str  # without a slash at the end
    kind: Literal["app", "extension", "framework"]
    identifier: str
    name: str
    version: str
    build: str
    executable: str
    info: dict = field(repr=False)

    @property
    def depth(self) -> int:
        return self.folder.count("/")

    @property
    def program(self) -> str:
        return self.folder + "/" + self.executable


@dataclass
class Summary:
    name: str
    identifier: str
    version: str
    build: str
    min_os: str
    extensions: list[str]
    has_watch: bool
    permissions: dict[str, str]  # what the app asks for -> why
    encrypted: bool
    size: int
    icon: bytes | None = field(default=None, repr=False)
    extension_ids: list[str] = field(default_factory=list)
    capabilities: list[str] = field(default_factory=list)


class Ipa:
    """Only what is inside Payload counts: the rest is for the App Store."""

    def __init__(self, path: Path):
        self.path = Path(path)
        try:
            try:
                self._zip = zipfile.ZipFile(path, metadata_encoding="utf-8")  # many tools forget to say it is UTF-8
            except UnicodeDecodeError:
                self._zip = zipfile.ZipFile(path)
        except (*BROKEN, ValueError) as e:
            raise BadIpa("This file is not an app (IPA), or it is damaged.") from e
        try:
            self.entries = self._list()
            self._bundles = self._find()
            self.main = self._main()
        except BaseException:
            self.close()
            raise

    def __enter__(self) -> "Ipa":
        return self

    def __exit__(self, *_) -> None:
        self.close()

    def close(self) -> None:
        self._zip.close()

    def bundles(self) -> list[Bundle]:
        """The app with its extensions and frameworks, the deepest first."""
        return list(self._bundles)

    def open(self, name: str):
        try:
            return self._zip.open(self.entries[name].info)
        except (*BROKEN, RuntimeError) as e:  # RuntimeError: it has a password
            raise damaged(name) from e

    def read(self, name: str, limit: int) -> bytes:
        if self.entries[name].size > limit:
            raise BadIpa("This app has a file of an unexpected size: %s" % name)
        try:
            with self.open(name) as f:
                return f.read()
        except BROKEN as e:
            raise damaged(name) from e

    def signature(self, bundle: Bundle) -> codesign.Signature | None:
        """What the bundle came signed with."""
        try:
            with self.open(bundle.program) as f:
                found = macho.best(macho.slices(f, self.entries[bundle.program].size))
            if not found:
                return None
            with self.open(bundle.program) as f:
                skip(f, found.offset)
                return codesign.read(f, found.size)
        except macho.BadMachO:
            return None
        except BROKEN as e:
            raise damaged(bundle.program) from e

    def _list(self) -> dict[str, Entry]:
        infos = self._zip.infolist()
        if len(infos) > MAX_FILES or sum(i.file_size for i in infos) > MAX_SIZE:
            raise BadIpa("This app is too big.")
        entries: dict[str, Entry] = {}
        for i in infos:
            name, mode = i.filename, i.external_attr >> 16
            if i.is_dir():
                continue
            if name.startswith("/") or "\\" in name or ".." in name.split("/"):
                raise BadIpa("This file is not safe: it wants to write outside its folder.")
            if not name.startswith("Payload/"):
                continue
            if name.rpartition("/")[2].startswith("._") and i.file_size < 1 << 20:
                with self._zip.open(i) as f:
                    if f.read(4) == b"\0\5\x16\7":  # left by a Mac's zip; iOS would take it for a part of the app
                        continue
            if name in entries:
                raise BadIpa("This file is damaged: it has %s twice." % name)
            entries[name] = Entry(name, i.file_size, mode & 0o777 or 0o644, mode & 0o170000 == 0o120000, i)
        return entries

    def _find(self) -> list[Bundle]:
        found = []
        for name in self.entries:
            folder, _, last = name.rpartition("/")
            kind = KINDS.get(posixpath.splitext(folder)[1])
            if last != "Info.plist" or not kind or self.entries[name].link:
                continue
            info = parse_plist(self.read(name, MAX_PLIST))

            def text(key: str) -> str:
                value = (info or {}).get(key)
                return value if isinstance(value, str) else ""
            executable = text("CFBundleExecutable")
            if not text("CFBundleIdentifier") or "%s/%s" % (folder, executable) not in self.entries:
                continue
            found.append(Bundle(folder, kind, text("CFBundleIdentifier"),
                                text("CFBundleDisplayName") or text("CFBundleName") or executable,
                                text("CFBundleShortVersionString") or text("CFBundleVersion"), text("CFBundleVersion"),
                                executable, info))
        return sorted(found, key=lambda b: (-b.depth, b.folder))

    def _main(self) -> Bundle:
        apps = {name.split("/")[1] for name in self.entries if name.count("/") > 1 and
                name.split("/")[1].endswith(".app")}
        if len(apps) > 1:
            raise BadIpa("This file has more than one app in it.")
        main = next((b for b in self._bundles if b.kind == "app" and b.depth == 1), None)
        if not main:
            raise BadIpa("There is no complete app in this file.")
        for e in self.entries.values():
            if e.link:
                self._check_link(e, main.folder)
        return main

    def _check_link(self, e: Entry, app: str) -> None:
        target = self.read(e.name, MAX_LINK).decode("utf-8", "replace")
        place = posixpath.normpath(posixpath.join(posixpath.dirname(e.name), target))
        if target.startswith("/") or not (place + "/").startswith(app + "/"):
            raise BadIpa("This file is not safe: a link in it leads outside the app.")


def damaged(name: str) -> BadIpa:
    return BadIpa("This file is damaged at %s." % name)


def skip(f, n: int) -> None:
    while n:
        n -= len(macho.read_exact(f, min(n, 1 << 20)))


def parse_plist(data: bytes) -> dict | None:
    try:
        value = plistlib.loads(data)
    except Exception:  # plistlib lets many kinds through
        return None
    return value if isinstance(value, dict) else None


def peek(path: Path) -> Summary:
    """What to show before the user decides to install."""
    with Ipa(path) as ipa:
        app = ipa.main
        inner = [b for b in ipa.bundles() if b.kind == "extension" and "/Watch/" not in b.folder]
        try:
            with ipa.open(app.program) as f:
                found = macho.best(macho.slices(f, ipa.entries[app.program].size))
            if not found:
                raise BadIpa("This app has no code for today's iPhones.")
            with ipa.open(app.program) as f:
                skip(f, found.offset)
                encrypted = macho.Thin(macho.read_head(f, found.size), found.size).encrypted
        except (*BROKEN, macho.BadMachO) as e:
            raise damaged(app.program) from e
        signature = ipa.signature(app)
        return Summary(app.name, app.identifier, app.version, app.build, str(app.info.get("MinimumOSVersion") or ""),
                       [b.name for b in inner], any(n.startswith(app.folder + "/Watch/") for n in ipa.entries),
                       {k[2:-16]: v for k, v in app.info.items()
                        if k.startswith("NS") and k.endswith("UsageDescription") and isinstance(v, str)},
                       encrypted, sum(e.size for e in ipa.entries.values()), _icon(ipa),
                       [b.identifier for b in inner], sorted(signature.entitlements) if signature else [])


def _icon(ipa: Ipa) -> bytes | None:
    """The biggest icon that is a file of its own. Many apps have theirs only in Assets.car."""
    wanted = set()
    for key in ("CFBundleIcons", "CFBundleIcons~ipad"):
        icons = ipa.main.info.get(key)
        primary = icons.get("CFBundlePrimaryIcon") if isinstance(icons, dict) else None
        files = primary.get("CFBundleIconFiles") if isinstance(primary, dict) else None
        wanted.update(f for f in (files if isinstance(files, list) else []) if isinstance(f, str) and f)
    folder = ipa.main.folder + "/"
    found = [e for n, e in ipa.entries.items() if n.startswith(folder) and n.count("/") == 2 and
             n.lower().endswith(".png") and e.size <= MAX_ICON and
             n[len(folder):].startswith(tuple(w.removesuffix(".png") for w in wanted) or ("AppIcon", "Icon"))]
    return ipa.read(max(found, key=lambda e: e.size).name, MAX_ICON) if found else None
