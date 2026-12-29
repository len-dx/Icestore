"""Installing Icestore and replacing it with a newer, signed release.

app/VERSION/icestore.pyz   the releases that are kept: the current one and the one before
app/state.json             which one the `icestore` command starts; launcher.py reads it too"""

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path

from . import __version__
from .core import crypto, log
from .core.net import Client, NetError
from .core.store import Store

# Both are set when the place for releases is decided. Until then there are no updates.
RELEASES = ""  # https address of the folder with the newest release, ending in /
PUBLIC_KEY = ""  # Ed25519, hexadecimal

ARCHIVE = "icestore.pyz"
APP = "app"
STATE = "app/state.json"
MAX_SIZE = 64 << 20


class BadRelease(Exception):
    pass


@dataclass
class Manifest:
    version: str
    sha256: str
    size: int


def number(version: str) -> tuple[int, ...]:
    if not re.fullmatch(r"\d{1,6}(\.\d{1,6}){1,3}", version):
        raise BadRelease("the release has no usable version")
    return tuple(int(n) for n in version.split("."))


def read_manifest(data: bytes, signature: bytes, key: bytes) -> tuple[Manifest, tuple[int, ...]]:
    """The manifest and the lowest iOS version it is for. Nothing is read before the signature is checked."""
    if not crypto.ed25519_valid(key, signature, data):
        raise BadRelease("the release is not signed by Icestore's key")
    try:
        d = json.loads(data)
        file = d["files"][ARCHIVE]
        m = Manifest(d["version"], file["sha256"], file["size"])
        min_ios = number(d["min_ios"])
        number(m.version)
        good = re.fullmatch("[0-9a-f]{64}", m.sha256) and type(m.size) is int and 0 < m.size <= MAX_SIZE
    except (ValueError, KeyError, TypeError) as e:
        raise BadRelease("the release's manifest is damaged") from e
    if not good:
        raise BadRelease("the release's manifest is damaged")
    return m, min_ios


def check(client: Client, store: Store, ios: tuple[int, ...] | None) -> Manifest | None:
    """A newer release that can be used here."""
    if not RELEASES or not PUBLIC_KEY:
        return None
    parts = []
    for name in ("manifest.json", "manifest.sig"):
        r = client.request("GET", RELEASES + name, limit=1 << 16)
        if r.status != 200:
            raise NetError("http", "the server answered HTTP %d" % r.status, r.status)
        parts.append(r.body)
    m, min_ios = read_manifest(parts[0], parts[1], bytes.fromhex(PUBLIC_KEY))
    if number(m.version) <= number(__version__) or ios and ios < min_ios or m.version == _state(store).get("bad"):
        return None
    return m


def apply(client: Client, store: Store, m: Manifest, progress=lambda done, total: None,
          cancelled=lambda: False) -> None:
    """The next start uses the new release, and goes back to this one if it does not work."""
    if number(m.version) <= number(__version__):
        raise BadRelease("this release is not newer")
    client.download(RELEASES + ARCHIVE, store.path(APP, m.version, ARCHIVE), progress, cancelled, m.sha256, m.size)
    store.write_json(STATE, {"current": m.version, "previous": __version__, "good": False, "tries": 0})
    _clean(store, {m.version, __version__})


def install(store: Store, archive: Path, commands: Path) -> None:
    """Makes this copy the one that the `icestore` command starts."""
    store.write("%s/%s/%s" % (APP, __version__, ARCHIVE), archive.read_bytes())
    old = _state(store).get("current")
    previous = old if old != __version__ and old and store.path(APP, old, ARCHIVE).is_file() else None
    store.write_json(STATE, {"current": __version__, "previous": previous, "good": False, "tries": 0})
    commands.mkdir(parents=True, exist_ok=True)
    launcher = commands / "icestore"
    new = launcher.with_name("icestore.new")
    new.write_bytes(_launcher())
    new.chmod(0o755)
    os.replace(new, launcher)
    _clean(store, {__version__, previous})


def works(store: Store) -> None:
    """Call once the page answers: from now on there is no going back to the release before."""
    state = _state(store)
    if state.get("current") == __version__ and not state.get("good"):
        store.write_json(STATE, {**state, "good": True, "tries": 0})


def _launcher() -> bytes:
    from importlib import resources
    return (resources.files(__package__) / "launcher.py").read_bytes()


def _state(store: Store) -> dict:
    state = store.read_json(STATE, {})
    return state if isinstance(state, dict) else {}


def _clean(store: Store, keep: set) -> None:
    for folder in store.path(APP).iterdir():
        if folder.is_dir() and folder.name not in keep:
            try:
                store.remove_tree(folder)
            except OSError as e:
                log.line("old release not removed: %s" % e)
