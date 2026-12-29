"""What Icestore has installed, and all it needs to renew it."""

import threading
from dataclasses import asdict, dataclass, field, fields

from icestore.core import log
from icestore.core.store import Store
from icestore.device.apps import DeviceApp

from .shelf import Shelf

FILE = "apps.json"


@dataclass
class Installed:
    identifier: str
    original: str
    name: str
    version: str
    build: str
    account_id: str
    team_id: str
    cert_serial: str
    expires: float
    needs: list[dict] = field(default_factory=list)      # BundleNeed of the app and its extensions
    profiles: dict[str, dict] = field(default_factory=dict)  # App ID -> uuid, entitlements
    groups: list[str] = field(default_factory=list)
    options: dict = field(default_factory=dict)          # see options.py
    ipa: str = ""                                        # on the shelf
    icon: str = ""                                       # on the shelf
    source: str = ""                                     # the address of the source it came from
    signer: str = ""                                     # as iOS names it
    installed_at: float = 0
    released: float = 0                                  # the date the source gives this version
    kind: str = ""                                       # see partners.py
    more: dict = field(default_factory=dict)             # what a newer version of Icestore wrote

    def files(self) -> set[str]:
        """What it needs of the shelf."""
        icons = self.options.get("icon") or {}
        return {self.ipa, self.icon, *icons.values(), *(self.options.get("libraries") or [])} - {""}


class Registry:
    def __init__(self, store: Store):
        self._store = store
        self._lock = threading.RLock()
        self.damaged = False
        self._apps: dict[str, Installed] = {}
        self._seen: tuple | None = None
        self._fresh()

    def _stamp(self) -> tuple | None:
        try:
            s = self._store.path(FILE).stat()
            return s.st_mtime_ns, s.st_size, s.st_ino
        except OSError:
            return None

    def _fresh(self) -> None:
        """Reads the list again if another Icestore changed it: a Shortcut may run one of its own."""
        stamp = self._stamp()
        if stamp != self._seen:
            self._load(existed=stamp is not None)
            self._seen = self._stamp()

    def _load(self, existed: bool) -> None:
        saved = self._store.read_json(FILE, None)
        found = saved.get("apps") if isinstance(saved, dict) else None
        self._apps = {}
        if isinstance(found, list):
            for d in found:
                app = read(d)
                if app:
                    self._apps[app.identifier] = app
                else:
                    self.damaged = True
        else:
            self.damaged = existed
        if self.damaged:
            log.line("registry: the list of apps is damaged; what could be read is kept")

    def all(self) -> list[Installed]:
        with self._lock:
            self._fresh()
            return sorted(self._apps.values(), key=lambda a: a.name.lower())

    def get(self, identifier: str) -> Installed | None:
        with self._lock:
            self._fresh()
            return self._apps.get(identifier)

    def put(self, app: Installed) -> None:
        with self._lock:
            self._fresh()
            self._apps[app.identifier] = app
            self._save()

    def remove(self, identifier: str) -> None:
        with self._lock:
            self._fresh()
            if self._apps.pop(identifier, None):
                self._save()

    def reconcile(self, device: list[DeviceApp]) -> list[Installed]:
        """Forgets the apps the user deleted by hand and returns them."""
        there = {a.identifier for a in device}
        with self._lock:
            gone = [a for a in self.all() if a.identifier not in there]
            for a in gone:
                log.line("registry: %s is not on the device any more" % a.identifier)
                self.remove(a.identifier)
            return gone

    def tidy(self, shelf: Shelf, also: set[str] = frozenset()) -> None:
        """Drops the files no app needs. `also` are in use otherwise."""
        shelf.clean(set().union(also, *(a.files() for a in self.all())))

    def _save(self) -> None:
        self._store.write_json(FILE, {"apps": [encode(a) for a in self._apps.values()]})
        self._seen = self._stamp()


def encode(app: Installed) -> dict:
    data = asdict(app)
    extra = data.pop("more")
    return {**extra, **data}


def read(d) -> Installed | None:
    kinds = {f.name: f.type for f in fields(Installed) if f.name != "more"}
    try:
        app = Installed(**{k: v for k, v in d.items() if k in kinds}, more={k: v for k, v in d.items() if k not in kinds})
        for name, value in vars(app).items():
            default = getattr(_EXAMPLE, name)
            if not isinstance(value, (int, float) if isinstance(default, float) else type(default)):
                return None
        if not isinstance(app.options.get("icon") or {}, dict) or not isinstance(app.options.get("libraries") or [], list):
            return None
        if not all(isinstance(item, str) for item in app.files()):
            return None
        return app
    except (TypeError, AttributeError):
        return None


_EXAMPLE = Installed("", "", "", "", "", "", "", "", 0.0, installed_at=0.0, released=0.0)
