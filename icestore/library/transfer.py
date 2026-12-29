"""Takes Icestore's data to another copy of Icestore, for example from a-Shell to the app, in one file with a password.

The proof of a real machine (Anisette) and the sign-in stay behind: Apple may refuse two devices that share them."""

import base64
import hashlib
import json
import os
import time
from dataclasses import asdict, dataclass, field
from typing import TYPE_CHECKING

from icestore import __version__
from icestore.core import crypto, log
from icestore.core.tasks import Button, Cancelled, Field, Question, Task, UserError
from icestore.device.record import PairingRecord, WrongPairingFile
from icestore.web.api import Request

from .registry import Installed, encode, read

if TYPE_CHECKING:
    from icestore.app import App

START = b"ICESTORE\1"
SALT, NONCE = 16, 12
MIN_PASSWORD = 8
MAX_FILE = 64 << 20
CANCEL = Button("cancel", "Cancel", "plain")
NOT_OURS = "This is not a file with Icestore's data."


@dataclass(repr=False)
class Contents:
    keys: dict[str, bytes] = field(default_factory=dict)  # developer team -> private key of the certificate
    pairing: PairingRecord | None = None
    about: dict = field(default_factory=dict)             # the device that is paired
    apps: list[Installed] = field(default_factory=list)
    sources: list[dict] = field(default_factory=list)


def seal(c: Contents, password: str) -> bytes:
    data = json.dumps({
        "version": __version__, "keys": {t: _b64(k) for t, k in c.keys.items()}, "about": c.about,
        "pairing": _b64(c.pairing.to_plist()) if c.pairing else "", "apps": [encode(a) for a in c.apps],
        "sources": c.sources}).encode()
    salt, nonce = os.urandom(SALT), os.urandom(NONCE)
    return START + salt + nonce + crypto.chacha_seal(_key(password, salt), nonce, data, START)


def unseal(data: bytes, password: str) -> Contents:
    """CryptoError: the password is wrong, or the file was changed. UserError: it is another kind of file."""
    if not data.startswith(START):
        raise UserError(NOT_OURS)
    at = len(START)
    salt, nonce, sealed = data[at:at + SALT], data[at + SALT:at + SALT + NONCE], data[at + SALT + NONCE:]
    if len(sealed) < 16:
        raise UserError(NOT_OURS)
    text = crypto.chacha_open(_key(password, salt), nonce, sealed, START)
    try:
        d = json.loads(text)
        keys = {str(t): base64.b64decode(k) for t, k in d["keys"].items()}
        for team, key in keys.items():
            if not team.isascii() or not team.isalnum():
                raise ValueError
            crypto.rsa_load(key)
        return Contents(keys, PairingRecord.from_plist(base64.b64decode(d["pairing"])) if d["pairing"] else None,
                        {k: str(d["about"][k]) for k in ("udid", "name", "ios") if d["about"].get(k)},
                        [a for a in map(read, d["apps"]) if a],
                        [{"url": str(s["url"]), "enabled": s["enabled"] is True, "name": str(s["name"])} for s in d["sources"]])
    except (ValueError, KeyError, TypeError, AttributeError, WrongPairingFile) as e:
        log.line("transfer: %s" % type(e).__name__)
        raise UserError("This file was made by another version of Icestore and cannot be read.") from e


def _key(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, n=1 << 15, r=8, p=1, maxmem=64 << 20, dklen=32)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


class TransferPart:
    def __init__(self, app: "App"):
        self._app = app
        app.api.route("POST", "transfer/export")(lambda r: app.tasks.start("transfer-out", {}, self._export).public())
        app.api.route("POST", "transfer/import", upload=True)(self._import)

    def collect(self) -> Contents:
        app, store = self._app, self._app.store
        folder = store.path("keys")
        apps = []
        for a in app.library.registry.all():
            a = Installed(**asdict(a))
            # The apps' files stay behind, as they can be gigabytes.
            a.ipa, a.icon, a.options = "", "", {k: v for k, v in a.options.items() if k not in ("icon", "libraries")}
            apps.append(a)
        return Contents(
            {p.stem: p.read_bytes() for p in sorted(folder.glob("*.der"))} if folder.is_dir() else {}, app.device.record,
            {"udid": app.device.udid, "name": app.device.about.get("name", ""), "ios": app.device.about.get("ios", "")},
            apps, [{"url": s.url, "name": s.name, "enabled": s.enabled} for s in app.shop.catalog.sources()])

    def _export(self, task: Task) -> dict:
        why = ("The file holds your certificates, the pairing with this device, and the lists of apps and sources. Whoever "
               "has it and its password can sign apps in your name and control apps on this device.\nIt does not hold your "
               "Apple ID or the apps themselves.")
        while True:
            answer = task.ask(Question("Choose a password for the file", why, [Field("password", "Password", "password")],
                                       [Button("ok", "Save"), CANCEL]))
            if answer["button"] != "ok":
                raise Cancelled
            if len(answer["password"]) >= MIN_PASSWORD:
                break
            why = "The password needs at least %d characters." % MIN_PASSWORD
        task.step("save", "Saving")
        name = "Icestore %s.icebackup" % time.strftime("%Y-%m-%d")
        return {"text": "Saved as %s." % self._app.host.save(name, seal(self.collect(), answer["password"]))}

    def _import(self, r: Request) -> dict:
        if r.body_file.stat().st_size > MAX_FILE:
            raise UserError(NOT_OURS)
        data = r.body_file.read_bytes()
        if not data.startswith(START):
            raise UserError(NOT_OURS)
        return self._app.tasks.start("transfer-in", {}, lambda task: self._take(task, data)).public()

    def _take(self, task: Task, data: bytes) -> dict:
        why = ""
        while True:
            answer = task.ask(Question("Password of the file", why, [Field("password", "Password", "password")],
                                       [Button("ok", "Open"), CANCEL]))
            if answer["button"] != "ok":
                raise Cancelled
            try:
                task.step("open", "Opening the file")
                contents = unseal(data, answer["password"])
                break
            except crypto.CryptoError:
                why = "The password is wrong, or the file was changed."
        found = self._offer(contents)
        if not found:
            return {"text": "Everything in this file is here already."}
        answer = task.ask(Question("What should be taken over?", "Apps and sources that are here already stay as they are.",
                                   found, [Button("ok", "Take over"), CANCEL]))
        if answer["button"] != "ok":
            raise Cancelled
        done = self.apply(contents, {f.name for f in found if answer[f.name]})
        return {"text": "%s taken over." % done if done else "Nothing was taken over."}

    def _offer(self, c: Contents) -> list[Field]:
        """What there is to take. What would replace something is not chosen from the start."""
        app, fields = self._app, []
        kept = {t: app.store.read("keys/%s.der" % t) for t in c.keys}
        if any(kept[t] != k for t, k in c.keys.items()):
            there = any(kept[t] not in (None, k) for t, k in c.keys.items())
            fields.append(Field("keys", "Certificates" + (". They replace the ones here" if there else ""), "check",
                                "" if there else "1"))
        if c.pairing and c.pairing != app.device.record:
            there = bool(app.device.record)
            fields.append(Field("pairing", "Pairing with %s%s" % (c.about.get("name") or "the device",
                                                                  ". It replaces the one here" if there else ""),
                                "check", "" if there else "1"))
        if n := len(self._new_apps(c)):
            fields.append(Field("apps", "%d app%s to refresh" % (n, "" if n == 1 else "s"), "check", "1"))
        if n := len(self._app.shop.catalog.unknown(c.sources)):
            fields.append(Field("sources", "%d source%s" % (n, "" if n == 1 else "s"), "check", "1"))
        return fields

    def _new_apps(self, c: Contents) -> list[Installed]:
        return [a for a in c.apps if not self._app.library.registry.get(a.identifier)]

    def apply(self, c: Contents, choose: set[str]) -> str:
        """Returns what was taken, in words."""
        app, done = self._app, []
        if "keys" in choose:
            for team, key in c.keys.items():
                app.store.write("keys/%s.der" % team, key)
            done.append("certificates")
        if "pairing" in choose and c.pairing:
            app.device.take(c.pairing, c.about)
            done.append("the pairing")
        if "apps" in choose:
            for a in self._new_apps(c):
                app.library.registry.put(a)
            app.library.tidy()
            done.append("apps")
        if "sources" in choose:
            app.shop.catalog.restore(c.sources)
            done.append("sources")
        text = " and ".join(filter(None, [", ".join(done[:-1]), *done[-1:]]))
        return text[:1].upper() + text[1:]
