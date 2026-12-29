"""My Apps: installing, refreshing and deleting, as the page and the commands use them."""

import hashlib
import threading
import time
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from .core import log
from .core.net import NetError
from .core.tasks import Button, Cancelled, DeviceError, Question, Task, UserError
from .device import route
from .library import install, livecontainer, options, partners, refresh
from .library.catalog import links
from .library.registry import Installed, Registry
from .library.shelf import Shelf
from .library.updates import verify
from .sign.ipa import ENCRYPTED, peek
from .web.api import File, Missing, Request

if TYPE_CHECKING:
    from .app import App

DOWNLOADS = "downloads"
MAX_PART = 200 << 20  # an added library or an icon
SOON = 3 * 86400   # expires in less than that
REMIND = (2 * 86400, 12 * 3600)  # before the first app expires
RESUMED = ("install", "refresh", "update")
PAIRING = "has_pairing"  # in Installed.more
# What can be done with one app, by route: the task's kind and its work.
ACTIONS = {"jit": ("jit", lambda app, task, a: app.jit.open(task, a)),
           "guests": ("guests", livecontainer.open_guest),
           "certificate": ("give-certificate", livecontainer.give_certificate),
           "pairing": ("give-pairing", partners.give_pairing)}


class LibraryPart:
    def __init__(self, app: "App"):
        self.app = app
        self.registry = Registry(app.store)
        self.shelf = Shelf(app.store)
        self._loose: set[str] = set()  # uploads that no task has taken yet
        self._lock = threading.Lock()
        api = app.api.route
        api("POST", "ipas", upload=True)(lambda r: self.install(self._keep(r)).public())
        api("POST", "ipas/link")(lambda r: self.install_link(_text(r, "url")).public())
        api("POST", "files", upload=True)(self._file)
        api("POST", "open")(lambda r: self.open(_text(r, "url")).public())
        api("POST", "refresh")(lambda r: self.refresh(r.json.get("ids")).public())
        api("POST", "apps/{id}/change")(self._change)
        api("POST", "apps/{id}/remove")(lambda r: app.tasks.start(
            "remove", {}, lambda t: refresh.remove(app, t, self._app(r).identifier)).public())
        for name, (kind, work) in ACTIONS.items():
            api("POST", "apps/{id}/" + name)(lambda r, kind=kind, work=work: self.act(self._app(r), kind, work).public())
        api("GET", "apps/{id}/icon")(self._icon)
        api("POST", "interrupted/{id}/resume")(self._resume)
        api("POST", "storage/clean")(lambda r: app.tasks.start("clean", {}, self._clean).public())
        if app.page:
            self.sweep()

    def state(self) -> dict:
        accounts = {a.id: a.shown for a in self.app.account.accounts.list()}
        return {"list": [{
            "id": a.identifier, "original": a.original, "name": a.name, "version": a.version, "expires": a.expires,
            "icon": bool(a.icon), "account": accounts.get(a.account_id, "") if len(accounts) > 1 else "",
            "file": bool(self.shelf.path(a.ipa)), "actions": _actions(a),
            "note": "LiveContainer has an older certificate. Give it the new one." if livecontainer.outdated(a) else ""}
            for a in self.registry.all()], "storage": self.shelf.size(), "damaged": self.registry.damaged}

    def tidy(self) -> None:
        """Removes the files that neither an app nor a task needs."""
        if not self.app.page:  # a command does not know what the page's Icestore is working on
            return
        with self._lock:
            used = set(self._loose)
        for args, keep in [(t.args, t.keep) for t in self.app.tasks.active()] + \
                [(t["args"], t["keep"]) for t in self.app.tasks.interrupted()]:
            used |= _files(args)
            if isinstance(keep.get("app"), dict):
                used.add(str(keep["app"].get("icon") or ""))
        self.registry.tidy(self.shelf, used)
        self.app.host.remind(reminders(self.registry.all(), time.time()))

    def sweep(self) -> None:
        """What an earlier run left behind."""
        wanted = {t["keep"].get("file") for t in self.app.tasks.interrupted()}
        folder = self.app.store.path(install.SIGNED)
        for p in list(folder.iterdir()) if folder.is_dir() else []:
            if p.name not in wanted:
                p.unlink(missing_ok=True)
        self.tidy()

    def _app(self, r: Request) -> Installed:
        app = self.registry.get(r.params["id"])
        if not app:
            raise Missing
        return app

    # files

    def _keep(self, r: Request) -> str:
        return self.hold(self.shelf.add(r.body_file, r.query.get("name") or "app.ipa"))

    def let_go(self, idents: list[str]) -> None:
        with self._lock:
            self._loose.difference_update(idents)
        self.tidy()

    def hold(self, ident: str) -> str:
        with self._lock:
            self._loose.add(ident)
        return ident

    def _file(self, r: Request) -> dict:
        if r.body_file.stat().st_size > MAX_PART:
            raise UserError("This file is too big.")
        return {"id": self._keep(r)}

    def _icon(self, r: Request) -> File:
        path = self.shelf.path(self._app(r).icon)
        if not path:
            raise Missing
        return File(path, "icon.png", "image/png")

    def _clean(self, task: Task) -> dict:
        before = self.shelf.size()
        with self._lock:
            self._loose.clear()
        self.tidy()
        left = [a for a in self.registry.all() if self.shelf.path(a.ipa)]
        if left:
            answer = task.ask(Question(
                "Also remove the files of installed apps?",
                "They take %s. Without its file an app can still be refreshed most of the time, but not once it has "
                "expired or the certificate changed." % options.megabytes(self.shelf.size()),
                buttons=[Button("no", "Keep them"), Button("yes", "Remove them", "danger")]))
            if answer["button"] == "yes":
                for a in left:
                    self.shelf.drop(a.ipa)
        freed = before - self.shelf.size()
        return {"text": "%s freed." % options.megabytes(freed) if freed else "There was nothing to remove."}

    # tasks

    def install(self, ipa: str, source: str = "") -> Task:
        return self.app.tasks.start("install", {"ipa": ipa, "source": source}, self.install_work)

    def install_link(self, url: str, source: str = "", promised: dict | None = None, ask: bool = False) -> Task:
        """`promised`: what the source says about the file. `ask`: before anything is fetched."""
        return self.app.tasks.start("install", {"url": url.strip(), "source": source, "promised": promised, "ask": ask},
                                    self.install_work)

    def open(self, link: str) -> Task:
        """A link another app or web page gave: a source, or an app. Nothing happens before the user agrees."""
        kind = link.partition("://")[2].partition("?")[0].strip("/").lower() if not link.startswith("https:") else ""
        found = links(link)
        if len(found) != 1:
            raise UserError("Icestore cannot open this link.")
        path = urlsplit(found[0]).path.lower()
        if kind == "install" or kind != "source" and path.endswith((".ipa", ".tipa")):
            return self.install_link(found[0], ask=True)
        return self.app.shop.add(found[0])

    def install_file(self, path: Path) -> Task:
        """For the command: the file stays where it is."""
        return self.install(self.hold(self.shelf.add(path, path.name, move=False)))

    def act(self, a: Installed, kind: str, work) -> Task:
        return self.app.tasks.start(kind, {}, lambda t: work(self.app, t, a))

    def jit(self, identifier: str) -> Task:
        a = self.registry.get(identifier)
        if not a:
            raise UserError("Icestore has not installed an app with the identifier %s." % identifier)
        return self.act(a, *ACTIONS["jit"])

    def refresh(self, identifiers) -> Task:
        ids = [i for i in identifiers if isinstance(i, str)] if isinstance(identifiers, list) else None
        return self.app.tasks.start("refresh", {"ids": ids}, self.refresh_work)

    def background(self) -> Task | None:
        """While the native app is not open: refreshes what expires soon if that is possible without the user."""
        soon = [a.identifier for a in self.registry.all() if a.expires - time.time() < SOON]
        if not soon or not self.app.device.record or self.app.tasks.active() or route.check(self.app.host, 0) != "ready":
            return None
        return self.app.tasks.start("refresh", {"ids": soon}, self.refresh_work, unattended=True)

    def refresh_work(self, task: Task) -> dict:
        done = refresh.run(self.app, task, task.args.get("ids"))
        return {"text": done.line(time.time()), "complete": not done.skipped, "refreshed": len(done.refreshed)}

    def install_work(self, task: Task) -> dict:
        args = task.args
        try:
            if not args.get("ipa"):
                if args.get("ask"):
                    _agree(task, args["url"])
                args["ipa"] = self.download(task, args["url"], args.get("promised"))
            if "options" not in args:
                self._choose(task)
            done = install.run(self.app, task)
            self._offer(task, done["installed"])
            return done
        finally:
            with self._lock:
                self._loose -= _files(args)
            args.clear()  # so that tidy does not take its files for used ones
            self.tidy()

    def _offer(self, task: Task, identifier: str) -> None:
        """What some apps need next. The app is installed whatever comes of it."""
        a = self.registry.get(identifier)
        partner = partners.of(a) if a else None
        if not self.app.page or not partner or not partner.pairing or a.more.get(PAIRING):
            return
        try:
            partners.give_pairing(self.app, task, a)
            a.more[PAIRING] = True
            self.registry.put(a)
        except (Cancelled, UserError, DeviceError) as e:
            log.line("install: no pairing file for %s: %s" % (identifier, type(e).__name__))

    def _choose(self, task: Task) -> None:
        args = task.args
        task.step("look", "Reading the app")
        path = self.shelf.path(args["ipa"])
        if not path:
            raise UserError("The app's file is gone. Choose it again.")
        about = peek(path)
        if about.encrypted:
            raise UserError(ENCRYPTED)
        task.keep["name"] = about.name
        old = next((a for a in self.registry.all() if a.original == about.identifier), None)
        defaults = args.pop("defaults", None) or (old.options if old else {})
        note = ""
        if old and old.version != about.version:
            note = "Version %s of it is installed. Its data stays." % old.version
        accounts = [(a.id, a.shown) for a in self.app.account.accounts.list()]
        current = self.app.account.accounts.current()
        known = [a for a, _ in accounts]
        account = old.account_id if old and old.account_id in known else current.id if current else ""
        if not self.app.page:  # what the page would suggest
            args.update(options=defaults, account=account)
            return
        chosen, account = options.ask(task, about, defaults, self.shelf, accounts, account, self.app.ios, note)
        args.update(options=chosen, account=account)

    def download(self, task: Task, url: str, promised: dict | None = None) -> str:
        """Puts the file on the shelf. A download that was cut off goes on where it stopped."""
        task.step("download", "Downloading")
        target = self.app.store.path(DOWNLOADS, hashlib.sha256(url.encode()).hexdigest()[:16] + ".ipa")
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            self.app.client.download(url, target, task.progress, lambda: False, (promised or {}).get("sha256") or None)
        except NetError as e:
            if e.kind != "mismatch":
                raise
            raise UserError("The downloaded file is not the one the source describes: its checksum is another one. "
                            "It was not installed.") from e
        if promised:
            try:
                verify(task, peek(target), target.stat().st_size, promised)
            except BaseException:
                target.unlink(missing_ok=True)
                raise
        return self.hold(self.shelf.add(target, url.partition("?")[0].rpartition("/")[2] or "app.ipa"))

    def _change(self, r: Request) -> dict:
        """The same app again, with other options."""
        a = self._app(r)
        if not self.shelf.path(a.ipa):
            raise UserError("Icestore does not have this app's file any more. Install it again from its file or link.")
        return self.app.tasks.start("install", {"ipa": a.ipa, "source": a.source, "defaults": a.options},
                                    self.install_work).public()

    def _resume(self, r: Request) -> dict:
        saved = next((t for t in self.app.tasks.interrupted() if t["id"] == r.params["id"]), None)
        if not saved or saved["kind"] not in RESUMED:
            raise Missing
        work = {"install": self.install_work, "refresh": self.refresh_work, "update": self.app.shop.update_work}[saved["kind"]]
        task = self.app.tasks.start(saved["kind"], saved["args"], work, saved["keep"])
        self.app.tasks.forget(saved["id"])
        log.line("%s: goes on after %s" % (saved["kind"], saved["stage"]))
        return task.public()


def reminders(apps: list[Installed], now: float) -> list[tuple[float, str, str]]:
    first = min((a.expires for a in apps if a.expires > now), default=0)
    names = [a.name for a in apps if now < a.expires < first + 86400]
    if not names:
        return []
    title = "%s expires soon" % names[0] if len(names) == 1 else "%d apps expire soon" % len(names)
    text = "They work" if len(names) > 1 else "It works"
    return [(first - before, title, "%s until %s. Open Icestore to refresh." % (text, install.day(first)))
            for before in REMIND if first - before > now]


def _actions(a: Installed) -> list[dict]:
    """The buttons of an app, by route."""
    p = partners.of(a)
    found = [("jit", "Open with JIT")]
    if p and p.hosts:
        found += [("guests", "Open an app inside"), ("certificate", "Give it the certificate")]
    if p and p.pairing:
        found.append(("pairing", "Give it the pairing file"))
    return [{"do": do, "label": label} for do, label in found]


def _agree(task: Task, url: str) -> None:
    """Another app or web page opened this link."""
    answer = task.ask(Question("Download an app?", "A link asks Icestore to install an app from\n%s" % url,
                               buttons=[Button("ok", "Download"), Button("no", "Cancel", "plain")]))
    if answer["button"] != "ok":
        raise Cancelled


def _files(args: dict) -> set[str]:
    """What a task needs of the shelf."""
    if not isinstance(args, dict):
        return set()
    found = {args.get("ipa")}
    for o in (args.get("options"), args.get("defaults")):
        if isinstance(o, dict):
            found |= set((o.get("icon") or {}).values()) | set(o.get("libraries") or [])
    return {f for f in found if f}


def _text(r: Request, name: str) -> str:
    value = r.json.get(name)
    if not isinstance(value, str) or not value.strip():
        raise UserError("Enter an address.")
    return value
