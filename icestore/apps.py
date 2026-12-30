"""My Apps: installing, refreshing and deleting, as the page and the commands use them."""

import hashlib
import re
import threading
import time
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from .core import log
from .core.net import NetError
from .core.tasks import Button, Cancelled, DeviceError, Field, Question, Task, UserError
from .apple.appids import FREE_LIMIT
from .device import route
from .library import documents, install, livecontainer, modules, options, partners, refresh
from .library.catalog import links
from .library.registry import Installed, Registry, encode, read
from .library.connection import Connection
from .device import apps as device_apps
from .device.afc import Afc
from .library.shelf import Shelf
from .library.updates import verify
from .sign.ipa import ENCRYPTED, Ipa, peek
from .web.api import File, Missing, Request

if TYPE_CHECKING:
    from .app import App

DOWNLOADS = "downloads"
MAX_PART = 200 << 20  # an added library or an icon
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
        self._credentials = {}
        self._credential_question = None
        api = app.api.route
        api("POST", "ipas", upload=True)(lambda r: self.install(self._keep(r)).public())
        api("POST", "ipas/link")(lambda r: self.install_link(_text(r, "url")).public())
        api("POST", "files", upload=True)(self._file)
        api("POST", "credentials/{question}", memory_limit=4 << 20)(self._credential)
        api("POST", "install/defaults")(lambda r: app.tasks.start("install-defaults", {}, self._defaults).public())
        api("POST", "developer")(lambda r: app.tasks.start("dashboard", {}, self._dashboard).public())
        api("POST", "preferences")(lambda r: app.tasks.start("preferences", {}, self._preferences).public())
        api("POST", "panels", memory_limit=4096)(lambda r: app.tasks.start(
            "preferences", {}, lambda t: modules.configure(app, t, r.data)).public())
        api("POST", "panels/remove")(self._remove_panel)
        api("POST", "refresh/due")(lambda r: self.refresh(self.due()).public())
        api("POST", "refresh/retry")(lambda r: self.refresh(self.app.settings.get("retry", [])).public())
        api("GET", "storage")(self._storage)
        api("POST", "diagnostics")(lambda r: app.tasks.start("diagnostics", {}, self._diagnostics).public())
        api("POST", "apps/{id}/inspect")(lambda r: self.act(self._app(r), "inspect", self._inspect).public())
        api("POST", "apps/{id}/jit-options")(lambda r: self.act(self._app(r), "jit-options", self._jit_options).public())
        api("POST", "apps/{id}/guest-ipa", upload=True)(self._guest_ipa)
        api("POST", "open")(lambda r: self.open(_text(r, "url")).public())
        api("POST", "refresh")(lambda r: self.refresh(r.json.get("ids")).public())
        api("POST", "apps/{id}/change")(self._change)
        api("POST", "apps/{id}/retain")(lambda r: self.act(self._app(r), "retain", self._retain).public())
        api("POST", "retained/{id}/activate")(self._activate)
        api("POST", "retained/{id}/forget")(self._forget_copy)
        api("POST", "apps/{id}/backup")(lambda r: self.act(self._app(r), "documents", documents.run).public())
        api("POST", "apps/{id}/restore", upload=True)(self._restore)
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
        records = self.registry.all()
        active = {a.identifier for a in records}
        return {"defaults": options.defaults(self.app.settings), "preferences": self.preferences(),
                "export_certificate": self.app.host.name == "a-shell" or livecontainer.multiple(self.app),
                "panels": modules.state(self.app, records), "panel_names": list(self.app.settings.get("panels", {})),
                "inactive": [{"id": a.identifier, "name": a.name, "version": a.version}
                             for a in self.retained() if a.identifier not in active],
                "history": self.app.settings.get("history", []), "retry": len(self.app.settings.get("retry", [])),
                "list": [{
            "id": a.identifier, "original": a.original, "name": a.name, "version": a.version, "expires": a.expires,
            "icon": bool(a.icon), "account": accounts.get(a.account_id, "") if len(accounts) > 1 else "",
            "file": bool(self.shelf.path(a.ipa)), "actions": _actions(a),
            "manual": bool(a.more.get("manual_signing")), "retained": a.identifier in self.app.settings.get("retained", {}),
            "note": "LiveContainer has an older certificate. Import the new one from Settings." if livecontainer.outdated(a) else ""}
            for a in records], "storage": self.shelf.size(), "damaged": self.registry.damaged}

    def _remove_panel(self, r):
        name = r.json.get("name")
        with self.app.settings_lock:
            self.app.set("panels", {k: v for k, v in self.app.settings.get("panels", {}).items() if k != name})

    def retained(self):
        return [a for item in self.app.settings.get("retained", {}).values() if (a := read(item))]

    def _retain(self, app, task, record):
        if not self.shelf.path(record.ipa) or record.identifier == app.host.own_identifier:
            raise UserError("This app cannot be retained.")
        if record.identifier not in app.settings.get("retained", {}):
            answer = task.ask(Question("Keep a reinstall copy?",
                "This saves the IPA and installation choices only. Removing an app in iOS deletes its data. "
                "Make an independent backup first. Icestore will not uninstall it.",
                buttons=[Button("ok", "Keep copy"), Button("cancel", "Cancel", "plain")]))
            if answer["button"] != "ok":
                raise Cancelled
            app.set("retained", {**app.settings.get("retained", {}), record.identifier: encode(record)})
            return {"text": "Copy saved. After removing the app in iOS, choose Check removal to mark it inactive."}
        with Connection(app, task) as connection:
            if any(a.identifier == record.identifier for a in device_apps.installed(connection.for_device())):
                return {"text": "The app is still installed. The reinstall copy is safe."}
        self.registry.remove(record.identifier)
        self.tidy()
        return {"text": "App moved to Inactive. Its IPA and install choices are retained."}

    def _activate(self, r):
        a = next((a for a in self.retained() if a.identifier == r.params["id"]), None)
        if not a or self.registry.get(a.identifier):
            raise Missing
        defaults = {**a.options, "identifier": a.identifier}
        defaults.pop(partners.SHARE, None)
        return self.app.tasks.start("install", {"ipa": a.ipa, "source": a.source, "defaults": defaults,
            "preferred_account": a.account_id, "manual_only": bool(a.more.get("manual_signing"))}, self.install_work).public()

    def _forget_copy(self, r):
        def forget(task):
            copies = dict(self.app.settings.get("retained", {}))
            if task.ask(Question("Discard reinstall copy?", "This may remove the only saved IPA and installation choices.",
                    buttons=[Button("no", "Cancel"), Button("yes", "Discard", "danger")]))["button"] != "yes":
                raise Cancelled
            copies.pop(r.params["id"], None)
            self.app.set("retained", copies)
            self.tidy()
            return {"text": "Reinstall copy discarded."}
        return self.app.tasks.start("retain", {}, forget).public()

    def preferences(self) -> dict:
        return {"theme": "system", "accent": "blue", "days": "3", **self.app.settings.get("preferences", {})}

    def due(self) -> list[str]:
        until = time.time() + int(self.preferences()["days"]) * 86400
        return [a.identifier for a in self.registry.all() if a.expires < until and not a.more.get("manual_signing")]

    def _preferences(self, task: Task) -> dict:
        current = self.preferences()
        answer = task.ask(Question("Appearance & refresh", "The threshold applies to Refresh expiring and native background refresh.", [
            Field("theme", "Theme", "choice", current["theme"], [(k, k.title()) for k in ("system", "light", "dark", "oled")]),
            Field("accent", "Accent", "choice", current["accent"], [(k, k.title()) for k in ("blue", "mint", "violet", "rose")]),
            Field("language", "Navigation language", "choice", current.get("language", ""),
                  [("", "English"), ("es", "Español"), ("de", "Deutsch"), ("fr", "Français")]),
            Field("safe", "Safe mode: disable optional quick actions and automatic source checks", "check",
                  current.get("safe", "")),
            Field("modules", "Quick actions on My Apps", "choice", current.get("modules", ""),
                  [("", "Off"), ("diagnostics", "Network diagnostics"), ("storage", "Storage and profiles"),
                   ("both", "Diagnostics and storage")]),
            Field("days", "Refresh when fewer days remain", "choice", current["days"],
                  [(str(k), str(k)) for k in (1, 2, 3, 5, 7, 14, 30)]),
            Field("checks", "Check sources on launch and Store visits", "choice", current.get("checks", "hour"),
                  [("hour", "Hourly"), ("day", "Daily"), ("off", "Manual only")]),
            *([Field("alerts", "Expiry reminders", "choice", current.get("alerts", "both"),
                     [("both", "48 and 12 hours before"), ("day", "24 hours before"), ("off", "Off")])]
              if self.app.host.own_identifier else []),
            *([Field("lock", "Require Face ID or passcode to open the interface", "check", current.get("lock", ""))]
              if hasattr(self.app.host, "lock_interface") else [])],
            [Button("ok", "Save preferences"), Button("cancel", "Cancel", "plain")]))
        if answer.pop("button") != "ok":
            raise Cancelled
        self.app.set("preferences", answer)
        if "alerts" in answer:
            self._schedule()
        if "lock" in answer:
            self.app.host.lock_interface(answer["lock"] == "1")
        return {"text": "Preferences saved."}

    def _diagnostics(self, task):
        task.step("route", "Checking the loopback VPN")
        status = route.check(self.app.host, 0)
        summary = "\n".join([route.PROBLEMS.get(status, "Loopback VPN responds."),
            "Pairing record: " + ("present" if self.app.device.record else "absent"),
            "Free space: " + options.megabytes(self.app.store.free_bytes())])
        answer = task.ask(Question("Network & diagnostics", summary +
            "\nExport includes task stages only. Review it before sharing.",
            buttons=[Button("close", "Close"), Button("save", "Save diagnostic log", "plain")]))
        if answer["button"] == "save":
            stages = [line for line in log.tail() if re.fullmatch(
                r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d (?:install|update|refresh|diagnostics|documents|pair|signin): [a-z-]{1,24}", line)]
            data = "\n".join([summary, *stages]).encode()
            return {"text": "Saved " + self.app.host.save("Icestore-diagnostics.txt", data)}
        raise Cancelled

    @staticmethod
    def _inspect(app, task, record):
        path = app.library.shelf.path(record.ipa)
        if not path:
            raise UserError("The original IPA is no longer available.")
        with Ipa(path) as ipa:
            signature = ipa.signature(ipa.main)
            lines = []
            for title, values in [("Original Info.plist", ipa.main.info),
                                  ("Original entitlements", signature.entitlements if signature else {})]:
                lines.append(title)
                for key in sorted(values)[:150]:
                    value = values[key]
                    visible = key in ("CFBundleName", "CFBundleIdentifier", "CFBundleShortVersionString",
                                      "CFBundleVersion", "MinimumOSVersion", "UIBackgroundModes") or type(value) is bool
                    lines.append(key[:120] + (": " + str(value)[:200] if visible else ""))
        task.ask(Question("Original app metadata", "\n".join(lines), buttons=[Button("close", "Close")]))
        raise Cancelled

    @staticmethod
    def _jit_options(app, task, record):
        answer = task.ask(Question("JIT for " + record.name, "Applies when you choose Open with JIT.",
            [Field("mode", "Connection", "choice", record.more.get("jit_mode", "auto"),
                   [("auto", "Detect automatically"), ("keep", "Stay connected when supported"),
                    ("detach", "Disconnect after launch")])],
            [Button("save", "Save"), Button("cancel", "Cancel", "plain")]))
        if answer["button"] != "save":
            raise Cancelled
        record.more["jit_mode"] = answer["mode"]
        app.library.registry.put(record)
        return {"text": "JIT preference saved."}

    def _storage(self, r: Request) -> dict:
        def size(a):
            return sum(p.stat().st_size for i in a.files() if (p := self.shelf.path(i)))
        return {"free": self.app.store.free_bytes(), "apps": [
            {"name": a.name, "size": size(a), "profiles": [
                {"id": k, "expires": p.get("expires"), "keys": sorted(p.get("entitlements", {}))}
                for k, p in a.profiles.items()]} for a in self.registry.all()]}

    def _dashboard(self, task: Task) -> dict:
        task.step("team", "Checking the developer account")
        account = self.app.account
        portal = account.portal(task, account.current(task).id)
        team = account.team(portal, task)
        ids = portal.app_ids(team.id)
        devices = portal.devices(team.id)
        certs = portal.certificates(team.id)
        groups = portal.groups(team.id)
        managed = [a for a in self.registry.all() if a.team_id == team.id]
        lines = [team.name, f"{len(managed)} apps managed here" +
                 (" · Free accounts normally allow 3 active apps. Other installers may use slots." if team.free else ""),
                 f"{len(devices)} registered devices · This device " +
                 ("registered" if self.app.device.udid in devices else "not confirmed"),
                 f"\nApp IDs: {len(ids)}" + (f" · {max(0, FREE_LIMIT - len(ids))} left" if team.free else "")]
        def expiry(item):
            return " · " + item.expires.date().isoformat() if item.expires else ""
        lines.extend(a.identifier + expiry(a) for a in ids)
        lines.extend(["\nCertificates", *(c.name + " · …" + c.serial[-6:] + expiry(c) for c in certs),
                      "\nApp groups", *sorted(groups), "\nManaged profiles"])
        lines.extend(f"{a.name} · {len(a.profiles)} · {install.day(a.expires)} · " +
                     ("Manual renewal" if a.more.get("manual_signing") else
                      "IPA available" if self.shelf.path(a.ipa) else "Profile refresh only") for a in managed)
        available = sorted(a.identifier for a in ids if options.IDENTIFIER.fullmatch(a.identifier))
        self.app.set("known_ids", {**self.app.settings.get("known_ids", {}), team.id: available})
        lines.append("\nChoose a registered identifier under More options when installing with this team.")
        return {"text": "\n".join(lines)}

    def _defaults(self, task: Task) -> dict:
        chosen = options.ask_defaults(task, options.defaults(self.app.settings))
        self.app.set(options.DEFAULTS, chosen)
        return {"text": "Install defaults saved. Installed apps keep their own choices."}

    def tidy(self) -> None:
        """Removes the files that neither an app nor a task needs."""
        if not self.app.page:  # a command does not know what the page's Icestore is working on
            return
        with self._lock:
            used = set(self._loose)
        for a in self.retained():
            used.update(a.files())
        for args, keep in [(t.args, t.keep) for t in self.app.tasks.active()] + \
                [(t["args"], t["keep"]) for t in self.app.tasks.interrupted()]:
            used |= _files(args)
            if isinstance(keep.get("app"), dict):
                used.add(str(keep["app"].get("icon") or ""))
        self.registry.tidy(self.shelf, used)
        self._schedule()

    def _schedule(self):
        alerts = self.preferences().get("alerts")
        offsets = {"off": (), "day": (86400,)}.get(alerts, REMIND)
        self.app.host.remind(reminders(self.registry.all(), time.time(), offsets))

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

    def _credential(self, r: Request) -> dict:
        with self._lock:
            if self._credential_question != r.params["question"]:
                raise Missing
            n = len(r.data)
            if len(self._credentials) >= 128 or not 0 < n <= 4 << 20 or n + sum(map(len, self._credentials.values())) > 16 << 20:
                raise UserError("Choose smaller signing files (4 MB each, 16 MB combined).")
            ident = str(len(self._credentials))
            self._credentials[ident] = r.data
            return {"id": ident}

    def credentials(self, task: Task):
        question = Question("Sign with P12", "Choose one P12 and the provisioning profiles for the app and its kept "
            "extensions. The original bundle IDs are used unless you entered a custom ID. Files are used for this "
            "operation only. Renew manually by signing again.",
            [Field("p12", "Signing certificate (.p12)", "credentials"),
             Field("profiles", "Provisioning profiles (.mobileprovision)", "credentials"),
             Field("password", "Certificate password", "password")],
            [Button("export", "Export signed IPA"), Button("install", "Install", "plain"), Button("cancel", "Cancel", "plain")])
        with self._lock:
            self._credential_question = question.id
        try:
            answer = task.ask(question)
            if answer["button"] == "cancel":
                raise Cancelled
            task.args["export"] = answer["button"] == "export"
            try:
                return (self._credentials[answer["p12"]], answer["password"],
                        [self._credentials[i] for i in answer["profiles"].split(",")])
            except KeyError:
                raise UserError("Select a certificate and at least one provisioning profile.") from None
        finally:
            with self._lock:
                self._credential_question = None
                self._credentials.clear()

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
        pinned = {a.ipa for a in self.retained()}
        left = [a for a in self.registry.all() if a.ipa not in pinned and self.shelf.path(a.ipa)]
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
        soon = self.due()
        if not soon or not self.app.device.record or self.app.tasks.active() or route.check(self.app.host, 0) != "ready":
            return None
        return self.app.tasks.start("refresh", {"ids": soon}, self.refresh_work, unattended=True)

    def refresh_work(self, task: Task) -> dict:
        ids = task.args.get("ids")
        if ids == []:
            return {"text": "No apps need refreshing.", "complete": True, "refreshed": 0}
        targets = {a.identifier for a in self.registry.all() if ids is None or a.identifier in ids}
        try:
            done = refresh.run(self.app, task, ids)
        except Cancelled:
            raise
        except Exception:
            self._record_run(targets, set(), len(targets))
            raise
        self._record_run(targets, {a.identifier for a in done.refreshed}, len(done.skipped))
        return {"text": done.line(time.time()), "complete": not done.skipped, "refreshed": len(done.refreshed)}

    def _record_run(self, targets, refreshed, skipped):
        remaining = {a.identifier for a in self.registry.all() if not a.more.get("manual_signing")}
        failed = (targets & remaining) - refreshed
        self.app.set("retry", sorted(((set(self.app.settings.get("retry", [])) - targets) | failed) & remaining))
        entry = {"time": time.time(), "done": len(refreshed), "failed": skipped}
        self.app.set("history", [entry, *self.app.settings.get("history", [])[:29]])

    def install_work(self, task: Task) -> dict:
        args = task.args
        try:
            if not args.get("ipa"):
                if args.get("ask"):
                    _agree(task, args["url"])
                args["ipa"] = self.download(task, args["url"], args.get("promised"))
            if "options" not in args:
                self._choose(task)
            if args.get("manual") or args.get("manual_only"):
                return install.manual(self.app, task)
            if args.get("export"):
                return install.export(self.app, task)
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
        defaults = args.pop("defaults", old.options if old else options.defaults(self.app.settings))
        note = ""
        if old and old.version != about.version:
            note = "Version %s of it is installed. Its data stays." % old.version
        accounts = [(a.id, a.shown) for a in self.app.account.accounts.list()]
        current = self.app.account.accounts.current()
        known = [a for a, _ in accounts]
        account = old.account_id if old and old.account_id in known else current.id if current else ""
        if args.get("preferred_account") in known:
            account = args["preferred_account"]
        if not self.app.page:  # what the page would suggest
            args.update(options=defaults, account=account)
            return
        chosen, account = options.ask(task, about, defaults, self.shelf, accounts, account, self.app.ios, note,
                                      settings=self.app)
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

    def _guest_ipa(self, r: Request) -> dict:
        record = self._app(r)
        partner = partners.of(record)
        if not partner or not partner.hosts:
            raise Missing
        ident = self._keep(r)

        def copy(task):
            try:
                path = self.shelf.path(ident)
                about = peek(path)
                if about.encrypted:
                    raise UserError(ENCRYPTED)
                if task.ask(Question("Copy IPA to " + record.name + "?",
                        f"{about.name} {about.version}\nDestination: {record.identifier}\n"
                        "Finish importing the file inside LiveContainer.",
                        buttons=[Button("ok", "Copy IPA"), Button("cancel", "Cancel", "plain")]))["button"] != "ok":
                    raise Cancelled
                task.step("copy", "Copying the IPA")
                with Connection(self.app, task) as connection, Afc.container(
                        connection.for_device(), record.identifier) as files:
                    name = "Icestore-" + task.id + ".ipa"
                    files.write_file("/Documents/" + name, path, task.progress)
                return {"text": "In LiveContainer, import " + name + " from its Documents folder."}
            finally:
                self.let_go([ident])
        try:
            return self.app.tasks.start("guests", {}, copy).public()
        except Exception:
            self.let_go([ident])
            raise

    def _restore(self, r: Request) -> dict:
        if r.body_file.stat().st_size > documents.MAX_BYTES + (6 << 20):
            raise UserError("This backup is too large.")
        data = r.body_file.read_bytes()
        return self.act(self._app(r), "documents", lambda a, t, record: documents.run(a, t, record, data)).public()

    def _change(self, r: Request) -> dict:
        """The same app again, with other options."""
        a = self._app(r)
        if not self.shelf.path(a.ipa):
            raise UserError("Icestore does not have this app's file any more. Install it again from its file or link.")
        return self.app.tasks.start("install", {"ipa": a.ipa, "source": a.source, "defaults": a.options,
                                    "preferred_account": a.account_id, "manual_only": bool(a.more.get("manual_signing"))},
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


def reminders(apps: list[Installed], now: float, offsets=REMIND) -> list[tuple[float, str, str]]:
    first = min((a.expires for a in apps if a.expires > now), default=0)
    names = [a.name for a in apps if now < a.expires < first + 86400]
    if not names:
        return []
    title = "%s expires soon" % names[0] if len(names) == 1 else "%d apps expire soon" % len(names)
    text = "They work" if len(names) > 1 else "It works"
    return [(first - before, title, "%s until %s. Open Icestore to refresh." % (text, install.day(first)))
            for before in offsets if first - before > now]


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
