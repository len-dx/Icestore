"""The store as the page uses it: sources, their apps, news, and updates of installed apps."""

import json
import time
from dataclasses import asdict
from typing import TYPE_CHECKING

from .core.net import NetError
from .core.tasks import Button, Cancelled, Question, Task, UserError
from .library import livecontainer, refresh, updates
from .library.catalog import Catalog, Listing, links, source_id
from .library.registry import Installed
from .library.source import BadSource, StoreApp, Version
from .library.updates import Update
from .web.api import File, Missing, Request

if TYPE_CHECKING:
    from .app import App

PAGE = 40          # apps the page gets at once
STALE = 3600       # seconds after which opening the store asks the sources again


class StorePart:
    def __init__(self, app: "App"):
        self.app = app
        self.catalog = Catalog(app.store, app.client)
        self._updates: tuple[object, list[Update]] = (None, [])
        api, start = app.api.route, app.tasks.start
        api("GET", "store")(self._search)
        api("GET", "store/app")(self._app)
        api("GET", "store/picture")(self._picture)
        api("GET", "store/news")(lambda r: [
            {**asdict(n), "source": s.id, "source_name": s.name, "known": bool(self.catalog.app(s.id, n.app))}
            for n, s in self.catalog.news()])
        api("POST", "store/install")(self._install)
        api("POST", "store/preferences")(self._preference)
        api("POST", "sources/export")(lambda r: start("sources-export", {}, lambda t: self._export(r)).public())
        api("POST", "sources/{id}/move")(self._move)
        api("POST", "store/livecontainer")(self._to_livecontainer)
        api("POST", "sources")(lambda r: self.add(str(r.json.get("text") or "")).public())
        api("POST", "sources/refresh")(self._refresh_sources)
        api("POST", "sources/{id}/enable")(lambda r: self.catalog.enable(r.params["id"], r.json.get("on") is True))
        api("POST", "sources/{id}/first")(lambda r: self.catalog.move(r.params["id"], -(1 << 20)))
        api("POST", "sources/{id}/remove")(lambda r: self.catalog.remove(r.params["id"]))
        api("POST", "update")(self._update)

    def _refresh_sources(self, r: Request):
        prefs = self.app.library.preferences()
        if r.json.get("now"):
            self.catalog.start_refresh(0)
        elif prefs.get("safe") != "1" and prefs.get("checks") != "off":
            self.catalog.start_refresh(86400 if prefs.get("checks") == "day" else STALE)

    def _move(self, r: Request):
        by = r.json.get("by")
        if type(by) is not int or abs(by) > 500:
            raise UserError("Invalid source position.")
        self.catalog.move(r.params["id"], by)

    def _export(self, r: Request) -> dict:
        urls = [s.url for s in self.catalog.sources()]
        plain = r.json.get("format") == "txt"
        data = "\n".join(urls) if plain else json.dumps(urls, indent=2)
        name = "Icestore-sources." + ("txt" if plain else "json")
        return {"text": "Source addresses saved as %s. Keep private links private." % self.app.host.save(name, data.encode())}

    @property
    def prefs(self):
        return self.app.settings.get("store_preferences", {})

    def _preference(self, r: Request):
        ident, source = r.json.get("id"), r.json.get("source")
        if not isinstance(ident, str) or not isinstance(source, str) or not (app := self.catalog.app(source, ident)):
            raise Missing
        key, value = r.json.get("key"), r.json.get("value")
        if not ((key in ("favorite", "wishlist") and type(value) is bool) or
                (key == "channel" and value in ("auto", "stable", "beta", "nightly")) or
                (key == "ignore" and (value == "" or any(v.version == value for v in app.versions)))):
            raise UserError("Invalid app preference.")
        with self.app.settings_lock:
            self.app.set("store_preferences", {**self.prefs, ident: {**self.prefs.get(ident, {}), key: value}})

    def state(self) -> dict:
        return {"revision": self.catalog.revision, "busy": self.catalog.busy,
                "sources": [{k: v for k, v in asdict(s).items() if k != "tag"} for s in self.catalog.sources()],
                "updates": [{"id": u.app.identifier, "version": u.version.version, "source": u.source.name}
                            for u in self.updates()]}

    def updates(self) -> list[Update]:
        """The page asks several times a second, so this is only worked out again after a change."""
        installed = self.app.library.registry.all()
        key = (self.catalog.revision, self.prefs, [(a.identifier, a.version, a.build, a.source, a.released,
               a.more.get("source_version"), a.more.get("source_build"), a.more.get("manual_signing")) for a in installed])
        if self._updates[0] != key:
            self._updates = key, updates.available(installed, self.catalog, self.app.ios, self.prefs)
        return self._updates[1]

    # looking around

    def _search(self, r: Request) -> dict:
        q = r.query
        found = self.catalog.search(q.get("q", ""), q.get("category", ""), q.get("source", ""))
        view = q.get("view")
        if view in ("favorite", "wishlist"):
            found = [x for x in found if self.prefs.get(x.app.identifier, {}).get(view)]
        if view == "recent":
            found.sort(key=lambda x: max((v.date for v in x.app.versions), default=0), reverse=True)
        if view == "featured":
            featured = {(s.id, n.app) for n, s in self.catalog.news() if n.app}
            found = [x for x in found if (x.source.id, x.app.identifier) in featured]
        if view == "active":
            cutoff = time.time() - 30 * 86400
            found = [(sum(cutoff <= v.date <= cutoff + 30 * 86400 for v in x.app.versions), x) for x in found]
            found = [x for count, x in sorted(found, key=lambda pair: -pair[0]) if count]
        first = int(q["from"]) if q.get("from", "").isdecimal() else 0
        return {"total": len(found), "categories": self.catalog.categories(),
                "list": [self._brief(x) for x in found[first:first + PAGE]]}

    def _brief(self, x: Listing) -> dict:
        a = x.app
        best = updates.selected(a, self.app.ios, self.prefs.get(a.identifier, {}).get("channel", "auto"), a.beta)
        return {"source": x.source.id, "source_name": x.source.name, "id": a.identifier, "name": a.name, "icon": a.icon,
                "subtitle": a.subtitle or a.developer, "version": best.version if best else ""}

    def _app(self, r: Request) -> dict:
        ident, source = r.query.get("id", ""), r.query.get("source", "")
        app = self.catalog.app(source, ident)
        state = next((s for s in self.catalog.sources() if s.id == source), None)
        if not app or not state:
            raise Missing
        pref = self.prefs.get(ident, {})
        best = updates.selected(app, self.app.ios, pref.get("channel", "auto"), app.beta)
        there = [a for a in self.app.library.registry.all() if a.original == ident]
        return {**self._brief(Listing(app, state)), "developer": app.developer, "description": app.description,
                "category": app.category, "screenshots": app.screenshots, "permissions": app.permissions,
                "best": app.versions.index(best) if best else None, "preferences": pref,
                "installed": there[0].version if there else "",
                "livecontainer": bool(livecontainer.installed(self.app)) and not livecontainer.multiple(self.app),
                "others": [{"source": o.source.id, "name": o.source.name} for o in self.catalog.offers(ident)
                           if o.source.id != source],
                "versions": [{"version": v.version, "build": v.build, "date": v.date, "size": v.size, "min_os": v.min_os,
                              "notes": v.notes, "fits": updates.runs_on(v, self.app.ios)} for v in app.versions]}

    def _picture(self, r: Request) -> File:
        try:
            found = self.catalog.picture(r.query.get("url", ""))
        except NetError:
            found = None
        if not found:
            raise Missing
        return File(found[0], "picture", found[1])

    # sources

    def add(self, text: str) -> Task:
        if not (found := links(text)):
            raise UserError("Enter the https address of a source.")
        return self.app.tasks.start("source", {}, lambda t: self._add(t, found), alone=False)

    def _add(self, task: Task, addresses: list[str]) -> dict:
        have = {s.id for s in self.catalog.sources()}
        new = [u for u in addresses if source_id(u) not in have]
        if not new:
            return {"text": "You have this source already." if len(addresses) == 1 else "You have all of them already."}
        good, bad = [], []
        for i, url in enumerate(new):
            task.step("read", "Reading %s" % ("the source" if len(new) == 1 else "%d sources" % len(new)))
            task.progress(i, len(new))
            try:
                good.append(self.catalog.preview(url))
            except (BadSource, NetError) as e:
                bad.append("%s: %s" % (url, e))
        if not good:
            raise UserError("\n".join(bad[:10]))
        lines = ["%s, %d app%s%s\n%s" % (s.name, len(s.apps), "" if len(s.apps) == 1 else "s", ", and %d that cannot be read"
                                         % s.skipped if s.skipped else "", s.url) for s, _, _ in good[:20]]
        if len(good) > 20:
            lines.append("and %d more" % (len(good) - 20))
        if bad:
            lines += ["", "Left out:", *bad[:10]]
        title = "Add %s?" % good[0][0].name if len(good) == 1 else "Add %d sources?" % len(good)
        answer = task.ask(Question(title, "\n".join(lines) + "\n\nIcestore does not check sources. Whoever runs one decides "
                                   "what its apps contain.", buttons=[Button("ok", "Add"), Button("no", "Cancel", "plain")]))
        if answer["button"] != "ok":
            raise Cancelled
        for source, data, tag in good:
            self.catalog.add(source, data, tag)
        return {"text": "%s added." % (good[0][0].name if len(good) == 1 else "%d sources" % len(good))}

    # installing

    def _install(self, r: Request) -> dict:
        app, v, source = self._chosen(r)
        return self.app.library.install_link(v.url, source, updates.expected(app, v)).public()

    def _to_livecontainer(self, r: Request) -> None:
        """LiveContainer downloads and installs the app by itself, and asks first."""
        if livecontainer.multiple(self.app):
            raise UserError("Use Copy local IPA in My Apps to choose the LiveContainer instance.")
        if not self.app.host.open_url(livecontainer.install_link(self._chosen(r)[1].url)):
            raise UserError(livecontainer.NOT_OPEN)

    def _chosen(self, r: Request) -> tuple[StoreApp, Version, str]:
        """The app, its version and the source's address."""
        source, ident, number = r.json.get("source"), r.json.get("id"), r.json.get("version")
        app = self.catalog.app(source, ident) if isinstance(source, str) and isinstance(ident, str) else None
        if not app or type(number) is not int or not 0 <= number < len(app.versions):
            raise UserError("The source has changed. Open the app's page again.")
        state = next(s for s in self.catalog.sources() if s.id == source)
        return app, app.versions[number], state.url

    def _ids(self, r: Request) -> list[str] | None:
        ids = r.json.get("ids")
        return [i for i in ids if isinstance(i, str)] if isinstance(ids, list) else None

    def _update(self, r: Request) -> dict:
        ids = self._ids(r)
        if ids and len(ids) == 1:
            offer = next((u for u in self.updates() if u.app.identifier == ids[0]), None)
            if offer and offer.app.more.get("manual_signing"):
                old = offer.app
                listing = self.catalog.app(offer.source.id, old.original)
                if not listing:
                    raise Missing
                return self.app.tasks.start("install", {
                    "url": offer.version.url, "source": offer.source.url,
                    "promised": updates.expected(listing, offer.version), "manual_only": True,
                    "defaults": {**old.options, "identifier": old.identifier},
                }, self.app.library.install_work).public()
        return self.app.tasks.start("update", {"ids": ids}, self.update_work).public()

    def update_work(self, task: Task) -> dict:
        ids = task.args.get("ids")
        wanted = {u.app.identifier: u for u in self.updates() if ids is None or u.app.identifier in ids}
        if not wanted:
            raise UserError("There is no update any more.")
        library = self.app.library
        held: list[str] = []

        def newer(a: Installed) -> str:
            u = wanted[a.identifier]
            app = self.catalog.app(u.source.id, a.original)
            try:
                ident = library.download(task, u.version.url, updates.expected(app, u.version))
            except Cancelled:
                task.check()  # raises if the whole task was stopped
                raise UserError("its file was not the promised one") from None
            held.append(ident)
            a.source, a.released = u.source.url, u.version.date
            return ident
        try:
            done = refresh.run(self.app, task, list(wanted), newer)
        finally:
            library.let_go(held)
        return {"text": done.line(time.time(), "updated"), "complete": not done.skipped}
