"""Renews apps before they expire. Mostly a new profile is enough; else the app is signed and installed again.
Its data stays, and so does its version, unless a newer one was asked for."""

import copy
import time
from dataclasses import asdict, dataclass, field
from typing import TYPE_CHECKING, Callable

from icestore.apple.errors import Throttled
from icestore.core import log
from icestore.core.net import NetError
from icestore.core.tasks import Button, Cancelled, DeviceError, Question, Task, UserError
from icestore.core.types import BundleNeed
from icestore.device import apps
from icestore.device.apps import DeviceApp
from icestore.sign.ipa import Ipa, peek
from icestore.sign.profile import read as read_profile

from . import options as choices
from . import partners
from .connection import Connection
from .install import Developer, Given, deliver, enough_space, forget, keep_icon, make, plain, provided
from .registry import Installed

if TYPE_CHECKING:
    from icestore.app import App

NO_FILE = "Icestore does not have its file any more. Install it again"


@dataclass
class Summary:
    refreshed: list[Installed] = field(default_factory=list)
    skipped: list[tuple[str, str]] = field(default_factory=list)  # name, why
    forgotten: list[str] = field(default_factory=list)
    next_expiry: float = 0

    def line(self, now: float, done: str = "refreshed") -> str:
        """All of it in one line, for the page and for Shortcuts."""
        n = len(self.refreshed)
        text = "No app was %s." % done if not n else "%s %s, valid for %d days." % (
            "1 app" if n == 1 else "%d apps" % n, done, max(0, round((self.next_expiry - now) / 86400)))
        if self.skipped:
            text += " Not %s: %s." % (done, "; ".join("%s (%s)" % s for s in self.skipped))
        if self.forgotten:
            text += " Not on this device any more: %s." % ", ".join(self.forgotten)
        return text


@dataclass
class _Ready:
    """What the device half needs for one app."""

    app: Installed
    old: Installed
    given: Given
    keep: dict | None = None  # the signed file, when a profile is not enough


def reason_to_sign(app: Installed, given: Given, now: float) -> str:
    """Why a new profile is not enough, or ""."""
    if app.cert_serial != given.identity.serial:
        return "the certificate is another one"
    if app.expires <= now:
        return "it has expired"
    for p in given.provisions.values():
        old = app.profiles.get(p.app_id.identifier)
        if not old or not _covers(plain(read_profile(p.profile).entitlements), old.get("entitlements")):
            return "Apple's permissions changed"
    return ""


def _covers(new, old) -> bool:
    """Whether everything the app was signed with is still allowed."""
    if isinstance(old, dict):
        return isinstance(new, dict) and all(k in new and _covers(new[k], v) for k, v in old.items())
    if isinstance(old, list):
        return isinstance(new, list) and all(v in new for v in old)
    return new == old


def run(app: "App", task: Task, identifiers: list[str] | None,
        newer: Callable[[Installed], str] | None = None) -> Summary:
    """`newer` fetches another version of an app and gives its place on the shelf."""
    wanted = [a for a in app.library.registry.all() if identifiers is None or a.identifier in identifiers]
    wanted.sort(key=lambda a: a.identifier == app.host.own_identifier)  # replacing Icestore itself ends it
    result = Summary()
    ready: list[_Ready] = []
    if not wanted:
        raise UserError("There is no app to refresh yet.")
    result.skipped.extend((a.name, "sign again with your P12 and profiles") for a in wanted if a.more.get("manual_signing"))
    wanted = [a for a in wanted if not a.more.get("manual_signing")]
    if not wanted:
        return result
    if not app.device.record:
        raise UserError("Pair Icestore with this device first.", "setup")
    try:
        with Connection(app, task) as connection:
            connection.for_apple()
            _apple_half(app, task, connection, wanted, ready, result, newer)
            if ready:
                _device_half(app, task, connection, ready, result)
    finally:
        for r in ready:
            forget(app, r.keep or {})
        app.library.let_go([r.app.icon for r in ready])
    result.next_expiry = min((a.expires for a in result.refreshed), default=0)
    log.line("refresh: %s" % result.line(time.time()))
    return result


def _apple_half(app: "App", task: Task, connection: Connection, wanted: list[Installed], ready: list[_Ready],
                result: Summary, newer: Callable[[Installed], str] | None) -> None:
    developers: dict[str, Developer] = {}
    stopped: dict[str, str] = {}  # Apple IDs that Apple does not want to hear from now
    for i, a in enumerate(wanted):
        task.step("apple", "Renewing %s" % a.name)
        task.progress(i, len(wanted))
        if a.account_id in stopped:
            result.skipped.append((a.name, stopped[a.account_id]))
            continue
        try:
            if a.account_id not in developers:
                developers[a.account_id] = Developer(app, task, connection, a.account_id)
            ready.append(_renew(app, task, developers[a.account_id], a, newer))
        except Cancelled:
            raise
        except (UserError, NetError, DeviceError, ValueError) as e:
            log.line("refresh: %s: %s: %s" % (a.identifier, type(e).__name__, e))
            why = _short(e)
            if isinstance(e, Throttled):
                stopped[a.account_id] = why
            result.skipped.append((a.name, why))


def _renew(app: "App", task: Task, developer: Developer, old: Installed,
           newer: Callable[[Installed], str] | None) -> _Ready:
    a, shelf = copy.deepcopy(old), app.library.shelf
    if newer:
        a.ipa = newer(a)
        path, options = shelf.path(a.ipa), choices.build(a.options, shelf)
        with Ipa(path) as ipa:
            previous = old.more.get("permissions")
            if isinstance(previous, list):
                added = sorted(k for k in ipa.main.info if k.startswith("NS") and k.endswith("UsageDescription")
                               and k not in previous)
                if added:
                    answer = task.ask(Question("New permissions for %s" % old.name,
                        "\n".join(f"{key[2:-16]}: {str(ipa.main.info[key])[:250]}" for key in added),
                        buttons=[Button("skip", "Skip update"), Button("ok", "Update", "plain")]))
                    if answer["button"] != "ok":
                        raise UserError("new permissions were not accepted")
            a.needs, a.original = [asdict(n) for n in partners.needs(ipa, options)], ipa.main.identifier
            a.kind = p.kind if (p := partners.find(ipa)) else ""
        if not a.options.get("icon"):
            a.icon = app.library.hold(keep_icon(app, peek(path).icon))
    given = developer.get([BundleNeed(**n) for n in a.needs], a.options.get("single_app_id") is not False, a.identifier,
                          a.team_id)
    why = "a newer version" if newer else reason_to_sign(a, given, time.time())
    if not why:
        provided(a, given)
        return _Ready(a, old, given)
    log.line("refresh: %s is signed again: %s" % (a.identifier, why))
    path = shelf.path(a.ipa)
    if not path:
        raise UserError(NO_FILE)
    enough_space(app, path)
    a.cert_serial = given.identity.serial
    keep: dict = {}
    with Ipa(path) as ipa:
        make(app, task, ipa, choices.build(a.options, shelf), given, a, keep)
    return _Ready(a, old, given, keep)


def _device_half(app: "App", task: Task, connection: Connection, ready: list[_Ready], result: Summary) -> None:
    registry = app.library.registry
    device = {d.identifier: d for d in apps.installed(connection.for_device())}
    gone = registry.reconcile([*device.values()])
    result.forgotten = [a.name for a in gone]
    for r in ready:
        a, there = r.app, device.get(r.app.identifier)
        if not there:
            continue
        try:
            if why := _changed(r.old, there):
                raise UserError(why)
            if r.keep:
                deliver(app, task, connection, a, r.keep)
            else:
                task.step("profile", "Refreshing %s" % a.name)
                _give_profiles(connection, a, r.given)
                registry.put(a)
            result.refreshed.append(a)
        except Cancelled:
            raise
        except (UserError, DeviceError) as e:
            log.line("refresh: %s: %s: %s" % (a.identifier, type(e).__name__, e))
            result.skipped.append((a.name, _short(e)))


def _changed(a: Installed, there: DeviceApp) -> str:
    """Another tool may have replaced the app. Then it is not Icestore's to change."""
    if (a.version, a.build) != (there.version, there.build) or a.signer and there.signer and a.signer != there.signer:
        return "another tool has installed it again since. Install it with Icestore to refresh it here"
    return ""


def _give_profiles(connection: Connection, a: Installed, given: Given) -> None:
    """New ones first. Then the older ones for the same App IDs go, as iOS might choose them."""
    session = connection.for_device()
    new = {}
    for data in {p.app_id.id: p.profile for p in given.provisions.values()}.values():
        apps.install_profile(session, data)
        profile = read_profile(data)
        new[profile.app_id] = profile
    try:
        for data in apps.profiles(session):
            try:
                p = read_profile(data)
            except ValueError:
                continue
            if p.app_id in new and p.team == a.team_id and p.uuid != new[p.app_id].uuid and \
                    p.created <= new[p.app_id].created:
                apps.remove_profile(session, p.uuid)
    except DeviceError as e:
        log.line("refresh: old profiles stay: %s" % e)


def _short(e: Exception) -> str:
    if isinstance(e, NetError):
        return "the connection failed"
    if isinstance(e, DeviceError):
        return "the device did not answer"
    return str(e).rstrip(".") or "it did not work"


def remove(app: "App", task: Task, identifier: str) -> dict:
    a = app.library.registry.get(identifier)
    if not a:
        raise UserError("Icestore does not know this app any more.")
    answer = task.ask(Question("Delete %s?" % a.name, "The app and all its data are deleted from this device.",
                               buttons=[Button("ok", "Delete", "danger"), Button("cancel", "Cancel", "plain")]))
    if answer["button"] == "ok" and identifier == app.host.own_identifier:
        answer = task.ask(Question(
            "This is Icestore itself", "Its sign-in, certificates, pairing and lists are deleted too, and nothing refreshes "
            "your other apps any more. Save Icestore's data in Settings first if you want to go on elsewhere.",
            buttons=[Button("cancel", "Keep Icestore"), Button("ok", "Delete Icestore", "danger")]))
    if answer["button"] != "ok":
        raise Cancelled
    with Connection(app, task) as connection:
        session = connection.for_device()
        task.step("delete", "Deleting %s" % a.name)
        if any(d.identifier == identifier for d in apps.installed(session)):
            apps.uninstall(session, identifier)
    app.library.registry.remove(identifier)
    app.library.tidy()
    return {"text": "%s is deleted." % a.name}
