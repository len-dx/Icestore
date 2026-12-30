"""Installs an app: everything with Apple first, then signing, then the device.

`task.args` says what to do, `task.keep` how far it got. Both are on disk, so after iOS stopped Icestore a
finished signing is used again, and an app that was already handed over is looked for before it is sent again."""

import hashlib
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from icestore.apple import appids, identity
from icestore.apple.portal import AppId, Portal, Team
from icestore.core import der, log
from icestore.core.tasks import Button, Cancelled, DeviceError, Question, Task, UserError
from icestore.core.types import BundleNeed, SigningIdentity
from icestore.device import apps
from icestore.device.apps import InstallFailed, InstallUnknown
from icestore.sign import signer
from icestore.sign.ipa import ENCRYPTED, Ipa, peek
from icestore.sign.profile import read as read_profile

from . import options as choices
from . import partners
from .connection import Connection
from .registry import Installed, encode
from .registry import read as read_record

if TYPE_CHECKING:
    from icestore.app import App

SIGNED = "signed"
OWN = "own-install.json"  # there while Icestore replaces itself, which ends it
SPACE = 2.5            # the signed file, its copy on the device, and the installed app
CONFIRM_FOR = 90
TRUST = ("If iOS says that the developer is not trusted: Settings, General, VPN & Device Management, your Apple ID, "
         "Trust. That needs the internet once.")


@dataclass
class Given:
    """What Apple gave for one app."""

    team: Team
    identity: SigningIdentity
    provisions: dict[str, appids.Provision]


class Developer:
    """One Apple ID during one task. What is the same for all apps is asked once."""

    def __init__(self, app: "App", task: Task, connection: Connection, account_id: str):
        self._app, self._task, self._connection = app, task, connection
        self.account_id = account_id
        self.portal: Portal = app.account.portal(task, account_id)
        self._ready: tuple[Team, SigningIdentity] | None = None

    def get(self, needs: list[BundleNeed], single: bool, main: str | None, team_id: str = "") -> Given:
        """`team_id`: the team that already signed this app."""
        if not self._ready or team_id not in ("", self._ready[0].id):
            self._ready = self._prepare(team_id)
        team, who = self._ready
        self._task.check()
        return Given(team, who, appids.ensure(self.portal, team, needs, single, main))

    def _prepare(self, team_id: str) -> tuple[Team, SigningIdentity]:
        device = self._app.device
        team = next((t for t in self.portal.teams() if t.id == team_id), None) if team_id else None
        if team_id and not team:
            raise UserError("This Apple ID does not belong to the app's developer team any more.")
        team = team or self._app.account.team(self.portal, self._task)
        if not device.udid:  # only after a pairing file was imported and never used
            self._connection.for_device()
            self._connection.for_apple()
        if self.portal.add_device(team.id, device.udid, device.name):
            log.line("install: this device is new to the team")
        return team, identity.ensure(self.portal, team, self._app.store, self._task.ask)


def _save_ipa(app: "App", task: Task) -> dict:
    file = signed_file(app, task.keep)
    if not file:
        raise UserError("The signed IPA could not be verified.")
    task.step("export", "Saving signed IPA")
    place = app.host.save("Icestore-%s.ipa" % task.id, file)
    return {"text": "Signed IPA saved as %s. Keep it private." % place}


def manual(app: "App", task: Task) -> dict:
    """Use a matching, unexpired supplied profile for each retained bundle."""
    forget(app, task.keep)
    data, password, files = app.library.credentials(task)
    who = identity.standalone(data, password)
    del data, password
    try:
        profiles = [(read_profile(raw), raw) for raw in files]
    except (ValueError, TypeError) as e:
        raise UserError("Could not read a provisioning profile.") from e
    if not task.args["export"] and not app.device.record:
        raise UserError("Pair this device before installing.", "setup")
    if not task.args["export"] and not app.device.udid:
        with Connection(app, task) as connection:
            connection.for_device()
        if not app.device.udid:
            raise UserError("Check pairing before installing with a profile.")
    args = task.args
    path = app.library.shelf.path(args["ipa"])
    if not path:
        raise UserError("Choose the app file again.")
    enough_space(app, path)
    args["options"].pop(partners.SHARE, None)
    options = choices.build(args["options"], app.library.shelf)
    try:
        with Ipa(path) as ipa:
            needs = signer.needs(ipa, options)
            targets = appids.targets(needs, who.team_id, options.identifier or ipa.main.identifier)
            provisions = {}
            for need in needs:
                target = targets[need.original]
                matches = []
                for p, raw in profiles:
                    full = who.team_id + "." + target
                    if p.team != who.team_id or who.cert_der not in p.certificates or not p.created <= time.time() < p.expires:
                        continue
                    if not args["export"] and p.devices and app.device.udid and app.device.udid not in p.devices:
                        continue
                    if p.app_id == full or (p.app_id.endswith("*") and full.startswith(p.app_id[:-1])):
                        matches.append((p, raw))
                if not matches:
                    raise UserError("No matching valid profile for %s. Check the certificate, bundle ID and device." % target)
                p, raw = max(matches, key=lambda pair: (not pair[0].app_id.endswith("*"),
                                                        len(pair[0].app_id.rstrip("*")), pair[0].expires))
                provisions[need.original] = appids.Provision(target, AppId(p.uuid, target, p.name), raw,
                    p.entitlements.get(signer.APP_GROUPS, []))
            given = Given(Team(who.team_id, "", False), who, provisions)
            record = Installed("", ipa.main.identifier, "", "", "", "", who.team_id, who.serial, 0,
                               [asdict(n) for n in needs], options=args["options"], ipa=args["ipa"],
                               source=args.get("source", ""), released=(args.get("promised") or {}).get("date") or 0,
                               kind=partner.kind if (partner := partners.find(ipa)) else "",
                               more={"manual_signing": True,
                               "certificate_expiry": der.cert_info(who.cert_der).not_after.timestamp()})
            make(app, task, ipa, options, given, record, task.keep)
        if args["export"]:
            saved = _save_ipa(app, task)
            saved["text"] += "\nCertificate expires %s. Earliest profile expires %s." % (
                day(record.more["certificate_expiry"]), day(min(p["expires"] for p in record.profiles.values())))
            return saved
        with Connection(app, task) as connection:
            deliver(app, task, connection, record, task.keep)
        return {"text": "%s installed. Sign again manually before %s." % (record.name, day(record.expires))}
    finally:
        forget(app, task.keep)


def export(app: "App", task: Task) -> dict:
    """Provision normally, but never embed partner credentials or send the IPA to the device."""
    task.args["options"].pop(partners.SHARE, None)
    with Connection(app, task) as connection:
        try:
            forget(app, task.keep)
            _sign(app, task, connection)
            return _save_ipa(app, task)
        finally:
            forget(app, task.keep)


def run(app: "App", task: Task) -> dict:
    """`task.args`: ipa, options, account, source."""
    if not app.device.record:
        raise UserError("Pair Icestore with this device first.", "setup")
    with Connection(app, task) as connection:
        again = True
        try:
            while True:
                try:
                    done = _once(app, task, connection)
                    break
                except InstallFailed as e:
                    alone = len(task.keep["app"]["needs"]) < 2
                    forget(app, task.keep)
                    if alone or not _without_extensions(task, e):
                        raise
                except DeviceError as e:  # such as the VPN going off; what is signed is used again
                    if not again:
                        raise
                    log.line("install: once more after %s" % e)
                    again = False
                    connection.release()
        finally:  # only iOS stopping Icestore leaves it for the next run
            forget(app, task.keep)
    text = "%s is installed and works until %s." % (done.name, day(done.expires))
    if done.options.get("increased_memory"):
        entitlements = dict(done.profiles.get(done.identifier, {}).get("entitlements", {}))
        for key in done.options.get("omit", []):
            entitlements.pop(key, None)
        text += "\nHigher memory limit granted." if entitlements.get(signer.MEMORY) is True else \
            "\nApple did not grant a higher memory limit. The app uses the standard limit."
        if entitlements.get(signer.EXTENDED_ADDRESSING) is True:
            text += " Extended virtual addressing enabled."
    if not any(a.team_id == done.team_id and a.identifier != done.identifier for a in app.library.registry.all()):
        text += "\n" + TRUST
    return {"text": text, "installed": done.identifier}


def _without_extensions(task: Task, e: InstallFailed) -> bool:
    o = task.args["options"]
    if e.code not in ("ApplicationVerificationFailed", "APIInternalError", "PackageInspectionFailed") or \
            o.get("extensions") == "drop":
        return False
    answer = task.ask(Question("Try without the extensions?", "%s\nOften one of the app's extensions is the reason, such as "
                               "a widget or keyboard. The app itself works without them." % e.text,
                               buttons=[Button("ok", "Leave them out"), Button("cancel", "Stop", "plain")]))
    if answer["button"] != "ok":
        return False
    o["extensions"] = "drop"
    return True


def _once(app: "App", task: Task, connection: Connection) -> Installed:
    if not signed_file(app, task.keep):
        forget(app, task.keep)
        _sign(app, task, connection)
    return deliver(app, task, connection, Installed(**task.keep["app"]), task.keep)


def _sign(app: "App", task: Task, connection: Connection) -> None:
    args, shelf = task.args, app.library.shelf
    task.step("read", "Reading the app")
    path = shelf.path(args["ipa"])
    if not path:
        raise UserError("The app's file is gone. Choose it again.")
    about = peek(path)
    if about.encrypted:
        raise UserError(ENCRYPTED)
    enough_space(app, path)
    options = choices.build(args["options"], shelf)
    with Ipa(path) as ipa:
        needs, partner = partners.needs(ipa, options), partners.find(ipa)
        if partner and partner.signs and partners.SHARE not in args["options"] and app.page and not args.get("export"):
            args["options"][partners.SHARE] = partners.ask_to_share(task, partner)
        connection.for_apple()
        task.step("apple", "Asking Apple for permission")
        developer = Developer(app, task, connection, args["account"] or app.account.current(task).id)
        given = developer.get(needs, options.single_app_id, options.identifier)
        icon = args["options"].get("icon") or {}
        record = Installed(
            "", ipa.main.identifier, "", "", "", developer.account_id, given.team.id, given.identity.serial, 0,
            [asdict(n) for n in needs], options=args["options"], ipa=args["ipa"], source=args.get("source") or "",
            released=(args.get("promised") or {}).get("date") or 0,
            icon=icon.get("120") or keep_icon(app, about.icon), kind=partner.kind if partner else "")
        make(app, task, ipa, options, given, record, task.keep)


def keep_icon(app: "App", icon: bytes | None) -> str:
    if not icon:
        return ""
    app.store.write("icon.part", icon)
    return app.library.shelf.add(app.store.path("icon.part"), "icon.png")


def make(app: "App", task: Task, ipa: Ipa, options: signer.Options, given: Given, record: Installed, keep: dict) -> None:
    """Signs, and notes in `keep` what is to be sent."""
    task.step("sign", "Signing %s" % (options.name or ipa.main.name))
    out = app.store.path(SIGNED, "%s-%d.ipa" % (task.id, time.monotonic_ns()))
    out.parent.mkdir(parents=True, exist_ok=True)
    groups = given.provisions[ipa.main.identifier].groups
    done = signer.sign(ipa, options, given.identity, {k: (p.identifier, p.profile) for k, p in given.provisions.items()},
                       {"ALTAppGroups": groups} if groups else {}, out, task.progress,
                        {} if task.args.get("export") or record.more.get("manual_signing") else
                       partners.additions(partners.find(ipa), record.options, given.identity, app.device.udid))
    record.identifier, record.name, record.version, record.build = done.identifier, done.name, done.version, done.build
    record.more["permissions"] = sorted(k for k in ipa.main.info if k.startswith("NS") and k.endswith("UsageDescription"))
    record.more["source_version"] = ipa.main.version
    record.more["source_build"] = ipa.main.build
    provided(record, given)
    with open(out, "rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    keep.update(app=asdict(record), file=out.name, sha256=digest)
    task.step("signed", "%s is signed" % record.name)


def provided(record: Installed, given: Given) -> None:
    """Notes the profiles the app now has."""
    record.profiles, record.groups = {}, given.provisions[record.original].groups
    for p in given.provisions.values():
        profile = read_profile(p.profile)
        record.profiles[p.app_id.identifier] = {"uuid": profile.uuid, "expires": profile.expires,
                                                "entitlements": plain(profile.entitlements)}
    record.expires = min(p["expires"] for p in record.profiles.values())
    if record.more.get("manual_signing"):
        record.expires = min(record.expires, record.more["certificate_expiry"])


def plain(value):
    """Only what JSON can hold."""
    if isinstance(value, dict):
        return {str(k): plain(v) for k, v in value.items()}
    if isinstance(value, list):
        return [plain(v) for v in value]
    return value if value is None or isinstance(value, (bool, int, float, str)) else str(value)


def deliver(app: "App", task: Task, connection: Connection, record: Installed, keep: dict) -> Installed:
    """The device half."""
    file, registry = signed_file(app, keep), app.library.registry
    own = record.identifier == app.host.own_identifier
    session = connection.for_device()
    before = next((a for a in apps.installed(session) if a.identifier == record.identifier), None)
    if not ("before" in keep and _landed(session, record, keep["before"])):
        if before and not registry.get(record.identifier):
            _ask_to_replace(task, record)
        if own:
            app.store.write_json(OWN, {"app": encode(record), "task": task.id})
        try:
            _send(task, connection, record, file, keep, before.path if before else "")
        finally:
            if own:
                app.store.remove(OWN)
    now = next((a for a in apps.installed(connection.for_device()) if a.identifier == record.identifier), None)
    record.signer, record.installed_at = now.signer if now else "", time.time()
    old = registry.get(record.identifier)
    record.more = {**(old.more if old else {}), **record.more}
    if record.account_id:
        record.more.pop("manual_signing", None)
        record.more.pop("certificate_expiry", None)
    registry.put(record)
    forget(app, keep)
    app.library.tidy()
    return record


def finish_own(app: "App") -> None:
    """After Icestore replaced itself: the profile of the running app tells whether that worked."""
    saved = app.store.read_json(OWN, None)
    if not isinstance(saved, dict):
        return
    record = read_record(saved.get("app"))
    if not record or not app.host.own_identifier or record.identifier != app.host.own_identifier:
        app.store.remove(OWN)
        return
    try:
        uuid = read_profile(app.host.own_profile()).uuid
    except ValueError:
        uuid = ""
    if uuid and any(isinstance(p, dict) and p.get("uuid") == uuid for p in record.profiles.values()):
        record.installed_at = time.time()
        app.library.registry.put(record)
        for task in app.tasks.interrupted():
            if task["id"] == saved.get("task"):
                app.tasks.forget(task["id"])
        log.line("install: Icestore replaced itself")
    else:
        log.line("install: Icestore did not replace itself")
    app.store.remove(OWN)
    app.library.sweep()


def _send(task: Task, connection: Connection, record: Installed, file: Path, keep: dict, before: str) -> None:
    session = connection.for_device()
    task.step("send", "Copying %s to the device" % record.name)
    remote = apps.upload(session, file, task.progress)
    keep["before"] = before
    task.step("install", "Installing %s" % record.name)

    def progress(done: int, total: int) -> None:
        task.percent = done * 100 // total  # without a chance to stop: iOS would go on anyway
    try:
        apps.install(session, remote, progress)
    except InstallUnknown as e:
        log.line("install: %s" % e)
        task.step("confirm", "Checking whether %s was installed" % record.name)
        _confirm(connection, record, before)


def _confirm(connection: Connection, record: Installed, before: str) -> None:
    end = time.monotonic() + CONFIRM_FOR
    while True:
        try:
            if _landed(connection.for_device(), record, before):
                return
        except DeviceError as e:
            log.line("confirm: %s" % e)
        if time.monotonic() > end:
            raise UserError("iOS did not say whether %s was installed. If it is not on the Home Screen, try again."
                            % record.name, "log")
        time.sleep(3)


def _landed(session, record: Installed, before: str) -> bool:
    return apps.landed(session, record.identifier, record.version, record.build, before)


def _ask_to_replace(task: Task, record: Installed) -> None:
    answer = task.ask(Question(
        "Replace %s?" % record.name, "An app with the identifier %s is on this device already, installed by another tool. "
        "Icestore takes it over; its data stays. If iOS refuses, delete that app first, which deletes its data."
        % record.identifier, buttons=[Button("ok", "Replace"), Button("cancel", "Cancel", "plain")]))
    if answer["button"] != "ok":
        raise Cancelled


def signed_file(app: "App", keep: dict) -> Path | None:
    """The signed app, if it is still there unchanged."""
    if not isinstance(keep.get("file"), str) or not isinstance(keep.get("app"), dict):
        return None
    path = app.store.path(SIGNED, keep["file"])
    try:
        with open(path, "rb") as f:
            return path if hashlib.file_digest(f, "sha256").hexdigest() == keep.get("sha256") else None
    except OSError:
        return None


def forget(app: "App", keep: dict) -> None:
    if isinstance(keep.get("file"), str):
        app.store.path(SIGNED, keep["file"]).unlink(missing_ok=True)
        for k in ("file", "sha256", "app", "before"):
            keep.pop(k, None)


def enough_space(app: "App", path: Path) -> None:
    need, free = int(path.stat().st_size * SPACE), app.store.free_bytes()
    if free < need:
        raise UserError("Not enough free space: this needs %s, and %s are free." % (
            choices.megabytes(need), choices.megabytes(free)))


def day(when: float) -> str:
    return time.strftime("%A, %d %B, %H:%M", time.localtime(when))
