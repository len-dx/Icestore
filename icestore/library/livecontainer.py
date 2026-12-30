"""LiveContainer runs apps inside itself, so they need no place among the three apps of a free Apple ID."""

import base64
import plistlib
import random
import secrets
import uuid
from dataclasses import dataclass
from typing import TYPE_CHECKING
from urllib.parse import quote

from icestore.apple import identity
from icestore.core import log
from icestore.core.tasks import Button, Cancelled, Field, Question, Task, UserError
from icestore.device.afc import Afc
from icestore.device.service import ServiceError

from .connection import CANCEL, Connection
from .partners import of, read_plist
from .registry import Installed

if TYPE_CHECKING:
    from icestore.app import App

APPS = "/Documents/Applications"
DATA = "/Documents/Data/Application"
ABOUT = "LCAppInfo.plist"
KEYCHAINS = 128       # LiveContainer shares its keychain among so many
GIVEN = "certificate_given"  # in Installed.more: the serial of what LiveContainer has
NOT_OPEN = "LiveContainer did not open. Check that it opens by itself, then try again."


@dataclass
class Guest:
    folder: str
    identifier: str
    name: str
    version: str


def installed(app: "App") -> Installed | None:
    """The first LiveContainer: its links reach only one."""
    return next((a for a in app.library.registry.all() if (p := of(a)) and p.hosts), None)


def multiple(app: "App") -> bool:
    return sum(1 for a in app.library.registry.all() if (p := of(a)) and p.hosts) > 1


# links


def install_link(url: str) -> str:
    return "livecontainer://install?url=" + quote(url, "")


def certificate_link(p12: bytes, password: str) -> str:
    return "livecontainer://certificate?cert=%s&password=%s" % (
        quote(base64.b64encode(p12).decode(), ""), quote(password, ""))


def launch_link(folder: str) -> str:
    return "livecontainer://livecontainer-launch?bundle-name=" + quote(folder, "")


def outdated(a: Installed) -> bool:
    """Whether it has a certificate that Icestore does not use any more."""
    return a.more.get(GIVEN) not in (None, a.cert_serial)


def give_certificate(app: "App", task: Task, a: Installed) -> dict:
    """iOS does not say which app opens a link, hence the warning."""
    if multiple(app) or app.host.name == "a-shell" or app.host.own_identifier:
        raise UserError("Export a password-protected certificate in Settings and import it in the intended instance.")
    answer = task.ask(Question(
        "Give LiveContainer your certificate?",
        "It then runs apps without JIT. The certificate and its key let LiveContainer sign apps in your name.\n"
        "It goes there through a livecontainer link. If another app on this device claims these links too, it could "
        "receive the certificate instead. Go on only if LiveContainer itself opens such links here.",
        buttons=[Button("ok", "Give it"), CANCEL]))
    if answer["button"] != "ok":
        raise Cancelled
    with Connection(app, task) as connection:
        connection.for_apple()
        task.step("certificate", "Looking for your certificate")
        who = identity.current(app.account.portal(task, a.account_id), a.team_id, app.store)
    if not who:
        raise UserError("Apple does not list Icestore's certificate any more. Refresh LiveContainer first.")
    password = secrets.token_urlsafe(12)
    log.secret(password)
    link = certificate_link(identity.export_p12(who, password), password)
    log.secret(link)
    if not app.host.open_url(link):
        raise UserError(NOT_OPEN)
    a.more[GIVEN] = who.serial
    app.library.registry.put(a)
    return {"text": "LiveContainer has the certificate. It confirms that when it opens."}


# the apps inside


def guests(files: Afc) -> list[Guest]:
    """Its own apps, without those that the user hid or locked there."""
    try:
        folders = files.list(APPS)
    except ServiceError:  # nothing was installed there yet
        return []
    found = []
    for folder in folders:
        if not folder.endswith(".app"):
            continue
        info, about = (read_plist(files, "%s/%s/%s" % (APPS, folder, n)) for n in ("Info.plist", ABOUT))

        def text(*keys: str) -> str:
            return next((info[k] for k in keys if isinstance(info.get(k), str) and info[k]), "")
        if not text("CFBundleIdentifier") or about.get("isHidden") is True or about.get("isLocked") is True:
            continue
        found.append(Guest(folder, text("CFBundleIdentifier"), text("CFBundleDisplayName", "CFBundleName") or folder[:-4],
                           text("CFBundleShortVersionString", "CFBundleVersion")))
    return sorted(found, key=lambda g: g.name.lower())


def open_guest(app: "App", task: Task, a: Installed) -> dict:
    with Connection(app, task) as connection:
        session = connection.for_device()
        task.step("guests", "Reading the apps in LiveContainer")
        with Afc.container(session, a.identifier, documents=False) as files:
            found = guests(files)
        if not found:
            raise UserError("There is no app in LiveContainer yet. Add one there, or from a source in Icestore. Hidden and "
                            "locked apps are not listed.")
        answer = task.ask(Question("Open an app in LiveContainer", "", [
            Field("app", "App", "choice", found[0].folder,
                  [(g.folder, " ".join((g.name, g.version)).strip()) for g in found])],
            [Button("jit", "Open with JIT"), Button("open", "Open", "plain"), CANCEL]))
        if answer["button"] == "cancel":
            raise Cancelled
        guest = next(g for g in found if g.folder == answer["app"])
        if answer["button"] == "open":
            if multiple(app):
                raise UserError("Several copies handle this link. Open the guest in the intended copy or use Open with JIT.")
            if not app.host.open_url(launch_link(guest.folder)):
                raise UserError(NOT_OPEN)
            return {"text": "%s is open in LiveContainer." % guest.name}
        with Afc.container(connection.for_device(), a.identifier, documents=False) as files:
            _give_data_folder(files, guest)
    return app.jit.open(task, a, ["-selected", guest.folder], guest.name, always=True)


def _give_data_folder(files: Afc, guest: Guest) -> None:
    """LiveContainer makes one when it opens an app from its own list. Opened directly, it would stop without it."""
    path = "%s/%s/%s" % (APPS, guest.folder, ABOUT)
    about = read_plist(files, path)
    if isinstance(about.get("LCDataUUID"), str) and about["LCDataUUID"]:
        return
    listed = about.get("LCContainers")
    names = [c["folderName"] for c in listed if isinstance(c, dict) and isinstance(c.get("folderName"), str)
             and c["folderName"]] if isinstance(listed, list) else []
    if not names:
        name = str(uuid.uuid4()).upper()
        for folder in (DATA.rpartition("/")[0], DATA, "%s/%s" % (DATA, name)):
            try:
                files.mkdir(folder)
            except ServiceError:
                pass
        files.write("%s/%s/LCContainerInfo.plist" % (DATA, name), _binary({
            "appIdentifier": guest.identifier, "name": name, "keychainGroupId": random.randrange(KEYCHAINS),
            "isolateAppGroup": False, "spoofIdentifierForVendor": False}))
        about["LCContainers"] = [{"folderName": name, "name": name}]
        names = [name]
    files.write(path, _binary({**about, "LCDataUUID": names[0]}))
    log.line("livecontainer: %s has a data folder now" % guest.identifier)


def _binary(value: dict) -> bytes:
    return plistlib.dumps(value, fmt=plistlib.FMT_BINARY)
