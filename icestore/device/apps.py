"""Installs, lists and deletes apps and provisioning profiles on the device."""

import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from icestore.core import log
from icestore.core.tasks import DeviceError, UserError

from .afc import EXISTS, NO_SPACE, Afc, AfcError
from .service import Plist, ServiceError
from .session import Session
from .tcp import ConnectionLost

INSTALLER = "com.apple.mobile.installation_proxy.shim.remote"
PROFILES = "com.apple.misagent.shim.remote"
FOLDER = "PublicStaging"
OURS = "icestore-"
WAIT = 300  # iOS says nothing for a long time while it checks a large app
FULL = "This device has no free space for the app. Free some space and try again."
KNOWN = {
    "ApplicationVerificationFailed": "iOS did not accept the app's signature. Try again; if it happens again, make a "
                                     "new certificate in Settings.",
    "DeviceOSVersionTooLow": "This app needs a newer iOS version.",
    "IncorrectArchitecture": "This app is not made for this device.",
    "DeviceFamilyNotSupported": "This app is not made for this kind of device.",
    "MismatchedApplicationIdentifierEntitlement":
        "An app with the same identifier but from another developer account is installed. Delete that one first.",
    "MaximumInstalledApps": "A free Apple ID allows 3 sideloaded apps at a time. Delete one and try again."}


class InstallFailed(UserError):
    def __init__(self, code: str, text: str):
        super().__init__(text, "log")
        self.code = code


class InstallUnknown(DeviceError):
    """The app was handed over, but iOS did not say how it ended. It may still be at work."""


@dataclass
class DeviceApp:
    identifier: str
    name: str
    version: str
    build: str
    signer: str
    path: str  # new after every installation


def installed(session: Session) -> list[DeviceApp]:
    keys = ["CFBundleIdentifier", "CFBundleDisplayName", "CFBundleName", "CFBundleShortVersionString",
            "CFBundleVersion", "SignerIdentity", "Path"]
    found = []
    with Plist.open(session, INSTALLER) as s:
        s.send({"Command": "Browse", "ClientOptions": {"ApplicationType": "User", "ReturnAttributes": keys}})
        while True:
            answer = s.receive()
            if "Error" in answer:
                raise ServiceError("the apps were not listed: %s" % answer["Error"])
            for app in answer.get("CurrentList") or []:
                identifier, shown, name, version, build, signer, path = (str(app.get(k) or "") for k in keys)
                found.append(DeviceApp(identifier, shown or name or identifier, version, build, signer, path))
            if answer.get("Status") == "Complete":
                return found


def upload(session: Session, ipa: Path, progress: Callable[[int, int], None]) -> str:
    """Copies the app to the device and returns the place there. `progress` may raise to stop."""
    clean(session)
    remote = "%s/%s%s.ipa" % (FOLDER, OURS, secrets.token_hex(6))
    try:
        with Afc.open(session) as afc:
            try:
                afc.mkdir(FOLDER)
            except AfcError as e:
                if e.code != EXISTS:
                    log.line("install: folder: %s" % e)
            afc.write_file(remote, ipa, progress)
        return remote
    except ConnectionLost:
        raise
    except AfcError as e:
        clean(session)
        if e.code == NO_SPACE:
            raise UserError(FULL) from e
        raise
    except BaseException:
        clean(session)
        raise


def install(session: Session, remote: str, progress: Callable[[int, int], None] = lambda done, total: None) -> None:
    """Raises InstallFailed, or InstallUnknown: then `landed` tells. It cannot be stopped half-way."""
    sure = True
    try:
        with Plist.open(session, INSTALLER) as s:
            sure = False
            s.send({"Command": "Install", "PackagePath": remote, "ClientOptions": {"PackageType": "Developer"}})
            _until_done(s, progress)
            sure = True
    except InstallFailed:
        sure = True
        raise
    except DeviceError as e:
        if sure:
            raise
        raise InstallUnknown("no answer to the installation: %s" % e) from e
    finally:
        if sure:
            clean(session)


def _until_done(s: Plist, progress: Callable[[int, int], None] = lambda done, total: None) -> None:
    status = None
    while True:
        answer = s.receive(WAIT)
        if "Error" in answer:
            raise _failed(str(answer["Error"]), str(answer.get("ErrorDescription") or ""))
        if answer.get("Status") != status:
            status = answer.get("Status")
            log.line("install: %s" % status)
        if status == "Complete":
            return
        percent = answer.get("PercentComplete")
        if type(percent) is int:
            progress(percent, 100)


def _failed(code: str, text: str) -> InstallFailed:
    log.line("install: %s: %s" % (code, text))
    if "maximum number of installed" in text or "MaximumInstalled" in text:
        code = "MaximumInstalledApps"
    if "free space" in text.lower() or "disk space" in text.lower() or code == "InsufficientStorage":
        return InstallFailed(code, FULL)
    return InstallFailed(code, KNOWN.get(code) or "iOS did not do it: %s" % (text or code))


def landed(session: Session, identifier: str, version: str, build: str, before: str) -> bool:
    """Whether the installation of this version took place after all. `before`: the app's path until then, or ""."""
    now = next((a for a in installed(session) if a.identifier == identifier), None)
    return now is not None and (now.version, now.build) == (version, build) and now.path != before


def uninstall(session: Session, identifier: str) -> None:
    with Plist.open(session, INSTALLER) as s:
        s.send({"Command": "Uninstall", "ApplicationIdentifier": identifier})
        _until_done(s)


def clean(session: Session) -> None:
    """Removes what Icestore left on the way, also from an earlier run."""
    try:
        with Afc.open(session) as afc:
            for name in afc.list(FOLDER):
                if name.startswith(OURS):
                    afc.remove("%s/%s" % (FOLDER, name))
    except DeviceError as e:
        log.line("install: not cleaned up: %s" % e)


def install_profile(session: Session, data: bytes) -> None:
    _profiles(session, {"MessageType": "Install", "Profile": data}, "installed")


def remove_profile(session: Session, uuid: str) -> None:
    _profiles(session, {"MessageType": "Remove", "ProfileID": uuid}, "removed")


def profiles(session: Session) -> list[bytes]:
    found = _profiles(session, {"MessageType": "CopyAll"}, "listed").get("Payload") or []
    return [p for p in found if isinstance(p, bytes)]


def _profiles(session: Session, message: dict, done: str) -> dict:
    with Plist.open(session, PROFILES) as s:
        answer = s.ask({**message, "ProfileType": "Provisioning"})
    if answer.get("Status") != 0:
        raise ServiceError("the profile was not %s: error %s" % (done, answer.get("Status")))
    return answer
