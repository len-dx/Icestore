"""Apps that sign or run other apps themselves: SideStore, AltStore, StikDebug and LiveContainer. They need their own
app group, and some use Icestore's certificate and pairing file. Those are only given after the user agreed."""

import plistlib
from dataclasses import dataclass
from typing import TYPE_CHECKING

from icestore.apple import identity
from icestore.core import log
from icestore.core.tasks import Button, Cancelled, DeviceError, Question, Task, UserError
from icestore.core.types import BundleNeed, SigningIdentity
from icestore.device.afc import Afc
from icestore.device.record import PairingRecord
from icestore.device.service import ServiceError
from icestore.device.session import Session
from icestore.sign import signer
from icestore.sign.ipa import Ipa

from .connection import Connection
from .registry import Installed

if TYPE_CHECKING:
    from icestore.app import App

SIDESTORE = "com.SideStore.SideStore"
ALTSTORE = "com.rileytestut.AltStore"
CERTIFICATE = "ALTCertificate.p12"
SHARE = "share_certificate"  # the user's answer, among the app's options
MAX_PREFERENCES = 1 << 20
CONTROL = ("Whoever has it can install and control apps on this device as if it were their own computer. %s keeps it on "
           "this device.")


@dataclass
class Partner:
    kind: str
    name: str
    begins: str               # its identifier
    group: str = ""           # the app group its code looks for
    signs: str = ""           # the bundle that signs apps with a certificate it finds in itself
    pairing: tuple[str, ...] = ()
    preferences: str = ""     # where it notes how to connect to the device
    hosts: bool = False       # runs other apps inside


_FILES = ("ALTPairingFile.mobiledevicepairing", "PairingFile_RemoteRP.plist")
ALL = [
    Partner("livecontainer+sidestore", "LiveContainer", "com.kdt.livecontainer", "group." + SIDESTORE, SIDESTORE,
            tuple("/Documents/SideStore/Documents/" + f for f in _FILES),
            "/Documents/SideStore/Library/Preferences/%s.plist" % SIDESTORE, True),
    Partner("livecontainer", "LiveContainer", "com.kdt.livecontainer", "group.com.kdt.livecontainer", hosts=True),
    Partner("sidestore", "SideStore", SIDESTORE, "group." + SIDESTORE, SIDESTORE,
            tuple("/Documents/" + f for f in _FILES), "/Library/Preferences/%s.plist"),
    Partner("altstore", "AltStore", ALTSTORE, "group." + ALTSTORE, ALTSTORE, ("/Documents/ALTPairingFile.plist",)),
    Partner("stikdebug", "StikDebug", "com.stik.", pairing=("/Documents/pairingFile.plist",))]


def find(ipa: Ipa) -> Partner | None:
    """What this app is, if it is one of them. Test versions with other identifiers read none of our files."""
    original = ipa.main.identifier
    with_store = any(b.kind == "framework" and b.identifier == SIDESTORE for b in ipa.bundles())
    for p in ALL:
        if original.startswith(p.begins) and ".Beta" not in original and (with_store or "+" not in p.kind):
            return p
    return None


def of(app: Installed) -> Partner | None:
    return next((p for p in ALL if p.kind == app.kind), None)


def needs(ipa: Ipa, options: signer.Options) -> list[BundleNeed]:
    """What to ask Apple for. These apps come signed for nobody, so their group is not in them."""
    result, partner = signer.needs(ipa, options), find(ipa)
    if partner and partner.group:
        result[0].groups = [partner.group, *(g for g in result[0].groups if g != partner.group)]
    return result


# the certificate


def ask_to_share(task: Task, partner: Partner) -> bool:
    """Before signing: the certificate then goes into the app."""
    store = "SideStore inside LiveContainer" if partner.hosts else partner.name
    answer = task.ask(Question(
        "Share your certificate with %s?" % partner.name,
        "%s signs apps itself. With Icestore's certificate both can work side by side. Without it, it makes one of its own, "
        "and a free Apple ID has room for few: apps signed with the replaced one stop working.\n"
        "The certificate and its key let %s sign apps in your name." % (store, partner.name),
        buttons=[Button("yes", "Share"), Button("no", "Do not share", "plain"), Button("cancel", "Cancel", "plain")]))
    if answer["button"] == "cancel":
        raise Cancelled
    return answer["button"] == "yes"


def additions(partner: Partner | None, options: dict, who: SigningIdentity, udid: str) -> signer.Additions:
    """What goes into which bundle, by its original identifier."""
    if not partner or not partner.signs or not options.get(SHARE):
        return {}
    if not who.machine_id or not who.serial:
        log.line("partners: Apple did not name the certificate's machine, so it cannot be shared")
        return {}
    info = {"ALTCertificateID": who.serial}
    if partner.kind == "altstore":
        info["ALTDeviceID"] = udid
    return {partner.signs: (info, {CERTIFICATE: identity.export_p12(who, who.machine_id)})}


# the pairing file


def give_pairing(app: "App", task: Task, a: Installed) -> dict:
    partner = of(a)
    if not partner or not partner.pairing:
        raise UserError("%s does not use a pairing file." % a.name)
    if not app.device.record:
        raise UserError("Pair Icestore with this device first.", "setup")
    answer = task.ask(Question(
        "Give %s the pairing file?" % a.name, "%s needs it to reach this device without a computer.\n%s" % (
            a.name, CONTROL % a.name),
        buttons=[Button("ok", "Give it"), Button("cancel", "Not now", "plain")]))
    if answer["button"] != "ok":
        raise Cancelled
    with Connection(app, task) as connection:
        session = connection.for_device()
        task.step("pairing-file", "Giving %s the pairing file" % a.name)
        place_pairing(session, a.identifier, partner, app.device.record)
    return {"text": "%s has the pairing file. Close and reopen it if it is open." % a.name}


def place_pairing(session: Session, identifier: str, partner: Partner, record: PairingRecord) -> None:
    data = record.to_plist(with_peer=False)
    with Afc.container(session, identifier, documents=False) as files:
        for path in partner.pairing:
            _folders(files, path)
            files.write(path, data)
        if partner.preferences:
            path = partner.preferences.replace("%s", identifier)
            _folders(files, path)
            files.write(path, plistlib.dumps({**read_plist(files, path), "isPairingReset": False,
                                              "activePairingProtocol": "rppairing"}))
    log.line("partners: the pairing file is in %s" % identifier)


def _folders(files: Afc, path: str) -> None:
    parts = path.strip("/").split("/")[:-1]
    for n in range(1, len(parts) + 1):
        try:
            files.mkdir("/" + "/".join(parts[:n]))
        except ServiceError:  # it is there already; if not, writing the file tells
            pass


def read_plist(files: Afc, path: str) -> dict:
    """Empty when the file is missing or cannot be read."""
    try:
        value = plistlib.loads(files.read_file(path, MAX_PREFERENCES))
    except ServiceError:
        return {}
    except DeviceError:
        raise
    except Exception:  # plistlib lets many kinds through
        return {}
    return value if isinstance(value, dict) else {}
