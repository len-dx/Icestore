"""Apple's developer image. The device has its services for launching and debugging only while it is installed,
and forgets it when it restarts. Apple signs it for one device and one number (nonce) that the device chose.

From iOS 26.4 on it is a "cryptex", before that an image to mount."""

import hashlib
import plistlib
import re
import uuid
from pathlib import Path
from typing import Callable
from xml.parsers.expat import ExpatError

from icestore.core import log
from icestore.core.net import Client, NetError
from icestore.core.store import Store
from icestore.core.tasks import DeviceError, UserError

from .rppairing import dig
from .service import Plist, lockdown
from .session import Session
from .xpc import File, RemoteXpc, Signed

BASE = "https://raw.githubusercontent.com/doronz88/DeveloperDiskImage/main/PersonalizedImages/"
SIGNER = "https://gs.apple.com/TSS/controller?action=2"
MANIFEST = "BuildManifest.plist"
FOLDER = "ddi"
TICKET = "ddi/ticket.plist"
FIRST_CRYPTEX = (26, 4)
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")
PIECE = 256 << 10
WAIT = 300

Progress = Callable[[int, int | None], None]


class DdiError(DeviceError):
    pass


class BadImage(UserError):
    def __init__(self, why: str):
        log.line("developer image: %s" % why)
        super().__init__("Apple's developer image could not be prepared: %s." % why, "log")


class Image:
    """What both kinds have in common. `facts` is what Apple signs for: the device's numbers and its nonce."""

    remote: str
    keys: tuple[str, ...]  # its files in the manifest

    def __init__(self, store: Store):
        self._store = store

    # what the kinds do each in their own way

    def choose(self, manifest: dict) -> dict: ...

    def installed(self, session: Session) -> bool: ...

    def facts(self, session: Session, identity: dict) -> dict: ...

    def order(self, manifest: dict, identity: dict, facts: dict) -> dict: ...

    def install(self, session: Session, identity: dict, files: list[Path], ticket: bytes) -> None: ...

    # files

    def _path(self, name: str) -> Path:
        return self._store.path(FOLDER, self.remote, name)

    def _files(self, identity: dict) -> list[tuple[Path, bytes]]:
        found = []
        for key in self.keys:
            name, digest = dig(identity, "Manifest", key, "Info", "Path"), dig(identity, "Manifest", key, "Digest")
            if not isinstance(name, str) or not NAME.fullmatch(name) or not isinstance(digest, bytes) or len(digest) != 48:
                raise BadImage("its list of files is damaged")
            found.append((self._path(name), digest))
        return found

    def kept(self) -> tuple[dict, dict, list[Path]] | None:
        """The manifest, what of it counts here, and the files; None unless everything is there and whole."""
        try:
            manifest = plistlib.loads(self._path(MANIFEST).read_bytes())
            identity = self.choose(manifest)
            files = self._files(identity)
        except (OSError, ValueError, ExpatError, plistlib.InvalidFileException, AttributeError, BadImage):
            return None
        return (manifest, identity, [p for p, _ in files]) if all(_is(p, d) for p, d in files) else None

    def download(self, client: Client, progress: Progress) -> None:
        """Gets what is missing. The manifest comes anew, so that all files belong together."""
        try:
            r = client.request("GET", BASE + self.remote + "/" + MANIFEST)
            if r.status != 200:
                raise BadImage("the server answered HTTP %d" % r.status)
            try:
                files = self._files(self.choose(plistlib.loads(r.body)))
            except (ValueError, ExpatError, plistlib.InvalidFileException, AttributeError):
                raise BadImage("its list of files cannot be read") from None
            for path, digest in files:
                if _is(path, digest):
                    continue
                path.unlink(missing_ok=True)
                path.parent.mkdir(parents=True, exist_ok=True)
                client.download(BASE + self.remote + "/" + path.name, path, progress, lambda: False)
                if not _is(path, digest):
                    path.unlink(missing_ok=True)
                    raise BadImage("a file is not the one its list names")
        except NetError as e:
            raise BadImage(str(e)) from e
        self._store.write("%s/%s/%s" % (FOLDER, self.remote, MANIFEST), r.body)

    # tickets

    def ticket(self, identity: dict, facts: dict) -> bytes | None:
        """The one from last time, if it is for this device, nonce and image."""
        try:
            kept = plistlib.loads(self._store.read(TICKET) or b"")
            return kept["ticket"] if kept["for"] == self._purpose(identity, facts) else None
        except (ValueError, ExpatError, plistlib.InvalidFileException, KeyError, TypeError):
            return None

    def sign(self, client: Client, manifest: dict, identity: dict, facts: dict) -> bytes:
        """Asks Apple for a ticket and keeps it."""
        order = {"@HostPlatformInfo": "mac", "@VersionInfo": "libauthinstall-1033.0.2",
                 "@UUID": str(uuid.uuid4()).upper(), **self.order(manifest, identity, facts)}
        try:
            r = client.request("POST", SIGNER, {"Content-Type": 'text/xml; charset="utf-8"',
                                                "User-Agent": "InetURL/1.0"}, plistlib.dumps(order), 60)
        except NetError as e:
            raise BadImage("Apple's signing server: %s" % e) from e
        said, _, answer = r.body.partition(b"REQUEST_STRING=")
        if not answer:
            text = said.partition(b"MESSAGE=")[2].decode("utf-8", "replace").strip("&\r\n ")[:200]
            raise BadImage("Apple did not sign it for this device (%s)" % (text or "HTTP %d" % r.status))
        try:
            reply = plistlib.loads(answer)
            ticket = next(v for k in ("Cryptex1,Ticket", "ApImg4Ticket") if isinstance(v := reply.get(k), bytes))
        except (ValueError, ExpatError, plistlib.InvalidFileException, AttributeError, StopIteration):
            raise BadImage("Apple's answer cannot be read") from None
        self._store.write(TICKET, plistlib.dumps({"ticket": ticket, "for": self._purpose(identity, facts)}))
        return ticket

    def _purpose(self, identity: dict, facts: dict) -> dict:
        return {"image": dig(identity, "Manifest", self.keys[0], "Digest"), **facts}

    def forget(self) -> None:
        """After the device refused it, the next try begins from nothing."""
        self._store.remove(TICKET)
        self._path(MANIFEST).unlink(missing_ok=True)


def _is(path: Path, digest: bytes) -> bool:
    try:
        with open(path, "rb") as f:
            return hashlib.file_digest(f, "sha384").digest() == digest
    except OSError:
        return False


def _number(d: dict, key: str) -> int:
    value = d.get(key)
    try:
        number = int(value, 0) if isinstance(value, str) else value
    except ValueError:
        number = None
    if type(number) is not int or number < 0:
        raise BadImage("%s is missing" % key)
    return number


class Cryptex(Image):
    remote = "Xcode_iOS_DDI_Cryptex"
    keys = ("Cryptex1,GenericDmg", "Cryptex1,GenericTrustCache", "Cryptex1,CryptexInfoPlist", "Cryptex1,GenericVolume")
    service = "com.apple.security.cryptexd.remote"
    names = ("image", "trustcache", "info", "volumehash")

    def choose(self, manifest: dict) -> dict:
        for i in manifest.get("BuildIdentities") or []:
            if str(dig(i, "Info", "Variant")).endswith("Developer Disk Image Cryptex"):
                return i
        raise BadImage("its list has none for this iOS")

    def _ask(self, session: Session, routine: str, arguments: dict, files: list[tuple[int, Path | bytes]] = ()):
        x = RemoteXpc(session.connect(self.service))
        try:
            x.send({"routine": routine, "argv": arguments}, reply=True)
            for number, file in files:
                x.send_file(number, _pieces(file))
            reply = x.receive(WAIT)
        finally:
            x.close()
        problem = dig(reply, "cferr", "cferr_userinfo", "NSLocalizedDescription") or reply.get("cferr") or reply.get("error")
        if problem:
            raise DdiError("cryptexd, %s: %s" % (routine, problem))
        return reply.get("argv")

    def installed(self, session: Session) -> bool:
        listed = dig(self._ask(session, "copy-installed", {}), "remote-cryptex-array")
        return any(dig(c, "remote-cryptex-identifier") == "com.apple.MobileAsset.DDI" for c in listed or [])

    def facts(self, session: Session, identity: dict) -> dict:
        chip = self._ask(session, "read-personalization-id", {})
        numbers = [dig(chip, "img4_chip_" + k) for k in ("chip", "ecid", "cpro")]
        if not all(isinstance(n, int) for n in numbers):
            raise DdiError("cryptexd did not say what chip this is")
        blob = dig(self._ask(session, "get-nonce", {"nonce-domain-handle": _number(identity, "Cryptex1,NonceDomain")}), "nonce")
        # Two bytes, the nonce in a field of fixed length, and at the end how much of it counts.
        size = int.from_bytes(blob[-4:], "little") if isinstance(blob, bytes) else 0
        if not size or len(blob) < size + 6:
            raise DdiError("cryptexd gave no nonce")
        log.secret(str(numbers[1]))
        return {"chip": numbers[0], "ecid": numbers[1], "production": bool(numbers[2]), "nonce": blob[2:2 + size]}

    def order(self, manifest: dict, identity: dict, facts: dict) -> dict:
        order = {"@Cryptex1,Ticket": True, "Cryptex1,UniqueTagList": b"", "Cryptex1,Nonce": facts["nonce"],
                 "Cryptex1,ProductionMode": facts["production"],
                 "Cryptex1,UDID": facts["chip"].to_bytes(8, "big") + facts["ecid"].to_bytes(8, "big")}
        for key in ("ChipID", "ProductClass"):
            order["Cryptex1," + key] = _number(identity, "Cryptex1," + key)
        for key in ("Type", "SubType", "UseProductClass", "NonceDomain", "Version", "PreauthorizationVersion"):
            order["Cryptex1," + key] = _need(identity, "Cryptex1," + key)
        for key, about in identity["Manifest"].items():
            if key.startswith("Cryptex1,") and dig(about, "Info", "Personalize") is True and "Digest" in about:
                order[key] = {"Digest": about["Digest"]}
        return order

    def install(self, session: Session, identity: dict, files: list[Path], ticket: bytes) -> None:
        def value(name: str):
            return _need(identity, "Cryptex1," + name)
        parts = [*zip(self.names, files), ("im4m", ticket)]
        sent = {name: File(i + 1, len(f) if isinstance(f, bytes) else f.stat().st_size) for i, (name, f) in enumerate(parts)}
        self._ask(session, "install", {
            "auth": 0, "client-version": 3, "image-type-index": Signed(10), "nonce-persistence": 1, "persistence": 2,
            "cryptex1-properties": {
                "Cryptex1,UseProductClass": value("UseProductClass"), "MountedCryptex": False,
                "Cryptex1,SubType": _number(identity, "Cryptex1,SubType"),
                "Cryptex1,NonceDomain": _number(identity, "Cryptex1,NonceDomain"), "Cryptex1,Version": value("Version"),
                "Cryptex1,PreauthVersion": value("PreauthorizationVersion")}, **sent},
                  [(sent[name].id, f) for name, f in parts])


def _need(d: dict, key: str):
    if key not in d:
        raise BadImage("%s is missing" % key)
    return d[key]


def _pieces(file: Path | bytes):
    if isinstance(file, bytes):
        yield file
        return
    with open(file, "rb") as f:
        while piece := f.read(PIECE):
            yield piece


class Mounted(Image):
    remote = "Xcode_iOS_DDI_Personalized"
    keys = ("PersonalizedDMG", "LoadableTrustCache")
    service = "com.apple.mobile.mobile_image_mounter.shim.remote"
    kind = "Personalized"
    # What the conditions in the manifest ask about the device. What is not here is not so.
    device = {"ApRawProductionMode": True, "ApCurrentProductionMode": True, "ApRawSecurityMode": True,
              "ApRequiresImage4": True}

    @staticmethod
    def _chip(identity: dict) -> tuple[int, int]:
        return _number(identity, "ApChipID"), _number(identity, "ApBoardID")

    def _all(self, manifest: dict) -> list[dict]:
        return [i for i in manifest.get("BuildIdentities") or [] if "ApChipID" in i and "ApBoardID" in i]

    def choose(self, manifest: dict) -> dict:
        """All devices with iOS 17 or later have the same files, the ones of the newest chip."""
        found = self._all(manifest)
        if not found:
            raise BadImage("its list names no device")
        return max(found, key=self._chip)

    def _ask(self, session: Session, command: str, **more) -> dict:
        """Each on a connection of its own: the device ends it after a refusal."""
        with Plist.open(session, self.service) as s:
            return s.ask({"Command": command, **more})

    def installed(self, session: Session) -> bool:
        if self._ask(session, "LookupImage", ImageType=self.kind).get("ImageSignature"):
            return True
        there = self._ask(session, "CopyDevices").get("EntryList")
        return any(dig(d, "DiskImageType") == self.kind for d in there or [])

    def facts(self, session: Session, identity: dict) -> dict:
        about = self._ask(session, "QueryPersonalizationIdentifiers").get("PersonalizationIdentifiers")
        nonce = self._ask(session, "QueryNonce", PersonalizedImageType="DeveloperDiskImage").get("PersonalizationNonce")
        ecid = lockdown(session, "UniqueChipID")
        if not isinstance(about, dict) or not isinstance(nonce, bytes) or not isinstance(ecid, int):
            raise DdiError("the device did not say what to sign the image for")
        log.secret(str(ecid))
        return {"about": about, "ecid": ecid, "nonce": nonce}

    def order(self, manifest: dict, identity: dict, facts: dict) -> dict:
        about = facts["about"]
        chip = _number(about, "ChipID"), _number(about, "BoardId")
        mine = next((i for i in self._all(manifest) if self._chip(i) == chip), None)
        files = (mine or {}).get("Manifest") or {}
        if any(dig(files, k, "Digest") != dig(identity, "Manifest", k, "Digest") for k in self.keys):
            raise BadImage("it does not support this device")
        order = {"@ApImg4Ticket": True, "@BBTicket": True, "ApBoardID": chip[1], "ApChipID": chip[0], "ApECID": facts["ecid"],
                 "ApNonce": facts["nonce"], "ApProductionMode": True, "ApSecurityDomain": 1, "ApSecurityMode": True,
                 "SepNonce": bytes(20), "UID_MODE": False, **{k: v for k, v in about.items() if k.startswith("Ap,")}}
        rules = dig(files, "LoadableTrustCache", "Info", "RestoreRequestRules") or []
        for name, file in files.items():
            if file.get("Trusted") is True and "Info" in file:
                entry = {"Digest": b"", **{k: v for k, v in file.items() if k != "Info"}}
                for rule in rules:
                    if all(self.device.get(k) == v for k, v in rule.get("Conditions", {}).items()):
                        entry.update({k: v for k, v in rule.get("Actions", {}).items() if v != 255})
                order[name] = entry
        return order

    def install(self, session: Session, identity: dict, files: list[Path], ticket: bytes) -> None:
        image, trust = files

        def expect(answer: dict, status: str) -> None:
            if answer.get("Status") != status:
                raise DdiError("the image was not mounted: %s" % (
                    answer.get("DetailedError") or answer.get("Error") or answer.get("Status")))
        with Plist.open(session, self.service) as s:
            expect(s.ask({"Command": "ReceiveBytes", "ImageType": self.kind, "ImageSize": image.stat().st_size,
                          "ImageSignature": ticket}), "ReceiveBytesAck")
            for piece in _pieces(image):
                s.connection.write(piece)
            expect(s.receive(WAIT), "Complete")
            s.send({"Command": "MountImage", "ImageType": self.kind, "ImageSignature": ticket,
                    "ImageTrustCache": trust.read_bytes()})
            expect(s.receive(WAIT), "Complete")


def for_ios(store: Store, version: tuple[int, ...] | None) -> Image:
    return Mounted(store) if version and version < FIRST_CRYPTEX else Cryptex(store)
