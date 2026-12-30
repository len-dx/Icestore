"""The device Icestore runs on: its loopback VPN, the pairing with it, and sessions, as the page uses them."""

import time
from typing import TYPE_CHECKING, Callable
from urllib.parse import urlencode

from .core import log
from .core.tasks import Button, Cancelled, DeviceError, Question, Task, UserError
from .device import netinfo, route
from .device.control import NotPaired
from .device.pairhost import Pairing
from .device.record import PairingRecord, WrongPairingFile
from .device.service import developer_mode
from .device.session import Session
from .web.api import Request
from .web.server import LOOPBACK_FILE, loopback_profile

if TYPE_CHECKING:
    from .app import App

RECORD = "pairing.plist"
ABOUT = "device.json"
FIRST_IOS = 27  # from here on Settings can pair with an app
CLASH_MI = "https://apps.apple.com/app/id6744321968"
MAX_RECORD = 1 << 20
WHERE = "Settings, Privacy & Security, Developer Mode"
TEXTS = {"announcing": "Open %s, and tap Pair with Icestore. The code appears here" % WHERE,
         "connected": "Pairing with Settings. The code appears here",
         "wrong_code": "That was not the code. Tap Pair with Icestore in Settings again; a new code comes",
         "paired": "Paired. Checking the connection",
         "failed": "Pairing did not work. Start it again"}
LOCAL_NETWORK_WAIT = 20
WAIT_FOR_DEVICE = 10 * 60
LOCAL_NETWORK = "a-Shell may not use the local network: turn it on in Settings › Privacy & Security › Local Network."
FORGOTTEN = "The device does not know Icestore any more. Pair again in Icestore's settings."


class DevicePart:
    def __init__(self, app: "App"):
        self.app = app
        self.pairing: Pairing | None = None
        self.pairing_result = None
        saved = app.store.read_json(ABOUT, {})
        self.about: dict = saved if isinstance(saved, dict) else {}
        self.record = self._load()
        api, start = app.api.route, app.tasks.start
        api("POST", "vpn")(lambda r: start("vpn", {}, self._vpn).public())
        api("POST", "pair")(lambda r: start("pair", {}, self._pair).public())
        api("POST", "pairing/import", upload=True)(self._import)
        api("POST", "pairing/export")(lambda r: start("pairing-export", {}, self._export, alone=False).public())
        api("POST", "device/check")(lambda r: start("check", {}, self._check).public())

    def _load(self) -> PairingRecord | None:
        data = self.app.store.read(RECORD)
        try:
            return PairingRecord.from_plist(data) if data else None
        except WrongPairingFile as e:
            log.line("pairing file: %s" % e)
            return None

    @property
    def udid(self) -> str:
        """What Apple has to know the device by. Empty until the first connection after a file was imported."""
        return self.about.get("udid") or (self.record.peer.udid if self.record else "")

    @property
    def name(self) -> str:
        return self.about.get("name") or "My device"

    def state(self) -> dict:
        ios, p = self.app.ios, self.pairing
        return {"paired": bool(self.record), "name": self.about.get("name", ""), "ios": self.about.get("ios", ""),
                "vpn": bool(self.about.get("vpn")), "can_pair": ios is None or ios >= (FIRST_IOS,),
                "pairing_result": self.pairing_result,
                "pairing": {"state": p.state, "code": p.code if p.state == "code" else ""} if p else None}

    def setup_state(self) -> list[dict]:
        s = self.state()
        return [
            {"id": "vpn", "name": "Loopback VPN", "text": "Lets Icestore reach this device. Nothing leaves the device "
             "through it.", "done": s["vpn"], "button": "Set up", "start": "vpn"},
            {"id": "pairing", "name": "Pairing", "text": "Lets Icestore install apps here. Needs Wi-Fi." if
             s["can_pair"] else "Lets Icestore install apps here. Below iOS 27 this needs a file that a computer "
             "makes: a Remote pairing file from idevice_pair.", "done": s["paired"], "button": "Pair", "start": "pair"}]

    def know(self, **more) -> None:
        about = {**self.about, **more}
        if about != self.about:
            self.about = about
            self.app.store.write_json(ABOUT, about)

    # sessions

    def open(self, task: Task) -> Session:
        """Raises NotPaired, DeviceError or UserError."""
        if not self.record:
            raise UserError("Icestore is not paired with this device yet.", "setup")
        route.require(self.app.host)
        self.know(vpn=True)
        port = route.find_port(self.app.host, self.about.get("port"), self._searching(task))
        self.know(port=port)
        session = Session.open(self.app.store, self.record, port)
        try:
            self._met(session)
            return session
        except BaseException:
            session.close()
            raise

    def _searching(self, task: Task) -> Callable[[int, int], None]:
        def progress(done: int, total: int) -> None:
            if task.stage != "search":
                task.step("search", "Looking for the device's pairing service")
            task.progress(done, total)
        return progress

    def _met(self, session: Session) -> None:
        def text(name: str) -> str:
            return str(session.properties.get(name) or "")
        self.know(udid=session.udid or self.udid, ios=text("OSVersion"),
                  name=text("DeviceName") or self.about.get("name") or text("ProductType"))

    # tasks

    def _check(self, task: Task) -> dict:
        task.step("connect", "Connecting to the device")
        try:
            session = self.open(task)
        except NotPaired:
            raise UserError(FORGOTTEN, "setup") from None
        with session:
            if developer_mode(session) is False:
                raise UserError("Developer Mode is off. Turn it on in %s." % WHERE)
            return {"text": "The connection works. iOS %s, %d services." % (
                self.about["ios"] or "?", len(session.services))}

    def _network(self) -> netinfo.Interface | None:
        return netinfo.wifi(netinfo.parse(self.app.host.interfaces()), netinfo.route_address())

    def _pair(self, task: Task) -> dict:
        self.pair(task)
        return self._try(task, "Paired")

    def pair(self, task: Task) -> None:
        if not self.state()["can_pair"]:
            raise UserError("Below iOS 27 pairing needs a file from a computer.")
        task.step("pair", "Starting")
        p, host = Pairing(self.app.store, self._network, lambda state: None), self.app.host
        self.pairing = p
        self.pairing_result = None
        outcome = "failed"
        awake = False
        try:
            p.start()
            # Silent audio starts only if iOS suspends a-Shell (starting it immediately can fight PiP).
            shown = None
            started = time.monotonic()
            while not p.wait(0.2):
                if p.suspended and not awake:
                    awake = True
                    host.keep_running(True)
                now = p.state, p.code
                if now != shown:
                    shown = now
                    text = "Type this code in Settings: " + p.code if p.state == "code" else TEXTS.get(
                        p.state, TEXTS["announcing"])
                    task.step("pair", text)
                    host.notify("Pair with Icestore", text + ".")
                waited = time.monotonic() - started
                if waited > LOCAL_NETWORK_WAIT and p.state == "announcing" and not p._announcer.sent:
                    log.line("pairing: nothing could be sent (%s): no Local Network access" % p._announcer.last_error)
                    raise UserError(LOCAL_NETWORK, "log")
                if waited > WAIT_FOR_DEVICE and p.state in ("announcing", "wrong_code"):
                    raise UserError("Settings did not connect within 10 minutes.", "log")
                task.check()
            if not p.record:
                raise UserError(p.reason, "log")
            self._keep(p.record)
            outcome = "paired"
        except Cancelled:
            outcome = "cancelled"
            raise
        finally:
            p.stop()
            # PiP can miss the final live frame. An older saved record doesn't prove this attempt succeeded.
            self.pairing_result = outcome
            self.pairing = None
            if awake:
                host.keep_running(False)

    def take(self, record: PairingRecord, about: dict) -> None:
        """From another Icestore on this device."""
        self._keep(record)
        self.know(**about)

    def _keep(self, record: PairingRecord) -> None:
        self.app.store.write(RECORD, record.to_plist())
        self.record = record
        if record.peer.udid:
            log.secret(record.peer.udid)
            self.know(udid=record.peer.udid, name=record.peer.name)

    def _try(self, task: Task, done: str) -> dict:
        """The pairing is kept even if the device cannot be reached yet."""
        task.step("connect", TEXTS["paired"])
        try:
            return {"text": "%s. %s" % (done, self._check(task)["text"])}
        except UserError as e:
            return {"text": "%s, but the connection was not checked.\n%s" % (done, e.text)}
        except DeviceError as e:
            log.line("check: %s" % e)
            return {"text": "%s, but the device did not answer yet. Use Check in Settings to try again." % done}

    def _import(self, r: Request) -> dict:
        if r.body_file.stat().st_size > MAX_RECORD:
            raise UserError("This is not a pairing file.")
        try:
            record = PairingRecord.from_plist(r.body_file.read_bytes())
        except WrongPairingFile as e:
            raise UserError(str(e)) from None

        def work(task: Task) -> dict:
            self._keep(record)
            return self._try(task, "The file is in use")
        return self.app.tasks.start("pairing-import", {}, work).public()

    def _export(self, task: Task) -> dict:
        if not self.record:
            raise UserError("There is no pairing yet.", "setup")
        answer = task.ask(Question(
            "Save the pairing file?",
            "Other apps, such as SideStore, can use it. Whoever has this file can install and control apps on this "
            "device as if it were their own computer, so do not send it to anyone.",
            buttons=[Button("ok", "Save"), Button("cancel", "Cancel", "plain")]))
        if answer["button"] != "ok":
            raise Cancelled
        return {"text": "Saved as %s." % self.app.host.save("Icestore pairing.plist",
                                                            self.record.to_plist(with_peer=False))}

    def _vpn(self, task: Task) -> dict:
        """The question stays open while the user is in the other app."""
        why = ""
        while True:
            answer = task.ask(Question("Loopback VPN", (why + "\n" + (
                "It hands back to this device what Icestore sends to %s. Clash Mi does that with Icestore's profile, "
                "without a proxy: everything else goes out as usual.\n"
                "1. Get Clash Mi from the App Store.\n2. Add Icestore's profile to it.\n"
                "3. Choose the profile in Clash Mi and connect.\n"
                "Another loopback VPN that you already have, such as LocalDevVPN, works too." % route.LOOPBACK)).strip(),
                buttons=[Button("check", "Check"), Button("get", "Get Clash Mi", "plain"),
                         Button("add", "Add the profile", "plain"), Button("save", "Save as a file", "plain"),
                         Button("cancel", "Cancel", "plain")]))["button"]
            host, why = self.app.host, ""
            if answer == "cancel":
                raise Cancelled
            if answer == "get" and not host.open_url(CLASH_MI):
                why = "The App Store did not open. Search for Clash Mi there."
            elif answer == "add" and not host.open_url("clashmi://install-config?" + urlencode(
                    {"url": self.app.address + LOOPBACK_FILE, "name": "Icestore"})):
                why = "Clash Mi did not open. Get it first, or save the profile as a file and import it there."
            elif answer == "save":
                why = "Saved as %s. Import it in Clash Mi." % host.save("Icestore loopback.yaml", loopback_profile())
            elif answer == "check":
                task.step("vpn", "Checking the VPN")
                kind = route.check(host)
                # Mobile data only stands in the way of the device's services, not of the VPN.
                if kind in ("ready", "mobile_data"):
                    self.know(vpn=True)
                    return {"text": "The loopback VPN works."}
                why = route.PROBLEMS[kind]
