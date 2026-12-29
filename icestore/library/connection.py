"""Leads the user between networks: Apple needs the internet, the device's services need Wi-Fi or Airplane Mode."""

from typing import TYPE_CHECKING, Callable

from icestore.core import log
from icestore.core.tasks import Button, Cancelled, DeviceError, Question, Task, UserError
from icestore.device import netinfo, route
from icestore.device.control import NotPaired
from icestore.device.session import Session

if TYPE_CHECKING:
    from icestore.app import App

CANCEL = Button("cancel", "Cancel", "plain")
VPN_APP = "clashmi://"
TO_DEVICE = {
    "no_vpn": ("Turn on the loopback VPN", "Icestore goes on by itself once it is on."),
    "no_network": ("Turn on the loopback VPN", "Icestore goes on by itself once it is on."),
    "other_vpn": ("Turn on the loopback VPN", "Another VPN is on. iOS allows one at a time, so turn on the loopback VPN "
                                              "instead of it."),
    "mobile_data": ("Turn on Airplane Mode", "Or join Wi-Fi. iOS does not let Icestore reach this device over mobile "
                                             "data. Keep the loopback VPN on: Icestore goes on by itself.")}


class Connection:
    """For one task. The session with the device is used again as long as it lives."""

    def __init__(self, app: "App", task: Task):
        self._app, self._task = app, task
        self._session: Session | None = None

    def __enter__(self) -> "Connection":
        return self

    def __exit__(self, *_) -> None:
        self.release()

    def release(self) -> None:
        if self._session:
            self._session.close()
            self._session = None

    def hand_over(self) -> Session:
        """The session outlives the task: whoever takes it closes it."""
        session, self._session = self._session, None
        return session

    def for_apple(self) -> None:
        """Returns once there is a way to the internet, as far as that can be told."""
        while not self._online():
            vpn = netinfo.has_vpn(self._networks())
            self._ask(Question(*(("Turn off Airplane Mode", "Icestore needs the internet first: it talks to Apple before "
                                  "anything goes to the device. It says when Airplane Mode is needed.") if vpn else
                                 ("Connect to the internet", "Icestore needs it to talk to Apple.")),
                               buttons=[Button("again", "Try again"), CANCEL]), self._online)

    def for_device(self) -> Session:
        if self._session and self._session.alive():
            return self._session
        self.release()
        tried = False
        while True:
            self._route()
            try:
                self._session = self._app.device.open(self._task)
                return self._session
            except NotPaired:
                self._pair()
            except DeviceError as e:
                log.line("connection: %s" % e)
                if tried:
                    raise
                tried = True

    def _networks(self) -> list[netinfo.Interface]:
        return netinfo.parse(self._app.host.interfaces())

    def _online(self) -> bool:
        networks = self._networks()
        return not networks or bool(netinfo.wifi(networks)) or netinfo.has_cellular(networks)

    def _route(self) -> None:
        kind = route.check(self._app.host)
        while kind != "ready":
            title, text = TO_DEVICE[kind]
            buttons = [Button("again", "Try again"), CANCEL]
            if kind != "mobile_data" and self._app.settings.get("clash_mi"):
                buttons.insert(0, Button("open", "Open Clash Mi"))
            now = kind
            answer = self._ask(Question(title, text, buttons=buttons),
                               lambda: route.check(self._app.host, 0) != now)
            if answer.get("button") == "open":
                self._app.host.open_url(VPN_APP)
            kind = route.check(self._app.host, 1)

    def _pair(self) -> None:
        if not self._app.device.state()["can_pair"]:
            raise UserError("The device does not accept this pairing file any more. Make a new one and choose it in "
                            "Settings.", "setup")
        self._ask(Question("Pair again?", "The device does not know Icestore any more. That happens after a reset or an "
                                          "iOS update. Pairing needs Wi-Fi.",
                           buttons=[Button("ok", "Pair"), CANCEL]))
        self._app.device.pair(self._task)

    def _ask(self, question: Question, settled: Callable[[], bool] | None = None) -> dict:
        answer = self._task.ask(question, settled)
        if answer.get("button") == "cancel":
            raise Cancelled
        return answer
