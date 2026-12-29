"""Signing in, the list of Apple IDs, and the certificate, as the page uses them."""

from typing import TYPE_CHECKING

from .apple import identity
from .apple.accounts import Account, Accounts
from .apple.errors import AppleError, WrongCode, WrongPassword
from .apple.gsa import GrandSlam, NeedsCode, Session, Way
from .apple.portal import Portal, Team
from .core import log
from .core.tasks import Button, Cancelled, Field, Question, Task, UserError
from .web.api import Request

if TYPE_CHECKING:
    from .app import App

CANCEL = Button("cancel", "Cancel", "plain")
MAX_P12 = 1 << 20
NOTICE = ("Icestore signs in the way Apple's own Xcode does. Apple does not offer this to other apps and could "
          "restrict an Apple ID that uses it, so a spare Apple ID is safer than your main one.\n"
          "Your password is used on this device only and is not saved. It is never sent, not even to Apple: "
          "Icestore only proves that it knows it.")


class AccountPart:
    def __init__(self, app: "App"):
        self.app = app
        self.gsa = GrandSlam(app.client, app.provider)
        self.accounts = Accounts(app.store, self.gsa)
        route, start = app.api.route, app.tasks.start
        route("POST", "signin")(lambda r: start("signin", {}, self._sign_in_task).public())
        route("POST", "team")(lambda r: start("team", {}, self._check_team).public())
        route("POST", "accounts/{id}/select")(lambda r: self.accounts.select(r.params["id"]))
        route("POST", "accounts/{id}/remove")(lambda r: start("signout", {}, self._remove(r), alone=False).public())
        route("POST", "certificates/export")(lambda r: start("export", {}, self._export).public())
        route("POST", "certificates/import", upload=True)(self._import)

    def state(self) -> list[dict]:
        now = self.accounts.current()
        return [{"id": a.id, "shown": a.shown, "current": a is now} for a in self.accounts.list()]

    def portal(self, task: Task, account_id: str) -> Portal:
        """If Apple ended the session, the user is asked to sign in again and the work goes on."""
        return Portal(self.app.client, self.app.provider, self.accounts, account_id,
                      lambda: self._sign_in_again(task, account_id))

    def current(self, task: Task) -> Account:
        """The Apple ID to use. Asks for one when there is none."""
        return self.accounts.current() or self.sign_in(task)

    def team(self, portal: Portal, task: Task) -> Team:
        account = self.accounts.get(portal.account_id)
        try:
            teams = portal.teams()
        except AppleError as e:
            log.line("team: %s, code %d" % (type(e).__name__, e.code))
            raise
        if not teams:
            log.line("team: no developer team")
            raise UserError("Signed in, but Apple lists no developer team for this Apple ID. Open "
                            "developer.apple.com/account in Safari, review any pending agreement, "
                            "then return to Icestore and tap Check team.")
        team = next((t for t in teams if t.id == account.team_id), None)
        if not team:
            team = teams[0]
            if len(teams) > 1:
                answer = task.ask(Question("Which team?", "This Apple ID belongs to more than one.", [
                    Field("team", "Team", "choice", team.id,
                          [(t.id, t.name + (" (free)" if t.free else "")) for t in teams])],
                    [Button("ok", "Continue"), CANCEL]))
                _go_on(answer)
                team = next(t for t in teams if t.id == answer["team"])
            self.accounts.set_team(account.id, team.id)
        return team

    # signing in

    def _sign_in_task(self, task: Task) -> dict:
        return self._check_team(task, self.sign_in(task))

    def _check_team(self, task: Task, account: Account | None = None) -> dict:
        account = account or self.accounts.current()
        if not account:
            raise UserError("Sign in first.", "signin")
        task.step("team", "Asking Apple for your team")
        team = self.team(self.portal(task, account.id), task)
        return {"text": "Signed in as %s.\nTeam: %s%s" % (account.shown, team.name, ", free" if team.free else "")}

    def _sign_in_again(self, task: Task, account_id: str) -> None:
        old = self.accounts.get(account_id)
        if self.sign_in(task, old.email, "Apple ended the saved sign-in.").id != account_id:
            raise UserError("That is another Apple ID. This needs %s." % old.shown)

    def sign_in(self, task: Task, email: str = "", why: str = "") -> Account:
        if not self.app.settings.get("notice_seen"):
            _go_on(task.ask(Question("Before you sign in", NOTICE, buttons=[Button("ok", "I understand"), CANCEL])))
            self.app.set("notice_seen", True)
        self.app.headers(task)
        while True:
            answer = task.ask(Question("Sign in with your Apple ID", why, [
                Field("email", "E-mail or phone number", "email", email), Field("password", "Password", "password")],
                [Button("ok", "Sign in"), CANCEL]))
            _go_on(answer)
            email, password = answer["email"].strip(), answer["password"]
            if not email or not password:
                why = "Enter both."
                continue
            try:
                session = self._login(task, email, password)
                break
            except WrongPassword as e:
                why = e.text
        task.step("token", "Finishing the sign-in")
        return self.accounts.add(session, self.gsa.app_token(session))

    def _login(self, task: Task, email: str, password: str) -> Session:
        task.step("signin", "Signing in")
        step = self.gsa.login(email, password)
        if isinstance(step, NeedsCode):
            self._second_factor(task, step)
            task.step("signin", "Signing in")
            step = self.gsa.login(email, password)
            if isinstance(step, NeedsCode):
                raise AppleError(0, "Apple accepted the code but asks for another one. Try again in some minutes.")
        return step.session

    def _second_factor(self, task: Task, step: NeedsCode) -> None:
        way = Way("devices") if step.devices else None
        send = step.devices
        resent = False
        note = ""
        while True:
            if way is None:
                way = self._choose_way(task, step.session)
                send = True
            if send:
                send, note = False, ""
                task.step("code", "Asking Apple for a code")
                try:
                    way = self.gsa.send_code(step.session, way)
                except AppleError as e:
                    if e.code == 429:
                        raise
                    way, note = Way("devices"), e.text + "\nIf you have a code, enter it. Otherwise choose another way."
            where = {"devices": "Check your trusted Apple devices. If no alert arrives, choose Other ways "
                                 "to check for text or call options.",
                      "sms": "Apple sent you a text message.", "voice": "Apple is calling you."}[way.kind]
            buttons = [Button("ok", "Continue")]
            if way.kind == "devices" and not resent:
                buttons.append(Button("resend", "Send to my devices", "plain"))
            buttons.extend([Button("other", "Other ways", "plain"), CANCEL])
            answer = task.ask(Question("Enter the code", (note + "\n" + where).strip(), [Field("code", "Code", "code")],
                                       buttons))
            _go_on(answer)
            if answer["button"] == "resend" and way.kind == "devices" and not resent:
                send = resent = True
                continue
            if answer["button"] == "other":
                way, note = None, ""
                continue
            task.step("code", "Checking the code")
            try:
                return self.gsa.check_code(step.session, way, answer["code"])
            except WrongCode as e:
                note = e.text

    def _choose_way(self, task: Task, session: Session) -> Way:
        task.step("code", "Asking Apple how to send a code")
        ways = self.gsa.ways(session).all()
        answer = task.ask(Question("How should the code reach you?", "", [
            Field("way", "Send it", "choice", "0", [(str(i), label) for i, (_, label) in enumerate(ways)])],
            [Button("ok", "Send"), CANCEL]))
        _go_on(answer)
        return ways[int(answer["way"])][0]

    # the other actions

    def _remove(self, r: Request):
        account = self.accounts.get(r.params["id"])

        def work(task: Task) -> dict:
            _go_on(task.ask(Question(
                "Sign out %s?" % account.shown,
                "Its apps go on working until they expire. To refresh them you need to sign in again.",
                buttons=[Button("ok", "Sign out", "danger"), CANCEL])))
            self.accounts.remove(account.id)
            return {"text": "Signed out."}
        return work

    def _export(self, task: Task) -> dict:
        portal = self.portal(task, self.current(task).id)
        task.step("certificate", "Looking for your certificate")
        mine = identity.current(portal, self.team(portal, task).id, self.app.store)
        if not mine:
            raise UserError("There is no certificate yet. Icestore makes one with the first app you install.")
        why = "Whoever has this file and its password can sign apps in your name."
        while True:
            answer = task.ask(Question("Choose a password for the file", why, [Field("password", "Password", "password")],
                                       [Button("ok", "Export"), CANCEL]))
            _go_on(answer)
            if answer["password"]:
                break
            why = "The file needs a password."
        place = self.app.host.save("Icestore certificate.p12", identity.export_p12(mine, answer["password"]))
        return {"text": "Saved as %s." % place}

    def _import(self, r: Request) -> dict:
        if r.body_file.stat().st_size > MAX_P12:
            raise UserError("This is not a certificate file (.p12).")
        data = r.body_file.read_bytes()

        def work(task: Task) -> dict:
            answer = task.ask(Question("Password of the certificate file", "", [Field("password", "Password", "password")],
                                       [Button("ok", "Import"), CANCEL]))
            _go_on(answer)
            portal = self.portal(task, self.current(task).id)
            task.step("certificate", "Checking the certificate")
            identity.import_p12(data, answer["password"], portal, self.team(portal, task), self.app.store)
            return {"text": "Icestore signs with this certificate from now on."}
        return self.app.tasks.start("import", {}, work).public()


def _go_on(answer: dict) -> None:
    if answer["button"] == "cancel":
        raise Cancelled
