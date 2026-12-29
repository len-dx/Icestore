"""The Apple IDs that are signed in. Passwords are never kept."""

import base64
import hashlib
import re
import threading
import time
from dataclasses import asdict, dataclass

from icestore.core import log
from icestore.core.store import Store

from .errors import AppleError, SessionEnded
from .gsa import GrandSlam, Session, Token

FOLDER = "accounts"
CURRENT = "account.json"
RENEW_BEFORE = 300


@dataclass(repr=False)
class Account:
    id: str
    email: str
    name: str
    team_id: str
    session: Session
    token: Token

    @property
    def shown(self) -> str:
        user, _, host = self.email.partition("@")
        return "%s***%s" % (user[:1], "@" + host if host else "")


class Accounts:
    def __init__(self, store: Store, gsa: GrandSlam, now=time.time):
        self.store = store
        self.gsa = gsa
        self.now = now
        self._lock = threading.RLock()
        self._all: dict[str, Account] = {}
        folder = store.path(FOLDER)
        for path in sorted(folder.glob("*.json")) if folder.is_dir() else []:
            account = _read(store.read_json("%s/%s" % (FOLDER, path.name), None))
            if account and account.id == path.stem:
                self._all[account.id] = account
                _hide(account)

    def list(self) -> list[Account]:
        with self._lock:
            return list(self._all.values())

    def current(self) -> Account | None:
        with self._lock:
            saved = self.store.read_json(CURRENT, None)
            return self._all.get(saved if isinstance(saved, str) else "") or next(iter(self._all.values()), None)

    def get(self, account_id: str) -> Account:
        with self._lock:
            if account_id not in self._all:
                raise AppleError(0, "This Apple ID is not signed in any more. Sign in again in Settings.", "signin")
            return self._all[account_id]

    def select(self, account_id: str) -> None:
        self.store.write_json(CURRENT, self.get(account_id).id)

    def add(self, session: Session, token: Token) -> Account:
        """Signing in again to the same Apple ID replaces what was saved."""
        with self._lock:
            ident = hashlib.sha256(session.adsid.encode()).hexdigest()[:12]
            old = self._all.get(ident)
            account = Account(ident, session.email, ("%s %s" % (session.first_name, session.last_name)).strip(),
                              old.team_id if old else "", session, token)
            _hide(account)
            self._save(account)
            self.store.write_json(CURRENT, ident)
            return account

    def set_team(self, account_id: str, team_id: str) -> None:
        with self._lock:
            account = self.get(account_id)
            if account.team_id != team_id:
                account.team_id = team_id
                self._save(account)

    def remove(self, account_id: str) -> None:
        with self._lock:
            self._all.pop(account_id, None)
            self.store.remove("%s/%s.json" % (FOLDER, account_id))

    def token(self, account_id: str, refused: str | None = None) -> Token:
        """A token that is good for some minutes. `refused` is one Apple did not take any more."""
        with self._lock:
            account = self.get(account_id)
            if account.token.value == refused or account.token.expires - self.now() < RENEW_BEFORE:
                account.token = self.gsa.app_token(account.session)
                if account.token.expires < self.now():
                    raise SessionEnded()
                _hide(account)
                self._save(account)
            return account.token

    def _save(self, a: Account) -> None:
        s = {**vars(a.session), "session_key": _b64(a.session.session_key), "c": _b64(a.session.c)}
        self.store.write_json("%s/%s.json" % (FOLDER, a.id), {
            "id": a.id, "name": a.name, "team_id": a.team_id, "session": s, "token": asdict(a.token)})
        self._all[a.id] = a


def _read(d) -> Account | None:
    try:
        s = d["session"]
        session = Session(**{**s, "session_key": base64.b64decode(s["session_key"]), "c": base64.b64decode(s["c"])})
        token = Token(str(d["token"]["value"]), float(d["token"]["expires"]))
        if not re.fullmatch("[0-9a-f]{12}", d["id"]):
            return None
        return Account(d["id"], session.email, d["name"], d["team_id"], session, token)
    except (TypeError, KeyError, ValueError):
        return None


def _hide(a: Account) -> None:
    for value in (a.token.value, a.session.idms_token, a.session.adsid, a.email):
        log.secret(value)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()
