"""Runs Apple's CoreADI through the icestore-adi program: one short run per call."""

import base64
import json
import os
import secrets
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

CLIENT_INFO = "<MacBookPro13,2> <Mac OS X;13.1;22C65> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
USER_AGENT = "akd/1.0 CFNetwork/1404.0.5 Darwin/22.3.0"
SERIAL_LETTERS = "0123456789ABCDEFGHJKLMNPQRSTUVWXYZ"
ENTROPY = 4096
# While this old-style file exists CoreADI reports the machine as not provisioned.
OLD_STORE = "adi.pb"
LEFTOVER_AGE = 600


class AdiError(Exception):
    """`kind`: adi (Apple's own `code`), unsupported, fault, input or files."""

    def __init__(self, kind: str, detail: str, code: int | None = None):
        super().__init__(detail)
        self.kind = kind
        self.code = code


@dataclass(repr=False)
class Machine:
    """The invented Mac Apple knows this device as. Secret: never log it."""

    device_id: str
    local_user: str
    host_uuid: str
    serial: str
    model: str = "MacBookPro13,2"
    client_info: str = CLIENT_INFO
    user_agent: str = USER_AGENT
    store: dict[str, bytes] = field(default_factory=dict)
    provisioned_at: float = 0
    routing: int | None = None

    @classmethod
    def new(cls) -> "Machine":
        return cls(
            device_id="00006000-" + secrets.token_hex(8).upper(),
            local_user=secrets.token_hex(16).upper(),
            host_uuid=secrets.token_hex(16),
            serial="C02" + "".join(secrets.choice(SERIAL_LETTERS) for _ in range(9)),
        )

    def to_json(self) -> dict:
        return {**vars(self), "store": _encoded(self.store)}

    @classmethod
    def from_json(cls, data: dict) -> "Machine":
        try:
            return cls(**{**data, "store": _decoded(data["store"])})
        except (TypeError, KeyError, ValueError, AttributeError) as e:
            raise ValueError("the saved Anisette identity is damaged") from e


@dataclass(repr=False)
class Otp:
    mid: bytes
    otp: bytes
    routing: int


class Runner(Protocol):
    def run(self, folder: Path, timeout: float) -> None:
        """Runs icestore-adi with `folder` as its current folder."""


class ProgramRunner:
    def __init__(self, argv: list[str]):
        self.argv = argv

    def run(self, folder: Path, timeout: float) -> None:
        try:
            done = subprocess.run(self.argv, cwd=folder, timeout=timeout, capture_output=True,
                                  stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired as e:
            raise AdiError("fault", "icestore-adi took too long") from e
        except OSError as e:
            raise AdiError("fault", "icestore-adi cannot be started: %s" % e) from e
        if done.returncode:
            raise AdiError("fault", "icestore-adi stopped: %s" % done.stderr.decode(errors="replace")[-300:])


class Engine:
    def __init__(self, runner: Runner, library: Path, work: Path, now=time.time, timeout: float = 120):
        self.runner = runner
        self.library = Path(library)
        self.work = Path(work)
        self.now = now
        self.timeout = timeout
        self._session: bytes | None = None

    def begin(self, m: Machine, spim: bytes) -> tuple[bytes, int]:
        r = self._call(m, "begin", spim=_b64(spim))
        return _bytes(r, "cpim"), _number(r, "session")

    def end(self, m: Machine, session: int, ptm: bytes, tk: bytes, routing: int) -> None:
        self._call(m, "end", session=session, ptm=_b64(ptm), tk=_b64(tk), routing=routing)

    def destroy(self, m: Machine, session: int) -> None:
        self._call(m, "destroy", session=session)

    def otp(self, m: Machine) -> Otp:
        r = self._call(m, "otp")
        return Otp(_bytes(r, "mid"), _bytes(r, "otp"), _number(r, "routing"))

    def sync(self, m: Machine, sim: bytes) -> tuple[bytes, bytes]:
        r = self._call(m, "sync", sim=_b64(sim))
        return _bytes(r, "mid"), _bytes(r, "srm")

    def provisioned(self, m: Machine) -> bool:
        return _number(self._call(m, "status"), "ret") == 0

    def _call(self, m: Machine, op: str, **values) -> dict:
        """Runs one call and takes over the store as the library left it."""
        request = {"op": op, "now_us": int(self.now() * 1_000_000), "host_uuid": m.host_uuid,
                   "entropy": _b64(os.urandom(ENTROPY)), "store": _encoded(m.store), **values}
        try:
            self.work.mkdir(parents=True, exist_ok=True)
            self._remove_leftovers()
            folder = Path(tempfile.mkdtemp(prefix="adi-", dir=self.work))
        except OSError as e:
            raise AdiError("files", "the work folder cannot be used: %s" % e) from e
        try:
            shutil.copyfile(self.library, folder / "coreadi.bin")
            (folder / "request.json").write_text(json.dumps(request), encoding="ascii")
            if op in ("end", "destroy"):
                if self._session is None:
                    raise AdiError("input", "no provisioning is under way")
                (folder / "session.bin").write_bytes(self._session)
                self._session = None
            self.runner.run(folder, self.timeout)
            answer = _answer(folder / "response.json")
            if op == "begin":
                self._session = (folder / "session.bin").read_bytes()
        except OSError as e:
            raise AdiError("files", "the work folder cannot be used: %s" % e) from e
        finally:
            _remove(folder)
        try:
            store = _decoded(answer["store"])
        except (KeyError, ValueError, AttributeError, TypeError) as e:
            raise AdiError("fault", "icestore-adi gave an unreadable answer") from e
        store.pop(OLD_STORE, None)
        m.store = store
        return answer

    def _remove_leftovers(self) -> None:
        """Folders of runs that were killed hold secrets. Young ones may belong to another process."""
        for folder in self.work.glob("adi-*"):
            try:
                if time.time() - folder.stat().st_mtime > LEFTOVER_AGE:
                    _remove(folder)
            except OSError:
                pass


def _remove(folder: Path) -> None:
    """Not shutil.rmtree, which can hang a-Shell. Work folders hold only files."""
    try:
        for path in folder.iterdir():
            path.unlink(missing_ok=True)
        folder.rmdir()
    except OSError:
        pass


def _answer(path: Path) -> dict:
    try:
        answer = json.loads(path.read_bytes())
        if answer["ok"]:
            return answer
        error = answer["error"]
        failure = AdiError(error["kind"], error["detail"], error["code"])
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise AdiError("fault", "icestore-adi gave no readable answer") from e
    raise failure


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _bytes(answer: dict, name: str) -> bytes:
    try:
        return base64.b64decode(answer[name], validate=True)
    except (KeyError, ValueError, TypeError) as e:
        raise AdiError("fault", "icestore-adi gave no %s" % name) from e


def _number(answer: dict, name: str) -> int:
    value = answer.get(name)
    if type(value) is not int:
        raise AdiError("fault", "icestore-adi gave no %s" % name)
    return value


def _encoded(store: dict[str, bytes]) -> dict[str, str]:
    return {name: _b64(data) for name, data in store.items()}


def _decoded(store: dict[str, str]) -> dict[str, bytes]:
    return {name: base64.b64decode(data, validate=True) for name, data in store.items()}
