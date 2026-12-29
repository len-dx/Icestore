"""ACCOUNT GATE: tries a real Apple ID from this computer. The user runs it and types the password.

    python tools/live/account.py signin
    python tools/live/account.py teams
    python tools/live/account.py profile UDID com.example.icetest

Prints stages and Apple's codes only. Never revokes a certificate. Saves the sign-in in .local/live-account."""

import getpass
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from icestore.app import App  # noqa: E402
from icestore.apple import appids, identity  # noqa: E402
from icestore.core import log  # noqa: E402
from icestore.core.store import Store  # noqa: E402
from icestore.core.types import BundleNeed  # noqa: E402
from icestore.host.desktop import DesktopHost  # noqa: E402


def answer(question) -> dict:
    print("\n== %s\n%s" % (question.title, question.text))
    values = {}
    for f in question.fields:
        for value, label in f.options:
            print("   %s = %s" % (value, label))
        read = getpass.getpass if f.kind == "password" else input
        values[f.name] = read("%s [%s]: " % (f.label, f.value)) or f.value
    names = [b.id for b in question.buttons]
    values["button"] = input("%s [%s]: " % (" / ".join(names), names[0])) or names[0]
    return values


def main() -> int:
    if len(sys.argv) < 2 or sys.argv[1] not in ("signin", "teams", "profile"):
        print(__doc__)
        return 2
    store = Store(ROOT / ".local" / "live-account")
    app = App(DesktopHost(), store)

    def work(task):
        part = app.account
        if sys.argv[1] == "signin":
            return part._sign_in_task(task)
        portal = part.portal(task, part.current(task).id)
        team = part.team(portal, task)
        certs = portal.certificates(team.id)
        print("team free: %s, certificates: %d, App IDs: %d" % (team.free, len(certs), len(portal.app_ids(team.id))))
        if sys.argv[1] == "teams":
            return {"text": "ok"}
        identity.ensure(portal, team, store, task.ask)
        print("device added: %s" % portal.add_device(team.id, sys.argv[2], "iPhone"))
        got = appids.ensure(portal, team, [BundleNeed(sys.argv[3], "Ice Test")], True)[sys.argv[3]]
        ok = sys.argv[2].encode() in got.profile
        return {"text": "profile: %d bytes, lists the device: %s" % (len(got.profile), bool(ok))}

    task = app.tasks.start("live", {}, work)
    while not task.ended:
        if q := task.question:
            task.answer(q.id, answer(q))
        time.sleep(0.1)
    print("\n".join(log.tail(60)))
    print(task.state, task.result or task.error)
    return task.state != "done"


if __name__ == "__main__":
    sys.exit(main())
