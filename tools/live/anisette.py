"""Registers one invented machine with Apple and makes Anisette codes with it. No Apple ID is used.

    python tools/live/anisette.py [--engine icestore|wasm|unicorn] [--reference OS_FINDMY_E] [--wait 90]

Contacts Apple: ask the owner first. At most 5 new machines a day; stops at the first refusal.
Prints lengths, codes, instruction counts and times, never the values. The machine is kept in
.local/live-ENGINE.json and used again by the next run."""

import argparse
import json
import sys
import time
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from icestore.anisette.engine import AdiError, Engine, Otp, ProgramRunner  # noqa: E402
from icestore.anisette.midservice import MidService, https_send  # noqa: E402
from icestore.anisette.provider import AnisetteError, LocalProvider  # noqa: E402

LOCAL = ROOT / ".local"
LIBRARY = LOCAL / "CoreADI-4.19-x86_64"
PER_DAY = 5


class TalkingRunner(ProgramRunner):
    def run(self, folder, timeout):
        op = json.loads((folder / "request.json").read_bytes())["op"]
        start = time.perf_counter()
        super().run(folder, timeout)
        took = time.perf_counter() - start
        r = json.loads((folder / "response.json").read_bytes())
        said = "%d instructions" % r["instructions"] if r["ok"] else "%(kind)s %(code)s: %(detail)s" % r["error"]
        print("  %-7s %6.2f s  %s" % (op, took, said))


class UnicornEngine:
    """os-findmy-e's own code under Unicorn: tells a refusal by Apple from a fault of our interpreter."""

    def __init__(self, folder):
        sys.path.insert(0, str(Path(folder).resolve() / "tools" / "machoadi"))
        import adi_run
        self.adi_run = adi_run
        self.live = None

    def _machine(self, m):
        adi = self.adi_run.CoreADI(LIBRARY)
        adi.stubs.hostuuid = bytes.fromhex(m.host_uuid)
        for name, data in m.store.items():
            adi.stubs.files["/Users/Shared/adi/" + name] = bytearray(data)
        self._check(adi.initialize())
        return adi

    def _check(self, r):
        print("  unicorn", r.name, r.rc, r.ret)
        if not r.ok:
            raise AdiError("adi", r.name, r.ret)
        return r.outputs

    def _store(self, m, adi):
        files = {p.rsplit("/", 1)[1]: bytes(d) for p, d in adi.stubs.files.items()}
        files.pop("adi.pb", None)
        m.store = files

    def begin(self, m, spim):
        self.live = self._machine(m)
        out = self._check(self.live.provisioning_start(-2, spim))
        return out["cpim"], out["session_id"]

    def end(self, m, session, ptm, tk, routing):
        self._check(self.live.provisioning_end(session, ptm, tk))
        self._check(self.live.set_routing(-2, routing))
        self._store(m, self.live)

    def destroy(self, m, session):
        self.live = None

    def otp(self, m):
        adi = self._machine(m)
        out = self._check(adi.request_otp(-2))
        routing = self._check(adi.get_routing(-2))["routing"]
        self._store(m, adi)
        return Otp(out["mid"], out["otp"], routing)


def count_machine(delta=1):
    """Refuses a sixth new machine on one day."""
    path = LOCAL / "live-count.json"
    counts = json.loads(path.read_text()) if path.exists() else {}
    today = date.today().isoformat()
    if counts.get(today, 0) >= PER_DAY:
        raise SystemExit("already %d new machines today; go on tomorrow" % PER_DAY)
    path.write_text(json.dumps({today: counts.get(today, 0) + delta}))


def main():
    args = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    args.add_argument("--engine", choices=["icestore", "wasm", "unicorn"], default="icestore")
    args.add_argument("--reference", help="folder of os-findmy-e, for --engine unicorn")
    args.add_argument("--wait", type=float, default=90, help="seconds between the two codes")
    args = args.parse_args()

    if args.engine == "unicorn":
        engine = UnicornEngine(args.reference)
    else:
        native = ROOT / "dist" / ("icestore-adi.exe" if sys.platform == "win32" else "icestore-adi")
        argv = [str(native)] if args.engine == "icestore" else [
            "node", "--no-warnings", str(ROOT / "tools" / "dev" / "run_wasi.mjs"), str(ROOT / "dist" / "icestore-adi.wasm")]
        engine = Engine(TalkingRunner(argv), LIBRARY, LOCAL / "work")

    send = https_send()

    def talk(method, url, headers, body):
        name = url.split("?")[0].rsplit("/", 1)[1]
        if "finish" in name.lower():
            count_machine()
        http, reply, data = send(method, url, headers, body)
        print("  Apple: %s HTTP %d, %d bytes" % (name, http, len(data)))
        return http, reply, data

    path = LOCAL / ("live-%s.json" % args.engine)
    provider = LocalProvider(engine, MidService(talk), lambda: path.read_bytes() if path.exists() else None,
                             path.write_bytes)
    try:
        first = provider.headers()
        print("code 1: machine %d, code %d characters, routing %d" %
              (len(first.machine_id), len(first.otp), first.routing))
        print("waiting %g s" % args.wait)
        time.sleep(args.wait)
        second = provider.headers()
    except AnisetteError as e:
        raise SystemExit("FAILED (%s): %s" % (e.reason, e))
    same, changed = first.machine_id == second.machine_id, first.otp != second.otp
    print("code 2: same machine %s, new code %s" % (same, changed))
    print("PASS" if same and changed else "FAILED")


if __name__ == "__main__":
    main()
