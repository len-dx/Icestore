import base64
import threading
import time

import pytest

from icestore.anisette.engine import AdiError, Otp
from icestore.anisette.midservice import MidService
from icestore.anisette.provider import AnisetteError, LocalProvider
from tests.mock.midservice import MockApple


class FakeEngine:
    """Remembers its calls; the store shows what happened to the machine."""

    def __init__(self, log):
        self.log = log
        self.fail = {}
        self.count = 0

    def _do(self, name, m):
        self.log.append(name)
        if self.fail.get(name):
            raise self.fail[name].pop(0)

    def begin(self, m, spim):
        self._do("begin", m)
        assert spim == b"SPIM"
        return b"CPIM", 1

    def end(self, m, session, ptm, tk, routing):
        self._do("end", m)
        assert (session, ptm, tk, routing) == (1, b"PTM", b"TK", 17106176)
        m.store = {"adi-000001F5.pb": m.device_id.encode()}

    def destroy(self, m, session):
        self._do("destroy", m)

    def otp(self, m):
        self._do("otp", m)
        assert m.store == {"adi-000001F5.pb": m.device_id.encode()}
        self.count += 1
        return Otp(b"MID", b"OTP%d" % self.count, 1)

    def sync(self, m, sim):
        self._do("sync", m)
        assert sim == b"SIM"
        return b"MID2", b"SRM"


class Rig:
    def __init__(self):
        self.log = []
        self.apple = MockApple()
        self.engine = FakeEngine(self.log)
        self.saved = None
        self.now = time.time

    def save(self, data):
        self.log.append("save")
        self.saved = data

    def provider(self):
        return LocalProvider(self.engine, MidService(self.apple), lambda: self.saved, self.save,
                             now=lambda: self.now())

    def devices(self):
        return [h["X-Mme-Device-Id"] for _, h, _ in self.apple.named("midFinishProvisioning")]


@pytest.fixture
def rig():
    return Rig()


def failure(call):
    with pytest.raises(AnisetteError) as e:
        call()
    return e.value.reason


def test_provisions_once_for_parallel_callers(rig):
    p, got = rig.provider(), []
    threads = [threading.Thread(target=lambda: got.append(p.headers())) for _ in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(got) == 8 and len(rig.devices()) == 1
    assert len({h.otp for h in got}) == 8 and len({h.device_id for h in got}) == 1


def test_store_is_saved_right_after_end(rig):
    rig.provider().headers()
    assert rig.log == ["save", "begin", "end", "save", "otp", "save"]


def test_saved_machine_is_used_again(rig):
    a = rig.provider().headers()
    b = rig.provider().headers()
    assert a.device_id == b.device_id and len(rig.devices()) == 1


def test_killed_before_save_uses_new_device_id(rig):
    rig.engine.fail["end"] = [KeyboardInterrupt()]
    with pytest.raises(KeyboardInterrupt):
        rig.provider().headers()
    first = rig.devices()[0]
    assert rig.provider().headers().device_id != first


def test_failed_finish_destroys_session(rig):
    rig.apple.fail["midFinishProvisioning"] = [(500, 0)]
    assert failure(rig.provider().headers) == "refused"
    assert rig.log == ["save", "begin", "destroy"]


def test_29002_gets_one_new_identity_then_gives_up(rig):
    rig.apple.fail["midFinishProvisioning"] = [(433, -29002), (433, -29002), (433, -29002)]
    assert failure(rig.provider().headers) == "refused"
    assert len(set(rig.devices())) == len(rig.devices()) == 2


def test_429_is_throttled_without_new_identity(rig):
    rig.apple.fail["midFinishProvisioning"] = [(429, 0)]
    assert failure(rig.provider().headers) == "throttled"
    assert len(rig.devices()) == 1


@pytest.mark.parametrize("error", [-90, 90])
def test_clock_off_by_more_than_60_s_is_reason_clock(rig, error):
    rig.now = lambda: time.time() + error
    assert failure(rig.provider().headers) == "clock"
    assert rig.devices() == [] and rig.log == []
    rig.now = lambda: time.time() + 30
    assert rig.provider().headers()


def test_refusal_with_a_wrong_clock_blames_the_clock(rig):
    rig.now = lambda: time.time() + 3600
    rig.apple.fail["midStartProvisioning"] = [(433, -1)]
    assert failure(rig.provider().headers) == "clock"


def test_resync_sends_mid_and_srm_and_saves_store(rig):
    p = rig.provider()
    p.headers()
    rig.log.clear()
    rig.apple.sync_answer = {"X-Apple-I-MD-RINFO": 84215040}
    h = p.resync(b"SIM")
    assert rig.log == ["sync", "save", "save", "otp", "save"]
    sent = rig.apple.named("midSyncMachine")[0][2]
    assert sent == {"srm": base64.b64encode(b"SRM").decode(), "X-Apple-I-MD-M": base64.b64encode(b"MID2").decode(),
                    "X-Apple-I-MD-RINFO": 17106176}
    assert h.routing == rig.provider().headers().routing == 84215040


def test_useless_store_leads_to_one_new_identity(rig):
    p = rig.provider()
    first = p.headers().device_id
    rig.engine.fail["otp"] = [AdiError("adi", "no", -45061)]
    assert p.headers().device_id != first
    rig.engine.fail["otp"] = [AdiError("adi", "no", -45061), AdiError("adi", "no", -45061)]
    assert failure(p.headers) == "unsupported"


@pytest.mark.parametrize("saved", [b"{", b"[]", b"{}", b'{"pending": false, "machine": {}}', b"\xff"])
def test_damaged_identity_is_replaced(rig, saved):
    rig.saved = saved
    assert rig.provider().headers()


def test_no_network_is_said(rig):
    def send(*a):
        raise OSError("no route")
    p = LocalProvider(rig.engine, MidService(send), lambda: None, rig.save)
    assert failure(p.headers) == "network"


def test_unsupported_instruction_is_said(rig):
    rig.engine.fail["begin"] = [AdiError("unsupported", "unknown instruction")]
    assert failure(rig.provider().headers) == "unsupported"


def test_new_identity_forgets_the_old_one(rig):
    p = rig.provider()
    first = p.headers().device_id
    p.new_identity()
    assert p.headers().device_id != first


def test_header_values(rig):
    rig.now = lambda: 1_700_000_000.9
    rig.apple.clock = lambda: 1_700_000_000
    h = rig.provider().headers()
    http = h.http()
    assert http["X-Apple-I-MD"] == base64.b64encode(b"OTP1").decode()
    assert http["X-Apple-I-MD-M"] == base64.b64encode(b"MID").decode()
    assert http["X-Apple-I-MD-RINFO"] == "17106176"
    assert http["X-Apple-I-Client-Time"] == "2023-11-14T22:13:20Z"
    assert all(isinstance(v, str) for v in http.values())
    cpd = h.cpd()
    assert cpd["bootstrap"] is True and cpd["pbe"] is False and cpd["X-Mme-Device-Id"] == h.device_id


def test_headers_do_not_appear_in_repr(rig):
    h = rig.provider().headers()
    assert h.otp not in repr(h) and h.machine_id not in repr(h) and h.device_id not in repr(h)


@pytest.mark.parametrize("step", ["end", "otp"])
def test_lasting_failure_registers_five_machines_a_day_at_most(rig, step):
    code = -45061 if step == "otp" else None
    rig.engine.fail[step] = [AdiError("adi", "no", code) for _ in range(99)]
    reasons = [failure(rig.provider().headers) for _ in range(9)]
    assert len(rig.devices()) == 5 and reasons[-1] == "throttled"
    rig.provider().new_identity()
    assert failure(rig.provider().headers) == "throttled" and len(rig.devices()) == 5
    rig.engine.fail.clear()
    rig.now = rig.apple.clock = lambda: time.time() + 86401
    assert rig.provider().headers()


def test_refused_resync_with_a_wrong_clock_blames_the_clock(rig):
    p = rig.provider()
    p.headers()
    rig.now = lambda: time.time() + 3600
    rig.apple.fail["midSyncMachine"] = [(433, -1)]
    assert failure(lambda: p.resync(b"SIM")) == "clock"


def test_full_disk_is_not_blamed_on_apple(rig):
    def full(data):
        raise OSError("disk full")
    rig.save = full
    p = rig.provider()
    assert failure(p.headers) == failure(p.new_identity) == "storage"
    assert rig.devices() == []
    rig.engine.fail["begin"] = [AdiError("files", "no work folder")]
    rig.save = lambda data: None
    assert failure(rig.provider().headers) == "storage"
