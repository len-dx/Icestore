import json
import os
import re
import sys

import pytest

from icestore.anisette.engine import AdiError, Engine, Machine, ProgramRunner


class FakeRunner:
    def __init__(self):
        self.requests = []
        self.answer = {"ok": True, "store": {}, "ret": 0}
        self.sessions = []

    def run(self, folder, timeout):
        request = json.loads((folder / "request.json").read_bytes())
        self.requests.append(request)
        assert (folder / "coreadi.bin").read_bytes() == b"LIB"
        saved = folder / "session.bin"
        self.sessions.append(saved.read_bytes() if saved.exists() else None)
        if request["op"] == "begin":
            saved.write_bytes(b"SAVED")
        if self.answer is not None:
            answer = self.answer if isinstance(self.answer, bytes) else json.dumps(self.answer).encode()
            (folder / "response.json").write_bytes(answer)


@pytest.fixture
def runner():
    return FakeRunner()


@pytest.fixture
def engine(runner, tmp_path):
    (tmp_path / "lib").write_bytes(b"LIB")
    times = iter(range(100, 200))
    return Engine(runner, tmp_path / "lib", tmp_path / "work", now=lambda: next(times))


def test_engine_sends_real_time_and_new_entropy_each_call(engine, runner):
    m = Machine.new()
    engine.provisioned(m)
    engine.provisioned(m)
    a, b = runner.requests
    assert (a["now_us"], b["now_us"]) == (100_000_000, 101_000_000)
    assert a["entropy"] != b["entropy"] and a["host_uuid"] == b["host_uuid"] == m.host_uuid


def test_adi_pb_is_dropped_from_store(engine, runner):
    runner.answer["store"] = {"adi.pb": "", "adi-000001F5.pb": "AAE="}
    m = Machine.new()
    engine.provisioned(m)
    assert m.store == {"adi-000001F5.pb": b"\0\1"}
    engine.provisioned(m)
    assert runner.requests[1]["store"] == {"adi-000001F5.pb": "AAE="}


def test_session_is_kept_between_begin_and_end_only(engine, runner):
    m = Machine.new()
    runner.answer.update(cpim="Q1A=", session=7)
    assert engine.begin(m, b"SPIM") == (b"CP", 7)
    engine.end(m, 7, b"P", b"T", 5)
    assert runner.sessions == [None, b"SAVED"]
    assert {k: runner.requests[1][k] for k in ("session", "ptm", "tk", "routing")} == \
        {"session": 7, "ptm": "UA==", "tk": "VA==", "routing": 5}
    with pytest.raises(AdiError):
        engine.end(m, 7, b"P", b"T", 5)


@pytest.mark.parametrize("answer", [None, b"", b"{", b"[]", {"ok": True}, {"ok": True, "store": {"a": "!"}, "ret": 0},
                                    {"ok": True, "store": {}}, {"ok": False},
                                    {"ok": False, "error": {"kind": "fault", "code": None, "detail": "x"}}])
def test_work_folder_is_emptied_after_error(engine, runner, answer, tmp_path):
    runner.answer = answer
    with pytest.raises(AdiError) as e:
        engine.provisioned(Machine.new())
    assert e.value.kind == "fault"
    assert list((tmp_path / "work").iterdir()) == []


def test_apple_error_keeps_its_code(engine, runner):
    runner.answer = {"ok": False, "error": {"kind": "adi", "code": -45061, "detail": "no"}}
    with pytest.raises(AdiError) as e:
        engine.otp(Machine.new())
    assert (e.value.kind, e.value.code) == ("adi", -45061)


def test_program_that_hangs_or_fails_is_reported(tmp_path):
    with pytest.raises(AdiError, match="too long"):
        ProgramRunner([sys.executable, "-c", "import time; time.sleep(9)"]).run(tmp_path, 0.5)
    with pytest.raises(AdiError, match="oops"):
        ProgramRunner([sys.executable, "-c", "raise SystemExit('oops')"]).run(tmp_path, 30)
    with pytest.raises(AdiError, match="cannot be started"):
        ProgramRunner([str(tmp_path / "missing")]).run(tmp_path, 30)


def test_new_machine_has_apples_shapes():
    a, b = Machine.new(), Machine.new()
    assert re.fullmatch(r"00006000-[0-9A-F]{16}", a.device_id)
    assert re.fullmatch(r"C02[0-9A-HJ-NP-Z]{9}", a.serial)
    assert re.fullmatch(r"[0-9A-F]{32}", a.local_user) and re.fullmatch(r"[0-9a-f]{32}", a.host_uuid)
    assert a.device_id != b.device_id and a.host_uuid != b.host_uuid


def test_client_info_never_says_macOS_semicolon():
    assert "macOS;" not in Machine.new().client_info


def test_machine_survives_json():
    m = Machine.new()
    m.store = {"a": b"\0\xff"}
    m.routing = 5
    n = Machine.from_json(json.loads(json.dumps(m.to_json())))
    assert vars(n) == vars(m)
    for bad in ({}, {"store": {}}, {**m.to_json(), "store": {"a": "!"}}, {**m.to_json(), "extra": 1}):
        with pytest.raises(ValueError):
            Machine.from_json(bad)


def test_secrets_do_not_appear_in_repr():
    m = Machine.new()
    assert m.device_id not in repr(m) and m.host_uuid not in repr(m)


def test_leftovers_of_killed_runs_are_removed(engine, tmp_path):
    old, young = tmp_path / "work" / "adi-old", tmp_path / "work" / "adi-young"
    for folder in (old, young):
        folder.mkdir(parents=True)
        (folder / "request.json").write_text("secret")
    os.utime(old, (1, 1))
    engine.provisioned(Machine.new())
    assert not old.exists() and young.exists()


def test_unusable_work_folder_is_said(runner, tmp_path):
    (tmp_path / "lib").write_bytes(b"LIB")
    with pytest.raises(AdiError) as e:
        Engine(runner, tmp_path / "lib", tmp_path / "lib").provisioned(Machine.new())
    assert e.value.kind == "files"
