"""The icestore-adi program, built by tools/build_adi.py, for this computer and as WebAssembly."""

import base64
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
LIBRARY = ROOT / ".local" / "CoreADI-4.19-x86_64"
NATIVE = ROOT / "dist" / ("icestore-adi.exe" if sys.platform == "win32" else "icestore-adi")
WASM = ROOT / "dist" / "icestore-adi.wasm"
NODE_WASI = ROOT / "tools" / "dev" / "run_wasi.mjs"

b64 = lambda b: base64.b64encode(b).decode()  # noqa: E731

COMMANDS = {
    "native": [str(NATIVE)],
    "wasi": ["node", "--no-warnings", str(NODE_WASI), str(WASM)],
}


def request(op, **more):
    return {"op": op, "now_us": 1_700_000_000_000_000, "host_uuid": "00112233445566778899aabbccddeeff",
            "entropy": b64(bytes((i * 7 + 3) & 255 for i in range(4096))), "store": {}, **more}


@pytest.fixture(params=COMMANDS)
def command(request):
    program = NATIVE if request.param == "native" else WASM
    if not program.exists():
        pytest.skip("run tools/build_adi.py first")
    if request.param == "wasi" and not shutil.which("node"):
        pytest.skip("needs Node")
    return COMMANDS[request.param]


@pytest.fixture
def run(command, tmp_path):
    def call(req, library=None):
        if library is None:
            if not LIBRARY.exists():
                pytest.skip("run tools/live/fetch_coreadi.py first")
            library = LIBRARY.read_bytes()
        (tmp_path / "coreadi.bin").write_bytes(library)
        (tmp_path / "request.json").write_bytes(req if isinstance(req, bytes) else json.dumps(req).encode())
        done = subprocess.run(command, cwd=tmp_path, capture_output=True, timeout=120)
        assert done.returncode == 0, done.stderr
        return json.loads((tmp_path / "response.json").read_bytes())
    return call


def test_status_on_fresh_store(run):
    r = run(request("status"))
    assert r["ok"] and r["ret"] == -45061 and r["instructions"] > 899901
    assert r["store"] == {"adi-000001F5.pb": "", "adi-gb.lck": ""}


def test_store_can_be_handed_back(run):
    first = run(request("status"))["store"]
    again = run(request("status", store=first))
    assert again["ok"] and again["store"] == first


@pytest.mark.parametrize("bad", [b"", b"{", b"[]", b'{"op": "status"}', b'{"op": "\xff"}'])
def test_bad_json_is_kind_input(run, bad):
    r = run(bad, library=b"")
    assert not r["ok"] and r["error"]["kind"] == "input" and r["error"]["detail"]


@pytest.mark.parametrize("change", [{"op": "erase"}, {"host_uuid": "zz"}, {"entropy": "!"}, {"entropy": ""},
                                    {"store": {"a": 1}}, {"store": {"../a": ""}}, {"now_us": -1}])
def test_bad_values_are_kind_input(run, change):
    r = run({**request("status"), **change})
    assert not r["ok"] and r["error"]["kind"] == "input"


def test_wrong_library_hash_is_kind_input(run):
    r = run(request("status"), library=b"not CoreADI")
    assert r["error"]["kind"] == "input" and "CoreADI" in r["error"]["detail"]


def test_adi_error_carries_code(run):
    assert run(request("begin", spim=""))["error"]["code"] == -45032
    r = run(request("otp"))
    assert r["error"]["kind"] == "adi" and r["error"]["code"] == -45061


def test_end_without_a_saved_session_is_kind_input(run):
    r = run(request("end", session=1, ptm="", tk="", routing=0))
    assert r["error"]["kind"] == "input"


def test_stdio_matches_file_mode(run, command):
    by_file = run(request("status"))
    req = request("status", library=b64(LIBRARY.read_bytes()))
    done = subprocess.run(command + ["--stdio"], input=json.dumps(req).encode(), capture_output=True, timeout=120)
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout) == by_file


def test_same_answer_from_both_builds(tmp_path):
    if not (NATIVE.exists() and WASM.exists() and LIBRARY.exists() and shutil.which("node")):
        pytest.skip("needs both builds")
    req = json.dumps(request("status", library=b64(LIBRARY.read_bytes()))).encode()
    a, b = (subprocess.run(c + ["--stdio"], input=req, capture_output=True, cwd=tmp_path).stdout
            for c in COMMANDS.values())
    assert a and a == b
