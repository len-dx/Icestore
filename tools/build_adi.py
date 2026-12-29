"""Builds icestore-adi for this computer and as WebAssembly into dist/."""

import hashlib
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ADI = ROOT / "adi"
DIST = ROOT / "dist"
WASM = "wasm32-wasip1"


def build(target=None):
    command = ["cargo", "build", "--release", "--locked", "-p", "icestore-adi"]
    if target:
        command += ["--target", target]
    # Paths of this computer must not end up in the file.
    home = Path(os.environ.get("CARGO_HOME") or Path.home() / ".cargo")
    flags = "\x1f".join(["--remap-path-prefix=%s=cargo" % home, "--remap-path-prefix=%s=adi" % ADI])
    subprocess.run(command, cwd=ADI, check=True, env=dict(os.environ, CARGO_ENCODED_RUSTFLAGS=flags))
    name = "icestore-adi" + (".wasm" if target else ".exe" if sys.platform == "win32" else "")
    built = ADI / "target" / (target or "") / "release" / name
    DIST.mkdir(exist_ok=True)
    shutil.copyfile(built, DIST / name)
    (DIST / name).chmod(0o755)
    data = built.read_bytes()
    print("%-18s %8d bytes  sha256 %s" % (name, len(data), hashlib.sha256(data).hexdigest()))


if __name__ == "__main__":
    build()
    build(WASM)
