"""Builds icestore-adi for this computer and as WebAssembly into dist/, and the native app's library for the tests."""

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
APP = "icestore-ffi"  # a library


def build(target=None, package="icestore-adi"):
    profile = "app" if package == APP else "release"
    command = ["cargo", "build", "--profile", profile, "--locked", "-p", package]
    if target:
        command += ["--target", target]
    # Paths of this computer must not end up in the file.
    home = Path(os.environ.get("CARGO_HOME") or Path.home() / ".cargo")
    sysroot = subprocess.run(["rustc", "--print", "sysroot"], check=True, capture_output=True, text=True).stdout.strip()
    flags = ["--remap-path-prefix=%s=%s" % p for p in ((home, "cargo"), (ADI, "adi"), (sysroot, "rust"))]
    env = dict(os.environ)
    if target:
        # wasm3 0.5, which a-Shell's is based on, knows only basic WebAssembly. Rust's ready-made
        # standard library uses more, so it is built again (needs `rustup component add rust-src`).
        flags += ["-C", "target-cpu=mvp"]
        command += ["-Z", "build-std=std,panic_abort"]
        env["RUSTC_BOOTSTRAP"] = "1"
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(flags)
    subprocess.run(command, cwd=ADI, check=True, env=env)
    name = package + (".wasm" if target else ".exe" if sys.platform == "win32" else "")
    if package == APP:
        name = {"win32": "%s.dll", "darwin": "lib%s.dylib"}.get(sys.platform, "lib%s.so") % package.replace("-", "_")
    built = ADI / "target" / (target or "") / profile / name
    DIST.mkdir(exist_ok=True)
    shutil.copyfile(built, DIST / name)
    (DIST / name).chmod(0o755)
    data = built.read_bytes()
    print("%-18s %8d bytes  sha256 %s" % (name, len(data), hashlib.sha256(data).hexdigest()))


if __name__ == "__main__":
    build()
    build(WASM)
    build(package=APP)
