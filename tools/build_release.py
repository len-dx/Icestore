"""Builds dist/release/. Run tools/build_adi.py first.

    python tools/build_release.py               icestore.pyz only, to try it out
    python tools/build_release.py --key FILE    also the signed manifest; makes the key if FILE is missing

Keep the key file outside this folder and make a backup: without it there are no more updates."""

import argparse
import hashlib
import json
import os
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from icestore import __version__  # noqa: E402
from icestore.core import crypto  # noqa: E402

KINDS = {".py", ".cer", ".html", ".css", ".js", ".svg", ".yaml"}
WASM = "icestore-adi.wasm"
MIN_IOS = "17.4"
START = b"import sys\n\nfrom icestore.__main__ import main\n\nsys.exit(main(sys.argv[1:]))\n"


def contents() -> dict[str, bytes]:
    files = {p.relative_to(ROOT).as_posix(): p.read_bytes()
             for p in (ROOT / "icestore").rglob("*") if p.is_file() and p.suffix in KINDS}
    files["icestore/" + WASM] = (ROOT / "dist" / WASM).read_bytes()
    files["__main__.py"] = START
    for name in ("LICENSE", "NOTICE"):
        files[name] = (ROOT / name).read_bytes()
    return files


def build(out: Path) -> Path:
    """The same files always give the same archive."""
    out.mkdir(parents=True, exist_ok=True)
    path = out / "icestore.pyz"
    with zipfile.ZipFile(path, "w") as z:
        for name, data in sorted(contents().items()):
            info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o644 << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, data)
    return path


def sign(archive: Path, seed: bytes) -> None:
    data = archive.read_bytes()
    manifest = json.dumps({"version": __version__, "min_ios": MIN_IOS, "files": {
        archive.name: {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}}}, indent=1).encode()
    archive.with_name("manifest.json").write_bytes(manifest)
    archive.with_name("manifest.sig").write_bytes(crypto.ed25519_sign(seed, manifest))


def key(path: Path) -> bytes:
    if path.resolve().is_relative_to(ROOT):
        sys.exit("Keep the key outside the source folder.")
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            f.write(os.urandom(32).hex())
        print("made a new key:", path)
    return bytes.fromhex(path.read_text().strip())


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--key", type=Path)
    options = parser.parse_args()
    archive = build(ROOT / "dist" / "release")
    print(archive, archive.stat().st_size, "bytes")
    if options.key:
        seed = key(options.key)
        sign(archive, seed)
        print("public key", crypto.ed25519_public(seed).hex())


if __name__ == "__main__":
    main()
