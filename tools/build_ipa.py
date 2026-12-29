"""Prepare the native resources or package an Xcode-built device app."""

import argparse
import plistlib
import shutil
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def prepare(certs: Path):
    dest = ROOT / "ios/app"
    if dest.exists():
        shutil.rmtree(dest)
    for path in (ROOT / "icestore").rglob("*"):
        if path.suffix in {".py", ".cer", ".html", ".css", ".js", ".svg", ".yaml"} and path.is_file():
            target = dest / path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)
    for name in ("NOTICE", "LICENSE"):
        shutil.copyfile(ROOT / name, dest / name)
    shutil.copyfile(certs, dest / "cacert.pem")


def package(bundle: Path, out: Path):
    info = plistlib.loads((bundle / "Info.plist").read_bytes())
    if info.get("CFBundleSupportedPlatforms") != ["iPhoneOS"]:
        raise ValueError("Expected an iPhoneOS device build")
    for path in (info["CFBundleExecutable"], "Frameworks/Python.framework/Python", "app/cacert.pem",
                 "app/icestore/web/page/index.html", "app/icestore/web/page/app.js",
                 "app/icestore/host/native.py", "python/lib/python3.14/os.py"):
        if not (bundle / path).is_file():
            raise ValueError(f"Missing {path}")
    out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for path in sorted(bundle.rglob("*")):
            if path.is_symlink():
                raise ValueError(f"Unexpected symlink: {path.name}")
            if path.is_file():
                z.write(path, "Payload/" + path.relative_to(bundle.parent).as_posix())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--certs", type=Path)
    action.add_argument("--bundle", type=Path)
    args = parser.parse_args()
    if args.certs:
        prepare(args.certs)
    else:
        package(args.bundle, ROOT / "dist/release/Icestore.ipa")
