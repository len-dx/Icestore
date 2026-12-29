"""Builds dist/phone/icestore-probe.pyz, a check to run in a-Shell. Run tools/build_adi.py first.

    python tools/dev/build_probe.py
    python -m http.server 8000 --directory dist/phone"""

import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def main():
    out = ROOT / "dist" / "phone" / "icestore-probe.pyz"
    out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.write(ROOT / "tools" / "dev" / "probe" / "__main__.py", "__main__.py")
        z.write(ROOT / "dist" / "icestore-adi.wasm", "icestore-adi.wasm")
        for path in sorted((ROOT / "icestore").rglob("*")):
            if path.suffix in (".py", ".cer"):
                z.write(path, path.relative_to(ROOT).as_posix())
    print(out, out.stat().st_size)


if __name__ == "__main__":
    main()
