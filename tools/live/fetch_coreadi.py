"""Downloads CoreADI from Apple into .local/ (git-ignored) for development."""

import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from icestore.anisette import coreadi  # noqa: E402


def fetch(url, first, last):
    request = urllib.request.Request(url, headers={"Range": "bytes=%d-%d" % (first, last)})
    with urllib.request.urlopen(request, timeout=60) as reply:
        if reply.status != 206:
            raise SystemExit("Apple's server ignored the byte range (HTTP %d)" % reply.status)
        return reply.read(last - first + 2)


if __name__ == "__main__":
    folder = ROOT / ".local"
    folder.mkdir(exist_ok=True)
    path = coreadi.ensure(folder, fetch)
    print(path.name, path.stat().st_size, coreadi._sha256(path.read_bytes()))
