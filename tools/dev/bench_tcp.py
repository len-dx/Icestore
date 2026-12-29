"""Upload speed through control channel, TLS, TCP and AFC to the simulated device: python -m tools.dev.bench_tcp"""

import os
import tempfile
import time
from pathlib import Path

from icestore.core.store import Store
from icestore.device.afc import Afc
from icestore.device.session import Session
from tests.mock.device import MockDevice

SIZE = 100 << 20

if __name__ == "__main__":
    device = MockDevice()
    with tempfile.TemporaryDirectory() as d:
        big = Path(d) / "big"
        big.write_bytes(os.urandom(SIZE))
        with Session.open(Store(Path(d)), device.record, device.port, "127.0.0.1") as s, Afc.open(s) as afc:
            start = time.perf_counter()
            afc.write_file("x", big)
            print("%.0f MB/s, both ends in this one process" % (SIZE / 1e6 / (time.perf_counter() - start)))
        assert device.files["x"] == big.read_bytes()
    device.close()
