"""ICESTORE_CRYPTO=native runs everything with the native app's cryptography."""

import os

import pytest

from icestore.core import crypto, crypto_library, crypto_native
from icestore.host.base import dist

LIBRARY = next((p for n in ("icestore_ffi.dll", "libicestore_ffi.so", "libicestore_ffi.dylib") if (p := dist() / n).is_file()), None)
if LIBRARY:
    crypto_native.load(str(LIBRARY))
if os.environ.get("ICESTORE_CRYPTO") == "native":
    crypto.use(crypto_native)


@pytest.fixture(params=["cryptography", "native"])
def backend(request):
    if request.param == "native" and not LIBRARY:
        pytest.skip("run tools/build_adi.py first")
    before = crypto._backend
    crypto.use({"cryptography": crypto_library, "native": crypto_native}[request.param])
    yield request.param
    crypto.use(before)
