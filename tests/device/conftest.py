import pytest

from icestore.core.store import Store
from icestore.device.session import Session
from tests.mock.device import MockDevice


@pytest.fixture
def device():
    d = MockDevice()
    yield d
    d.close()


@pytest.fixture
def session(device, tmp_path):
    with Session.open(Store(tmp_path), device.record, device.port, "127.0.0.1") as s:
        yield s
