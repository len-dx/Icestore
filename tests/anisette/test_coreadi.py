import gzip
import hashlib
import struct

import pytest

from icestore.anisette import coreadi

NAME = "./System/Library/PrivateFrameworks/CoreADI.framework/Versions/A/CoreADI"


def member(name, data, size=None):
    raw = name.encode() + b"\0"
    size = len(data) if size is None else size
    head = b"070707" + b"0" * 53 + b"%06o" % len(raw) + b"%011o" % size
    return head + raw + data


def fat(data):
    head = struct.pack(">II", 0xCAFEBABE, 2)
    head += struct.pack(">5I", 7, 3, 48, 4, 0)
    head += struct.pack(">5I", 0x01000007, 3, 52, len(data), 0)
    return head + b"I386" + data


@pytest.fixture
def make_payload():
    def make(data, size=None):
        return gzip.compress(member("./other", b"zz") + member(NAME, fat(data), size)
                             + member("TRAILER!!!", b""))
    return make


@pytest.fixture
def pinned(make_payload, monkeypatch):
    payload = make_payload(b"INTEL")
    monkeypatch.setattr(coreadi, "PAYLOAD_SHA256", hashlib.sha256(payload).hexdigest())
    monkeypatch.setattr(coreadi, "LIBRARY_SHA256", hashlib.sha256(b"INTEL").hexdigest())
    monkeypatch.setattr(coreadi, "LAST", coreadi.FIRST + len(payload) - 1)
    return payload


def test_extracts_the_x86_64_slice(make_payload):
    assert coreadi.extract(make_payload(b"INTEL")) == b"INTEL"


def test_rejects_wrong_payload_and_writes_nothing(tmp_path):
    with pytest.raises(coreadi.CoreAdiError, match="download"):
        coreadi.ensure(tmp_path, lambda url, a, b: b"x" * (b - a + 1))
    assert list(tmp_path.iterdir()) == []


def test_short_download_is_refused(tmp_path):
    with pytest.raises(coreadi.CoreAdiError, match="incomplete"):
        coreadi.ensure(tmp_path, lambda url, a, b: b"x")
    assert list(tmp_path.iterdir()) == []


def test_archive_size_field_beyond_end_is_refused(make_payload):
    with pytest.raises(coreadi.CoreAdiError):
        coreadi.extract(make_payload(b"INTEL", size=1 << 20))


@pytest.mark.parametrize("data", [b"", b"not gzip", gzip.compress(b""), gzip.compress(b"070707zz"),
                                  gzip.compress(member("TRAILER!!!", b""))])
def test_junk_is_refused(data):
    with pytest.raises(coreadi.CoreAdiError):
        coreadi.extract(data)


def test_unpacked_size_is_limited(monkeypatch, make_payload):
    monkeypatch.setattr(coreadi, "MAX_UNPACKED", 50)
    with pytest.raises(coreadi.CoreAdiError, match="large"):
        coreadi.extract(make_payload(b"INTEL"))


def test_downloads_the_pinned_range(tmp_path, pinned):
    asked = []
    path = coreadi.ensure(tmp_path, lambda *a: asked.append(a) or pinned)
    assert asked == [(coreadi.URL, coreadi.FIRST, coreadi.LAST)]
    assert path.name == "CoreADI-4.19-x86_64" and path.read_bytes() == b"INTEL"
    assert [p.name for p in tmp_path.iterdir()] == [path.name]


def test_existing_good_file_is_not_downloaded_again(tmp_path, pinned):
    coreadi.ensure(tmp_path, lambda *a: pinned)
    coreadi.ensure(tmp_path, lambda *a: pytest.fail("downloaded again"))


def test_existing_damaged_file_is_replaced(tmp_path, pinned):
    path = coreadi.ensure(tmp_path, lambda *a: pinned)
    path.write_bytes(b"broken")
    assert coreadi.ensure(tmp_path, lambda *a: pinned).read_bytes() == b"INTEL"
