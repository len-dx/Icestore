import datetime
from pathlib import Path

import pytest

import icestore
from icestore.core import der

ROOT_CA = Path(icestore.__file__).parent / "anisette" / "certs" / "AppleRootCA.cer"


def test_known_encodings():
    assert der.oid("1.2.840.113549.1.7.2").hex() == "06092a864886f70d010702"
    assert der.oid("2.999.3").hex() == "0603883703"
    assert [der.integer(n).hex() for n in (0, 127, 128, 256, -1, -128, -129)] == \
        ["020100", "02017f", "02020080", "02020100", "0201ff", "020180", "0202ff7f"]
    assert der.set_of(b"\x02\x01\x05", b"\x02\x01\x01").hex() == "3106020101020105"
    assert der.ctx(0, b"a", False) == b"\x80\x01a" and der.ctx(1, b"") == b"\xa1\x00"
    assert der.bits(b"a") == b"\x03\x02\x00a" and der.null() == b"\x05\x00"


@pytest.mark.parametrize("n", [0, 127, 128, 255, 256, 65536])
def test_long_lengths(n):
    node = der.parse(der.seq(der.octets(b"x" * n), der.utf8("\u00e9"), der.printable("a")))
    assert node.children[0].content == b"x" * n and node.children[1].text() == "\u00e9"


def test_numbers_and_oids_come_back():
    for n in (0, 1, -1, 255, -256, 1 << 70):
        assert der.parse(der.integer(n)).integer() == n
    for o in ("1.2.840.113635.100.6.1.2", "2.5.4.3", "2.999.3", "0.9"):
        assert der.parse(der.oid(o)).oid() == o


def test_truncated_raises():
    whole = der.seq(der.integer(5), der.octets(b"x" * 200))
    for n in range(len(whole)):
        with pytest.raises(der.DerError):
            der.parse(whole[:n])
    for bad in (whole + b"\0", b"\x30\x80\0\0", b"\x1f\x01\0", b"\x30\x02\x02\x05"):
        with pytest.raises(der.DerError):
            der.parse(bad)


def test_depth_limit_32():
    data = b""
    for _ in range(33):
        data = der.seq(data)
    der.parse(data)
    with pytest.raises(der.DerError):
        der.parse(der.seq(data))


def test_cert_info_of_fixture():
    info = der.cert_info(ROOT_CA.read_bytes())
    assert info.serial == 2 and info.common_name == "Apple Root CA"
    assert info.org_unit == "Apple Certification Authority"
    assert info.not_after == datetime.datetime(2035, 2, 9, 21, 40, 36, tzinfo=datetime.timezone.utc)
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization as s
    c = x509.load_der_x509_certificate(ROOT_CA.read_bytes())
    assert info.spki == c.public_key().public_bytes(s.Encoding.DER, s.PublicFormat.SubjectPublicKeyInfo)
    assert info.issuer_der == c.issuer.public_bytes()


def test_damaged_certificate_raises_DerError_only():
    good = ROOT_CA.read_bytes()
    for i in range(400):
        for value in (0, 0x30, 0xFF):
            try:
                der.cert_info(good[:i] + bytes([value]) + good[i + 1:])
            except der.DerError:
                pass
