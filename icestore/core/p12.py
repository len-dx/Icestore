"""Certificate files (.p12). Written with AES, as current tools expect; the `cryptography` in a-Shell
would write 3DES and RC2, which newer ones refuse. It reads both."""

import hashlib
import hmac
import os

from . import crypto
from .der import ctx, integer, null, octets, oid, seq, set_of, wrap
from .p12read import FOR_MAC, derive

ROUNDS = 2048
WRONG = "The password is wrong, or this is not a certificate file (.p12)."
DATA = "1.2.840.113549.1.7.1"


class P12Error(ValueError):
    pass


def write(key: crypto.RsaKey, cert: bytes, password: str, name: str) -> bytes:
    attributes = set_of(
        seq(oid("1.2.840.113549.1.9.20"), set_of(wrap(30, name.encode("utf-16-be")))),
        seq(oid("1.2.840.113549.1.9.21"), set_of(octets(hashlib.sha1(cert).digest()))))
    cert_bag = seq(oid("1.2.840.113549.1.12.10.1.3"), ctx(0, seq(oid("1.2.840.113549.1.9.22.1"), ctx(0, octets(cert)))),
                   attributes)
    salt, iv = os.urandom(16), os.urandom(16)
    plain = key.der()
    plain += bytes([16 - len(plain) % 16]) * (16 - len(plain) % 16)
    sealed = crypto.aes_cbc_encrypt(hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ROUNDS, 32), iv, plain)
    how = seq(oid("1.2.840.113549.1.5.13"), seq(
        seq(oid("1.2.840.113549.1.5.12"), seq(octets(salt), integer(ROUNDS), seq(oid("1.2.840.113549.2.9"), null()))),
        seq(oid("2.16.840.1.101.3.4.1.42"), octets(iv))))
    key_bag = seq(oid("1.2.840.113549.1.12.10.1.2"), ctx(0, seq(how, octets(sealed))), attributes)
    content = seq(_data(seq(cert_bag)), _data(seq(key_bag)))
    salt = os.urandom(16)
    mac_key = derive("sha256", password.encode("utf-16-be") + b"\0\0", salt, ROUNDS, FOR_MAC, 32)
    mac = hmac.digest(mac_key, content, "sha256")
    return seq(integer(3), _data(content), seq(
        seq(seq(oid("2.16.840.1.101.3.4.2.1"), null()), octets(mac)), octets(salt), integer(ROUNDS)))


def read(data: bytes, password: str) -> tuple[crypto.RsaKey, bytes]:
    """The key and its certificate."""
    try:
        return crypto.read_p12(data, password)
    except crypto.NoKey as e:
        raise P12Error("This file holds no certificate with its RSA key.") from e
    except ValueError as e:
        raise P12Error(WRONG) from e


def _data(content: bytes) -> bytes:
    return seq(oid(DATA), ctx(0, octets(content)))
