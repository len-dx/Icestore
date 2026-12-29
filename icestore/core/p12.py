"""Certificate files (.p12). Written with AES, as current tools expect; the `cryptography` in a-Shell
would write 3DES and RC2, which newer ones refuse. It reads both."""

import hashlib
import hmac
import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12

from . import crypto
from .der import ctx, integer, null, octets, oid, seq, set_of, wrap

ROUNDS = 2048
DATA = "1.2.840.113549.1.7.1"
MAC_KEY = 3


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
    mac = hmac.new(_derive(password, salt), content, "sha256").digest()
    return seq(integer(3), _data(content), seq(
        seq(seq(oid("2.16.840.1.101.3.4.2.1"), null()), octets(mac)), octets(salt), integer(ROUNDS)))


def read(data: bytes, password: str) -> tuple[crypto.RsaKey, bytes]:
    """The key and its certificate."""
    try:
        key, cert, _ = pkcs12.load_key_and_certificates(data, password.encode())
        if key is None and not password:
            key, cert, _ = pkcs12.load_key_and_certificates(data, None)
    except (ValueError, TypeError) as e:
        raise P12Error("The password is wrong, or this is not a certificate file (.p12).") from e
    if not isinstance(key, rsa.RSAPrivateKey) or cert is None:
        raise P12Error("This file holds no certificate with its RSA key.")
    return crypto.RsaKey(key), cert.public_bytes(serialization.Encoding.DER)


def _data(content: bytes) -> bytes:
    return seq(oid(DATA), ctx(0, octets(content)))


def _derive(password: str, salt: bytes) -> bytes:
    """RFC 7292 appendix B, for one SHA-256 output: the key of the MAC."""
    def filled(b: bytes) -> bytes:
        return (b * (64 // len(b) + 1))[:-(-len(b) // 64) * 64] if len(b) < 64 else (b * 2)[:-(-len(b) // 64) * 64]
    digest = bytes([MAC_KEY]) * 64 + filled(salt) + filled(password.encode("utf-16-be") + b"\0\0")
    for _ in range(ROUNDS):
        digest = hashlib.sha256(digest).digest()
    return digest
