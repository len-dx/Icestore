"""Cryptography through Icestore's own library, see adi/icecrypto. The same functions as crypto_library.py."""

import ctypes
import hmac
import os
import struct
from dataclasses import dataclass

from . import der
from .crypto import CryptoError, NoKey

CBC_OPEN, CBC_SEAL, GCM_OPEN, CHACHA_SEAL, CHACHA_OPEN, ED_PUBLIC, ED_SIGN, ED_VALID, X_PUBLIC, X_SHARED, RSA_NEW, \
    RSA_PUBLIC, RSA_SIGN = range(1, 14)
INPUT, REFUSED = -1, -2
SPARE = 4096  # an answer is never longer than its question by more than that
_function = None


def load(path: str | None = None) -> None:
    """`path`: of the library; None when it is a part of the running program."""
    global _function
    f = ctypes.CDLL(path).ice_crypto
    f.restype = ctypes.c_int64
    f.argtypes = [ctypes.c_uint32, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t]
    _function = f


def _call(op: int, *fields: bytes) -> bytes:
    if not _function:
        load()
    question = b"".join([part for f in fields for part in (struct.pack("<I", len(f)), f)])
    out = ctypes.create_string_buffer(len(question) + SPARE)
    n = _function(op, question, len(question), out, len(out))
    if n == REFUSED:
        raise CryptoError("the data does not fit the key")
    if n < 0:
        raise ValueError("the input cannot be used")
    return ctypes.string_at(out, n)


def hkdf_sha512(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    key, out, block = hmac.digest(salt or bytes(64), ikm, "sha512"), b"", b""
    while len(out) < length:
        block = hmac.digest(key, block + info + bytes([len(out) // 64 + 1]), "sha512")
        out += block
    return out[:length]


def aes_cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    return cbc_decrypt("aes", key, iv, data)


def cbc_decrypt(cipher: str, key: bytes, iv: bytes, data: bytes) -> bytes:
    """`cipher`: aes, 3des or rc2"""
    if len(data) % (16 if cipher == "aes" else 8):
        raise CryptoError("the encrypted data is cut off")
    return _call(CBC_OPEN, cipher.encode(), key, iv, data)


def aes_cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    return _call(CBC_SEAL, key, iv, data)


def aes_gcm_open(key: bytes, nonce: bytes, sealed: bytes, aad: bytes = b"") -> bytes:
    return _call(GCM_OPEN, key, nonce, sealed, aad)


def chacha_seal(key: bytes, nonce: bytes, data: bytes, aad: bytes = b"") -> bytes:
    return _call(CHACHA_SEAL, key, nonce, data, aad)


def chacha_open(key: bytes, nonce: bytes, sealed: bytes, aad: bytes = b"") -> bytes:
    return _call(CHACHA_OPEN, key, nonce, sealed, aad)


def ed25519_public(seed: bytes) -> bytes:
    return _call(ED_PUBLIC, seed)


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    return _call(ED_SIGN, seed, message)


def ed25519_valid(public: bytes, signature: bytes, message: bytes) -> bool:
    try:
        _call(ED_VALID, public, signature, message)
        return True
    except ValueError:
        return False


def x25519_pair() -> tuple[bytes, bytes]:
    """(private, public)"""
    private = os.urandom(32)
    return private, _call(X_PUBLIC, private)


def x25519_shared(private: bytes, public: bytes) -> bytes:
    try:
        return _call(X_SHARED, private, public)
    except ValueError as e:
        raise CryptoError("the other side's key is not usable") from e


@dataclass(repr=False)
class RsaKey:
    _der: bytes
    _public: bytes

    def der(self) -> bytes:
        return self._der

    def public_pkcs1(self) -> bytes:
        return self._public

    def spki(self) -> bytes:
        return der.seq(der.seq(der.oid("1.2.840.113549.1.1.1"), der.null()), der.bits(self._public))

    def sign_sha256(self, data: bytes) -> bytes:
        return _call(RSA_SIGN, self._der, data)


def rsa_new() -> RsaKey:
    return rsa_load(_call(RSA_NEW))


def rsa_load(key: bytes) -> RsaKey:
    try:
        return RsaKey(bytes(key), _call(RSA_PUBLIC, key))
    except ValueError as e:
        raise CryptoError("this is not an RSA key") from e


def read_p12(data: bytes, password: str) -> tuple[RsaKey, bytes]:
    from .p12read import read
    key, cert = read(data, password, cbc_decrypt)
    try:
        return rsa_load(key), cert
    except CryptoError as e:
        raise NoKey from e
