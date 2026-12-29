"""Cryptography with the `cryptography` package, which a-Shell has. See crypto.py."""

from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa, x25519
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import pkcs12

from .crypto import CryptoError, NoKey

_RAW = (serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def hkdf_sha512(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    return HKDF(hashes.SHA512(), length, salt, info).derive(ikm)


def aes_cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    if len(data) % 16:
        raise CryptoError("the encrypted data is cut off")
    d = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    return d.update(data) + d.finalize()


def aes_cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    e = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return e.update(data) + e.finalize()


def aes_gcm_open(key: bytes, nonce: bytes, sealed: bytes, aad: bytes = b"") -> bytes:
    return _open(AESGCM(key), nonce, sealed, aad)


def chacha_seal(key: bytes, nonce: bytes, data: bytes, aad: bytes = b"") -> bytes:
    return ChaCha20Poly1305(key).encrypt(nonce, data, aad)


def chacha_open(key: bytes, nonce: bytes, sealed: bytes, aad: bytes = b"") -> bytes:
    return _open(ChaCha20Poly1305(key), nonce, sealed, aad)


def _open(cipher, nonce: bytes, sealed: bytes, aad: bytes) -> bytes:
    if len(sealed) < 16:
        raise CryptoError("the encrypted data is cut off")
    try:
        return cipher.decrypt(nonce, sealed, aad)
    except InvalidTag as e:
        raise CryptoError("the encrypted data does not fit the key") from e


def ed25519_public(seed: bytes) -> bytes:
    return ed25519.Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(*_RAW)


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    return ed25519.Ed25519PrivateKey.from_private_bytes(seed).sign(message)


def ed25519_valid(public: bytes, signature: bytes, message: bytes) -> bool:
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(public).verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


def x25519_pair() -> tuple[bytes, bytes]:
    """(private, public)"""
    key = x25519.X25519PrivateKey.generate()
    private = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                serialization.NoEncryption())
    return private, key.public_key().public_bytes(*_RAW)


def x25519_shared(private: bytes, public: bytes) -> bytes:
    try:
        return x25519.X25519PrivateKey.from_private_bytes(private).exchange(
            x25519.X25519PublicKey.from_public_bytes(public))
    except ValueError as e:
        raise CryptoError("the other side's key is not usable") from e


@dataclass(repr=False)
class RsaKey:
    _key: rsa.RSAPrivateKey

    def der(self) -> bytes:
        return self._key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption())

    def public_pkcs1(self) -> bytes:
        return self._key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.PKCS1)

    def spki(self) -> bytes:
        return self._key.public_key().public_bytes(serialization.Encoding.DER,
                                                   serialization.PublicFormat.SubjectPublicKeyInfo)

    def sign_sha256(self, data: bytes) -> bytes:
        return self._key.sign(data, padding.PKCS1v15(), hashes.SHA256())


def rsa_new() -> RsaKey:
    return RsaKey(rsa.generate_private_key(65537, 2048))


def rsa_load(der: bytes) -> RsaKey:
    try:
        key = serialization.load_der_private_key(der, None)
    except (ValueError, TypeError) as e:
        raise CryptoError("this is not a private key") from e
    if not isinstance(key, rsa.RSAPrivateKey):
        raise CryptoError("this is not an RSA key")
    return RsaKey(key)


def read_p12(data: bytes, password: str) -> tuple[RsaKey, bytes]:
    """The key and its certificate. ValueError: the password is wrong, or it is no such file."""
    try:
        key, cert, _ = pkcs12.load_key_and_certificates(data, password.encode())
        if key is None and not password:
            key, cert, _ = pkcs12.load_key_and_certificates(data, None)
    except TypeError as e:
        raise ValueError(e) from e
    if not isinstance(key, rsa.RSAPrivateKey) or cert is None:
        raise NoKey
    return RsaKey(key), cert.public_bytes(serialization.Encoding.DER)
