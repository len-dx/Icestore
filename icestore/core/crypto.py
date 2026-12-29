"""All cryptography goes through here. Two modules do the work and have the same functions: crypto_library.py where
there is the `cryptography` package, crypto_native.py in the native app, for which that package does not exist."""

import hmac


class CryptoError(ValueError):
    """The data was not sealed with this key, or is damaged."""


class NoKey(CryptoError):
    """The file opens, but holds no RSA key with a certificate."""


def same(a: bytes, b: bytes) -> bool:
    """Compares without telling by its time where the two differ."""
    return hmac.compare_digest(a, b)


def pkcs7_unpad(data: bytes) -> bytes:
    n = data[-1] if data else 0
    if not 1 <= n <= 16 or len(data) % 16 or data[-n:] != bytes([n]) * n:
        raise CryptoError("wrong padding")
    return data[:-n]


def use(backend) -> None:
    global _backend
    _backend = backend


try:
    from . import crypto_library as _backend
except ImportError:
    from . import crypto_native as _backend


def __getattr__(name: str):
    return getattr(_backend, name)
