"""Reads certificate files (.p12) without the `cryptography` package, also the ones with 3DES and RC2 that Apple's
Keychain and older tools write. RFC 7292."""

import hashlib
import hmac
from typing import Callable

from .crypto import CryptoError, NoKey, pkcs7_unpad
from .der import Node, parse

DATA, SEALED = "1.2.840.113549.1.7.1", "1.2.840.113549.1.7.6"
PBES2, PBKDF2 = "1.2.840.113549.1.5.13", "1.2.840.113549.1.5.12"
# PKCS #12's own ways: cipher, bytes of the key
OLD = {"1.2.840.113549.1.12.1.3": ("3des", 24), "1.2.840.113549.1.12.1.5": ("rc2", 16),
       "1.2.840.113549.1.12.1.6": ("rc2", 5)}
CIPHERS = {"2.16.840.1.101.3.4.1.2": ("aes", 16), "2.16.840.1.101.3.4.1.22": ("aes", 24),
           "2.16.840.1.101.3.4.1.42": ("aes", 32), "1.2.840.113549.3.7": ("3des", 24)}
HASHES = {"1.3.14.3.2.26": "sha1", "2.16.840.1.101.3.4.2.1": "sha256", "2.16.840.1.101.3.4.2.2": "sha384",
          "2.16.840.1.101.3.4.2.3": "sha512", "1.2.840.113549.2.7": "sha1", "1.2.840.113549.2.9": "sha256",
          "1.2.840.113549.2.10": "sha384", "1.2.840.113549.2.11": "sha512"}
KEY_BAG, SEALED_KEY_BAG, CERT_BAG = ("1.2.840.113549.1.12.10.1.%d" % n for n in (1, 2, 3))
FOR_KEY, FOR_IV, FOR_MAC = 1, 2, 3
MAX_ROUNDS = 5_000_000

Decrypt = Callable[[str, bytes, bytes, bytes], bytes]


def read(data: bytes, password: str, decrypt: Decrypt) -> tuple[bytes, bytes]:
    """The key (PKCS #8) and its certificate. ValueError: the password is wrong, or it is no such file."""
    try:
        _, content, mac = parse(data).children
        safe = _data(content)
        # Without a password there are two usual ways to write that.
        if not any(_mac_fits(mac, safe, p) for p in ([_text(password)] if password else [b"\0\0", b""])):
            raise CryptoError("the password is wrong")
        keys, certs = [], []
        for part in parse(safe).children:
            kind = part.children[0].oid()
            if kind == DATA:
                inner = _data(part)
            elif kind == SEALED:
                _, how, sealed = part.children[1].children[0].children[1].children
                inner = _open(how, sealed.content, password, decrypt)
            else:
                continue
            for bag in parse(inner).children:
                name, value = bag.children[0].oid(), bag.children[1].children[0]
                mark = _mark(bag)
                if name == KEY_BAG:
                    keys.append((mark, value.raw))
                elif name == SEALED_KEY_BAG:
                    keys.append((mark, _open(value.children[0], value.children[1].content, password, decrypt)))
                elif name == CERT_BAG:
                    certs.append((mark, parse(value.children[1].children[0].content).raw))
    except (IndexError, KeyError) as e:
        raise ValueError("this is not a certificate file") from e
    if not keys or not certs:
        raise NoKey
    mark, key = keys[0]
    return key, next((c for m, c in certs if m == mark), certs[0][1])


def _data(info: Node) -> bytes:
    if info.children[0].oid() != DATA:
        raise ValueError("this is not a certificate file")
    return info.children[1].children[0].content


def _mark(bag: Node) -> bytes:
    """localKeyId: which certificate belongs to which key."""
    for a in bag.children[2].children if len(bag.children) > 2 else []:
        if a.children[0].oid() == "1.2.840.113549.1.9.21":
            return a.children[1].children[0].content
    return b""


def _rounds(node: Node) -> int:
    n = node.integer()
    if not 1 <= n <= MAX_ROUNDS:
        raise ValueError("this is not a certificate file")
    return n


def _mac_fits(mac: Node, data: bytes, password: bytes) -> bool:
    (how, digest), salt = mac.children[0].children, mac.children[1].content
    name = HASHES[how.children[0].oid()]
    rounds = _rounds(mac.children[2]) if len(mac.children) > 2 else 1
    key = derive(name, password, salt, rounds, FOR_MAC, hashlib.new(name).digest_size)
    return hmac.compare_digest(hmac.digest(key, data, name), digest.content)


def _open(how: Node, sealed: bytes, password: str, decrypt: Decrypt) -> bytes:
    kind, about = how.children
    if kind.oid() in OLD:
        cipher, size = OLD[kind.oid()]
        salt, rounds = about.children[0].content, _rounds(about.children[1])
        key, iv = (derive("sha1", _text(password), salt, rounds, use, n) for use, n in ((FOR_KEY, size), (FOR_IV, 8)))
    elif kind.oid() == PBES2:
        making, scheme = about.children
        cipher, size = CIPHERS[scheme.children[0].oid()]
        iv = scheme.children[1].content
        if making.children[0].oid() != PBKDF2:
            raise ValueError("this file is protected in an unknown way")
        salt, rounds, *more = making.children[1].children
        name = next((HASHES[m.children[0].oid()] for m in more if m.children), "sha1")
        key = hashlib.pbkdf2_hmac(name, password.encode(), salt.content, _rounds(rounds), size)
    else:
        raise ValueError("this file is protected in an unknown way")
    plain = decrypt(cipher, key, iv, sealed)
    if cipher == "aes":
        return pkcs7_unpad(plain)
    n = plain[-1] if plain else 0
    if not 1 <= n <= 8 or plain[-n:] != bytes([n]) * n:
        raise CryptoError("wrong padding")
    return plain[:-n]


def _text(password: str) -> bytes:
    return password.encode("utf-16-be") + b"\0\0"


def derive(name: str, password: bytes, salt: bytes, rounds: int, use: int, size: int) -> bytes:
    """A key from a password, RFC 7292 appendix B.2."""
    block = hashlib.new(name).block_size

    def filled(b: bytes) -> bytes:
        n = -(-len(b) // block) * block
        return (b * (n // len(b) + 1))[:n] if b else b""
    data, out = filled(salt) + filled(password), b""
    while True:
        digest = hashlib.new(name, bytes([use]) * block + data).digest()
        for _ in range(rounds - 1):
            digest = hashlib.new(name, digest).digest()
        out += digest
        if len(out) >= size:
            return out[:size]
        plus = int.from_bytes(filled(digest)[:block], "big") + 1
        data = b"".join(((int.from_bytes(data[i:i + block], "big") + plus) % (1 << 8 * block)).to_bytes(block, "big")
                        for i in range(0, len(data), block))
