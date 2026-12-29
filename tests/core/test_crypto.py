import random
import shutil
import subprocess

import pytest

from icestore.core import crypto, crypto_library, crypto_native, p12

h = bytes.fromhex
pytestmark = pytest.mark.usefixtures("backend")


def test_hkdf_sha512():
    # the input of RFC 5869 test 1; the RFC itself has no SHA-512 output, this is the usual one
    okm = crypto.hkdf_sha512(b"\x0b" * 22, h("000102030405060708090a0b0c"), h("f0f1f2f3f4f5f6f7f8f9"), 42)
    assert okm.hex() == "832390086cda71fb47625bb5ceb168e4c8e26a1a16ed34d9fc7fe92c1481579338da362cb8d9f925d7cb"


def test_chacha_rfc_8439():
    key, nonce, aad = bytes(range(0x80, 0xA0)), h("070000004041424344454647"), h("50515253c0c1c2c3c4c5c6c7")
    plain = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, "
             b"sunscreen would be it.")
    sealed = crypto.chacha_seal(key, nonce, plain, aad)
    assert sealed[-16:].hex() == "1ae10b594f09e26a7e902ecbd0600691"
    assert crypto.chacha_open(key, nonce, sealed, aad) == plain
    for bad in (sealed[:-1], b"", b"\0" + sealed[1:]):
        with pytest.raises(crypto.CryptoError):
            crypto.chacha_open(key, nonce, bad, aad)


def test_x25519_rfc_7748():
    a = h("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    b = h("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    assert crypto.x25519_shared(a, b).hex() == "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
    (p, q), (r, s) = crypto.x25519_pair(), crypto.x25519_pair()
    assert crypto.x25519_shared(p, s) == crypto.x25519_shared(r, q)
    with pytest.raises(crypto.CryptoError):
        crypto.x25519_shared(a, bytes(32))


def test_ed25519_rfc_8032():
    seed = h("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    public = crypto.ed25519_public(seed)
    assert public.hex() == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    signature = crypto.ed25519_sign(seed, b"")
    assert signature.hex().startswith("e5564300c360ac729086e2cc806e828a")
    assert crypto.ed25519_valid(public, signature, b"")
    assert not crypto.ed25519_valid(public, signature, b"x") and not crypto.ed25519_valid(b"", b"", b"")


def test_gcm_accepts_16_byte_nonce():
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    key, nonce = bytes(range(32)), bytes(range(16))
    sealed = AESGCM(key).encrypt(nonce, b"token", b"XYZ")
    assert crypto.aes_gcm_open(key, nonce, sealed, b"XYZ") == b"token"
    with pytest.raises(crypto.CryptoError):
        crypto.aes_gcm_open(key, nonce, sealed)


def test_cbc_and_padding():
    # NIST SP 800-38A F.2.5
    key = h("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
    sealed = h("f58c4c04d6e5f1ba779eabfb5f7bfbd6")
    plain = h("6bc1bee22e409f96e93d7e117393172a")
    assert crypto.aes_cbc_encrypt(key, bytes(range(16)), plain) == sealed
    assert crypto.aes_cbc_decrypt(key, bytes(range(16)), sealed) == plain
    assert crypto.pkcs7_unpad(b"abc" + b"\x0d" * 13) == b"abc" and crypto.pkcs7_unpad(b"\x10" * 16) == b""
    for bad in (b"", b"\0" * 16, b"a" * 15 + b"\x02", b"\x11" * 16, b"\x01"):
        with pytest.raises(crypto.CryptoError):
            crypto.pkcs7_unpad(bad)
    with pytest.raises(crypto.CryptoError):
        crypto.aes_cbc_decrypt(key, bytes(16), b"x")


def test_rsa():
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    key = crypto.rsa_new()
    again = crypto.rsa_load(key.der())
    assert again.spki() == key.spki() and key.public_pkcs1() in key.spki()
    signature = again.sign_sha256(b"data")
    serialization.load_der_public_key(key.spki()).verify(signature, b"data", padding.PKCS1v15(), hashes.SHA256())
    with pytest.raises(crypto.CryptoError):
        crypto.rsa_load(b"junk")


def test_backends_agree(backend):
    if backend != "native":
        return
    a, b, r = crypto_library, crypto_native, random.Random(1)
    for size in (0, 1, 15, 16, 1000, 70_000):
        data, key, nonce, aad = r.randbytes(size), r.randbytes(32), r.randbytes(12), r.randbytes(size % 40)
        for x, y in ((a, b), (b, a)):
            assert y.chacha_open(key, nonce, x.chacha_seal(key, nonce, data, aad), aad) == data
            public = x.ed25519_public(key)
            assert public == y.ed25519_public(key) and y.ed25519_valid(public, x.ed25519_sign(key, data), data)
            (p, q), (s, t) = x.x25519_pair(), y.x25519_pair()
            assert x.x25519_shared(p, t) == y.x25519_shared(s, q)
        for n in (16, 32):
            whole = data[:size // 16 * 16]
            sealed = a.aes_cbc_encrypt(key[:n], key[:16], whole)
            assert sealed == b.aes_cbc_encrypt(key[:n], key[:16], whole)
            assert a.aes_cbc_decrypt(key[:n], key[:16], sealed) == b.aes_cbc_decrypt(key[:n], key[:16], sealed) == whole
        assert a.hkdf_sha512(data, aad, nonce, size % 300 + 1) == b.hkdf_sha512(data, aad, nonce, size % 300 + 1)
    for x, y in ((a, b), (b, a)):
        key = x.rsa_new()
        other = y.rsa_load(key.der())
        assert (key.spki(), key.public_pkcs1()) == (other.spki(), other.public_pkcs1())
        assert key.sign_sha256(b"data") == other.sign_sha256(b"data")


def test_bad_lengths_are_errors_and_not_the_end_of_the_program(backend):
    c, r = crypto, random.Random(2)
    for _ in range(200):
        key, nonce, data = (r.randbytes(r.choice((0, 1, 8, 11, 31, 33, 40))) for _ in range(3))
        for work in (lambda: c.aes_gcm_open(key, nonce, data), lambda: c.chacha_open(key, nonce, data),
                     lambda: c.chacha_seal(key, nonce, data), lambda: c.aes_cbc_decrypt(key, nonce, data),
                     lambda: c.aes_cbc_encrypt(key, nonce, data), lambda: c.ed25519_sign(key, data),
                     lambda: c.x25519_shared(key, data), lambda: c.rsa_load(data)):
            with pytest.raises(ValueError):
                work()
    if backend == "native":
        for op in range(20):
            for n in range(6):
                try:
                    crypto_native._call(op, *[bytes(r.randbytes(r.randrange(50))) for _ in range(n)])
                except ValueError:
                    pass


def certificate():
    from tests.sign.build import make_identity
    who = make_identity()
    return who.key, who.cert_der


def test_p12_refuses_what_does_not_fit(backend):
    key, cert = certificate()
    data = p12.write(key, cert, "secret", "n")
    for bad in ("", "Secret"):
        with pytest.raises(p12.P12Error, match="password"):
            p12.read(data, bad)
    for at in range(0, len(data), 97):  # damage is told, or it was at a place that does not count
        try:
            assert p12.read(data[:at] + bytes([data[at] ^ 0x55]) + data[at + 1:], "secret")[1] == cert
        except p12.P12Error:
            pass


OLD = ("-legacy", "-keypbe", "PBE-SHA1-3DES", "-macalg", "sha1")


@pytest.mark.skipif(not shutil.which("openssl"), reason="no openssl")
@pytest.mark.parametrize("password", ["secret", "p\u00e4ss", ""])
@pytest.mark.parametrize("how", [(), ("-macalg", "sha512", "-keypbe", "AES-128-CBC", "-iter", "5000"),
                                 (*OLD, "-certpbe", "PBE-SHA1-RC2-40"), (*OLD, "-certpbe", "PBE-SHA1-RC2-128"),
                                 (*OLD, "-certpbe", "PBE-SHA1-3DES"), (*OLD, "-certpbe", "NONE")])
def test_p12_of_others(backend, how, password, tmp_path):
    key, cert = certificate()
    (tmp_path / "k").write_bytes(key.der())
    (tmp_path / "c").write_bytes(cert)
    (tmp_path / "w").write_bytes(password.encode() + b"\n")

    def run(*args):
        return subprocess.run(["openssl", *args], cwd=tmp_path, capture_output=True)
    run("pkey", "-inform", "DER", "-in", "k", "-out", "k.pem")
    run("x509", "-inform", "DER", "-in", "c", "-out", "c.pem")
    made = run("pkcs12", "-export", "-inkey", "k.pem", "-in", "c.pem", "-out", "p", "-passout", "file:w", *how)
    if made.returncode:
        pytest.skip("this openssl cannot do that: %s" % made.stderr[-200:])
    found, its = p12.read((tmp_path / "p").read_bytes(), password)
    assert found.spki() == key.spki() and its == cert
