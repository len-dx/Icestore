import pytest

from icestore.core import srp


def prime(n):
    d, r = n - 1, 0
    while d % 2 == 0:
        d, r = d // 2, r + 1
    for a in (2, 3, 5, 7, 11, 13):
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


@pytest.mark.parametrize("group, bits", [(srp.GRANDSLAM, 2048), (srp.PAIRING, 3072)])
def test_groups_are_safe_primes(group, bits):
    assert group.n.bit_length() == bits and prime(group.n) and prime(group.n // 2)


@pytest.mark.parametrize("group", [srp.GRANDSLAM, srp.PAIRING])
@pytest.mark.parametrize("x_of", [lambda g: srp.x_plain(g, b"salt", b"pw"),
                                  lambda g: srp.x_user(g, b"salt", b"me", b"pw")])
def test_both_sides_agree(group, x_of):
    x = x_of(group)
    server, client = srp.Server(group, b"me", b"salt", x), srp.Client(group)
    c = client.finish(b"me", b"salt", server.public, x)
    assert vars(c) == vars(server.finish(client.public))
    assert client.finish(b"me", b"salt", server.public, x + 1).proof != c.proof
    assert len(client.public) == len(server.public) == group.size


@pytest.mark.parametrize("group", [srp.GRANDSLAM, srp.PAIRING])
def test_zero_public_value_refused(group):
    for bad in (b"", b"\0", group.n.to_bytes(group.size, "big"), b"\1" + bytes(group.size)):
        with pytest.raises(ValueError):
            srp.Client(group).finish(b"", b"", bad, 1)
        with pytest.raises(ValueError):
            srp.Server(group, b"", b"", 1).finish(bad)


def test_rfc_5054_appendix_b(monkeypatch):
    n = lambda s: int(s.replace(" ", ""), 16)  # noqa: E731
    group = srp.Group(n(
        "EEAF0AB9 ADB38DD6 9C33F80A FA8FC5E8 60726187 75FF3C0B 9EA2314C 9C256576 D674DF74 96EA81D3 383B4813 D692C6E0"
        "E0D5D8E2 50B98BE4 8E495C1D 6089DAD1 5DC7D7B4 6154D6B6 CE8EF4AD 69B15D49 82559B29 7BCF1885 C529F566 660E57EC"
        "68EDBC3C 05726CC0 2FD4CBF4 976EAA9A FD5138FE 8376435B 9FC61D2F C0EB06E3"), 2, "sha1", True)
    assert group.k == n("7556AA04 5AEF2CDD 07ABAF0F 665C3E81 8913186F")
    salt = bytes.fromhex("BEB25379D1A8581EB5A727673A2441EE")
    x = srp.x_user(group, salt, b"alice", b"password123")
    assert x == n("94B7555A ABE9127C C58CCF49 93DB6CF8 4D16C124")
    a = n("60975527 035CF2AD 1989806F 0407210B C81EDC04 E2762A56 AFD529DD DA2D4393")
    b = n("E487CB59 D31AC550 471E81F0 0F6928E0 1DDA08E9 74A004F4 9E61F5D1 05284D20")
    monkeypatch.setattr(srp.secrets, "randbits", lambda _: a)
    client = srp.Client(group)
    monkeypatch.setattr(srp.secrets, "randbits", lambda _: b)
    server = srp.Server(group, b"alice", salt, x)
    keys = server.finish(client.public)
    assert int.from_bytes(keys.premaster, "big") == n(
        "B0DC82BA BCF30674 AE450C02 87745E79 90A3381F 63B387AA F271A10D 233861E3 59B48220 F7C4693C 9AE12B0A 6F67809F"
        "0876E2D0 13800D6C 41BB59B6 D5979B5C 00A172B4 A2A5903A 0BDCAF8A 709585EB 2AFAFA8F 3499B200 210DCC1F 10EB3394"
        "3CD67FC8 8A2F39A4 BE5BEC4E C0A3212D C346D7E4 74B29EDE 8A469FFE CA686E5A")
