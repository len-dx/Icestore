"""SRP-6a (RFC 5054): proves a password without sending it.

Used as client for Apple's sign-in, and as server for pairing, where iOS Settings is the client.
The two differ in whether g is padded in the proof; Apple refuses the other form."""

import hashlib
import secrets
from dataclasses import dataclass


def _bytes(n: int) -> bytes:
    return n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")


class Group:
    def __init__(self, n: int, g: int, hash_name: str, pad_g: bool):
        self.n, self.g, self.hash_name, self.pad_g = n, g, hash_name, pad_g
        self.size = (n.bit_length() + 7) // 8
        self.k = self.number(_bytes(n), self.pad(g))

    def hash(self, *parts: bytes) -> bytes:
        return hashlib.new(self.hash_name, b"".join(parts)).digest()

    def number(self, *parts: bytes) -> int:
        return int.from_bytes(self.hash(*parts), "big")

    def pad(self, n: int) -> bytes:
        return n.to_bytes(self.size, "big")

    def random(self, public) -> tuple[int, int]:
        """A secret and its public value, which fills the whole width: some of Apple's code pads
        shorter ones and some does not."""
        while True:
            secret = secrets.randbits(256)
            value = public(secret)
            if value.bit_length() > 8 * (self.size - 1):
                return secret, value

    def peer(self, data: bytes) -> int:
        value = int.from_bytes(data, "big")
        if len(data) > self.size or value % self.n == 0:
            raise ValueError("the other side sent an unusable SRP value")
        return value

    def keys(self, user: bytes, salt: bytes, a: int, b: int, shared: int) -> "Keys":
        g = self.pad(self.g) if self.pad_g else _bytes(self.g)
        both = bytes(x ^ y for x, y in zip(self.hash(_bytes(self.n)), self.hash(g)))
        premaster = _bytes(shared)
        session = self.hash(premaster)
        proof = self.hash(both, self.hash(user), salt, _bytes(a), _bytes(b), session)
        return Keys(session, proof, self.hash(_bytes(a), proof, session), premaster)


@dataclass(repr=False)
class Keys:
    session: bytes
    proof: bytes
    server_proof: bytes
    premaster: bytes


class Client:
    def __init__(self, group: Group):
        self.group = group
        self._a, self._public = group.random(lambda a: pow(group.g, a, group.n))
        self.public = _bytes(self._public)

    def finish(self, user: bytes, salt: bytes, server_public: bytes, x: int) -> Keys:
        g = self.group
        b = g.peer(server_public)
        u = g.number(g.pad(self._public), g.pad(b))
        shared = pow((b - g.k * pow(g.g, x, g.n)) % g.n, self._a + u * x, g.n)
        return g.keys(user, salt, self._public, b, shared)


class Server:
    def __init__(self, group: Group, user: bytes, salt: bytes, x: int):
        self.group, self.user, self.salt = group, user, salt
        self._v = pow(group.g, x, group.n)
        self._b, self._public = group.random(lambda b: (group.k * self._v + pow(group.g, b, group.n)) % group.n)
        self.public = _bytes(self._public)

    def finish(self, client_public: bytes) -> Keys:
        g = self.group
        a = g.peer(client_public)
        u = g.number(g.pad(a), g.pad(self._public))
        shared = pow(a * pow(self._v, u, g.n) % g.n, self._b, g.n)
        return g.keys(self.user, self.salt, a, self._public, shared)


def x_plain(group: Group, salt: bytes, secret: bytes) -> int:
    """Apple's sign-in leaves the user name out."""
    return x_user(group, salt, b"", secret)


def x_user(group: Group, salt: bytes, user: bytes, password: bytes) -> int:
    return group.number(salt, group.hash(user, b":", password))


GRANDSLAM = Group(int(
    "AC6BDB41324A9A9BF166DE5E1389582FAF72B6651987EE07FC3192943DB56050"
    "A37329CBB4A099ED8193E0757767A13DD52312AB4B03310DCD7F48A9DA04FD50"
    "E8083969EDB767B0CF6095179A163AB3661A05FBD5FAAAE82918A9962F0B93B8"
    "55F97993EC975EEAA80D740ADBF4FF747359D041D5C33EA71D281E446B14773B"
    "CA97B43A23FB801676BD207A436C6481F1D2B9078717461A5B9D32E688F87748"
    "544523B524B0D57D5EA77A2775D2ECFA032CFBDBF52FB3786160279004E57AE6"
    "AF874E7303CE53299CCC041C7BC308D82A5698F3A8D0C38271AE35F8E9DBFBB6"
    "94B5C803D89F7AE435DE236D525F54759B65E372FCD68EF20FA7111F9E4AFF73", 16), 2, "sha256", True)

PAIRING = Group(int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33"
    "A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7"
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864"
    "D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2"
    "08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF", 16), 5, "sha512", False)
