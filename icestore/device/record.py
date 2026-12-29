"""The pairing file: who Icestore is to the device, and the device's key."""

import base64
import os
import plistlib
import uuid
from dataclasses import dataclass, field

from icestore.core import crypto

from .siphash import siphash24

MODEL = "Mac17,7"
PROTOCOL = 26


class WrongPairingFile(Exception):
    """Shown to the user as it is."""


@dataclass
class HostIdentity:
    seed: bytes = field(repr=False)
    identifier: str
    alt_irk: bytes = field(repr=False)

    @classmethod
    def new(cls) -> "HostIdentity":
        return cls(os.urandom(32), str(uuid.uuid4()).upper(), os.urandom(16))

    @property
    def public(self) -> bytes:
        return crypto.ed25519_public(self.seed)

    @property
    def auth_tag(self) -> bytes:
        return siphash24(self.alt_irk, self.identifier.encode())[5::-1]

    def txt(self, name: str) -> list[tuple[str, str]]:
        """What the announcement says, in this order."""
        return [("name", name), ("identifier", self.identifier), ("authTag", base64.b64encode(self.auth_tag).decode()),
                ("model", MODEL), ("flags", "1"), ("ver", str(PROTOCOL)), ("minVer", "17")]


@dataclass
class Peer:
    """The device. Everything may be empty: files from a computer do not name it."""

    udid: str = ""
    identifier: str = ""
    name: str = ""
    model: str = ""
    alt_irk: bytes = field(default=b"", repr=False)
    public_key: bytes = field(default=b"", repr=False)


@dataclass
class PairingRecord:
    host: HostIdentity
    peer: Peer

    def to_plist(self, with_peer: bool = True) -> bytes:
        """Without the peer for other apps: SideStore refuses files that say more."""
        d = {"public_key": self.host.public, "private_key": self.host.seed, "identifier": self.host.identifier,
             "alt_irk": self.host.alt_irk}
        if with_peer:
            d |= {"peer_" + k: v for k, v in vars(self.peer).items()}
        return plistlib.dumps(d)

    @classmethod
    def from_plist(cls, data: bytes) -> "PairingRecord":
        try:
            d = plistlib.loads(data)
        except Exception:  # plistlib lets several kinds through
            d = None
        if not isinstance(d, dict):
            raise WrongPairingFile("This is not a pairing file.")
        if "HostID" in d or "DeviceCertificate" in d:
            raise WrongPairingFile("This is an older kind of pairing file. Make a Remote pairing file with idevice_pair.")

        def get(key, kind):
            return d[key] if isinstance(d.get(key), kind) else kind()
        seed, identifier = get("private_key", bytes), get("identifier", str)
        if len(seed) != 32 or not identifier:
            raise WrongPairingFile("This is not a pairing file.")
        irk = get("alt_irk", bytes)
        host = HostIdentity(seed, identifier, irk if len(irk) == 16 else os.urandom(16))
        if get("public_key", bytes) not in (b"", host.public):
            raise WrongPairingFile("This pairing file is damaged.")
        return cls(host, Peer(*(get("peer_" + f, type(v)) for f, v in vars(Peer()).items())))
