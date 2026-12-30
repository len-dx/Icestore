"""What the account, signing and install parts hand to each other."""

from dataclasses import dataclass, field

from .crypto import RsaKey


@dataclass(repr=False)
class SigningIdentity:
    key: RsaKey
    cert_der: bytes
    chain: list[bytes]
    team_id: str
    serial: str
    machine_id: str


@dataclass
class BundleNeed:
    """What one app or extension needs from the Apple ID."""

    original: str
    name: str
    groups: list[str] = field(default_factory=list)
    increased_memory: bool = False
    extended_virtual_addressing: bool = False
    original_increased_memory: bool = False
    original_extended_virtual_addressing: bool = False
