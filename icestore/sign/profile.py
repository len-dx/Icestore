"""Provisioning profiles: Apple's permission for one App ID on certain devices."""

import plistlib
from dataclasses import dataclass, field
from datetime import datetime, timezone


@dataclass
class Profile:
    uuid: str
    name: str
    app_id: str  # with the team in front
    team: str
    expires: float
    created: float
    entitlements: dict = field(repr=False)
    devices: list[str] = field(repr=False)
    certificates: list[bytes] = field(repr=False)


def read(data: bytes) -> Profile:
    """Raises ValueError. Who signed the profile is for iOS to check."""
    start, end = data.find(b"<?xml"), data.rfind(b"</plist>")
    try:
        d = plistlib.loads(data[start:end + 8])
        entitlements = d["Entitlements"]
        return Profile(str(d["UUID"]), str(d.get("Name", "")), str(entitlements["application-identifier"]),
                       str(d["TeamIdentifier"][0]), _time(d["ExpirationDate"]), _time(d["CreationDate"]), entitlements,
                       [str(u) for u in d.get("ProvisionedDevices", [])], list(d.get("DeveloperCertificates", [])))
    except Exception as e:  # plistlib lets several kinds through
        raise ValueError("this is not a provisioning profile") from e


def _time(value: datetime) -> float:
    return value.replace(tzinfo=timezone.utc).timestamp()
