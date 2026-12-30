"""The certificate Icestore signs with. A certificate is only revoked after the user agreed."""

import base64
import uuid
from datetime import datetime, timezone
from importlib import resources
from typing import Callable

from icestore.core import crypto, der, log, p12
from icestore.core.store import Store
from icestore.core.tasks import Button, Cancelled, Field, Question, UserError
from icestore.core.types import SigningIdentity

from .errors import PortalError
from .portal import Cert, Portal, Team

FULL = 7460
MACHINE = "Icestore"
CHAIN = ("AppleWWDRCAG3.cer", "AppleRootCA.cer")
RSA = "1.2.840.113549.1.1.1"
SHA256_RSA = "1.2.840.113549.1.1.11"


def ensure(portal: Portal, team: Team, store: Store, ask: Callable[[Question], dict]) -> SigningIdentity:
    """Our certificate if Apple still lists it, else a new one."""
    key = _key(store, team.id)
    listed = portal.certificates(team.id)
    if key and (cert := _ours(listed, key)):
        return _identity(key, cert, team.id)
    if not key:
        log.line("certificate: making a key")
        key = crypto.rsa_new()
        _keep(store, team.id, key)
    while True:
        try:
            cert = portal.submit_csr(team.id, csr(key), MACHINE, str(uuid.uuid4()).upper()) or \
                _ours(portal.certificates(team.id), key)
            break
        except PortalError as e:
            if e.code != FULL:
                raise
            _make_room(portal, team.id, ask)
    if not cert or not cert.der:
        raise UserError("Apple made the certificate but does not list it yet. Try again in a minute.")
    return _identity(key, cert, team.id)


def current(portal: Portal, team_id: str, store: Store) -> SigningIdentity | None:
    """Our certificate if there is a usable one; nothing is changed."""
    key = _key(store, team_id)
    cert = _ours(portal.certificates(team_id), key) if key else None
    return _identity(key, cert, team_id) if cert else None


def _make_room(portal: Portal, team_id: str, ask: Callable[[Question], dict]) -> None:
    certs = [c for c in portal.certificates(team_id) if c.serial]
    if not certs:
        raise UserError("Apple says there are too many certificates but lists none. Try again tomorrow.")
    answer = ask(Question(
        "Replace a certificate?",
        "This Apple ID already has as many certificates as Apple allows, probably from another sideloading tool.\n"
        "Replacing one stops the apps that were signed with it, until that tool signs them again. If you can export "
        "the certificate there, cancel and import it in Settings instead: then both keep working.",
        [Field("serial", "Certificate", "choice", certs[0].serial, [(c.serial, _label(c)) for c in certs])],
        [Button("cancel", "Cancel"), Button("replace", "Replace it", "danger")]))
    if answer["button"] != "replace":
        raise Cancelled
    log.line("certificate: the user replaces one")
    portal.revoke(team_id, answer["serial"])


def _label(c: Cert) -> str:
    until = c.expires.strftime(", until %d %b %Y") if c.expires else ""
    return (c.machine_name or c.name or "Unnamed") + until


def csr(key: crypto.RsaKey) -> str:
    def name(kind: str, value: bytes) -> bytes:
        return der.set_of(der.seq(der.oid(kind), value))
    subject = der.seq(name("2.5.4.6", der.printable("US")), name("2.5.4.10", der.utf8(MACHINE)),
                      name(der.COMMON_NAME, der.utf8(MACHINE)))
    info = der.seq(der.integer(0), subject, key.spki(), der.ctx(0, b""))
    data = der.seq(info, der.seq(der.oid(SHA256_RSA), der.null()), der.bits(key.sign_sha256(info)))
    text = base64.encodebytes(data).decode()
    return "-----BEGIN CERTIFICATE REQUEST-----\n%s-----END CERTIFICATE REQUEST-----\n" % text


def export_p12(identity: SigningIdentity, password: str) -> bytes:
    return p12.write(identity.key, identity.cert_der, password, "Icestore")


def import_p12(data: bytes, password: str, portal: Portal, team: Team, store: Store) -> SigningIdentity:
    """Uses another tool's certificate from now on, so that neither has to revoke the other's."""
    try:
        key, cert = p12.read(data, password)
    except p12.P12Error as e:
        raise UserError(str(e)) from e
    listed = next((c for c in portal.certificates(team.id) if c.der == cert), None)
    if not listed:
        raise UserError("This certificate does not belong to this Apple ID, or it was revoked.")
    _keep(store, team.id, key)
    return _identity(key, listed, team.id)


def standalone(data: bytes, password: str) -> SigningIdentity:
    """A user-supplied identity for this operation only."""
    try:
        key, cert = p12.read(data, password)
        info = der.cert_info(cert)
    except (p12.P12Error, der.DerError, ValueError) as e:
        raise UserError("Could not read the signing certificate. Check the file and password.") from e
    if not info.org_unit or key.spki() != info.spki:
        raise UserError("The signing key or team does not match the certificate.")
    if not info.not_before <= datetime.now(timezone.utc) < info.not_after:
        raise UserError("The signing certificate is not currently valid.")
    return _identity(key, Cert(format(info.serial, "X"), info.common_name, "", "", info.not_after, cert), info.org_unit)


def _ours(certs: list[Cert], key: crypto.RsaKey) -> Cert | None:
    spki, now = key.spki(), datetime.now(timezone.utc)
    for c in certs:
        try:
            info = der.cert_info(c.der)
        except der.DerError:
            continue
        if info.spki == spki and info.not_after > now:
            return c
    return None


def _identity(key: crypto.RsaKey, cert: Cert, team_id: str) -> SigningIdentity:
    folder = resources.files("icestore.core") / "certs"
    return SigningIdentity(key, cert.der, [(folder / n).read_bytes() for n in CHAIN], team_id, cert.serial,
                           cert.machine_id)


def _key(store: Store, team_id: str) -> crypto.RsaKey | None:
    data = store.read("keys/%s.der" % _safe(team_id))
    try:
        return crypto.rsa_load(data) if data else None
    except crypto.CryptoError:
        log.line("certificate: the saved key is damaged")
        return None


def _keep(store: Store, team_id: str, key: crypto.RsaKey) -> None:
    store.write("keys/%s.der" % _safe(team_id), key.der())


def _safe(team_id: str) -> str:
    if not team_id.isascii() or not team_id.isalnum():
        raise UserError("Apple gave an unusable team.")
    return team_id
