"""Apple code signatures: written the way `codesign` does it, in one pass over the code."""

import hashlib
import plistlib
import struct
import time
from dataclasses import dataclass

from icestore.core import der
from icestore.core.types import SigningIdentity

from .macho import PAGE, BadMachO, Thin, read_exact, read_head

SUPERBLOB, REQUIREMENTS, REQUIREMENT, DIRECTORY = 0xFADE0CC0, 0xFADE0C01, 0xFADE0C00, 0xFADE0C02
ENTITLEMENTS, DER_ENTITLEMENTS, WRAPPER = 0xFADE7171, 0xFADE7172, 0xFADE0B01
SLOT_DIRECTORY, SLOT_INFO, SLOT_REQUIREMENTS, SLOT_RESOURCES = 0, 1, 2, 3
SLOT_ENTITLEMENTS, SLOT_DER, SLOT_CMS = 5, 7, 0x10000
MAIN_BINARY, ALLOW_UNSIGNED = 1, 0x10
SHA256, RSA = "2.16.840.1.101.3.4.2.1", "1.2.840.113549.1.1.1"
WWDR_MARK = der.oid("1.2.840.113635.100.6.2.1")[2:]


@dataclass
class Target:
    """What one binary is signed as, and the files its signature vouches for."""

    identifier: str
    entitlements: dict | None = None
    info_plist: bytes | None = None
    resources: bytes | None = None


def sign(f, size: int, target: Target, identity: SigningIdentity, out, libraries: tuple[str, ...] = ()) -> bytes:
    """Reads one architecture of `size` bytes from `f`, writes it signed to `out` and returns its code hash.
    `libraries`: more libraries for it to load."""
    code = Thin(read_head(f, size), size)
    code_end, had = code.code_end, len(code.head)
    for name in libraries:
        if name not in [x.name for x in code.libraries()]:
            code = Thin(code.with_library(name), size)
    limit = (code_end + 15) & ~15
    if limit > 0xFFFFFFFF:
        raise BadMachO("the file is too big")
    leaf = der.cert_info(identity.cert_der)
    requirements = _requirements(target.identifier, leaf.common_name)
    blobs = {SLOT_REQUIREMENTS: requirements}
    special = {SLOT_REQUIREMENTS: requirements}
    if target.info_plist is not None:
        special[SLOT_INFO] = target.info_plist
    if target.resources is not None:
        special[SLOT_RESOURCES] = target.resources
    flags = 0
    if target.entitlements is not None:
        blobs[SLOT_ENTITLEMENTS] = _blob(ENTITLEMENTS, _plist(target.entitlements))
        blobs[SLOT_DER] = _blob(DER_ENTITLEMENTS, der_entitlements(target.entitlements))
        special |= {k: blobs[k] for k in (SLOT_ENTITLEMENTS, SLOT_DER)}
    if code.is_executable:
        flags = MAIN_BINARY
        if (target.entitlements or {}).get("get-task-allow") is True:
            flags |= ALLOW_UNSIGNED

    def signature(pages: list[bytes]) -> tuple[bytes, bytes]:
        directory = _directory(target.identifier, identity.team_id, limit, special, pages, code, flags)
        cms = _blob(WRAPPER, _cms(directory, identity, leaf))
        return directory, _superblob({**blobs, SLOT_DIRECTORY: directory, SLOT_CMS: cms})

    # The head announces the signature's size, so it is found out first, with empty hashes.
    count = -(-limit // PAGE)
    room = (len(signature([bytes(32)] * count)[1]) + 15) & ~15
    head = code.with_signature(limit, room)[:code_end]
    left, pages = code_end - min(had, code_end), []
    for start in range(0, limit, PAGE):
        want = min(PAGE, limit - start)
        page = head[start:start + want]
        if more := min(want - len(page), left):
            page += read_exact(f, more)
            left -= more
        page = page.ljust(want, b"\0")
        pages.append(hashlib.sha256(page).digest())
        out.write(page)
    directory, blob = signature(pages)
    if len(blob) > room:
        raise BadMachO("the signature has an unexpected size")
    out.write(blob.ljust(room, b"\0"))
    return hashlib.sha256(directory).digest()[:20]


@dataclass
class Signature:
    identifier: str
    team: str
    entitlements: dict
    cdhash: bytes


def read(f, size: int) -> Signature | None:
    """The signature a file came with; None when it has no readable one. `f` is at the start."""
    try:
        head = read_head(f, size)
        found = Thin(head, size).signature
        if not found or found[2] > 64 << 20:
            return None
        skip, _, length = found[1] - len(head), None, found[2]
        if skip < 0:
            data = head[found[1]:] + read_exact(f, max(0, found[1] + length - len(head)))
        else:
            while skip:
                skip -= len(read_exact(f, min(skip, 1 << 20)))
            data = read_exact(f, length)
        magic, _, count = struct.unpack_from(">III", data)
        if magic != SUPERBLOB or count > 64:
            return None
        blobs = {}
        for slot, at in struct.iter_unpack(">II", data[12:12 + 8 * count]):
            blobs[slot] = data[at:at + struct.unpack_from(">I", data, at + 4)[0]]
        d = blobs[SLOT_DIRECTORY]
        ident, team = struct.unpack_from(">I", d, 20)[0], struct.unpack_from(">I", d, 48)[0]
        given = plistlib.loads(blobs[SLOT_ENTITLEMENTS][8:]) if len(blobs.get(SLOT_ENTITLEMENTS, b"")) > 8 else {}
        return Signature(_text(d, ident), _text(d, team) if team else "", given if isinstance(given, dict) else {},
                         (hashlib.sha256 if d[37] == 2 else hashlib.sha1)(d).digest()[:20])
    except (BadMachO, struct.error, KeyError, IndexError, ValueError, plistlib.InvalidFileException, OSError):
        return None
    except Exception as e:  # a broken XML raises expat's own error
        if type(e).__name__ == "ExpatError":
            return None
        raise


def _text(data: bytes, at: int) -> str:
    return data[at:data.index(b"\0", at)].decode("utf-8", "replace")


def _plist(value: dict) -> bytes:
    return plistlib.dumps(value, sort_keys=True)


def _blob(magic: int, data: bytes) -> bytes:
    return struct.pack(">II", magic, len(data) + 8) + data


def _superblob(blobs: dict[int, bytes]) -> bytes:
    index, body, start = b"", b"", 12 + 8 * len(blobs)
    for slot, data in sorted(blobs.items()):
        index += struct.pack(">II", slot, start + len(body))
        body += data
    return struct.pack(">III", SUPERBLOB, start + len(body), len(blobs)) + index + body


def _directory(identifier: str, team: str, limit: int, special: dict[int, bytes], pages: list[bytes], code: Thin,
               flags: int) -> bytes:
    ident, team_id, highest = identifier.encode() + b"\0", team.encode() + b"\0", max(special)
    names = 88
    hashes = names + len(ident) + len(team_id) + 32 * highest
    return b"".join([
        struct.pack(">9I4B4I4Q", DIRECTORY, hashes + 32 * len(pages), 0x20400, 0, hashes, names, highest, len(pages),
                    limit, 32, 2, 0, PAGE.bit_length() - 1, 0, 0, names + len(ident), 0, 0, code.text.offset,
                    code.text.size, flags),
        ident, team_id,
        *(hashlib.sha256(special[n]).digest() if n in special else bytes(32) for n in range(highest, 0, -1)), *pages])


def _requirements(identifier: str, common_name: str) -> bytes:
    """identifier ID and anchor apple generic and certificate leaf[subject.CN] = NAME
    and certificate 1[field.1.2.840.113635.100.6.2.1] exists"""
    def text(b: bytes) -> bytes:
        return struct.pack(">I", len(b)) + b + bytes(-len(b) % 4)

    def words(*numbers: int) -> bytes:
        return struct.pack(">%dI" % len(numbers), *numbers)
    both, equals, exists = 6, 1, 0
    rule = _blob(REQUIREMENT, b"".join([
        words(1, both, 2), text(identifier.encode()), words(both, 15, both, 11, 0), text(b"subject.CN"), words(equals),
        text(common_name.encode()), words(14, 1), text(WWDR_MARK), words(exists)]))
    return _blob(REQUIREMENTS, words(1, 3, 20) + rule)


def der_entitlements(entitlements: dict) -> bytes:
    return der.wrap(0x70, der.integer(1) + _der(entitlements))


def _der(value) -> bytes:
    if isinstance(value, bool):
        return der.wrap(1, b"\xff" if value else b"\0")
    if isinstance(value, int):
        return der.integer(value)
    if isinstance(value, str):
        return der.utf8(value)
    if isinstance(value, bytes):
        return der.octets(value)
    if isinstance(value, list):
        return der.seq(*map(_der, value))
    if isinstance(value, dict):
        return der.wrap(0xB0, b"".join(der.seq(der.utf8(k), _der(value[k]))
                                       for k in sorted(value, key=lambda k: k.encode())))
    raise BadMachO("an entitlement has an unknown form")


def _cms(directory: bytes, identity: SigningIdentity, leaf: der.CertInfo) -> bytes:
    digest = hashlib.sha256(directory).digest()

    def attribute(kind: str, value: bytes) -> bytes:
        return der.seq(der.oid(kind), der.set_of(value))
    signed = der.set_of(
        attribute("1.2.840.113549.1.9.3", der.oid("1.2.840.113549.1.7.1")),
        attribute("1.2.840.113549.1.9.5", der.wrap(der.UTC_TIME, time.strftime("%y%m%d%H%M%SZ", time.gmtime()).encode())),
        attribute("1.2.840.113549.1.9.4", der.octets(digest)),
        attribute("1.2.840.113635.100.9.1", der.octets(_plist({"cdhashes": [digest[:20]]}))),
        attribute("1.2.840.113635.100.9.2", der.seq(der.oid(SHA256), der.octets(digest))))
    sha256 = der.seq(der.oid(SHA256), der.null())
    signer = der.seq(der.integer(1), der.seq(leaf.issuer_der, der.integer(leaf.serial)), sha256, b"\xa0" + signed[1:],
                     der.seq(der.oid(RSA), der.null()), der.octets(identity.key.sign_sha256(signed)))
    certificates = der.ctx(0, b"".join(sorted([identity.cert_der, *identity.chain])))
    return der.seq(der.oid("1.2.840.113549.1.7.2"), der.ctx(0, der.seq(
        der.integer(1), der.set_of(sha256), der.seq(der.oid("1.2.840.113549.1.7.1")), certificates, der.set_of(signer))))
