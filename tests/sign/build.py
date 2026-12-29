"""Makes small apps to sign, and checks signatures without using Icestore's own code for it."""

import datetime
import hashlib
import io
import plistlib
import struct
import zipfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from icestore.core import crypto
from icestore.core.types import SigningIdentity

TEAM = "TEAM123456"
ARM64, ARMV7, X86 = 0x0100000C, 12, 0x01000007
PAGE = 16384
_identity = None


def make_identity():
    global _identity
    if not _identity:
        now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
        ca, key = (rsa.generate_private_key(65537, 2048) for _ in range(2))

        def name(cn):
            return x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, cn),
                              x509.NameAttribute(x509.NameOID.ORGANIZATIONAL_UNIT_NAME, TEAM)])

        def cert(who, public, issuer):
            return (x509.CertificateBuilder().subject_name(name(who)).issuer_name(name(issuer)).public_key(public)
                    .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
                    .not_valid_after(now + datetime.timedelta(days=300)).sign(ca, hashes.SHA256())
                    .public_bytes(serialization.Encoding.DER))
        ours = crypto.rsa_load(key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                                 serialization.NoEncryption()))
        _identity = SigningIdentity(ours, cert("Apple Development: Jos\u00e9 (X)", key.public_key(), "Test CA"),
                                    [cert("Test CA", ca.public_key(), "Test CA")], TEAM, "1", "M")
    return _identity


def make_profile(app_id="*", devices=("UDID",), **more):
    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None, microsecond=0)
    return b"0\x82CMS" + plistlib.dumps({
        "UUID": hashlib.md5(app_id.encode()).hexdigest(), "Name": "Profile", "TeamIdentifier": [TEAM],
        "Entitlements": {"application-identifier": "%s.%s" % (TEAM, app_id), "get-task-allow": True,
                         "com.apple.developer.team-identifier": TEAM, "keychain-access-groups": [TEAM + ".*"], **more},
        "ProvisionedDevices": list(devices), "CreationDate": now, "ExpirationDate": now + datetime.timedelta(days=7),
        "DeveloperCertificates": [make_identity().cert_der]}) + b"SIGNATURE"


def macho(kind=2, code=b"code" * 3000, cpu=ARM64, signature=b"", libraries=(), encrypted=0, room=512, tail=b"symbols!" * 9,
          vmsize=None, after=b""):
    """A thin Mach-O with __TEXT and __LINKEDIT, signed when `signature` is given."""
    def segment(name, offset, size, sections=()):
        vm = -(-size // PAGE) * PAGE if vmsize is None else vmsize
        return struct.pack("<II16sQQQQIIII", 0x19, 72 + 80 * len(sections), name, offset, vm, offset, size, 5, 5,
                           len(sections), 0) + b"".join(sections)

    def library(name):
        text = name.encode() + b"\0"
        text += bytes(-len(text) % 8)
        return struct.pack("<6I", 0xC, 24 + len(text), 24, 2, 0, 0) + text

    commands = [None, None, struct.pack("<II", 0x1B, 24) + b"U" * 16,
                struct.pack("<6I", 0x2, 24, 0, 0, 0, 0),
                struct.pack("<6I", 0x2C, 24, 0, 0, encrypted, 0), *map(library, libraries)]
    if signature:
        commands.append(b"S" * 16)
    size = 32 + 152 + 72 + sum(len(c) for c in commands[2:])
    first = size + room
    linkedit = -(-(first + len(code)) // PAGE) * PAGE
    place = (linkedit + len(tail) + 15) & ~15
    section = struct.pack("<16s16sQQ8I", b"__text", b"__TEXT", first, len(code), first, 2, 0, 0, 0, 0, 0, 0)
    commands[0] = segment(b"__TEXT", 0, linkedit, [section])
    commands[3] = struct.pack("<6I", 0x2, 24, 0, 0, linkedit, len(tail))
    if signature:
        commands[-1] = struct.pack("<IIII", 0x1D, 16, place, len(signature))
        commands[1] = segment(b"__LINKEDIT", linkedit, place + len(signature) - linkedit)
    else:
        commands[1] = segment(b"__LINKEDIT", linkedit, len(tail))
    body = b"".join(commands)
    data = struct.pack("<4sIIIIIII", b"\xcf\xfa\xed\xfe", cpu, 0, kind, len(commands), len(body), 0, 0) + body
    data = data.ljust(first, b"\0") + code
    data = data.ljust(linkedit, b"\0") + tail
    return (data.ljust(place, b"\0") + signature if signature else data) + after


def fat(*parts):
    """(cpu, subtype, data) of each slice"""
    at, table, body = 4096, b"", b""
    for cpu, sub, data in parts:
        table += struct.pack(">5I", cpu, sub, at + len(body), len(data), 12)
        body += data + bytes(-len(data) % 4096)
    return (struct.pack(">II", 0xCAFEBABE, len(parts)) + table).ljust(at, b"\0") + body


def signed_with(entitlements):
    """A signature that holds only entitlements, like an app that comes signed by someone else."""
    xml = plistlib.dumps(entitlements)
    blob = struct.pack(">II", 0xFADE7171, len(xml) + 8) + xml
    names = b"old.id\0OLDTEAM123\0"
    directory = struct.pack(">9I4B4I4Q", 0xFADE0C02, 88 + len(names), 0x20400, 0, 0, 88, 0, 0, 0, 32, 2, 0, 14, 0, 0, 95,
                            0, 0, 0, 0, 0) + names
    start = 12 + 16
    return struct.pack(">III4I", 0xFADE0CC0, start + len(directory) + len(blob), 2, 0, start, 5, start + len(directory)) \
        + directory + blob


def info(identifier, executable, **more):
    return plistlib.dumps({"CFBundleIdentifier": identifier, "CFBundleExecutable": executable, "CFBundleName": executable,
                           "CFBundleShortVersionString": "1.2", "CFBundleVersion": "34", "MinimumOSVersion": "15.0",
                           **more})


APP = "Payload/Test.app/"
WIDGET = APP + "PlugIns/Widget.appex/"
KIT = APP + "Frameworks/Kit.framework/"
INNER = KIT + "Frameworks/Inner.framework/"
STRANGE = APP + "\u0065\u0301t\u00e9 \U0001f600:x.txt"  # both ways to write an accent


def app_files():
    own = {"com.apple.security.application-groups": ["group.com.a", "bad one"],
           "keychain-access-groups": ["OLDTEAM123.shared", "com.apple.token"], "aps-environment": "production"}
    return {
        APP + "Info.plist": info("com.a.app", "Test", UISupportedDevices=["iPhone1,1"], CFBundleDisplayName="Test App",
                                 NSCameraUsageDescription="For photos",
                                 BGTaskSchedulerPermittedIdentifiers=["com.a.app.fetch"],
                                 CFBundleIcons={"CFBundlePrimaryIcon": {"CFBundleIconFiles": ["AppIcon60x60"]}}),
        APP + "Test": macho(signature=signed_with(own), code=b"main" * 20000),
        APP + "PkgInfo": b"APPL????", APP + "AppIcon60x60@2x.png": b"PNG small", APP + "AppIcon60x60@3x.png": b"PNG bigger",
        APP + "_CodeSignature/CodeResources": b"old", APP + "SC_Info/Test.sinf": b"old",
        APP + "embedded.mobileprovision": b"old",
        APP + "en.lproj/InfoPlist.strings": b'"CFBundleDisplayName" = "Other";\n"X" = "y";',
        APP + "de.lproj/InfoPlist.strings": plistlib.dumps({"CFBundleDisplayName": "Anders"}, fmt=plistlib.FMT_BINARY),
        APP + "Base.lproj/a.nib": b"nib", STRANGE: b"text", APP + "big.bin": b"0123456789" * 50000,
        APP + "tool.dylib": macho(6), APP + "Mac.dylib": macho(6, cpu=X86), APP + "A.class": b"\xca\xfe\xba\xbe\0\0\0\x34" * 4,
        WIDGET + "Info.plist": info("com.a.app.widget", "Widget"), WIDGET + "Widget": macho(),
        KIT + "Info.plist": info("com.a.kit", "Kit"), KIT + "Kit": fat((ARMV7, 9, b"\xce\xfa\xed\xfe" * 9), (ARM64, 0, macho(6))),
        INNER + "Info.plist": info("com.a.inner", "Inner"), INNER + "Inner": macho(6),
        APP + "Watch/W.app/Info.plist": info("com.a.app.watch", "W"), APP + "Watch/W.app/W": b"watch",
        APP + "._Test": b"\0\5\x16\7finder", "iTunesMetadata.plist": b"x",
    }


def write_ipa(path, files, links=None, **more):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            i = zipfile.ZipInfo(name, (2024, 1, 2, 3, 4, 6))
            i.compress_type = zipfile.ZIP_DEFLATED
            i.external_attr = more.get("mode", 0o100644) << 16
            z.writestr(i, data)
        for name, target in (links or {}).items():
            i = zipfile.ZipInfo(name)
            i.external_attr = 0o120777 << 16
            z.writestr(i, target)
    return path


# checking

def blobs_of(data):
    """(code before the signature, {slot: blob}, start of __TEXT, its size)"""
    count, at, text = struct.unpack_from("<I", data, 16)[0], 32, None
    for _ in range(count):
        cmd, size = struct.unpack_from("<II", data, at)
        if cmd == 0x19:
            name, _, vmsize, offset, length = struct.unpack_from("<16sQQQQ", data, at + 8)
            if name.startswith(b"__TEXT"):
                text = offset, length
            if name.startswith(b"__LINKEDIT"):
                linkedit = offset, length, vmsize
        if cmd == 0x1D:
            place, room = struct.unpack_from("<II", data, at + 8)
        at += size
    assert place + room == len(data) == linkedit[0] + linkedit[1]
    assert linkedit[2] % PAGE == 0 and linkedit[2] >= linkedit[1]
    magic, length, count = struct.unpack_from(">III", data, place)
    assert magic == 0xFADE0CC0 and length <= room
    found = {}
    for i in range(count):
        slot, off = struct.unpack_from(">II", data, place + 12 + 8 * i)
        found[slot] = data[place + off:place + off + struct.unpack_from(">I", data, place + off + 4)[0]]
    return data[:place], found, text


def check_binary(data, identity, identifier, entitlements=None, info_plist=None, resources=None, main=True):
    code, blobs, text = blobs_of(data)
    d = blobs[0]
    _, length, version, _, hashes_at, ident_at, special, pages, limit, size, kind, _, shift, _, _, team_at, _, _, base, \
        text_size, flags = struct.unpack_from(">9I4B4I4Q", d)
    assert (length, version, size, kind, shift, limit) == (len(d), 0x20400, 32, 2, 14, len(code))
    assert d[ident_at:].split(b"\0")[0].decode() == identifier and d[team_at:].split(b"\0")[0].decode() == identity.team_id
    assert (base, text_size) == text
    assert flags == ((0x11 if (entitlements or {}).get("get-task-allow") else 1) if main else 0)
    want = [hashlib.sha256(code[i:i + PAGE]).digest() for i in range(0, len(code), PAGE)]
    assert pages == len(want) and d[hashes_at:] == b"".join(want)

    def slot(n):
        return d[hashes_at - 32 * n:hashes_at - 32 * n + 32]
    for n, value in {1: info_plist, 2: blobs[2], 3: resources, 5: blobs.get(5), 7: blobs.get(7)}.items():
        if n <= special:
            assert slot(n) == (hashlib.sha256(value).digest() if value is not None else bytes(32)), n
        else:
            assert value is None
    if entitlements is not None:
        assert plistlib.loads(blobs[5][8:]) == entitlements
    assert identifier.encode() in blobs[2]
    check_cms(blobs[0x10000][8:], d, identity)
    return hashlib.sha256(d).digest()[:20]


def tlv(data, at=0):
    n, body = data[at + 1], at + 2
    if n & 0x80:
        body += n & 0x7F
        n = int.from_bytes(data[at + 2:body], "big")
    return data[at], data[body:body + n], body + n


def parts(data):
    at, found = 0, []
    while at < len(data):
        start = at
        tag, body, at = tlv(data, at)
        found.append((tag, body, data[start:at]))
    return found


def check_cms(cms, directory, identity):
    signed_data = parts(parts(tlv(cms)[1])[1][1])[0][1]
    fields = parts(signed_data)
    certs = [c for _, _, c in parts(fields[3][1])]
    assert identity.cert_der in certs and all(c in certs for c in identity.chain)
    signer = parts(parts(fields[4][1])[0][1])
    attributes, signature = signer[3], signer[5][1]
    digest = hashlib.sha256(directory).digest()
    assert signer[3][0] == 0xA0 and b"\x04\x20" + digest in attributes[1]
    cert = x509.load_der_x509_certificate(identity.cert_der)
    cert.public_key().verify(signature, b"\x31" + attributes[2][1:], padding.PKCS1v15(), hashes.SHA256())


def check_app(path, identity):
    """Checks every seal and signature in a signed IPA; returns its files."""
    with zipfile.ZipFile(path) as z:
        assert z.testzip() is None
        files = {i.filename: z.read(i) for i in z.infolist()}
        links = {i.filename for i in z.infolist() if i.external_attr >> 28 == 0o12}
    for name in [n for n in files if n.endswith("_CodeSignature/CodeResources")]:
        folder = name[:-len("_CodeSignature/CodeResources")]
        seal, d = plistlib.loads(files[name]), plistlib.loads(files[folder + "Info.plist"])
        program = folder + d["CFBundleExecutable"]
        inside = {n[len(folder):] for n in files if n.startswith(folder) and n not in (program, name)}
        assert set(seal["files2"]) == inside - {"Info.plist", "PkgInfo"}
        assert set(seal["files"]) == {n for n in inside if folder + n not in links}
        for short, value in seal["files2"].items():
            data = files[folder + short]
            if folder + short in links:
                assert value["symlink"].encode() == data
                continue
            assert value["hash2"] == hashlib.sha256(data).digest(), short
            old = seal["files"][short]
            assert (old["hash"] if isinstance(old, dict) else old) == hashlib.sha1(data).digest()
        blobs = blobs_of(files[program])[1]
        given = plistlib.loads(blobs[5][8:]) if 5 in blobs else None
        check_binary(files[program], identity, d["CFBundleIdentifier"], given, files[folder + "Info.plist"], files[name],
                     given is not None)
    return files


def reader(data):
    return io.BytesIO(data)
