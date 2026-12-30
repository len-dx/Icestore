import errno
import io
import plistlib
import shutil
import struct
import subprocess
import tracemalloc
import zipfile

import pytest

from icestore.core.tasks import Cancelled, UserError
from icestore.sign import codesign, ipa as ipa_module, macho, signer
from icestore.sign.ipa import BadIpa, Ipa, peek
from icestore.sign.profile import read as read_profile
from icestore.sign.signer import Options
from icestore.sign.zipout import ZipOut
from tests.sign import build
from tests.sign.build import APP, ARM64, ARMV7, INNER, KIT, STRANGE, TEAM, WIDGET


@pytest.fixture
def identity():
    return build.make_identity()


@pytest.fixture
def path(tmp_path):
    return build.write_ipa(tmp_path / "in.ipa", build.app_files())


# IPA

def test_bundles_deepest_first(path):
    with Ipa(path) as ipa:
        assert ipa.main.identifier == "com.a.app" and ipa.main.name == "Test App"
        folders = [b.folder + "/" for b in ipa.bundles()]
    assert folders.index(INNER) < folders.index(KIT) < folders.index(APP) and WIDGET in folders and folders[-1] == APP


def test_peek(path):
    s = peek(path)
    assert (s.name, s.version, s.build, s.extensions, s.has_watch, s.encrypted) == \
        ("Test App", "1.2", "34", ["Widget"], True, False)
    assert s.icon == b"PNG bigger" and s.permissions == {"Camera": "For photos"} and s.min_os == "15.0"


@pytest.mark.parametrize("name", ["../x", "/x", APP + "../../x", APP + "a\\..\\b"])
def test_path_escape_refused(tmp_path, name):
    files = {**build.app_files(), name: b"x"}
    data = build.write_ipa(tmp_path / "x", files).read_bytes()
    if "\\" in name:  # Python writes these as slashes on Windows
        data = data.replace(b"a/../b", b"a\\..\\b")
    (tmp_path / "x").write_bytes(data)
    with pytest.raises(BadIpa, match="safe|damaged"):
        Ipa(tmp_path / "x")


@pytest.mark.parametrize("target", ["/etc/passwd", "../../other", "../../../x"])
def test_link_outside_app_refused(tmp_path, target):
    with pytest.raises(BadIpa, match="link"):
        Ipa(build.write_ipa(tmp_path / "x", build.app_files(), {APP + "a/link": target}))


def test_other_bad_files(tmp_path):
    files = build.app_files()
    with pytest.raises(BadIpa, match="more than one"):
        Ipa(build.write_ipa(tmp_path / "a", {**files, "Payload/B.app/Info.plist": build.info("b", "B"), "Payload/B.app/B": b""}))
    with pytest.raises(BadIpa, match="no complete app"):
        Ipa(build.write_ipa(tmp_path / "b", {"Payload/x": b""}))
    (tmp_path / "c").write_bytes(b"PK nonsense")
    with pytest.raises(BadIpa, match="not an app"):
        Ipa(tmp_path / "c")
    with zipfile.ZipFile(tmp_path / "d", "w") as z, pytest.warns(UserWarning):
        for _ in range(2):
            z.writestr(APP + "Info.plist", b"x")
    with pytest.raises(BadIpa, match="twice"):
        Ipa(tmp_path / "d")


# zip

def test_zip_copies_keep_their_bytes(tmp_path):
    source = build.write_ipa(tmp_path / "a.zip", {"x\u0301.txt": b"hello " * 1000, "empty": b""}, mode=0)
    out = ZipOut(tmp_path / "b.zip")
    with zipfile.ZipFile(source) as z, open(source, "rb") as f:
        for i in z.infolist():
            i.external_attr = 0  # as zips made on Windows have it
            out.copy(f, i)
    out.add("new \U0001f600", b"n" * 100_000, 0o755)
    out.link("l", b"empty")
    assert not (tmp_path / "b.zip").exists()
    out.finish()
    with zipfile.ZipFile(tmp_path / "b.zip") as z:
        assert z.testzip() is None and z.namelist() == ["x\u0301.txt", "empty", "new \U0001f600", "l"]
        assert z.read("new \U0001f600") == b"n" * 100_000
        assert [i.external_attr >> 16 for i in z.infolist()] == [0o100644, 0o100644, 0o100755, 0o120777]
        assert z.infolist()[0].compress_size < 200


def test_more_than_65535_files(tmp_path):
    out = ZipOut(tmp_path / "many.zip")
    for i in range(0x10001):
        out.link("%x" % i, b"")
    out.finish()
    with zipfile.ZipFile(tmp_path / "many.zip") as z:
        assert len(z.namelist()) == 0x10001


def test_sizes_over_4_gb(tmp_path, monkeypatch):
    """With a lower border instead of a real file of that size: every field is where a reader expects it."""
    from icestore.sign import zipout
    monkeypatch.setattr(zipout, "MAX_32", 1000)
    out = ZipOut(tmp_path / "a.zip")
    out.add("a", b"x" * 5000)
    head = zipout.ZipOut._head(out._entries[0])
    assert struct.unpack_from("<II", head, 18) == (1000, 1000) and len(head) == 30 + 1 + 20
    assert struct.unpack("<HHQQ", head[31:]) == (1, 16, 5000, out._entries[0].packed)
    out.finish()
    data = (tmp_path / "a.zip").read_bytes()
    central = data.index(b"PK\1\2")
    assert struct.unpack_from("<HHQ", data, central + 47) == (1, 8, 5000)


# Mach-O

def sign(data, identity, **more):
    out = io.BytesIO()
    target = codesign.Target("a.b", **{k: v for k, v in more.items() if k != "libraries"})
    codesign.sign(io.BytesIO(data), len(data), target, identity, out, more.get("libraries", ()))
    return out.getvalue()


@pytest.mark.parametrize("size", [1, 5000, 16384 * 3, 50_001])
@pytest.mark.parametrize("old", [b"", b"old signature" * 500])
def test_sign_binary(identity, size, old):
    data = build.macho(code=b"c" * size, signature=old)
    ent = {"get-task-allow": True, "application-identifier": "T.a.b"}
    signed = sign(data, identity, entitlements=ent, info_plist=b"info", resources=b"seal")
    cdhash = build.check_binary(signed, identity, "a.b", ent, b"info", b"seal")
    found = codesign.read(io.BytesIO(signed), len(signed))
    assert (found.identifier, found.team, found.entitlements, found.cdhash) == ("a.b", TEAM, ent, cdhash)
    again = sign(signed, identity)
    build.check_binary(again, identity, "a.b")
    assert len(again) < len(signed)
    build.check_binary(sign(build.macho(6), identity), identity, "a.b", main=False)


def test_disorderly_signatures(identity):
    build.check_binary(sign(build.macho(signature=b"s" * 100, after=b"junk"), identity), identity, "a.b")
    cut = build.macho(signature=b"s" * 100)[:-50]
    build.check_binary(sign(cut, identity), identity, "a.b")
    with pytest.raises(macho.BadMachO, match="cut off"):
        sign(build.macho()[:-8], identity)


def test_library_is_added(identity):
    signed = sign(build.macho(libraries=["/usr/lib/a.dylib"]), identity, libraries=("@rpath/new.dylib",))
    build.check_binary(signed, identity, "a.b")
    found = macho.Thin(signed, len(signed)).libraries()
    assert [(x.name, x.weak) for x in found] == [("/usr/lib/a.dylib", False), ("@rpath/new.dylib", True)]
    assert len(macho.Thin(sign(signed, identity, libraries=("@rpath/new.dylib",)), len(signed)).libraries()) == 2


def test_no_room(identity):
    with pytest.raises(macho.BadMachO, match="no room"):
        sign(build.macho(room=0), identity)
    build.check_binary(sign(build.macho(room=16), identity), identity, "a.b")
    with pytest.raises(macho.BadMachO, match="no room"):
        sign(build.macho(room=20), identity, libraries=("@rpath/x.dylib",))


def test_slices():
    thin, e = build.macho(), build.macho(code=b"e")
    data = build.fat((ARMV7, 9, b"x" * 50), (ARM64, 2, e), (ARM64, 0, thin))
    s = macho.best(macho.slices(io.BytesIO(data), len(data)))
    assert data[s.offset:s.offset + s.size] == thin
    assert macho.best(macho.slices(io.BytesIO(build.fat((ARMV7, 9, b"x"))), 9999)) is None
    with pytest.raises(macho.BadMachO):
        macho.slices(io.BytesIO(data), 5000)
    assert not macho.is_code(b"\xca\xfe\xba\xbe\0\0\0\x34" + b"\0" * 8) and not macho.is_code(b"")


def test_broken_macho_never_crashes():
    data = bytearray(build.macho(signature=b"s" * 64))
    for at in range(0, 400, 1):
        for value in (0, 7, 0xFF):
            d = bytearray(data)
            d[at] = value
            try:
                t = macho.Thin(bytes(d), len(d))
                t.code_end, t.libraries(), t.with_signature(len(d), 100)
            except (macho.BadMachO, struct.error):
                pass


def test_der_entitlements():
    assert codesign.der_entitlements({"b": True, "a": ["x", 1, {"k": False}]}).hex() == (
        "7024" "020101" "b01f" "3015" "0c0161" "3010" "0c0178" "020101" "b008" "3006" "0c016b" "010100"
        "3006" "0c0162" "0101ff")
    assert codesign.der_entitlements({"a": "b"}).hex() == "700d020101b00830060c01610c0162"


def test_streams_large_binary(identity, tmp_path):
    size = 120 << 20
    data = build.macho(code=b"c")
    big = tmp_path / "big"
    head = bytearray(data)
    linkedit = struct.unpack_from("<Q", head, 32 + 152 + 40)[0]
    struct.pack_into("<Q", head, 32 + 152 + 40, linkedit + size)
    struct.pack_into("<I", head, 32 + 152 + 72 + 24 + 16, linkedit + size)
    with open(big, "wb") as f:
        f.write(head[:linkedit])
        f.seek(linkedit + size)
        f.write(head[linkedit:])

    class Null:
        n = 0

        def write(self, d):
            self.n += len(d)
    out = Null()
    tracemalloc.start()
    with open(big, "rb") as f:
        codesign.sign(f, big.stat().st_size, codesign.Target("a"), identity, out)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert out.n > size and peak < 20 << 20


@pytest.mark.skipif(not shutil.which("openssl"), reason="no openssl")
def test_cms_verifies_with_openssl(identity, tmp_path):
    _, blobs, _ = build.blobs_of(sign(build.macho(), identity))
    (tmp_path / "cms").write_bytes(blobs[0x10000][8:])
    (tmp_path / "content").write_bytes(blobs[0])
    done = subprocess.run(["openssl", "cms", "-verify", "-noverify", "-binary", "-inform", "DER", "-in",
                           str(tmp_path / "cms"), "-content", str(tmp_path / "content"), "-out", str(tmp_path / "o")],
                          capture_output=True)
    assert done.returncode == 0, done.stderr


# whole apps

def provisions(ipa, options=Options(), single=False, profile_entitlements=None):
    result = {}
    for n in signer.needs(ipa, options):
        new = n.original.replace("com.a.app", "com.a.app." + TEAM)
        more = {signer.APP_GROUPS: ["group.com.a." + TEAM]} if n.groups else {}
        more.update(profile_entitlements or {})
        result[n.original] = new, build.make_profile("com.a.app." + TEAM if single else new, **more)
    return result


def sign_app(path, options=Options(), single=False, extra=None, progress=lambda a, b: None,
             profile_entitlements=None):
    out = path.with_name("out.ipa")
    with Ipa(path) as ipa:
        result = signer.sign(ipa, options, build.make_identity(),
                             provisions(ipa, options, single, profile_entitlements), extra or {}, out, progress)
    return result, build.check_app(out, build.make_identity())


def entitlements(files, name):
    return plistlib.loads(build.blobs_of(files[name])[1][5][8:])


def bundle_identifier(files, folder):
    return plistlib.loads(files[folder + "Info.plist"])["CFBundleIdentifier"]


def test_needs(path):
    with Ipa(path) as ipa:
        a, w = signer.needs(ipa, Options(increased_memory=True, extended_virtual_addressing=True))
        assert (a.original, a.groups, a.increased_memory) == ("com.a.app", ["group.com.a"], True)
        assert a.extended_virtual_addressing
        assert (w.original, w.groups, w.increased_memory) == ("com.a.app.widget", [], True)
        assert w.extended_virtual_addressing
        assert len(signer.needs(ipa, Options(extensions="drop"))) == 1


@pytest.mark.parametrize(("increased", "extended"), [(True, False), (False, True), (True, True), (False, False)])
def test_memory_entitlements_follow_selected_preferences(path, increased, extended):
    options = Options(increased_memory=increased, extended_virtual_addressing=extended)
    available = {signer.MEMORY: True, signer.EXTENDED_VIRTUAL_ADDRESSING: True,
                 "unrelated-entitlement": "preserved"}
    original = path.read_bytes()
    result, files = sign_app(path, options, profile_entitlements=available)
    assert path.read_bytes() == original
    app_entitlements = entitlements(files, APP + "Test")
    widget_entitlements = entitlements(files, WIDGET + "Widget")
    assert (signer.MEMORY in app_entitlements) is increased
    assert (signer.EXTENDED_VIRTUAL_ADDRESSING in app_entitlements) is extended
    assert (signer.MEMORY in widget_entitlements) is increased
    assert (signer.EXTENDED_VIRTUAL_ADDRESSING in widget_entitlements) is extended
    assert app_entitlements["unrelated-entitlement"] == "preserved"
    expected = [
        key for key, enabled in ((signer.MEMORY, increased),
                                 (signer.EXTENDED_VIRTUAL_ADDRESSING, extended)) if enabled]
    assert result.memory_by_bundle.get(bundle_identifier(files, APP), []) == expected
    assert result.memory_by_bundle.get(bundle_identifier(files, WIDGET), []) == expected


def test_recursively_nested_extensions_get_their_own_signed_entitlements(path):
    files = build.app_files()
    nested = WIDGET + "PlugIns/Nested.appex/"
    files[nested + "Info.plist"] = build.info("com.a.app.widget.nested", "Nested")
    files[nested + "Nested"] = build.macho()
    source = path.with_name("nested.ipa")
    build.write_ipa(source, files)
    options = Options(increased_memory=True, extended_virtual_addressing=True)
    available = {signer.MEMORY: True, signer.EXTENDED_VIRTUAL_ADDRESSING: True}
    result, signed_files = sign_app(source, options, profile_entitlements=available)
    for folder, executable in ((APP, APP + "Test"), (WIDGET, WIDGET + "Widget"),
                               (nested, nested + "Nested")):
        ent = entitlements(signed_files, executable)
        assert ent[signer.MEMORY] is True
        assert ent[signer.EXTENDED_VIRTUAL_ADDRESSING] is True
        identifier = bundle_identifier(signed_files, folder)
        assert set(result.memory_by_bundle[identifier]) == set(signer.MEMORY_ENTITLEMENTS)
    profiles = [read_profile(signed_files[folder + "embedded.mobileprovision"])
                for folder in (APP, WIDGET, nested)]
    assert len({profile.app_id for profile in profiles}) == 3
    with Ipa(source.with_name("out.ipa")) as signed:
        framework = next(b for b in signed.bundles() if b.kind == "framework" and b.identifier == "com.a.kit")
        signature = signed.signature(framework)
        assert signature is not None
        assert not any(signature.entitlements.get(key) is True for key in signer.MEMORY_ENTITLEMENTS)


def test_original_memory_entitlements_survive_disabled_preferences_when_authorized(path):
    files = build.app_files()
    original = {signer.MEMORY: True, signer.EXTENDED_VIRTUAL_ADDRESSING: True,
                "unrelated-entitlement": "preserved"}
    files[APP + "Test"] = build.macho(signature=build.signed_with(original))
    files[WIDGET + "Widget"] = build.macho(signature=build.signed_with(original))
    source = path.with_name("original-memory.ipa")
    build.write_ipa(source, files)
    _, signed_files = sign_app(source, Options(), profile_entitlements=original)
    for executable in (APP + "Test", WIDGET + "Widget"):
        ent = entitlements(signed_files, executable)
        assert ent[signer.MEMORY] is True
        assert ent[signer.EXTENDED_VIRTUAL_ADDRESSING] is True
        assert ent["unrelated-entitlement"] == "preserved"


def test_unsupported_memory_entitlements_are_not_injected(path):
    options = Options(increased_memory=True, extended_virtual_addressing=True)
    result, files = sign_app(path, options, profile_entitlements={"unrelated-entitlement": True})
    app_entitlements = entitlements(files, APP + "Test")
    assert signer.MEMORY not in app_entitlements and signer.EXTENDED_VIRTUAL_ADDRESSING not in app_entitlements
    assert result.applied_memory == []
    assert result.unavailable_memory == [signer.MEMORY, signer.EXTENDED_VIRTUAL_ADDRESSING]
    assert app_entitlements["unrelated-entitlement"] is True
    assert any(bundle_identifier(files, WIDGET) in warning and "Extended Virtual Addressing" in warning
               for warning in result.memory_warnings)


def test_signs_everything(path, identity):
    seen = []
    before = path.read_bytes()
    result, files = sign_app(path, progress=lambda a, b: seen.append(a / b))
    assert path.read_bytes() == before
    assert (result.identifier, result.version, result.build, result.groups) == \
        ("com.a.app." + TEAM, "1.2", "34", ["group.com.a." + TEAM])
    assert len(result.profiles) == 2
    for folder, name in ((APP, "Test"), (WIDGET, "Widget"), (KIT, "Kit"), (INNER, "Inner")):
        assert folder + "_CodeSignature/CodeResources" in files and folder + name in files
    assert files[KIT + "Kit"][:4] == macho.THIN and KIT + "embedded.mobileprovision" not in files
    build.check_binary(files[APP + "tool.dylib"], identity, "tool", main=False)
    assert files[STRANGE] == b"text" and files[APP + "Mac.dylib"] == build.app_files()[APP + "Mac.dylib"]
    assert not [n for n in files if "Watch" in n or "SC_Info" in n or "._" in n or n.startswith("iTunes")]
    ent = entitlements(files, APP + "Test")
    assert ent["keychain-access-groups"] == [TEAM + ".shared"] and "aps-environment" not in ent
    assert ent[signer.APP_GROUPS] == ["group.com.a." + TEAM]
    assert entitlements(files, WIDGET + "Widget")["keychain-access-groups"] == [TEAM + ".com.a.app." + TEAM + ".widget"]
    info = plistlib.loads(files[APP + "Info.plist"])
    assert "UISupportedDevices" not in info and info["BGTaskSchedulerPermittedIdentifiers"] == \
        ["com.a.app.fetch", "com.a.app.%s.fetch" % TEAM]
    assert plistlib.loads(files[WIDGET + "Info.plist"])["CFBundleIdentifier"] == "com.a.app.%s.widget" % TEAM
    assert seen == sorted(seen) and 0.95 < seen[-1] <= 1


def test_signing_a_signed_app_again(path):
    sign_app(path)
    path.with_name("out.ipa").rename(path.with_name("second.ipa"))
    with Ipa(path.with_name("second.ipa")) as ipa:
        assert ipa.signature(ipa.main).team == TEAM
    # its identifiers already carry the team
    out = path.with_name("third.ipa")
    with Ipa(path.with_name("second.ipa")) as ipa:
        p = {n.original: (n.original, build.make_profile(n.original)) for n in signer.needs(ipa, Options())}
        signer.sign(ipa, Options(), build.make_identity(), p, {}, out)
    build.check_app(out, build.make_identity())


def test_single_app_id(path):
    _, files = sign_app(path, single=True)
    assert entitlements(files, WIDGET + "Widget")["application-identifier"] == "%s.com.a.app.%s" % (TEAM, TEAM)


def test_drop_extensions(path):
    _, files = sign_app(path, Options(extensions="drop"))
    assert not [n for n in files if ".appex" in n]


def test_changes(path, tmp_path):
    lib = tmp_path / "Tweak.dylib"
    lib.write_bytes(build.fat((ARM64, 0, build.macho(6, libraries=["@rpath/Kit", "/usr/lib/libobjc.A.dylib"]))))
    icon = {120: b"i120", 180: b"i180"}
    _, files = sign_app(path, Options(name="N\u00ebw \"x\"", icon=icon, libraries=[lib], file_sharing=True, lower_min_os=True),
                        extra={"Extra": 1})
    info = plistlib.loads(files[APP + "Info.plist"])
    assert info["CFBundleDisplayName"] == "N\u00ebw \"x\"" and info["Extra"] == 1 and info["UIFileSharingEnabled"]
    assert info["MinimumOSVersion"] == "14.0"
    assert files[APP + info["CFBundleIcons"]["CFBundlePrimaryIcon"]["CFBundleIconFiles"][0] + "@3x.png"] == b"i180"
    text = files[APP + "en.lproj/InfoPlist.strings"].decode()
    assert "Other" not in text and '"X" = "y"' in text and '"N\u00ebw \\"x\\""' in text
    assert plistlib.loads(files[APP + "de.lproj/InfoPlist.strings"])["CFBundleDisplayName"] == "N\u00ebw \"x\""
    main = files[APP + "Test"]
    assert "@executable_path/Frameworks/Tweak.dylib" in [x.name for x in macho.Thin(main, len(main)).libraries()]
    build.check_binary(files[APP + "Frameworks/Tweak.dylib"], build.make_identity(), "Tweak", main=False)


def test_missing_library_dependency_is_named(path, tmp_path):
    lib = tmp_path / "Tweak.dylib"
    lib.write_bytes(build.macho(6, libraries=["@rpath/CydiaSubstrate.framework/CydiaSubstrate"]))
    with pytest.raises(UserError, match="needs CydiaSubstrate"):
        sign_app(path, Options(libraries=[lib]))
    lib.write_bytes(b"text")
    with pytest.raises(UserError, match="not a library"):
        sign_app(path, Options(libraries=[lib]))


@pytest.mark.parametrize("name", [APP + "Test", KIT + "Kit"])
def test_encrypted_refused(path, name):
    build.write_ipa(path, {**build.app_files(), name: build.macho(encrypted=1)})
    with pytest.raises(UserError, match="encrypted"):
        sign_app(path)
    assert peek(path).encrypted == (name == APP + "Test")


def test_no_arm64_refused(path):
    build.write_ipa(path, {**build.app_files(), APP + "Test": build.fat((ARMV7, 9, b"x" * 90))})
    with pytest.raises(UserError, match="no code for"):
        sign_app(path)


def leftovers(path):
    return [p.name for p in path.parent.iterdir() if p.name.startswith("out")]


def test_stop_and_full_disk_leave_nothing(path, monkeypatch):
    def stop(done, total):
        if done > total * 0.7:
            raise Cancelled
    with pytest.raises(Cancelled):
        sign_app(path, progress=stop)
    assert leftovers(path) == []

    def full(self, *a):
        raise OSError(errno.ENOSPC, "full")
    monkeypatch.setattr(ZipOut, "finish", full)
    with pytest.raises(OSError):
        sign_app(path)
    assert leftovers(path) == []


def test_damaged_file_inside_is_named(path):
    data = bytearray(path.read_bytes())
    with zipfile.ZipFile(path) as z:
        i = z.getinfo(APP + "big.bin")
        at = i.header_offset + 30 + len(i.filename) + i.compress_size - 20
    data[at] ^= 0xFF
    path.write_bytes(data)
    with pytest.raises(BadIpa, match="big.bin"):
        sign_app(path)


def test_profile(path, identity):
    p = read_profile(build.make_profile("a.b"))
    assert p.app_id == TEAM + ".a.b" and p.devices == ["UDID"] and 6.9 * 86400 < p.expires - p.created < 7.1 * 86400
    for bad in (b"", b"<?xml </plist>", b"<?xml version='1.0'?><plist><dict/></plist>"):
        with pytest.raises(ValueError):
            read_profile(bad)
    with Ipa(path) as ipa:
        p = {k: (n, d.replace(b"DeveloperCertificates", b"OtherCertificates")) for k, (n, d) in provisions(ipa).items()}
        with pytest.raises(UserError, match="does not fit"):
            signer.sign(ipa, Options(), identity, p, {}, path.with_name("out.ipa"))
    assert leftovers(path) == [] and ipa_module.MAX_FILES
