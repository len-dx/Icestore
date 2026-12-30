"""Signs a whole app: the original IPA goes in, a new signed one comes out, without unpacking anything."""

import hashlib
import io
import json
import plistlib
import posixpath
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Literal

from icestore.core.tasks import UserError
from icestore.core.types import BundleNeed, SigningIdentity

from . import codesign, macho
from .ipa import BROKEN, ENCRYPTED, MAX_LINK, MAX_PLIST, Bundle, Ipa, damaged, parse_plist, skip
from .profile import Profile, read as read_profile
from .zipout import ZipOut

CHUNK = 1 << 20
APP_GROUPS = "com.apple.security.application-groups"
KEYCHAIN = "keychain-access-groups"
MEMORY = "com.apple.developer.kernel.increased-memory-limit"
EXTENDED_VIRTUAL_ADDRESSING = "com.apple.developer.kernel.extended-virtual-addressing"
MEMORY_ENTITLEMENTS = (MEMORY, EXTENDED_VIRTUAL_ADDRESSING)
MEMORY_NAMES = {
    MEMORY: "Increased Memory Limit",
    EXTENDED_VIRTUAL_ADDRESSING: "Extended Virtual Addressing",
}
RESOURCES = "_CodeSignature/CodeResources"
# iOS refuses watch apps and app clips signed this way; an app works without them.
NEVER = ("Watch/", "WatchKit/", "com.apple.WatchPlaceholder/", "AppClips/")
ICON = "IcestoreIcon"
ICONS = {120: "60x60@2x", 180: "60x60@3x", 152: "76x76@2x~ipad", 167: "83.5x83.5@2x~ipad"}

RULES = {
    "^.*": True,
    "^.*\\.lproj/": {"optional": True, "weight": 1000.0},
    "^.*\\.lproj/locversion.plist$": {"omit": True, "weight": 1100.0},
    "^Base\\.lproj/": {"weight": 1010.0},
    "^version.plist$": True,
}
RULES2 = {
    ".*\\.dSYM($|/)": {"weight": 11.0},
    "^(.*/)?\\.DS_Store$": {"omit": True, "weight": 2000.0},
    "^.*": True,
    "^.*\\.lproj/": {"optional": True, "weight": 1000.0},
    "^.*\\.lproj/locversion.plist$": {"omit": True, "weight": 1100.0},
    "^Base\\.lproj/": {"weight": 1010.0},
    "^Info\\.plist$": {"omit": True, "weight": 20.0},
    "^PkgInfo$": {"omit": True, "weight": 20.0},
    "^embedded\\.provisionprofile$": {"weight": 20.0},
    "^version\\.plist$": {"weight": 20.0},
}


@dataclass
class Options:
    extensions: Literal["keep", "drop"] = "keep"
    single_app_id: bool = True
    name: str | None = None
    identifier: str | None = None
    icon: dict[int, bytes] | None = field(default=None, repr=False)  # PNG files by their width: 120, 152, 167, 180
    libraries: list[Path] = field(default_factory=list)
    increased_memory: bool = False
    extended_virtual_addressing: bool = False
    file_sharing: bool = False
    lower_min_os: bool = False


# For a bundle, by its original identifier: more keys for its Info.plist, and files (name -> content).
Additions = dict[str, tuple[dict, dict[str, bytes]]]


@dataclass
class Result:
    identifier: str
    name: str
    version: str
    build: str
    expires: float
    profiles: list[str]
    groups: list[str]
    applied_memory: list[str] = field(default_factory=list)
    unavailable_memory: list[str] = field(default_factory=list)
    memory_by_bundle: dict[str, list[str]] = field(default_factory=dict)
    memory_warnings: list[str] = field(default_factory=list)


@dataclass
class _File:
    """A file of the new app. `data` when it differs from the original one."""

    mode: int
    data: bytes | None = field(default=None, repr=False)
    link: bytes | None = None
    code: macho.Slice | None = None
    hashes: tuple[bytes, bytes] = (b"", b"")  # SHA-1, SHA-256
    written: bool = False


def kept(ipa: Ipa, options: Options) -> list[Bundle]:
    """The bundles that stay, the deepest first."""
    gone = _dropped(ipa, options)
    return [b for b in ipa.bundles() if not (b.folder + "/").startswith(gone)]


def _dropped(ipa: Ipa, options: Options) -> tuple[str, ...]:
    main = ipa.main.folder + "/"
    gone = [main + n for n in NEVER]
    if options.extensions == "drop":
        gone += [b.folder + "/" for b in ipa.bundles() if b.kind == "extension"]
    return tuple(gone)


def needs(ipa: Ipa, options: Options) -> list[BundleNeed]:
    """What to ask Apple for; the app itself comes first."""
    result = []
    for b in reversed([b for b in kept(ipa, options) if b.kind != "framework"]):
        signature = ipa.signature(b)
        own = signature.entitlements if signature else {}
        groups = own.get(APP_GROUPS)
        original_memory = own.get(MEMORY) is True
        original_addressing = own.get(EXTENDED_VIRTUAL_ADDRESSING) is True
        result.append(BundleNeed(
            b.identifier, b.name,
            [g for g in groups if isinstance(g, str) and re.fullmatch(r"group\.[\w.-]+", g, re.ASCII)]
            if isinstance(groups, list) else [],
            options.increased_memory or original_memory,
            options.extended_virtual_addressing or original_addressing,
            original_memory, original_addressing))
    result.sort(key=lambda n: n.original != ipa.main.identifier)
    return result


def sign(ipa: Ipa, options: Options, identity: SigningIdentity, provisions: dict[str, tuple[str, bytes]],
         extra_info: dict, out: Path, progress: Callable[[int, int], None] = lambda done, total: None,
         additions: Additions | None = None) -> Result:
    """`provisions`: original identifier -> (new identifier, profile). `extra_info` goes into the app's
    Info.plist. `progress` may raise to stop."""
    work = _Signing(ipa, options, identity, provisions, extra_info, out, progress, additions or {})
    try:
        return work.run()
    except macho.BadMachO as e:
        raise UserError("%s cannot be signed: %s." % (work.at.rpartition("/")[2] or "This app", e)) from e
    except BROKEN as e:
        raise damaged(work.at) from e
    finally:
        work.close()


class _Signing:
    def __init__(self, ipa, options, identity, provisions, extra_info, out, progress, additions):
        self.ipa, self.options, self.identity = ipa, options, identity
        self.out = out
        self.extra_info, self.progress, self.additions = extra_info, progress, additions
        self.at = ""  # the file being worked on, for messages
        self.bundles = kept(ipa, options)
        self.profiles: dict[str, tuple[str, bytes, Profile]] = {}  # by folder
        for b in self.bundles:
            if b.kind != "framework":
                new, data = provisions[b.identifier]
                self.profiles[b.folder] = new, data, self._checked(data)
        self.files: dict[str, _File] = {}
        self.done, self.total = 0, 1
        self.libraries: tuple[str, ...] = ()
        self.expected_entitlements: dict[str, dict | None] = {}
        self.memory_failures: dict[str, list[str]] = {}
        self.source = open(ipa.path, "rb")
        try:
            self.zip = ZipOut(out)
        except BaseException:
            self.source.close()
            raise
        self.finished = False

    def close(self) -> None:
        self.source.close()
        if not self.finished:
            self.zip.abort()

    def _checked(self, data: bytes) -> Profile:
        p = read_profile(data)
        if self.identity.cert_der not in p.certificates:
            raise UserError("Apple's profile does not fit the certificate. Try again.")
        return p

    def run(self) -> Result:
        self._scan()
        self._add_libraries()
        main = self.ipa.main
        infos = {b.folder: self._new_info(b) for b in self.bundles}
        if self.options.name:
            self._rename(main)
        folders = [b.folder + "/" for b in self.bundles]
        for b in self.bundles:  # the deepest first: each one's seal covers those inside
            here = b.folder + "/"
            if b.folder in self.profiles:
                self._put(here + "embedded.mobileprovision", self.profiles[b.folder][1])
            inner = tuple(f for f in folders if f != here and f.startswith(here))
            for name, f in self.files.items():
                if f.code and not f.written and name.startswith(here) and name != b.program and \
                        not name.startswith(inner):
                    self._sign(name, codesign.Target(posixpath.splitext(name.rpartition("/")[2])[0]))
            seal = self._seal(b)
            self._put(here + RESOURCES, seal)
            if not self.files[b.program].code:
                raise UserError("%s has no code for today's iPhones." % b.name)
            entitlements = self._entitlements(b)
            self.expected_entitlements[b.folder] = entitlements
            self._sign(b.program, codesign.Target(infos[b.folder]["CFBundleIdentifier"], entitlements,
                                                  self.files[here + "Info.plist"].data, seal),
                       self.libraries if b is main else ())
        self._write_rest()
        self.zip.finish()
        self.finished = True
        memory_by_bundle, memory_warnings = self._verify_signed()
        info, used = infos[main.folder], [p for _, _, p in self.profiles.values()]
        groups = self.profiles[main.folder][2].entitlements.get(APP_GROUPS)
        applied = memory_by_bundle.get(info["CFBundleIdentifier"], [])
        unavailable = self.memory_failures.get(main.folder, [])
        return Result(info["CFBundleIdentifier"], self.options.name or main.name, main.version, main.build,
                      min(p.expires for p in used), sorted({p.uuid for p in used}),
                      groups if isinstance(groups, list) else [], applied, unavailable,
                      memory_by_bundle, memory_warnings)

    def _verify_signed(self) -> tuple[dict[str, list[str]], list[str]]:
        """Read each final Mach-O signature back from the completed IPA."""
        memory_by_bundle, warnings = {}, []
        try:
            with Ipa(self.out) as signed:
                bundles = {b.folder: b for b in signed.bundles()}
                for source in self.bundles:
                    bundle = bundles.get(source.folder)
                    if bundle is None:
                        raise UserError("%s is missing from the completed signed IPA." % source.identifier)
                    signature = signed.signature(bundle)
                    expected = self.expected_entitlements[source.folder] or {}
                    if signature is None or signature.identifier != bundle.identifier or \
                            signature.entitlements != expected:
                        raise UserError("%s did not retain its prepared entitlements in the final code signature."
                                        % bundle.identifier)
                    actual = [key for key in MEMORY_ENTITLEMENTS if signature.entitlements.get(key) is True]
                    if actual:
                        memory_by_bundle[bundle.identifier] = actual
                    for key in self.memory_failures.get(source.folder, []):
                        warnings.append(
                            "%s: %s was not applied because its provisioning profile does not authorize it."
                            % (bundle.identifier, MEMORY_NAMES[key]))
        except BaseException:
            self.out.unlink(missing_ok=True)
            raise
        return memory_by_bundle, warnings

    # what is there

    def _scan(self) -> None:
        """Finds the code and hashes everything else."""
        gone = _dropped(self.ipa, self.options)
        old = tuple(b.folder + "/" + n for b in self.bundles for n in ("_CodeSignature/", "SC_Info/"))
        entries = [e for e in self.ipa.entries.values() if not e.name.startswith(gone + old)
                   and e.name.startswith(self.ipa.main.folder + "/")]
        self.total = 2 * sum(e.size for e in entries) + 1
        for e in entries:
            self.at = e.name
            if e.link:
                self.files[e.name] = _File(e.mode, link=self.ipa.read(e.name, MAX_LINK))
                continue
            with self.ipa.open(e.name) as f:
                start = f.read(min(e.size, 16))
                if macho.is_code(start) and (code := self._code(e.name, e.size)):
                    self.files[e.name] = _File(e.mode | 0o111, code=code)
                    self._advance(e.size)
                    continue
                self.files[e.name] = _File(e.mode, hashes=self._hashes(f, start))

    def _hashes(self, f, start: bytes) -> tuple[bytes, bytes]:
        sha1, sha256 = hashlib.sha1(start), hashlib.sha256(start)
        self._advance(len(start))
        while data := f.read(CHUNK):
            sha1.update(data)
            sha256.update(data)
            self._advance(len(data))
        return sha1.digest(), sha256.digest()

    def _code(self, name: str, size: int) -> macho.Slice | None:
        """None for code of other systems, which nothing loads."""
        with self.ipa.open(name) as f:
            found = macho.best(macho.slices(f, size))
        if not found:
            return None
        with self.ipa.open(name) as f:
            skip(f, found.offset)
            if macho.Thin(macho.read_head(f, found.size), found.size).encrypted:
                raise UserError(ENCRYPTED)
        return found

    def _advance(self, n: int) -> None:
        self.done += n
        self.progress(min(self.done, self.total), self.total)

    def _put(self, name: str, data: bytes) -> None:
        mode = self.files[name].mode if name in self.files else 0o644
        self.files[name] = _File(mode, data, hashes=(hashlib.sha1(data).digest(), hashlib.sha256(data).digest()))

    # changes

    def _new_info(self, b: Bundle) -> dict:
        info, o = dict(b.info), self.options
        if b.folder in self.profiles:
            new = self.profiles[b.folder][0]
            tasks = info.get("BGTaskSchedulerPermittedIdentifiers")
            if isinstance(tasks, list):  # apps name these by hand or after their identifier
                info["BGTaskSchedulerPermittedIdentifiers"] = tasks + [
                    t.replace(b.identifier, new, 1) for t in tasks if isinstance(t, str) and b.identifier in t]
            info["CFBundleIdentifier"] = new
            info.pop("UISupportedDevices", None)  # the App Store's list of models
            if o.lower_min_os:
                info["MinimumOSVersion"] = "14.0"
        if b is self.ipa.main:
            if o.name:
                info["CFBundleDisplayName"] = o.name
            if o.file_sharing:
                info["UIFileSharingEnabled"] = info["LSSupportsOpeningDocumentsInPlace"] = True
            if o.icon:
                self._set_icon(b, info)
            info.update(self.extra_info)
        more, files = self.additions.get(b.identifier, ({}, {}))
        info.update(more)
        for name, data in files.items():
            self._put("%s/%s" % (b.folder, name), data)
        name = b.folder + "/Info.plist"
        binary = self.ipa.read(name, MAX_PLIST)[:6] == b"bplist"
        self._put(name, plistlib.dumps(info, fmt=plistlib.FMT_BINARY if binary else plistlib.FMT_XML))
        return info

    def _set_icon(self, b: Bundle, info: dict) -> None:
        for width, name in ICONS.items():
            if width in self.options.icon:
                self._put("%s/%s%s.png" % (b.folder, ICON, name), self.options.icon[width])
        for key, sizes in (("CFBundleIcons", ("60x60",)), ("CFBundleIcons~ipad", ("60x60", "76x76", "83.5x83.5"))):
            icons = dict(info[key]) if isinstance(info.get(key), dict) else {}
            icons["CFBundlePrimaryIcon"] = {"CFBundleIconFiles": [ICON + s for s in sizes]}
            info[key] = icons
        for key in ("CFBundleIconFiles", "CFBundleIconFile", "CFBundleIconName"):
            info.pop(key, None)

    def _rename(self, b: Bundle) -> None:
        """A translated name comes before the one in Info.plist."""
        for name in [n for n in self.files if n.startswith(b.folder + "/") and
                     re.fullmatch(r"[^/]+\.lproj/InfoPlist\.strings", n[len(b.folder) + 1:])]:
            data = self.ipa.read(name, MAX_PLIST)
            values = parse_plist(data)
            if values is None:
                encoding = "utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
                text = re.sub(r'(?m)^\s*"?CFBundleDisplayName"?\s*=\s*"(?:[^"\\]|\\.)*"\s*;', "",
                              data.decode(encoding, "replace"))
                text += '\n"CFBundleDisplayName" = %s;\n' % json.dumps(self.options.name, ensure_ascii=False)
                self._put(name, text.encode("utf-16" if encoding == "utf-16" else "utf-8"))
            else:
                self._put(name, plistlib.dumps({**values, "CFBundleDisplayName": self.options.name},
                                               fmt=plistlib.FMT_BINARY))

    def _add_libraries(self) -> None:
        names = []
        folder = self.ipa.main.folder + "/Frameworks/"
        for path in self.options.libraries:
            name, self.at = folder + path.name, path.name
            with open(path, "rb") as f:
                size = path.stat().st_size
                if not macho.is_code(f.read(16)):
                    raise UserError("%s is not a library." % path.name)
                f.seek(0)
                code = macho.best(macho.slices(f, size))
                if not code:
                    raise UserError("%s has no code for today's iPhones." % path.name)
                f.seek(code.offset)
                thin = macho.Thin(macho.read_head(f, code.size), code.size)
                f.seek(code.offset)
                data = macho.read_exact(f, code.size)
            self.files[name] = _File(0o755, data, code=macho.Slice(0, code.size, code.cpu, code.subtype))
            names.append((path.name, thin.libraries()))
        here = {n.rpartition("/")[2] for n in self.files}
        for name, wants in names:
            for w in wants:
                last = w.name.rpartition("/")[2]
                if not w.weak and last not in here and not w.name.startswith(("/usr/lib/", "/System/")):
                    raise UserError("%s needs %s, which this app does not have. Add it too." % (name, last))
        self.libraries = tuple("@executable_path/Frameworks/" + n for n, _ in names)

    # signing

    def _entitlements(self, b: Bundle) -> dict | None:
        """Start with the profile and retain only selected or originally requested authorized memory keys."""
        if b.folder not in self.profiles:
            return None
        profile, new = self.profiles[b.folder][2], self.profiles[b.folder][0]
        result = dict(profile.entitlements)
        signature = self.ipa.signature(b)
        original = signature.entitlements if signature else {}
        requested = {
            MEMORY: self.options.increased_memory or original.get(MEMORY) is True,
            EXTENDED_VIRTUAL_ADDRESSING: self.options.extended_virtual_addressing or
            original.get(EXTENDED_VIRTUAL_ADDRESSING) is True,
        }
        for entitlement, enabled in requested.items():
            if enabled and profile.entitlements.get(entitlement) is True:
                result[entitlement] = True
            else:
                result.pop(entitlement, None)
                if enabled:
                    self.memory_failures.setdefault(b.folder, []).append(entitlement)
        full = profile.app_id if not profile.app_id.endswith("*") else "%s.%s" % (profile.team, new)
        result["application-identifier"] = full
        own = signature.entitlements.get(KEYCHAIN) if signature else None
        allowed = [p for p in result.get(KEYCHAIN) or [] if isinstance(p, str)]
        groups = []
        for g in own if isinstance(own, list) else []:
            if isinstance(g, str) and re.match(r"[A-Z0-9]{10}\.", g):
                g = profile.team + g[10:]
                if g not in groups and any(g == p or p.endswith("*") and g.startswith(p[:-1]) for p in allowed):
                    groups.append(g)
        # The first group is where an app's items go; without any of its own that is its App ID.
        if allowed:
            result[KEYCHAIN] = groups or [full]
        return result

    def _sign(self, name: str, target: codesign.Target, libraries: tuple[str, ...] = ()) -> None:
        self.at, f = name, self.files[name]
        with self.zip.stream(name, f.mode) as w:
            out = _Hashing(w, self._advance)
            if f.data is not None:
                codesign.sign(io.BytesIO(f.data), f.code.size, target, self.identity, out, libraries)
            else:
                with self.ipa.open(name) as source:
                    skip(source, f.code.offset)
                    codesign.sign(source, f.code.size, target, self.identity, out, libraries)
                    while source.read(CHUNK):  # to its end, where the zip's checksum is compared
                        pass
        f.data, f.written, f.hashes = None, True, (out.sha1.digest(), out.sha256.digest())

    def _seal(self, b: Bundle) -> bytes:
        """The list of all files with their hashes."""
        files, files2 = {}, {}
        start = len(b.folder) + 1
        for name, f in self.files.items():
            if not name.startswith(b.folder + "/") or name == b.program:
                continue
            short = name[start:]
            if short.startswith("_CodeSignature/") or short.endswith((".lproj/locversion.plist", ".DS_Store")):
                continue
            optional = {"optional": True} if ".lproj/" in short and not short.startswith("Base.lproj/") else {}
            if f.link is not None:
                files2[short] = {"symlink": f.link.decode("utf-8", "replace"), **optional}
                continue
            files[short] = {"hash": f.hashes[0], **optional} if optional else f.hashes[0]
            if short not in ("Info.plist", "PkgInfo"):
                files2[short] = {"hash2": f.hashes[1], **optional}
        return plistlib.dumps({"files": files, "files2": files2, "rules": RULES, "rules2": RULES2}, sort_keys=True)

    def _write_rest(self) -> None:
        for name, f in self.files.items():
            self.at = name
            if f.written:
                continue
            if f.link is not None:
                self.zip.link(name, f.link)
            elif f.data is not None:
                self.zip.add(name, f.data, f.mode)
            else:
                entry = self.ipa.entries[name]
                self.zip.copy(self.source, entry.info)
                self._advance(entry.size)


class _Hashing:
    def __init__(self, out, advance: Callable[[int], None]):
        self.out, self.advance = out, advance
        self.sha1, self.sha256 = hashlib.sha1(), hashlib.sha256()

    def write(self, data: bytes) -> None:
        self.out.write(data)
        self.sha1.update(data)
        self.sha256.update(data)
        self.advance(len(data))
