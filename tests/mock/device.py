"""Acts as the device behind the loopback VPN: pairing service, tunnel, service list and the services Icestore uses."""

import base64
import json
import plistlib
import queue
import socket
import struct
import threading
import uuid

from icestore.core import crypto
from icestore.device import tlv8, xpc
from icestore.device.packets import Splitter
from icestore.device.record import HostIdentity, PairingRecord, Peer
from icestore.device.rppairing import BadFrame, Channel, dig
from icestore.device.tlspsk import TlsError
from tests.mock import tls
from tests.mock.tcp import MockStack

US, IT = "fd00::1", "fd00::2"
UDID = "00008150-0011223344556677"
KIND = "verifyManualPairing"
SEED = b"d" * 32
RSD = 58783
NAMES = ["com.apple.afc.shim.remote", "com.apple.mobile.installation_proxy.shim.remote",
         "com.apple.mobile.house_arrest.shim.remote", "com.apple.misagent.shim.remote",
         "com.apple.mobile.lockdown.remote.trusted"]

CRYPTEXD, LAUNCHER, DEBUGGER, MOUNTER = MORE = [
    "com.apple.security.cryptexd.remote", "com.apple.coredevice.appservice",
    "com.apple.internal.dt.remote.debugproxy", "com.apple.mobile.mobile_image_mounter.shim.remote"]
ALL = NAMES + MORE
ECID = 0x11223344556677
NONCE = bytes(range(32))


class MockDevice:
    def __init__(self, **stack):
        self.host = HostIdentity.new()
        self.record = PairingRecord(self.host, Peer(UDID, "DEVICE", "iPhone", "iPhone18,4", b"i" * 16,
                                                    crypto.ed25519_public(SEED)))
        self.known = {self.host.identifier: self.host.public}
        self.stack_options = stack
        self.services = list(NAMES)
        self.properties = {"UniqueDeviceID": UDID, "OSVersion": "27.0.1", "ProductType": "iPhone18,4"}
        self.host_ids = []
        self.files = {}            # path -> content
        self.folders = set()
        self.refuse_write = 0      # AFC error to give
        self.apps = {}             # identifier -> what iOS lists
        self.profiles = {}         # uuid -> data
        self.developer_mode = True
        self.image = None          # what was installed as the developer image: name -> content
        self.refuse_image = 0      # that many times
        self.nonce = NONCE
        self.launched = []         # identifier, whether stopped, arguments
        self.gdb = []              # what the debugger was told
        self.memory = {}           # of the debugged app
        self.stops = queue.SimpleQueue()  # what the debugged app does: answers of the debugger
        self.debuggable = True
        self.log = []              # what was asked of the device, in order
        self.on_install = None     # function(package path): None to say nothing, or the answers
        self.checkin_error = None
        self.first_window = None   # HTTP/2 window for Icestore
        self.stacks, self._socks = [], []
        self._listener = self._listen(self._control)
        self.port = self._listener.getsockname()[1]

    # connections

    def _listen(self, work, once=False):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        s.listen(5)
        self._socks.append(s)

        def run():
            while True:
                try:
                    c, _ = s.accept()
                except OSError:
                    return
                self._socks.append(c)
                threading.Thread(target=self._guarded, args=(work, c), daemon=True).start()
                if once:
                    s.close()
                    return
        threading.Thread(target=run, daemon=True).start()
        return s

    def _guarded(self, work, c):
        try:
            work(c)
        except (BadFrame, TlsError, OSError, EOFError):
            pass

    def drop(self):
        """The VPN goes off."""
        for s in self._socks[1:]:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            s.close()
        del self._socks[1:]

    def close(self):
        self.drop()
        self._listener.close()
        for s in self.stacks:
            s.stop()

    def _control(self, sock):
        c = Channel(sock, "device")
        hello = dig(c.receive_plain(), "request", "_0", "handshake", "_0")
        assert hello["wireProtocolVersion"] == 19
        c.send_plain({"response": {"forRequestIdentifier": 0, "_1": {"handshake": {"_0": {
            "deviceOptions": {"allowsPairSetup": False}, "peerDeviceInfo": {"name": "iPhone"}}}}}})
        m1 = c.receive_pairing()
        assert m1[tlv8.STATE] == b"\1"
        theirs = m1[tlv8.PUBLIC_KEY]
        private, public = crypto.x25519_pair()
        secret = crypto.x25519_shared(private, theirs)
        key = crypto.hkdf_sha512(secret, b"Pair-Verify-Encrypt-Salt", b"Pair-Verify-Encrypt-Info")
        proof = tlv8.encode([(tlv8.IDENTIFIER, b"DEVICE"),
                             (tlv8.SIGNATURE, crypto.ed25519_sign(SEED, public + b"DEVICE" + theirs))])
        c.send_pairing(KIND, [(tlv8.STATE, b"\2"), (tlv8.PUBLIC_KEY, public),
                              (tlv8.SEALED, crypto.chacha_seal(key, b"\0\0\0\0PV-Msg02", proof))])
        m3 = tlv8.decode(crypto.chacha_open(key, b"\0\0\0\0PV-Msg03", c.receive_pairing()[tlv8.SEALED]))
        who = m3[tlv8.IDENTIFIER]
        if not crypto.ed25519_valid(self.known.get(who.decode(), bytes(32)), m3[tlv8.SIGNATURE], theirs + who + public):
            c.send_pairing(KIND, [(tlv8.STATE, b"\4"), (tlv8.ERROR, b"\2")])
            assert dig(c.receive_plain(), "event", "_0", "pairVerifyFailed") == {}
            return
        c.send_pairing(KIND, [(tlv8.STATE, b"\4")])
        from_host = crypto.hkdf_sha512(secret, bytes(64), b"ClientEncrypt-main")
        to_host = crypto.hkdf_sha512(secret, bytes(64), b"ServerEncrypt-main")
        n = 0
        while True:
            nonce = struct.pack("<QI", n, 0)
            n += 1
            asked = json.loads(crypto.chacha_open(from_host, nonce,
                                                  base64.b64decode(c.receive()["streamEncrypted"]["_0"])))
            asked = asked["request"]["_0"]["createListener"]
            assert asked["transportProtocolType"] == "tcp" and base64.b64decode(asked["key"]) == secret
            port = self._listen(lambda s: self._tunnel(s, secret), once=True).getsockname()[1]
            answer = json.dumps({"response": {"_1": {"createListener": {"port": port}}}}).encode()
            c.send({"streamEncrypted": {"_0": base64.b64encode(crypto.chacha_seal(to_host, nonce, answer)).decode()}})

    def _tunnel(self, sock, secret):
        reader, writer = tls.accept(sock, secret)
        got = reader.read()
        assert got[:8] == b"CDTunnel" and json.loads(got[10:]) == {"mtu": 16000, "type": "clientHandshakeRequest"}
        answer = json.dumps({"clientParameters": {"address": US, "mtu": 16000, "netmask": "ffff::"},
                             "serverAddress": IT, "serverRSDPort": RSD, "type": "serverHandshakeResponse"}).encode()
        answer = b"CDTunnel" + struct.pack(">H", len(answer)) + answer
        writer.write(answer[:5])
        writer.write(answer[5:])
        out = queue.SimpleQueue()
        own = {CRYPTEXD: self._cryptexd, LAUNCHER: self._launcher, DEBUGGER: self._debugger}
        ports = {RSD: self._rsd} | {RSD + 1 + i: own.get(n) or (lambda c, n=n: self._shim(c, n))
                                    for i, n in enumerate(ALL)}
        stack = MockStack(*(socket.inet_pton(socket.AF_INET6, a) for a in (IT, US)), out.put, ports, exact=False,
                          **self.stack_options)
        self.stacks.append(stack)

        def write():
            try:
                while not stack.stopped:
                    writer.write(out.get())
            except TlsError:
                pass
        threading.Thread(target=write, daemon=True).start()
        splitter = Splitter()
        try:
            while True:
                for packet in splitter.add(reader.read()):
                    stack.deliver(packet)
        finally:
            stack.stop()

    # services

    def _rsd(self, c):
        x = MockXpc(c, self.first_window)
        hello = x.receive()
        assert hello["MessageType"] == "Handshake" and isinstance(hello["UUID"], uuid.UUID)
        self.host_ids.append(hello["UUID"])
        x.send({"MessageType": "Handshake", "Properties": self.properties,
                "Services": {n: {"Port": str(RSD + 1 + i)} for i, n in enumerate(ALL) if n in self.services}})
        c.read_exact(1 << 30)

    def _shim(self, c, name):
        def send(d):
            data = plistlib.dumps(d)
            c.write(struct.pack(">I", len(data)) + data)

        def receive():
            return plistlib.loads(c.read_exact(struct.unpack(">I", c.read_exact(4))[0]))
        assert receive()["Request"] == "RSDCheckin"
        send({"Request": "RSDCheckin"})
        if self.checkin_error:
            send({"Request": "StartService", "Error": self.checkin_error})
            return
        send({"Request": "StartService"})
        if name == NAMES[0]:
            self._afc(c, "")
        elif name == NAMES[1]:
            self._installer(receive(), send)
        elif name == NAMES[2]:
            asked = receive()
            if asked["Identifier"] not in self.apps:
                send({"Error": "InstallationLookupFailed"})
                return
            send({"Status": "Complete"})
            self._afc(c, asked["Identifier"] + "/")
        elif name == NAMES[3]:
            self._misagent(receive(), send)
        elif name == MOUNTER:
            self._mounter(c, receive, send)
        else:
            asked = receive()
            send({k: v for k, v in {"Value": {"DeveloperModeStatus": self.developer_mode,
                                              "UniqueChipID": ECID}.get(asked["Key"])}.items() if v is not None})

    # developer services

    def restart(self):
        """The image is gone, and the next one needs another nonce."""
        self.image, self.nonce = None, bytes(reversed(self.nonce))
        self.services = [n for n in self.services if n not in (LAUNCHER, DEBUGGER)]
        self.drop()

    def _take_image(self, files):
        """What is wrong, or None."""
        if self.refuse_image:
            self.refuse_image -= 1
            return "the ticket is not valid"
        self.image = files
        self.services += [LAUNCHER, DEBUGGER]

    def _cryptexd(self, c):
        x = MockXpc(c)
        asked = x.receive()
        routine, argv = asked["routine"], asked["argv"]
        self.log.append(routine)
        if routine == "copy-installed":
            answer = {"remote-cryptex-array": [{"remote-cryptex-identifier": "com.apple.MobileAsset.DDI"}] if self.image
                      else []}
        elif routine == "read-personalization-id":
            answer = {"img4_chip_chip": 0x8150, "img4_chip_ecid": ECID, "img4_chip_cpro": True}
        elif routine == "get-nonce":
            assert argv == {"nonce-domain-handle": 3}
            answer = {"nonce": b"\1\0" + self.nonce + bytes(16) + struct.pack("<I", len(self.nonce))}
        else:
            assert routine == "install" and argv["cryptex1-properties"]["Cryptex1,NonceDomain"] == 3
            wanted = {k: v for k, v in argv.items() if isinstance(v, xpc.File)}
            while len(x.files) < len(wanted):
                x.pump()
            files = {}
            for name, f in wanted.items():
                data = next(d for d in x.files.values() if struct.unpack_from("<Q", d, 16)[0] == f.id)[24:]
                assert len(data) == f.size
                files[name] = data
            if problem := self._take_image(files):
                x.send({"cferr": {"cferr_userinfo": {"NSLocalizedDescription": problem}}})
                c.read_exact(1 << 30)
            answer = {}
        x.send({"error": 0, "argv": answer})
        c.read_exact(1 << 30)

    def _mounter(self, c, receive, send):
        asked = receive()
        command = asked["Command"]
        self.log.append(command)
        if command == "LookupImage":
            send({"ImageSignature": [b"x"]} if self.image else {"Status": "Complete"})
        elif command == "CopyDevices":
            send({"EntryList": []})
        elif command == "QueryPersonalizationIdentifiers":
            send({"PersonalizationIdentifiers": {"ChipID": 0x8150, "BoardId": 12, "Ap,Extra": 5}})
        elif command == "QueryNonce":
            send({"PersonalizationNonce": self.nonce})
        else:
            assert command == "ReceiveBytes"
            send({"Status": "ReceiveBytesAck"})
            data = c.read_exact(asked["ImageSize"])
            send({"Status": "Complete"})
            last = receive()
            assert last["Command"] == "MountImage" and last["ImageSignature"] == asked["ImageSignature"]
            problem = self._take_image({"image": data, "trustcache": last["ImageTrustCache"], "im4m": last["ImageSignature"]})
            send({"Error": "MountFailed", "DetailedError": problem} if problem else {"Status": "Complete"})

    def _launcher(self, c):
        x = MockXpc(c)
        asked = x.receive()["CoreDevice.input"]
        identifier, options = asked["applicationSpecifier"]["bundleIdentifier"]["_0"], asked["options"]
        self.launched.append((identifier, options["startStopped"], options["arguments"]))
        if identifier in self.apps:
            x.send({"CoreDevice.output": {"processToken": {"processIdentifier": 4000 + len(self.launched)}}})
        else:
            x.send({"CoreDevice.error": {"NSLocalizedDescription": "The operation failed.", "userInfo": {
                "NSUnderlyingError": {"NSLocalizedDescription": "The app is unknown."}}}})
        c.read_exact(1 << 30)

    def asks(self, number, pc=0x100000000, thread="1f03", **registers):
        """The app comes to `brk #number`, with these registers (x0=...)."""
        self.memory[pc] = (0xD4200000 | number << 5).to_bytes(4, "little")
        self.stops_with(5, pc, thread, **registers)

    def stops_with(self, signal, pc, thread="1f03", **registers):
        values = {32: pc, **{int(k[1:]): v for k, v in registers.items()}}
        self.stops.put("T%02xthread:%s;%sreason:exception;" % (signal, thread, "".join(
            "%02x:%s;" % (n, v.to_bytes(8, "little").hex()) for n, v in values.items())))

    def _debugger(self, c):
        quiet = False

        def answer(text):
            data = text.encode()
            c.write((b"" if quiet else b"+") + b"$%s#%02x" % (data, sum(data) & 0xFF))
        while True:
            while (b := c.read_exact(1)) != b"$":
                assert b == b"+"
            data = b""
            while (b := c.read_exact(1)) != b"#":
                data += b
            assert int(c.read_exact(2), 16) == sum(data) & 0xFF
            text = data.decode()
            self.gdb.append(text)
            if text == "QStartNoAckMode":
                answer("OK")
                quiet = True
            elif text.startswith("vAttach;"):
                answer("T11thread:1f03;20:0000000001000000;" if self.debuggable else "E96")
            elif text == "c" or text.startswith("vCont;C"):
                if (stop := self.stops.get()) == "gone":
                    raise EOFError
                answer(stop)
            elif text[0] == "m":
                at = int(text[1:].split(",")[0], 16)
                answer(self.memory[at].hex() if at in self.memory else "E08")
            elif text.startswith("_M"):
                answer("200000000")
            elif text[0] in "MPDQ":
                answer("OK")
            else:
                answer("")

    def _afc(self, c, root):
        handles = {}
        while True:
            magic, size, first, number, action = struct.unpack("<8s4Q", c.read_exact(40))
            assert magic == b"CFA6LPAA"
            head, data = c.read_exact(first - 40), c.read_exact(size - first)

            def answer(kind, body=b""):
                c.write(struct.pack("<8s4Q", magic, 40 + len(body), 40, number, kind) + body)

            def status(code=0):
                answer(1, struct.pack("<Q", code))
            path = root + head.rstrip(b"\0").decode("latin-1")
            if action == 10:
                if path in self.files:
                    answer(2, b"st_ifmt\0S_IFREG\0st_size\0" + str(len(self.files[path])).encode() + b"\0")
                elif path in self.folders:
                    answer(2, b"st_ifmt\0S_IFDIR\0")
                else:
                    status(8)
            elif action == 9:
                self.folders.add(path)
                status()
            elif action == 3:
                names = sorted({p[len(path) + 1:].split("/")[0] for p in [*self.files, *self.folders]
                                if p.startswith(path + "/")})
                if names or path in self.folders:
                    answer(2, "\0".join([".", "..", *names, ""]).encode())
                else:
                    status(8)
            elif action == 8:
                self.log.append("remove " + path)
                status(0 if self.files.pop(path, None) is not None else 8)
            elif action == 13:
                path = root + head[8:].rstrip(b"\0").decode()
                mode = head[0]
                if mode == 1 and path not in self.files:
                    status(8)
                    continue
                if mode == 3:
                    self.files[path] = bytearray()
                handles[len(handles) + 1] = [path, 0]
                answer(14, struct.pack("<Q", len(handles)))
            elif action == 16:
                if self.refuse_write:
                    status(self.refuse_write)
                    continue
                self.files[handles[head[0]][0]] += data
                status()
            elif action == 15:
                handle, n = struct.unpack("<QQ", head)
                name, at = handles[handle]
                part = bytes(self.files[name][at:at + n])
                handles[handle][1] += len(part)
                answer(2, part)
            else:
                assert action == 20
                status()

    def _installer(self, asked, send):
        command = asked["Command"]
        self.log.append(command)
        if command == "Browse":
            apps = list(self.apps.values())
            for i in range(0, len(apps), 2):
                send({"CurrentList": apps[i:i + 2], "Status": "BrowsingApplications"})
            send({"Status": "Complete"})
        elif command == "Uninstall":
            self.apps.pop(asked["ApplicationIdentifier"], None)
            send({"Status": "RemovingApplication", "PercentComplete": 50})
            send({"Status": "Complete"})
        else:
            assert asked["ClientOptions"] == {"PackageType": "Developer"}
            path = asked["PackagePath"]
            assert path in self.files
            for a in (self.on_install or self.accept)(path) or []:
                send(a)

    def accept(self, path):
        """Installs what was uploaded, if it is an IPA."""
        import io
        import zipfile
        if zipfile.is_zipfile(io.BytesIO(self.files[path])):
            with zipfile.ZipFile(io.BytesIO(self.files[path])) as z:
                name = next(n for n in z.namelist() if n.count("/") == 2 and n.endswith(".app/Info.plist"))
                info = plistlib.loads(z.read(name))
                self.add_app(info["CFBundleIdentifier"], info["CFBundleShortVersionString"], info["CFBundleVersion"],
                             info.get("CFBundleDisplayName") or info.get("CFBundleName"))
        return [{"Status": "CreatingStagingDirectory", "PercentComplete": 5},
                {"Status": "InstallingApplication", "PercentComplete": 60}, {"Status": "Complete"}]

    def add_app(self, identifier, version="1.0", build="1", name="App", signer="Apple Development: X"):
        self.apps[identifier] = {
            "CFBundleIdentifier": identifier, "CFBundleDisplayName": name, "CFBundleShortVersionString": version,
            "CFBundleVersion": build, "SignerIdentity": signer,
            "Path": "/private/var/containers/Bundle/Application/%s/A.app" % uuid.uuid4()}

    def _misagent(self, asked, send):
        kind = asked["MessageType"]
        assert asked["ProfileType"] == "Provisioning"
        self.log.append("profile " + kind)
        if kind == "Install":
            data = asked["Profile"]
            start = data.find(b"<?xml")
            if start < 0:
                send({"Status": 0xE8008015})
                return
            self.profiles[plistlib.loads(data[start:data.rfind(b"</plist>") + 8])["UUID"]] = data
        elif kind == "Remove":
            self.profiles.pop(asked["ProfileID"], None)
        send({"Status": 0, **({"Payload": list(self.profiles.values())} if kind == "CopyAll" else {})})


class MockXpc:
    """The device's side of RemoteXPC. Keeps count of the windows it gave."""

    def __init__(self, c, window=None):
        self.c, self.window, self.files = c, window, {}
        assert c.read_exact(24) == xpc.PREFACE
        self.data = {}
        self.given = {0: 65535}
        self.answered = 0
        settings = b"" if window is None else struct.pack(">HI", 4, window)
        self.frame(4, 0, 0, settings)

    def frame(self, kind, flags, stream, data=b""):
        self.c.write(struct.pack(">I", len(data))[1:] + struct.pack(">BBI", kind, flags, stream) + data)

    def pump(self):
        head = self.c.read_exact(9)
        size, (kind, flags, stream) = int.from_bytes(head[:3], "big"), struct.unpack(">BBI", head[3:])
        body = self.c.read_exact(size)
        assert size <= 16384
        if kind == 0:
            self.given.setdefault(stream, 65535 if self.window is None else self.window)
            for s in (0, stream):
                self.given[s] -= size
                assert self.given[s] >= 0 or not self.answered, "more than the window"
            self.data[stream] = self.data.get(stream, b"") + body
            for s in (0, stream):
                self.frame(8, 0, s, struct.pack(">I", size)) if size else None
                self.given[s] += size
            if flags & 1:
                self.files[stream] = self.data[stream]
        elif kind == 4 and flags & 1:
            self.answered += 1

    def receive(self):
        while True:
            data = self.data.get(1, b"")
            while len(data) >= 24 and len(data) >= 24 + (size := struct.unpack_from("<Q", data, 8)[0]):
                body, data = data[24:24 + size], data[24 + size:]
                self.data[1] = data
                if body and (message := xpc.decode(body)):
                    return message
            self.pump()

    def send(self, message, stream=1):
        data = xpc.wrap(0x100, xpc.encode(message), 1)
        self.frame(1, 4, stream)
        for at in range(0, len(data), 1000):
            self.frame(0, 0, stream, data[at:at + 1000])
        self.frame(6, 0, 0, b"12345678")
