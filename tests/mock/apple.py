"""A stand-in for Apple's sign-in and developer services, used as `client`. It checks what it is sent."""

import base64
import datetime
import hashlib
import hmac
import json
import os
import plistlib
import time
from email.message import Message

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from icestore.anisette.provider import Headers
from icestore.core import crypto, srp
from icestore.core.net import NetError, Response

GSA = "https://gsa.example/"
AUTH = "https://gsa.apple.com/auth"
TEAM = "TEAM123456"
WWDR_NAME = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Test WWDR")])


class FakeProvider:
    def __init__(self):
        self.made, self.identities, self.synced = 0, 1, []

    def headers(self):
        self.made += 1
        return Headers("mid%d" % self.identities, "otp%d" % self.made, 17106176, "DEVICE%d" % self.identities, "LU",
                       "<MacBookPro13,2> <Mac OS X;13.1;22C65> <com.apple.AuthKit/1 (com.apple.akd/1.0)>", "akd/1.0",
                       "C02SERIAL", "2026-01-01T00:00:00Z")

    def resync(self, sim):
        self.synced.append(sim)
        return self.headers()

    def new_identity(self):
        self.identities += 1


class MockApple:
    def __init__(self, email="me@example.com", password="secret password", kind="s2k"):
        self.email, self.password, self.kind, self.iterations = email, password, kind, 100
        self.adsid, self.idms, self.session_key, self.c = "000-ads-id", "idms-token", os.urandom(32), b"cookie"
        self.requests = []
        self.refuse = []          # Status dictionaries for the next first requests
        self.http = []            # HTTP numbers for the next requests to the sign-in service
        self.second = None        # None, "devices", "phone"
        self.already_sent = False
        self.code, self.sent = "123456", []
        self.numbers = [{"id": 1, "numberWithDialCode": "+1 (***) ***-**11", "pushMode": "sms"},
                        {"id": 2, "numberWithDialCode": "+1 (***) ***-**22", "pushMode": "sms"}]
        self.no_devices = False
        self.phone_errors = []    # (http, reply) for the next requests for a code
        self.bad_proof = False
        self.verified = False
        self.tokens = {}
        self.token_life = 3600
        self.token_ok = True
        self.srp = None
        # the developer services
        self.free = True
        self.udids, self.certs, self.apps, self.groups = [], {}, {}, {}
        self.app_capabilities = {}
        self.max_certs = 1
        self.portal_errors = {}   # endpoint -> list of errors: an exception, a code, or ("lost", exception)
        self.patch_status = []
        self.ca = rsa.generate_private_key(65537, 2048)
        self.now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None, microsecond=0)

    def named(self, name):
        return [r for r in self.requests if r[0] == name]

    def request(self, method, url, headers=None, body=None, timeout=30, limit=0, redirects=5):
        headers = {k.lower(): v for k, v in (headers or {}).items()}
        name = url.partition("?")[0].rpartition("/")[2]
        answer = None
        if url.endswith("/lookup"):
            urls = {n: GSA + n for n in ("gsService", "trustedDeviceSecondaryAuth", "validateCode")}
            answer = 200, plistlib.dumps({"urls": urls})
        elif "developerservices2" in url:
            answer = self.portal(method, name, headers, body)
        elif url.startswith(AUTH):
            self.identify(headers)
            answer = self.phone(method, url, headers, json.loads(body) if body else None)
        elif url.startswith(GSA):
            answer = self.grandslam(name, headers, body)
        assert answer, url
        status, data = answer
        m = Message()
        if status == 429:
            m["Retry-After"] = "600"
        return Response(status, m, data)

    # sign-in

    def grandslam(self, name, headers, body):
        if name == "trustedDeviceSecondaryAuth":
            self.identify(headers)
            self.sent.append("devices")
            return 200, b""
        if name == "validateCode":
            self.identify(headers)
            good = headers["security-code"] == self.code
            self.verified = self.verified or good
            return 200, plistlib.dumps({"Status": {"ec": 0 if good else -21669}, "ec": 0})
        outer = plistlib.loads(body)
        assert outer["Header"] == {"Version": "1.0.1"}
        q = outer["Request"]
        self.requests.append((q["o"], headers, q))
        assert q["cpd"]["X-Apple-I-MD"].startswith("otp") and headers["x-mme-client-info"].startswith("<MacBookPro13,2>")
        if self.http:
            return self.http.pop(0), b"<html>"
        if q["o"] != "apptokens" and headers.get("x-apple-i-client-bundle-id") != "app.icestore":
            return self.response({"Status": {"ec": -20970}})
        return self.response(getattr(self, "do_" + q["o"])(q))

    @staticmethod
    def response(r):
        r.setdefault("Status", {"ec": 0})
        return 200, plistlib.dumps({"Response": r})

    def do_init(self, q):
        if self.refuse:
            return {"Status": self.refuse.pop(0)}
        if q["u"] != self.email:
            return {"Status": {"ec": -20101, "em": "unknown"}}
        salt = os.urandom(16)
        digest = hashlib.sha256(self.password.encode()).digest()
        secret = hashlib.pbkdf2_hmac("sha256", digest.hex().encode() if self.kind == "s2k_fo" else digest, salt, 100, 32)
        self.srp = srp.Server(srp.GRANDSLAM, q["u"].encode(), salt, srp.x_plain(srp.GRANDSLAM, salt, secret))
        self.a = q["A2k"]
        return {"s": salt, "B": self.srp.public, "i": self.iterations, "c": "step", "sp": self.kind}

    def do_complete(self, q):
        keys = self.srp.finish(self.a)
        assert q["c"] == "step"
        if q["M1"] != keys.proof:
            return {"Status": {"ec": -20101, "em": "wrong"}}
        status = {"ec": 0}
        if self.second and not self.verified:
            status["au"] = {"devices": "trustedDeviceSecondaryAuth", "phone": "secondaryAuth"}[self.second]
            if self.already_sent:
                status["hsc"] = 409
                del status["au"]
        spd = plistlib.dumps({"adsid": self.adsid, "GsIdmsToken": self.idms, "sk": self.session_key, "c": self.c,
                              "fn": "Ice", "ln": "Store"})
        spd = spd[spd.index(b"<dict>"):spd.rindex(b"</plist>")]  # Apple leaves the frame out
        n = 16 - len(spd) % 16
        key, iv = (hmac.new(keys.session, x, "sha256").digest() for x in (b"extra data key:", b"extra data iv:"))
        return {"Status": status, "M2": b"x" * 32 if self.bad_proof else keys.server_proof,
                "spd": crypto.aes_cbc_encrypt(key, iv[:16], spd + bytes([n]) * n)}

    def do_apptokens(self, q):
        if not self.token_ok:
            return {"Status": {"ec": -22409, "em": "expired"}}
        app = "com.apple.gs.xcode.auth"
        assert q["app"] == [app] and q["u"] == self.adsid and q["t"] == self.idms and q["c"] == self.c
        assert q["checksum"] == hmac.new(self.session_key, ("apptokens" + self.adsid + app).encode(), "sha256").digest()
        value = "xcode-token-%d" % (len(self.tokens) + 1)
        self.tokens = {**self.tokens, value: True}
        nonce = os.urandom(16)
        data = plistlib.dumps({"status-code": 200, "t": {app: {
            "token": value, "expiry": int((time.time() + self.token_life) * 1000)}}})
        return {"et": b"XYZ" + nonce + AESGCM(self.session_key).encrypt(nonce, data, b"XYZ")}

    # second factor

    def identify(self, headers):
        assert base64.b64decode(headers["x-apple-identity-token"]).decode() == "%s:%s" % (self.adsid, self.idms)
        assert headers["x-apple-i-md"].startswith("otp") and headers["x-apple-i-md-m"]

    def phone(self, method, url, headers, body):
        what = url[len(AUTH):]
        if (method, what) == ("GET", ""):
            return 200, json.dumps({"trustedPhoneNumbers": self.numbers, "noTrustedDevices": self.no_devices}).encode()
        if (method, what) == ("PUT", "/verify/phone"):
            if self.phone_errors:
                status, reply = self.phone_errors.pop(0)
                return status, json.dumps(reply).encode()
            self.sent.append((body["mode"], body["phoneNumber"]["id"]))
            return 200, b"{}"
        assert (method, what) == ("POST", "/verify/phone/securitycode")
        if body["securityCode"]["code"] == self.code and (body["mode"], body["phoneNumber"]["id"]) in self.sent:
            self.verified = True
            return 200, b"{}"
        return 401, json.dumps({"serviceErrors": [{"code": "-21669", "message": "Incorrect"}]}).encode()

    # developer services

    def portal(self, method, name, headers, body):
        name = name.removesuffix(".action")
        assert headers["x-apple-i-identity-id"] == self.adsid and "com.apple.dt.Xcode" in headers["x-mme-client-info"]
        if method == "PATCH":
            d = json.loads(body)
            caps = [c["relationships"]["capability"]["data"]["id"]
                    for c in d["data"]["relationships"]["bundleIdCapabilities"]["data"]]
            self.requests.append(("PATCH", headers, caps))
            status = self.patch_status.pop(0) if self.patch_status else 200
            if 200 <= status < 300:
                self.app_capabilities[d["data"]["id"]] = set(caps)
            return status, b"{}"
        q = plistlib.loads(body)
        self.requests.append((name, headers, q))
        if not self.tokens.get(headers["x-apple-gs-token"]):
            return 200, plistlib.dumps({"resultCode": 1100, "userString": "expired"})
        assert name == "listTeams" or q["teamId"] == TEAM
        error = self.portal_errors[name].pop(0) if self.portal_errors.get(name) else None
        if isinstance(error, Exception):
            raise error
        if type(error) is int:
            return (error, b"busy") if 400 <= error < 600 else (200, plistlib.dumps({
                "resultCode": error, "userString": "refused"}))
        answer = getattr(self, "p_" + name)(q)
        if error:
            raise NetError("offline", "lost")
        if type(answer) is int:
            return 200, plistlib.dumps({"resultCode": answer, "userString": "no"})
        return 200, plistlib.dumps({"resultCode": 0, **answer})

    def p_listTeams(self, q):
        kind = "Xcode Free Provisioning Program" if self.free else "Apple Developer Program"
        return {"teams": [{"teamId": TEAM, "name": "Ice Store", "type": "Individual", "memberships": [{"name": kind}]}]}

    def p_listDevices(self, q):
        return {"devices": [{"deviceNumber": u} for u in self.udids]}

    def p_addDevice(self, q):
        self.udids.append(q["deviceNumber"])
        return {}

    def p_listAllDevelopmentCerts(self, q):
        return {"certificates": [{**c, "expirationDate": self.now + datetime.timedelta(days=300)}
                                 for c in self.certs.values()]}

    def p_submitDevelopmentCSR(self, q):
        if len(self.certs) >= self.max_certs:
            return 7460
        self.issue(x509.load_pem_x509_csr(q["csrContent"].encode()), q["machineName"], q["machineId"])
        return {"certRequest": {}}

    def issue(self, csr, machine="Other tool", machine_id="OTHER"):
        assert csr.is_signature_valid
        serial = x509.random_serial_number()
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Apple Development: me (AAAA)"),
                          x509.NameAttribute(x509.NameOID.ORGANIZATIONAL_UNIT_NAME, TEAM)])
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(WWDR_NAME).public_key(csr.public_key())
                .serial_number(serial).not_valid_before(self.now - datetime.timedelta(days=1))
                .not_valid_after(self.now + datetime.timedelta(days=300)).sign(self.ca, hashes.SHA256()))
        text = "%X" % serial
        self.certs[text] = {"serialNumber": text, "name": "Apple Development: me", "machineName": machine,
                            "machineId": machine_id, "certContent": cert.public_bytes(serialization.Encoding.DER)}
        return text

    def p_revokeDevelopmentCert(self, q):
        del self.certs[q["serialNumber"]]
        return {}

    def p_listAppIds(self, q):
        return {"appIds": list(self.apps.values())}

    def p_addAppId(self, q):
        if self.free and len(self.apps) >= 10:
            return 9120
        assert all(c.isalnum() or c == " " for c in q["name"])
        app = {"appIdId": "APP%d" % len(self.apps), "identifier": q["identifier"], "name": q["name"], "features": {},
               "expirationDate": self.now + datetime.timedelta(days=7)}
        self.apps[app["appIdId"]] = app
        self.app_capabilities[app["appIdId"]] = set()
        return {"appId": app}

    def p_updateAppId(self, q):
        app = self.apps[q["appIdId"]]
        app["features"] = {**app["features"], **{k: v for k, v in q.items() if k.startswith("APG")}}
        return {"appId": app}

    def p_listApplicationGroups(self, q):
        return {"applicationGroupList": [{"identifier": k, "applicationGroup": v} for k, v in self.groups.items()]}

    def p_addApplicationGroup(self, q):
        self.groups[q["identifier"]] = "GROUP%d" % len(self.groups)
        return {"applicationGroup": {"identifier": q["identifier"], "applicationGroup": self.groups[q["identifier"]]}}

    def p_assignApplicationGroupToAppId(self, q):
        app = self.apps[q["appIdId"]]
        assert app["features"].get("APG3427HIY")
        app["groups"] = [k for k, v in self.groups.items() if v in q["applicationGroups"]]
        return {}

    def p_downloadTeamProvisioningProfile(self, q):
        app = self.apps[q["appIdId"]]
        return {"provisioningProfile": {"encodedProfile": self.make_profile(app)}}

    def make_profile(self, app):
        """A plist between bytes that stand for its signature."""
        full = "%s.%s" % (TEAM, app["identifier"])
        entitlements = {"application-identifier": full, "com.apple.developer.team-identifier": TEAM,
                        "get-task-allow": True, "keychain-access-groups": [TEAM + ".*"]}
        if app.get("groups"):
            entitlements["com.apple.security.application-groups"] = app["groups"]
        capabilities = self.app_capabilities.get(app["appIdId"], set())
        if "INCREASED_MEMORY_LIMIT" in capabilities:
            entitlements["com.apple.developer.kernel.increased-memory-limit"] = True
        if "EXTENDED_VIRTUAL_ADDRESSING" in capabilities:
            entitlements["com.apple.developer.kernel.extended-virtual-addressing"] = True
        return b"0\x82CMS" + plistlib.dumps({
            "UUID": hashlib.md5(os.urandom(8)).hexdigest(), "Name": "iOS Team Provisioning Profile: " + full,
            "TeamIdentifier": [TEAM], "Entitlements": entitlements, "ProvisionedDevices": list(self.udids),
            "CreationDate": self.now, "ExpirationDate": self.now + datetime.timedelta(days=7 if self.free else 365),
            "DeveloperCertificates": [c["certContent"] for c in self.certs.values()]}) + b"SIGNATURE"
