"""A stand-in for Apple's provisioning service, used as `send` of MidService."""

import base64
import plistlib
import time
from email.utils import formatdate

BASE = "https://gsa.example/"
URLS = {n: BASE + n for n in ("midStartProvisioning", "midFinishProvisioning", "midSyncMachine")}


class MockApple:
    def __init__(self):
        self.requests = []
        self.clock = time.time
        self.fail = {}  # name -> list of (http, ec) for the next requests
        self.sync_answer = {}

    def named(self, name):
        return [r for r in self.requests if r[0] == name]

    def __call__(self, method, url, headers, body):
        name = url.rsplit("/", 1)[1]
        request = plistlib.loads(body)["Request"] if body else None
        self.requests.append((name, headers, request))
        date = {"Date": formatdate(self.clock(), usegmt=True)}
        if self.fail.get(name):
            http, code = self.fail[name].pop(0)
            answer = {"Response": {"Status": {"ec": code, "em": "server error"}}}
            return http, date, plistlib.dumps(answer) if code else b"<html>busy</html>"
        if name == "lookup":
            return 200, date, plistlib.dumps({"urls": URLS})
        b64 = lambda b: base64.b64encode(b).decode()  # noqa: E731
        response = {
            "midStartProvisioning": {"spim": b64(b"SPIM")},
            "midFinishProvisioning": {"ptm": b64(b"PTM"), "tk": b64(b"TK"), "X-Apple-I-MD-RINFO": "17106176"},
            "midSyncMachine": self.sync_answer,
        }[name]
        return 200, date, plistlib.dumps({"Response": {"Status": {"ec": 0}, **response}})
