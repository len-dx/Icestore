"""Acts as iOS when the user taps "Pair with Icestore" in Settings."""

import os
import socket
import time

from icestore.core import crypto, srp
from icestore.device import opack, tlv8
from icestore.device.rppairing import Channel

KIND = "setupManualPairing"
SEED = b"d" * 32
UDID = "00008150-0011223344556677"


def pair(port, code, verify=False, model="iPhone18,4", name="iPhone18,4"):
    """`code`: a function that waits for the code on Icestore's screen. Returns "paired" or "wrong"."""
    with socket.create_connection(("127.0.0.1", port), 10) as sock:
        c = Channel(sock, "device")
        c.send_plain({"request": {"_0": {"handshake": {"_0": {
            "wireProtocolVersion": 26, "hostOptions": {"attemptPairVerify": verify}}}}}})
        hello = c.receive_plain()["response"]["_1"]["handshake"]["_0"]
        assert hello["deviceOptions"]["allowsPairSetup"] is True
        identifier = hello["peerDeviceInfo"]["identifier"]
        c.send_pairing(KIND, [(tlv8.METHOD, b"\0"), (tlv8.STATE, b"\1")], True)
        m2 = c.receive_pairing()
        assert m2[tlv8.STATE] == b"\2" and len(m2[tlv8.PUBLIC_KEY]) == 384
        client = srp.Client(srp.PAIRING)
        salt = m2[tlv8.SALT]
        keys = client.finish(b"Pair-Setup", salt, m2[tlv8.PUBLIC_KEY],
                             srp.x_user(srp.PAIRING, salt, b"Pair-Setup", code().encode()))
        c.send_pairing(KIND, [(tlv8.STATE, b"\3"), (tlv8.PUBLIC_KEY, client.public), (tlv8.PROOF, keys.proof)])
        m4 = c.receive_pairing()
        if tlv8.ERROR in m4:
            assert m4[tlv8.ERROR] == b"\2"
            return "wrong"
        assert m4[tlv8.PROOF] == keys.server_proof
        key = crypto.hkdf_sha512(keys.session, b"Pair-Setup-Encrypt-Salt", b"Pair-Setup-Encrypt-Info")
        # As iOS writes it: the name points back when it equals the model.
        info = b"\xe5" + b"".join(opack.encode(x) for x in ("accountID", "DEVICE-ID", "altIRK", b"i" * 16,
                                                            "remotepairing_udid", UDID, "model", model, "name"))
        info += b"\xa7" if name == model else opack.encode(name)
        m5 = tlv8.encode([(tlv8.IDENTIFIER, b"DEVICE-ID"), (tlv8.PUBLIC_KEY, crypto.ed25519_public(SEED)),
                          (tlv8.SIGNATURE, os.urandom(64)), (tlv8.INFO, info)])
        c.send_pairing(KIND, [(tlv8.SEALED, crypto.chacha_seal(key, b"\0\0\0\0PS-Msg05", m5)), (tlv8.STATE, b"\5")])
        m6 = c.receive_pairing()
        inner = tlv8.decode(crypto.chacha_open(key, b"\0\0\0\0PS-Msg06", m6[tlv8.SEALED]))
        signed = crypto.hkdf_sha512(keys.session, b"Pair-Setup-Accessory-Sign-Salt", b"Pair-Setup-Accessory-Sign-Info")
        assert inner[tlv8.IDENTIFIER].decode() == identifier
        assert crypto.ed25519_valid(inner[tlv8.PUBLIC_KEY], inner[tlv8.SIGNATURE],
                                    signed + inner[tlv8.IDENTIFIER] + inner[tlv8.PUBLIC_KEY])
        assert opack.decode(inner[tlv8.INFO])["accountID"] == identifier
        return "paired"


def until(check, seconds=10):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return
        time.sleep(0.01)
    raise AssertionError("did not happen")
