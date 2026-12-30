import gzip
import json
import plistlib
import zlib
from email.message import Message
import shutil
import subprocess
import threading
import time

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa

from icestore.apple import appids, identity
from icestore.apple.accounts import Accounts
from icestore.apple.errors import (AppleError, HeaderBug, IdentityRefused, PortalError, SessionEnded, Throttled,
                                   WrongCode, WrongPassword)
from icestore.apple.gsa import GrandSlam, NeedsCode, SignedIn, Way
from icestore.apple.portal import Portal, clean
from icestore.core import crypto, der, log, p12
from icestore.core.net import NetError, Response
from icestore.core.store import Store
from icestore.core.tasks import Cancelled, UserError
from icestore.core.types import BundleNeed
from icestore.sign.profile import read as read_profile
from tests.mock.apple import TEAM, FakeProvider, MockApple

LOST = ("lost",)


@pytest.fixture
def apple():
    return MockApple()


@pytest.fixture
def gsa(apple):
    return GrandSlam(apple, FakeProvider())


def login(gsa, apple):
    return gsa.login(apple.email, apple.password)


# sign-in

@pytest.mark.parametrize("kind", ["s2k", "s2k_fo"])
@pytest.mark.parametrize("password", ["plain", "  p\u00e4ss \u5bc6\U0001f511 "])
def test_login_with_exact_password(kind, password):
    apple = MockApple(password=password, kind=kind)
    step = login(GrandSlam(apple, FakeProvider()), apple)
    assert isinstance(step, SignedIn)
    assert (step.session.adsid, step.session.first_name, step.session.session_key) == \
        (apple.adsid, "Ice", apple.session_key)


def test_wrong_password_not_retried(gsa, apple):
    with pytest.raises(WrongPassword):
        gsa.login(apple.email, "nope")
    assert len(apple.named("init")) == len(apple.named("complete")) == 1


def test_bad_server_proof_refused(gsa, apple):
    apple.bad_proof = True
    with pytest.raises(AppleError, match="prove"):
        login(gsa, apple)


def test_434_resyncs_once(gsa, apple):
    apple.refuse = [{"ec": -22421, "hsc": 434, "X-Apple-I-MD-DATA": "U0lN"}]
    assert isinstance(login(gsa, apple), SignedIn) and gsa.provider.synced == [b"SIM"]
    apple.refuse = [{"ec": -22421, "hsc": 434, "X-Apple-I-MD-DATA": "U0lN"}] * 2
    with pytest.raises(AppleError):
        login(gsa, apple)
    assert len(gsa.provider.synced) == 2


def test_29004_new_identity_max_3(gsa, apple):
    apple.refuse = [{"ec": -29004}] * 3
    assert isinstance(login(gsa, apple), SignedIn) and gsa.provider.identities == 4
    apple.refuse = [{"ec": -29004}] * 9
    with pytest.raises(IdentityRefused):
        login(gsa, apple)
    assert gsa.provider.identities == 7


def test_unexplained_signin_refusal_reports_stage_without_retry(gsa, apple):
    from icestore.core import log

    apple.refuse = [{"ec": -332000}]
    with pytest.raises(AppleError, match="-332000") as error:
        login(gsa, apple)
    assert "account.apple.com" in error.value.text
    assert len(apple.requests) == 1
    assert "starting sign-in" in log.tail(1)[0]


def test_429_stops(gsa, apple):
    apple.http = [429]
    with pytest.raises(Throttled, match="10 minutes"):
        login(gsa, apple)
    assert len(apple.requests) == 1


@pytest.mark.parametrize("code", [-20970, -22410])
def test_20970_and_22410_are_HeaderBug(gsa, apple, code):
    apple.refuse = [{"ec": code}]
    with pytest.raises(HeaderBug):
        login(gsa, apple)
    assert len(apple.requests) == 1


@pytest.mark.parametrize("change", [{"iterations": 2_000_000}, {"iterations": 0}, {"kind": "other"}])
def test_strange_answers_refused(gsa, apple, change):
    vars(apple).update(change)
    with pytest.raises(AppleError):
        login(gsa, apple)
    assert apple.named("complete") == []


def test_secrets_never_logged(gsa, apple):
    session = login(gsa, apple).session
    log.line("%s %s %s" % (session.adsid, session.idms_token, session.email))
    text = "\n".join(log.tail())
    assert not any(x in text for x in (apple.password, apple.adsid, apple.idms, apple.email))
    assert apple.idms not in repr(session) and apple.idms not in repr(SignedIn(session))


# second factor

def test_device_code(gsa, apple):
    apple.second = "devices"
    step = login(gsa, apple)
    assert isinstance(step, NeedsCode) and step.devices
    way = gsa.send_code(step.session, Way("devices"))
    for wrong in ("12345", "abcdef", "12345\u0661"):
        with pytest.raises(WrongCode, match="6 digits"):
            gsa.check_code(step.session, way, wrong)
    with pytest.raises(WrongCode, match="wrong"):
        gsa.check_code(step.session, way, "000000")
    gsa.check_code(step.session, way, " 123-456 ")
    assert isinstance(login(gsa, apple), SignedIn)


def test_sms_code_to_second_number(gsa, apple):
    apple.second, apple.no_devices = "phone", True
    step = login(gsa, apple)
    assert not step.devices
    ways = gsa.ways(step.session).all()
    assert [w for w, _ in ways] == [Way("sms", 1), Way("voice", 1), Way("sms", 2), Way("voice", 2)]
    way = gsa.send_code(step.session, Way("sms", 2))
    with pytest.raises(WrongCode):
        gsa.check_code(step.session, way, "000000")
    gsa.check_code(step.session, way, "123456")
    assert apple.sent == [("sms", 2)] and isinstance(login(gsa, apple), SignedIn)


def test_409_does_not_confirm_device_delivery(gsa, apple):
    apple.second, apple.already_sent = "devices", True
    assert login(gsa, apple).devices and apple.sent == []


def test_other_number_expected_and_recent_code(gsa, apple):
    apple.second = "phone"
    session = login(gsa, apple).session
    apple.phone_errors = [(412, {"trustedPhoneNumbers": [{"id": 5}]})]
    assert gsa.send_code(session, Way("sms", 1)) == Way("sms", 5) and apple.sent == [("sms", 5)]
    apple.phone_errors = [(423, {"serviceErrors": [{"code": "-22981", "message": "recent"}]})]
    assert gsa.send_code(session, Way("sms", 1)) == Way("sms", 1)
    apple.phone_errors = [(423, {"serviceErrors": [{"code": "-1", "message": "Too many codes sent."}]})]
    with pytest.raises(AppleError, match="Too many codes sent"):
        gsa.send_code(session, Way("sms", 1))


def test_no_way_at_all_names_apple_website(gsa, apple):
    apple.second, apple.no_devices, apple.numbers = "devices", True, []
    with pytest.raises(AppleError, match="account.apple.com"):
        gsa.ways(login(gsa, apple).session)


# accounts

@pytest.fixture
def store(tmp_path):
    return Store(tmp_path)


@pytest.fixture
def accounts(store, gsa, apple):
    a = Accounts(store, gsa)
    session = login(gsa, apple).session
    a.add(session, gsa.app_token(session))
    return a


def test_account_survives_restart(accounts, store, gsa, apple):
    a = Accounts(store, gsa).current()
    assert vars(a.session) == vars(accounts.current().session) and a.token.value == "xcode-token-1"
    assert a.shown == "m***@example.com" and a.name == "Ice Store"
    accounts.remove(a.id)
    assert Accounts(store, gsa).list() == [] and list(store.path("accounts").iterdir()) == []


def test_expired_token_renewed_once_for_parallel_callers(accounts, apple):
    a = accounts.current()
    a.token.expires = time.time() + 100
    seen = []
    threads = [threading.Thread(target=lambda: seen.append(accounts.token(a.id).value)) for _ in range(5)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert seen == ["xcode-token-2"] * 5


def test_two_accounts_kept_apart(accounts, store, gsa, apple):
    first = accounts.current()
    apple.adsid, apple.email = "111-other", "other@example.com"
    session = login(gsa, apple).session
    second = accounts.add(session, gsa.app_token(session))
    assert accounts.current() is second and len(accounts.list()) == 2
    accounts.select(first.id)
    again = Accounts(store, gsa)
    assert again.current().email == "me@example.com" and again.get(second.id).session.adsid == "111-other"


def test_damaged_account_files_are_ignored(store, gsa):
    for i, data in enumerate((b"{", b"[]", b'{"id": "../../x"}', b'{"session": {"x": 1}}')):
        store.write("accounts/%d.json" % i, data)
    assert Accounts(store, gsa).current() is None


# developer services

@pytest.fixture
def portal(accounts, gsa, apple):
    return Portal(apple, gsa.provider, accounts, accounts.current().id, sleep=lambda s: None)


@pytest.mark.parametrize("encoding,pack", [
    ("gzip", gzip.compress), ("", gzip.compress), ("deflate", zlib.compress),
    ("identity", lambda b: b"\xef\xbb\xbf \n" + b),
    ("", lambda b: plistlib.dumps(plistlib.loads(b), fmt=plistlib.FMT_BINARY)),
])
def test_team_reply_formats(portal, monkeypatch, encoding, pack):
    headers = Message()
    headers["Content-Encoding"] = encoding
    data = pack(plistlib.dumps({"teams": [{"teamId": TEAM, "name": "Example"}]}))
    monkeypatch.setattr(portal, "_send", lambda *args: Response(200, headers, data))
    assert portal.teams()[0].id == TEAM


@pytest.mark.parametrize("body,kind", [
    (b"<html>private-value</html>", "HTML"),
    (b'{"message":"private-value"}', "JSON"),
    (b"", "empty"),
    (gzip.compress(b"private-value")[:-3], "compressed"),
    (b"<?xml version='1.0'?><plist>private-value", "XML"),
])
def test_unreadable_success_explains_format_privately(portal, monkeypatch, body, kind):
    monkeypatch.setattr(portal, "_send", lambda *args: Response(200, Message(), body))
    with pytest.raises(PortalError, match=kind) as exc:
        portal.teams()
    assert kind in log.tail(1)[0] and "listTeams" in log.tail(1)[0]
    assert "private-value" not in str(exc.value) + log.tail(1)[0]


def test_portal_limits_expanded_reply(portal, monkeypatch):
    monkeypatch.setattr("icestore.apple.portal.MAX_REPLY", 50)
    body = gzip.compress(plistlib.dumps({"teams": [], "padding": "x" * 1000}))
    monkeypatch.setattr(portal, "_send", lambda *args: Response(200, Message(), body))
    with pytest.raises(PortalError, match="too large"):
        portal.teams()


def test_request_shape(portal, apple):
    team = portal.teams()[0]
    assert (team.id, team.free) == (TEAM, True)
    portal.app_ids(TEAM)
    name, headers, q = apple.requests[-1]
    assert q["clientId"] == "XABBG36SBA" and q["protocolVersion"] == "QH65B2" and q["teamId"] == TEAM
    assert headers["x-apple-gs-token"] == "xcode-token-1" and headers["x-xcode-version"] == "14.2 (14C18)"
    assert headers["x-mme-client-info"].startswith("<MacBookPro13,2> ")
    apple.free = False
    assert not portal.teams()[0].free


def test_ended_token_is_renewed_then_sign_in_is_asked(portal, apple):
    apple.tokens = {"other": True}
    assert portal.app_ids(TEAM) == [] and len(apple.named("apptokens")) == 2
    apple.tokens, apple.token_ok = {"x": True}, False
    with pytest.raises(SessionEnded):
        portal.app_ids(TEAM)

    def sign_in():
        apple.token_ok = True
        s = login(portal.accounts.gsa, apple).session
        portal.accounts.add(s, portal.accounts.gsa.app_token(s))
    portal.sign_in = sign_in
    assert portal.app_ids(TEAM) == []


def test_reads_retry_creates_do_not(portal, apple):
    apple.portal_errors = {"listAppIds": [NetError("timeout", "x"), 503], "addAppId": [503]}
    assert portal.app_ids(TEAM) == [] and len(apple.named("listAppIds")) == 3
    with pytest.raises(PortalError):
        portal.add_app_id(TEAM, "a.b", "x")
    assert len(apple.named("addAppId")) == 1
    apple.portal_errors = {"listAppIds": [500]}
    portal.app_ids(TEAM)
    apple.portal_errors = {"listAppIds": [42]}
    before = len(apple.requests)
    with pytest.raises(PortalError):
        portal.app_ids(TEAM)
    assert len(apple.requests) == before + 1


def test_lost_create_answer_is_looked_up(portal, apple):
    apple.portal_errors = {n: [LOST] for n in ("addAppId", "addDevice", "addApplicationGroup", "submitDevelopmentCSR")}
    assert portal.add_app_id(TEAM, "a.b", "x").id == "APP0" and len(apple.named("addAppId")) == 1
    assert portal.add_device(TEAM, "0000-ABC", "phone") and apple.udids == ["0000-ABC"]
    assert not portal.add_device(TEAM, "0000abc", "phone")
    assert portal.add_group(TEAM, "group.a", "x") == "GROUP0"
    assert portal.submit_csr(TEAM, identity.csr(crypto.rsa_new()), "Icestore", "M").machine_id == "M"
    apple.portal_errors = {"addAppId": [NetError("offline", "never arrived")]}
    assert portal.add_app_id(TEAM, "c.d", "x").id == "APP1" and len(apple.apps) == 2


def test_headers_reused(portal):
    before = portal.provider.made
    portal.app_ids(TEAM)
    portal.app_ids(TEAM)
    assert portal.provider.made == before + 1


def test_memory_limit_falls_back_to_one_capability(portal, apple):
    app = portal.add_app_id(TEAM, "a.b", "x")
    apple.patch_status = [403, 200]
    portal.add_memory_limit(TEAM, app)
    assert [c for _, _, c in apple.named("PATCH")] == [["INCREASED_MEMORY_LIMIT", "EXTENDED_VIRTUAL_ADDRESSING"],
                                                       ["INCREASED_MEMORY_LIMIT"]]
    apple.patch_status = [403, 403]
    with pytest.raises(PortalError):
        portal.add_memory_limit(TEAM, app)


@pytest.mark.parametrize(("increased", "extended", "expected"), [
    (True, False, ["INCREASED_MEMORY_LIMIT"]),
    (False, True, ["EXTENDED_VIRTUAL_ADDRESSING"]),
    (True, True, ["INCREASED_MEMORY_LIMIT", "EXTENDED_VIRTUAL_ADDRESSING"]),
])
def test_selected_memory_capabilities_are_requested(portal, apple, increased, extended, expected):
    app = portal.add_app_id(TEAM, "a.b", "x")
    portal.add_memory_capabilities(TEAM, app, increased=increased, extended=extended)
    assert [caps for _, _, caps in apple.named("PATCH")] == [expected]


def test_name_is_reduced():
    assert clean("Caf\u00e9: the \U0001f600 App!") == "Caf the App" and clean("\u5bc6") == "Icestore App"


# certificate

def refuse(question):
    raise AssertionError("asked: " + question.title)


def test_reuses_matching_certificate(portal, store, apple):
    team = portal.teams()[0]
    a, b = identity.ensure(portal, team, store, refuse), identity.ensure(portal, team, store, refuse)
    assert a.serial == b.serial and len(apple.certs) == 1 and len(a.chain) == 2
    assert der.cert_info(a.cert_der).spki == a.key.spki() and a.machine_id


def other_cert(apple):
    key = rsa.generate_private_key(65537, 2048)
    csr = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([])).sign(key, hashes.SHA256())
    return key, apple.issue(csr)


def test_limit_asks_and_cancel_revokes_nothing(portal, store, apple):
    other_cert(apple)
    asked = []

    def ask(q):
        asked.append(q)
        assert q.buttons[0].id == "cancel" and "Other tool" in q.fields[0].options[0][1]
        return {"button": "cancel", "serial": q.fields[0].value}
    with pytest.raises(Cancelled):
        identity.ensure(portal, portal.teams()[0], store, ask)
    assert len(asked) == 1 and len(apple.certs) == 1 and apple.named("revokeDevelopmentCert") == []


def test_replace_revokes_only_the_chosen_one(portal, store, apple):
    apple.max_certs = 2
    _, first = other_cert(apple)
    _, second = other_cert(apple)
    made = identity.ensure(portal, portal.teams()[0], store, lambda q: {"button": "replace", "serial": second})
    assert set(apple.certs) == {first, made.serial}


def test_p12_round_trip_and_import(portal, store, apple, tmp_path):
    team = portal.teams()[0]
    mine = identity.ensure(portal, team, store, refuse)
    data = identity.export_p12(mine, "p\u00e4ss")
    key, cert = p12.read(data, "p\u00e4ss")
    assert key.der() == mine.key.der() and cert == mine.cert_der
    with pytest.raises(p12.P12Error, match="password"):
        p12.read(data, "wrong")
    with pytest.raises(p12.P12Error):
        p12.read(b"nonsense", "x")
    other = Store(tmp_path / "other")
    assert identity.import_p12(data, "p\u00e4ss", portal, team, other).serial == mine.serial
    assert identity.ensure(portal, team, other, refuse).serial == mine.serial
    apple.certs.clear()
    with pytest.raises(UserError, match="revoked"):
        identity.import_p12(data, "p\u00e4ss", portal, team, other)
    for password in ("", "x" * 40):
        assert p12.read(p12.write(mine.key, mine.cert_der, password, "n"), password)[1] == mine.cert_der


@pytest.mark.skipif(not shutil.which("openssl"), reason="no openssl")
def test_csr_verifies_with_openssl(tmp_path):
    (tmp_path / "csr").write_text(identity.csr(crypto.rsa_new()))
    done = subprocess.run(["openssl", "req", "-verify", "-noout", "-in", str(tmp_path / "csr")], capture_output=True)
    assert done.returncode == 0 and b"OK" in done.stdout + done.stderr


def test_csr_is_valid():
    csr = x509.load_pem_x509_csr(identity.csr(crypto.rsa_new()).encode())
    assert csr.is_signature_valid


# App IDs

APP = BundleNeed("com.a.app", "App", ["group.com.a"])
WIDGET = BundleNeed("com.a.app.widget", "Widget", ["group.com.a", "group.b"])
STRANGE = BundleNeed("org.other.share", "Share")


def test_targets():
    assert appids.targets([APP, WIDGET, STRANGE], TEAM) == {
        "com.a.app": "com.a.app." + TEAM, "com.a.app.widget": "com.a.app.%s.widget" % TEAM,
        "org.other.share": "com.a.app.%s.share" % TEAM}
    assert appids.target_id(appids.target_id("a.b", TEAM), TEAM) == "a.b." + TEAM
    assert appids.targets([APP, WIDGET], TEAM, "x.y")["com.a.app.widget"] == "x.y.widget"


def test_every_bundle_gets_its_app_id_and_groups(portal, apple):
    team = portal.teams()[0]
    got = appids.ensure(portal, team, [APP, WIDGET], False)
    assert got["com.a.app"].app_id.id != got["com.a.app.widget"].app_id.id and len(apple.apps) == 2
    assert got["com.a.app.widget"].groups == ["group.com.a." + TEAM, "group.b." + TEAM] and len(apple.groups) == 2
    assert b"group.b." in got["com.a.app.widget"].profile and b"group.b." not in got["com.a.app"].profile
    appids.ensure(portal, team, [APP, WIDGET], False)
    assert len(apple.apps) == 2 and len(apple.groups) == 2


def test_single_mode_uses_one_app_id(portal, apple):
    got = appids.ensure(portal, portal.teams()[0], [APP, WIDGET], True)
    assert len(apple.apps) == 1 and got["com.a.app"].profile == got["com.a.app.widget"].profile
    assert got["com.a.app.widget"].identifier == "com.a.app.%s.widget" % TEAM and len(got["com.a.app"].groups) == 2
    assert not apple.named("PATCH")


def test_memory_requests_use_one_app_id_per_bundle_even_in_single_mode(portal, apple):
    team = portal.teams()[0]
    widget = BundleNeed("com.a.app.widget", "Widget", increased_memory=True)
    got = appids.ensure(portal, team, [APP, widget], True)
    assert got["com.a.app"].app_id.id != got[widget.original].app_id.id
    assert len(apple.apps) == 2
    assert "INCREASED_MEMORY_LIMIT" not in apple.app_capabilities[got["com.a.app"].app_id.id]
    assert "INCREASED_MEMORY_LIMIT" in apple.app_capabilities[got[widget.original].app_id.id]


@pytest.mark.parametrize(("increased", "extended"), [(True, False), (False, True), (True, True)])
def test_requested_capabilities_are_in_profile(portal, apple, increased, extended):
    team = portal.teams()[0]
    need = BundleNeed("com.a.app", "App", increased_memory=increased,
                      extended_virtual_addressing=extended)
    got = appids.ensure(portal, team, [need], False)["com.a.app"]
    entitlements = read_profile(got.profile).entitlements
    assert ("com.apple.developer.kernel.increased-memory-limit" in entitlements) is increased
    assert ("com.apple.developer.kernel.extended-virtual-addressing" in entitlements) is extended


def test_no_app_ids_left_shows_date(portal, apple):
    team = portal.teams()[0]
    for i in range(9):
        portal.add_app_id(TEAM, "x.%d" % i, "x")
    with pytest.raises(UserError, match="becomes free on"):
        appids.ensure(portal, team, [APP, WIDGET], False)
    assert len(apple.apps) == 9  # none was used up in vain
    appids.ensure(portal, team, [APP, WIDGET], True)


def test_refused_groups_do_not_stop_the_app(portal, apple):
    apple.portal_errors = {"addApplicationGroup": [35]}
    assert appids.ensure(portal, portal.teams()[0], [APP], False)["com.a.app"].groups == []


def test_account_state_has_no_secret(accounts, store):
    assert "me@example.com" not in json.dumps([a.shown for a in accounts.list()])
