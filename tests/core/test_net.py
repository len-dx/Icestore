import datetime
import hashlib
import http.server
import ipaddress
import ssl
import threading

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from icestore.core import net
from icestore.core.net import Client, NetError

DATA = bytes(i * 7 & 255 for i in range(600_000))


@pytest.fixture(scope="module")
def certificate(tmp_path_factory):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "test")])
    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
            .add_extension(x509.BasicConstraints(True, None), True)
            .sign(key, hashes.SHA256()))
    path = tmp_path_factory.mktemp("tls") / "pem"
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()) + cert.public_bytes(serialization.Encoding.PEM))
    return path


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        s = self.server
        self.rfile.read(int(self.headers.get("Content-Length") or 0))  # what stays unread resets the connection
        s.seen.append((self.command, self.path, dict(self.headers)))
        if self.path in s.moves:
            status, place = s.moves[self.path]
            self.send_response(status)
            self.send_header("Location", place)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        start, wanted = 0, self.headers.get("Range")
        if wanted and self.headers.get("If-Range") in (None, s.tag):
            first, _, last = wanted[6:].partition("-")
            start, stop = int(first), int(last or len(s.data) - 1) + 1
            self.send_response(206)
            self.send_header("Content-Range", "bytes %d-%d/%d" % (start, stop - 1, len(s.data)))
        else:
            stop = len(s.data)
            self.send_response(200)
        self.send_header("Content-Length", str(stop - start))
        if s.tag:
            self.send_header("ETag", s.tag)
        self.end_headers()
        self.wfile.write(s.data[start:stop][:s.cut])

    do_POST = do_GET


@pytest.fixture
def serve(certificate):
    running = []

    def start(secure=True):
        s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        s.handle_error = lambda *a: None
        s.data, s.tag, s.cut, s.moves, s.seen = DATA, '"one"', None, {}, []
        if secure:
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            c.load_cert_chain(certificate)
            s.socket = c.wrap_socket(s.socket, server_side=True)
        s.url = "%s://127.0.0.1:%d" % ("https" if secure else "http", s.server_port)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        running.append(s)
        return s
    yield start
    for s in running:
        s.shutdown()
        s.server_close()


@pytest.fixture
def server(serve):
    return serve()


@pytest.fixture
def client(certificate):
    return Client("Icestore/test", ssl.create_default_context(cafile=certificate))


def kind(call):
    with pytest.raises(NetError) as e:
        call()
    return e.value.kind


def get(client, url, dest, stop=lambda: False, **more):
    seen = []
    client.download(url, dest, lambda done, total: seen.append((done, total)), stop, **more)
    return seen


def test_request(client, server):
    r = client.request("POST", server.url + "/a b\u00e9?q=1 2", {"X-A": "1"}, b"body")
    assert r.status == 200 and r.body == DATA and r.headers["etag"] == '"one"'
    method, path, headers = server.seen[0]
    assert (method, path, headers["x-a"]) == ("POST", "/a%20b%C3%A9?q=1%202", "1")
    assert headers["user-agent"] == "Icestore/test"
    assert client.range(server.url, 5, 9) == DATA[5:10]


def test_resumes_partial_download(client, server, tmp_path):
    dest = tmp_path / "f"
    server.cut = 200_000
    assert kind(lambda: get(client, server.url, dest)) == "offline"
    assert not dest.exists()
    server.cut = None
    seen = get(client, server.url, dest, sha256=hashlib.sha256(DATA).hexdigest(), size=len(DATA))
    assert seen[0] == (200_000, len(DATA)) and seen[-1] == (len(DATA), len(DATA))
    assert dest.read_bytes() == DATA and list(tmp_path.iterdir()) == [dest]


@pytest.mark.parametrize("before, after", [('"one"', '"two"'), (None, None), ('W/"one"', 'W/"one"')])
def test_changed_file_restarts(client, server, tmp_path, before, after):
    server.cut, server.tag = 200_000, before
    assert kind(lambda: get(client, server.url, tmp_path / "f")) == "offline"
    server.cut, server.tag, server.data = None, after, DATA[::-1]
    assert get(client, server.url, tmp_path / "f")[0][0] == 0
    assert (tmp_path / "f").read_bytes() == DATA[::-1]


def test_wrong_sha256_deletes_part(client, server, tmp_path):
    assert kind(lambda: get(client, server.url, tmp_path / "f", sha256="0" * 64)) == "mismatch"
    assert list(tmp_path.iterdir()) == []


def test_wrong_size_is_refused(client, server, tmp_path):
    assert kind(lambda: get(client, server.url, tmp_path / "f", size=5)) == "mismatch"
    assert not (tmp_path / "f").exists()


def test_redirect_to_http_refused(client, server, serve):
    plain = serve(secure=False)
    server.moves["/a"] = (302, plain.url + "/b")
    assert kind(lambda: client.request("GET", server.url + "/a")) == "refused"
    assert plain.seen == []


def test_http_only_on_this_device(client, serve):
    assert client.request("GET", serve(secure=False).url).status == 200
    for url in ("http://example.com/", "ftp://127.0.0.1/", "https://", "", "https://u:p@127.0.0.1/", "https://a..b/",
                "https://127.0.0.1:99999/", "file:///etc/passwd"):
        assert kind(lambda: client.request("GET", url)) == "refused"


def test_auth_header_not_sent_to_other_host(client, server, serve):
    other = serve()
    server.moves.update({"/a": (302, "/b"), "/b": (302, other.url + "/c")})
    client.request("GET", server.url + "/a", {"Authorization": "secret", "X-Apple-I-MD": "x", "Cookie": "c"})
    assert "authorization" in server.seen[1][2]
    assert not {"authorization", "x-apple-i-md", "cookie"} & set(other.seen[0][2])


def test_post_data_is_not_sent_to_other_host(client, server, serve):
    other = serve()
    server.moves["/a"] = (307, other.url + "/c")
    assert kind(lambda: client.request("POST", server.url + "/a", None, b"password")) == "refused"
    assert other.seen == []


def test_redirect_loop_ends(client, server):
    server.moves["/a"] = (302, "/a")
    assert kind(lambda: client.request("GET", server.url + "/a")) == "refused"
    assert len(server.seen) == 6
    assert client.request("GET", server.url + "/a", redirects=0).status == 302


def test_untrusted_certificate_is_tls_error(server):
    assert kind(lambda: Client("x").request("GET", server.url)) == "tls"


def test_body_over_limit_refused(client, server):
    assert kind(lambda: client.request("GET", server.url, limit=1000)) == "refused"


def test_cancel_keeps_part_file(client, server, tmp_path):
    calls = iter([False, True])
    assert kind(lambda: get(client, server.url, tmp_path / "f", lambda: next(calls))) == "cancelled"
    assert 0 < (tmp_path / "f.part").stat().st_size < len(DATA)
    assert get(client, server.url, tmp_path / "f")[0][0] > 0
    assert (tmp_path / "f").read_bytes() == DATA


def test_complete_part_that_was_not_renamed(client, server, tmp_path):
    get(client, server.url, tmp_path / "f")
    (tmp_path / "f").rename(tmp_path / "f.part")
    (tmp_path / "f.part.json").write_text('{"url": "%s", "tag": "\\"one\\""}' % server.url)
    try:
        get(client, server.url, tmp_path / "f")
    except NetError:
        get(client, server.url, tmp_path / "f")  # a server may refuse the empty rest
    assert (tmp_path / "f").read_bytes() == DATA


def test_no_server(client):
    assert kind(lambda: client.request("GET", "https://127.0.0.1:1/")) in ("offline", "timeout")


def test_tls_checks_certificates_and_trusts_apple():
    context = net.tls_context()
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
    names = {dict(x[0] for x in c["subject"]).get("commonName") for c in context.get_ca_certs()}
    assert {"Apple Root CA", "Apple Root CA - G3"} <= names
