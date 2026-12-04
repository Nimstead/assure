"""The agent reports the TLS key-exchange group of its link to the server; the server stores it (spec S4, plan T9)."""

import datetime
import ipaddress
import ssl
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from test_agent_remediate import agent
from test_api import INV, enrol, user


class Sock:
    def __init__(self, group):
        self.group = lambda: group


def test_the_group_comes_from_the_socket_where_python_can_say():
    assert agent.link_group(Sock("X25519MLKEM768")) == {"tls_group": "X25519MLKEM768", "tls_group_problem": None}
    assert agent.link_group(Sock("x25519")) == {"tls_group": "x25519", "tls_group_problem": None}
    assert agent.link_group(Sock(None))["tls_group"] is None
    assert agent.link_group(Sock("bad name; drop table"))["tls_group"] is None  # never more than a plain name


def test_without_group_an_old_openssl_is_certainly_classical_and_a_new_one_cant_tell():
    old = agent.link_group(object(), openssl=(3, 0, 13))
    assert old["tls_group"] == "classical" and "has no ML-KEM" in old["tls_group_problem"]
    new = agent.link_group(object(), openssl=(3, 5, 9))
    assert new["tls_group"] is None and new["tls_group_problem"].endswith("can't report it")


@pytest.fixture
def tls_server(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
            .sign(key, hashes.SHA256()))
    (tmp_path / "c.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "k.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                       serialization.NoEncryption()))

    class Health(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"ok": true}')

        def log_message(self, *a):
            pass

    httpd = HTTPServer(("127.0.0.1", 0), Health)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(tmp_path / "c.pem", tmp_path / "k.pem")
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"https://127.0.0.1:{httpd.server_port}", tmp_path / "c.pem"
    httpd.shutdown()


def test_a_real_https_report_carries_its_links_group(tls_server, monkeypatch):
    url, cert = tls_server
    trusting = agent._GroupHTTPS(context=ssl.create_default_context(cafile=str(cert)))  # the agent's handler, this test's CA
    monkeypatch.setattr(agent, "_opener", urllib.request.build_opener(agent._NoRedirect, trusting))
    agent.TLS_LINK.clear()
    inv = agent.with_link({"packages": []}, url, False)  # no request yet this run: a health check measures the link
    expected = agent.link_group(object()) if not hasattr(ssl.SSLSocket, "group") else None
    if expected:  # this Python can't name it: the reason, as the agent sends it
        assert (inv["tls_group"], inv["tls_group_problem"]) == (expected["tls_group"], expected["tls_group_problem"])
    else:  # a 3.15+ Python names what it negotiated with this server
        assert inv["tls_group"] and inv["tls_group_problem"] is None
    assert agent.with_link({}, "http://127.0.0.1:1", True) == {"tls_group": None, "tls_group_problem": "plain HTTP: no TLS"}


def test_the_server_stores_the_group_and_refuses_anything_but_a_plain_name(env):
    c = user(env)
    a = enrol(c)
    h = {"Authorization": f"Bearer {a['agent_key']}"}
    r = c.post("/api/agent/inventory", json={**INV, "tls_group": "X25519MLKEM768", "tls_group_problem": None}, headers=h)
    assert r.status_code == 200, r.text
    host = c.get("/api/assets").json()[0]
    assert (host["tls_group"], host["tls_group_problem"]) == ("X25519MLKEM768", None)
    for bad in ({"tls_group": "x" * 65}, {"tls_group": "x25519; rm"}, {"tls_group_problem": "y" * 201}):
        assert c.post("/api/agent/inventory", json={**INV, **bad}, headers=h).status_code == 422, bad
