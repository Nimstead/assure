"""Does the agent tell a quantum-safe link from one that isn't (spec-post-quantum success criterion 5, T11)?

TLS servers offer one key-exchange group each: the hybrid X25519MLKEM768, or classical X25519 alone. They run on the
agent's pinned Windows runtime (Python 3.15.2 with OpenSSL 3.5.9, checked against agent/windows-runtime.json), so
they negotiate exactly what they are told. The agent's real HTTPS handler then reports each link as it does before
an inventory (with_link), from:

- that 3.15 runtime, which can name the group: X25519MLKEM768 is quantum-safe, x25519 is not;
- this machine's Python 3.14 (OpenSSL 3.5, no SSLSocket.group()): can't tell, with the reason;
- WSL Ubuntu 24.04's Python 3.12 with OpenSSL 3.0.13, which has no ML-KEM: certainly classical.

Caddy and nginx in front of a real server are not part of this run (neither is installed here); docs/how-to/
configure-https.md gives their settings and the openssl check.

Run from api/:  uv run python ../sandbox/pq_links.py PY315_EMBED_DIR    Writes sandbox/last_run_pq_links.json.
"""

import datetime
import ipaddress
import json
import shlex
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parents[1]
OUT = Path(__file__).with_name("last_run_pq_links.json")
TMP = Path(tempfile.mkdtemp(prefix="nimstead-pq-links-"))
AGENT = ROOT / "agent" / "nimstead_agent.py"

SERVER = r'''
import ssl, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
port, group, cert, key = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"{}")
    def log_message(self, *a): pass
httpd = HTTPServer(("127.0.0.1", port), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
if group != "default":
    ctx.set_groups(group)  # offer this group only
httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
print("ready", flush=True)
httpd.serve_forever()
'''

CLIENT = r'''
import importlib.util, json, ssl, sys, urllib.request
agent_path, url, cafile = sys.argv[1:4]
spec = importlib.util.spec_from_file_location("nimstead_agent", agent_path)
agent = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agent)
# the agent's own handler, trusting this run's test CA instead of the system store
agent._opener = urllib.request.build_opener(agent._NoRedirect, agent._GroupHTTPS(context=ssl.create_default_context(cafile=cafile)))
print(json.dumps({"python": sys.version.split()[0], "openssl": ssl.OPENSSL_VERSION, **agent.with_link({}, url, False)}))
'''


def state(r: dict) -> str:
    """The machine page's three states (web/src/lib.ts linkState)."""
    g = r.get("tls_group")
    return "quantum-safe" if g and "mlkem" in g.lower() else "not quantum-safe" if g else "can't tell"


def cert() -> tuple[Path, Path]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.UTC)
    c = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1)
         .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
         .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
         .sign(key, hashes.SHA256()))
    (TMP / "c.pem").write_bytes(c.public_bytes(serialization.Encoding.PEM))
    (TMP / "k.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                  serialization.NoEncryption()))
    return TMP / "c.pem", TMP / "k.pem"


def run_client(py: list[str], url: str, ca: str, agent: str) -> dict:
    out = subprocess.run([*py, str(TMP / "client.py"), agent, url, ca], capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout.strip().splitlines()[-1])


def wsl(p: Path) -> str:
    return shlex.quote("/mnt/" + p.drive[0].lower() + p.as_posix()[2:])


def main() -> int:
    (TMP / "server.py").write_text(SERVER)
    (TMP / "client.py").write_text(CLIENT)
    crt, key = cert()
    py315 = Path(sys.argv[1]) / "python.exe"  # the embeddable zip from agent/windows-runtime.json, unpacked
    result, servers = {"cases": []}, []
    try:
        ports = {"X25519MLKEM768": 8781, "X25519": 8782}
        for group, port in ports.items():
            p = subprocess.Popen([str(py315), "-I", str(TMP / "server.py"), str(port), group, str(crt), str(key)],
                                 stdout=subprocess.PIPE, text=True)
            servers.append(p)
            assert p.stdout.readline().strip() == "ready", group
        for who, py in (("Python 3.15 agent (Windows runtime)", [str(py315), "-I"]), ("Python 3.14 agent", [sys.executable, "-I"])):
            for group, port in ports.items():
                r = run_client(py, f"https://127.0.0.1:{port}", str(crt), str(AGENT))
                result["cases"].append({"agent": who, "server_offers": group, **r, "shown": state(r)})
        # WSL: its own server (Python 3.12 cannot restrict groups) and the agent on OpenSSL 3.0, which has no ML-KEM
        cmd = (f"python3 {wsl(TMP / 'server.py')} 8783 default {wsl(crt)} {wsl(key)} & sleep 2; "
               f"python3 {wsl(TMP / 'client.py')} {wsl(AGENT)} https://127.0.0.1:8783 {wsl(crt)}; kill $!")
        out = subprocess.run(["wsl", "-d", "Ubuntu", "--", "sh", "-c", cmd], capture_output=True, text=True, timeout=120)
        lines = [ln for ln in out.stdout.splitlines() if ln.startswith("{")]
        assert lines, out.stdout + out.stderr
        r = json.loads(lines[-1])
        result["cases"].append({"agent": "WSL Ubuntu 24.04 agent", "server_offers": "its defaults", **r, "shown": state(r)})
    finally:
        for p in servers:
            p.terminate()
    want = [("quantum-safe", "X25519MLKEM768"), ("not quantum-safe", "x25519"), ("can't tell", None), ("can't tell", None),
            ("not quantum-safe", "classical")]
    got = [(c["shown"], c["tls_group"]) for c in result["cases"]]
    result["ok"] = [w[0] for w in want] == [g[0] for g in got] and got[0][1] == "X25519MLKEM768" and got[4][1] == "classical"
    result["when"] = time.strftime("%Y-%m-%d %H:%M:%S")
    OUT.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    for c in result["cases"]:
        print(f"{c['agent']:38s} server offers {c['server_offers']:15s} -> {c['shown']:17s} {c['tls_group']} {c['tls_group_problem'] or ''}")
    print("ok" if result["ok"] else "UNEXPECTED", f"written {OUT}")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
