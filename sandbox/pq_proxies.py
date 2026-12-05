"""Caddy and nginx in front of a real Assure server: is the link quantum-safe as docs/how-to/configure-https.md says?

A real server (uvicorn, a fresh SQLite database) listens on 127.0.0.1 over plain HTTP. In front of it:

- Caddy, with the guide's two-line site (a local certificate instead of one from Let's Encrypt);
- nginx with the guide's `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;`;
- nginx with no `ssl_ecdh_curve` at all (its default);
- nginx offering classical X25519 only, the proxy the guide warns about.

Each is checked three ways: the guide's `openssl s_client -groups X25519MLKEM768` (OpenSSL 3.5+), the agent's own
link report from its pinned Windows runtime (Python 3.15, the machine page's state), and /api/health answered by the
server through the proxy.

Run from api/:  uv run python ../sandbox/pq_proxies.py PY315_EMBED_DIR CADDY_EXE NGINX_DIR
Writes sandbox/last_run_pq_proxies.json.
"""

import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

from pq_links import CLIENT, TMP, cert, run_client, state

ROOT = Path(__file__).resolve().parents[1]
OUT = Path(__file__).with_name("last_run_pq_proxies.json")
AGENT = ROOT / "agent" / "nimstead_agent.py"
APP = 8790
CADDY = 8791
NGINX = {"nginx, the guide's ssl_ecdh_curve": (8792, "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;"),
         "nginx, no ssl_ecdh_curve (default)": (8793, ""),
         "nginx, X25519 only (classical)": (8794, "ssl_ecdh_curve X25519;")}


def listening(port: int, timeout: float = 60) -> None:
    end = time.time() + timeout
    while time.time() < end:
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.3)
    raise RuntimeError(f"nothing listening on {port}")


def s_client(port: int) -> str | None:
    """The guide's check: the group negotiated when only X25519MLKEM768 is offered, or None if the handshake fails."""
    out = subprocess.run([shutil.which("openssl"), "s_client", "-connect", f"127.0.0.1:{port}", "-groups", "X25519MLKEM768"],
                         stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
    m = re.search(r"Negotiated TLS1\.3 group: (\S+)", out.stdout)
    return m.group(1) if m and m.group(1) != "<NULL>" else None  # a failed handshake prints <NULL>


def health(port: int, ca: Path) -> int:
    ctx = ssl.create_default_context(cafile=str(ca))
    with urllib.request.urlopen(f"https://127.0.0.1:{port}/api/health", context=ctx, timeout=30) as r:
        return r.status


def nginx_conf(crt: Path, key: Path) -> str:
    servers = "".join(f"""
    server {{
        listen 127.0.0.1:{port} ssl;
        ssl_certificate {crt.as_posix()};
        ssl_certificate_key {key.as_posix()};
        {curve}
        location / {{ proxy_pass http://127.0.0.1:{APP}; proxy_set_header Host $host;
                     proxy_set_header X-Forwarded-For $remote_addr; proxy_set_header X-Forwarded-Proto https; }}
    }}""" for port, curve in NGINX.values())
    return f"worker_processes 1;\nevents {{ worker_connections 64; }}\nhttp {{{servers}\n}}\n"


def main() -> int:
    py315 = Path(sys.argv[1]) / "python.exe"
    caddy, nginx_dir = Path(sys.argv[2]), Path(sys.argv[3])
    (TMP / "client.py").write_text(CLIENT)
    crt, key = cert()
    data = TMP / "data"
    data.mkdir()
    env = {**os.environ, "NIMSTEAD_DB": f"sqlite:///{(data / 'nimstead.db').as_posix()}", "NIMSTEAD_AI": "0",
           "NIMSTEAD_SIGNING_KEY_FILE": str(data / "signing.pem"), "NIMSTEAD_SLH_KEY_FILE": str(data / "signing-slh.key"),
           "NIMSTEAD_CHECKPOINT_DIR": str(data / "checkpoints"), "FORWARDED_ALLOW_IPS": "127.0.0.1"}
    procs = []
    ngx = TMP / "nginx"
    for d in ("conf", "logs", "temp"):
        (ngx / d).mkdir(parents=True)
    (ngx / "conf" / "nginx.conf").write_text(nginx_conf(crt, key))
    (TMP / "Caddyfile").write_text("{\n\tadmin off\n\tauto_https disable_redirects\n}\n"
                                   f"https://127.0.0.1:{CADDY} {{\n\ttls {crt.as_posix()} {key.as_posix()}\n"
                                   f"\treverse_proxy 127.0.0.1:{APP}\n}}\n")
    result = {"versions": {}, "cases": []}
    try:
        procs.append(subprocess.Popen([sys.executable, "-m", "uvicorn", "--factory", "nimstead.app:create_app",
                                       "--host", "127.0.0.1", "--port", str(APP)], env=env, cwd=data,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        listening(APP)
        procs.append(subprocess.Popen([str(caddy), "run", "--config", str(TMP / "Caddyfile"), "--adapter", "caddyfile"],
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        procs.append(subprocess.Popen([str(nginx_dir / "nginx.exe"), "-p", ngx.as_posix() + "/", "-c", "conf/nginx.conf"],
                                      cwd=nginx_dir))
        result["versions"] = {
            "caddy": subprocess.run([str(caddy), "version"], capture_output=True, text=True).stdout.split()[0],
            "nginx": subprocess.run([str(nginx_dir / "nginx.exe"), "-V"], capture_output=True, text=True, cwd=nginx_dir)
                     .stderr.splitlines()[:3],
            "openssl_cli": subprocess.run([shutil.which("openssl"), "version"], capture_output=True, text=True).stdout.strip()}
        for name, port in [("Caddy, the guide's site block", CADDY), *((n, p) for n, (p, _) in NGINX.items())]:
            listening(port)
            r = run_client([str(py315), "-I"], f"https://127.0.0.1:{port}", str(crt), str(AGENT))
            result["cases"].append({"proxy": name, "s_client_group": s_client(port), "agent": r["python"],
                                    "tls_group": r["tls_group"], "shown": state(r), "health": health(port, crt)})
    finally:
        subprocess.run([str(nginx_dir / "nginx.exe"), "-p", ngx.as_posix() + "/", "-c", "conf/nginx.conf", "-s", "stop"],
                       cwd=nginx_dir, capture_output=True)
        if len(procs) == 3:
            procs.pop().wait(timeout=30)  # the master stops its workers; killing it would orphan them
        for p in procs:
            p.terminate()
    by = {c["proxy"]: c for c in result["cases"]}
    safe = [by["Caddy, the guide's site block"], by["nginx, the guide's ssl_ecdh_curve"]]
    classical = by["nginx, X25519 only (classical)"]
    result["ok"] = (all(c["s_client_group"] == "X25519MLKEM768" and c["shown"] == "quantum-safe" for c in safe)
                    and classical["s_client_group"] is None and classical["shown"] == "not quantum-safe"
                    and all(c["health"] == 200 for c in result["cases"]))
    result["when"] = time.strftime("%Y-%m-%d %H:%M:%S")
    OUT.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    print(json.dumps(result["versions"]))
    for c in result["cases"]:
        print(f"{c['proxy']:38s} s_client {c['s_client_group']!s:15s} agent {c['tls_group']!s:15s} -> {c['shown']:17s} health {c['health']}")
    print("ok" if result["ok"] else "UNEXPECTED", f"written {OUT}")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
