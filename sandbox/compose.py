"""Docker Compose proof in a disposable WSL Debian distro: build the image from this working tree, `docker-compose up`,
sign up, enrol a real agent, pull a real feed, restart, and check everything survived. Then docs/how-to/configure-https.md with
a real Caddy in front: sign in with only NIMSTEAD_PUBLIC_URL set, then with the proxy's address too, then a new
server's first account through it, which a rebound name can't create. The distro is destroyed after.

    cd api && uv run python ../sandbox/compose.py
"""
import json
import secrets
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

PREFIX = "nimstead-sbx-"
NAME = PREFIX + "compose-" + secrets.token_hex(3)
TMP = Path(tempfile.mkdtemp(prefix="nimstead-sbx-compose-"))
ROOT = Path(__file__).resolve().parents[1]
OUT = Path(__file__).with_name("last_run_compose.json")


def wsl(script: str, timeout=1800):
    assert NAME.startswith(PREFIX)
    p = subprocess.run(["wsl", "-d", NAME, "-u", "root", "--", "sh", "-s"], input=script.encode(), capture_output=True, timeout=timeout)
    if p.returncode != 0:
        raise RuntimeError(f"{script}\n{p.stdout.decode(errors='replace')}\n{p.stderr.decode(errors='replace')}")
    return p.stdout.decode(errors="replace")


def api(method, path, body=None, jar="/root/jar"):
    data = f"-H 'content-type: application/json' -d '{json.dumps(body)}'" if body is not None else ""
    out = wsl(f"curl -sS -f -b {jar} -c {jar} -X {method} {data} http://localhost:8000{path}")
    return json.loads(out) if out.strip() else None


SECRETS: dict[str, list] = {}  # email -> [TOTP secret, last 30 s step used]


def fresh_code(email):
    """A code for a step not used yet (each works once), waiting for the next step if need be, as a person would."""
    from nimstead import mfa
    secret, used = SECRETS[email]
    while int(time.time() // 30) <= used:
        time.sleep(1)
    SECRETS[email][1] = step = int(time.time() // 30)
    return mfa.code(secret, step)


def sign_in(email, password, jar):
    """Password sign-in as the admin, enrolling TOTP as a person would (admins must have it since 0.4.0)."""
    body = {"email": email, "password": password}
    r = api("POST", "/api/auth/login", body, jar=jar)
    if r.get("mfa") == "setup":
        SECRETS[email] = [r["secret"], 0]
        r = api("POST", "/api/auth/login", {**body, "setup": r["setup"], "code": fresh_code(email)}, jar=jar)
    elif r.get("mfa") == "required":
        r = api("POST", "/api/auth/login", {**body, "code": fresh_code(email)}, jar=jar)
    assert r.get("email") == email, r
    return r


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8")  # agent output has arrows; the Windows console codepage can't print them
    keepalive, steps = None, []
    step = lambda name, **kw: (steps.append({"step": name, **kw}), print(name, kw or "", flush=True))  # noqa: E731
    try:
        files = subprocess.run(["git", "ls-files", "-co", "--exclude-standard"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.split()
        with tarfile.open(TMP / "src.tar", "w") as t:
            for f in files:
                if (ROOT / f).is_file():
                    t.add(ROOT / f, f)
        r = subprocess.run(["wsl", "--install", "Debian", "--name", NAME, "--location", str(TMP / "d"), "--no-launch"], capture_output=True, timeout=1800)
        if r.returncode != 0:
            raise RuntimeError((r.stdout + r.stderr).decode("utf-16-le", errors="replace"))
        keepalive = subprocess.Popen(["wsl", "-d", NAME, "-u", "root", "--", "sleep", "infinity"])  # WSL stops idle distros
        wsl("apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq docker.io docker-compose curl python3 >/dev/null")
        wsl("(nohup dockerd >/var/log/dockerd.log 2>&1 &); for i in $(seq 60); do docker info >/dev/null 2>&1 && exit 0; sleep 1; done; exit 1")
        tar = "/mnt/" + str(TMP / "src.tar").replace(":", "").replace("\\", "/")
        tar = tar[:6].lower() + tar[6:]
        wsl(f"mkdir /src && tar -xf '{tar}' -C /src")
        step("versions", docker=wsl("docker --version").strip(), compose=wsl("docker-compose version --short").strip(), files=len(files))

        t0 = time.time()
        # exactly the README's steps: copy the example, set the password, `up -d` (no --build: pull_policy builds it)
        wsl("cd /src && cp .env.example .env && sed -i \"s/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \\n')/\" .env "
            "&& docker-compose up -d 2>&1 | tail -5", timeout=3600)
        wsl("for i in $(seq 120); do curl -sf -o /dev/null http://localhost:8000/ && exit 0; sleep 2; done; cd /src && docker-compose logs app; exit 1")
        step("compose up: built and serving", seconds=round(time.time() - t0), ps=wsl("cd /src && docker-compose ps --format '{{.Service}} {{.State}}'").split("\n"))
        step("migrations", current=wsl("cd /src && docker-compose exec -T app alembic current 2>/dev/null").strip())

        email, password = "admin@example.com", "Compose-" + secrets.token_urlsafe(9)
        api("POST", "/api/auth/signup", {"email": email, "password": password, "org_name": "Compose proof"})
        sign_in(email, password, "/root/jar")  # sign-up gives no session: the admin signs in and sets up TOTP
        tok = api("POST", "/api/enroll-tokens", {"sandbox": True})["token"]
        out = wsl(f"export NIMSTEAD_TOKEN={tok}; curl -fsSL http://localhost:8000/install.sh | sh 2>&1")  # the command the app shows (as root: no sudo)
        hosts = [a for a in api("GET", "/api/assets") if a["kind"] == "host"]
        assert len(hosts) == 1 and hosts[0]["agent_version"] and not hosts[0]["agent_outdated"], hosts
        step("real agent installed from install.sh, enrolled and reported", agent_output=out.strip().splitlines()[-3:], hostname=hosts[0]["hostname"],
             agent_version=hosts[0]["agent_version"], outdated=hosts[0]["agent_outdated"])

        kev = wsl("cd /src && docker-compose exec -T feeds python -m nimstead.feeds kev", timeout=600).strip()
        step("real feed pulled inside the container (CISA KEV)", result=kev)
        feeds_running = wsl("cd /src && docker-compose ps --format '{{.State}}' feeds").strip()
        assert feeds_running == "running", feeds_running
        step("hourly feeds service running", state=feeds_running)

        fp = api("GET", "/api/evidence/public-key")["fingerprint_sha256"]  # creates the signing key on first use
        before = sorted((a["kind"], a["id"]) for a in api("GET", "/api/assets"))  # the host and the images it runs
        wsl("cd /src && docker-compose restart app >/dev/null 2>&1 && for i in $(seq 60); do curl -sf -o /dev/null http://localhost:8000/ && exit 0; sleep 2; done; exit 1")
        sign_in(email, password, "/root/jar2")
        after = sorted((a["kind"], a["id"]) for a in api("GET", "/api/assets", jar="/root/jar2"))
        kinds = [k for k, _ in after]
        keys = wsl("cd /src && docker-compose exec -T app ls /data").split()
        fp2 = api("GET", "/api/evidence/public-key", jar="/root/jar2")["fingerprint_sha256"]
        assert after == before and kinds.count("host") == 1 and "nimstead-signing.pem" in keys and fp2 == fp, (before, after, keys, fp, fp2)
        step("restart: login, assets and evidence signing key survived", assets={k: kinds.count(k) for k in sorted(set(kinds))}, data=keys,
             fingerprint=fp)
        step("non-root", user=wsl("cd /src && docker-compose exec -T app id -un").strip())
        port = wsl("cd /src && docker-compose port app 8000").strip()
        assert port.startswith("127.0.0.1:"), port  # loopback only: nobody else on the network can create the first account
        step("listens on loopback only", port=port)

        # docs/install.md "Back up" and "Restore", exactly as written, onto brand-new volumes
        wsl("cd /src && docker-compose stop feeds >/dev/null 2>&1 && docker-compose exec -T db pg_dump -U nimstead nimstead > ~/nimstead.sql "
            "&& docker-compose cp app:/data ~/nimstead-data && docker-compose start feeds >/dev/null 2>&1")
        wsl("cd /src && docker-compose down -v >/dev/null 2>&1 && docker-compose up -d db >/dev/null 2>&1 "
            "&& for i in $(seq 60); do docker-compose exec -T db pg_isready -h 127.0.0.1 -U nimstead >/dev/null && exit 0; sleep 2; done; exit 1")
        wsl("cd /src && docker-compose exec -T db psql -q -U nimstead -d nimstead < ~/nimstead.sql >/dev/null")
        wsl("cd /src && docker-compose run --rm --no-deps -T --user root "
            "-v \"$HOME/nimstead-data:/restore:ro\" --entrypoint sh app -c 'cp -R /restore/. /data/ && chown -R nimstead /data && chmod -R go-rwx /data'")
        wsl("cd /src && docker-compose up -d >/dev/null 2>&1 && for i in $(seq 120); do curl -sf -o /dev/null http://localhost:8000/api/health && exit 0; sleep 2; done; exit 1")
        sign_in(email, password, "/root/jar3")
        restored = sorted((a["kind"], a["id"]) for a in api("GET", "/api/assets", jar="/root/jar3"))
        fp3 = api("GET", "/api/evidence/public-key", jar="/root/jar3")["fingerprint_sha256"]
        chain = api("GET", "/api/evidence/ledger?limit=1", jar="/root/jar3")["problems"]
        assert restored == before and fp3 == fp and chain == [], (before, restored, fp3, chain)
        step("backup and restore onto fresh volumes, as documented", assets=len(restored), fingerprint_unchanged=True, chain_problems=chain)

        # docs/how-to/configure-https.md: Caddy on the host, first with the public address alone
        site = "https://assure.example.com"
        ip = wsl("hostname -I").split()[0]  # a visitor's address that isn't the proxy's own
        wsl("DEBIAN_FRONTEND=noninteractive apt-get install -y -qq caddy >/dev/null; "
            f"printf 'assure.example.com {{\n\ttls internal\n\treverse_proxy localhost:8000\n}}\n' > /etc/caddy/Caddyfile; echo '{ip} assure.example.com' >> /etc/hosts; "
            "systemctl restart caddy && sleep 3")
        up = f"docker-compose up -d >/dev/null 2>&1 && for i in $(seq 60); do curl -skf -o /dev/null {site}/api/health && exit 0; sleep 2; done; journalctl -u caddy | tail; exit 1"

        def try_sign_in(origin):
            """A wrong password's status, through the proxy as a browser on origin sends it, and the address the app logged for it."""
            code = wsl(f"curl -sk -o /dev/null -w '%{{http_code}}' -H 'Origin: {origin}' -H 'content-type: application/json' "
                       f"""-d '{{"email":"nobody@example.com","password":"wrong"}}' {site}/api/auth/login""").strip()
            log = wsl("sleep 1; cd /src && docker-compose logs --no-log-prefix app | grep auth/login | tail -n1").split()
            return code, log[1].rsplit(":", 1)[0]
        refused, _ = try_sign_in(site)
        assert refused == "403", refused  # NIMSTEAD_PUBLIC_URL is still http://localhost:8000
        wsl(f"cd /src && sed -i 's#^NIMSTEAD_PUBLIC_URL=.*#NIMSTEAD_PUBLIC_URL={site}#' .env && {up}")
        code, proxy = try_sign_in(site)
        other, _ = try_sign_in("https://evil.example")
        assert (code, other) == ("401", "403") and proxy != ip, (code, other, proxy)  # 401: past the origin check, wrong password
        login = json.dumps({"email": email, "password": password, "code": fresh_code(email)})
        me = json.loads(wsl(f"curl -skf -o /dev/null -c /root/jar4 -H 'Origin: {site}' -H 'content-type: application/json' -d '{login}' {site}/api/auth/login "
                            f"&& curl -skf -b /root/jar4 {site}/api/me"))
        assert me["email"] == email, me
        step("HTTPS proxy, NIMSTEAD_PUBLIC_URL alone: signed in, another site's request refused", signed_in=me["email"], wrong_password=code,
             other_origin=other, app_sees=proxy)
        wsl(f"cd /src && sed -i 's#^FORWARDED_ALLOW_IPS=.*#FORWARDED_ALLOW_IPS={proxy}#' .env && {up}")
        code, client = try_sign_in(site)
        assert code == "401" and client == ip, (code, client, ip)
        step("and FORWARDED_ALLOW_IPS set to the address the log showed: the app sees the visitor's own", app_sees=client)

        # a new server behind the same proxy: a page whose name was rebound to it can't create the first account, its owner can
        wsl(f"cd /src && docker-compose down -v >/dev/null 2>&1 && {up}")

        def first_account(base, resolve=""):
            return wsl(f"curl -sk {resolve} -o /dev/null -w '%{{http_code}}' -H 'Origin: {base}' -H 'content-type: application/json' "
                       f"-d '{json.dumps({'email': email, 'password': password, 'org_name': 'Compose proof'})}' {base}/api/auth/signup").strip()
        rebound = first_account("http://evil.example:8000", "--resolve evil.example:8000:127.0.0.1")
        owner = first_account(site)
        assert (rebound, owner) == ("403", "201"), (rebound, owner)
        step("new server behind the proxy: first account refused to a rebound name, created at NIMSTEAD_PUBLIC_URL", rebound=rebound, owner=owner)
        result = {"result": "PASS", "steps": steps}
        rc = 0
    except Exception as e:
        result, rc = {"result": "FAIL", "error": str(e)[-4000:], "steps": steps}, 1
    finally:
        if keepalive:
            keepalive.kill()
        subprocess.run(["wsl", "--unregister", NAME], capture_output=True)
    OUT.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(result["result"], result.get("error", ""))
    return rc


if __name__ == "__main__":
    sys.exit(main())
