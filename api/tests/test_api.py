from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from nimstead.app import create_app

FIX = Path(__file__).parent / "fixtures" / "osv"


def user(url, email="a@example.com"):
    c = TestClient(create_app(url))
    r = c.post("/api/auth/signup", json={"email": email, "password": "correct horse battery", "org_name": "Acme"})
    assert r.status_code == 201, r.text
    return c


def enrol(c):
    token = c.post("/api/enroll-tokens").json()["token"]
    r = c.post("/api/agent/enroll", json={"token": token, "hostname": "web-1", "os_name": "Debian 12", "ecosystem": "Debian:12"})
    assert r.status_code == 201
    return r.json()


INV = {"ecosystem": "Debian:12", "packages": [
    {"ecosystem": "Debian:12", "name": "libssl3", "version": "3.0.11-1~deb12u2", "source": "openssl"},
    {"ecosystem": "Debian:12", "name": "openssl", "version": "3.0.11-1~deb12u2", "source": "openssl"},
    {"ecosystem": "PyPI", "name": "requests", "version": "2.31.0"},
]}


def test_end_to_end_findings_and_resolution(env):
    c = user(env)
    agent = enrol(c)
    h = {"Authorization": f"Bearer {agent['agent_key']}"}
    r = c.post("/api/agent/inventory", json=INV, headers=h)
    assert r.status_code == 200, r.text
    first = r.json()["open"]
    assert first > 10

    findings = c.get("/api/findings").json()
    assert len(findings) == first  # libssl3 + openssl binaries collapse onto one source package
    assert findings == sorted(findings, key=lambda f: -f["score"])
    top = findings[0]
    assert top["vuln_id"] == "CVE-2024-35195" and top["kev"] and top["priority"] == "fix-now"

    s = c.get("/api/summary").json()
    assert s["assets"] == 1 and s["top_actions"][0]["package"] == "requests"

    # upgrade requests -> its findings resolve with a timestamp (patch evidence)
    inv2 = {**INV, "packages": INV["packages"][:2] + [{"ecosystem": "PyPI", "name": "requests", "version": "2.32.4"}]}
    r = c.post("/api/agent/inventory", json=inv2, headers=h).json()
    assert r["resolved"] >= 1
    resolved = c.get("/api/findings", params={"status": "resolved"}).json()
    assert any(f["package"] == "requests" and f["resolved_at"] for f in resolved)


def test_context_changes_score(env):
    c = user(env)
    a = enrol(c)
    c.post("/api/agent/inventory", json=INV, headers={"Authorization": f"Bearer {a['agent_key']}"})
    before = {f["id"]: f["score"] for f in c.get("/api/findings").json()}
    c.patch(f"/api/assets/{a['asset_id']}", json={"internet_facing": True, "criticality": "critical"})
    after = {f["id"]: f["score"] for f in c.get("/api/findings").json()}
    assert all(after[k] >= before[k] for k in before) and after != before


def test_tenant_isolation(env):
    a, b = user(env, "a@example.com"), user(env, "b@example.com")
    agent = enrol(a)
    a.post("/api/agent/inventory", json=INV, headers={"Authorization": f"Bearer {agent['agent_key']}"})
    fid = a.get("/api/findings").json()[0]["id"]
    assert b.get("/api/findings").json() == []
    assert b.get("/api/assets").json() == []
    assert b.get(f"/api/findings/{fid}").status_code == 404
    assert b.patch(f"/api/assets/{agent['asset_id']}", json={"criticality": "low"}).status_code == 404


def test_only_enrolled_assets_can_report(env):
    c = TestClient(create_app(env))
    assert c.post("/api/agent/enroll", json={"token": "nme_forged", "hostname": "x"}).status_code == 403
    assert c.post("/api/agent/inventory", json=INV, headers={"Authorization": "Bearer nma_forged"}).status_code == 401
    assert c.post("/api/agent/inventory", json=INV).status_code == 401


def test_auth(env):
    c = user(env)
    assert c.get("/api/me").json()["org"] == "Acme"
    c.post("/api/auth/logout")
    assert c.get("/api/me").status_code == 401
    assert c.post("/api/auth/login", json={"email": "a@example.com", "password": "wrong password!"}).status_code == 401
    assert c.post("/api/auth/login", json={"email": "a@example.com", "password": "correct horse battery"}).status_code == 200
    assert c.post("/api/auth/signup", json={"email": "a@example.com", "password": "correct horse battery", "org_name": "X"}).status_code == 409
    assert c.post("/api/auth/signup", json={"email": "z@example.com", "password": "short", "org_name": "X"}).status_code == 422


def test_install_script_and_agent_served(env):
    c = TestClient(create_app(env))
    r = c.get("/install.sh")
    assert r.status_code == 200 and 'SERVER="http://testserver"' in r.text and "__SERVER__" not in r.text
    assert 'TOKEN="${NIMSTEAD_TOKEN:-}"' in r.text  # the token comes from the environment: argv is visible to every local user
    assert c.get("/install.sh", headers={"Host": "evil$(id)"}).status_code == 400
    assert b"def collect" in c.get("/agent/nimstead_agent.py").content


def test_feed_update_rescans_existing_assets(env):
    from sqlalchemy.orm import sessionmaker

    from nimstead.db import Asset, Kev, make_engine
    from nimstead.scan import rescan

    c = user(env)
    a = enrol(c)
    c.post("/api/agent/inventory", json=INV, headers={"Authorization": f"Bearer {a['agent_key']}"})
    target = next(f for f in c.get("/api/findings").json() if not f["kev"] and f["fixed_version"])
    s = sessionmaker(make_engine(env))()
    s.add(Kev(cve=target["vuln_id"], date_added="2026-10-25"))  # newly exploited, no new agent report
    s.commit()
    rescan(s, s.get(Asset, a["asset_id"]), inventory_received=False)
    assert c.get(f"/api/findings/{target['id']}").json()["priority"] == "fix-now"


def test_enrol_tokens_expire_and_revoke(env):
    from sqlalchemy import update
    from sqlalchemy.orm import sessionmaker

    from nimstead.db import EnrollToken, make_engine, now

    c = user(env)
    t1 = c.post("/api/enroll-tokens").json()
    c.delete(f"/api/enroll-tokens/{t1['id']}")
    assert c.post("/api/agent/enroll", json={"token": t1["token"], "hostname": "x"}).status_code == 403
    t2 = c.post("/api/enroll-tokens").json()
    s = sessionmaker(make_engine(env))()
    s.execute(update(EnrollToken).values(expires=now()))
    s.commit()
    assert c.post("/api/agent/enroll", json={"token": t2["token"], "hostname": "x"}).status_code == 403
    assert {t["revoked"] for t in c.get("/api/enroll-tokens").json()} == {True, False}
    assert user(env, "b@example.com").delete(f"/api/enroll-tokens/{t2['id']}").status_code == 404  # other tenant


def test_asset_delete(env):
    c = user(env)
    a = enrol(c)
    c.post("/api/agent/inventory", json=INV, headers={"Authorization": f"Bearer {a['agent_key']}"})
    assert user(env, "b@example.com").delete(f"/api/assets/{a['asset_id']}").status_code == 404
    assert c.delete(f"/api/assets/{a['asset_id']}").status_code == 204
    assert c.get("/api/assets").json() == [] and c.get("/api/findings").json() == []
    assert c.post("/api/agent/inventory", json=INV, headers={"Authorization": f"Bearer {a['agent_key']}"}).status_code == 401


def test_request_guards(env):
    c = user(env)
    assert c.post("/api/enroll-tokens", headers={"Origin": "https://evil.example"}).status_code == 403
    assert c.post("/api/enroll-tokens", headers={"Origin": "http://testserver"}).status_code == 201
    assert c.post("/api/agent/inventory", content=b"x", headers={"Content-Length": str(11 * 1024 * 1024)}).status_code == 413
    assert c.get("/api/findings", params={"limit": -1}).status_code == 422


def test_login_throttled_after_repeated_failures(env):
    c = user(env)
    bad = {"email": "a@example.com", "password": "wrong password!"}
    assert [c.post("/api/auth/login", json=bad).status_code for _ in range(10)] == [401] * 10
    assert c.post("/api/auth/login", json=bad).status_code == 429
    assert c.post("/api/auth/login", json={**bad, "password": "correct horse battery"}).status_code == 429



def test_one_attacker_cannot_lock_out_the_account_everywhere(env):
    c = user(env)
    attacker = TestClient(c.app, client=("203.0.113.9", 4444))
    bad = {"email": "a@example.com", "password": "wrong password!"}
    assert [attacker.post("/api/auth/login", json=bad).status_code for _ in range(11)][-1] == 429
    owner = TestClient(c.app, client=("198.51.100.7", 5555))  # the real admin, elsewhere (e.g. break-glass while SSO is down)
    assert owner.post("/api/auth/login", json={**bad, "password": "correct horse battery"}).status_code == 200


def test_serves_web_ui_with_spa_fallback(env, tmp_path, monkeypatch):
    import nimstead.app as appmod
    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text("<div id=root></div>")
    (dist / "assets" / "app.js").write_text("console.log(1)")
    monkeypatch.setattr(appmod, "WEB_DIST", dist)
    c = TestClient(create_app(env))
    assert c.get("/").text == "<div id=root></div>"
    assert c.get("/findings?f=abc").text == "<div id=root></div>"  # client-side route
    assert c.get("/assets/app.js").text == "console.log(1)"
    assert c.get("/api/nope").status_code == 404
    assert c.get("/install.sh").status_code == 200  # real routes still win


def test_inventory_rate_limited_per_asset(env, monkeypatch):
    import nimstead.app as appmod
    monkeypatch.setattr(appmod, "INVENTORY_MIN_SECONDS", 3600)
    c = user(env)
    h = {"Authorization": f"Bearer {enrol(c)['agent_key']}"}
    assert c.post("/api/agent/inventory", json=INV, headers=h).status_code == 200
    assert c.post("/api/agent/inventory", json=INV, headers=h).status_code == 429
    h2 = {"Authorization": f"Bearer {enrol(c)['agent_key']}"}  # other assets unaffected
    assert c.post("/api/agent/inventory", json=INV, headers=h2).status_code == 200


def test_windows_installer_served_and_parses(env, tmp_path):
    import shutil
    import subprocess
    c = TestClient(create_app(env))
    r = c.get("/install.ps1")
    assert r.status_code == 200 and '$Server = "http://testserver"' in r.text
    assert c.get("/install.ps1", headers={"Host": "evil$(calc)"}).status_code == 400
    if shutil.which("powershell"):  # syntax check with the real PowerShell parser
        f = tmp_path / "i.ps1"
        f.write_text(r.text)
        cmd = ("$e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile('" + str(f) +
               "',[ref]$null,[ref]$e); $e.Count")
        assert subprocess.run(["powershell", "-NoProfile", "-Command", cmd], capture_output=True, text=True).stdout.strip() == "0"


def test_non_admins_can_read_but_not_change_remediation_or_assets(env):
    from sqlalchemy import select
    from sqlalchemy.orm import sessionmaker

    from nimstead.app import create_app, ph
    from nimstead.db import User, make_engine
    app = create_app(env)
    admin = TestClient(app)
    admin.post("/api/auth/signup", json={"email": "owner@example.com", "password": "correct horse battery", "org_name": "O"})
    s = sessionmaker(make_engine(env))()
    org_id = s.scalar(select(User.org_id).where(User.email == "owner@example.com"))
    s.add(User(org_id=org_id, email="staff@example.com", password_hash=ph.hash("correct horse battery"), admin=False))  # e.g. SSO-created
    s.commit()
    staff = TestClient(app)
    assert staff.post("/api/auth/login", json={"email": "staff@example.com", "password": "correct horse battery"}).status_code == 200
    for method, path, body in (("post", "/api/enroll-tokens", {}), ("delete", "/api/enroll-tokens/x", None),
                               ("delete", "/api/assets/x", None), ("patch", "/api/assets/x", {"ring": 0}),
                               ("post", "/api/assets", {"name": "app"}), ("post", "/api/findings/x/accept", {"reason": "r", "days": 30}),
                               ("post", "/api/remediation/jobs", {"asset_id": "x", "ecosystem": "Debian:12", "package": "p"}),
                               ("post", "/api/remediation/jobs/x/approve", None), ("post", "/api/remediation/jobs/x/cancel", None),
                               ("patch", "/api/settings", {"remediation_mode": "auto"}),
                               ("post", "/api/assets/x/sbom", {})):  # replacing an SBOM resolves findings and writes evidence
        r = getattr(staff, method)(path, **({"json": body} if body is not None else {}))
        assert r.status_code == 403, (method, path, r.status_code)
    for path in ("/api/summary", "/api/findings", "/api/assets", "/api/remediation/jobs", "/api/settings"):
        assert staff.get(path).status_code == 200, path


def test_agent_version_flags_outdated_agents(env):
    from nimstead.app import latest_agent_version
    latest = latest_agent_version()
    assert latest  # read from the agent file the server hands out
    c = user(env)
    h = {"Authorization": f"Bearer {enrol(c)['agent_key']}"}
    asset = lambda: c.get("/api/assets").json()[0]  # noqa: E731
    c.post("/api/agent/inventory", json=INV, headers=h)  # agent too old to report a version
    assert asset()["agent_version"] == "" and asset()["agent_outdated"]
    c.post("/api/agent/inventory", json={**INV, "agent_version": latest}, headers=h)
    assert asset()["agent_version"] == latest and not asset()["agent_outdated"]


def test_signup_is_rate_limited_per_address(env):
    c = TestClient(create_app(env))
    codes = [c.post("/api/auth/signup", json={"email": f"u{i}@example.com", "password": "correct horse battery",
                                              "org_name": "X"}).status_code for i in range(11)]
    assert codes == [201] * 10 + [429]  # signup has to say whether an email is taken, so probing stays slow


def test_distributed_guessing_cannot_lock_the_owner_out(env):
    from sqlalchemy.orm import sessionmaker

    from nimstead.db import AuthFailure, make_engine
    c = user(env, "admin@example.com")
    c.post("/api/auth/logout")
    s = sessionmaker(make_engine(env))()
    s.add_all(AuthFailure(key="email:admin@example.com") for _ in range(100))  # the email-wide cap, reached from elsewhere
    s.commit()
    good = {"email": "admin@example.com", "password": "correct horse battery"}
    assert c.post("/api/auth/login", json=good).json()["mfa"] == "setup"  # from an address with no failures: let through
    s.add(AuthFailure(key="ip:testclient"))
    s.commit()
    assert c.post("/api/auth/login", json=good).status_code == 429  # an address that has been guessing is stopped


def test_ipv6_clients_are_throttled_by_their_64():
    from types import SimpleNamespace

    from nimstead.app import client_key
    key = lambda ip: client_key(SimpleNamespace(client=SimpleNamespace(host=ip)))  # noqa: E731
    assert key("2001:db8:1:2::1") == key("2001:db8:1:2:ffff::9") == "2001:db8:1:2::/64"
    assert key("2001:db8:1:3::1") != key("2001:db8:1:2::1") and key("203.0.113.7") == "203.0.113.7"


@pytest.mark.parametrize("public, accepted, refused", [
    ("https://assure.example.com", "https://assure.example.com", "https://evil.example"),
    ("https://Assure.Example.com:443/", "https://assure.example.com", "https://assure.example.com:8443"),  # as browsers write it
    ("https://assure.example.com:8443", "https://assure.example.com:8443", "https://assure.example.com"),
    ("https://assure.example.com/nimstead", "https://assure.example.com", "https://sub.assure.example.com"),
    ("https://assure.example.com", None, "http://assure.example.com"),
    ("http://localhost:8000", None, "http://localhost:8000"),  # Compose's default opens nothing
    ("http://assure.example.com", None, "http://assure.example.com"),
    ("http://assure.example.com", None, "https://assure.example.com"),
    ("https://assure.example.com@evil.example", None, "https://evil.example"),
    ("https://evil.example\\@assure.example.com", None, "https://evil.example"),
    (" https://evil.example", None, "https://evil.example"),
    ("https://\u212aelvin.example", None, "https://kelvin.example"),  # KELVIN SIGN lower-cases to k
    ("https://*", None, "https://evil.example"),
    ("https://", None, "https://"),
    ("", None, "null"),
])
def test_writes_are_accepted_from_the_public_https_address_and_no_other(env, monkeypatch, public, accepted, refused):
    """Behind an HTTPS proxy uvicorn doesn't trust, the server sees http and the proxy's origin never equals its own: every
    browser write was refused. NIMSTEAD_PUBLIC_URL names that origin; only an https one counts."""
    monkeypatch.setenv("NIMSTEAD_PUBLIC_URL", public)
    c = TestClient(create_app(env), base_url="http://app.internal")
    write = lambda origin: c.post("/api/auth/logout", headers={"Origin": origin}).status_code  # noqa: E731
    assert write(refused) == 403 and write("https://evil.example") == 403 and write("null") == 403
    assert write("http://app.internal") == 204  # its own, as before
    if accepted:
        assert write(accepted) == 204


def test_the_http_twin_of_the_public_https_address_is_another_site(env, monkeypatch, caplog):
    """A proxy that keeps Host and isn't trusted makes http://<the public host> look like the server's own origin: anyone on
    the visitor's network can serve a page there."""
    monkeypatch.setenv("NIMSTEAD_PUBLIC_URL", "https://assure.example.com")
    c = TestClient(create_app(env), base_url="http://assure.example.com")
    write = lambda origin: c.post("/api/auth/logout", headers={"Origin": origin}).status_code  # noqa: E731
    assert write("http://assure.example.com") == 403 and write("https://assure.example.com") == 204
    assert "NIMSTEAD_PUBLIC_URL" not in caplog.text
    monkeypatch.setenv("NIMSTEAD_PUBLIC_URL", "https://my_host.lan")  # not a form this reads: said once, at the start
    create_app(env)
    assert "NIMSTEAD_PUBLIC_URL" in caplog.text


FIRST = {"email": "owner@example.com", "password": "correct horse battery", "org_name": "Acme"}


@pytest.mark.parametrize("public", ["http://localhost:8000", "https://assure.example.com", "https://[", None])
def test_a_rebound_name_cannot_create_the_first_account(env, monkeypatch, public):
    """DNS rebinding: evil.example turns into the server's address, so the owner's browser sends that page's sign-up here with
    a Host and an Origin that agree with each other. The owner's own sign-up, from the same address, still works after."""
    monkeypatch.delenv("NIMSTEAD_OPEN_SIGNUP")
    monkeypatch.setenv("NIMSTEAD_PUBLIC_URL", public) if public else monkeypatch.delenv("NIMSTEAD_PUBLIC_URL", raising=False)
    app = create_app(env)
    for host in ("evil.example:8000", "localhost.evil.example", "assure.example.com.evil.example", "127.0.0.1.evil.example"):
        evil = TestClient(app, base_url=f"http://{host}", headers={"Origin": f"http://{host}"})
        for _ in range(3):  # 12 in all: past the hourly limit, which the owner's address shares
            r = evil.post("/api/auth/signup", json=FIRST)
            assert r.status_code == 403 and "NIMSTEAD_PUBLIC_URL" in r.json()["detail"], (host, r.text)
    assert TestClient(app, base_url="http://localhost:8000").post("/api/auth/signup", json=FIRST).status_code == 201


@pytest.mark.parametrize(("public", "base", "origin"), [
    ("http://localhost:8000", "http://localhost:8000", "http://localhost:8000"),  # Compose as it comes, or through an SSH tunnel
    (None, "http://127.0.0.1:8000", "http://127.0.0.1:8000"),  # without Docker, by address: a name is what rebinding needs
    (None, "http://192.168.1.5:8000", "http://192.168.1.5:8000"),
    (None, "http://[::1]:8000", "http://[::1]:8000"),
    ("https://Assure.example.com/", "http://assure.example.com", "https://assure.example.com"),  # a proxy that keeps Host (Caddy)
    ("https://assure.example.com", "http://app:8000", "https://assure.example.com"),  # one that doesn't (nginx's default)
    ("http://assure.lan:8000", "http://assure.lan:8000", "http://assure.lan:8000"),
    ("http://assure.lan:8000", "http://assure.lan:8000", None),  # a script, not a browser
])
def test_the_first_account_is_created_from_the_servers_own_address(env, monkeypatch, public, base, origin):
    monkeypatch.delenv("NIMSTEAD_OPEN_SIGNUP")
    monkeypatch.setenv("NIMSTEAD_PUBLIC_URL", public) if public else monkeypatch.delenv("NIMSTEAD_PUBLIC_URL", raising=False)
    c = TestClient(create_app(env), base_url=base)
    r = c.post("/api/auth/signup", json=FIRST, headers={"Origin": origin} if origin else {})
    assert r.status_code == 201 and r.json()["next"] == "signin", r.text


def test_account_links_never_come_from_the_host_header(env, monkeypatch):
    """Anyone sets Host: a reset link built from it would carry the victim's token to evil.example."""
    from test_notify import FakeSMTP

    from nimstead import notify
    monkeypatch.delenv("NIMSTEAD_OPEN_SIGNUP")
    monkeypatch.delenv("NIMSTEAD_PUBLIC_URL", raising=False)
    monkeypatch.setenv("NIMSTEAD_SMTP_URL", "smtp://mail.example.com:587")
    monkeypatch.setenv("NIMSTEAD_SMTP_FROM", "nimstead@example.com")
    monkeypatch.setattr(notify.smtplib, "SMTP", FakeSMTP)
    FakeSMTP.sent, FakeSMTP.fail, FakeSMTP.tls = [], False, True
    c = TestClient(create_app(env), base_url="http://localhost")
    c.post("/api/auth/signup", json={"email": "victim@example.com", "password": "correct horse battery", "org_name": "Acme"})
    attacker = TestClient(c.app, base_url="http://evil.example")
    assert attacker.post("/api/auth/password/reset", json={"email": "victim@example.com"}).status_code == 403  # no public URL: no links
    monkeypatch.setenv("NIMSTEAD_PUBLIC_URL", "https://assure.example.com")
    assert attacker.post("/api/auth/password/reset", json={"email": "victim@example.com"}).status_code == 202
    notify.flush()
    [mail] = [m.get_content() for m in FakeSMTP.sent if not isinstance(m, tuple)]
    assert "https://assure.example.com/api/auth/signup/confirm?" in mail and "evil.example" not in mail


def test_signup_never_says_whether_an_email_has_an_account(env, monkeypatch):
    """Default mode: the first account sets the server up; after that the response is the same for a new address and a
    taken one, and the next step goes to the address itself."""
    from test_notify import FakeSMTP

    from nimstead import notify
    monkeypatch.delenv("NIMSTEAD_OPEN_SIGNUP")
    c = TestClient(create_app(env), base_url="http://localhost")
    body = lambda e: {"email": e, "password": "correct horse battery", "org_name": "Acme"}  # noqa: E731
    assert c.post("/api/auth/signup", json=body("first@example.com")).status_code == 201  # empty server: instant
    c.post("/api/auth/logout")
    taken, new = c.post("/api/auth/signup", json=body("first@example.com")), c.post("/api/auth/signup", json=body("new@example.com"))
    assert taken.status_code == new.status_code == 403 and taken.json() == new.json()  # no email set up: same refusal

    monkeypatch.setenv("NIMSTEAD_SMTP_URL", "smtp://mail.example.com:587")
    monkeypatch.setenv("NIMSTEAD_SMTP_FROM", "nimstead@example.com")
    monkeypatch.setenv("NIMSTEAD_PUBLIC_URL", "http://testserver")
    monkeypatch.setattr(notify.smtplib, "SMTP", FakeSMTP)
    FakeSMTP.sent, FakeSMTP.fail, FakeSMTP.tls = [], False, True
    taken, new = c.post("/api/auth/signup", json=body("first@example.com")), c.post("/api/auth/signup", json=body("new@example.com"))
    assert taken.status_code == new.status_code == 202
    assert {k: v for k, v in taken.json().items() if k != "email"} == {k: v for k, v in new.json().items() if k != "email"}
    assert "set-cookie" not in taken.headers and "set-cookie" not in new.headers
    notify.flush()
    mails = {m["To"]: m.get_content() for m in FakeSMTP.sent if not isinstance(m, tuple)}
    assert "already has one" in mails["first@example.com"] and "/signin" in mails["first@example.com"]
    link = next(ln for ln in mails["new@example.com"].splitlines() if "/api/auth/signup/confirm?" in ln)
    browser = TestClient(c.app)
    assert browser.get(link).status_code == 200 and browser.get("/api/me").status_code == 401  # opening it isn't enough
    assert browser.post(link, data={"password": "short"}).status_code == 422  # still usable after a bad password
    r = browser.post(link, data={"password": "chosen by the owner"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/signin?created=1" and browser.get("/api/me").status_code == 401
    assert mfa_login(browser, "new@example.com", "chosen by the owner").json()["email"] == "new@example.com"  # sets up the code
    assert TestClient(c.app).post(link, data={"password": "chosen by the owner"}).status_code == 404  # single use


def mfa_login(c, email, password="correct horse battery"):  # noqa: S107  the test password
    """Sign in as a password user, enrolling TOTP first if the server asks (admins must). Returns the final answer."""
    import time

    from nimstead import mfa
    body = {"email": email, "password": password}
    r = c.post("/api/auth/login", json=body)
    if r.status_code == 200 and r.json().get("mfa") == "setup":
        d = r.json()
        r = c.post("/api/auth/login", json={**body, "setup": d["setup"], "code": mfa.code(d["secret"], int(time.time() // 30))})
        r.secret = d["secret"]
    return r


def test_one_fix_for_several_cves_is_ranked_by_the_worst_of_them(env):
    """RPM and Debian fix records (RLSA, DSA) name several CVEs; the finding carries the lowest id, but a KEV listing,
    EPSS or CVSS of any of the others counts, and the others are named."""
    from sqlalchemy.orm import sessionmaker

    from nimstead.db import Advisory, Epss, Kev, make_engine
    s = sessionmaker(make_engine(env))()
    rec = {"id": "DSA-9999-1", "aliases": ["CVE-2030-1", "CVE-2030-2", "CVE-2030-3"], "summary": "zlib flaws", "affected": [{
        "package": {"ecosystem": "Debian:12", "name": "zlib"},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:1.3-1"}]}]}]}
    s.add_all([Advisory(id=rec["id"], ecosystem="Debian:12", package="zlib", record=rec), Kev(cve="CVE-2030-3", date_added="2030-01-01"),
               Epss(cve="CVE-2030-2", score=0.9, percentile=0.99)])
    s.commit()
    c = user(env)
    h = {"Authorization": f"Bearer {enrol(c)['agent_key']}"}
    c.post("/api/agent/inventory", json={"ecosystem": "Debian:12", "packages": [
        {"ecosystem": "Debian:12", "name": "zlib1g", "version": "1:1.2.13.dfsg-1", "source": "zlib"}]}, headers=h)
    [f] = [f for f in c.get("/api/findings").json() if f["package"] == "zlib"]
    assert f["vuln_id"] == "CVE-2030-1" and f["kev"] and f["epss"] == 0.9 and f["priority"] == "fix-now"
    assert "CVE-2030-2, CVE-2030-3" in f["summary"]


def test_findings_sort_count_list_view_and_groups(env):
    c = user(env)
    a = enrol(c)
    c.post("/api/agent/inventory", json=INV, headers={"Authorization": f"Bearer {a['agent_key']}"})
    full = c.get("/api/findings").json()
    assert c.get("/api/findings/count").json() == {"total": len(full)}
    assert c.get("/api/findings/count", params={"q": "requests"}).json()["total"] == sum(f["package"] == "requests" for f in full)
    by_pkg = c.get("/api/findings", params={"sort": "package"}).json()
    assert [f["package"] for f in by_pkg] == sorted(f["package"] for f in full)
    slim = c.get("/api/findings", params={"view": "list", "limit": 2}).json()
    assert len(slim) == 2 and "summary" not in slim[0] and len(slim[0]["reasons"]) <= 1 and slim[0]["id"] == full[0]["id"]
    groups = c.get("/api/findings/groups", params={"by": "package"}).json()
    assert {g["key"] for g in groups} == {f["package"] for f in full}
    assert sum(g["findings"] for g in groups) == len(full) and all(g["vulns"] <= g["findings"] for g in groups) and groups[0]["priority"] == "fix-now" and groups[0]["hosts"] == 1
    assert all(g["ecosystem"] for g in groups)  # a package is grouped per distro, so its fixed version is that distro's
    assert {g["ecosystem"] for g in groups if g["key"] == "requests"} == {"PyPI"}
    from nimstead.versions import comparator_for  # the group names the fix that clears all of it, by version order, not text order
    for g in groups:
        cmp = comparator_for(g["ecosystem"])
        assert all(cmp(g["fixed_version"], f["fixed_version"]) >= 0 for f in full if f["package"] == g["key"] and f["fixed_version"])
    vulns = c.get("/api/findings/groups", params={"by": "vuln", "q": "requests"}).json()
    assert all(g["package"] == "requests" for g in vulns)


def test_large_responses_are_compressed_and_the_evidence_page_gets_a_summary(env):
    c = user(env)
    a = enrol(c)
    c.post("/api/agent/inventory", json=INV, headers={"Authorization": f"Bearer {a['agent_key']}"})
    r = c.get("/api/findings", headers={"Accept-Encoding": "gzip"})
    assert r.headers.get("content-encoding") == "gzip" and r.json()  # the client decodes it
    full = c.get("/api/evidence/report").json()
    brief = c.get("/api/evidence/report", params={"summary": "true"}).json()
    assert full["findings"] and "findings" not in brief and "assets" not in brief
    assert brief["controls"] == full["controls"] and brief["metrics"] == full["metrics"]


def test_ledger_filters_by_what_a_reviewer_looks_for(env):
    c = user(env)
    a = enrol(c)
    c.post("/api/agent/inventory", json=INV, headers={"Authorization": f"Bearer {a['agent_key']}"})
    every = c.get("/api/evidence/ledger").json()
    found = c.get("/api/evidence/ledger", params={"group": "detections"}).json()
    access = c.get("/api/evidence/ledger", params={"group": "access"}).json()
    assert found["entries"] and all(e["kind"] in ("finding_opened", "inventory_received") for e in found["entries"])
    assert all(e["kind"] not in ("finding_opened", "inventory_received") for e in access["entries"])
    assert found["total"] + access["total"] <= every["total"] and not found["problems"]
    assert c.get("/api/evidence/ledger", params={"group": "nope"}).status_code == 422


def test_the_drawer_names_the_upgrade_that_clears_the_package_on_the_host(env):
    c = user(env)
    a = enrol(c)
    c.post("/api/agent/inventory", json=INV, headers={"Authorization": f"Bearer {a['agent_key']}"})
    rows = [f for f in c.get("/api/findings").json() if f["package"] == "openssl"]
    one = c.get(f"/api/findings/{rows[0]['id']}").json()
    assert one["package_fix"]["open"] == len(rows)
    from nimstead.versions import comparator_for  # the same dpkg ordering the server uses
    cmp = comparator_for("Debian:12")
    assert all(cmp(one["package_fix"]["version"], f["fixed_version"]) >= 0 for f in rows if f["fixed_version"])


def test_findings_page_by_offset_in_a_stable_order_with_only_the_table_columns(env):
    c = user(env)
    a = enrol(c)
    c.post("/api/agent/inventory", json=INV, headers={"Authorization": f"Bearer {a['agent_key']}"})
    every = [f["id"] for f in c.get("/api/findings").json()]
    pages = [c.get("/api/findings", params={"view": "list", "limit": 5, "offset": o}).json() for o in range(0, len(every) + 5, 5)]
    assert [f["id"] for p in pages for f in p] == every  # no gaps or repeats across pages
    assert set(pages[0][0]) == {"id", "asset_id", "hostname", "asset_kind", "ecosystem", "package", "installed_version", "fixed_version", "vuln_id", "kev", "score", "priority", "reasons", "runtime"}


def test_accept_a_selection_records_each_and_skips_what_isnt_open(env):
    c = user(env)
    a = enrol(c)
    c.post("/api/agent/inventory", json=INV, headers={"Authorization": f"Bearer {a['agent_key']}"})
    ids = [f["id"] for f in c.get("/api/findings").json()][:3]
    r = c.post("/api/findings/accept-many", json={"ids": [*ids, "nope"], "reason": "Compensating control: WAF rule", "days": 30})
    assert r.json() == {"accepted": 3, "skipped": 1}
    assert {f["id"] for f in c.get("/api/findings", params={"status": "accepted"}).json()} == set(ids)
    assert c.post("/api/findings/accept-many", json={"ids": ids, "reason": "short", "days": 30}).status_code == 422
    kinds = [e["kind"] for e in c.get("/api/evidence/ledger").json()["entries"]]
    assert kinds.count("finding_accepted") == 3  # one ledger entry per finding, as a single accept writes


def test_findings_filter_to_one_ecosystem(env):
    """A package's fix is per distribution or ecosystem: list, count and groups all narrow to one."""
    c = user(env)
    a = enrol(c)
    c.post("/api/agent/inventory", json=INV, headers={"Authorization": f"Bearer {a['agent_key']}"})
    every = c.get("/api/findings").json()
    pypi = c.get("/api/findings", params={"ecosystem": "PyPI"}).json()
    assert pypi and {f["ecosystem"] for f in pypi} == {"PyPI"} and len(pypi) < len(every)
    assert c.get("/api/findings/count", params={"ecosystem": "PyPI"}).json()["total"] == len(pypi)
    assert {g["ecosystem"] for g in c.get("/api/findings/groups", params={"by": "package", "ecosystem": "PyPI"}).json()} == {"PyPI"}
