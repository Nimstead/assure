"""Failure alerts: triggers, batching, SSRF refusal, recorded failures, and an unaffected request path."""

import json
import time
from datetime import timedelta
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, update
from sqlalchemy.orm import sessionmaker
from test_api import INV
from test_remediate import add_host, plan, setup

from nimstead import netguard, notify
from nimstead.app import create_app
from nimstead.db import Asset, Kev, Notification, Org, RemediationJob, make_engine, now
from nimstead.scan import rescan

HOOK = "https://hooks.slack.com/services/T000/B000/XXXX"


@pytest.fixture
def sent(monkeypatch):
    """Webhook posts captured by a mock transport; DNS resolves to a public address unless a test overrides it."""
    class Posts(list):
        behaviour = {"fn": lambda req: httpx.Response(200)}

    posts = Posts()

    def handler(req):
        posts.append((str(req.url), json.loads(req.content)))
        return posts.behaviour["fn"](req)

    monkeypatch.setattr(notify, "http_client", httpx.Client(transport=httpx.MockTransport(handler)))
    monkeypatch.setattr(netguard.socket, "getaddrinfo", lambda host, *a, **k: [(2, 1, 6, "", ("93.184.216.34", 443))])
    return posts


def configured(env, fmt="slack"):
    c = setup(env)
    r = c.put("/api/settings/notifications", json={"webhook_url": HOOK, "webhook_format": fmt})
    assert r.status_code == 200, r.text
    return c


def dispatched_job(c):
    aid, h = add_host(c)
    jid = plan(c, aid).json()["id"]
    c.post(f"/api/remediation/jobs/{jid}/approve")
    c.get("/api/agent/jobs", headers=h)
    return aid, h, jid


def report(c, h, jid, outcome, error=None):
    r = c.post(f"/api/agent/jobs/{jid}/report", json={"outcome": outcome, "error": error}, headers=h)
    notify.flush()
    return r


@pytest.mark.parametrize("outcome,urgent", [("rolled_back", False), ("rollback_failed", True), ("aborted", False)])
def test_agent_failure_outcomes_alert(env, sent, outcome, urgent):
    c = configured(env)
    _, h, jid = dispatched_job(c)
    assert report(c, h, jid, outcome, "nginx.service inactive").status_code == 200
    assert len(sent) == 1
    url, body = sent[0]
    assert url == HOOK and list(body) == ["text"]  # Slack-compatible
    assert f"Remediation {outcome}" in body["text"] and "nginx.service inactive" in body["text"] and "sbx-1" in body["text"]
    assert body["text"].startswith("URGENT: ") == urgent


def test_success_and_applied_do_not_alert_but_not_fixed_does(env, sent):
    c = configured(env)
    _, h, jid = dispatched_job(c)
    report(c, h, jid, "applied")
    assert sent == []  # verifying isn't a failure
    c.post("/api/agent/inventory", json={"ecosystem": "Debian:12", "packages": [
        {"ecosystem": "Debian:12", "name": "openssl", "version": "3.0.11-1~deb12u1", "source": "openssl"}]}, headers=h)  # still vulnerable
    notify.flush()
    assert len(sent) == 1 and "not_fixed" in sent[0][1]["text"]


def test_timed_out_job_alerts_as_failed(env, sent):
    c = configured(env)
    _, _, jid = dispatched_job(c)
    s = sessionmaker(make_engine(env))()
    s.execute(update(RemediationJob).values(updated=now().replace(year=2020)))
    s.commit()
    c.get("/api/remediation/jobs")  # sweep
    notify.flush()
    assert len(sent) == 1 and "Remediation failed" in sent[0][1]["text"]


def test_generic_json_format(env, sent):
    c = configured(env, fmt="json")
    _, h, jid = dispatched_job(c)
    report(c, h, jid, "rollback_failed")
    assert sent[0][1] == {"kind": "remediation_rollback_failed", "urgent": True, "source": "nimstead", "text": sent[0][1]["text"]}


def test_new_fix_now_findings_are_batched_one_message_per_inventory(env, sent):
    c = setup(env)
    a = c.post("/api/enroll-tokens").json()["token"]
    agent = c.post("/api/agent/enroll", json={"token": a, "hostname": "web-1", "ecosystem": "Debian:12"}).json()
    h = {"Authorization": f"Bearer {agent['agent_key']}"}
    c.put("/api/settings/notifications", json={"webhook_url": HOOK})
    assert c.post("/api/agent/inventory", json=INV, headers=h).status_code == 200
    notify.flush()
    assert len(sent) == 1 and "fix-now" in sent[0][1]["text"] and "web-1" in sent[0][1]["text"]  # the fixture's KEV on requests
    first = sent[0][1]["text"]
    c.post("/api/agent/inventory", json=INV, headers=h)  # same findings again: nothing new
    notify.flush()
    assert len(sent) == 1

    # three more CVEs turn KEV at once (a feed update): still a single message, not three
    s = sessionmaker(make_engine(env))()
    targets = [f["vuln_id"] for f in c.get("/api/findings").json() if not f["kev"]][:3]
    s.add_all(Kev(cve=v, date_added="2026-10-25") for v in targets)
    s.commit()
    rescan(s, s.get(Asset, agent["asset_id"]), inventory_received=False)
    notify.flush()
    assert len(sent) == 2 and "3 new fix-now findings" in sent[1][1]["text"] and all(v in sent[1][1]["text"] for v in targets)
    assert sent[1][1]["text"] != first


def test_nothing_sent_when_unconfigured(env, sent):
    c = setup(env)
    _, h, jid = dispatched_job(c)
    report(c, h, jid, "rolled_back")
    assert sent == []


@pytest.mark.parametrize("url", ["http://hooks.example.com/x", "https://127.0.0.1/x", "https://169.254.169.254/latest", "https://[::1]/x",
                                 "https://10.0.0.5/x", "https://user:pw@hooks.example.com/x"])
def test_unsafe_webhook_urls_are_refused_at_configuration(env, sent, url):
    c = setup(env)
    assert c.put("/api/settings/notifications", json={"webhook_url": url}).status_code == 422


def test_hostname_resolving_to_private_address_is_refused_at_delivery(env, sent, monkeypatch):
    c = configured(env)
    monkeypatch.setattr(netguard.socket, "getaddrinfo", lambda host, *a, **k: [(2, 1, 6, "", ("10.1.2.3", 443))])  # rebinding / internal name
    _, h, jid = dispatched_job(c)
    assert report(c, h, jid, "rolled_back").status_code == 200
    assert sent == []  # never connected
    n = c.get("/api/settings/notifications").json()
    assert n["last_delivery_failed"] and "private or non-public" in n["recent"][0]["error"]


def test_failed_delivery_is_recorded_visible_and_recovers(env, sent):
    c = configured(env)
    sent.behaviour["fn"] = lambda req: httpx.Response(500)
    _, h, jid = dispatched_job(c)
    report(c, h, jid, "rolled_back")
    n = c.get("/api/settings/notifications").json()
    assert n["last_delivery_failed"] is True
    assert n["recent"][0]["ok"] is False and "500" in n["recent"][0]["error"] and n["recent"][0]["channel"] == "webhook"
    assert HOOK not in str(n) and n["webhook_host"] == "hooks.slack.com"  # secret URL never echoed back
    sent.behaviour["fn"] = lambda req: httpx.Response(200)
    assert c.post("/api/settings/notifications/test").status_code == 202
    notify.flush()
    assert c.get("/api/settings/notifications").json()["last_delivery_failed"] is False


def test_request_path_unaffected_by_broken_or_slow_webhook(env, sent):
    c = configured(env)
    _, h, jid = dispatched_job(c)

    def boom(req):
        time.sleep(0.6)
        raise httpx.ConnectError("unreachable")

    sent.behaviour["fn"] = boom
    t = time.monotonic()
    r = c.post(f"/api/agent/jobs/{jid}/report", json={"outcome": "rolled_back"}, headers=h)
    assert r.status_code == 200 and r.json()["status"] == "rolled_back"
    assert time.monotonic() - t < 0.5  # delivery happens off the request path
    notify.flush()
    assert c.get("/api/settings/notifications").json()["last_delivery_failed"] is True


class FakeSMTP:
    sent: list = []
    fail = False
    tls = True

    def __init__(self, host, port, **kw):
        self.host, self.port = host, port

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def ehlo(self):
        pass

    def has_extn(self, name):
        return FakeSMTP.tls and name == "starttls"

    def starttls(self, context=None):
        FakeSMTP.sent.append(("starttls",))

    def login(self, user, pw):
        FakeSMTP.sent.append(("login", user, pw))

    def send_message(self, m):
        if FakeSMTP.fail:
            raise OSError("smtp down")
        FakeSMTP.sent.append(m)


def test_email_channel(env, sent, monkeypatch):
    monkeypatch.setenv("NIMSTEAD_SMTP_URL", "smtp://bot:pw@mail.example.com:587")
    monkeypatch.setenv("NIMSTEAD_SMTP_FROM", "nimstead@example.com")
    monkeypatch.setenv("NIMSTEAD_PUBLIC_URL", "http://testserver")
    monkeypatch.setattr(notify.smtplib, "SMTP", FakeSMTP)
    FakeSMTP.sent, FakeSMTP.fail, FakeSMTP.tls = [], False, True
    c = setup(env)
    assert c.put("/api/settings/notifications", json={"emails": ["Ops@Example.com", "sec@example.com"]}).json()["email_available"]
    confirm_all(c, ["ops@example.com", "sec@example.com"])
    _, h, jid = dispatched_job(c)
    report(c, h, jid, "rollback_failed", "x")
    msgs = [m for m in FakeSMTP.sent if not isinstance(m, tuple)]
    assert len(msgs) == 1 and msgs[0]["To"] == "ops@example.com, sec@example.com" and msgs[0]["Subject"].startswith("[URGENT] Nimstead:")
    assert ("login", "bot", "pw") in FakeSMTP.sent and sent == []  # no webhook configured

    FakeSMTP.fail = True  # SMTP outage: recorded, request path fine
    aid, h2 = add_host(c, "sbx-2")
    jid2 = plan(c, aid).json()["id"]
    c.post(f"/api/remediation/jobs/{jid2}/approve")
    c.get("/api/agent/jobs", headers=h2)
    assert report(c, h2, jid2, "aborted").status_code == 200
    n = c.get("/api/settings/notifications").json()
    assert n["last_delivery_failed"] and n["recent"][0]["channel"] == "email" and "smtp down" in n["recent"][0]["error"]


def confirm_all(c, expect):
    """Each new recipient got one fixed-text confirmation email; opening the link alone confirms nothing (mail scanners
    open links), pressing the button does."""
    notify.flush()
    confirms = [m for m in FakeSMTP.sent if not isinstance(m, tuple)]
    assert sorted(m["To"] for m in confirms) == expect
    assert c.get("/api/settings/notifications").json()["emails_confirmed"] == []
    for m in confirms:
        assert m["Subject"] == "Nimstead: confirm you want to receive security alerts" and "Test" not in m.get_content()
        link = next(ln for ln in m.get_content().splitlines() if ln.startswith("http"))
        browser = TestClient(c.app)
        assert browser.get(link).status_code == 200 and c.get("/api/settings/notifications").json()["emails_confirmed"] != expect
        assert "Confirmed" in browser.post(link).text
        assert browser.post(link.replace("token=", "token=0")).status_code == 404
    assert c.get("/api/settings/notifications").json()["emails_confirmed"] == expect
    FakeSMTP.sent.clear()


def test_unconfirmed_recipients_get_no_alerts(env, sent, monkeypatch):
    """An admin (anyone can sign up as one) can't use the server's mail relay to send its text to arbitrary people."""
    monkeypatch.setenv("NIMSTEAD_SMTP_URL", "smtp://bot:pw@mail.example.com:587")
    monkeypatch.setenv("NIMSTEAD_SMTP_FROM", "nimstead@example.com")
    monkeypatch.setenv("NIMSTEAD_PUBLIC_URL", "http://testserver")
    monkeypatch.setattr(notify.smtplib, "SMTP", FakeSMTP)
    FakeSMTP.sent, FakeSMTP.fail, FakeSMTP.tls = [], False, True
    c = setup(env)
    c.put("/api/settings/notifications", json={"emails": ["victim@example.org"]})
    notify.flush()
    FakeSMTP.sent.clear()
    c.put("/api/settings/notifications", json={"emails": ["victim@example.org"]})  # saving again doesn't re-send
    assert c.post("/api/settings/notifications/test").status_code == 409  # an unconfirmed address is no destination
    _, h, jid = dispatched_job(c)
    report(c, h, jid, "rollback_failed", "phishing text")
    assert [m for m in FakeSMTP.sent if not isinstance(m, tuple)] == []


def test_test_alerts_are_rate_limited(env, sent):
    c = configured(env)
    assert [c.post("/api/settings/notifications/test").status_code for _ in range(6)] == [202] * 5 + [429]


def test_slack_messages_escape_agent_supplied_markup(env, sent):
    notify._send_webhook(HOOK, "slack", "k", "host <!channel> <https://evil.example|Sign in> & more", False)
    assert sent[-1][1]["text"] == "host &lt;!channel&gt; &lt;https://evil.example|Sign in&gt; &amp; more"
    notify._send_webhook(HOOK, "json", "k", "a <b>", False)
    assert sent[-1][1]["text"] == "a <b>"  # generic JSON consumers get the text as it is


def test_webhook_url_is_sealed_at_rest_and_legacy_rows_get_sealed(env, sent):
    from sqlalchemy import select

    from nimstead.db import Org
    c = configured(env)
    s = sessionmaker(make_engine(env))()
    stored = s.scalar(select(Org.notify_webhook_url).where(Org.notify_webhook_url.is_not(None)))
    assert stored.startswith("fernet:") and "hooks.slack.com" not in stored
    assert c.get("/api/settings/notifications").json()["webhook_host"] == "hooks.slack.com"
    s.execute(update(Org).values(notify_webhook_url=HOOK))  # as an older version stored it
    s.commit()
    assert notify.seal_legacy(s) == 1 and s.scalar(select(Org.notify_webhook_url)).startswith("fernet:")
    c.post("/api/settings/notifications/test")
    notify.flush()
    assert sent[-1][0] == HOOK  # still delivered to the real URL


def test_email_ignored_without_smtp_env(env, sent, monkeypatch):
    monkeypatch.delenv("NIMSTEAD_SMTP_URL", raising=False)
    c = setup(env)
    assert c.put("/api/settings/notifications", json={"emails": ["ops@example.com"]}).json()["email_available"] is False
    _, h, jid = dispatched_job(c)
    report(c, h, jid, "rolled_back")
    assert c.get("/api/settings/notifications").json()["recent"] == []


def test_settings_are_per_org_and_need_login(env, sent):
    c = configured(env)
    other = TestClient(create_app(env))
    other.post("/api/auth/signup", json={"email": "b@example.com", "password": "correct horse battery", "org_name": "B"})
    assert other.get("/api/settings/notifications").json()["webhook_set"] is False
    _, h, jid = dispatched_job(c)
    report(c, h, jid, "rolled_back")
    assert other.get("/api/settings/notifications").json()["recent"] == []
    assert TestClient(c.app).get("/api/settings/notifications").status_code == 401


def test_failed_alert_is_retried_with_its_text_and_gives_up_after_three_attempts(env, sent):
    from sqlalchemy import select

    from nimstead.db import Notification
    c = configured(env)
    sent.behaviour["fn"] = lambda req: httpx.Response(503)
    _, h, jid = dispatched_job(c)
    report(c, h, jid, "rollback_failed", "disk full")
    s = sessionmaker(make_engine(env))()
    for _ in range(4):  # hourly feed runs
        notify.retry_failed(s)
        notify.flush()
    rows = s.scalars(select(Notification).order_by(Notification.id)).all()
    assert [r.attempt for r in rows] == [1, 2, 3]  # stops at MAX_ATTEMPTS
    texts = {p["text"] for _, p in sent}
    assert len(texts) == 1 and "URGENT" in texts.pop()  # same message each time
    sent.behaviour["fn"] = lambda req: httpx.Response(200)
    assert notify.retry_failed(s) == 0  # nothing left to retry once exhausted
    from datetime import timedelta
    s.execute(update(Notification).values(ts=now() - timedelta(days=91)))
    s.commit()
    notify.retry_failed(s)
    assert s.scalars(select(Notification)).all() == []  # delivery records are kept 90 days, not forever


def test_private_targets_only_with_explicit_dev_switch(monkeypatch):
    monkeypatch.delenv("NIMSTEAD_ALLOW_PRIVATE_TARGETS", raising=False)
    with pytest.raises(ValueError):
        netguard.check_public_url("https://127.0.0.1:9443/hook")
    monkeypatch.setenv("NIMSTEAD_ALLOW_PRIVATE_TARGETS", "1")
    netguard.check_public_url("https://127.0.0.1:9443/hook")  # allowed for integration tests
    with pytest.raises(ValueError):
        netguard.check_public_url("http://127.0.0.1:9443/hook")  # https is still required


def test_url_check_without_dns_is_not_a_public_address_proof(monkeypatch):
    monkeypatch.delenv("NIMSTEAD_ALLOW_PRIVATE_TARGETS", raising=False)

    def unexpected_dns(*args, **kwargs):
        raise AssertionError("resolve=False must not call DNS")

    monkeypatch.setattr(netguard.socket, "getaddrinfo", unexpected_dns)
    assert netguard.check_public_url("https://internal.example/", resolve=False) == []
    with pytest.raises(ValueError, match="private or non-public"):
        netguard.check_public_url("https://127.0.0.1/", resolve=False)


def test_failed_channel_not_hidden_by_a_working_one(env, sent):
    from sqlalchemy import select

    from nimstead.db import Notification, User
    c = configured(env)
    s = sessionmaker(make_engine(env))()
    org_id = s.scalar(select(User.org_id))
    s.add_all([Notification(org_id=org_id, kind="t", channel="webhook", ok=False, error="down", text="x"),
               Notification(org_id=org_id, kind="t", channel="email", ok=True, text="x")])  # email went through later
    s.commit()
    assert c.get("/api/settings/notifications").json()["last_delivery_failed"] is True


def test_transport_connects_to_the_address_it_checked(monkeypatch):
    answers = iter([[(2, 1, 6, "", ("93.184.216.34", 443))], [(2, 1, 6, "", ("10.0.0.5", 443))]])  # rebinding DNS
    monkeypatch.setattr(netguard.socket, "getaddrinfo", lambda *a, **k: next(answers))
    seen = {}

    def capture(self, request):
        seen.update(host=request.url.host, sni=request.extensions.get("sni_hostname"), header=request.headers["host"])
        return httpx.Response(204)
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", capture)
    netguard.guarded_client().post("https://hooks.example.com/x", json={})
    assert seen == {"host": "93.184.216.34", "sni": "hooks.example.com", "header": "hooks.example.com"}


@pytest.mark.parametrize("url", ["https://[::127.0.0.1]/", "https://[::ffff:10.0.0.1]/", "https://[64:ff9b::a9fe:a9fe]/",
                                 "https://[2002:a00:1::]/", "https://[::1]/"])
def test_ipv6_forms_hiding_private_ipv4_are_refused(url):
    with pytest.raises(ValueError):
        netguard.check_public_url(url)


def test_email_never_sends_credentials_without_tls(env, sent, monkeypatch):
    monkeypatch.setenv("NIMSTEAD_SMTP_URL", "smtp://bot:pw@mail.example.com:587")
    monkeypatch.setenv("NIMSTEAD_SMTP_FROM", "nimstead@example.com")
    monkeypatch.setenv("NIMSTEAD_PUBLIC_URL", "http://testserver")
    monkeypatch.setattr(notify.smtplib, "SMTP", FakeSMTP)
    FakeSMTP.sent, FakeSMTP.fail, FakeSMTP.tls = [], False, False  # STARTTLS offer stripped
    c = setup(env)
    c.put("/api/settings/notifications", json={"emails": ["ops@example.com"]})
    _, h, jid = dispatched_job(c)
    report(c, h, jid, "rollback_failed", "x")
    assert FakeSMTP.sent == []  # no login, no message
    n = c.get("/api/settings/notifications").json()
    assert n["last_delivery_failed"] and "STARTTLS" in n["recent"][0]["error"]


def test_guarded_client_never_reuses_a_connection():
    """The pool is keyed by the IP the guard rewrote the URL to, so a kept-alive connection verified for one hostname
    could serve another hostname on that IP without a new certificate check."""
    assert netguard.guarded_client()._transport._pool._max_keepalive_connections == 0


def test_test_alert_without_a_destination_is_refused(env, monkeypatch):
    c = setup(env)
    submitted = []
    monkeypatch.setattr(notify, "_submit", lambda *args: submitted.append(args))
    r = c.post("/api/settings/notifications/test")
    assert r.status_code == 409 and "destination" in r.json()["detail"]
    assert submitted == []


def test_webhook_redirect_is_a_failed_delivery_and_not_followed(env, sent):
    c = configured(env)
    sent.behaviour["fn"] = lambda req: httpx.Response(302, headers={"Location": "https://other.example/"})
    assert c.post("/api/settings/notifications/test").status_code == 202
    notify.flush()
    assert len(sent) == 1
    out = c.get("/api/settings/notifications").json()
    assert not out["recent"][0]["ok"] and out["last_delivery_failed"]


def test_retry_window_applies_to_the_failed_attempt_not_original_event(env, sent):
    configured(env)
    with sessionmaker(make_engine(env))() as s:
        oid = s.scalar(select(Org.id))
        s.add_all([
            Notification(org_id=oid, kind="test", channel="webhook", ok=False, text="old event", attempt=1,
                         retried=True, ts=now() - timedelta(hours=25)),
            Notification(org_id=oid, kind="test", channel="webhook", ok=False, text="old event", attempt=2,
                         retried=False, ts=now() - timedelta(hours=2)),
        ])
        s.commit()
        assert notify.retry_failed(s) == 1
        notify.flush()
        assert s.scalar(select(Notification.attempt).where(Notification.ok.is_(True))) == 3
    assert len(sent) == 1


def test_one_unreadable_webhook_doesnt_repeat_or_stop_other_orgs_retries(env, sent, monkeypatch, caplog):
    """An organisation whose webhook can't be decrypted (a lost key) is skipped and logged; the others' alerts are each sent
    once, and are committed as retried before anything is sent, so a crash can't send them again every hour."""
    Sessions = sessionmaker(make_engine(env))
    TestClient(create_app(env))  # the tables
    with Sessions() as s:
        good, broken, last = (Org(name=n, notify_webhook_url=u) for n, u in (("a", HOOK), ("b", "fernet:c2VjcmV0"), ("c", HOOK)))
        s.add_all([good, broken, last])
        s.flush()
        s.add_all(Notification(org_id=o.id, kind="test", channel="webhook", ok=False, text=o.name) for o in (good, broken, last))
        s.commit()
        broken_id, submit, committed = broken.id, notify._submit, []

        def submitted(*args):
            with Sessions() as other:
                committed.append(len(other.scalars(select(Notification).where(Notification.retried.is_(True))).all()))
            submit(*args)
        monkeypatch.setattr(notify, "_submit", submitted)
        assert notify.retry_failed(s) == 2
        notify.flush()
        assert sorted(p["text"] for _, p in sent) == ["a", "c"] and committed == [2, 2]
        assert notify.retry_failed(s) == 0  # nothing again an hour later
        notify.flush()
        assert len(sent) == 2
    assert broken_id in caplog.text and "c2VjcmV0" not in caplog.text and "hooks.slack.com" not in caplog.text


def test_notification_reference_and_schema_cover_recent_sample(env, sent):
    c = configured(env)
    with sessionmaker(make_engine(env))() as s:
        oid = s.scalar(select(Org.id))
        s.add(Notification(org_id=oid, kind="old", channel="webhook", ok=False, text="old failure"))
        s.flush()
        s.add_all(Notification(org_id=oid, kind="new", channel="email", ok=True, text="recent success") for _ in range(5))
        s.commit()
    out = c.get("/api/settings/notifications").json()
    assert len(out["recent"]) == 5 and not out["last_delivery_failed"]
    root = Path(__file__).resolve().parents[2] / "docs" / "reference"
    schema = json.loads((root / "openapi.json").read_text())["components"]["schemas"]["NotificationSettings"]
    assert set(out) == set(schema["properties"]) == set(schema["required"])
    recent_fields = set(schema["properties"]["recent"]["items"]["properties"])
    reference = (root / "notifications.md").read_text()
    assert all(f"`{key}`" in reference for key in set(out) | recent_fields)
    assert all(set(row) == recent_fields for row in out["recent"])


def test_a_webhook_reply_is_never_read_into_memory(sent, monkeypatch):
    """Only the status matters: an endless reply from a receiver an admin named must not fill the server's memory."""
    read = []

    def endless():
        for _ in range(5000):
            read.append(1)
            yield b"x" * 1024
    monkeypatch.setattr(notify, "http_client", httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(200, content=endless()))))
    notify._send_webhook(HOOK, "slack", "test", "hello", False)
    assert len(read) < 5


def test_a_guarded_request_has_a_total_deadline(monkeypatch):
    """httpx's timeouts apply to each read: a server sending its headers a byte at a time held a worker for hours."""
    import socket
    import threading
    monkeypatch.setattr(netguard, "check_public_url", lambda url, **kw: ["127.0.0.1"])  # a local server stands in for a public one
    srv = socket.create_server(("127.0.0.1", 0))

    def dribble():
        conn, _ = srv.accept()
        conn.recv(4096)
        try:
            for b in b"HTTP/1.1 200 OK\r\nX-Slow: " + b"a" * 200:
                conn.sendall(bytes([b]))
                time.sleep(0.05)
        except OSError:
            pass  # the client gave up
        conn.close()
    threading.Thread(target=dribble, daemon=True).start()
    start = time.monotonic()
    with pytest.raises(httpx.TimeoutException), netguard.guarded_client(timeout=0.5) as client:
        client.get(f"http://127.0.0.1:{srv.getsockname()[1]}/")
    assert time.monotonic() - start < 4
    srv.close()
