"""Checks for remediation response contracts and documented policy/verification limits."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import event, select
from sqlalchemy.engine import Engine
from test_kb_fleet import KB, W11, _host, _plan, _row, _synced
from test_remediate import add_host, plan, setup

from nimstead import remediate
from nimstead.db import Asset, Finding, RemediationJob, make_sessionmaker, now

ROOT = Path(__file__).resolve().parents[2]


def schemas():
    return json.loads((ROOT / "docs/reference/openapi.json").read_text())["components"]["schemas"]


def assert_fields(value, name):
    schema = schemas()[name]
    assert set(schema["required"]) <= set(value) <= set(schema["properties"])
    reference = (ROOT / "docs/reference/remediation-jobs.md").read_text()
    assert all(f"`{key}`" in reference for key in value)


def test_job_list_dispatch_report_and_policy_fields_match_export(env):
    c = setup(env)
    aid, headers = add_host(c)
    job = plan(c, aid).json()
    assert_fields(job, "RemediationJob")
    approved = c.post(f"/api/remediation/jobs/{job['id']}/approve").json()
    assert_fields(approved, "RemediationJob")
    [listed] = c.get("/api/remediation/jobs").json()
    assert_fields(listed, "RemediationJobListItem")
    assert listed["waits_for_window"] is None
    [execution] = c.get("/api/agent/jobs", headers=headers).json()
    assert_fields(execution, "AgentJobPlan")
    assert "reboot_by" not in execution
    response = c.post(f"/api/agent/jobs/{job['id']}/report", headers=headers, json={"outcome": "aborted"})
    assert response.json() == {"status": "aborted"}
    assert_fields(c.get("/api/settings").json(), "OrganisationSettings")
    assert c.get("/api/remediation/jobs", params={"status": " planned"}).json() == []


def test_the_job_list_keeps_every_active_job_and_what_its_warnings_need(env):
    """700 machines waiting and an older failure of the same fix: the page warns from this list, so neither may fall off it."""
    c = setup(env)
    aid, _ = add_host(c)
    factory, t = make_sessionmaker(env), now()
    with factory() as s:
        org = s.get(Asset, aid).org_id
        hosts = [Asset(org_id=org, hostname=f"h{n}", os_name="Debian 12", ecosystem="Debian:12", agent_key_hash=f"k{n}") for n in range(702)]
        s.add_all(hosts)
        s.flush()

        def job(host, status, minutes, key="Debian:12|openssl"):
            j = RemediationJob(org_id=org, asset_id=host.id, status=status, manager="apt", action_key=key, packages=[], finding_ids=[], summary="", created_by="a", updated=t - timedelta(minutes=minutes))
            s.add(j)
            s.flush()
            return j.id
        active = {job(h, "approved" if n % 2 else "planned", n / 100) for n, h in enumerate(hosts[:700])}
        canary, again = hosts[700:]
        superseded = job(canary, "failed", 9000)
        failed = {job(canary, "failed", 8000), job(again, "rolled_back", 7000)}
        others = [job(again, "cancelled", 100), *(job(hosts[n % 700], "succeeded", 200 + n, "Debian:12|curl") for n in range(600))]  # newest first
        s.commit()

    seen = []
    event.listen(Engine, "before_cursor_execute", count := lambda *a: seen.append(a[2]))
    try:
        listed = c.get("/api/remediation/jobs").json()
    finally:
        event.remove(Engine, "before_cursor_execute", count)
    ids = [j["id"] for j in listed]
    assert len(ids) == len(set(ids)) and set(ids) == active | failed | set(others[:500])  # the cancelled plan doesn't hide the failure before it
    assert superseded not in ids and [j["updated"] for j in listed] == sorted((j["updated"] for j in listed), reverse=True)
    assert len(seen) < 20  # a few queries, not one per job
    # a status filter is still the 500 most recent of that status
    assert [j["id"] for j in c.get("/api/remediation/jobs", params={"status": "succeeded,cancelled"}).json()] == others[:500]
    assert len(c.get("/api/remediation/jobs", params={"status": "planned,approved"}).json()) == 500
    factory.kw["bind"].dispose()


def test_windows_update_fields_and_execution_deadline_match_export(env):
    c = _synced(env)
    aid = _host(c, "windows-contract", "10.0.26200.6899")
    [summary] = c.get("/api/windows-updates").json()
    assert_fields(summary, "WindowsUpdateSummary")
    detail = _row(c)
    assert_fields(detail, "WindowsUpdateDetail")
    [missing] = detail["missing"]
    assert_fields(missing, "WindowsUpdateHost")
    jid = _plan(c, aid)
    assert c.post(f"/api/remediation/jobs/{jid}/approve").status_code == 200
    with make_sessionmaker(env)() as s:
        asset = s.get(Asset, aid)
        execution = remediate.dispatch(s, asset)
    [row] = execution
    assert_fields(row, "AgentJobPlan")
    assert row["reboot_by"].endswith("Z")
    assert c.get(f"/api/windows-updates/{KB}", params={"product": W11}).status_code == 200


def test_stepped_success_can_leave_open_findings_with_an_unrelated_reported_version(env):
    c = _synced(env)
    aid = _host(c, "stepping-contract", "10.0.26200.6899")
    jid = _plan(c, aid)
    with make_sessionmaker(env)() as s:
        job = s.get(RemediationJob, jid)
        job.packages = [{**job.packages[0], "alt": {"kb": "1234567", "to": "10.0.26200.7000"}}]
        job.result_versions = {"unrelated-product": "10.0.26200.7000"}
        job.status = "verifying"
        remediate.verify(s, s.get(Asset, aid))
        assert job.status == "succeeded"
        assert set(s.scalars(select(Finding.status).where(Finding.id.in_(job.finding_ids)))) == {"open"}


def test_non_kb_proof_does_not_require_versions_or_check_status():
    canary = RemediationJob(status="failed", result_versions={})
    job = RemediationJob(action_key="Debian:12|openssl", packages=[{"name": "openssl", "from": "1"}])
    assert remediate.proves(canary, job)


def test_window_boolean_hours_and_naive_time_contract():
    window = {"days": [0, 0], "start": "00:00", "hours": True, "tz": "UTC"}
    assert remediate.valid_window(window)
    assert remediate.window_state(window, datetime(2026, 11, 9, 0, 30)) == (True, datetime(2026, 11, 9, 1))
    with pytest.raises(TypeError):
        remediate.window_state(window, datetime(2026, 11, 9, 0, 30, tzinfo=UTC))


def test_closed_window_defers_suggest_mode_cancellation(env, monkeypatch):
    c = setup(env)
    aid, headers = add_host(c)
    job = plan(c, aid).json()
    assert c.post(f"/api/remediation/jobs/{job['id']}/approve").status_code == 200
    c.patch("/api/settings", json={"remediation_mode": "suggest", "maintenance_window": {
        "days": [0], "start": "00:00", "hours": 1, "tz": "UTC"}})
    monkeypatch.setattr(remediate, "now", lambda: datetime(2026, 11, 10, 12))
    assert c.get("/api/agent/jobs", headers=headers).json() == []
    assert c.get("/api/remediation/jobs").json()[0]["status"] == "approved"
