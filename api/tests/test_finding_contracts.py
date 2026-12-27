"""Finding and database reference contracts exercised through actual API/storage paths."""

import csv
import io
import json
import random
import re
from datetime import UTC, timedelta
from pathlib import Path

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError
from test_api import INV, enrol, user

import nimstead.app as appmod
from nimstead import evidence
from nimstead.db import Asset, Base, Finding, InstalledPackage, Org, make_sessionmaker, now
from nimstead.scan import rescan

REFERENCE = Path(__file__).resolve().parents[2] / "docs" / "reference"


def _host(env):
    c = user(env)
    a = enrol(c)
    headers = {"Authorization": f"Bearer {a['agent_key']}"}
    assert c.post("/api/agent/inventory", json=INV, headers=headers).status_code == 200
    return c, a, headers


def test_finding_response_fields_match_reference_and_exported_schemas(env):
    c, _, _ = _host(env)
    schemas = json.loads((REFERENCE / "openapi.json").read_text())["components"]["schemas"]
    documented = set(re.findall(r"`([a-z][a-z0-9_]*)`", (REFERENCE / "findings.md").read_text()))
    full = c.get("/api/findings").json()
    compact = c.get("/api/findings", params={"view": "list"}).json()
    detail = c.get(f"/api/findings/{full[0]['id']}").json()
    groups = c.get("/api/findings/groups").json()
    assert full and compact and groups
    for name, rows in (("FindingRow", full), ("FindingCompact", compact), ("FindingDetail", [detail]), ("FindingGroup", groups)):
        fields = set(schemas[name]["properties"])
        assert fields == set(schemas[name]["required"]) and fields <= documented
        assert not schemas[name]["additionalProperties"]
        assert all(set(row) == fields for row in rows)
    assert c.get("/api/findings/count").json() == {"total": len(full)}
    assert all(len(row["reasons"]) <= 1 for row in compact)
    assert "accepted_until" not in detail
    assert detail["due"] is not None


def test_false_overdue_is_no_filter_and_nothing_is_late_when_just_detected(env):
    c, _, _ = _host(env)
    total = c.get("/api/findings/count").json()
    assert total["total"] > 0
    assert c.get("/api/findings/count", params={"overdue": False}).json() == total
    assert c.get("/api/findings/count", params={"overdue": True}).json() == {"total": 0}
    assert c.get("/api/findings/groups", params={"overdue": True}).json() == []
    assert c.get("/api/findings/count", params={"q": "%"}).json() == total


@pytest.mark.parametrize("changes", [0, 3])
def test_overdue_is_one_rule_in_every_view(env, monkeypatch, changes):
    """The filter is SQL and a row's `due` is Python: held equal on generated findings, across changed deadlines and at the
    exact moment one falls due, in the list, the count, the groups and the CSV."""
    c, a, _ = _host(env)
    t, day, tick = now(), timedelta(days=1), timedelta(microseconds=1)
    monkeypatch.setattr(appmod, "now", lambda: t)
    rng = random.Random(204)  # noqa: S311 - a fixed seed, so a failing set can be rerun
    factory = make_sessionmaker(env)
    with factory() as s:
        asset = s.get(Asset, a["asset_id"])
        policies = [(t - day * 100, {"fix-now": 7}), (t - day * 60, {"fix-now": 21, "next": 10}), (t - day * 20, {"low": 5})][:changes]
        for at, days in policies:
            for again in range(2):  # saved again unchanged: no new rule, so nothing more in the query
                evidence.append(s, asset.org_id, "policy_changed", asset.org_id, {"sla_days": days}).ts = (at + tick * 5 * again).replace(tzinfo=UTC).isoformat()
        assert len(evidence._sla_changes(s, asset.org_id)) == changes
        edges = [t - day * n - d for n in (5, 7, 10, 14, 21, 30, 90, 180) for d in (-tick, timedelta(0), tick)]
        edges += [at + d for at, _ in policies for d in (-tick, timedelta(0), tick)]
        for n in range(600):
            s.add(Finding(org_id=asset.org_id, asset_id=asset.id, ecosystem="PyPI", package=f"p{n % 40}", installed_version="1", vuln_id=f"CVE-2026-8{n:03}",
                          advisory_ids=[], reasons=[], priority=rng.choice(["fix-now", "next", "planned", "low", "unheard-of"]),
                          status=rng.choice(["open"] * 8 + ["accepted", "resolved"]),
                          first_seen=rng.choice(edges) if rng.random() < 0.5 else t - day * rng.uniform(0, 250)))
        s.commit()
    factory.kw["bind"].dispose()
    rows = c.get("/api/findings", params={"limit": 5000}).json()
    late = {r["vuln_id"] for r in rows if r["due"] < t.isoformat()}
    assert any(r["due"] == t.isoformat() for r in rows) and 100 < len(late) < len(rows) - 100
    only = {"overdue": True}
    assert {r["vuln_id"] for r in c.get("/api/findings", params={**only, "limit": 5000}).json()} == late
    assert c.get("/api/findings/count", params=only).json() == {"total": len(late)}
    assert {r["vuln_id"] for r in csv.DictReader(io.StringIO(c.get("/api/findings.csv", params=only).text))} == late
    assert sum(g["findings"] for g in c.get("/api/findings/groups", params={**only, "by": "package"}).json()) == len(late)
    assert c.get("/api/findings", params={**only, "status": "accepted"}).json() == []
    pages = [r["id"] for o in range(0, len(late), 100) for r in c.get("/api/findings", params={**only, "limit": 100, "offset": o}).json()]
    assert len(pages) == len(set(pages)) == len(late)


def test_package_and_vuln_id_match_the_whole_name_and_the_search_finds_part_of_it(env):
    c, a, _ = _host(env)
    factory = make_sessionmaker(env)
    with factory() as s:
        asset = s.get(Asset, a["asset_id"])
        for package, vuln in (("log-core", "CVE-2026-1234"), ("log-core", "CVE-2026-12345"), ("log-core-tool", "CVE-2026-1234")):
            s.add(Finding(org_id=asset.org_id, asset_id=asset.id, ecosystem="npm", package=package, installed_version="1", vuln_id=vuln, advisory_ids=[], reasons=[]))
        s.commit()
    factory.kw["bind"].dispose()

    def listed(**params):
        rows = [(r["package"], r["vuln_id"]) for r in c.get("/api/findings", params=params).json()]
        assert c.get("/api/findings/count", params=params).json() == {"total": len(rows)}
        return sorted(rows)
    assert listed(package="log-core") == [("log-core", "CVE-2026-1234"), ("log-core", "CVE-2026-12345")]
    assert listed(vuln_id="CVE-2026-1234") == [("log-core", "CVE-2026-1234"), ("log-core-tool", "CVE-2026-1234")]
    assert listed(package="log-core", vuln_id="CVE-2026-1234") == [("log-core", "CVE-2026-1234")]
    assert c.get("/api/findings.csv", params={"package": "log-core"}).text.count("\n") == 3  # header + rows
    assert len(listed(q="log-core")) == len(listed(q="cve-2026-1234")) == 3
    for by, param in (("package", "package"), ("vuln", "vuln_id")):  # opening a group lists as many as it counted
        for g in c.get("/api/findings/groups", params={"by": by}).json():
            assert len(listed(**{param: g["key"]}, **({"ecosystem": g["ecosystem"]} if by == "package" else {}))) == g["findings"]


def test_a_resolved_finding_cannot_be_accepted(env):
    """Intended (DECISIONS 137 audit): acceptance is for open findings. Accepting a resolved one dropped a real fix out of the
    evidence pack's resolved counts and time-to-fix, so it is refused and the finding keeps its resolution."""
    c, _, h = _host(env)
    changed = {**INV, "packages": INV["packages"][:2] + [{"ecosystem": "PyPI", "name": "requests", "version": "2.32.4"}]}
    assert c.post("/api/agent/inventory", json=changed, headers=h).status_code == 200
    resolved = c.get("/api/findings", params={"status": "resolved"}).json()[0]
    r = c.post(f"/api/findings/{resolved['id']}/accept", json={"reason": "Documented acceptance contract", "days": 30})
    assert r.status_code == 409
    after = c.get(f"/api/findings/{resolved['id']}").json()
    assert after["status"] == "resolved" and after["resolved_at"] == resolved["resolved_at"]


def test_rescan_commits_the_callers_pending_changes(env):
    """Intended: callers stage writes and ledger entries (a package list, a context change, an SBOM) and rely on
    rescan's commit to land them with the findings they caused."""
    _, a, _ = _host(env)
    factory = make_sessionmaker(env)
    with factory() as s:
        asset = s.get(Asset, a["asset_id"])
        oid = asset.org_id
        s.get(Org, oid).name = "Staged by the caller"
        rescan(s, asset, inventory_received=False)
    with factory() as s:
        assert s.get(Org, oid).name == "Staged by the caller"
    factory.kw["bind"].dispose()


def test_csv_columns_match_reference(env):
    c, _, _ = _host(env)
    factory = make_sessionmaker(env)
    with factory() as s:
        s.scalar(select(Finding)).summary = "=SUM(1,2)"
        s.commit()
    r = c.get("/api/findings.csv")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    assert "nimstead-findings-open.csv" in r.headers["content-disposition"]
    rows = list(csv.reader(io.StringIO(r.text)))
    expected = ["hostname", "package", "installed_version", "fixed_version", "vuln_id", "priority", "score", "cvss", "epss",
                "kev", "status", "first_seen", "last_seen", "resolved_at", "summary", "owner", "runtime", "released", "ce_due"]
    assert rows[0] == expected and len(rows) > 1
    assert any(row[14] == "'=SUM(1,2)" for row in rows[1:])
    assert all(" " in row[11] for row in rows[1:])
    reference = (REFERENCE / "findings.md").read_text()
    assert all(f"`{name}`" in reference for name in expected)
    factory.kw["bind"].dispose()


def test_sqlite_factory_defaults_json_tracking_and_explicit_commit():
    factory = make_sessionmaker("sqlite://")
    engine = factory.kw["bind"]
    try:
        with factory() as s:
            org = Org(name="Original")
            assert org.id is None and org.created is None
            s.add(org)
            s.commit()
            oid = org.id
            assert org.created.tzinfo is None
            org.sla_days["next"] = 1
            s.commit()
            s.expire(org, ["sla_days"])
            assert org.sla_days == {}
            org.sla_days = {"next": 2}
            s.commit()
            org.name = "Uncommitted"
        with factory() as s:
            assert s.get(Org, oid).name == "Original"
            assert s.get(Org, oid).sla_days == {"next": 2}
            assert s.scalar(text("PRAGMA foreign_keys")) == 1
            s.add(InstalledPackage(asset_id="absent", ecosystem="PyPI", name="test", version="1"))
            with pytest.raises(IntegrityError):
                s.flush()
            s.rollback()
        reference = (REFERENCE / "database.md").read_text()
        assert all(f"`{mapper.class_.__name__}`" in reference for mapper in Base.registry.mappers)
    finally:
        engine.dispose()
