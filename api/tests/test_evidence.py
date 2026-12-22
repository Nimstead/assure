import base64
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import threading
import zipfile
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select, update
from sqlalchemy.orm import sessionmaker
from test_api import INV, enrol, user

from nimstead import evidence, keys, slhdsa
from nimstead.db import Finding, LedgerEntry, make_engine, now
from nimstead.verify_pack import fingerprint, verify


def setup_flow(env):
    c = user(env)
    a = enrol(c)
    h = {"Authorization": f"Bearer {a['agent_key']}"}
    c.post("/api/agent/inventory", json=INV, headers=h)
    upgraded = {**INV, "packages": INV["packages"][:2] + [{"ecosystem": "PyPI", "name": "requests", "version": "2.32.4"}]}
    c.post("/api/agent/inventory", json=upgraded, headers=h)
    return c, a


def slh(z):
    """The SLH-DSA half of a format 2 pack's zip, as verify() takes it."""
    return {"slh_sig_b64": z.read("pack.slh-dsa.sig").decode(), "slh_pem": z.read("public_key_slh-dsa.pem")}


def test_ledger_records_lifecycle_and_chain_is_valid(env):
    c, _ = setup_flow(env)
    led = c.get("/api/evidence/ledger").json()
    kinds = [e["kind"] for e in led["entries"]]
    assert led["problems"] == []
    assert kinds.count("inventory_received") == 2
    assert "finding_opened" in kinds and "finding_resolved" in kinds


def test_tampering_is_detected_and_pack_signing_refused(env, tmp_path, monkeypatch):
    monkeypatch.setattr(evidence, "KEY_FILE", tmp_path / "k.pem")
    c, _ = setup_flow(env)
    s = sessionmaker(make_engine(env))()
    s.execute(update(LedgerEntry).where(LedgerEntry.seq == 3).values(data={"vuln_id": "rewritten history"}))
    s.commit()
    assert any("hash mismatch" in p for p in c.get("/api/evidence/ledger").json()["problems"])
    assert c.get("/api/evidence/pack").status_code == 409

    s.execute(update(LedgerEntry).where(LedgerEntry.seq == 3).values(data={}))  # still wrong
    s.commit()
    assert c.get("/api/evidence/pack").status_code == 409


def test_pack_verifies_offline_and_detects_edits(env, tmp_path, monkeypatch):
    monkeypatch.setattr(evidence, "KEY_FILE", tmp_path / "k.pem")
    c, _ = setup_flow(env)
    r = c.get("/api/evidence/pack")
    assert r.status_code == 200 and r.headers["content-type"] == "application/zip"
    z = zipfile.ZipFile(io.BytesIO(r.content))
    assert {"pack.json", "pack.sig", "public_key.pem", "pack.slh-dsa.sig", "public_key_slh-dsa.pem", "README.txt"} == set(z.namelist())
    assert "verify.py" not in z.namelist()  # the checker can't come inside what it checks: a forger would swap it
    body, sig, key = z.read("pack.json"), z.read("pack.sig").decode(), z.read("public_key.pem")
    fp = c.get("/api/evidence/public-key").json()["fingerprint_sha256"]
    assert verify(body, sig, key, fp, **slh(z)) == []
    assert any("no trusted key" in p for p in verify(body, sig, key, **slh(z)))  # fingerprint is mandatory
    assert fp in z.read("README.txt").decode()
    pk = c.get("/api/evidence/public-key").json()  # the verifier is published by the server, pinned by hash beside the key
    script = TestClient(c.app).get("/api/evidence/verify.py")
    assert script.status_code == 200 and hashlib.sha256(script.content).hexdigest() == pk["verifier_sha256"]

    pack = json.loads(body)
    assert pack["metrics"]["resolved"] >= 1
    # one key signs every tenant's packs and org names are free text: the signed body says who the tenant provably is
    assert pack["organisation_id"] and pack["organisation_created"] and pack["verified_domains"] == []
    assert {c["framework"] for c in pack["controls"]} >= {"UK Cyber Essentials", "ISO/IEC 27001:2022", "PCI DSS v4.0.1"}

    forged = body.replace(b'"organisation":"Acme"', b'"organisation":"Acmf"')
    assert forged != body
    assert "signature does not match pack contents or key" in verify(forged, sig, key, fp, **slh(z))

    # a forger re-signs the edited pack with their own key and swaps public_key.pem: caught by the pinned fingerprint
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    k = Ed25519PrivateKey.generate()
    their_pem = k.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    forged_problems = verify(forged, base64.b64encode(k.sign(forged)).decode(), their_pem, fp, **slh(z))
    assert "public key is not the trusted Nimstead key (fingerprint mismatch)" in forged_problems
    assert "signature does not match pack contents or key" not in forged_problems  # the forgery itself is self-consistent

    pack["ledger"]["entries"].pop(1)  # drop an entry, keep signature
    problems = verify(json.dumps(pack).encode(), sig, key, fp, **slh(z))
    assert any("chain broken" in p for p in problems)


def test_sla_metrics(env):
    c, _ = setup_flow(env)
    s = sessionmaker(make_engine(env))()
    org_id = s.scalar(select(Finding.org_id))
    # evaluate 200 days from now: every open finding is past its SLA
    pack = evidence.build_pack(s, org_id, now() - timedelta(days=365), now() + timedelta(days=200))
    m = pack["metrics"]
    assert m["overdue_open"] == s.query(Finding).filter_by(status="open").count() > 0
    statuses = {(x["framework"], x["control"]): x["status"] for x in pack["controls"]}
    assert statuses[("NIST SP 800-53 Rev. 5", "SI-2")] == "not_met"
    assert statuses[("NIST SP 800-53 Rev. 5", "RA-5")] == "met"
    # what the status turns on is said first, so "27/27 within SLA" never reads as the reason for Not met
    si2 = next(x for x in pack["controls"] if x["control"] == "SI-2")["evidence"]
    assert si2.startswith(f"{m['overdue_open']} open findings past SLA; ")
    # Cyber Essentials' 14-day count says what it measures, so it isn't read against "Overdue"
    ce = next(x for x in pack["controls"] if x["framework"] == "UK Cyber Essentials" and x["control"] == "Security update management")["evidence"]
    assert "a different measure from the priority deadlines" in ce


def test_overdue_filter_matches_the_evidence_count(env):
    c, _ = setup_flow(env)
    s = sessionmaker(make_engine(env))()
    org_id = s.scalar(select(Finding.org_id))
    rows = c.get("/api/findings").json()
    assert rows and all(r["due"] for r in rows)  # every open finding has a deadline
    assert c.get("/api/findings", params={"overdue": "true"}).json() == []  # just detected: nothing is late yet
    # Age every open finding by 200 days: the filter and the evidence pack must agree on which are late.
    for f in s.scalars(select(Finding).where(Finding.status == "open")):
        f.first_seen -= timedelta(days=200)
    s.commit()
    pack = evidence.build_pack(s, org_id, now() - timedelta(days=365), now() + timedelta(days=200))  # the ledger's clock, moved the other way
    late = c.get("/api/findings", params={"overdue": "true"}).json()
    assert len(late) == pack["metrics"]["overdue_open"] > 0
    assert c.get(f"/api/findings/{late[0]['id']}").json()["due"] == late[0]["due"]
    assert c.get("/api/findings.csv", params={"overdue": "true"}).text.count("\n") == len(late) + 1  # header + rows


def test_no_activity_is_not_reported_as_met(env, tmp_path, monkeypatch):
    monkeypatch.setattr(evidence, "KEY_FILE", tmp_path / "k.pem")
    c, _ = setup_flow(env)
    s = sessionmaker(make_engine(env))()
    org_id = s.scalar(select(Finding.org_id))
    # A window after the setup's own fix: nothing fixed or changed in it, nothing overdue yet.
    start = now() + timedelta(minutes=1)
    pack = evidence.build_pack(s, org_id, start, start + timedelta(minutes=1))
    statuses = {(x["framework"], x["control"]): x["status"] for x in pack["controls"]}
    for key in (("UK Cyber Essentials", "Security update management"), ("NIST SP 800-53 Rev. 5", "SI-2"),
                ("CIS Controls v8.1", "7.3 / 7.4"), ("SOC 2 (TSC 2017)", "CC8.1")):
        assert statuses[key] == "no_activity", key
    for key in (("NIST SP 800-53 Rev. 5", "RA-5"), ("ISO/IEC 27001:2022", "A.8.8"), ("SOC 2 (TSC 2017)", "CC7.1"), ("NIS2 Directive", "Art. 21(2)(e)")):
        assert statuses[key] in ("met", "not_met"), key  # monitoring controls make a real claim either way
    assert statuses[("PCI DSS v4.0.1", "6.3.3")] == "met"  # "0 critical open > 30 days" is true with no fixes
    # Overdue findings always win: the same controls fail rather than read "no activity".
    late = evidence.build_pack(s, org_id, start, now() + timedelta(days=200))
    assert {(x["framework"], x["control"]): x["status"] for x in late["controls"]}[("NIST SP 800-53 Rev. 5", "SI-2")] == "not_met"
    # A pack carrying the new status still signs and verifies with the published verifier.
    z = zipfile.ZipFile(io.BytesIO(evidence.pack_zip(pack)))
    body, sig, key = z.read("pack.json"), z.read("pack.sig").decode(), z.read("public_key.pem")
    assert b'"no_activity"' in body
    assert verify(body, sig, key, c.get("/api/evidence/public-key").json()["fingerprint_sha256"], **slh(z)) == []


def test_risk_acceptance_is_recorded_and_expires(env):
    c, a = setup_flow(env)
    fid = c.get("/api/findings").json()[0]["id"]
    assert c.post(f"/api/findings/{fid}/accept", json={"reason": "short"}).status_code == 422
    r = c.post(f"/api/findings/{fid}/accept", json={"reason": "Compensating WAF rule in place, ticket SEC-12", "days": 30})
    assert r.json()["status"] == "accepted"
    assert c.get("/api/evidence/ledger").json()["entries"][0]["kind"] == "finding_accepted"

    s = sessionmaker(make_engine(env))()
    s.execute(update(Finding).where(Finding.id == fid).values(accepted_until=now() - timedelta(days=1)))
    s.commit()
    c.post("/api/agent/inventory", json=INV, headers={"Authorization": f"Bearer {a['agent_key']}"})
    assert c.get(f"/api/findings/{fid}").json()["status"] == "open"
    kinds = [e["kind"] for e in c.get("/api/evidence/ledger").json()["entries"]]
    assert "acceptance_expired" in kinds


def test_editing_findings_table_cannot_change_evidence(env):
    c, _ = setup_flow(env)
    s = sessionmaker(make_engine(env))()
    org_id = s.scalar(select(Finding.org_id))
    period = (now() - timedelta(days=365), now() + timedelta(days=200))
    before = evidence.build_pack(s, org_id, *period)["metrics"]
    assert before["overdue_open"] > 0
    # DB-level attacker makes everything look freshly detected and quickly fixed
    s.execute(update(Finding).values(first_seen=now() + timedelta(days=199), resolved_at=now() + timedelta(days=199)))
    s.commit()
    after = evidence.build_pack(s, org_id, *period)["metrics"]
    assert after["overdue_open"] == before["overdue_open"] and after["mttr_days"] == before["mttr_days"]


def test_pack_pins_whole_chain_head(env, tmp_path, monkeypatch):
    c, _ = setup_flow(env)
    s = sessionmaker(make_engine(env))()
    org_id = s.scalar(select(Finding.org_id))
    pack = evidence.build_pack(s, org_id, *evidence.default_period(30))
    last = s.scalar(select(LedgerEntry).order_by(LedgerEntry.seq.desc()).limit(1))
    assert pack["ledger"]["chain_head"] == {"seq": last.seq, "hash": last.hash}


def _rewrite_chain_consistently(s, org_id, from_seq):
    """What a DB-level attacker can do: alter an entry and re-hash everything after it."""
    from nimstead.verify_pack import entry_hash
    rows = s.scalars(select(LedgerEntry).where(LedgerEntry.org_id == org_id).order_by(LedgerEntry.seq)).all()
    prev = None
    for e in rows:
        if e.seq >= from_seq:
            if e.seq == from_seq:
                e.data = {**e.data, "vuln_id": "nothing to see"}
            e.prev_hash = prev
            e.hash = entry_hash(evidence.entry_dict(e))
        prev = e.hash
    s.commit()


def test_without_checkpoint_consistent_rewrite_is_invisible(env):
    setup_flow(env)
    s = sessionmaker(make_engine(env))()
    org_id = s.scalar(select(Finding.org_id))
    _rewrite_chain_consistently(s, org_id, 3)
    assert evidence.verify_chain(s, org_id) == []  # documents why checkpoints exist


def test_checkpoint_detects_rewrite(env):
    c, _ = setup_flow(env)
    s = sessionmaker(make_engine(env))()
    org_id = s.scalar(select(Finding.org_id))
    cp = evidence.checkpoint(s, org_id)
    assert evidence.checkpoint(s, org_id) == cp  # idempotent while head unchanged
    _rewrite_chain_consistently(s, org_id, 3)
    assert any("ledger rewritten" in p for p in evidence.verify_chain(s, org_id))
    assert c.get("/api/evidence/pack").status_code == 409


def test_checkpoint_detects_truncation(env):
    from sqlalchemy import delete
    c, _ = setup_flow(env)
    s = sessionmaker(make_engine(env))()
    org_id = s.scalar(select(Finding.org_id))
    cp = evidence.checkpoint(s, org_id)
    s.execute(delete(LedgerEntry).where(LedgerEntry.seq >= cp["seq"] - 1))
    s.commit()
    assert any("truncated" in p for p in evidence.verify_chain(s, org_id))


def test_the_offline_verifier_catches_a_ledger_cut_off_after_its_last_checkpoint(env):
    """Deleting the newest entries leaves a consistent chain: only the signed checkpoint past its end shows they existed."""
    from sqlalchemy import delete
    setup_flow(env)
    s = sessionmaker(make_engine(env))()
    org_id = s.scalar(select(Finding.org_id))
    cp = evidence.checkpoint(s, org_id)
    s.execute(delete(LedgerEntry).where(LedgerEntry.seq >= cp["seq"] - 1))
    s.commit()
    z = zipfile.ZipFile(io.BytesIO(evidence.pack_zip(evidence.build_pack(s, org_id, *evidence.default_period(90)))))
    body, sig, key = z.read("pack.json"), z.read("pack.sig").decode(), z.read("public_key.pem")
    assert any("past the ledger's head" in p for p in verify(body, sig, key, fingerprint(key, z.read("public_key_slh-dsa.pem")), **slh(z)))


def test_pack_carries_checkpoints_and_verifier_checks_them(env):
    c, _ = setup_flow(env)
    r = c.get("/api/evidence/pack")  # takes a checkpoint first
    z = zipfile.ZipFile(io.BytesIO(r.content))
    body, sig, key = z.read("pack.json"), z.read("pack.sig").decode(), z.read("public_key.pem")
    fp = c.get("/api/evidence/public-key").json()["fingerprint_sha256"]
    pack = json.loads(body)
    assert pack["ledger"]["checkpoints"] and verify(body, sig, key, fp, **slh(z)) == []
    cp = pack["ledger"]["checkpoints"][-1]
    entry = next(e for e in pack["ledger"]["entries"] if e["seq"] == cp["seq"])
    entry["hash"] = "0" * 64
    assert any("checkpoint" in p for p in verify(json.dumps(pack).encode(), sig, key, fp, **slh(z)))


def test_control_evidence_is_plain_text():
    """No Python reprs (dicts, None) leak into what auditors read."""
    from collections import defaultdict

    from nimstead import evidence
    m = defaultdict(int, mttr_days=None)
    for c in evidence._controls(m, evidence.SLA_DAYS):
        assert "None" not in c["evidence"] and "{" not in c["evidence"], c
        if c["control"] == "CC8.1":
            assert "does not prove execution, health checks or rollback" in c["evidence"]


def test_org_sla_and_new_framework_mappings_are_in_the_pack(env):
    from test_api import INV, enrol, user
    c = user(env)
    a = enrol(c)
    assert c.patch("/api/settings", json={"sla_days": {"fix-now": 7, "next": 21}}).status_code == 200  # in force before detection
    assert c.get("/api/settings").json()["sla_days"] == {"fix-now": 7, "next": 21, "planned": 90, "low": 180}
    c.post("/api/agent/inventory", json=INV, headers={"Authorization": f"Bearer {a['agent_key']}"})
    pack = c.get("/api/evidence/report").json()
    assert pack["sla_days"]["fix-now"] == 7 and {r["sla_days"] for r in pack["findings"] if r["priority"] == "fix-now"} == {7}
    c.patch("/api/settings", json={"sla_days": {"fix-now": 365}})  # relaxed after detection: those findings keep 7
    pack = c.get("/api/evidence/report").json()
    assert pack["sla_days"]["fix-now"] == 365 and {r["sla_days"] for r in pack["findings"] if r["priority"] == "fix-now"} == {7}
    controls = {(x["framework"], x["control"]): x for x in pack["controls"]}
    assert {("SOC 2 (TSC 2017)", "CC7.1"), ("SOC 2 (TSC 2017)", "CC8.1"), ("NIS2 Directive", "Art. 21(2)(e)")} <= set(controls)
    si2 = controls[("NIST SP 800-53 Rev. 5", "SI-2")]["evidence"]
    assert "in force when each was detected" in si2 and "fix now 365 days" in si2 and "changed 2 times" in si2
    assert "from the vendor's release date" in controls[("PCI DSS v4.0.1", "6.3.3")]["evidence"]
    for bad in ({"fix-now": 0}, {"fix-now": 400}, {"urgent": 5}):
        assert c.patch("/api/settings", json={"sla_days": bad}).status_code == 422


def test_concurrent_appends_queue_instead_of_colliding(env):
    """Two writers (API workers, the feeds process) appending to one org's chain at once both land, in order. The org row
    lock is PostgreSQL's; SQLite serialises writers itself, so there it only checks the chain stays whole."""
    import threading

    from nimstead.db import Org
    mk = sessionmaker(make_engine(env), expire_on_commit=False)
    with mk() as s:
        org = Org(name="o")
        s.add(org)
        s.commit()
    errors = []

    def writer(n):
        for i in range(25):
            try:
                with mk() as s:
                    evidence.append(s, org.id, "test", f"{n}-{i}", {})
                    s.commit()
            except Exception as e:  # noqa: BLE001  any failure is the bug
                errors.append(e)
    if not env.startswith("postgresql"):
        writer(0)
    else:
        ts = [threading.Thread(target=writer, args=(n,)) for n in range(4)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
    with mk() as s:
        assert not errors and evidence.verify_chain(s, org.id) == []


def test_evidence_page_checks_new_entries_and_a_moved_anchor_forces_a_full_check(env):
    c, _ = setup_flow(env)
    s = sessionmaker(make_engine(env))()
    org_id = s.scalar(select(Finding.org_id))
    evidence.checkpoint(s, org_id)
    led = c.get("/api/evidence/ledger").json()
    assert led["problems"] == [] and led["total"] == s.scalar(select(func.count()).select_from(LedgerEntry))
    _rewrite_chain_consistently(s, org_id, 3)  # changes every later stored hash, the anchor's too
    assert any("ledger rewritten" in p for p in c.get("/api/evidence/ledger").json()["problems"])


def test_a_pack_always_checks_the_whole_chain_and_the_page_follows(env):
    c, _ = setup_flow(env)
    s = sessionmaker(make_engine(env))()
    org_id = s.scalar(select(Finding.org_id))
    assert c.get("/api/evidence/ledger").json()["problems"] == []
    s.execute(update(LedgerEntry).where(LedgerEntry.org_id == org_id, LedgerEntry.seq == 2).values(data={"edited": True}))
    s.commit()
    assert c.get("/api/evidence/pack").status_code == 409  # signing re-reads every row
    assert any("hash mismatch" in p for p in c.get("/api/evidence/ledger").json()["problems"])  # and the page now does too


def test_the_report_counts_the_period_without_loading_it(env):
    c, _ = setup_flow(env)
    s = sessionmaker(make_engine(env))()
    org_id = s.scalar(select(Finding.org_id))
    evidence.checkpoint(s, org_id)
    full = evidence.build_pack(s, org_id, *evidence.default_period(30))["ledger"]
    page = evidence.build_pack(s, org_id, *evidence.default_period(30), with_entries=False)
    counted = page["ledger"]
    assert len(full["checkpoints"]) == 1 and counted["checkpoints"] == [] and "earlier_keys" not in page  # the page shows neither
    assert counted["entries"] == len(full["entries"]) > 0 and counted["head_hash"] == full["head_hash"]
    assert c.get("/api/evidence/report", params={"days": 30}).json()["ledger"]["entries"] == counted["entries"]
    report = c.get("/api/evidence/report", params={"days": 30}).json()
    summary = c.get("/api/evidence/report", params={"days": 30, "summary": True}).json()
    assert "assets" in report and "findings" in report
    assert "assets" not in summary and "findings" not in summary
    assert isinstance(summary["ledger"]["entries"], int)
    assert summary["ledger"]["entries"] == report["ledger"]["entries"]
    assert {"metrics", "controls", "period", "ledger"} <= summary.keys()



def test_an_unchanged_inventory_is_written_once_a_day(env):
    """Hourly agents must not add 24 ledger rows a host a day: a changed inventory is written at once, the same one daily."""
    from nimstead.db import Asset
    c = user(env)
    a = enrol(c)
    h = {"Authorization": f"Bearer {a['agent_key']}"}

    def receipts():
        return [e for e in c.get("/api/evidence/ledger", params={"limit": 1000}).json()["entries"] if e["kind"] == "inventory_received"]
    for _ in range(3):
        c.post("/api/agent/inventory", json=INV, headers=h)
    assert len(receipts()) == 1
    changed = {**INV, "packages": INV["packages"][:2]}
    c.post("/api/agent/inventory", json=changed, headers=h)
    assert len(receipts()) == 2  # a change is on the record at once
    s = sessionmaker(make_engine(env))()
    s.execute(update(Asset).values(inventory_logged_at=now() - timedelta(days=1, minutes=1)))
    s.commit()
    c.post("/api/agent/inventory", json=changed, headers=h)
    assert len(receipts()) == 3  # and the same one again after a day


def test_evidence_reference_names_emitted_fixed_fields(env):
    """New fixed response fields must remain discoverable in the evidence reference."""
    c, _ = setup_flow(env)
    reference = (Path(__file__).resolve().parents[2] / "docs/reference/evidence-format.md").read_text()
    names = set(re.findall(r"`([a-z][a-z0-9_]*)`", reference))
    report = c.get("/api/evidence/report").json()
    assert set(report) <= names
    assert set(report["metrics"]) <= names
    assert set(report["ledger"]) <= names
    for control in report["controls"]:
        assert set(control) <= names
    for finding in report["findings"]:
        assert set(finding) <= names
    assert set(c.get("/api/evidence/public-key").json()) <= names


def test_evidence_status_is_current_but_resolution_is_limited_by_period(env):
    """The reference must distinguish current status from period-limited lifecycle dates."""
    c, _ = setup_flow(env)
    s = sessionmaker(make_engine(env))()
    finding = s.scalar(select(Finding).where(Finding.status == "resolved"))
    assert finding is not None
    report_end = now() + timedelta(minutes=1)
    s.execute(update(LedgerEntry).where(LedgerEntry.subject == finding.id,
                                      LedgerEntry.kind == "finding_resolved")
              .values(ts=(report_end + timedelta(days=1)).isoformat()))
    s.commit()
    pack = evidence.build_pack(s, finding.org_id, report_end - timedelta(days=90), report_end)
    row = next(row for row in pack["findings"] if row["vuln_id"] == finding.vuln_id and row["package"] == finding.package)
    assert row["status"] == "resolved"
    assert row["resolved_at"] is None


def test_basis_describes_resolution_without_assuming_a_package_update(env):
    c, _ = setup_flow(env)
    basis = c.get("/api/evidence/report").json()["basis"]
    assert "agent, SBOM and external-scan observations" in basis
    assert "Resolution can reflect changes in observations or advisory data" in basis
    assert "first inventory showing a fixed version" not in basis


class FakeS3:
    def __init__(self):
        self.objects, self.gets = {}, 0

    def put_object(self, Bucket, Key, Body, **k):
        self.objects[Key] = Body

    def list_objects_v2(self, Bucket, Prefix, ContinuationToken=None):
        names = sorted(k for k in self.objects if k.startswith(Prefix))
        start = int(ContinuationToken or 0)
        return {"Contents": [{"Key": k} for k in names[start:start + 2]], "IsTruncated": start + 2 < len(names),
                "NextContinuationToken": str(start + 2)}

    def get_object(self, Bucket, Key):
        self.gets += 1
        return {"Body": io.BytesIO(self.objects[Key])}


def test_the_hourly_checkpoint_reads_only_the_newest_one_from_s3(env, monkeypatch):
    from nimstead import keys
    s3 = FakeS3()
    monkeypatch.setenv("NIMSTEAD_CHECKPOINT_S3", "s3://bucket/cp")
    monkeypatch.setattr(keys, "_s3", lambda: s3)
    c = user(env)
    s = sessionmaker(make_engine(env))()
    org = s.scalar(select(LedgerEntry.org_id))
    for _ in range(5):  # five hours of activity: five checkpoints, paged two at a time
        c.post("/api/enroll-tokens")
        evidence.checkpoint(s, org)
    s3.gets = 0
    assert evidence.checkpoint(s, org)["seq"] == s.scalar(select(func.max(LedgerEntry.seq)))  # unchanged head: the newest is returned
    assert s3.gets == 1 and len(s3.objects) == 5
    assert evidence.verify_chain(s, org) == []


def test_a_resolved_finding_cannot_be_accepted(env):
    # accepting a fixed finding would drop a real fix out of the pack's resolved counts and time-to-fix
    c, _ = setup_flow(env)
    fid = c.get("/api/findings").json()[0]["id"]
    s = sessionmaker(make_engine(env))()
    s.execute(update(Finding).where(Finding.id == fid).values(status="resolved", resolved_at=now()))
    s.commit()
    r = c.post(f"/api/findings/{fid}/accept", json={"reason": "Compensating WAF rule in place, ticket SEC-12", "days": 30})
    assert r.status_code == 409 and "resolved" in r.json()["detail"]
    assert c.get(f"/api/findings/{fid}").json()["status"] == "resolved"


def test_a_reopened_finding_is_timed_from_its_return(env):
    # resolved months ago, back now: the pack and the due date count from its return, not its first detection
    c, a = setup_flow(env)  # requests' findings opened, then resolved by the upgrade
    s = sessionmaker(make_engine(env))()
    s.execute(update(Finding).where(Finding.status == "resolved").values(first_seen=now() - timedelta(days=200)))
    s.commit()
    c.post("/api/agent/inventory", json=INV, headers={"Authorization": f"Bearer {a['agent_key']}"})  # the old version is back
    entries = c.get("/api/evidence/ledger?limit=200").json()["entries"]
    back = {e["subject"]: e["ts"] for e in entries if e["kind"] == "finding_reopened"}
    first = {e["subject"]: e["ts"] for e in entries if e["kind"] == "finding_opened"}
    fid = next(iter(back))
    s.expire_all()
    f = s.get(Finding, fid)
    assert f.status == "open" and f.first_seen > now() - timedelta(minutes=5)  # due from its return, not 200 days ago
    pack = evidence.build_pack(s, f.org_id, now() - timedelta(days=30), now() + timedelta(minutes=1))
    row = next(r for r in pack["findings"] if r["vuln_id"] == f.vuln_id and r["package"] == f.package and r["status"] == "open")
    assert row["first_seen"] == datetime.fromisoformat(back[fid]).replace(tzinfo=None).isoformat() != datetime.fromisoformat(first[fid]).replace(tzinfo=None).isoformat()


def test_checkpoints_already_read_from_s3_are_not_fetched_again(env, monkeypatch):
    """Object lock means a checkpoint never changes: fetching every one again took a request per hour of history per pack."""
    from nimstead import keys
    s3 = FakeS3()
    monkeypatch.setenv("NIMSTEAD_CHECKPOINT_S3", "s3://bucket/cp")
    monkeypatch.setattr(keys, "_s3", lambda: s3)
    c = user(env)
    s = sessionmaker(make_engine(env))()
    org = s.scalar(select(LedgerEntry.org_id))
    for _ in range(3):
        c.post("/api/enroll-tokens")
        evidence.checkpoint(s, org)
    assert len(evidence.load_checkpoints(org)) == 3
    c.post("/api/enroll-tokens")
    evidence.checkpoint(s, org)
    s3.gets = 0
    assert [cp["seq"] for cp in evidence.load_checkpoints(org)] == sorted(json.loads(b)["seq"] for b in s3.objects.values())
    assert s3.gets == 1  # only the new one


def test_signed_packs_are_capped_per_person_per_hour(env, tmp_path, monkeypatch):
    """Audit: each pack holds the period's whole ledger in memory and stores a checkpoint; a read token could loop it.
    Per person, so one member can't use up the auditor's packs."""
    from nimstead.app import EVIDENCE_PACKS_PER_HOUR
    from nimstead.db import AuthFailure, User
    monkeypatch.setattr(evidence, "KEY_FILE", tmp_path / "k.pem")
    c, _ = setup_flow(env)
    s = sessionmaker(make_engine(env))()
    org_id = s.scalar(select(Finding.org_id))
    user_id = s.scalar(select(User.id).where(User.org_id == org_id))
    s.add_all(AuthFailure(key="evidence-pack:" + user_id) for _ in range(EVIDENCE_PACKS_PER_HOUR - 1))
    s.commit()
    assert c.get("/api/evidence/pack").status_code == 200
    r = c.get("/api/evidence/pack")
    assert r.status_code == 429 and "evidence packs an hour" in r.json()["detail"]
    assert c.get("/api/evidence/report?summary=true").status_code == 200  # the Evidence page itself isn't capped


def cli(folder, *args):
    """The published verifier, run as an auditor runs it."""
    return subprocess.run([sys.executable, "-I", evidence.verify_pack.__file__, "pack.json", "pack.sig", "public_key.pem", *args],
                          cwd=folder, capture_output=True, text=True)


@pytest.mark.parametrize("flag", ["--slh-sig", "--slh-key", "--expect-fingerprint"])
def test_the_verifier_says_which_flag_lacks_a_value(tmp_path, flag):
    run = cli(tmp_path, flag)
    assert run.returncode == 2 and f"{flag} needs a value" in run.stderr and "Traceback" not in run.stderr


def test_a_pack_is_signed_with_ed25519_and_slh_dsa_and_needs_both(env, tmp_path):
    """DECISIONS 174: a quantum computer that forges Ed25519 still can't forge the hash-based half."""
    from cryptography.hazmat.primitives import serialization
    c, _ = setup_flow(env)
    z = zipfile.ZipFile(io.BytesIO(c.get("/api/evidence/pack").content))
    body, sig, key, both = z.read("pack.json"), z.read("pack.sig").decode(), z.read("public_key.pem"), slh(z)
    pk = c.get("/api/evidence/public-key").json()
    fp = pk["fingerprint_sha256"]
    assert pk["slh_pem"].encode() == both["slh_pem"] and fp == fingerprint(key, both["slh_pem"]) != fingerprint(key)
    pack = json.loads(body)
    assert pack["format"] == "nimstead-evidence/2" and "Ed25519 and SLH-DSA-SHA2-192s" in pack["basis"]
    readme = z.read("README.txt").decode()
    assert fp in readme and "--slh-key public_key_slh-dsa.pem" in readme and "-sigfile pack.slh-dsa.sig.bin" in readme
    assert verify(body, sig, key, fp, **both) == []
    z.extractall(tmp_path)
    run = cli(tmp_path, "--slh-sig", "pack.slh-dsa.sig", "--slh-key", "public_key_slh-dsa.pem", "--expect-fingerprint", fp)
    assert run.returncode == 0 and "Signed with Ed25519 and SLH-DSA-SHA2-192s (quantum-safe)" in run.stdout, run.stdout
    run = cli(tmp_path, "--expect-fingerprint", fp)
    assert run.returncode == 1 and "signed with SLH-DSA too" in run.stdout

    # each half is required, and must be right
    assert any("signed with SLH-DSA too" in p for p in verify(body, sig, key, fp))
    flipped = bytearray(base64.b64decode(both["slh_sig_b64"]))
    flipped[100] ^= 1
    bad = "SLH-DSA signature does not match pack contents or key"
    assert bad in verify(body, sig, key, fp, base64.b64encode(flipped).decode(), both["slh_pem"])
    assert bad in verify(body, sig, key, fp, "not base64!", both["slh_pem"])
    # a forger's own SLH-DSA key makes a self-consistent pack, caught by the pinned fingerprint
    sk, theirs = slhdsa.slh_keygen()
    problems = verify(body, sig, key, fp, base64.b64encode(slhdsa.slh_sign(sk, body)).decode(), slhdsa.public_pem(theirs))
    assert "public key is not the trusted Nimstead key (fingerprint mismatch)" in problems and bad not in problems
    # an edit re-signed with the real Ed25519 key alone, as a quantum computer would allow, fails on SLH-DSA...
    ed = serialization.load_pem_private_key(evidence.KEY_FILE.read_bytes(), None)
    forged = body.replace(b'"organisation":"Acme"', b'"organisation":"Acmf"')
    assert forged != body and verify(forged, base64.b64encode(ed.sign(forged)).decode(), key, fp, **both) == [bad]
    # ...and relabelled as format 1 it can't borrow the pair's fingerprint, with or without the SLH-DSA files
    downgraded = forged.replace(b'"format":"nimstead-evidence/2"', b'"format":"nimstead-evidence/1"')
    resigned = base64.b64encode(ed.sign(downgraded)).decode()
    assert downgraded != forged
    assert "public key is not the trusted Nimstead key (fingerprint mismatch)" in verify(downgraded, resigned, key, fp)
    assert bad in verify(downgraded, resigned, key, fp, **both)


def test_a_format_1_pack_still_verifies_and_says_it_is_not_quantum_safe(env, tmp_path, monkeypatch):
    c, _ = setup_flow(env)
    monkeypatch.setattr(evidence, "slh_key", lambda: None)  # as a 0.16 server, or Vault without an SLH-DSA key
    z = zipfile.ZipFile(io.BytesIO(c.get("/api/evidence/pack").content))
    assert set(z.namelist()) == {"pack.json", "pack.sig", "public_key.pem", "README.txt"}
    pk = c.get("/api/evidence/public-key").json()
    assert "slh_pem" not in pk and pk["fingerprint_sha256"] == fingerprint(z.read("public_key.pem"))
    pack = json.loads(z.read("pack.json"))
    assert pack["format"] == "nimstead-evidence/1" and pack["basis"].endswith("This pack is signed with Ed25519.")
    assert "slh" not in z.read("README.txt").decode().lower()
    z.extractall(tmp_path)
    run = cli(tmp_path, "--expect-fingerprint", pk["fingerprint_sha256"])
    assert run.returncode == 0 and "Signed with Ed25519 only (not quantum-safe)" in run.stdout, run.stdout


def test_a_pack_from_before_the_upgrade_verifies_with_the_published_ed25519_fingerprint(env, tmp_path, monkeypatch):
    c, _ = setup_flow(env)
    with monkeypatch.context() as m:  # made by the 0.16 server
        m.setattr(evidence, "slh_key", lambda: None)
        old = c.get("/api/evidence/pack").content
    pk = c.get("/api/evidence/public-key").json()  # the upgraded server, co-signing now
    assert "slh_pem" in pk and pk["fingerprint_ed25519_sha256"] != pk["fingerprint_sha256"]
    zipfile.ZipFile(io.BytesIO(old)).extractall(tmp_path)
    assert cli(tmp_path, "--expect-fingerprint", pk["fingerprint_sha256"]).returncode == 1  # the pair's never fits a format 1 pack
    run = cli(tmp_path, "--expect-fingerprint", pk["fingerprint_ed25519_sha256"])
    assert run.returncode == 0 and "Signed with Ed25519 only (not quantum-safe)" in run.stdout, run.stdout


def test_concurrent_first_uses_make_one_whole_slh_dsa_key(env):
    got = []
    threads = [threading.Thread(target=lambda: got.append(evidence.slh_key())) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(got) == 4 and len(set(got)) == 1 and len(got[0]) == slhdsa.SLH_SK_BYTES
    assert [f.name for f in evidence.SLH_KEY_FILE.parent.iterdir() if "slh" in f.name] == [evidence.SLH_KEY_FILE.name]
    if os.name != "nt":
        assert evidence.SLH_KEY_FILE.stat().st_mode & 0o777 == 0o600
    evidence.SLH_KEY_FILE.write_text("AAAA\n")  # never a short or foreign key
    with pytest.raises(ValueError):
        evidence.slh_key()


def at(m, when):
    """Pin evidence's clock (UTC) to when, through monkeypatch context m."""
    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return when if tz else when.replace(tzinfo=None)
    m.setattr(evidence, "datetime", Clock)


def test_the_first_checkpoint_of_each_utc_day_is_signed_with_slh_dsa_too(env, monkeypatch):
    from datetime import UTC
    c, _ = setup_flow(env)
    s = sessionmaker(make_engine(env))()
    org = s.scalar(select(LedgerEntry.org_id))
    made = []
    with monkeypatch.context() as m:
        for when in ("2026-12-01T23:59:58", "2026-12-01T23:59:59", "2026-12-02T00:00:00", "2026-12-02T09:00:00"):
            c.post("/api/enroll-tokens")  # a new entry, so a new checkpoint
            at(m, datetime.fromisoformat(when).replace(tzinfo=UTC))
            made.append(evidence.checkpoint(s, org))
    assert ["slh_sig" in cp for cp in made] == [True, False, True, False]
    assert all(evidence.checkpoint_valid(cp) for cp in made) and evidence.verify_chain(s, org) == []
    assert evidence.build_pack(s, org, *evidence.default_period(90))["ledger"]["quantum_safe_from"] == made[0]["seq"]

    # the server's own check catches a corrupted or a removed SLH-DSA half (the offline verifier: the next test)
    f = evidence._cp_file(org)
    good = f.read_text()
    lines = [json.loads(ln) for ln in good.splitlines()]
    flipped = bytearray(base64.b64decode(lines[2]["slh_sig"]))
    flipped[7] ^= 1
    lines[2]["slh_sig"] = base64.b64encode(flipped).decode()
    f.write_text("".join(json.dumps(cp) + "\n" for cp in lines))
    assert f"checkpoint at seq {made[2]['seq']}: bad signature" in evidence.verify_chain(s, org)
    del lines[2]["slh_sig"]
    f.write_text("".join(json.dumps(cp) + "\n" for cp in lines))
    assert any("SLH-DSA signature (removed)" in p for p in evidence.verify_chain(s, org))
    f.write_text(good)
    assert evidence.verify_chain(s, org) == []


def ed_only(org, seq_hash, when):
    """Append the Ed25519-only checkpoint an older server (0.16) writes, signed with this server's Ed25519 key."""
    body = {"org_id": org, "seq": seq_hash[0], "hash": seq_hash[1], "ts": when}
    cp = {**body, "sig": base64.b64encode(evidence.signing_key().sign(evidence.canonical(body))).decode()}
    with open(evidence._cp_file(org), "a") as f:
        f.write(json.dumps(cp) + "\n")


def test_a_day_whose_first_checkpoint_missed_slh_dsa_is_co_signed_later_that_day(env, monkeypatch):
    """A rollback to 0.16 across midnight, or an old replica, writes the day's first checkpoint Ed25519-only: the next
    one that day is co-signed, so the day isn't reported as tampered with (and packs aren't refused for ever)."""
    from datetime import UTC
    c, _ = setup_flow(env)
    s = sessionmaker(make_engine(env))()
    org = s.scalar(select(LedgerEntry.org_id))
    with monkeypatch.context() as m:
        at(m, datetime(2026, 12, 1, 9, tzinfo=UTC))
        assert "slh_sig" in evidence.checkpoint(s, org)
        c.post("/api/enroll-tokens")
        head = s.scalar(select(LedgerEntry).where(LedgerEntry.org_id == org).order_by(LedgerEntry.seq.desc()).limit(1))
        ed_only(org, (head.seq, head.hash), "2026-12-02T00:30:00+00:00")
        assert any("2026-12-02" in p for p in evidence.verify_chain(s, org))  # until the day has a composite one
        c.post("/api/enroll-tokens")
        at(m, datetime(2026, 12, 2, 1, tzinfo=UTC))
        assert "slh_sig" in evidence.checkpoint(s, org)  # today had none: co-signed though not the day's first
        c.post("/api/enroll-tokens")
        at(m, datetime(2026, 12, 2, 2, tzinfo=UTC))
        assert "slh_sig" not in evidence.checkpoint(s, org)  # and only once
    assert evidence.verify_chain(s, org) == []


def test_once_checkpoints_are_co_signed_a_missing_slh_dsa_signer_is_an_error(env, monkeypatch):
    """A Vault SLH-DSA key deleted or renamed must not quietly turn checkpoints back into Ed25519-only ones."""
    from datetime import UTC
    c, _ = setup_flow(env)
    s = sessionmaker(make_engine(env))()
    org = s.scalar(select(LedgerEntry.org_id))
    with monkeypatch.context() as m:
        at(m, datetime(2026, 12, 1, 9, tzinfo=UTC))
        assert "slh_sig" in evidence.checkpoint(s, org)
        c.post("/api/enroll-tokens")
        at(m, datetime(2026, 12, 2, 9, tzinfo=UTC))
        m.setattr(evidence, "slh_signer", lambda: None)
        with pytest.raises(keys.KeyError_, match="SLH-DSA"):
            evidence.checkpoint(s, org)
    assert evidence.verify_chain(s, org) == []  # nothing was written


def test_the_offline_verifier_flags_a_day_whose_slh_dsa_signatures_were_removed(env, monkeypatch):
    from datetime import UTC

    from cryptography.hazmat.primitives import serialization
    c, _ = setup_flow(env)
    s = sessionmaker(make_engine(env))()
    org = s.scalar(select(LedgerEntry.org_id))
    with monkeypatch.context() as m:
        for when in ("2026-12-01T09:00:00", "2026-12-02T09:00:00"):
            c.post("/api/enroll-tokens")
            at(m, datetime.fromisoformat(when).replace(tzinfo=UTC))
            evidence.checkpoint(s, org)
    z = zipfile.ZipFile(io.BytesIO(c.get("/api/evidence/pack").content))
    pack, key, both = json.loads(z.read("pack.json")), z.read("public_key.pem"), slh(z)
    fp = c.get("/api/evidence/public-key").json()["fingerprint_sha256"]
    cps = [cp for cp in pack["ledger"]["checkpoints"] if cp["ts"].startswith("2026-12-02")]
    assert len(cps) == 1 and "slh_sig" in cps[0]
    del cps[0]["slh_sig"]  # re-signed by the pack's own keys, so only the day check can see it
    edited = evidence.canonical(pack)
    ed = serialization.load_pem_private_key(evidence.KEY_FILE.read_bytes(), None)
    sigs = (base64.b64encode(ed.sign(edited)).decode(), base64.b64encode(slhdsa.slh_sign(evidence.slh_key(), edited)).decode())
    assert any("2026-12-02" in p and "SLH-DSA signature (removed)" in p for p in verify(edited, sigs[0], key, fp, sigs[1], both["slh_pem"]))


def test_the_offline_verifier_checks_each_composite_checkpoint(env, tmp_path):
    from cryptography.hazmat.primitives import serialization
    c, _ = setup_flow(env)
    z = zipfile.ZipFile(io.BytesIO(c.get("/api/evidence/pack").content))  # its checkpoint is the day's first: composite
    body, sig, key, both = z.read("pack.json"), z.read("pack.sig").decode(), z.read("public_key.pem"), slh(z)
    fp = c.get("/api/evidence/public-key").json()["fingerprint_sha256"]
    pack = json.loads(body)
    cps = pack["ledger"]["checkpoints"]
    assert len(cps) == 1 and "slh_sig" in cps[0] and pack["ledger"]["quantum_safe_from"] == cps[0]["seq"]
    assert verify(body, sig, key, fp, **both) == []
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    from nimstead.verify_pack import checkpoint_signed
    assert not checkpoint_signed(load_pem_public_key(key), cps[0], ())  # co-signed: no SLH-DSA key, no pass
    # an auditor's verifier must reach the same verdict on a checkpoint whose SLH-DSA half was altered, then re-signed
    ed = serialization.load_pem_private_key(evidence.KEY_FILE.read_bytes(), None)
    sk = evidence.slh_key()
    cps[0]["slh_sig"] = base64.b64encode(bytes(slhdsa.SLH_SIG_BYTES)).decode()
    edited = evidence.canonical(pack)
    resign = (base64.b64encode(ed.sign(edited)).decode(), base64.b64encode(slhdsa.slh_sign(sk, edited)).decode())
    assert verify(edited, resign[0], key, fp, resign[1], both["slh_pem"]) == [f"checkpoint at seq {cps[0]['seq']}: bad signature"]


def test_a_pack_from_before_the_first_composite_checkpoint_has_none(env, monkeypatch):
    c, _ = setup_flow(env)
    s = sessionmaker(make_engine(env))()
    org = s.scalar(select(LedgerEntry.org_id))
    with monkeypatch.context() as m:
        m.setattr(evidence, "slh_key", lambda: None)  # checkpoints from before 0.17
        assert "slh_sig" not in evidence.checkpoint(s, org)
    pack = evidence.build_pack(s, org, *evidence.default_period(90))
    assert pack["ledger"]["checkpoints"] and pack["ledger"]["quantum_safe_from"] is None
