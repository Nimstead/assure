"""Cyber Essentials counted from the vendor's release date (tasks/spec-release-clock.md)."""
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import sessionmaker
from test_api import enrol, user

from nimstead import evidence
from nimstead.db import Advisory, Asset, Finding, make_engine

END = datetime(2026, 12, 1, 12)  # the period's end in every test here: a fixed day, so dates read plainly
START = END - timedelta(days=90)
WIN = "Windows 11 Version 24H2"


def fleet(env):
    """One organisation with one host and no findings."""
    enrol(user(env))
    s = sessionmaker(make_engine(env))()
    return s, s.scalar(select(Asset))


def advisory(s, aid, released, eco="Windows", package=WIN):
    """An MSRC row as feeds.sync_msrc stores it, with its release date."""
    s.merge(Advisory(id=aid, ecosystem=eco, package=package, record={
        "id": aid, "database_specific": {"released": released},
        "affected": [{"package": {"ecosystem": eco, "name": package}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "10.0.26100.2"}]}]}]}))


def finding(s, asset, vuln, opened, *, closed=None, back=None, ids=(), eco="Windows", package=WIN, cvss=8.0, kev=False,
            fixed="10.0.26100.2", priority="next"):
    """A finding and its ledger history at chosen times: opened, then optionally resolved (closed) and reopened (back)."""
    f = Finding(org_id=asset.org_id, asset_id=asset.id, ecosystem=eco, package=package, installed_version="10.0.26100.1", vuln_id=vuln,
                advisory_ids=list(ids), fixed_version=fixed, cvss=cvss, kev=kev, priority=priority, reasons=[], first_seen=back or opened,
                status="resolved" if closed and not back else "open", resolved_at=closed if closed and not back else None)
    s.add(f)
    s.flush()
    for kind, ts in (("finding_opened", opened), ("finding_resolved", closed), ("finding_reopened", back)):
        if ts:  # the pack reads times from the ledger, so the entry's own time is set to the one the test means
            evidence.append(s, asset.org_id, kind, f.id, {}).ts = ts.replace(tzinfo=UTC).isoformat()
    s.commit()
    return f


def pack(s, asset):
    return evidence.build_pack(s, asset.org_id, START, END)


def row(p, vuln):
    return next(r for r in p["findings"] if r["vuln_id"] == vuln)


def ce(p):
    return next(c for c in p["controls"] if c["framework"] == "UK Cyber Essentials")


def test_a_windows_finding_carries_its_updates_release_date(env):
    s, a = fleet(env)
    advisory(s, "MSRC-CVE-2026-0001-12345", "2026-11-10")
    finding(s, a, "CVE-2026-0001", END - timedelta(days=3), ids=["MSRC-CVE-2026-0001-12345"])
    assert row(pack(s, a), "CVE-2026-0001")["released"] == "2026-11-10"


def test_the_earliest_of_a_findings_advisory_dates_is_its_release_date(env):
    # cumulative and hotpatch tracks of one CVE: the first fix a host could have installed is the strictest date
    s, a = fleet(env)
    advisory(s, "MSRC-CVE-2026-0002-12345", "2026-11-10")
    advisory(s, "MSRC-CVE-2026-0002-12345-hotpatch", "2026-10-13", package=WIN + " (Hotpatch)")
    finding(s, a, "CVE-2026-0002", END - timedelta(days=3), ids=["MSRC-CVE-2026-0002-12345", "MSRC-CVE-2026-0002-12345-hotpatch"])
    assert row(pack(s, a), "CVE-2026-0002")["released"] == "2026-10-13"


def test_no_date_is_held_where_the_feed_gives_none(env):
    s, a = fleet(env)
    advisory(s, "MSRC-CVE-2026-0003-12345", "not a date")
    advisory(s, "MSRC-CVE-2026-0004-12345", None)
    advisory(s, "DEBIAN-CVE-2026-0005", "2026-11-10", eco="Debian:12", package="openssl")  # no feed but Microsoft's is read for dates
    finding(s, a, "CVE-2026-0003", END - timedelta(days=3), ids=["MSRC-CVE-2026-0003-12345"])
    finding(s, a, "CVE-2026-0004", END - timedelta(days=3), ids=["MSRC-CVE-2026-0004-12345"])
    finding(s, a, "CVE-2026-0005", END - timedelta(days=3), ids=["DEBIAN-CVE-2026-0005"], eco="Debian:12", package="openssl")
    finding(s, a, "CVE-2026-0006", END - timedelta(days=3), ids=["MSRC-CVE-2026-0006-gone"])  # its advisory row has since gone
    p = pack(s, a)
    assert [row(p, f"CVE-2026-000{n}")["released"] for n in (3, 4, 5, 6)] == [None] * 4
