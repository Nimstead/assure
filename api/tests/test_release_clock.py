"""Cyber Essentials counted from the vendor's release date (tasks/spec-release-clock.md)."""
import csv
import io
import json
import random
from collections import defaultdict
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import delete, select, update
from sqlalchemy.orm import sessionmaker
from test_api import enrol, user

from nimstead import apple, evidence, scan
from nimstead.db import Advisory, Asset, Finding, InstalledPackage, LedgerEntry, make_engine, now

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
            fixed="10.0.26100.2", priority="next", vendor=None):
    """A finding and its ledger history at chosen times: opened, then optionally resolved (closed) and reopened (back)."""
    f = Finding(org_id=asset.org_id, asset_id=asset.id, ecosystem=eco, package=package, installed_version="10.0.26100.1", vuln_id=vuln,
                advisory_ids=list(ids), fixed_version=fixed, cvss=cvss, kev=kev, priority=priority, reasons=[], first_seen=back or opened,
                status="resolved" if closed and not back else "open", resolved_at=closed if closed and not back else None, vendor_severity=vendor)
    s.add(f)
    s.flush()
    for kind, ts in (("finding_opened", opened), ("finding_resolved", closed), ("finding_reopened", back)):
        if ts:  # the pack reads times from the ledger, so the entry's own time is set to the one the test means
            evidence.append(s, asset.org_id, kind, f.id, {}).ts = ts.replace(tzinfo=UTC).isoformat()
    s.commit()
    return f


def pack(s, asset):
    # these findings are written straight to the table, so their facts are filled as the upgrade fills old findings':
    # from the stored advisories. A re-match does the same for a finding it opens (the round 2 tests below)
    scan.backfill_vendor_facts(s)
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


def day(text, hour=12):
    return datetime.fromisoformat(text) + timedelta(hours=hour)


def test_a_fix_on_the_fourteenth_day_after_release_is_within_and_the_next_day_is_late(env):
    # both were detected five days before their fix, so only the release date can tell them apart
    s, a = fleet(env)
    for n in (1, 2):
        advisory(s, f"MSRC-CVE-2026-001{n}-1", "2026-11-10")
    finding(s, a, "CVE-2026-0011", day("2026-11-19"), closed=day("2026-11-24", 23), ids=["MSRC-CVE-2026-0011-1"])
    finding(s, a, "CVE-2026-0012", day("2026-11-20"), closed=day("2026-11-25", 0), ids=["MSRC-CVE-2026-0012-1"])
    m = pack(s, a)["metrics"]
    assert (m["ce_in_scope_resolved"], m["ce_in_scope_resolved_in_14d"]) == (2, 1)
    assert ce(pack(s, a))["status"] == "not_met"


def test_an_open_finding_is_late_the_day_after_the_fourteenth(env):
    s, a = fleet(env)  # the period ends on 2026-12-01
    advisory(s, "MSRC-CVE-2026-0021-1", "2026-11-17")  # the 14th day
    advisory(s, "MSRC-CVE-2026-0022-1", "2026-11-16")  # the 15th
    finding(s, a, "CVE-2026-0021", END - timedelta(days=3), ids=["MSRC-CVE-2026-0021-1"])
    finding(s, a, "CVE-2026-0022", END - timedelta(days=3), ids=["MSRC-CVE-2026-0022-1"])
    p = pack(s, a)
    assert p["metrics"]["ce_in_scope_overdue"] == 1
    assert (p["metrics"]["ce_from_release"], p["metrics"]["ce_from_detection"]) == (2, 0)
    assert row(p, "CVE-2026-0022")["ce_clock"] == "release"


def test_a_finding_with_no_release_date_is_counted_from_detection_and_says_so(env):
    s, a = fleet(env)
    finding(s, a, "CVE-2026-0031", END - timedelta(days=20), eco="Debian:12", package="openssl")
    finding(s, a, "CVE-2026-0032", END - timedelta(days=20), eco="Debian:12", package="openssl", cvss=5.0)  # not in scope
    p = pack(s, a)
    assert p["metrics"]["ce_in_scope_overdue"] == 1
    assert (p["metrics"]["ce_from_release"], p["metrics"]["ce_from_detection"]) == (0, 1)
    assert (row(p, "CVE-2026-0031")["ce_clock"], row(p, "CVE-2026-0032")["ce_clock"]) == ("detection", None)


def test_an_old_missing_update_is_past_14_days_the_day_it_is_first_reported(env):
    # Cyber Essentials counts from the release; the priority's deadline still runs from detection, so Overdue doesn't move
    s, a = fleet(env)
    advisory(s, "MSRC-CVE-2026-0041-1", "2026-11-01")
    finding(s, a, "CVE-2026-0041", END - timedelta(hours=6), ids=["MSRC-CVE-2026-0041-1"])
    p = pack(s, a)
    assert p["metrics"]["ce_in_scope_overdue"] == 1 and p["metrics"]["overdue_open"] == 0
    assert row(p, "CVE-2026-0041")["within_sla"] is True and row(p, "CVE-2026-0041")["days_open"] == 0.2


def test_a_finding_that_came_back_is_timed_from_its_return_not_the_release(env):
    s, a = fleet(env)  # DECISIONS 137
    advisory(s, "MSRC-CVE-2026-0051-1", "2026-09-08")
    finding(s, a, "CVE-2026-0051", day("2026-09-10"), closed=day("2026-09-12"), back=END - timedelta(days=3), ids=["MSRC-CVE-2026-0051-1"])
    p = pack(s, a)
    assert p["metrics"]["ce_in_scope_overdue"] == 0 and row(p, "CVE-2026-0051")["ce_clock"] == "detection"


def test_a_release_date_after_our_own_first_detection_is_not_used(env):
    # the feed's date can move later when a later month restates a CVE (tasks/todo-release-clock.md, T1): never more time than before
    s, a = fleet(env)
    advisory(s, "MSRC-CVE-2026-0061-1", "2026-11-25")
    finding(s, a, "CVE-2026-0061", day("2026-11-01"), ids=["MSRC-CVE-2026-0061-1"])
    p = pack(s, a)
    assert p["metrics"]["ce_in_scope_overdue"] == 1 and row(p, "CVE-2026-0061")["ce_clock"] == "detection"


def test_generated_histories_match_the_rule_written_out_and_are_never_more_lenient(env):
    """300 findings with random histories and release dates: the pack's counts equal a per-finding reading of the rule, and a
    finding late by detection is late by the new count too, unless its fix was released the day it was detected (dates, not
    hours, are compared from a release). Every finding here has a score and a fix: scope has its own tests."""
    s, a = fleet(env)
    rng = random.Random(188)  # noqa: S311 - a fixed seed, so a failing history can be rerun
    want = dict.fromkeys(("ce_in_scope_resolved", "ce_in_scope_resolved_in_14d", "ce_in_scope_overdue", "ce_from_release", "ce_from_detection"), 0)
    for n in range(300):
        opened = END - timedelta(days=rng.uniform(0, 80))
        closed = opened + timedelta(days=rng.uniform(0, 20)) if rng.random() < 0.4 else None
        closed = closed if closed and closed < END else None
        back = closed + timedelta(days=rng.uniform(0, 10)) if closed and rng.random() < 0.25 else None
        back = back if back and back < END else None
        rel = opened.date() - timedelta(days=rng.randint(-3, 15)) if rng.random() < 0.6 else None
        cvss, kev = rng.choice([5.0, 7.0, 9.8]), rng.random() < 0.1
        if rel:
            advisory(s, f"MSRC-CVE-2026-9{n:03}-1", rel.isoformat())
        finding(s, a, f"CVE-2026-9{n:03}", opened, closed=closed, back=back, ids=[f"MSRC-CVE-2026-9{n:03}-1"], cvss=cvss, kev=kev)
        if not (kev or cvss >= 7):
            continue
        began, stop = back or opened, None if back else closed
        by_release = bool(rel) and not back and rel <= opened.date()
        was_late = ((stop or END) - began).total_seconds() / 86400 > 14
        late = ((stop or END).date() - rel).days > 14 if by_release else was_late
        assert late or not was_late or rel == opened.date(), (n, opened, rel)
        want["ce_from_release" if by_release else "ce_from_detection"] += 1
        if stop:
            want["ce_in_scope_resolved"] += 1
            want["ce_in_scope_resolved_in_14d"] += not late
        else:
            want["ce_in_scope_overdue"] += late
    m = pack(s, a)["metrics"]
    assert {k: m[k] for k in want} == want
    assert min(want.values()) > 10  # every count is exercised


def test_an_advisory_finding_with_no_score_is_in_scope_and_counted_as_unscored(env):
    # the scheme puts an update in scope when its vendor gives no severity; Assure can't tell that from a score it failed to find
    s, a = fleet(env)
    finding(s, a, "ALSA-2026:0001", END - timedelta(days=20), eco="AlmaLinux:9", package="openssl", cvss=None)
    finding(s, a, "ALSA-2026:0002", END - timedelta(days=20), closed=END - timedelta(days=18), eco="AlmaLinux:9", package="openssl", cvss=None)
    p = pack(s, a)
    m = p["metrics"]
    assert (m["ce_in_scope_overdue"], m["ce_in_scope_resolved"], m["ce_in_scope_resolved_in_14d"], m["ce_unscored"]) == (1, 1, 1, 2)
    assert row(p, "ALSA-2026:0001")["ce_clock"] == "detection"


def test_a_known_exploited_or_high_finding_is_not_counted_as_unscored(env):
    s, a = fleet(env)
    finding(s, a, "CVE-2026-0071", END - timedelta(days=20), eco="Debian:12", package="openssl", cvss=4.0, kev=True)  # Assure's addition to the scheme
    finding(s, a, "CVE-2026-0072", END - timedelta(days=20), eco="Debian:12", package="openssl", cvss=None, kev=True)
    finding(s, a, "CVE-2026-0073", END - timedelta(days=20), eco="Debian:12", package="openssl", cvss=6.9)  # scored below 7: out
    m = pack(s, a)["metrics"]
    assert (m["ce_in_scope_overdue"], m["ce_unscored"]) == (2, 0)


def test_a_finding_that_is_not_a_missing_update_is_not_in_scope_for_want_of_a_score(env):
    s, a = fleet(env)
    for eco in sorted(evidence.NOT_UPDATES):  # a setting, an exposure, a listed driver, an end of support that is only approaching
        finding(s, a, "NIM-" + eco, END - timedelta(days=20), eco=eco, package="x", cvss=None, fixed=None, priority="planned")
    m = pack(s, a)["metrics"]
    assert (m["ce_in_scope_overdue"], m["ce_unscored"], m["ce_from_detection"]) == (0, 0, 0)


def test_the_ecosystems_that_are_not_updates_are_the_modules_own_names():
    from nimstead import autoupdate, external, lifecycle, linconfig, neighbours, winconfig, windrivers
    assert {m.ECOSYSTEM for m in (autoupdate, external, lifecycle, linconfig, neighbours, winconfig, windrivers)} == evidence.NOT_UPDATES


def test_an_open_finding_with_no_fix_known_is_left_out_of_past_14_days_and_counted(env):
    # the scheme's 14 days run from a fix being available; with none known to Assure there is nothing to be late with
    s, a = fleet(env)
    finding(s, a, "CVE-2026-0081", END - timedelta(days=20), eco="Ubuntu:24.04", package="vim", fixed=None)
    finding(s, a, "CVE-2026-0082", END - timedelta(days=20), eco="Ubuntu:24.04", package="vim", fixed="")  # as good as none
    finding(s, a, "CVE-2026-0083", END - timedelta(days=20), eco="Ubuntu:24.04", package="vim")  # a fix exists: late
    finding(s, a, "CVE-2026-0084", END - timedelta(days=3), eco="Ubuntu:24.04", package="vim", fixed=None)  # not 14 days old: nothing left out
    m = pack(s, a)["metrics"]
    assert (m["ce_in_scope_overdue"], m["ce_open_no_fix"]) == (1, 2)


def test_findings_with_no_fix_do_not_fail_the_control_and_are_still_named(env):
    s, a = fleet(env)
    finding(s, a, "CVE-2026-0085", END - timedelta(days=5), closed=END - timedelta(days=4), eco="Ubuntu:24.04", package="vim")
    finding(s, a, "CVE-2026-0086", END - timedelta(days=60), eco="Ubuntu:24.04", package="vim", fixed=None)
    p = pack(s, a)
    assert ce(p)["status"] == "met" and p["metrics"]["ce_open_no_fix"] == 1


def test_an_exposure_has_no_fixed_version_and_is_late_all_the_same(env):
    s, a = fleet(env)  # it is put right by a change, not by an update that hasn't shipped
    finding(s, a, "NIM-EXPOSED-TELNET", END - timedelta(days=20), eco="Network", package="tcp/23 Telnet", cvss=9.0, fixed=None)
    m = pack(s, a)["metrics"]
    assert (m["ce_in_scope_overdue"], m["ce_open_no_fix"]) == (1, 0)


def eol(s, a, opened, priority="fix-now", **kw):
    """An end-of-support finding as scan.py stores it: fix-now once support has ended, planned while it is only ending."""
    return finding(s, a, "EOL:win10-22h2", opened, eco="Lifecycle", package="Windows 10 22H2", cvss=None, fixed=None, priority=priority, **kw)


def test_open_unsupported_software_fails_the_control_with_nothing_else_wrong(env):
    s, a = fleet(env)
    finding(s, a, "CVE-2026-0091", END - timedelta(days=5), closed=END - timedelta(days=4), eco="Debian:12", package="openssl")
    assert ce(pack(s, a))["status"] == "met"
    eol(s, a, END - timedelta(days=2))
    p = pack(s, a)
    assert ce(p)["status"] == "not_met" and p["metrics"]["ce_unsupported_open"] == 1
    assert p["metrics"]["ce_in_scope_overdue"] == 0  # it is its own count, not a late update


def test_unsupported_software_is_not_met_even_with_no_other_activity(env):
    s, a = fleet(env)
    eol(s, a, END - timedelta(days=2))
    assert ce(pack(s, a))["status"] == "not_met"


def test_support_that_is_ending_or_was_put_right_does_not_fail_the_control(env):
    s, a = fleet(env)
    eol(s, a, END - timedelta(days=2), priority="planned")
    p = pack(s, a)
    assert ce(p)["status"] == "no_activity" and p["metrics"]["ce_unsupported_open"] == 0
    s.execute(update(Finding).values(priority="fix-now", status="resolved"))  # ended, then upgraded away
    s.commit()
    assert pack(s, a)["metrics"]["ce_unsupported_open"] == 0


def test_a_real_windows_10_host_fails_the_control_until_it_has_extended_updates(env):
    # the whole path: the agent's report, lifecycle.py's verdict, scan.py's priority, the pack's count
    c = user(env)
    token = c.post("/api/enroll-tokens").json()["token"]
    h = {"Authorization": f"Bearer {c.post('/api/agent/enroll', json={'token': token, 'hostname': 'pc-10', 'ecosystem': 'Windows'}).json()['agent_key']}"}

    def report(esu):
        assert c.post("/api/agent/inventory", headers=h, json={"ecosystem": "Windows", "facts": {"edition_id": "Professional", "esu": esu}, "packages": [
            {"ecosystem": "Windows", "name": "Windows 10 Version 22H2 for x64-based Systems", "version": "10.0.19045.6456", "source": None}]}).status_code == 200
        r = c.get("/api/evidence/report").json()
        return r["metrics"]["ce_unsupported_open"], next(x["status"] for x in r["controls"] if x["framework"] == "UK Cyber Essentials")

    assert report(False) == (1, "not_met")
    assert report(True)[0] == 0


def test_the_requirement_is_the_schemes_and_names_the_version_it_was_read_from():
    req = evidence._controls(defaultdict(int, mttr_days=None), evidence.SLA_DAYS)[0]["requirement"]
    for part in ("within 14 days of release", "critical or high risk", "CVSS v3 base score of 7 or more", "no severity", "unsupported software"):
        assert part in req, part
    assert evidence.CE_VERSION == "v3.3" and f"Requirements for IT Infrastructure {evidence.CE_VERSION}" in req
    assert "known exploited" not in req  # that is Nimstead's addition, said in the evidence, not the scheme's requirement


def test_the_sentence_gives_every_count_a_reader_needs_to_judge_the_number(env):
    s, a = fleet(env)
    advisory(s, "MSRC-CVE-2026-0101-1", "2026-11-10")
    finding(s, a, "CVE-2026-0101", day("2026-11-12"), closed=day("2026-11-20"), ids=["MSRC-CVE-2026-0101-1"])  # from release, in time
    finding(s, a, "CVE-2026-0102", END - timedelta(days=20), eco="Debian:12", package="openssl")  # from detection, late
    finding(s, a, "ALSA-2026:0103", END - timedelta(days=20), eco="AlmaLinux:9", package="openssl", cvss=None)  # unscored, late
    finding(s, a, "CVE-2026-0104", END - timedelta(days=20), eco="Ubuntu:24.04", package="vim", fixed=None)  # no fix known
    finding(s, a, "EOL:win10-22h2", END - timedelta(days=2), eco="Lifecycle", package="Windows 10 22H2", cvss=None, fixed=None, priority="fix-now")
    text = ce(pack(s, a))["evidence"]
    for part in ("1/1 in-scope fixes within 14 days", "2 open past 14 days", "1 open findings for software past its end of support (unsupported software), 0 more with the risk accepted",
                 "1 counted from the vendor's release date, 0 from the day Nimstead first held a fix where no vendor date could be used (one arriving for a finding that had none, or one held before the machine was first seen), "
                 "3 from detection (no release date read, a date later than detection on a finding that always had a fix, or a finding that came back after a fix)", "neither a rating nor a score held (1)",
                 "1 more, past 14 days with no fix known to Nimstead, are not counted as late", "a different measure from the priority deadlines"):
        assert part in text, (part, text)


def test_nothing_in_the_pack_reads_as_a_cyber_essentials_plus_result(env):
    s, a = fleet(env)
    finding(s, a, "CVE-2026-0111", END - timedelta(days=5), closed=END - timedelta(days=4), eco="Debian:12", package="openssl")
    p = pack(s, a)
    assert ce(p)["status"] == "met" and "not an assessor's test" in ce(p)["evidence"]
    said = json.dumps([p["basis"], p["controls"]])
    assert "Cyber Essentials Plus" not in said and "CE+" not in said and "certif" not in said.lower()
    assert "UK Cyber Essentials and PCI DSS 6.3.3 count from the vendor's release date where one is held" in p["basis"]
    # the signed basis names every source a date is read from, and the platforms left on detection
    for part in ("from the day Nimstead first held a fix", "Microsoft's first publication of each CVE", "the Apple release that first carried the fix",
                 "Ubuntu's, Debian's, Rocky Linux's and SUSE's security notices", "None is read for AlmaLinux, Alpine, application packages or third-party apps"):
        assert part in p["basis"], part
    assert "products only" not in p["basis"]


def test_pci_6_3_3_counts_its_month_from_the_release_date_where_one_is_held(env):
    s, a = fleet(env)  # the period ends on 2026-12-01
    advisory(s, "MSRC-CVE-2026-0121-1", "2026-11-01")  # the 30th day
    advisory(s, "MSRC-CVE-2026-0122-1", "2026-10-31")  # the 31st
    finding(s, a, "CVE-2026-0121", END - timedelta(days=3), ids=["MSRC-CVE-2026-0121-1"], cvss=9.8)
    finding(s, a, "CVE-2026-0122", END - timedelta(days=3), ids=["MSRC-CVE-2026-0122-1"], cvss=9.8)
    finding(s, a, "CVE-2026-0123", END - timedelta(days=3), eco="Debian:12", package="openssl", cvss=9.8)  # no date: three days old
    finding(s, a, "CVE-2026-0124", END - timedelta(days=3), ids=["MSRC-CVE-2026-0122-1"], cvss=8.0)  # high, not critical
    p = pack(s, a)
    m = p["metrics"]
    assert (m["critical_overdue_30d"], m["critical_from_release"], m["critical_from_detection"]) == (1, 2, 1)
    pci = next(c for c in p["controls"] if c["control"] == "6.3.3")
    assert pci["status"] == "not_met"
    assert "1 critical findings open past 30 days (2 open critical findings counted from the vendor's release date, 0 from the day Nimstead first held a fix, 1 from detection: no release date read," in pci["evidence"]


# Review and mutation check (T11)

def test_a_microsoft_365_finding_is_counted_from_its_release_date_too(env):
    s, a = fleet(env)
    m365 = "Microsoft 365 Apps (Current Channel)"
    advisory(s, "M365-CVE-2026-0131-current", "2026-11-10", eco="Microsoft", package=m365)
    finding(s, a, "CVE-2026-0131", END - timedelta(days=3), ids=["M365-CVE-2026-0131-current"], eco="Microsoft", package=m365)
    r = row(pack(s, a), "CVE-2026-0131")
    assert (r["released"], r["ce_clock"]) == ("2026-11-10", "release")


def test_a_mac_finding_is_counted_from_the_release_that_first_carried_its_fix(env):
    # Apple's stored dates were checked against Apple's own pages, 20 of 20 (tasks/release-clock-2-source-check.md)
    s, a = fleet(env)
    advisory(s, "APPLE-126000-CVE-2026-0132", "2026-11-10", eco=apple.ECOSYSTEM, package="macOS 26")
    finding(s, a, "CVE-2026-0132", END - timedelta(days=3), ids=["APPLE-126000-CVE-2026-0132"], eco=apple.ECOSYSTEM, package="macOS 26")
    p = pack(s, a)
    r = row(p, "CVE-2026-0132")
    assert (r["released"], r["ce_clock"]) == ("2026-11-10", "release") and p["metrics"]["ce_in_scope_overdue"] == 1  # 21 days after it


def test_one_advisory_id_stored_under_two_products_gives_the_earlier_date(env):
    s, a = fleet(env)
    advisory(s, "MSRC-CVE-2026-0133-1", "2026-11-10")
    advisory(s, "MSRC-CVE-2026-0133-1", "2026-10-13", package=WIN + " (Hotpatch)")
    finding(s, a, "CVE-2026-0133", END - timedelta(days=3), ids=["MSRC-CVE-2026-0133-1"])
    assert row(pack(s, a), "CVE-2026-0133")["released"] == "2026-10-13"


def test_an_accepted_finding_is_judged_by_neither_clock(env):
    s, a = fleet(env)
    finding(s, a, "CVE-2026-0134", END - timedelta(days=30)).status = "accepted"
    s.commit()
    p = pack(s, a)
    m = p["metrics"]
    assert row(p, "CVE-2026-0134")["ce_clock"] is None
    assert (m["ce_from_release"], m["ce_from_detection"], m["ce_in_scope_overdue"]) == (0, 0, 0)
    assert m["ce_unsupported_accepted"] == 0  # accepted, but not unsupported software


def test_a_finding_out_of_scope_is_not_among_those_with_no_fix(env):
    s, a = fleet(env)
    finding(s, a, "CVE-2026-0135", END - timedelta(days=30), eco="Ubuntu:24.04", package="vim", cvss=5.0, fixed=None)
    assert pack(s, a)["metrics"]["ce_open_no_fix"] == 0


def test_a_fix_now_finding_that_is_not_end_of_support_is_not_unsupported_software(env):
    s, a = fleet(env)
    finding(s, a, "CVE-2026-0136", END - timedelta(days=1), kev=True, priority="fix-now")
    assert pack(s, a)["metrics"]["ce_unsupported_open"] == 0


def test_accepted_unsupported_software_fails_the_control_too_and_the_sentence_says_why(env):
    # the scheme lets no one accept unsupported software: its one allowance is a sub-set with no internet access,
    # which Nimstead can't see (the owner's answer to open question 1, 2026-12-17; DECISIONS 198)
    s, a = fleet(env)
    eol(s, a, END - timedelta(days=2)).status = "accepted"
    s.commit()
    p = pack(s, a)
    assert (p["metrics"]["ce_unsupported_open"], p["metrics"]["ce_unsupported_accepted"]) == (0, 1)
    assert ce(p)["status"] == "not_met"
    assert ("0 open findings for software past its end of support (unsupported software), 1 more with the risk accepted. "
            "The scheme has no allowance for accepting it, only for a sub-set with no internet access, which Nimstead can't see") in ce(p)["evidence"]


def test_the_published_api_schema_names_every_field_the_report_returns(env):
    s, a = fleet(env)
    finding(s, a, "CVE-2026-0137", END - timedelta(days=3))
    p = pack(s, a)
    schemas = json.loads((Path(__file__).parents[2] / "docs/reference/openapi.json").read_text(encoding="utf-8"))["components"]["schemas"]
    assert set(p["findings"][0]) <= set(schemas["EvidenceFinding"]["properties"])
    assert set(p["metrics"]) <= set(schemas["EvidenceMetrics"]["properties"])


# Cases the review listed as untested

def test_a_fix_with_a_release_date_is_never_excused_as_no_fix_known(env):
    # a release date is the date the vendor released the fix: holding one, Nimstead can't say no fix is known
    s, a = fleet(env)
    advisory(s, "MSRC-CVE-2026-0141-1", "2026-11-01")
    finding(s, a, "CVE-2026-0141", END - timedelta(days=3), ids=["MSRC-CVE-2026-0141-1"], fixed=None)
    m = pack(s, a)["metrics"]
    assert (m["ce_in_scope_overdue"], m["ce_open_no_fix"]) == (1, 0)


def test_more_advisory_ids_than_one_lookup_holds_are_all_read(env):
    s, a = fleet(env)
    ids = [f"MSRC-CVE-2026-9000-{n:03d}" for n in range(501)]  # lookups go 500 ids at a time
    advisory(s, ids[-1], "2026-11-10")
    finding(s, a, "CVE-2026-9000", END - timedelta(days=3), ids=ids)
    assert row(pack(s, a), "CVE-2026-9000")["released"] == "2026-11-10"


def test_an_advisory_with_no_details_or_a_finding_with_no_list_has_no_date_and_breaks_nothing(env):
    s, a = fleet(env)
    s.merge(Advisory(id="MSRC-CVE-2026-0142-1", ecosystem="Windows", package=WIN, record={"id": "MSRC-CVE-2026-0142-1"}))
    finding(s, a, "CVE-2026-0142", END - timedelta(days=3), ids=["MSRC-CVE-2026-0142-1"])
    finding(s, a, "CVE-2026-0143", END - timedelta(days=3))
    s.execute(update(Finding).where(Finding.vuln_id == "CVE-2026-0143").values(advisory_ids=None))
    s.commit()
    p = pack(s, a)
    assert [(row(p, v)["released"], row(p, v)["ce_clock"]) for v in ("CVE-2026-0142", "CVE-2026-0143")] == [(None, "detection")] * 2


def test_a_late_fix_counts_as_late_whether_or_not_its_fixed_version_was_recorded(env):
    # "no fix known" excuses a finding still open; once it is fixed, a fix plainly existed
    s, a = fleet(env)
    finding(s, a, "CVE-2026-0144", END - timedelta(days=40), closed=END - timedelta(days=10), eco="Ubuntu:24.04", package="vim", fixed=None)
    m = pack(s, a)["metrics"]
    assert (m["ce_in_scope_resolved"], m["ce_in_scope_resolved_in_14d"], m["ce_open_no_fix"]) == (1, 0, 0)


# --- Round 2 (tasks/spec-release-clock-2.md): the re-match stores the vendor's facts on the finding ---

WIN_FULL = WIN + " for x64-based Systems"


def msrc(s, cve, released, fixed="10.0.26100.200", **extra):
    """An MSRC row whole, as feeds.sync_msrc stores it, so the re-match opens a finding from it."""
    aid = f"MSRC-{cve}-1"
    s.merge(Advisory(id=aid, ecosystem="Windows", package=WIN_FULL, modified="2026-12-01", record={
        "id": aid, "aliases": [cve], "summary": "Windows Kernel Elevation of Privilege Vulnerability",
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        "database_specific": {"released": released, **extra},
        "affected": [{"package": {"ecosystem": "Windows", "name": WIN_FULL}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}]}))
    s.commit()


def windows_pc(env, build="10.0.26100.100"):
    """A Windows PC whose agent reported its build: (session, asset, re-match as the hourly update does, set its build)."""
    c = user(env)
    token = c.post("/api/enroll-tokens").json()["token"]
    key = c.post("/api/agent/enroll", json={"token": token, "hostname": "pc-1", "ecosystem": "Windows"}).json()["agent_key"]
    assert c.post("/api/agent/inventory", headers={"Authorization": f"Bearer {key}"}, json={
        "ecosystem": "Windows", "facts": {"edition_id": "Professional", "pending_reboot": False},
        "collection": {"v": 1, "sources": {"windows_build": {"state": "ok", "count": 1}}},
        "packages": [{"ecosystem": "Windows", "name": WIN_FULL, "version": build, "source": None}]}).status_code == 200
    s = sessionmaker(make_engine(env))()
    s.info["client"] = c  # the signed-in browser, for the tests that ask the API (api_pc)
    a = s.scalar(select(Asset))

    def rematch():
        s.expire_all()
        scan.rescan(s, a, inventory_received=False)

    def on_build(b):
        s.execute(update(InstalledPackage).values(version=b))
        s.commit()
        rematch()
    return s, a, rematch, on_build


def found(s, vuln):
    return s.scalar(select(Finding).where(Finding.vuln_id == vuln))


def pack_now(s, a):
    return evidence.build_pack(s, a.org_id, now() - timedelta(days=90), now() + timedelta(minutes=1))


def test_the_rematch_stores_the_fixs_release_date_and_the_pack_reads_it_from_the_finding(env):
    s, a, rematch, _ = windows_pc(env)
    msrc(s, "CVE-2026-0201", "2026-11-10")
    rematch()
    assert found(s, "CVE-2026-0201").released == date(2026, 11, 10)
    s.execute(delete(Advisory))  # the report reads the finding, not the advisory table (rule 12)
    s.commit()
    assert row(pack_now(s, a), "CVE-2026-0201")["released"] == "2026-11-10"


def test_a_release_date_on_a_finding_that_stays_open_only_ever_moves_earlier(env):
    # a feed that restates a fix with a later date can't buy time; an earlier date is a stricter truth and is taken
    s, a, rematch, _ = windows_pc(env)
    msrc(s, "CVE-2026-0202", "2026-11-10")
    rematch()
    msrc(s, "CVE-2026-0202", "2026-11-25")
    rematch()
    assert found(s, "CVE-2026-0202").released == date(2026, 11, 10)
    msrc(s, "CVE-2026-0202", "2026-11-03")
    rematch()
    assert found(s, "CVE-2026-0202").released == date(2026, 11, 3)
    msrc(s, "CVE-2026-0202", None)  # and a date the feed stops giving stays as it was
    rematch()
    assert found(s, "CVE-2026-0202").released == date(2026, 11, 3)


def test_a_finding_that_comes_back_takes_its_release_date_afresh(env):
    # a later fix replaced the first: the host that installed the first is exposed anew, by the later fix's date
    s, a, _, on_build = windows_pc(env)
    msrc(s, "CVE-2026-0203", "2026-10-13")
    on_build("10.0.26100.100")
    on_build("10.0.26100.200")
    assert found(s, "CVE-2026-0203").status == "resolved"
    msrc(s, "CVE-2026-0203", "2026-11-10", fixed="10.0.26100.300")
    on_build("10.0.26100.200")
    f = found(s, "CVE-2026-0203")
    assert (f.status, f.released) == ("open", date(2026, 11, 10))


def test_findings_resolved_before_the_upgrade_get_their_facts_once_from_the_stored_advisories(env):
    s, a = fleet(env)
    advisory(s, "MSRC-CVE-2026-0204-1", "2026-11-10")
    finding(s, a, "CVE-2026-0204", day("2026-11-12"), closed=day("2026-11-20"), ids=["MSRC-CVE-2026-0204-1"])
    finding(s, a, "CVE-2026-0205", day("2026-11-12"), closed=day("2026-11-20"), ids=["DEBIAN-CVE-2026-0205"], eco="Debian:12", package="openssl")
    assert scan.backfill_vendor_facts(s) == 1
    assert [found(s, v).released for v in ("CVE-2026-0204", "CVE-2026-0205")] == [date(2026, 11, 10), None]
    assert scan.backfill_vendor_facts(s) == 0  # and a second run has nothing left to write
    s.execute(update(Finding).values(released=date(2026, 11, 1), vendor_severity="low"))
    s.commit()
    assert scan.backfill_vendor_facts(s) == 1  # Microsoft's is restated from its row (the test below); any other held fact is kept
    assert [found(s, v).released for v in ("CVE-2026-0204", "CVE-2026-0205")] == [date(2026, 11, 10), date(2026, 11, 1)]


@pytest.mark.parametrize("feed", ["sync_msrc", "sync_office", "sync_apple", "sync_osv"])
def test_the_feed_update_fills_old_findings_once_and_only_after_every_feed_was_read(env, monkeypatch, feed):
    from nimstead import feeds
    s, a = fleet(env)
    s.add(InstalledPackage(asset_id=a.id, ecosystem="Apple", name="macOS", version="26.1"))  # so Apple's feed is read too
    s.add(InstalledPackage(asset_id=a.id, ecosystem="Debian:12", name="openssl", version="3.0.11-1"))  # and a distribution's
    s.add(InstalledPackage(asset_id=a.id, ecosystem="Windows", name=WIN_FULL, version="10.0.26100.100"))
    advisory(s, "MSRC-CVE-2026-0206-1", "2026-11-10")
    finding(s, a, "CVE-2026-0206", day("2026-11-12"), closed=day("2026-11-20"), ids=["MSRC-CVE-2026-0206-1"])
    s.merge(Advisory(id="RELEASE-BACKFILL", ecosystem="State", package="release-clock", modified="", record={}))  # as the migration leaves it
    s.commit()
    monkeypatch.setattr(feeds, "rescan", lambda *a, **k: {})
    for name in ("sync_kev", "sync_epss", "sync_nvd", "sync_metasploit", "sync_exploitdb", "sync_loldrivers"):
        monkeypatch.setattr(feeds, name, lambda *a, **k: 0)
    for name in ("sync_msrc", "sync_office", "sync_apple", "sync_osv"):
        monkeypatch.setattr(feeds, name, lambda *a, **k: {})
    monkeypatch.setattr(feeds.updates, "check", lambda session: {})

    def down(*a, **k):
        raise OSError("this feed is down")
    monkeypatch.setattr(feeds, feed, down)
    assert "release_backfill" not in feeds.update_all(s)  # the rows may not hold the new fields yet: wait for a whole update
    assert found(s, "CVE-2026-0206").released is None
    monkeypatch.setattr(feeds, feed, lambda *a, **k: {})
    assert feeds.update_all(s)["release_backfill"] == 1
    assert found(s, "CVE-2026-0206").released == date(2026, 11, 10)
    assert "release_backfill" not in feeds.update_all(s)  # once
    assert s.get(Advisory, scan.RELEASE_BACKFILL) is None


def nofix(s, cve):
    """A vulnerability Microsoft has listed with no fixed build yet."""
    msrc(s, cve, None)
    s.execute(update(Advisory).where(Advisory.id == f"MSRC-{cve}-1").values(record={
        **s.get(Advisory, (f"MSRC-{cve}-1", "Windows", WIN_FULL)).record,
        "affected": [{"package": {"ecosystem": "Windows", "name": WIN_FULL}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]}))
    s.commit()


def backdate(s, vuln, days):
    """Move a finding's detection back, in the finding and in the ledger the pack reads its times from."""
    from nimstead.db import LedgerEntry
    f = found(s, vuln)
    f.first_seen -= timedelta(days=days)
    if f.fix_seen:
        f.fix_seen -= timedelta(days=days)
    for e in s.scalars(select(LedgerEntry).where(LedgerEntry.subject == f.id)):
        e.ts = (datetime.fromisoformat(e.ts) - timedelta(days=days)).isoformat()
    s.commit()


def test_a_fix_that_arrives_starts_the_count_at_its_release_not_at_our_detection(env):
    # R2: open for 20 days with nothing to install, then the vendor releases the fix: 14 days run from that release
    s, a, rematch, _ = windows_pc(env)
    nofix(s, "CVE-2026-0211")
    rematch()
    backdate(s, "CVE-2026-0211", 20)
    assert pack_now(s, a)["metrics"]["ce_open_no_fix"] == 1
    msrc(s, "CVE-2026-0211", (now() - timedelta(days=5)).date().isoformat())
    rematch()
    p = pack_now(s, a)
    assert (p["metrics"]["ce_in_scope_overdue"], p["metrics"]["ce_open_no_fix"], row(p, "CVE-2026-0211")["ce_clock"]) == (0, 0, "release")
    found(s, "CVE-2026-0211").released = (now() - timedelta(days=15)).date()  # and 15 days after that release it is late
    s.commit()
    assert pack_now(s, a)["metrics"]["ce_in_scope_overdue"] == 1


def test_a_fix_that_arrives_with_no_vendor_date_starts_the_count_the_day_it_was_seen(env):
    s, a, rematch, _ = windows_pc(env)
    nofix(s, "CVE-2026-0212")
    rematch()
    backdate(s, "CVE-2026-0212", 20)
    assert found(s, "CVE-2026-0212").fix_seen is None
    msrc(s, "CVE-2026-0212", None)
    rematch()
    f, p = found(s, "CVE-2026-0212"), pack_now(s, a)
    assert f.fix_seen is not None and f.fixed_version == "10.0.26100.200"
    assert (p["metrics"]["ce_in_scope_overdue"], p["metrics"]["ce_from_fix_seen"], row(p, "CVE-2026-0212")["ce_clock"]) == (0, 1, "fix_seen")
    f.fix_seen -= timedelta(days=15)  # 15 days after the fix was first seen, it is late
    s.commit()
    assert pack_now(s, a)["metrics"]["ce_in_scope_overdue"] == 1


def test_a_finding_first_seen_with_its_fix_never_has_a_fix_seen_day(env):
    # only a finding Nimstead watched without a fix can say when one arrived; for the rest a date after detection
    # still isn't used (test_a_release_date_after_our_own_first_detection_is_not_used)
    s, a, rematch, _ = windows_pc(env)
    msrc(s, "CVE-2026-0213", None)
    rematch()
    rematch()
    f = found(s, "CVE-2026-0213")
    assert f.fix_seen == f.first_seen  # held a fix from the start: recorded, and read as no arrival at all
    backdate(s, "CVE-2026-0213", 20)
    assert row(pack_now(s, a), "CVE-2026-0213")["fix_seen"] is None
    assert (pack_now(s, a)["metrics"]["ce_in_scope_overdue"], row(pack_now(s, a), "CVE-2026-0213")["ce_clock"]) == (1, "detection")


def test_a_finding_that_comes_back_forgets_the_fix_it_once_waited_for(env):
    s, a, rematch, on_build = windows_pc(env)
    nofix(s, "CVE-2026-0214")
    rematch()
    msrc(s, "CVE-2026-0214", None)
    rematch()
    assert found(s, "CVE-2026-0214").fix_seen is not None
    on_build("10.0.26100.200")
    on_build("10.0.26100.100")
    f = found(s, "CVE-2026-0214")
    assert (f.status, f.fix_seen) == ("open", f.first_seen)  # back with its fix: held from that moment, no arrival to count from
    r = row(pack_now(s, a), "CVE-2026-0214")
    assert (r["ce_clock"], r["fix_seen"]) == ("detection", None)  # timed from its return (DECISIONS 137)


def test_pci_counts_a_fix_that_arrived_from_the_day_it_was_seen_too(env):
    s, a, rematch, _ = windows_pc(env)
    nofix(s, "CVE-2026-0215")
    rematch()
    backdate(s, "CVE-2026-0215", 40)
    msrc(s, "CVE-2026-0215", None)
    rematch()
    s.execute(update(Finding).where(Finding.vuln_id == "CVE-2026-0215").values(cvss=9.8))
    s.commit()
    m = pack_now(s, a)["metrics"]
    assert (m["critical_overdue_30d"], m["critical_from_fix_seen"]) == (0, 1)


def test_the_rematch_writes_the_vendors_own_rating_to_the_finding(env):
    s, a, rematch, _ = windows_pc(env)
    msrc(s, "CVE-2026-0221", "2026-11-10", severity="important")
    msrc(s, "CVE-2026-0222", "2026-11-10")  # Microsoft gives no rating
    msrc(s, "CVE-2026-0223", "2026-11-10", severity="exploitation more likely")  # not a rating word: none is read, never a guess
    rematch()
    assert [found(s, v).vendor_severity for v in ("CVE-2026-0221", "CVE-2026-0222", "CVE-2026-0223")] == ["important", None, None]
    msrc(s, "CVE-2026-0221", "2026-11-10", severity="critical")  # a rating is the vendor's current word: it follows the feed
    rematch()
    assert found(s, "CVE-2026-0221").vendor_severity == "critical"
    msrc(s, "CVE-2026-0221", "2026-11-10")  # and a rating Microsoft withdraws goes
    rematch()
    assert found(s, "CVE-2026-0221").vendor_severity is None


def test_the_most_severe_known_word_is_the_rating():
    from nimstead import risk
    assert risk.vendor_word(["Moderate", "Important ", None]) == "important"
    assert risk.vendor_word(["low", "negligible"]) == "low"
    assert risk.vendor_word(["not yet assigned", "", None]) is None and risk.vendor_word([]) is None


# Each Linux vendor's own rating, read from where its real records carry it (stored rows of 2026-12-17, descriptions cut)

UBUNTU_HIGH = {"id": "UBUNTU-CVE-2026-61897", "upstream": ["CVE-2026-61897"], "related": ["USN-8580-1", "USN-8580-2"],
               "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "source": "SELF"}, {"type": "Ubuntu", "score": "high", "source": "SELF"}],
               "published": "2026-07-21T16:00:00Z", "affected": [{"package": {"name": "accountsservice", "ecosystem": "Ubuntu:24.04:LTS"},
               "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "23.13.9-2ubuntu6.1"}]}],
               "ecosystem_specific": {"availability": "No subscription required", "priority_reason": "Local privilege escalation issue"}}]}
DEBIAN_UNIMPORTANT = {"id": "DEBIAN-CVE-2026-104086", "upstream": ["CVE-2026-104086"], "published": "2026-10-14T14:17:30.670Z",
                      "affected": [{"package": {"name": "7zip", "ecosystem": "Debian:13"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
                                    "ecosystem_specific": {"urgency": "unimportant"}}]}
DEBIAN_UNASSIGNED = {"id": "DEBIAN-CVE-2026-11792", "upstream": ["CVE-2026-11792"], "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:U/C:N/I:L/A:L"}],
                     "affected": [{"package": {"name": "389-ds-base", "ecosystem": "Debian:13"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
                                   "ecosystem_specific": {"urgency": "not yet assigned"}}]}
ROCKY_IMPORTANT = {"id": "RLSA-2026:26455", "upstream": ["CVE-2026-9064"], "summary": "Important: 389-ds-base security, bug fix, and enhancement update",
                   "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}], "published": "2026-06-17T18:03:05.263178Z",
                   "affected": [{"package": {"name": "389-ds-base", "ecosystem": "Rocky Linux:9"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "0:2.8.0-7.el9_8"}]}]}]}
ALMA_MODERATE = {"id": "ALSA-2026:3189", "upstream": ["CVE-2025-14905"], "related": ["CVE-2025-14905"], "summary": "Moderate: 389-ds-base security update",
                 "published": "2026-02-24T00:00:00Z", "affected": [{"package": {"name": "389-ds-base", "ecosystem": "AlmaLinux:9"},
                 "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.7.0-10.el9_7"}]}]}]}


@pytest.mark.parametrize("eco,record,word", [
    ("Ubuntu:24.04", UBUNTU_HIGH, "high"),  # Ubuntu's priority, beside the CVSS vector in `severity`
    ("Debian:13", DEBIAN_UNIMPORTANT, "unimportant"),  # Debian's urgency, on the affected package
    ("Debian:13", DEBIAN_UNASSIGNED, None),  # Debian hasn't rated it: no rating read, so the score decides
    ("Rocky Linux:9", ROCKY_IMPORTANT, "important"),  # the word that starts a Red Hat family notice
    ("AlmaLinux:9", ALMA_MODERATE, "moderate"),
])
def test_each_linux_vendors_rating_is_read_from_its_own_record(eco, record, word):
    assert scan.vendor_facts(eco, [record])[1] == word


def test_a_summary_word_is_a_rating_only_on_a_red_hat_family_notice():
    # "Important: ..." starts a notice; the same word starting another vendor's summary, or a GitHub advisory, is prose
    assert scan.vendor_facts("Ubuntu:24.04", [{"id": "USN-8580-1", "summary": "Critical: accountsservice vulnerabilities"}])[1] is None
    assert scan.vendor_facts("PyPI", [{"id": "GHSA-xxxx-yyyy-zzzz", "summary": "Important: requests leaks credentials",
                                       "database_specific": {"severity": "HIGH"}}])[1] is None
    assert scan.vendor_facts("Rocky Linux:9", [{"id": "RLSA-2026:1", "summary": "389-ds-base bug fix update"}])[1] is None
    assert scan.vendor_facts("AlmaLinux:9", [ALMA_MODERATE, {"id": "RHSA-2026:3189", "summary": "Important: 389-ds-base security update"}])[1] == "important"


# Scope follows the scheme's three tests, in its order (spec rule 11)

def scope(s, a, **facts):
    """Whether one late open finding with these facts is in Cyber Essentials' scope, and the counts that say why."""
    s.execute(delete(Finding))
    s.commit()
    finding(s, a, "CVE-2026-0301", END - timedelta(days=20), eco="Ubuntu:24.04", package="openssl", **facts)
    p = pack(s, a)
    m = p["metrics"]
    return m["ce_in_scope_overdue"], m["ce_vendor_rated"], m["ce_unscored"], row(p, "CVE-2026-0301")["ce_scope"]


def test_a_vendors_critical_or_high_puts_an_update_in_scope_whatever_its_score(env):
    s, a = fleet(env)
    assert scope(s, a, vendor="important", cvss=6.5) == (1, 1, 0, "vendor")  # Microsoft's and Red Hat's word for high
    assert scope(s, a, vendor="high", cvss=None) == (1, 1, 0, "vendor")  # Ubuntu's
    assert scope(s, a, vendor="critical", cvss=9.8) == (1, 1, 0, "vendor")  # the first test that holds is the reason given


def test_a_rating_below_high_leaves_the_score_to_decide(env):
    s, a = fleet(env)
    assert scope(s, a, vendor="moderate", cvss=7.5) == (1, 0, 0, "cvss")  # the scheme's tests are alternatives
    assert scope(s, a, vendor="moderate", cvss=6.9) == (0, 0, 0, None)
    assert scope(s, a, vendor="moderate", cvss=None) == (0, 0, 0, None)  # the vendor has rated it, below high: not "no severity given"
    assert scope(s, a, vendor="unimportant", cvss=None) == (0, 0, 0, None)


def test_neither_a_rating_nor_a_score_is_in_scope_as_unrated(env):
    s, a = fleet(env)
    assert scope(s, a, vendor=None, cvss=None) == (1, 0, 1, "unrated")
    assert scope(s, a, vendor=None, cvss=5.0) == (0, 0, 0, None)


def test_a_known_exploited_finding_stays_in_scope_as_nimsteads_addition(env):
    s, a = fleet(env)
    assert scope(s, a, vendor="low", cvss=4.0, kev=True) == (1, 0, 0, "kev")


def test_a_setting_is_never_in_scope_for_want_of_a_rating(env):
    s, a = fleet(env)
    s.execute(delete(Finding))
    finding(s, a, "ssh-root-login", END - timedelta(days=20), eco="LinuxConfig", package="sshd", cvss=None, fixed=None)
    assert pack(s, a)["metrics"]["ce_unscored"] == 0


def test_each_signed_row_carries_the_facts_it_was_judged_by(env):
    s, a, rematch, _ = windows_pc(env)
    msrc(s, "CVE-2026-0302", "2026-11-10", severity="important")
    rematch()
    r = row(pack_now(s, a), "CVE-2026-0302")
    assert (r["released"], r["vendor_severity"], r["fix_seen"], r["ce_scope"]) == ("2026-11-10", "important", None, "vendor")


def test_the_sentence_says_whose_ratings_are_read(env):
    s, a = fleet(env)
    finding(s, a, "CVE-2026-0303", END - timedelta(days=20), vendor="important", cvss=6.5)
    c = ce(pack(s, a))
    assert "In scope: an update its vendor rates critical or high (1; Microsoft's, Ubuntu's, Debian's, AlmaLinux's and Rocky Linux's ratings are read), " \
           "CVSS 7 or more, known exploited (Nimstead's addition), or an update with neither a rating nor a score held (0)." in c["evidence"]
    assert "not vendors' severity ratings" not in c["evidence"]


# A vendor notice dates the fixes it names (spec rule 9), on records stored from the real feeds of 2026-12-17
# (fixtures/notices.json: descriptions and binary lists cut; DLA-4630-1 from OSV's own API)

NOTICES = json.loads((Path(__file__).parent / "fixtures" / "notices.json").read_text())


def linux_pc(env, eco, package, version, *records_of):
    """A Linux machine reporting one package, with the real records of the named "ecosystem|package" keys stored:
    (session, asset, findings' release dates by CVE after a re-match)."""
    c = user(env)
    token = c.post("/api/enroll-tokens").json()["token"]
    key = c.post("/api/agent/enroll", json={"token": token, "hostname": "srv-1", "os_name": eco, "ecosystem": eco}).json()["agent_key"]
    s = sessionmaker(make_engine(env))()
    for k in records_of or (f"{eco}|{package}",):
        for r in NOTICES[k]:
            s.merge(Advisory(id=r["id"], ecosystem=k.split("|")[0], package=package, modified=r["modified"], record=r))
    s.commit()
    assert c.post("/api/agent/inventory", headers={"Authorization": f"Bearer {key}"}, json={
        "ecosystem": eco, "packages": [{"ecosystem": eco, "name": package, "version": version, "source": package}]}).status_code == 200
    s.expire_all()
    return s, s.scalar(select(Asset)), {f.vuln_id: f.released for f in s.scalars(select(Finding).where(Finding.package == package))}


def test_a_notice_naming_several_cves_dates_every_finding_it_fixes(env):
    # USN-8699-1 of 31 August fixed six CVEs in libssh; a host a version behind has a finding for each, all dated by it
    _, _, dates = linux_pc(env, "Ubuntu:24.04", "libssh", "0.10.6-2ubuntu0.4")
    assert {v: dates[v] for v in ("CVE-2026-59843", "CVE-2026-59846", "CVE-2026-59847")} == dict.fromkeys(
        ("CVE-2026-59843", "CVE-2026-59846", "CVE-2026-59847"), date(2026, 8, 31))


def test_a_notice_whose_fix_the_host_has_installed_dates_nothing(env):
    # the host installed August's fix; what it lacks is the further fix of 23 November (USN-9187-1), so that is its date
    _, _, dates = linux_pc(env, "Ubuntu:24.04", "libssh", "0.10.6-2ubuntu0.5")
    assert dates == {"CVE-2026-59843": date(2026, 11, 23)}


def test_two_notices_for_one_cve_give_the_earlier(env):
    _, _, dates = linux_pc(env, "Ubuntu:24.04", "icu", "74.2-1ubuntu3.1")  # USN-9210-1 of 1 December, USN-9584-1 of 7 December
    assert dates == {"CVE-2025-5222": date(2026, 12, 1)}


def test_a_cve_records_own_published_date_is_never_the_fixs(env):
    # UBUNTU-CVE-2025-5222 was published in May 2025, eighteen months before Ubuntu released the fix
    s, a, _ = linux_pc(env, "Ubuntu:24.04", "icu", "74.2-1ubuntu3.1")
    s.execute(delete(Advisory).where(Advisory.id.like("USN-%")))
    s.execute(update(Finding).values(released=None))
    s.commit()
    scan.rescan(s, a, inventory_received=False)
    s.expire_all()
    assert found(s, "CVE-2025-5222").status == "open" and found(s, "CVE-2025-5222").released is None


def test_a_notice_for_another_release_of_the_distribution_dates_nothing(env):
    s, a, _ = linux_pc(env, "Ubuntu:24.04", "icu", "74.2-1ubuntu3.1")
    s.execute(update(Advisory).where(Advisory.id.like("USN-%")).values(ecosystem="Ubuntu:22.04"))
    s.execute(update(Finding).values(released=None))
    s.commit()
    scan.rescan(s, a, inventory_received=False)
    s.expire_all()
    assert found(s, "CVE-2025-5222").released is None


@pytest.mark.parametrize("eco,package,version,cve,day", [
    ("Debian:13", "apt", "3.0.3", "CVE-2026-109518", date(2026, 11, 4)),  # DSA-6607-1
    ("Debian:11", "openssl", "1.1.1w-0+deb11u7", "CVE-2026-34180", date(2026, 6, 15)),  # DLA-4630-1, Debian LTS
    ("Rocky Linux:9", "acl", "0:2.3.1-4.el9", "CVE-2026-54369", date(2026, 7, 22)),  # RLSA-2026:42736
    ("AlmaLinux:9", "acl", "0:2.3.1-4.el9", "CVE-2026-54369", None),  # ALSA-2026:42736 carries Red Hat's day, not AlmaLinux's: not read
])
def test_each_vendors_notice_dates_its_fix_where_its_date_was_checked(env, eco, package, version, cve, day):
    _, _, dates = linux_pc(env, eco, package, version)
    assert dates[cve] == day


def test_a_linux_finding_resolved_before_the_upgrade_is_filled_as_the_rematch_would_fill_it(env):
    s, a, dates = linux_pc(env, "Ubuntu:24.04", "libssh", "0.10.6-2ubuntu0.5")
    rated = found(s, "CVE-2026-59843").vendor_severity
    assert dates == {"CVE-2026-59843": date(2026, 11, 23)} and rated
    s.execute(update(Finding).values(released=None, vendor_severity=None, status="resolved", resolved_at=now()))  # as before the columns existed
    s.commit()
    assert scan.backfill_vendor_facts(s) == 1
    s.expire_all()
    f = found(s, "CVE-2026-59843")
    assert (f.released, f.vendor_severity) == (date(2026, 11, 23), rated)


# Counts per platform (spec R8): where a vendor date is used and where it isn't, said for each platform present

def test_the_counts_per_platform_sum_to_the_controls_totals(env):
    s, a = fleet(env)
    rng = random.Random(196)  # noqa: S311 - a fixed seed, so a failing set can be rerun
    ecos = [("Windows", WIN), ("Microsoft", "Microsoft Edge"), ("Apple", "macOS 26"), ("Ubuntu:24.04", "openssl"), ("Ubuntu:22.04", "openssl"),
            ("Debian:13", "apt"), ("Rocky Linux:9", "acl"), ("Alpine:v3.21", "busybox"), ("PyPI", "requests"), ("npm", "lodash"),
            ("WinApp", "7-Zip"), ("MacApp", "Firefox"), ("LinuxConfig", "sshd")]
    for n in range(240):
        eco, package = rng.choice(ecos)
        opened = END - timedelta(days=rng.uniform(1, 60))
        f = finding(s, a, f"CVE-2026-8{n:03}", opened, eco=eco, package=package, cvss=rng.choice([None, 5.0, 8.0]), kev=rng.random() < 0.1,
                    closed=opened + timedelta(hours=5) if rng.random() < 0.3 else None, vendor=rng.choice([None, "important", "moderate"]))
        f.released = opened.date() - timedelta(days=rng.randint(-2, 9)) if rng.random() < 0.5 else None
        f.fix_seen = opened + timedelta(days=1) if rng.random() < 0.2 else None
    s.commit()
    m = evidence.build_pack(s, a.org_id, START, END)["metrics"]
    by = m["ce_by_platform"]
    assert set(by) == {"Windows", "Microsoft products", "macOS", "Ubuntu", "Debian", "Rocky Linux", "Alpine", "Application packages",
                       "Windows apps", "Mac apps", "Settings and exposures"}
    assert list(by) == sorted(by) and all(set(v) == {"in_scope", "from_release", "from_fix_seen", "from_detection"} for v in by.values())
    for part, total in (("from_release", "ce_from_release"), ("from_fix_seen", "ce_from_fix_seen"), ("from_detection", "ce_from_detection")):
        assert sum(v[part] for v in by.values()) == m[total] > 0
    assert all(v["in_scope"] == v["from_release"] + v["from_fix_seen"] + v["from_detection"] for v in by.values())


def test_a_platform_with_nothing_in_scope_is_left_out(env):
    s, a = fleet(env)
    finding(s, a, "CVE-2026-0401", END - timedelta(days=3))
    finding(s, a, "CVE-2026-0402", END - timedelta(days=3), eco="Debian:13", package="apt", cvss=4.0)  # out of scope
    assert evidence.build_pack(s, a.org_id, START, END)["metrics"]["ce_by_platform"] == {
        "Windows": {"in_scope": 1, "from_release": 0, "from_fix_seen": 0, "from_detection": 1}}


# Automatic updates turned off by policy: said, not failed (spec R9; the scheme asks for them "where possible")

def test_machines_with_automatic_updates_turned_off_are_named_and_the_status_does_not_change(env):
    s, a = fleet(env)
    before = ce(pack(s, a))
    assert pack(s, a)["metrics"]["ce_auto_update_off"] == 0 and "Automatic updates" not in before["evidence"]
    finding(s, a, "CFG:windows-update-off", END - timedelta(days=30), eco="WinConfig", package="Windows Update", cvss=None, fixed=None, priority="planned")
    p = pack(s, a)
    assert p["metrics"]["ce_auto_update_off"] == 1 and ce(p)["status"] == before["status"]
    assert "Automatic updates are off on 1 machine (web-1), which the scheme asks for where possible. " in ce(p)["evidence"]


def test_a_linux_host_or_a_mac_with_automatic_updates_off_is_named_beside_a_windows_one(env):
    s, a = fleet(env)
    for name, eco, check in (("mac-1", "UpdateConfig", "automatic-updates-off"), ("db-1", "UpdateConfig", "automatic-updates-off"), ("pc-1", "WinConfig", "windows-update-off")):
        other = Asset(org_id=a.org_id, hostname=name, agent_key_hash=name)
        s.add(other)
        s.flush()
        finding(s, other, "CFG:" + check, END - timedelta(days=30), eco=eco, package=check, cvss=None, fixed=None, priority="low")
    p = pack(s, a)
    assert p["metrics"]["ce_auto_update_off"] == 3 and "Automatic updates are off on 3 machines (db-1, mac-1, pc-1)" in ce(p)["evidence"]
    assert (p["metrics"]["ce_unscored"], p["metrics"]["ce_in_scope_overdue"]) == (0, 0)  # a setting is not a missing update


def test_a_policy_put_right_or_another_setting_is_not_counted(env):
    s, a = fleet(env)
    finding(s, a, "CFG:windows-update-off", END - timedelta(days=30), closed=END - timedelta(days=2), eco="WinConfig", package="Windows Update", cvss=None, fixed=None)
    finding(s, a, "CFG:script-block-logging", END - timedelta(days=30), eco="WinConfig", package="PowerShell", cvss=None, fixed=None)
    assert pack(s, a)["metrics"]["ce_auto_update_off"] == 0


def test_many_machines_are_counted_and_the_first_few_named(env):
    s, a = fleet(env)
    for n in range(7):
        other = Asset(org_id=a.org_id, hostname=f"pc-{n}", agent_key_hash=f"h{n}")
        s.add(other)
        s.flush()
        finding(s, other, "CFG:windows-update-off", END - timedelta(days=30), eco="WinConfig", package="Windows Update", cvss=None, fixed=None)
    p = pack(s, a)
    assert p["metrics"]["ce_auto_update_off"] == 7
    assert "on 7 machines (pc-0, pc-1, pc-2, pc-3, pc-4 and 2 more)" in ce(p)["evidence"]


# The date on each finding, and the filter (spec R7, rule 13): where people work, by the same rules as the pack

def api_pc(env):
    """windows_pc and its signed-in client."""
    s, a, rematch, _ = windows_pc(env)
    return s, a, rematch, s.info["client"]


def api_row(c, vuln, **params):
    r = c.get("/api/findings", params=params)
    assert r.status_code == 200, r.text
    return next((x for x in r.json() if x["vuln_id"] == vuln), None)


def test_a_finding_shows_its_release_date_and_the_day_its_14_days_end(env):
    s, a, rematch, c = api_pc(env)
    released = now().date() - timedelta(days=5)
    msrc(s, "CVE-2026-0501", released.isoformat(), severity="important")
    rematch()
    r = api_row(c, "CVE-2026-0501")
    assert (r["released"], r["vendor_severity"], r["ce_scope"], r["ce_clock"]) == (released.isoformat(), "important", "vendor", "release")
    assert r["ce_due"] == (released + timedelta(days=14)).isoformat()
    one = c.get(f"/api/findings/{r['id']}").json()  # the drawer's own request says the same
    assert (one["released"], one["ce_due"], one["ce_clock"]) == (r["released"], r["ce_due"], "release")


def test_a_finding_with_no_date_held_runs_from_detection(env):
    s, a, rematch, c = api_pc(env)
    msrc(s, "CVE-2026-0502", None)
    rematch()
    r = api_row(c, "CVE-2026-0502")
    assert (r["released"], r["ce_clock"]) == (None, "detection")
    assert r["ce_due"] == (found(s, "CVE-2026-0502").first_seen + timedelta(days=14)).date().isoformat()


def test_a_finding_out_of_scope_shows_the_date_and_no_deadline(env):
    s, a, rematch, c = api_pc(env)
    released = now().date() - timedelta(days=5)
    msrc(s, "CVE-2026-0503", released.isoformat(), severity="moderate")
    rematch()
    s.execute(update(Finding).values(cvss=5.0))
    s.commit()
    r = api_row(c, "CVE-2026-0503")
    assert (r["released"], r["ce_scope"], r["ce_clock"], r["ce_due"]) == (released.isoformat(), None, None, None)


def test_a_finding_with_no_fix_known_or_no_longer_open_has_no_deadline(env):
    s, a, rematch, c = api_pc(env)
    nofix(s, "CVE-2026-0504")
    msrc(s, "CVE-2026-0505", "2026-11-10")
    rematch()
    assert (api_row(c, "CVE-2026-0504")["ce_scope"], api_row(c, "CVE-2026-0504")["ce_due"]) == ("cvss", None)  # nothing to be late with
    fid = api_row(c, "CVE-2026-0505")["id"]
    assert c.post(f"/api/findings/{fid}/accept", json={"reason": "isolated test rig"}).status_code == 200
    assert api_row(c, "CVE-2026-0505", status="accepted")["ce_due"] is None  # an accepted finding is judged by neither clock


def test_a_finding_that_came_back_is_dated_from_its_return_on_the_finding_too(env):
    s, a, rematch, c = api_pc(env)
    released = now().date() - timedelta(days=40)
    msrc(s, "CVE-2026-0506", released.isoformat())
    rematch()
    backdate(s, "CVE-2026-0506", 30)
    s.execute(update(InstalledPackage).values(version="10.0.26100.300"))
    s.commit()
    rematch()
    s.execute(update(InstalledPackage).values(version="10.0.26100.100"))
    s.commit()
    rematch()
    r = api_row(c, "CVE-2026-0506")
    assert (r["released"], r["ce_clock"]) == (released.isoformat(), "detection")
    assert r["ce_due"] == (found(s, "CVE-2026-0506").first_seen + timedelta(days=14)).date().isoformat()
    assert api_row(c, "CVE-2026-0506", ce_late="true") is None  # back today: not late, though the fix is 40 days old
    # the finding's own page, the CSV and the answer to accepting it say the same as the list
    one = c.get(f"/api/findings/{r['id']}").json()
    line = next(x for x in csv.DictReader(io.StringIO(c.get("/api/findings.csv").text)) if x["vuln_id"] == "CVE-2026-0506")
    accepted = c.post(f"/api/findings/{r['id']}/accept", json={"reason": "tested: a compensating control is in place"}).json()
    assert (one["ce_clock"], one["ce_due"], line["ce_due"], accepted["ce_clock"]) == ("detection", r["ce_due"], r["ce_due"], "detection")


def test_the_csv_has_the_release_date_and_the_deadline_last(env):
    s, a, rematch, c = api_pc(env)
    released = now().date() - timedelta(days=5)
    msrc(s, "CVE-2026-0507", released.isoformat())
    rematch()
    head, *lines = csv.reader(io.StringIO(c.get("/api/findings.csv").text))
    assert head[-2:] == ["released", "ce_due"]
    assert next(x for x in lines if "CVE-2026-0507" in x)[-2:] == [released.isoformat(), (released + timedelta(days=14)).isoformat()]


def test_the_filter_lists_what_is_past_cyber_essentials_14_days(env):
    s, a, rematch, c = api_pc(env)
    today = now().date()
    msrc(s, "CVE-2026-0508", (today - timedelta(days=15)).isoformat())  # late: day 15
    msrc(s, "CVE-2026-0509", (today - timedelta(days=13)).isoformat())  # within
    rematch()
    assert [r["vuln_id"] for r in c.get("/api/findings", params={"ce_late": "true"}).json()] == ["CVE-2026-0508"]
    assert c.get("/api/findings/count", params={"ce_late": "true"}).json() == {"total": 1}
    assert [g["key"] for g in c.get("/api/findings/groups", params={"ce_late": "true"}).json()] == ["CVE-2026-0508"]
    assert "CVE-2026-0508" in (text := c.get("/api/findings.csv", params={"ce_late": "true"}).text) and "CVE-2026-0509" not in text
    assert pack_now(s, a)["metrics"]["ce_in_scope_overdue"] == 1


def test_the_filter_and_the_pack_agree_on_every_generated_finding(env):
    # the filter is SQL and the pack is Python: one set of rules written twice, held equal here on every case the rules
    # tell apart, at the exact boundaries too (released 14 and 15 days ago, seen 14 days ago to the second)
    s, a = fleet(env)
    rng = random.Random(197)  # noqa: S311 - a fixed seed, so a failing set can be rerun
    day = timedelta(days=1)
    for n in range(600):
        opened = END - rng.choice([day * 14, day * 14 + timedelta(seconds=1), day * rng.uniform(0, 40), day * rng.randint(1, 30)])
        back = opened + (END - opened) * rng.random() if rng.random() < 0.2 else None
        eco, package = rng.choice([("Windows", WIN), ("Ubuntu:24.04", "openssl"), ("LinuxConfig", "sshd"), ("Lifecycle", "Windows 10"), ("PyPI", "requests")])
        f = finding(s, a, f"CVE-2026-7{n:03}", opened, back=back, closed=opened + (back - opened) / 2 if back else opened + day / 4 if rng.random() < 0.15 else None,
                    eco=eco, package=package, cvss=rng.choice([None, None, 5.0, 7.0, 9.8]), kev=rng.random() < 0.1,
                    fixed=rng.choice([None, "", "10.0.26100.2", "10.0.26100.2"]), vendor=rng.choice([None, None, "critical", "important", "high", "moderate", "low"]))
        seen = f.first_seen
        f.released = rng.choice([None, seen.date() - day * rng.randint(0, 20), seen.date() + day * rng.randint(1, 5), END.date() - day * 14, END.date() - day * 15])
        f.fix_seen = rng.choice([None, None, seen, seen + (END - seen) * rng.random(), END - day * 14, END - day * 14 - timedelta(seconds=1),
                                 seen - day * rng.uniform(0, 40), seen - timedelta(minutes=5)])  # and held before the machine was seen
        if rng.random() < 0.1:
            f.status = "accepted"
    s.commit()
    listed = set(s.scalars(select(Finding.vuln_id).where(Finding.org_id == a.org_id, evidence.ce_late_sql(END))))
    p = evidence.build_pack(s, a.org_id, START, END)
    back = evidence.came_back(s, a.org_id)
    late = set()
    for f in s.scalars(select(Finding).where(Finding.status == "open")):
        why, clock, due, passed = evidence.ce_deadline(f, f.id in back, END)
        if due and evidence.days_since(evidence.ce_clock(f.first_seen, f.released, f.fix_seen, f.id in back)[1], END) > 14:
            late.add(f.vuln_id)
        assert bool(passed) == (f.vuln_id in late)  # the page's own "passed" is the same test
    assert listed == late and len(late) == p["metrics"]["ce_in_scope_overdue"] and 40 < len(late) < 400
    assert {r["ce_clock"] for r in p["findings"]} == {None, "release", "fix_seen", "detection"}  # every count is among them


# --- What the independent review of round 2 found (tasks/todo-release-clock-2.md, T20) ---

def test_a_microsoft_date_written_between_the_upgrade_and_the_re_read_is_put_right_by_the_fill(env):
    # an agent reported after the upgrade and before Microsoft's months were read again: its finding took the month's date
    # the row still held, earlier than the CVE's own, and a date on an open finding never moves later by itself
    s, a = fleet(env)
    advisory(s, "MSRC-CVE-2026-0302-1", "2026-10-20")  # the row as read again: the CVE's own first publication
    f = finding(s, a, "CVE-2026-0302", day("2026-11-12"), ids=["MSRC-CVE-2026-0302-1"])
    f.released = date(2026, 10, 13)
    s.commit()
    assert scan.backfill_vendor_facts(s) == 1
    assert found(s, "CVE-2026-0302").released == date(2026, 10, 20)


def test_the_fill_reads_a_findings_own_package_never_another_stored_under_the_same_id(env):
    # Debian rates each package of a CVE apart: one package's "high" is not another's "unimportant"
    s, a = fleet(env)
    for package, urgency in (("openssl", "unimportant"), ("nodejs", "high")):
        s.merge(Advisory(id="DEBIAN-CVE-2026-0301", ecosystem="Debian:13", package=package, record={
            "id": "DEBIAN-CVE-2026-0301", "affected": [{"package": {"ecosystem": "Debian:13", "name": package}, "ecosystem_specific": {"urgency": urgency}}]}))
    finding(s, a, "CVE-2026-0301", day("2026-11-12"), closed=day("2026-11-20"), ids=["DEBIAN-CVE-2026-0301"], eco="Debian:13", package="openssl")
    assert scan.backfill_vendor_facts(s) == 1
    assert found(s, "CVE-2026-0301").vendor_severity == "unimportant"


def test_a_vendor_date_later_than_the_day_a_fix_was_seen_does_not_restart_the_count():
    # watched with no fix; a fix was seen on the 10th, so 14 days run from then. A notice dated the 17th arriving
    # afterwards can't move the start: the earlier of the two is when the fix could first be installed
    seen, fix = datetime(2026, 11, 1, 9), datetime(2026, 11, 10, 9)
    assert evidence.ce_clock(seen, date(2026, 11, 17), fix, False) == ("fix_seen", fix)
    assert evidence.ce_clock(seen, date(2026, 11, 10), fix, False) == ("release", date(2026, 11, 10))
    assert evidence.ce_clock(seen, date(2026, 11, 5), fix, False) == ("release", date(2026, 11, 5))


def test_a_fix_that_vanishes_from_the_feed_and_returns_does_not_restart_the_count(env):
    s, a, rematch, _ = windows_pc(env)
    nofix(s, "CVE-2026-0303")
    rematch()
    msrc(s, "CVE-2026-0303", None)
    rematch()
    f = found(s, "CVE-2026-0303")
    f.first_seen -= timedelta(days=20)  # watched for ten days with nothing to install, then the fix arrived
    f.fix_seen -= timedelta(days=10)
    first = f.fix_seen
    s.commit()
    nofix(s, "CVE-2026-0303")
    rematch()
    msrc(s, "CVE-2026-0303", None)
    rematch()
    assert found(s, "CVE-2026-0303").fix_seen == first


def test_a_finding_still_open_after_the_host_installs_one_fix_is_dated_by_the_fix_it_now_lacks(env):
    # libssh: August's notice fixed CVE-2026-59843, November's fixed it further. The host installs August's and the finding
    # stays open: what it is late with is now November's fix, not the one it has
    s, a, dates = linux_pc(env, "Ubuntu:24.04", "libssh", "0.10.6-2ubuntu0.4")
    assert dates["CVE-2026-59843"] == date(2026, 8, 31)
    s.execute(update(InstalledPackage).values(version="0.10.6-2ubuntu0.5"))
    s.commit()
    scan.rescan(s, a, inventory_received=False)
    s.expire_all()
    f = found(s, "CVE-2026-59843")
    assert (f.status, f.released) == ("open", date(2026, 11, 23))


# --- What the three pre-ship reviews found (DECISIONS 201) ---

def test_a_fix_that_leaves_the_feed_never_excuses_a_finding_first_seen_with_it(env):
    # first seen with its fix and 20 days late. The feed drops the fix for a day: the finding is neither excused as
    # "no fix known" meanwhile, nor counted afresh when the fix is back
    s, a, rematch, _ = windows_pc(env)
    msrc(s, "CVE-2026-0401", None)
    rematch()
    backdate(s, "CVE-2026-0401", 20)
    assert pack_now(s, a)["metrics"]["ce_in_scope_overdue"] == 1
    nofix(s, "CVE-2026-0401")
    rematch()
    m = pack_now(s, a)["metrics"]
    assert (m["ce_in_scope_overdue"], m["ce_open_no_fix"]) == (1, 0)
    msrc(s, "CVE-2026-0401", None)
    rematch()
    p = pack_now(s, a)
    assert (p["metrics"]["ce_in_scope_overdue"], row(p, "CVE-2026-0401")["ce_clock"]) == (1, "detection")
    listed = set(s.scalars(select(Finding.vuln_id).where(evidence.ce_late_sql(now()))))
    assert listed == {"CVE-2026-0401"}


def test_a_host_that_installs_the_fix_and_is_still_exposed_waits_for_the_next_fix(env):
    # it did what was asked; with nothing left to install it is watched without a fix again, and a later fix starts the count
    s, a, rematch, on_build = windows_pc(env)
    msrc(s, "CVE-2026-0402", None)
    rematch()
    backdate(s, "CVE-2026-0402", 20)
    nofix(s, "CVE-2026-0402")
    on_build("10.0.26100.150")
    f, m = found(s, "CVE-2026-0402"), pack_now(s, a)["metrics"]
    assert (f.status, f.fix_seen, m["ce_in_scope_overdue"], m["ce_open_no_fix"]) == ("open", None, 0, 1)
    msrc(s, "CVE-2026-0402", None)
    rematch()
    p = pack_now(s, a)
    assert (p["metrics"]["ce_in_scope_overdue"], row(p, "CVE-2026-0402")["ce_clock"]) == (0, "fix_seen")


def test_a_windows_finding_keeps_its_date_when_the_build_changes_whatever_the_row_now_says(env):
    # a Microsoft or Apple date doesn't depend on what the host has installed, so a new build is no reason to read it
    # afresh: a row restated later can't move an open finding's date later (rule 1)
    s, a, rematch, on_build = windows_pc(env)
    msrc(s, "CVE-2026-0403", "2026-11-10", fixed="10.0.26100.300")
    rematch()
    msrc(s, "CVE-2026-0403", "2026-11-25", fixed="10.0.26100.300")
    on_build("10.0.26100.200")
    f = found(s, "CVE-2026-0403")
    assert (f.status, f.installed_version, f.released) == ("open", "10.0.26100.200", date(2026, 11, 10))


def test_a_linux_finding_rated_in_the_upgrade_window_and_then_resolved_is_still_dated(env):
    # re-matched after the upgrade and before its feed was read again: the rating was in the old rows, the date was not
    s, a, _ = linux_pc(env, "Ubuntu:24.04", "libssh", "0.10.6-2ubuntu0.5")
    rated = found(s, "CVE-2026-59843").vendor_severity
    s.execute(update(Finding).values(released=None, status="resolved", resolved_at=now()))
    s.commit()
    assert rated and scan.backfill_vendor_facts(s) == 1
    s.expire_all()
    assert found(s, "CVE-2026-59843").released == date(2026, 11, 23)


def test_notices_ignore_what_cannot_date_a_fix():
    def notice(aid, **over):
        return {"id": aid, "published": "2026-11-10T08:00:00Z", "upstream": ["CVE-2026-0500"],
                "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.2"}]}]}], **over}
    dated = {"CVE-2026-0500": [(date(2026, 11, 10), "1.2")]}
    assert scan.notices([notice("USN-1")]) == dated
    assert scan.notices([notice("DSA-1", upstream=[], related=["CVE-2026-0500"])]) == dated  # Debian names its CVEs as related
    for bad in (notice("USN-1", withdrawn="2026-11-11T00:00:00Z"), notice("USN-1", published="soon"), notice("USN-1", published=None),
                notice("GHSA-1"), notice("RHSA-2026:1"), notice("ALSA-2026:1"), notice("UBUNTU-CVE-2026-0500")):
        assert scan.notices([bad]) == {}, bad["id"]
    # a version that can't be compared dates nothing, and one the host already has neither
    assert scan.vendor_facts("Alpine:v3.21", [], [(date(2026, 11, 10), "not a version")], "1.0")[0] is None
    assert scan.vendor_facts("Ubuntu:24.04", [], dated["CVE-2026-0500"], "1.2")[0] is None
    assert scan.vendor_facts("Ubuntu:24.04", [], dated["CVE-2026-0500"], "1.1")[0] == date(2026, 11, 10)


def test_a_vendors_rating_is_read_only_from_that_vendors_own_records():
    urgency = [{"id": "X-1", "affected": [{"ecosystem_specific": {"urgency": "low"}}]}]
    assert scan.vendor_facts("Debian:13", urgency)[1] == "low"
    assert scan.vendor_facts("PyPI", urgency)[1] is None  # a stray field on another ecosystem's record is nobody's rating


def test_a_malformed_record_dates_nothing_and_stops_nothing(env):
    # one bad record upstream must not fail the re-match of every host that has the package, or the fill
    s, a, dates = linux_pc(env, "Ubuntu:24.04", "libssh", "0.10.6-2ubuntu0.5")
    s.merge(Advisory(id="USN-BAD-1", ecosystem="Ubuntu:24.04", package="libssh", modified="x", record={
        "id": "USN-BAD-1", "published": "2026-11-01T00:00:00Z", "related": 7, "affected": [{"ranges": [{"events": [{"fixed": 5}]}]}]}))
    s.execute(update(Finding).values(released=None))
    s.commit()
    scan.rescan(s, a, inventory_received=False)
    s.expire_all()
    assert found(s, "CVE-2026-59843").status == "open"
    s.execute(update(Finding).values(released=None, vendor_severity=None, advisory_ids=5))  # and a finding whose id list is no list
    s.commit()
    scan.backfill_vendor_facts(s)  # no records to read without the list; the package's notices still date it
    s.expire_all()
    assert found(s, "CVE-2026-59843").released == date(2026, 11, 23)


def test_the_fill_skips_a_withdrawn_record_as_the_rematch_does(env):
    s, a = fleet(env)
    advisory(s, "MSRC-CVE-2026-0404-1", "2026-11-10")
    s.flush()
    row_ = s.get(Advisory, ("MSRC-CVE-2026-0404-1", "Windows", WIN))
    row_.record = {**row_.record, "withdrawn": "2026-11-20T00:00:00Z"}
    finding(s, a, "CVE-2026-0404", day("2026-11-12"), closed=day("2026-11-20"), ids=["MSRC-CVE-2026-0404-1"])
    assert scan.backfill_vendor_facts(s) == 0 and found(s, "CVE-2026-0404").released is None


# --- Round 3: what still held it back (DECISIONS 202) ---

def test_a_findings_page_says_late_at_the_moment_the_filter_does(env):
    # counted from a moment (detection here) the 14 days end partway through their last day: the page must not say they
    # "end today" of a finding the filter already lists as past
    s, a, rematch, c = api_pc(env)
    today = now().date()
    msrc(s, "CVE-2026-0701", None)
    msrc(s, "CVE-2026-0702", None)
    msrc(s, "CVE-2026-0703", (today - timedelta(days=14)).isoformat())  # counted in days: day 14 is its last, whatever the hour
    msrc(s, "CVE-2026-0704", (today - timedelta(days=15)).isoformat())
    rematch()
    backdate(s, "CVE-2026-0701", 14 + 1 / 24)  # an hour past
    backdate(s, "CVE-2026-0702", 14 - 1 / 24)  # an hour to go
    late = {v: api_row(c, f"CVE-2026-070{v}")["ce_late"] for v in (1, 2, 3, 4)}
    assert late == {1: True, 2: False, 3: False, 4: True}
    assert sorted(r["vuln_id"] for r in c.get("/api/findings", params={"ce_late": "true"}).json()) == ["CVE-2026-0701", "CVE-2026-0704"]
    assert c.get(f"/api/findings/{found(s, 'CVE-2026-0701').id}").json()["ce_late"] is True  # its own page too
    s.execute(update(Finding).where(Finding.vuln_id == "CVE-2026-0701").values(cvss=5.0, vendor_severity="low"))
    s.commit()
    assert api_row(c, "CVE-2026-0701")["ce_late"] is None  # out of scope: nothing to say


def test_the_filter_lists_what_reaches_its_14_days_within_a_week(env):
    # the list to work from before a deadline is missed: open, in scope, with a fix, not yet late, late within 7 days
    s, a, rematch, c = api_pc(env)
    today = now().date()
    for n, days in ((1, 10), (2, 3), (3, 15), (4, 8), (5, 7)):
        msrc(s, f"CVE-2026-071{n}", (today - timedelta(days=days)).isoformat())
    nofix(s, "CVE-2026-0716")
    rematch()
    backdate(s, "CVE-2026-0716", 10)  # nothing to install: no deadline to meet
    # released 8 days ago: late on day 15, a week from now. Released 7 days ago: late a day after that
    assert sorted(r["vuln_id"] for r in c.get("/api/findings", params={"ce_soon": "true"}).json()) == ["CVE-2026-0711", "CVE-2026-0714"]
    assert c.get("/api/findings/count", params={"ce_soon": "true"}).json() == {"total": 2}
    assert "CVE-2026-0711" in (text := c.get("/api/findings.csv", params={"ce_soon": "true"}).text) and "CVE-2026-0713" not in text


def test_the_fill_leaves_a_finding_a_report_changed_while_it_worked(env, monkeypatch):
    s, a = fleet(env)
    advisory(s, "MSRC-CVE-2026-0721-1", "2026-11-10")
    advisory(s, "MSRC-CVE-2026-0722-1", "2026-11-11")
    f = finding(s, a, "CVE-2026-0721", END - timedelta(days=3), ids=["MSRC-CVE-2026-0721-1"])
    finding(s, a, "CVE-2026-0722", END - timedelta(days=3), ids=["MSRC-CVE-2026-0722-1"])
    real, done = scan.vendor_facts, []

    def during(*args, **kw):
        if not done:  # a report lands while the fill works: the host is on another build, and the re-match wrote its facts
            done.append(1)
            other = sessionmaker(s.get_bind())()
            other.execute(update(Finding).where(Finding.id == f.id).values(installed_version="10.0.26100.5", released=date(2026, 11, 20)))
            other.commit()
            other.close()
        return real(*args, **kw)
    monkeypatch.setattr(scan, "vendor_facts", during)
    assert scan.backfill_vendor_facts(s) == 1  # the other finding, and not this one
    s.expire_all()
    assert (found(s, "CVE-2026-0721").released, found(s, "CVE-2026-0722").released) == (date(2026, 11, 20), date(2026, 11, 11))


ALMA_FIX = {"id": "ALSA-2026:9001", "upstream": ["CVE-2026-0731"], "related": ["CVE-2026-0731"], "summary": "Important: openssl security update",
            "modified": "2026-10-01T00:00:00Z", "published": "2026-10-01T00:00:00Z",  # Red Hat's day: not read (it failed its check)
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
            "affected": [{"package": {"name": "openssl", "ecosystem": "AlmaLinux:9"},
                          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:3.2.2-7.el9"}]}]}]}


def alma_fix(fixed="1:3.2.2-7.el9", eco="AlmaLinux:9"):
    return {**ALMA_FIX, "affected": [{"package": {"name": "openssl", "ecosystem": eco},
                                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}]}


def alma(env, held, version="1:3.2.2-6.el9", eco="AlmaLinux:9"):
    """An AlmaLinux machine enrolled now, missing a fix this server has held since `held`: (session, asset, client, report a version)."""
    c = user(env)
    token = c.post("/api/enroll-tokens").json()["token"]
    key = c.post("/api/agent/enroll", json={"token": token, "hostname": "srv-9", "os_name": eco, "ecosystem": eco}).json()["agent_key"]
    s = sessionmaker(make_engine(env))()
    s.merge(Advisory(id=ALMA_FIX["id"], ecosystem=eco, package="openssl", modified=ALMA_FIX["modified"], record=alma_fix(eco=eco), fix_seen=held))
    s.commit()

    def report(v):
        assert c.post("/api/agent/inventory", headers={"Authorization": f"Bearer {key}"}, json={
            "ecosystem": eco, "packages": [{"ecosystem": eco, "name": "openssl", "version": v, "source": "openssl"}]}).status_code == 200
        s.expire_all()
    report(version)
    return s, s.scalar(select(Asset)), c, report


def test_a_new_machine_missing_an_old_fix_is_counted_from_the_day_this_server_first_held_it(env):
    # no vendor date is read for AlmaLinux, and the machine was first seen a minute ago. Counted from detection it would
    # have 14 days for a fix that has been out for a month. The fix can't be newer than the day this server first held it
    held = now().replace(microsecond=0) - timedelta(days=30)
    s, a, c, _ = alma(env, held)
    f = found(s, "CVE-2026-0731")
    assert (f.released, f.fix_seen) == (None, held) and f.first_seen > held
    r = api_row(c, "CVE-2026-0731")
    assert (r["ce_clock"], r["ce_due"], r["ce_late"]) == ("fix_seen", (held + timedelta(days=14)).date().isoformat(), True)
    assert api_row(c, "CVE-2026-0731", ce_late="true") is not None
    p = pack_now(s, a)
    assert (row(p, "CVE-2026-0731")["ce_clock"], row(p, "CVE-2026-0731")["fix_seen"]) == ("fix_seen", held.isoformat())
    assert p["metrics"]["ce_in_scope_overdue"] == 1 and p["metrics"]["ce_from_fix_seen"] == 1


def test_a_fix_first_held_the_day_a_machine_is_seen_changes_nothing(env):
    s, a, c, _ = alma(env, now() - timedelta(seconds=30))
    f = found(s, "CVE-2026-0731")
    assert f.fix_seen == f.first_seen
    assert (api_row(c, "CVE-2026-0731")["ce_clock"], row(pack_now(s, a), "CVE-2026-0731")["fix_seen"]) == ("detection", None)


def test_a_row_with_no_such_day_counts_from_detection_as_before(env):
    s, a, c, _ = alma(env, None)  # stored before this release, or by a feed that isn't read again
    f = found(s, "CVE-2026-0731")
    assert f.fix_seen == f.first_seen and api_row(c, "CVE-2026-0731")["ce_clock"] == "detection"


def test_a_finding_that_comes_back_is_timed_from_its_return_whenever_the_fix_was_first_held(env):
    s, a, c, report = alma(env, now() - timedelta(days=30))
    report("1:3.2.2-7.el9")
    assert found(s, "CVE-2026-0731").status == "resolved"
    report("1:3.2.2-6.el9")  # the old version is back: a new exposure (DECISIONS 137)
    f = found(s, "CVE-2026-0731")
    assert f.status == "open" and f.fix_seen == f.first_seen and api_row(c, "CVE-2026-0731")["ce_clock"] == "detection"


def test_a_vendors_own_date_is_used_before_the_day_this_server_held_the_fix(env):
    # Microsoft dates the fix: that is the scheme's date, and the server's own day is not asked
    s, a, rematch, c = api_pc(env)
    released = now().date() - timedelta(days=5)
    msrc(s, "CVE-2026-0732", released.isoformat())
    s.execute(update(Advisory).where(Advisory.id == "MSRC-CVE-2026-0732-1").values(fix_seen=now() - timedelta(days=40)))
    s.commit()
    rematch()
    f = found(s, "CVE-2026-0732")
    assert (f.released, f.fix_seen) == (released, f.first_seen) and api_row(c, "CVE-2026-0732")["ce_clock"] == "release"


def test_the_day_a_fix_was_first_held_is_the_latest_of_its_records_and_unknown_if_any_is():
    d = datetime(2026, 11, 1, 9)
    fix = [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "2"}]}]}]
    a, b, none = {"id": "A", "affected": fix}, {"id": "B", "affected": fix}, {"id": "C", "affected": [{"ranges": [{"events": [{"introduced": "0"}]}]}]}
    assert scan.fix_held([a, b, none], {"A": d, "B": d + timedelta(days=4)}) == d + timedelta(days=4)  # every fix named was held by then
    assert scan.fix_held([a, b], {"A": d}) is None  # one record's fix has no day: the fix the host lacks may be that one
    assert scan.fix_held([none], {}) is None and scan.fix_held([], {}) is None
    assert scan.fix_held([{"id": "A", "affected": 5}], {"A": d}) is None  # not shaped as a record: nothing is known


def test_the_count_runs_from_a_fix_held_on_an_earlier_day_only_with_no_vendor_date_and_no_return():
    seen = datetime(2026, 11, 20, 15)
    earlier, same_day = datetime(2026, 11, 3, 8), datetime(2026, 11, 20, 14, 55)
    assert evidence.ce_clock(seen, None, earlier, False) == ("fix_seen", earlier)
    assert evidence.ce_clock(seen, None, same_day, False) == ("detection", seen)  # held that day: detection says it as well
    assert evidence.ce_clock(seen, None, earlier, True) == ("detection", seen)  # came back: timed from its return
    assert evidence.ce_clock(seen, date(2026, 11, 22), earlier, False) == ("detection", seen)  # a vendor date is held: its rules decide
    assert evidence.ce_clock(seen, date(2026, 11, 10), earlier, False) == ("release", date(2026, 11, 10))


# --- what the review of that rule found (DECISIONS 202) ---

def restate(s, fixed, held):
    s.execute(update(Advisory).where(Advisory.id == ALMA_FIX["id"]).values(record=alma_fix(fixed), modified="2026-12-20T00:00:00Z", fix_seen=held))
    s.commit()


@pytest.mark.parametrize("installs", ["1:3.2.2-7.el9", "1:3.2.2-6.el9"])
def test_a_count_from_an_earlier_day_ends_when_the_fix_the_machine_lacks_changes(env, installs):
    # counted from the day the server first held -7. The vendor then names -9 as the fix: that one was first held today,
    # so the earlier day says nothing of it, whether the machine took -7 meanwhile or stayed where it was
    s, a, c, report = alma(env, now() - timedelta(days=30))
    assert api_row(c, "CVE-2026-0731")["ce_late"] is True
    restate(s, "1:3.2.2-9.el9", now())
    report(installs)
    f = found(s, "CVE-2026-0731")
    assert (f.status, f.fixed_version, f.fix_seen) == ("open", "1:3.2.2-9.el9", f.first_seen)
    r = api_row(c, "CVE-2026-0731")
    assert (r["ce_clock"], r["ce_late"]) == ("detection", False) and api_row(c, "CVE-2026-0731", ce_late="true") is None


def test_a_count_from_an_earlier_day_ends_when_that_day_is_no_longer_known(env):
    s, a, c, report = alma(env, now() - timedelta(days=30))
    restate(s, "1:3.2.2-7.el9", None)
    report("1:3.2.2-5.el9")
    f = found(s, "CVE-2026-0731")
    assert f.fix_seen == f.first_seen and api_row(c, "CVE-2026-0731")["ce_clock"] == "detection"


def test_a_count_from_an_earlier_day_stays_while_the_same_fix_is_held(env):
    held = now().replace(microsecond=0) - timedelta(days=30)
    s, a, c, report = alma(env, held)
    report("1:3.2.2-5.el9")  # another vulnerable version: the fix it lacks is the one held since then
    assert found(s, "CVE-2026-0731").fix_seen == held and api_row(c, "CVE-2026-0731")["ce_clock"] == "fix_seen"


def test_a_finding_already_open_is_never_moved_to_an_earlier_day(env):
    # the rule is for a machine first seen after the fix was held. A finding Nimstead has watched since before then keeps
    # its detection, whatever the row says later
    s, a, c, report = alma(env, None)
    restate(s, "1:3.2.2-7.el9", now() - timedelta(days=30))
    report("1:3.2.2-5.el9")
    f = found(s, "CVE-2026-0731")
    assert f.fix_seen == f.first_seen and api_row(c, "CVE-2026-0731")["ce_clock"] == "detection"


@pytest.mark.parametrize("eco", ["Debian:13", "Ubuntu:24.04"])
def test_debian_and_ubuntu_are_not_counted_from_the_day_a_fix_was_first_held(env, eco):
    # their trackers name a fixed version while it still waits in proposed-updates, which a stable machine can't install
    # from: the day the server first held it can be weeks before the fix was out
    s, a, c, _ = alma(env, now() - timedelta(days=30), eco=eco)
    f = found(s, "CVE-2026-0731")
    assert f.fix_seen == f.first_seen and api_row(c, "CVE-2026-0731")["ce_clock"] == "detection"


def test_the_pack_reads_a_fix_held_from_the_start_as_no_arrival_across_midnight(env):
    # the ledger's record of the opening is written a moment after the finding's own first-seen time. Either side of
    # midnight, the fix would read as held "on an earlier day" in the pack and not on the page
    s, a = fleet(env)
    seen = END - timedelta(days=3, hours=12, seconds=2)  # 23:59:58
    f = finding(s, a, "CVE-2026-0740", seen, eco="AlmaLinux:9", package="openssl", fixed="1:3.2.2-7.el9")
    f.fix_seen = seen
    s.scalar(select(LedgerEntry).where(LedgerEntry.subject == f.id)).ts = (seen + timedelta(seconds=4)).replace(tzinfo=UTC).isoformat()
    s.commit()
    r = row(pack(s, a), "CVE-2026-0740")
    assert (r["ce_clock"], r["fix_seen"]) == ("detection", None)
    assert evidence.ce_deadline(f, False, END)[1] == "detection"
