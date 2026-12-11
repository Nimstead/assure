"""The engine on a Mac (tasks/todo-macos.md T5): the OS row against its own major's records, Safari against its own line,
nothing called clean that wasn't read. Content is Apple's recorded advisories (tests/fixtures/macos), built as feeds.sync_apple
builds them."""

import json
from pathlib import Path

import pytest

from nimstead import apple
from nimstead.db import Advisory, make_sessionmaker
from nimstead.engine import parity
from nimstead.engine.collection import Inventory
from nimstead.engine.content import Content
from nimstead.engine.evaluate import evaluate
from nimstead.engine.model import REASONS, Grade, Outcome

FIX = Path(__file__).parent / "fixtures" / "macos"


def _rows():
    feeds = [json.loads((FIX / f).read_text(encoding="utf-8")) for f in ("sofa_macos_v2.json", "sofa_safari_v2.json")]
    lines = apple.lines(feeds[0], "macOS") + apple.lines(feeds[1], "Safari")
    docs = {p.stem: json.loads(p.read_text(encoding="utf-8")) for p in (FIX / "csaf").glob("*.json")}
    csaf = {r["advisory"]: apple.csaf_cves(docs[r["advisory"]], ln["product"], r["version"])
            for ln in lines for r in ln["releases"] if r["advisory"] in docs}
    return apple.records(lines, csaf)[0]


ROWS = _rows()
RECORDS: dict = {}
for (_, pkg), rec in ROWS.items():
    RECORDS.setdefault(("Apple", pkg), []).append(rec)
CONTENT = Content.make(RECORDS, kev={"CVE-2026-111497"})


def mac(version="26.7.2", safari="27.2", extra=None, sources=None, major=None, build="25G342"):
    pkgs = ([{"ecosystem": "Apple", "name": f"macOS {major or version.split('.')[0]}", "version": version}] if version else []) + \
           ([{"ecosystem": "Apple", "name": "Safari", "version": safari}] if safari else [])
    facts = {"os_id": "macos", "os_version_id": version, "os_build": build, "arch": "arm64", **({"os_version_extra": extra} if extra else {})}
    return Inventory.from_doc({"hostname": "mac-1", "os_name": f"macOS {version} ({build})", "ecosystem": "macOS", "agent_version": "0.14.0",
                               "collected_at": "2026-12-11T10:00:00Z", "facts": facts, "packages": pkgs,
                               "collection": {"v": 1, "sources": sources or {"sw_vers": {"state": "ok", "count": 1}, "safari": {"state": "ok", "count": 1}}}})


def verdict(vs, cve, product):
    got = [v for v in vs if v.vuln_id == cve and v.product == product]
    assert len(got) == 1, got
    return got[0]


def sofa_only_cve():
    """A CVE Tahoe 26.6.2 fixed, which Apple published no CSAF for."""
    feed = json.loads((FIX / "sofa_macos_v2.json").read_text(encoding="utf-8"))
    rel = next(r for o in feed["OSVersions"] if o["OSVersion"] == "Tahoe 26" for r in o["SecurityReleases"] if r["ProductVersion"] == "26.6.2")
    return next(c for c in sorted(rel["CVEs"]) if ROWS.get((f"APPLE-148281-{c}", "macOS 26")))


def test_a_mac_is_never_linux_and_is_in_the_engines_slice():
    assert not mac().is_linux and parity.in_slice("Apple")


def test_each_later_fix_in_its_major_is_vulnerable_and_graded_by_its_source():
    vs = evaluate(mac("26.7.2"), CONTENT)
    v = verdict(vs, "CVE-2026-111497", "macOS 26")
    assert (v.outcome, v.grade, v.fixed, v.source, v.kev, v.family) == (Outcome.VULNERABLE, Grade.CONFIRMED, "26.7.3", "Apple", True, "macos")
    cve = sofa_only_cve()
    old = verdict(evaluate(mac("26.6.1"), CONTENT), cve, "macOS 26")
    assert (old.outcome, old.grade, old.source) == (Outcome.VULNERABLE, Grade.REASONABLE, "SOFA") and "SOFA" in old.detail
    assert verdict(vs, cve, "macOS 26").outcome == Outcome.NOT_VULNERABLE  # 26.7.2 is past 26.6.2
    assert not [v for v in vs if v.product == "macOS 27" or v.product == "macOS 15"]  # another major's fixes mean nothing here


def test_the_latest_release_of_a_major_has_nothing_vulnerable():
    vs = evaluate(mac("26.7.3"), CONTENT)
    os_ = [v for v in vs if v.product == "macOS 26"]
    assert os_ and all(v.outcome == Outcome.NOT_VULNERABLE for v in os_)


def test_a_version_between_two_releases_is_judged_by_the_numbers():
    vs = evaluate(mac("26.6.3"), CONTENT)  # no such release, as an internal build or a rapid response would show
    assert verdict(vs, sofa_only_cve(), "macOS 26").outcome == Outcome.NOT_VULNERABLE
    assert verdict(vs, "CVE-2026-111497", "macOS 26").outcome == Outcome.VULNERABLE


def test_a_background_security_improvement_counts_as_its_fix_only_on_its_own_release():
    assert verdict(evaluate(mac("26.3.1"), CONTENT), "CVE-2026-20643", "macOS 26").outcome == Outcome.VULNERABLE
    applied = verdict(evaluate(mac("26.3.1", extra="(a)"), CONTENT), "CVE-2026-20643", "macOS 26")
    assert applied.outcome == Outcome.NOT_VULNERABLE and applied.version == "26.3.1 (a)"
    assert verdict(evaluate(mac("26.3.2"), CONTENT), "CVE-2026-20643", "macOS 26").outcome == Outcome.VULNERABLE


def test_a_major_with_no_records_is_undetermined_with_what_to_do():
    [v] = [v for v in evaluate(mac("28.0", safari=None), CONTENT) if v.product == "macOS 28"]
    assert (v.outcome, v.reason) == (Outcome.UNDETERMINED, "major-not-in-feed") and "major-not-in-feed" in REASONS


def test_an_unread_sw_vers_is_undetermined_never_clean():
    failed = {"sw_vers": {"state": "failed", "count": 0, "error": "sw_vers: exit 1"}, "safari": {"state": "ok", "count": 1}}
    vs = evaluate(mac(None, sources=failed), CONTENT)
    [v] = [v for v in vs if v.family == "macos" and v.check == "product:macos"]
    assert v.outcome == Outcome.UNDETERMINED and v.blocker == "sw_vers"
    assert not [v for v in vs if v.product.startswith("macOS") and v.outcome == Outcome.NOT_VULNERABLE]


def test_safari_is_judged_on_its_own_line_and_a_cve_open_on_the_os_row_isnt_opened_twice():
    def cves(pkg):
        return {r["aliases"][0] for (_, p), r in ROWS.items() if p == pkg}
    shared = sorted(cves("Safari 26") & cves("macOS 26"))  # WebKit fixes Tahoe 26.2 and Safari 26.2 both shipped
    assert shared
    vs = evaluate(mac("26.1", safari="26.1"), CONTENT)
    os_, saf = verdict(vs, shared[0], "macOS 26"), verdict(vs, shared[0], "Safari 26")
    assert os_.outcome == Outcome.VULNERABLE and (saf.outcome, saf.reason) == (Outcome.UNDETERMINED, "on-os-row")
    only = sorted(cves("Safari 27") - cves("macOS 26"))[0]
    assert verdict(evaluate(mac("26.7.3", safari="27.0"), CONTENT), only, "Safari 27").outcome == Outcome.VULNERABLE  # Tahoe's Safari 27
    assert not [v for v in evaluate(mac("26.7.3", safari="27.2"), CONTENT) if v.outcome == Outcome.VULNERABLE]  # the runner, as recorded


def test_an_unread_safari_is_undetermined():
    failed = {"sw_vers": {"state": "ok", "count": 1}, "safari": {"state": "failed", "count": 0, "error": "Safari's Info.plist not readable"}}
    vs = evaluate(mac("26.7.3", safari=None, sources=failed), CONTENT)
    [v] = [v for v in vs if v.check == "product:safari"]
    assert v.outcome in (Outcome.UNDETERMINED, Outcome.NOT_RUN) and v.blocker == "safari"


def test_findings_open_then_close_only_on_a_later_inventory_that_proves_them_fixed(env):
    from test_api import user
    s = make_sessionmaker(env)()
    for (rid, pkg), rec in ROWS.items():
        if pkg == "macOS 26":
            s.merge(Advisory(id=rid, ecosystem="Apple", package=pkg, modified=rec["modified"], record=rec))
    s.commit()
    c = user(env)
    token = c.post("/api/enroll-tokens").json()["token"]
    a = c.post("/api/agent/enroll", json={"token": token, "hostname": "mac-1", "os_name": "macOS 26.7.2", "ecosystem": "macOS"}).json()
    h = {"Authorization": f"Bearer {a['agent_key']}"}

    def report(inv):
        r = c.post("/api/agent/inventory", json=inv.to_doc(), headers=h)
        assert r.status_code == 200, r.text
        return {(f["package"], f["vuln_id"]): st for st in ("open", "resolved") for f in c.get(f"/api/findings?status={st}").json()}

    first = report(mac("26.7.2", safari=None))
    assert first[("macOS 26", "CVE-2026-111497")] == "open"
    failed = {"sw_vers": {"state": "failed", "count": 0, "error": "sw_vers: exit 1"}}
    assert report(mac(None, safari=None, sources=failed))[("macOS 26", "CVE-2026-111497")] == "open"  # an unread Mac proves nothing
    assert report(mac("26.7.3", safari=None))[("macOS 26", "CVE-2026-111497")] == "resolved"


@pytest.mark.parametrize("version", ["26.7.2", "27.0"])
def test_verdicts_and_rescan_agree(version):
    vs = evaluate(mac(version, safari="27.0"), CONTENT)
    vulnerable = sorted({(v.ecosystem, v.product, v.vuln_id) for v in vs if v.outcome == Outcome.VULNERABLE})
    assert vulnerable and parity.compare(vs, vulnerable)["ok"]


def test_the_report_speaks_of_a_mac():
    from nimstead.engine import report
    inv = mac("26.7.2", safari="27.2")
    out = report.build(inv, CONTENT, evaluate(inv, CONTENT))
    [g] = [g for g in out["vulnerable"] if g["product"] == "macOS 26"]
    assert g["action"] == "Update macOS to 26.7.3 or later" and g["family"] == "macos"
    assert "macos" in out["coverage"]["families"] and report.NOT_YET_MAC in out["coverage"]["statements"]
