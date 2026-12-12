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


def mac(version="26.7.2", safari="27.2", extra=None, sources=None, major=None, build="25G342", apps=()):
    pkgs = ([{"ecosystem": "Apple", "name": f"macOS {major or version.split('.')[0]}", "version": version}] if version else []) + \
           ([{"ecosystem": "Apple", "name": "Safari", "version": safari}] if safari else []) + \
           [{"ecosystem": "MacApp", "name": b, "version": v} for b, v in apps]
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
    os_ = [v for v in vs if v.product == "macOS 26" and v.ecosystem == "Apple"]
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
    [v] = [v for v in evaluate(mac("28.0", safari=None), CONTENT) if v.product == "macOS 28" and v.ecosystem == "Apple"]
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


def test_a_beta_build_doesnt_close_what_the_shipped_release_fixed():
    # review: a 26.7.3 beta (build ending in a lowercase letter) was judged as the shipped 26.7.3, closing its CVEs as confirmed
    fixed_in_next = [v.vuln_id for v in evaluate(mac("26.7.2"), CONTENT) if v.product == "macOS 26" and v.outcome == Outcome.VULNERABLE]
    assert fixed_in_next
    beta = verdict(evaluate(mac("26.7.3", build="25H5100a"), CONTENT), fixed_in_next[0], "macOS 26")
    assert (beta.outcome, beta.reason) == (Outcome.UNDETERMINED, "beta-build") and "25H5100a" in beta.detail
    shipped = verdict(evaluate(mac("26.7.3", build="25H342"), CONTENT), fixed_in_next[0], "macOS 26")
    assert shipped.outcome == Outcome.NOT_VULNERABLE
    bsi = verdict(evaluate(mac("26.7.3", build="25H342a", extra="(a)"), CONTENT), fixed_in_next[0], "macOS 26")
    assert bsi.outcome == Outcome.NOT_VULNERABLE  # a BSI's build ends in a letter too, and says so in its version


# --- T6: end of support (endoflife.date's macos cycles, recorded 2026-12-11) ---

def eol_content():
    from nimstead import lifecycle
    cycles = lifecycle.parse_eol(json.loads((FIX / "endoflife_macos.json").read_text(encoding="utf-8")))
    return Content.make(RECORDS, kev={"CVE-2026-111497"}, eol=cycles)


def test_a_mac_past_its_majors_end_gets_one_finding_naming_the_oldest_supported_major():
    vs = evaluate(mac("14.8.9", safari="26.6.1"), eol_content())
    [e] = [v for v in vs if v.vuln_id and v.vuln_id.startswith("EOL:")]
    assert (e.vuln_id, e.outcome, e.ecosystem, e.family) == ("EOL:macos-14", Outcome.VULNERABLE, "Lifecycle", "macos")
    assert "since 2026-09-14" in e.summary and "macOS 15" in e.summary
    # past its end, no advisory isn't evidence: what would read not vulnerable on macOS 14 is undetermined instead
    os_ = [v for v in vs if v.product == "macOS 14" and v.ecosystem == "Apple"]
    assert os_ and not [v for v in os_ if v.outcome == Outcome.NOT_VULNERABLE] and {v.reason for v in os_ if v.outcome == Outcome.UNDETERMINED} == {"end-of-life"}


def test_catalina_is_judged_on_its_own_cycle_not_on_10():
    # review: macOS 10.x majors are endoflife.date cycles like "10.15"; the cycle was "10", which it doesn't list
    [e] = [v for v in evaluate(mac("10.15.7", safari="15.6.1", build="19H2026"), eol_content()) if v.vuln_id and v.vuln_id.startswith("EOL:")]
    assert (e.vuln_id, e.outcome) == ("EOL:macos-10.15", Outcome.VULNERABLE) and "macOS 10.15" in e.summary


def test_a_supported_major_says_so_and_unknown_support_is_undetermined():
    [e] = [v for v in evaluate(mac("26.7.3"), eol_content()) if v.vuln_id == "EOL:macos-26"]
    assert e.outcome == Outcome.NOT_VULNERABLE
    [u] = [v for v in evaluate(mac("26.7.3"), CONTENT) if v.vuln_id == "EOL:macos-26"]  # no endoflife.date data loaded
    assert (u.outcome, u.reason) == (Outcome.UNDETERMINED, "eol-unknown")


def test_upgrading_to_a_supported_major_closes_the_end_of_support_finding():
    prior = [("Lifecycle", "macOS 14", "EOL:macos-14")]
    [gone] = [v for v in evaluate(mac("15.8.3"), eol_content(), prior) if v.vuln_id == "EOL:macos-14"]
    assert (gone.outcome, gone.reason) == (Outcome.NOT_APPLICABLE, "removed")
    failed = {"sw_vers": {"state": "failed", "count": 0}, "safari": {"state": "ok", "count": 1}}
    held = [v for v in evaluate(mac(None, sources=failed), eol_content(), prior) if v.vuln_id == "EOL:macos-14"]
    assert not [v for v in held if v.proves_absent]  # an unread Mac proves no upgrade: rescan keeps the finding open


def test_end_of_support_opens_and_closes_through_the_api(env):
    from test_api import user

    from nimstead import lifecycle
    s = make_sessionmaker(env)()
    cycles = lifecycle.parse_eol(json.loads((FIX / "endoflife_macos.json").read_text(encoding="utf-8")))
    s.merge(Advisory(id="EOL-macos", ecosystem="EOL", package="macos", modified="2026-12-11", record={"id": "EOL-macos", "cycles": cycles}))
    s.commit()
    c = user(env)
    token = c.post("/api/enroll-tokens").json()["token"]
    a = c.post("/api/agent/enroll", json={"token": token, "hostname": "mac-1", "os_name": "macOS 14.8.9", "ecosystem": "macOS"}).json()
    h = {"Authorization": f"Bearer {a['agent_key']}"}

    def report(inv):
        assert c.post("/api/agent/inventory", json=inv.to_doc(), headers=h).status_code == 200
        return {f["vuln_id"]: st for st in ("open", "resolved") for f in c.get(f"/api/findings?status={st}").json()}

    assert report(mac("14.8.9", safari=None))["EOL:macos-14"] == "open"
    assert report(mac("15.8.3", safari=None))["EOL:macos-14"] == "resolved"



# --- T8b: curated Mac apps, judged like Windows apps, against their own MacApp rows ---

def chrome_record(fixed="158.0.8127.110", cid="CVE-2099-5001"):
    return {"id": cid, "aliases": [], "modified": "2026-12-01", "summary": "Chrome bug",
            "affected": [{"package": {"ecosystem": "MacApp", "name": "google:chrome"},
                          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}]}


APPS_OK = {"sw_vers": {"state": "ok", "count": 1}, "safari": {"state": "ok", "count": 1}, "mac_apps": {"state": "ok", "count": 1}}


def test_a_curated_mac_app_is_judged_against_its_mac_rows():
    c = Content.make({**RECORDS, ("MacApp", "google:chrome"): [chrome_record()]})
    vs = evaluate(mac(apps=[("com.google.Chrome", "158.0.8127.108")], sources=APPS_OK), c)
    v = verdict(vs, "CVE-2099-5001", "google:chrome")
    assert (v.outcome, v.ecosystem, v.family, v.fixed, v.source) == (Outcome.VULNERABLE, "MacApp", "app", "158.0.8127.110", "NVD")
    assert v.grade == Grade.REASONABLE and v.instance == "com.google.Chrome 158.0.8127.108"
    up = evaluate(mac(apps=[("com.google.Chrome", "158.0.8127.110")], sources=APPS_OK), c)
    assert verdict(up, "CVE-2099-5001", "google:chrome").outcome == Outcome.NOT_VULNERABLE


def test_a_windows_row_never_judges_a_mac():
    win = chrome_record()
    win["affected"][0]["package"]["ecosystem"] = "WinApp"
    c = Content.make({**RECORDS, ("WinApp", "google:chrome"): [win]})
    vs = evaluate(mac(apps=[("com.google.Chrome", "158.0.8127.108")], sources=APPS_OK), c)
    assert not [v for v in vs if v.vuln_id == "CVE-2099-5001"]


def test_the_curated_list_says_absent_only_when_the_apps_were_read_in_full():
    vs = evaluate(mac(sources=APPS_OK), CONTENT)
    vlc = [v for v in vs if v.product == "videolan:vlc_media_player"]
    assert [(v.outcome, v.ecosystem) for v in vlc] == [(Outcome.NOT_APPLICABLE, "MacApp")]
    partial = {**APPS_OK, "mac_apps": {"state": "partial", "count": 1, "error": "1 app bundles skipped"}}
    [u] = [v for v in evaluate(mac(sources=partial), CONTENT) if v.product == "videolan:vlc_media_player"]
    assert u.outcome == Outcome.UNDETERMINED


def test_an_unreadable_app_version_is_undetermined_never_clean():
    c = Content.make({**RECORDS, ("MacApp", "google:chrome"): [chrome_record()]})
    vs = evaluate(mac(apps=[("com.google.Chrome", "")], sources=APPS_OK), c)
    [v] = [v for v in vs if v.product == "google:chrome"]
    assert (v.outcome, v.reason) == (Outcome.UNDETERMINED, "unreadable-version")


def test_a_bundle_off_the_list_is_ignored():
    vs = evaluate(mac(apps=[("com.example.private", "1.0")], sources=APPS_OK), CONTENT)
    assert not [v for v in vs if "example" in (v.product or "") or "example" in (v.instance or "")]


def test_an_uninstalled_app_closes_its_finding_once_the_apps_were_read_in_full():
    c = Content.make({**RECORDS, ("MacApp", "google:chrome"): [chrome_record()]})
    prior = [("MacApp", "google:chrome", "CVE-2099-5001")]
    gone = [(v.outcome, v.vuln_id) for v in evaluate(mac(sources=APPS_OK), c, prior) if v.product == "google:chrome"]
    assert gone == [(Outcome.NOT_APPLICABLE, None)]  # the product isn't installed: rescan closes each of its findings
    partial = {**APPS_OK, "mac_apps": {"state": "partial", "count": 0, "error": "x"}}
    [held] = [v for v in evaluate(mac(sources=partial), c, prior) if v.vuln_id == "CVE-2099-5001"]
    assert held.outcome == Outcome.UNDETERMINED


def test_a_mac_app_finding_says_how_its_rule_was_proven(env):
    from test_api import user
    s = make_sessionmaker(env)()
    s.merge(Advisory(id="CVE-2099-5001", ecosystem="MacApp", package="google:chrome", modified="2026-12-01", record=chrome_record()))
    s.commit()
    c = user(env)
    token = c.post("/api/enroll-tokens").json()["token"]
    a = c.post("/api/agent/enroll", json={"token": token, "hostname": "mac-1", "os_name": "macOS 26.7.2", "ecosystem": "macOS"}).json()
    inv = mac(apps=[("com.google.Chrome", "158.0.8127.108")], sources=APPS_OK)
    assert c.post("/api/agent/inventory", json=inv.to_doc(), headers={"Authorization": f"Bearer {a['agent_key']}"}).status_code == 200
    [f] = [f for f in c.get("/api/findings").json() if f["vuln_id"] == "CVE-2099-5001"]
    assert (f["ecosystem"], f["package"], f["rule_evidence"], f["plannable"]) == ("MacApp", "google:chrome", "real name", False)
    assert f["refusal"].startswith("Nimstead doesn't update Mac apps yet.")


def test_two_copies_of_an_app_on_a_mac_show_the_oldest_and_name_the_other(env):
    # review: the row was whichever copy sorted first as text ("99.0" after "158.0"), with no "Also affected" line
    from test_api import user
    s = make_sessionmaker(env)()
    s.merge(Advisory(id="CVE-2099-5001", ecosystem="MacApp", package="google:chrome", modified="2026-12-01", record=chrome_record()))
    s.commit()
    c = user(env)
    token = c.post("/api/enroll-tokens").json()["token"]
    a = c.post("/api/agent/enroll", json={"token": token, "hostname": "mac-1", "os_name": "macOS 26.7.2", "ecosystem": "macOS"}).json()
    inv = mac(apps=[("com.google.Chrome", "158.0.8127.108"), ("com.google.Chrome", "99.0.4844.51")], sources=APPS_OK)
    assert c.post("/api/agent/inventory", json=inv.to_doc(), headers={"Authorization": f"Bearer {a['agent_key']}"}).status_code == 200
    [f] = [f for f in c.get("/api/findings").json() if f["vuln_id"] == "CVE-2099-5001"]
    assert f["installed_version"] == "99.0.4844.51" and "Also affected on this host: 158.0.8127.108" in f["summary"]


# --- Checkpoint C: a Mac's findings flow everywhere a finding goes: Progress, a ticket, the evidence pack ---

def test_a_macs_findings_reach_progress_a_ticket_and_the_evidence_pack(env, tmp_path, monkeypatch):
    import io
    import zipfile

    from sqlalchemy import select
    from test_api import user

    from nimstead import evidence, sso, tickets
    from nimstead.db import Org, TicketSettings
    monkeypatch.setattr(evidence, "KEY_FILE", tmp_path / "k.pem")
    s = make_sessionmaker(env)()
    for (rid, pkg), rec in ROWS.items():
        s.merge(Advisory(id=rid, ecosystem="Apple", package=pkg, modified=rec["modified"], record=rec))
    s.commit()
    c = user(env)
    token = c.post("/api/enroll-tokens").json()["token"]
    a = c.post("/api/agent/enroll", json={"token": token, "hostname": "mac-1", "os_name": "macOS 26.7.2", "ecosystem": "macOS"}).json()
    assert c.post("/api/agent/inventory", json=mac("26.7.2", safari=None).to_doc(), headers={"Authorization": f"Bearer {a['agent_key']}"}).status_code == 200
    open_mac = [f for f in c.get("/api/findings").json() if f["ecosystem"] == "Apple"]
    assert open_mac
    assert sum(c.get("/api/progress", params={"days": 30}).json()["days"][-1]["open"].values()) == len(open_mac)
    org_id = s.scalar(select(Org.id))
    cfg = TicketSettings(org_id=org_id, kind="gitlab", site="https://gitlab.example.com", user="", token=sso.seal("glpat-tok"),
                         default_project="platform/ops", routes=[], min_priority="low", enabled=True)
    s.add(cfg)
    s.commit()
    groups = list(tickets.desired(s, org_id, cfg)[0].values())
    g = next(g for g in groups if g["ecosystem"] == "Apple")
    p = tickets.payload(g, cfg, tickets.MarkdownStyle())
    assert p["title"].startswith("Update `macOS 26` to `26.7.3` on 1 machine")
    assert "Software Update or your MDM" in p["body"] and "Nimstead doesn't update Macs" in p["body"]
    pack = c.get("/api/evidence/pack")
    assert pack.status_code == 200
    body = json.loads(zipfile.ZipFile(io.BytesIO(pack.content)).read("pack.json"))
    assert "mac-1" in json.dumps(body) and open_mac[0]["vuln_id"] in json.dumps(body)


@pytest.mark.parametrize("version,safari,product", [("26.7.2-rc", "27.2", "macOS 26"), ("26.7.2", "27.2b", "Safari 27")])
def test_a_version_the_comparator_cant_order_is_undetermined_never_clean(version, safari, product):
    vs = [v for v in evaluate(mac(version, safari=safari), CONTENT) if v.product == product]
    assert vs and all(v.outcome == Outcome.UNDETERMINED for v in vs)


def test_an_unorderable_safari_holds_its_open_findings_never_closes_them_as_removed():
    # second review: "27.2b" was keyed "Safari", not "Safari 27", so with Safari read in full its open findings looked uninstalled
    cve = sorted(r["aliases"][0] for r in RECORDS[("Apple", "Safari 27")])[0]
    [held] = [v for v in evaluate(mac(safari="27.2b"), CONTENT, [("Apple", "Safari 27", cve)]) if v.vuln_id == cve]
    assert held.outcome == Outcome.UNDETERMINED


@pytest.mark.parametrize("safari", ["1000.1", "1000.1b"])
def test_safari_is_keyed_on_its_whole_major(safari):
    from nimstead.engine.collection import mac_installs
    [s] = [i for i in mac_installs(mac(safari=safari)) if i.keys[0].startswith("Safari")]
    assert s.keys == ("Safari 1000",)
