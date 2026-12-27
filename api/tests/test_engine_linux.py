"""The engine on Linux (spec section 7): the distro's own fix against the distro's own package database, T-numbers from section 12."""

import copy
import tracemalloc
from collections import defaultdict

from sqlalchemy import select
from test_api import user
from test_engine import one

from nimstead import engine, remediate
from nimstead.db import Advisory, Asset, Finding, InstalledPackage, ScanRecord, make_sessionmaker
from nimstead.engine import parity, report
from nimstead.engine.collection import Inventory, installs, valid_document
from nimstead.engine.content import Content
from nimstead.engine.evaluate import evaluate
from nimstead.engine.model import Grade, Outcome
from nimstead.engine.paths import _vectors

DEB, ALMA = "Debian:13", "AlmaLinux:9"
CYCLES = {"debian": {"13": "2030-06-30", "11": "2026-08-31"}, "almalinux": {"9": "2032-05-31"}}


def deb(cve, src, fixed=None, urgency="not yet assigned", eco=DEB, also=()):
    events = [{"introduced": "0"}, *([{"fixed": fixed}] if fixed else [])]
    return {"id": f"DEBIAN-{cve}", "upstream": [cve], "modified": "2026-10-20T00:00:00Z", "summary": f"Flaw {cve}",
            "affected": [{"package": {"ecosystem": eco, "name": src}, "ranges": [{"type": "ECOSYSTEM", "events": events}],
                          "ecosystem_specific": {"urgency": urgency}}, *also]}


def alsa(cve, src, fixed):
    return {"id": f"ALSA-{cve}", "upstream": [cve], "modified": "2026-10-20T00:00:00Z",
            "affected": [{"package": {"ecosystem": ALMA, "name": src}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}]}


def pkg(name, version, source=None, source_version=None):
    return {"name": name, "version": version, "source": source or name, **({"source_version": source_version} if source_version else {})}


def ldoc(*pkgs, eco=DEB, db=None, facts=None, read="2026-11-03T10:00:00Z"):
    pkgs = [dict(p, ecosystem=eco) for p in pkgs]
    return {"hostname": "deb-1", "os_name": "Debian GNU/Linux 13 (trixie)", "ecosystem": eco, "agent_version": "0.4.0", "collected_at": read,
            "facts": {"os_id": "debian", "os_version_id": "13", "kernel_release": "6.12.48+deb13-amd64", "pending_reboot": None, **(facts or {})},
            "collection": {"v": 1, "sources": {"os_release": {"state": "ok", "count": 1}, "package_db": db or {"state": "ok", "count": len(pkgs), "exit": 0}}},
            "packages": pkgs}


def lcontent(*recs, eco=DEB, universe=(), eol=True):
    records = defaultdict(list)
    for r in recs:
        for name in {a["package"]["name"] for a in r["affected"] if a["package"]["ecosystem"] == eco}:
            records[eco, name].append(r)
    product = "debian" if eco.startswith("Debian") else "almalinux"
    return Content.make(dict(records), feeds={eco}, universe={k for _, k in records} | set(universe), eol=CYCLES[product] if eol else None)


def run(d, c, prior=()):
    return evaluate(Inventory.from_doc(d), c, prior)


SSL = (pkg("libssl3t64", "3.5.1-1+deb13u1", "openssl"), pkg("openssl", "3.5.1-1+deb13u1"))


# ---- R7.4, T11: the distro's fix, the distro's comparison

def test_t11_debian_backport_one_install_per_source_judged_once_with_its_grade():
    vs = run(ldoc(*SSL), lcontent(deb("CVE-2026-1", "openssl", "3.5.1-1+deb13u2"), deb("CVE-2026-2", "openssl", "3.5.1-1+deb13u1"),
                                  deb("CVE-2026-3", "openssl", "3.4.0-1"), universe={"curl"}))
    v = one(vs, vuln_id="CVE-2026-1")
    assert (v.outcome, v.grade, v.source, v.fixed, v.family) == (Outcome.VULNERABLE, Grade.CONFIRMED, "Debian", "3.5.1-1+deb13u2", "distro")
    assert v.instance == "openssl 3.5.1-1+deb13u1" and "dpkg database: libssl3t64, openssl" in v.observed and not v.detail
    assert one(vs, vuln_id="CVE-2026-2").outcome == Outcome.NOT_VULNERABLE  # same upstream, fixed distro revision
    assert one(vs, vuln_id="CVE-2026-3").outcome == Outcome.NOT_VULNERABLE
    assert (one(vs, check="product:curl").outcome) == Outcome.NOT_APPLICABLE  # the distro has advisories for it; it isn't installed


def test_a_record_naming_several_cves_is_judged_on_the_worst_of_them_as_its_finding_is():
    rec = deb("CVE-2026-1000", "openssl", "3.5.1-1+deb13u2")
    rec["upstream"] = ["CVE-2026-1000", "CVE-2026-2000"]
    c = Content.make({(DEB, "openssl"): [rec]}, kev={"CVE-2026-2000"}, cvss={"CVE-2026-1000": 4.0, "CVE-2026-2000": 9.8}, feeds={DEB})
    v = one(run(ldoc(*SSL), c), vuln_id="CVE-2026-1000")
    assert (v.outcome, v.kev, v.cvss, v.cvss_source) == (Outcome.VULNERABLE, True, 9.8, "NVD")


def test_t11_rpm_backport_and_t19_a_half_finished_upgrade_is_two_installs():
    d = ldoc(pkg("openssl-libs", "1:3.0.7-27.el9", "openssl"), pkg("openssl", "1:3.0.7-28.el9"), eco=ALMA)
    vs = run(d, lcontent(alsa("CVE-2026-1", "openssl", "1:3.0.7-28.el9"), alsa("CVE-2026-2", "openssl", "1:3.0.7-25.el9"), eco=ALMA))
    assert {(v.instance, v.outcome) for v in vs if v.vuln_id == "CVE-2026-1"} == {("openssl 1:3.0.7-27.el9", Outcome.VULNERABLE),
                                                                                  ("openssl 1:3.0.7-28.el9", Outcome.NOT_VULNERABLE)}
    assert all(v.outcome == Outcome.NOT_VULNERABLE for v in vs if v.vuln_id == "CVE-2026-2")
    assert one(vs, vuln_id="CVE-2026-1", outcome=Outcome.VULNERABLE).source == "AlmaLinux"


# ---- DECISIONS 204: AlmaLinux and Rocky often name the binary package. Names, versions and fixes below are from their real notices.

def rlsa(nid, cve, fixes, eco=ALMA, **more):
    """One notice as it is stored: a record per package it names."""
    return [{"id": nid, "upstream": [cve], "modified": "2026-10-20T00:00:00Z", "summary": "Important: x security update", **more,
             "affected": [{"package": {"ecosystem": eco, "name": n}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": f}]}]}]}
            for n, f in fixes.items()]


KRB = [pkg("krb5-libs", "0:1.19.1-15.el9_0", "krb5"), pkg("krb5-workstation", "0:1.19.1-15.el9_0", "krb5")]
KRB_FIX = rlsa("ALSA-2022:8637", "CVE-2022-42898", {n: "1.19.1-24.el9_1" for n in ("krb5-devel", "krb5-libs", "krb5-server", "krb5-workstation")})


def test_a_notice_that_names_only_installed_binaries_is_judged_once_under_their_source():
    vs = run(ldoc(*KRB, eco=ALMA), lcontent(*KRB_FIX, eco=ALMA))
    v = one(vs, vuln_id="CVE-2022-42898")
    assert (v.product, v.outcome, v.fixed, v.instance) == ("krb5", Outcome.VULNERABLE, "1.19.1-24.el9_1", "krb5 0:1.19.1-15.el9_0")
    assert {v.product for v in vs if v.outcome == Outcome.NOT_APPLICABLE} == {"krb5-devel", "krb5-server"}  # what is installed isn't called absent
    fixed = [dict(p, version="0:1.19.1-24.el9_1") for p in KRB]
    assert one(run(ldoc(*fixed, eco=ALMA), lcontent(*KRB_FIX, eco=ALMA)), vuln_id="CVE-2022-42898").outcome == Outcome.NOT_VULNERABLE


def test_a_binary_with_its_own_version_is_judged_by_its_own_entry():
    """perl 5.32.1 builds perl-Errno as 1.30, and a notice gives each its own fix: 1.30 is never compared with 5.32."""
    c = lcontent(*rlsa("ALSA-2024:2228", "CVE-2023-47038", {"perl": "4:5.32.1-481.el9", "perl-Errno": "1.30-481.el9", "perl-interpreter": "4:5.32.1-481.el9"}), eco=ALMA)
    new = (pkg("perl-Errno", "0:1.30-481.el9", "perl"), pkg("perl-interpreter", "4:5.32.1-481.el9", "perl"))
    assert {v.outcome for v in run(ldoc(*new, eco=ALMA), c) if v.vuln_id} == {Outcome.NOT_VULNERABLE}
    old = run(ldoc(pkg("perl-Errno", "0:1.30-480.el9", "perl"), new[1], eco=ALMA), c)
    assert {(v.instance, v.outcome, v.fixed) for v in old if v.ecosystem == ALMA and v.vuln_id} == {("perl 0:1.30-480.el9", Outcome.VULNERABLE, "1.30-481.el9"),
                                                                            ("perl 4:5.32.1-481.el9", Outcome.NOT_VULNERABLE, "4:5.32.1-481.el9")}


def test_two_binaries_of_one_source_with_different_fixes_take_the_later():
    c = lcontent(*rlsa("ALSA-1", "CVE-2026-1", {"krb5-libs": "1.19.1-20.el9", "krb5-workstation": "1.19.1-24.el9"}), eco=ALMA)
    assert one(run(ldoc(*KRB, eco=ALMA), c), vuln_id="CVE-2026-1").fixed == "1.19.1-24.el9"


def test_an_entry_dropped_from_a_notice_never_hides_a_live_one():
    """A correction can withdraw a notice for one package and keep it for another (feeds.sync_osv)."""
    libs, tools = rlsa("ALSA-1", "CVE-2026-1", {"krb5-libs": "1.19.1-24.el9", "krb5-workstation": "1.19.1-24.el9"})
    source = rlsa("ALSA-1", "CVE-2026-1", {"krb5": "1.19.1-24.el9"})[0]
    gone = {"withdrawn": "2026-12-01T00:00:00Z"}
    for recs in ((libs | gone, tools), (libs, tools | gone), (libs | gone, tools | gone, source)):
        assert one(run(ldoc(*KRB, eco=ALMA), lcontent(*recs, eco=ALMA)), vuln_id="CVE-2026-1").outcome == Outcome.VULNERABLE
    assert not [v for v in run(ldoc(*KRB, eco=ALMA), lcontent(libs | gone, tools | gone, eco=ALMA)) if v.vuln_id == "CVE-2026-1"]


def test_a_malformed_notice_for_one_binary_doesnt_stop_the_others_being_judged():
    good = rlsa("ALSA-1", "CVE-2026-1", {"krb5-workstation": "1.19.1-24.el9"})
    for ranges in (None, [{"type": "ECOSYSTEM", "events": None}], [{"type": "ECOSYSTEM", "events": [{"fixed": None}]}], [{"type": "ECOSYSTEM", "events": [{"fixed": 5}]}]):
        bad = rlsa("ALSA-1", "CVE-2026-1", {"krb5-libs": "1"})[0]
        bad["affected"][0]["ranges"] = ranges
        assert one(run(ldoc(*KRB, eco=ALMA), lcontent(bad, *good, eco=ALMA)), vuln_id="CVE-2026-1", outcome=Outcome.VULNERABLE), ranges


def test_only_almalinux_and_rocky_match_by_binary_name():
    """Debian's advisories name sources: a record that happens to carry a binary's name is another package's."""
    vs = run(ldoc(*SSL), lcontent(deb("CVE-2026-1", "libssl3t64", "9.9-1")))
    assert not [v for v in vs if v.vuln_id == "CVE-2026-1"]


# Debian 13, from the first real run: util-linux 2.41-5 builds bsdutils as 1:2.41-5 and login as 1:4.16.0-2+really2.41-5
UTIL = (pkg("fdisk", "2.41-5", "util-linux"), pkg("bsdutils", "1:2.41-5", "util-linux", "2.41-5"),
        pkg("login", "1:4.16.0-2+really2.41-5", "util-linux", "2.41-5"))
UTIL_FIX = deb("CVE-2026-9", "util-linux", "2.41.5-0+deb13u1")


def test_decision_84_a_binary_versioned_unlike_its_source_is_judged_by_the_source_version():
    vs = run(ldoc(*UTIL), lcontent(UTIL_FIX))
    [v] = [v for v in vs if v.vuln_id == "CVE-2026-9"]  # one install: the epoch no longer splits it off past the fix
    assert (v.outcome, v.instance, v.fixed) == (Outcome.VULNERABLE, "util-linux 2.41-5", "2.41.5-0+deb13u1")
    assert "bsdutils 1:2.41-5" in v.observed and "login 1:4.16.0-2+really2.41-5" in v.observed and "fdisk" in v.observed
    bsd = run(ldoc(UTIL[1]), lcontent(UTIL_FIX))  # bsdutils alone, which compared by its own version read not-vulnerable
    assert one(bsd, vuln_id="CVE-2026-9").outcome == Outcome.VULNERABLE


def test_decision_84_an_old_agent_without_source_versions_is_judged_as_before():
    old = [{k: v for k, v in p.items() if k != "source_version"} for p in UTIL]
    vs = run(ldoc(*old), lcontent(UTIL_FIX))
    assert {(v.instance, v.outcome) for v in vs if v.vuln_id == "CVE-2026-9"} == {
        ("util-linux 2.41-5", Outcome.VULNERABLE), ("util-linux 1:2.41-5", Outcome.NOT_VULNERABLE),
        ("util-linux 1:4.16.0-2+really2.41-5", Outcome.NOT_VULNERABLE)}


def test_t12_another_release_or_module_stream_never_matches():
    other = {"package": {"ecosystem": "Debian:12", "name": "openssl"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.9.0-1"}]}]}
    v = one(run(ldoc(*SSL), lcontent(deb("CVE-2026-1", "openssl", "3.5.0-1", also=[other]))), vuln_id="CVE-2026-1")
    assert (v.outcome, v.fixed) == (Outcome.NOT_VULNERABLE, "3.5.0-1")  # Debian 12's later fix says nothing about Debian 13
    node18 = pkg("nodejs", "1:18.19.0-1.module_el9.3.0+38+a1b2c3", "nodejs")
    c = lcontent(alsa("CVE-2026-5", "nodejs", "1:20.11.0-1.module_el9.3.0+40+d4e5f6"), alsa("CVE-2026-6", "nodejs", "1:18.20.0-1.module_el9.4.0+41+abc"), eco=ALMA)
    vs = run(ldoc(node18, eco=ALMA), c)
    assert (one(vs, vuln_id="CVE-2026-5").outcome, one(vs, vuln_id="CVE-2026-5").reason) == (Outcome.UNDETERMINED, "other-stream")
    assert one(vs, vuln_id="CVE-2026-6").outcome == Outcome.VULNERABLE
    plain = run(ldoc(pkg("nodejs", "1:16.20.2-8.el9"), eco=ALMA), c)  # the non-modular stream against module fixes
    assert {v.reason for v in plain if v.ecosystem == ALMA and v.vuln_id} == {"other-stream"}


def test_t10_a_version_the_package_manager_would_never_install_is_undetermined():
    v = one(run(ldoc(pkg("openssl", "not-a-version")), lcontent(deb("CVE-2026-1", "openssl", "3.5.1-1+deb13u2"))), vuln_id="CVE-2026-1")
    assert (v.outcome, v.reason) == (Outcome.UNDETERMINED, "incomparable")


# ---- R7.5, R7.6, T13: unfixed statuses and end of support

def test_t13_no_fix_planned_is_its_own_outcome_and_no_fix_yet_another():
    vs = run(ldoc(*SSL), lcontent(deb("CVE-2026-7", "openssl", urgency="unimportant"), deb("CVE-2026-8", "openssl")))
    assert (one(vs, vuln_id="CVE-2026-7").outcome, one(vs, vuln_id="CVE-2026-7").vendor_status) == (Outcome.VULNERABLE, "no-fix-planned")
    assert one(vs, vuln_id="CVE-2026-8").vendor_status == "no-fix-yet"


def test_t13_an_end_of_life_release_says_so_and_its_patch_state_is_undetermined():
    d = ldoc(*[dict(p, version="3.0.15-1~deb11u1") for p in SSL], eco="Debian:11")
    c = lcontent(deb("CVE-2026-1", "openssl", "3.0.16-1~deb11u1", eco="Debian:11"), deb("CVE-2026-2", "openssl", "3.0.14-1", eco="Debian:11"), eco="Debian:11")
    vs = run(d, c)
    eol = one(vs, vuln_id="EOL:debian-11")
    assert (eol.outcome, eol.grade, eol.source) == (Outcome.VULNERABLE, Grade.REASONABLE, "endoflife.date") and "since 2026-08-31" in eol.summary
    assert one(vs, vuln_id="CVE-2026-1").outcome == Outcome.VULNERABLE  # still positive evidence
    assert (one(vs, vuln_id="CVE-2026-2").outcome, one(vs, vuln_id="CVE-2026-2").reason) == (Outcome.UNDETERMINED, "end-of-life")
    assert one(run(ldoc(*SSL), lcontent(deb("CVE-2026-1", "openssl", "3.5.1-1+deb13u2"))), vuln_id="EOL:debian-13").outcome == Outcome.NOT_VULNERABLE
    assert one(run(ldoc(*SSL), lcontent(eol=False)), vuln_id="EOL:debian-13").reason == "eol-unknown"
    assert one(run(ldoc(*SSL, read=None), lcontent()), vuln_id="EOL:debian-13").reason == "eol-unknown"  # judged as of the read, never today
    r = report.build(Inventory.from_doc(d), c, vs)
    assert next(g for g in r["vulnerable"] if g["product"] == "debian 11")["action"] == "Upgrade to a supported release"
    assert parity.compare(vs, [("Debian:11", "openssl", "CVE-2026-1")])["ok"]  # rescan doesn't judge it: explained, not a bug


# ---- R7.7: kernels

def test_r77_a_kernel_installed_but_not_running_is_its_own_state_and_a_newer_fix_means_restart():
    running = pkg("linux-image-6.12.38+deb13-amd64", "6.12.38-1", "linux")
    newer = pkg("linux-image-6.12.48+deb13-amd64", "6.12.48-1", "linux")
    c = lcontent(deb("CVE-2026-1", "linux", "6.12.41-1"), deb("CVE-2026-2", "linux", "6.12.50-1"))
    vs = run(ldoc(running, newer, facts={"kernel_release": "6.12.38+deb13-amd64"}), c)
    live = one(vs, vuln_id="CVE-2026-1", instance="linux 6.12.38-1")
    assert (live.outcome, live.kernel, live.pending_reboot) == (Outcome.VULNERABLE, "running", True)
    assert one(vs, vuln_id="CVE-2026-1", instance="linux 6.12.48-1").kernel == "not-running"
    assert not one(vs, vuln_id="CVE-2026-2", instance="linux 6.12.38-1").pending_reboot  # no installed kernel fixes this one
    assert one(vs, vuln_id="CVE-2026-2", instance="linux 6.12.48-1").outcome == Outcome.VULNERABLE
    text = report.render(report.build(Inventory.from_doc(ldoc(running, newer, facts={"kernel_release": "6.12.38+deb13-amd64"})), c, vs))
    assert "fixed in a newer kernel that's already installed" in text and "installed but not running" in text
    rpm = ldoc(pkg("kernel-core", "0:5.14.0-427.13.1.el9_4", "kernel"), eco=ALMA, facts={"kernel_release": "5.14.0-427.13.1.el9_4.x86_64"})
    assert one(run(rpm, lcontent(alsa("CVE-2026-3", "kernel", "0:5.14.0-503.11.1.el9_5"), eco=ALMA)), vuln_id="CVE-2026-3").kernel == "running"


def test_r77_a_running_kernel_no_package_installed_is_undetermined_never_clean():
    v = one(run(ldoc(*SSL, facts={"kernel_release": "6.6.87.2-microsoft-standard-WSL2"}), lcontent()), check="product:running-kernel")
    assert (v.outcome, v.reason) == (Outcome.UNDETERMINED, "kernel-unpackaged") and "no kernel package is installed" in v.detail


# ---- verdict integrity: T2, T3, T4, R4.3, old agents

def test_t2_t3_a_package_database_not_read_in_full_judges_nothing_and_never_says_not_installed():
    c = lcontent(deb("CVE-2026-1", "openssl", "3.5.1-1+deb13u2"), universe={"curl"})
    for db, outcome, reason in [({"state": "failed", "count": 0, "exit": 2, "error": "dpkg-query exited 2: cannot open status"}, Outcome.NOT_RUN, "precondition-unknown"),
                                ({"state": "partial", "count": 2, "exit": 1, "error": "dpkg-query exited 1"}, Outcome.UNDETERMINED, "source-partial"),
                                ({"state": "ok", "count": 0, "exit": 0}, Outcome.NOT_RUN, "empty-list"),
                                ({"state": "ok", "count": 900, "exit": 0}, Outcome.UNDETERMINED, "source-partial")]:  # 900 read, 2 arrived
        vs = run(ldoc(*SSL, db=db), c, prior=[(DEB, "openssl", "CVE-2026-1")])
        assert not [v for v in vs if v.outcome in (Outcome.NOT_APPLICABLE, Outcome.NOT_VULNERABLE) and v.ecosystem == DEB], db
        assert (one(vs, check="product:curl").outcome, one(vs, check="product:curl").reason, one(vs, check="product:curl").blocker) == (outcome, reason, "package_db")
        assert one(vs, vuln_id="CVE-2026-1").reason == "not-reassessed"  # T7: the open finding stays open
        assert report.build(Inventory.from_doc(ldoc(*SSL, db=db)), c, vs)["headline"]["status"] == "not-assessed"


def test_t4_an_unknown_platform_and_a_missing_feed_are_not_run_and_say_why():
    d = ldoc(*SSL, eco="", facts={"os_unmatched": "no advisory feed maps this platform: ID=linuxmint VERSION_ID=22"})
    v = one(run(d, lcontent()), check="product:platform")
    assert (v.outcome, v.reason, v.family) == (Outcome.NOT_RUN, "unsupported-platform", "distro") and "linuxmint" in v.detail
    assert "package patch state was not assessed" in report.render(report.build(Inventory.from_doc(d), lcontent(), [v]))
    v = one(run(ldoc(*SSL), Content.make({})), check=f"product:{DEB}")
    assert (v.outcome, v.reason) == (Outcome.NOT_RUN, "feed-missing")


def test_an_old_linux_agent_is_not_run_never_clean():
    d = ldoc(*SSL)
    del d["collection"]
    vs = run(d, lcontent(deb("CVE-2026-1", "openssl", "3.5.1-1+deb13u2"), universe={"curl"}))
    assert [(v.check, v.outcome, v.reason) for v in vs] == [("product:platform", Outcome.NOT_RUN, "no-collection-document")]  # nothing judged


def test_the_linux_document_with_its_exit_status_is_valid_and_bounded():
    assert valid_document(ldoc(*SSL)["collection"])
    assert not valid_document({"v": 1, "sources": {"package_db": {"state": "ok", "count": 1, "exit": "0"}}})
    assert not valid_document({"v": 1, "sources": {"package_db": {"state": "ok", "count": 1, "exit": True}}})


# ---- end to end, against rescan

def seed(url):
    s = make_sessionmaker(url)()
    for rec in (deb("CVE-2026-1", "openssl", "3.5.1-1+deb13u2"), deb("CVE-2026-2", "openssl", "3.5.0-1"), deb("CVE-2026-3", "curl", "8.0-1"),
                deb("CVE-2026-7", "openssl", urgency="unimportant")):
        s.merge(Advisory(id=rec["id"], ecosystem=DEB, package=rec["affected"][0]["package"]["name"], modified=rec["modified"], record=rec))
    s.merge(Advisory(id="EOL-debian", ecosystem="EOL", package="debian", modified="2026-11-01", record={"id": "EOL-debian", "cycles": CYCLES["debian"]}))
    s.commit()
    return s


def test_linux_report_and_parity_through_the_api_and_a_failed_read_keeps_the_last_list(env):
    s = seed(env)
    c = user(env)
    token = c.post("/api/enroll-tokens").json()["token"]
    a = c.post("/api/agent/enroll", json={"token": token, "hostname": "deb-1", "ecosystem": DEB}).json()
    h = {"Authorization": f"Bearer {a['agent_key']}"}
    inv = ldoc(*SSL, pkg("bash", "5.2.37-2"))
    assert c.post("/api/agent/inventory", headers=h, json=inv).status_code == 200
    aid = a["asset_id"]
    body = c.get(f"/api/assets/{aid}/scan-report").json()
    assert body["headline"]["status"] == "vulnerable" and body["coverage"]["families"]["distro"]["determined"] >= 4
    assert {x["name"]: x["state"] for x in body["coverage"]["sources"]} == {"os_release": "ok", "package_db": "ok"}
    text = report.render(body)
    assert "Distribution packages" in text and "Windows" not in text and "doesn't plan to fix 1" in text

    def check():
        s.expire_all()
        asset = s.get(Asset, aid)
        stored = Inventory.from_asset(asset, s.scalars(select(InstalledPackage).where(InstalledPackage.asset_id == aid)).all())
        verdicts, _ = engine.scan_inventory(s, stored, engine.prior_findings(s, asset))
        found = [(f.ecosystem, f.package, f.vuln_id) for f in s.scalars(select(Finding).where(Finding.asset_id == aid, Finding.status.in_(("open", "accepted"))))]
        return parity.compare(verdicts, found), found
    p, found = check()
    assert p["ok"] and p["agree"] == 2 and len(found) == 2, p  # CVE-2026-1 and the unfixed CVE-2026-7

    broken = copy.deepcopy(inv)
    broken["packages"], broken["collection"]["sources"]["package_db"] = [], {"state": "failed", "count": 0, "exit": 2, "error": "dpkg-query exited 2"}
    assert c.post("/api/agent/inventory", headers=h, json=broken).status_code == 200
    s.expire_all()
    assert len(s.scalars(select(InstalledPackage).where(InstalledPackage.asset_id == aid)).all()) == 3  # the last list stays, so rescan closes nothing
    p, found = check()
    assert len(found) == 2 and p["ok"] and {x["engine"] for x in p["explained"]} == {"not-reassessed"}
    body = c.get(f"/api/assets/{aid}/scan-report").json()
    assert body["headline"]["status"] == "not-assessed"
    assert any(g["reason"] == "precondition-unknown" and g["blocked_by"] == "package_db" for g in body["undetermined"])


def test_decision_84_rescan_stores_and_compares_the_source_version_and_an_old_agent_still_works(env):
    s = make_sessionmaker(env)()
    s.merge(Advisory(id=UTIL_FIX["id"], ecosystem=DEB, package="util-linux", modified=UTIL_FIX["modified"], record=UTIL_FIX))
    s.commit()
    c = user(env)

    def host(name, packages):
        a = c.post("/api/agent/enroll", json={"token": c.post("/api/enroll-tokens").json()["token"], "hostname": name, "ecosystem": DEB}).json()
        assert c.post("/api/agent/inventory", headers={"Authorization": f"Bearer {a['agent_key']}"}, json=ldoc(*packages)).status_code == 200
        s.expire_all()
        asset = s.get(Asset, a["asset_id"])
        held = s.scalars(select(InstalledPackage).where(InstalledPackage.asset_id == asset.id)).all()
        found = s.scalars(select(Finding).where(Finding.asset_id == asset.id, Finding.status == "open")).all()
        verdicts, _ = engine.scan_inventory(s, Inventory.from_asset(asset, held), engine.prior_findings(s, asset))
        return found, verdicts, held
    found, verdicts, held = host("deb-new", [UTIL[1]])
    assert [(f.package, f.vuln_id, f.installed_version, f.fixed_version) for f in found] == [("util-linux", "CVE-2026-9", "2.41-5", "2.41.5-0+deb13u1")]
    assert [(p.version, p.source_version) for p in held] == [("1:2.41-5", "2.41-5")]  # the binary's own version is still what's upgraded
    assert parity.compare(verdicts, [(f.ecosystem, f.package, f.vuln_id) for f in found])["agree"] == 1
    found, verdicts, held = host("deb-old", [{k: v for k, v in UTIL[1].items() if k != "source_version"}])  # an agent older than this
    assert not found and [p.source_version for p in held] == [None] and one(verdicts, vuln_id="CVE-2026-9").outcome == Outcome.NOT_VULNERABLE


def test_the_digest_is_the_plain_json_hash_and_not_applicable_verdicts_are_shared():
    """The digest's per-verdict cache changes nothing it hashes, and a distro's not-installed packages (R7.4) are one
    verdict each per process, not one per host."""
    import hashlib
    import json

    from nimstead.engine.report import digest
    c = lcontent(deb("CVE-2026-1", "openssl", "3.5.1-1+deb13u2"), universe={"curl", "zlib"})
    first, second = run(ldoc(*SSL), c), run(ldoc(*SSL, pkg("zlib1g", "1:1.3", "zlib")), c)
    for vs in (first, second, []):
        assert digest(vs) == hashlib.sha256(json.dumps([v.as_dict() for v in vs], sort_keys=True).encode()).hexdigest()
    curl = [v for v in first + second if v.check == "product:curl"]
    assert len(curl) == 2 and curl[0] is curl[1] and curl[0].outcome == Outcome.NOT_APPLICABLE


# ---- phase 3 of tasks/plan-engine-findings.md: the engine's verdicts open findings

def _host(c, inv, name="deb-1", eco=DEB):
    token = c.post("/api/enroll-tokens").json()["token"]
    a = c.post("/api/agent/enroll", json={"token": token, "hostname": name, "ecosystem": eco}).json()
    h = {"Authorization": f"Bearer {a['agent_key']}"}
    assert c.post("/api/agent/inventory", headers=h, json=inv).status_code == 200
    return a["asset_id"]


def _open(s, aid):
    s.expire_all()
    return {f.vuln_id: f for f in s.scalars(select(Finding).where(Finding.asset_id == aid, Finding.status == "open"))}


OLD = ldoc(pkg("bash", "5.1-2"), eco="Debian:11", facts={"os_version_id": "11"})  # Debian 11 ended 2026-08-31; read 2026-11-03


def test_a_linux_release_past_end_of_support_opens_a_fix_now_finding(env):
    s = seed(env)
    c = user(env)
    aid = _host(c, OLD, eco="Debian:11")
    from nimstead.scan import rescan
    rescan(s, s.get(Asset, aid), inventory_received=False, cache={})  # the hourly re-match runs the engine too
    f = _open(s, aid)["EOL:debian-11"]
    assert (f.ecosystem, f.package, f.priority, f.score, f.fixed_version) == ("Lifecycle", "debian 11", "fix-now", 90, None)
    assert "no security updates since 2026-08-31" in f.summary and "Upgrade to a supported release" in f.reasons


def _fake(verdicts):
    return lambda s, asset, pkgs, *a: (verdicts, Content.make({}))


def test_only_the_engines_vulnerable_verdicts_open_findings(env, monkeypatch):
    from nimstead.engine.model import Verdict
    s = seed(env)
    c = user(env)
    v = dict(family="distro", ecosystem=DEB, product="openssl")
    monkeypatch.setattr(engine, "judge", _fake([
        Verdict("CVE-2026-1/openssl", outcome=Outcome.NOT_VULNERABLE, vuln_id="CVE-2026-1", **v),
        Verdict("CVE-2026-5/openssl", outcome=Outcome.VULNERABLE, vuln_id="CVE-2026-5", version="3.5.1-1+deb13u1", fixed="3.6.0-1",
                summary="Flaw CVE-2026-5", **v),
    ]))  # CVE-2026-7: matching advisories exist, but no verdict says vulnerable, so nothing opens (phase 5)
    aid = _host(c, ldoc(*SSL))
    found = _open(s, aid)
    assert set(found) == {"CVE-2026-5"}
    assert (found["CVE-2026-5"].fixed_version, found["CVE-2026-5"].installed_version, found["CVE-2026-5"].package) == ("3.6.0-1", "3.5.1-1+deb13u1", "openssl")
    assert "engine_disagrees" not in [e["kind"] for e in c.get("/api/evidence/ledger").json()["entries"]]


def test_an_agent_without_a_collection_document_opens_nothing_and_closes_nothing(env):
    from nimstead.scan import rescan
    s = seed(env)
    c = user(env)
    assert not _open(s, _host(c, {**ldoc(*SSL), "collection": None}, name="old"))  # an agent older than 0.5.0 can't say what it read
    aid = _host(c, ldoc(*SSL), name="was-current")
    assert set(_open(s, aid)) == {"CVE-2026-1", "CVE-2026-7"}
    a = s.get(Asset, aid)
    a.collection = None  # then a report from an old agent (a downgrade), with an empty list
    s.query(InstalledPackage).filter_by(asset_id=aid).delete()
    s.commit()
    rescan(s, s.get(Asset, aid), inventory_received=False, cache={})
    held = _open(s, aid)
    assert set(held) == {"CVE-2026-1", "CVE-2026-7"}  # still open, never closed on silence
    assert all(any(r.startswith("Still open: the agent doesn't say what it managed to read") for r in f.reasons) for f in held.values())


def test_an_engine_crash_never_closes_what_only_the_engine_opened(env, monkeypatch):
    from nimstead.scan import rescan
    s = seed(env)
    c = user(env)
    aid = _host(c, OLD, eco="Debian:11")
    assert "EOL:debian-11" in _open(s, aid)

    def boom(*a):
        raise RuntimeError("engine bug")
    with monkeypatch.context() as m:
        m.setattr(engine, "judge", boom)
        rescan(s, s.get(Asset, aid), inventory_received=False, cache={})
    assert "EOL:debian-11" in _open(s, aid)  # a crash isn't evidence of a fix (R4.6)
    assert "finding_resolved" not in [e["kind"] for e in c.get("/api/evidence/ledger").json()["entries"]]


def test_an_end_of_life_finding_stays_open_when_the_end_of_support_date_is_no_longer_known(env, monkeypatch):
    from nimstead.engine.model import Verdict
    from nimstead.scan import rescan
    s = seed(env)
    c = user(env)
    aid = _host(c, OLD, eco="Debian:11")
    assert "EOL:debian-11" in _open(s, aid)
    monkeypatch.setattr(engine, "judge", _fake([Verdict("EOL:debian-11", "distro", "Lifecycle", "debian 11", Outcome.UNDETERMINED,
                                                        vuln_id="EOL:debian-11", reason="eol-unknown")]))  # e.g. the lifecycle feed failed to load
    rescan(s, s.get(Asset, aid), inventory_received=False, cache={})
    assert "EOL:debian-11" in _open(s, aid)  # not knowing the date is no evidence the release is supported again


def test_an_upgrade_to_a_supported_release_closes_the_old_releases_end_of_life_finding(env):
    s = seed(env)
    c = user(env)
    aid, h = _deb_host(c, OLD, eco="Debian:11")
    assert "EOL:debian-11" in _open(s, aid)
    unread = ldoc(pkg("bash", "5.2-1"))
    unread["collection"]["sources"]["os_release"] = {"state": "failed", "count": 0, "error": "os-release unreadable"}
    _post(c, h, unread)
    assert "EOL:debian-11" in _open(s, aid)  # which release it runs now wasn't read: no evidence of the upgrade
    _post(c, h, ldoc(pkg("bash", "5.2-1")))  # Debian 13, read in full
    assert "EOL:debian-11" not in _open(s, aid)


def test_a_findings_advisory_ids_leave_out_withdrawn_records():
    from nimstead.scan import _live_by_id
    product = (DEB, "openssl")
    c = Content.make({product: [{"id": "CVE-2026-1"}, {"id": "DSA-1", "aliases": ["CVE-2026-1"]},
                                {"id": "GHSA-x", "aliases": ["CVE-2026-1"], "withdrawn": "2026-01-01T00:00:00Z"}]})
    assert sorted(r["id"] for r in _live_by_id(c, product)["CVE-2026-1"]) == ["CVE-2026-1", "DSA-1"]


def test_each_products_advisory_ids_are_its_own_within_one_feed_pass():
    from nimstead.scan import _live_by_id
    ssl, curl = (DEB, "openssl"), (DEB, "curl")
    c = Content.make({ssl: [{"id": "DSA-1", "aliases": ["CVE-2026-1"]}], curl: [{"id": "DSA-2", "aliases": ["CVE-2026-1"]}]})
    assert [r["id"] for r in _live_by_id(c, ssl)["CVE-2026-1"]] == ["DSA-1"]
    assert [r["id"] for r in _live_by_id(c, curl)["CVE-2026-1"]] == ["DSA-2"]  # one CVE, two packages: never the first one's records


def _rpm_host(c, name, *pkgs, eco=ALMA):
    token = c.post("/api/enroll-tokens").json()["token"]
    r = c.post("/api/agent/enroll", json={"token": token, "hostname": name, "ecosystem": eco}).json()
    h = {"Authorization": f"Bearer {r['agent_key']}"}
    d = ldoc(*pkgs, eco=eco) | {"hostname": name}
    assert c.post("/api/agent/inventory", headers=h, json=d).status_code == 200
    return r["asset_id"], h


def test_findings_from_binary_named_notices_open_once_with_their_facts_and_close_when_fixed(env):
    """Two hosts in one feed pass, each with other binaries of one source: neither gets the other's answer."""
    rocky = "Rocky Linux:9"
    s = make_sessionmaker(env)()
    for r in (*rlsa("RLSA-2022:8637", "CVE-2022-42898", {"krb5-libs": "0:1.19.1-24.el9_1", "krb5-server": "0:1.19.1-24.el9_1"}, rocky, published="2022-11-28T00:00:00Z"),
              *rlsa("RLSA-2024:1", "CVE-2024-1", {"krb5-server": "0:1.19.1-30.el9"}, rocky)):
        s.add(Advisory(id=r["id"], ecosystem=rocky, package=r["affected"][0]["package"]["name"], modified=r["modified"], record=r))
    s.commit()
    c = user(env)
    libs, h = _rpm_host(c, "libs", KRB[0], eco=rocky)
    server, _ = _rpm_host(c, "server", KRB[0], pkg("krb5-server", "0:1.19.1-15.el9_0", "krb5"), eco=rocky)
    from nimstead.scan import rescan
    cache = {}
    for aid in (libs, server, libs):
        rescan(s, s.get(Asset, aid), inventory_received=False, cache=cache)

    def found(aid, status="open"):
        s.expire_all()
        return {f.vuln_id: (f.package, f.fixed_version, f.advisory_ids, str(f.released), f.vendor_severity)
                for f in s.scalars(select(Finding).where(Finding.asset_id == aid, Finding.status == status))}
    krb = ("krb5", "0:1.19.1-24.el9_1", ["RLSA-2022:8637"], "2022-11-28", "important")
    assert found(libs) == {"CVE-2022-42898": krb}
    assert found(server) == {"CVE-2022-42898": krb, "CVE-2024-1": ("krb5", "0:1.19.1-30.el9", ["RLSA-2024:1"], "None", "important")}
    job = remediate.plan(s, s.get(Asset, server), rocky, "krb5", "a@example.com")  # the whole source, as before
    assert {p["name"] for p in job.packages} == {"krb5-libs", "krb5-server"} and job.summary.startswith("Upgrade krb5 to 0:1.19.1-30.el9 ")
    assert remediate._needed(s, job, remediate.comparator_for(rocky)) == ("0:1.19.1-30.el9", {"krb5-libs", "krb5-server"})  # what a canary must reach
    s.rollback()
    _post(c, h, ldoc(dict(KRB[0], version="0:1.19.1-24.el9_1"), eco=rocky) | {"hostname": "libs"})
    assert found(libs) == {} and set(found(libs, "resolved")) == {"CVE-2022-42898"}


# ---- phase 4 of tasks/plan-engine-findings.md: a finding closes only on evidence

def _post(c, aid_h, inv):
    assert c.post("/api/agent/inventory", headers=aid_h, json=inv).status_code == 200


def _deb_host(c, inv, eco=DEB):
    token = c.post("/api/enroll-tokens").json()["token"]
    a = c.post("/api/agent/enroll", json={"token": token, "hostname": "deb-1", "ecosystem": eco}).json()
    h = {"Authorization": f"Bearer {a['agent_key']}"}
    _post(c, h, inv)
    return a["asset_id"], h


def test_an_upgrade_past_the_fix_and_a_removal_read_in_full_close_findings(env):
    s = seed(env)
    c = user(env)
    aid, h = _deb_host(c, ldoc(*SSL, pkg("curl", "7.0-1")))
    assert set(_open(s, aid)) == {"CVE-2026-1", "CVE-2026-3", "CVE-2026-7"}
    _post(c, h, ldoc(pkg("libssl3t64", "3.5.1-1+deb13u2", "openssl"), pkg("openssl", "3.5.1-1+deb13u2"), pkg("curl", "7.0-1")))
    assert set(_open(s, aid)) == {"CVE-2026-3", "CVE-2026-7"}  # CVE-2026-1: not vulnerable at the fix
    _post(c, h, ldoc(*SSL[:0], pkg("libssl3t64", "3.5.1-1+deb13u2", "openssl"), pkg("openssl", "3.5.1-1+deb13u2")))
    assert set(_open(s, aid)) == {"CVE-2026-7"}  # curl removed, with the package list read in full


def test_a_partial_read_closes_nothing_and_says_why_then_a_full_read_closes(env):
    """A Linux package list read short never replaces the last (DECISIONS 83); a Python package scan cut short did close on silence."""
    from test_engine_apps import REQUESTS
    s = seed(env)
    s.merge(Advisory(id=REQUESTS["id"], ecosystem="PyPI", package="requests", modified=REQUESTS["modified"], record=REQUESTS))
    s.commit()
    c = user(env)

    def with_python(state, count, *found):
        d = ldoc(*SSL)
        d["packages"] += [{"ecosystem": "PyPI", "name": "requests", "version": v, "source": "/usr/lib/python3/dist-packages"} for v in found]
        d["collection"]["sources"]["python_packages"] = {"state": state, "count": count}
        return d
    aid, h = _deb_host(c, with_python("ok", 1, "2.19.1"))
    assert "CVE-2018-18074" in _open(s, aid)
    _post(c, h, with_python("partial", 40))  # the scan stopped before reaching it
    held = _open(s, aid)
    assert "CVE-2018-18074" in held and any(r.startswith("Still open: ") for r in held["CVE-2018-18074"].reasons)
    _post(c, h, with_python("ok", 0))  # read in full: uninstalled
    assert "CVE-2018-18074" not in _open(s, aid)


def _notices(env, eco, *recs, **more):
    s = make_sessionmaker(env)()
    for r in recs:
        s.add(Advisory(id=r["id"], ecosystem=eco, package=r["affected"][0]["package"]["name"], modified=r["modified"], record=r, **more))
    s.commit()
    return s


NODE = ("nodejs", "1:24.18.0-6.module+el9.8.0+40281+14cc6568"), ("npm", "1:11.16.0-1.24.18.0.6.module+el9.8.0+40281+14cc6568")
NODE_FIXED = ("nodejs", "1:24.22.1-3.module+el9.8.0+40401+e24b8c95"), ("npm", "1:11.19.1-1.24.22.1.3.module+el9.8.0+40401+e24b8c95")


def test_a_module_binary_the_notice_never_names_doesnt_hold_a_fixed_finding_open(env):
    """RLSA-2026:92378 names nodejs and not npm, which nodejs builds as 11.x: npm can't be compared with a fix for 24.x, and
    says nothing against nodejs being fixed. Held open, the job ended not_fixed and stopped that fix everywhere."""
    rocky = "Rocky Linux:9"
    s = _notices(env, rocky, *rlsa("RLSA-2026:92378", "CVE-2026-101911", {"nodejs": NODE_FIXED[0][1]}, rocky))
    c = user(env)
    aid, h = _rpm_host(c, "node", *(pkg(n, v, "nodejs") for n, v in NODE), eco=rocky)
    f = _open(s, aid)["CVE-2026-101911"]
    assert (f.installed_version, f.fixed_version) == (NODE[0][1], NODE_FIXED[0][1])
    job = remediate.plan(s, s.get(Asset, aid), rocky, "nodejs", "a@example.com")
    job.status = "verifying"
    s.commit()
    _post(c, h, ldoc(*(pkg(n, v, "nodejs") for n, v in NODE_FIXED), eco=rocky) | {"hostname": "node"})
    s.expire_all()
    assert _open(s, aid) == {} and job.status == "succeeded"


def test_the_row_and_the_plan_show_the_source_packages_own_version(env):
    """One source, binaries numbered apart: the finding, the plan and what a canary must reach name nodejs 24, not npm's 11, and
    perl as most of its binaries have it, not perl-Errno's 1.30."""
    s = _notices(env, ALMA, *rlsa("ALSA-2026:92378", "CVE-2026-101911", dict(NODE_FIXED)), *rlsa("ALSA-P", "CVE-2026-2", {
        "perl-Errno": "1.30-481.1.el9_6", "perl-libs": "4:5.32.1-481.1.el9_6", "perl-interpreter": "4:5.32.1-481.1.el9_6"}))
    aid, _ = _rpm_host(user(env), "node", *(pkg(n, v, "nodejs") for n, v in NODE), pkg("perl-Errno", "0:1.30-480.el9", "perl"),
                       pkg("perl-libs", "4:5.32.1-480.el9", "perl"), pkg("perl-interpreter", "4:5.32.1-480.el9", "perl"))
    rows = {f.package: (f.installed_version, f.fixed_version) for f in _open(s, aid).values()}
    assert rows == {"nodejs": (NODE[0][1], NODE_FIXED[0][1]), "perl": ("4:5.32.1-480.el9", "4:5.32.1-481.1.el9_6")}
    assert remediate.plan(s, s.get(Asset, aid), ALMA, "perl", "a@example.com").summary.startswith("Upgrade perl to 4:5.32.1-481.1.el9_6 ")


def test_a_corrected_notice_that_no_longer_names_the_installed_binary_closes_its_finding(env):
    s = _notices(env, ALMA, *rlsa("ALSA-1", "CVE-2026-1", {"krb5-libs": "1.19.1-24.el9", "krb5-server": "1.19.1-24.el9"}))
    aid, _ = _rpm_host(user(env), "libs", KRB[0])
    assert set(_open(s, aid)) == {"CVE-2026-1"}
    row = s.get(Advisory, ("ALSA-1", ALMA, "krb5-libs"))
    row.record = {**row.record, "withdrawn": "2026-12-01T00:00:00Z"}  # as feeds.sync_osv marks it
    s.commit()
    from nimstead.scan import rescan
    rescan(s, s.get(Asset, aid), inventory_received=False)
    s.expire_all()
    assert _open(s, aid) == {}


def test_the_day_this_server_first_held_a_fix_is_read_for_a_notice_that_names_a_binary(env):
    from datetime import timedelta

    from nimstead.db import now
    held = now() - timedelta(days=30)
    s = _notices(env, ALMA, *rlsa("ALSA-1", "CVE-2026-1", {"krb5-libs": "1.19.1-24.el9"}), fix_seen=held)
    aid, _ = _rpm_host(user(env), "libs", KRB[0])
    assert _open(s, aid)["CVE-2026-1"].fix_seen == held  # Cyber Essentials counts from it (DECISIONS 202)
    # two binaries of one notice: the later day, whichever comes first, as the fix shown can be the later one's
    later = held + timedelta(days=20)
    for cve, days in (("CVE-2026-2", (held, later)), ("CVE-2026-3", (later, held))):
        for r, at in zip(rlsa(f"ALSA-{cve}", cve, {"krb5-libs": "1.19.1-24.el9", "krb5-workstation": "1.19.1-25.el9"}), days, strict=True):
            s.add(Advisory(id=r["id"], ecosystem=ALMA, package=r["affected"][0]["package"]["name"], modified=r["modified"], record=r, fix_seen=at))
    s.commit()
    both, _ = _rpm_host(user(env, "b@example.com"), "both", *KRB)
    assert {v: f.fix_seen for v, f in _open(s, both).items() if v != "CVE-2026-1"} == {"CVE-2026-2": later, "CVE-2026-3": later}


def test_a_binary_named_notices_vector_reaches_the_attack_paths():
    c = lcontent(*rlsa("ALSA-1", "CVE-2026-1", {"krb5-libs": "1"}, severity=[{"type": "CVSS_V3", "score": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"}]), eco=ALMA)
    c.names[ALMA, "krb5", "0"] = ("krb5-libs",)
    assert _vectors(c, {(ALMA, "krb5")})[ALMA, "krb5", "CVE-2026-1"]["AV"] == "L"


def test_one_fixed_copy_closes_nothing_while_another_copy_isnt_judged(env):
    """requests 2.19.1 in one environment and 2.32.3 in another: the fixed one says nothing of the one the scan didn't reach or can't read."""
    from test_engine_apps import APPS, REQUESTS, SCANNED, app_doc, pypi
    s = seed(env)
    s.merge(Advisory(id=REQUESTS["id"], ecosystem="PyPI", package="requests", modified=REQUESTS["modified"], record=REQUESTS))
    s.commit()
    c = user(env)
    old, new = APPS
    aid, h = _deb_host(c, app_doc(old, new))

    def held():
        f = _open(s, aid).get("CVE-2018-18074")
        return f and [r for r in f.reasons if r.startswith("Still open: ")]
    assert held() == []
    partial = {**SCANNED, "python_packages": {"state": "partial", "count": 1, "error": "stopped after 120 s (budget)"}}
    _post(c, h, app_doc(new, lines=partial))
    assert held() == ["Still open: the list these checks depend on was only partly read, so another install could be missing from it"]
    _post(c, h, app_doc(pypi("requests", "unknown", source=old["source"]), new))
    assert held() == ["Still open: the installed version and the fix can't be compared"]
    _post(c, h, app_doc(dict(old, version="2.32.3"), new))  # both fixed, both read
    assert held() is None
    _post(c, h, app_doc(old, new))
    assert held() == []
    _post(c, h, app_doc(new, lines={**SCANNED, "python_packages": {"state": "ok", "count": 1}}))  # the old copy removed, the scan complete
    assert held() is None


def test_an_install_whose_version_cant_be_read_holds_its_products_findings():
    from nimstead.engine.model import Verdict
    from nimstead.scan import _closing_index, _held_open
    key, asset = ("Microsoft", "SQL Server 2022", "CVE-2026-1"), Asset(kind="host", collection={"v": 1})
    good = Verdict("CVE-2026-1/SQL Server 2022", "microsoft", *key[:2], Outcome.NOT_VULNERABLE, vuln_id=key[2], instance="A")
    unread = Verdict("product:SQL Server 2022", "microsoft", *key[:2], Outcome.UNDETERMINED, instance="B", reason="unreadable-version")
    other = Verdict("product:SQL Server 2019", "microsoft", key[0], "SQL Server 2019", Outcome.UNDETERMINED, instance="C", reason="unreadable-version")
    old = Verdict("CVE-2026-1/SQL Server 2022", "microsoft", *key[:2], Outcome.UNDETERMINED, vuln_id=key[2], instance="D", reason="end-of-life")
    withdrawn = Verdict("CVE-2026-1/SQL Server 2022", "microsoft", *key[:2], Outcome.NOT_APPLICABLE, vuln_id=key[2], reason="withdrawn")

    def why(*verdicts):
        return _held_open(key, _closing_index(list(verdicts)), asset)
    assert why(good, unread) == "this product was recognised, but its version isn't one we can compare"
    assert why(good) is why(good, other) is why(good, old) is why(old) is None  # another product's reading, or a release past its end, holds nothing
    assert why(withdrawn, unread) is None  # nobody claims the flaw any more: no copy has it, whatever its version


def test_a_distro_release_upgrade_closes_the_old_releases_findings(env):
    s = seed(env)
    old = deb("CVE-2026-11", "openssl", "3.0.17-1~deb12u2", eco="Debian:12")
    s.merge(Advisory(id=old["id"] + "-12", ecosystem="Debian:12", package="openssl", modified=old["modified"], record=old))
    s.commit()
    c = user(env)
    aid, h = _deb_host(c, ldoc(pkg("openssl", "3.0.11-1~deb12u2"), eco="Debian:12", facts={"os_version_id": "12"}), eco="Debian:12")
    assert "CVE-2026-11" in _open(s, aid)
    _post(c, h, ldoc(pkg("openssl", "3.5.1-1+deb13u2")))  # upgraded to Debian 13, past every fix
    assert "CVE-2026-11" not in _open(s, aid)


def test_on_a_release_past_end_of_support_a_package_fixed_by_hand_still_closes(env):
    s = seed(env)
    rec = deb("CVE-2026-21", "openssl", "1.1.1w-0+deb11u2", eco="Debian:11")
    s.merge(Advisory(id=rec["id"] + "-11", ecosystem="Debian:11", package="openssl", modified=rec["modified"], record=rec))
    s.commit()
    c = user(env)
    old = dict(OLD, packages=[dict(pkg("openssl", "1.1.1n-0+deb11u5"), ecosystem="Debian:11")])
    old["collection"] = {"v": 1, "sources": {"os_release": {"state": "ok", "count": 1}, "package_db": {"state": "ok", "count": 1, "exit": 0}}}
    aid, h = _deb_host(c, old, eco="Debian:11")
    assert "CVE-2026-21" in _open(s, aid)
    _post(c, h, dict(old, packages=[dict(pkg("openssl", "1.1.1w-0+deb11u2"), ecosystem="Debian:11")]))
    assert "CVE-2026-21" not in _open(s, aid)  # the fix is in: end of support stops new advisories, it doesn't undo this one


def test_a_linux_list_read_short_keeps_the_old_app_rows_so_no_app_finding_is_removed():
    short = ldoc(pkg("bash", "5.2.37-2"), db={"state": "failed", "count": 0, "exit": 2, "error": "dpkg-query exited 2"})
    short["collection"]["sources"]["python_packages"] = {"state": "ok", "count": 0}
    v = one(run(short, lcontent(), [("PyPI", "requests", "CVE-2018-18074")]), vuln_id="CVE-2018-18074")
    assert v.reason == "not-reassessed"  # the server kept the last list, app rows included (DECISIONS 83): absence here proves nothing


# ---- one report can't make the server hold unbounded memory (DECISIONS 209)

def _kernels_doc(n, eco=DEB, bins=lambda v: ()):
    """A machine that says it has n versions of one kernel, the newest (n) running; bins: a version's further binaries."""
    if eco == DEB:
        return ldoc(*(pkg(f"linux-image-6.12.{v}-amd64", f"6.12.{v}-1", "linux") for v in range(1, n + 1)), facts={"kernel_release": f"6.12.{n}-amd64"})
    return ldoc(*(pkg(b, f"5.14.0-{v}.el9", "kernel") for v in range(1, n + 1) for b in ("kernel-core", *bins(v))), eco=eco,
                facts={"kernel_release": f"5.14.0-{n}.el9.x86_64"})


def _held(c):
    """Verdicts the feed pass's cache keeps alive."""
    return sum(len(v) for k, v in c.memo.items() if k[:2] == ("engine", "judge"))


def _vulns(verdicts):
    return {(v.ecosystem, v.product, v.vuln_id) for v in verdicts if v.vuln_id and v.outcome == Outcome.VULNERABLE}


def test_many_versions_of_one_package_hold_bounded_verdicts_and_lose_no_finding(monkeypatch):
    recs = [deb(f"CVE-2026-{i:03d}", "linux", f"6.12.{i}-1") for i in range(1, 51)]
    # only 6.12.9, listed after every other copy, is in this flaw's range
    late = deb("CVE-2026-900", "linux")
    late["affected"][0]["ranges"][0]["events"] = [{"introduced": "6.12.9-1"}, {"fixed": "6.12.10-1"}]
    doc = _kernels_doc(100)
    everything = run(doc, lcontent(*recs, late))
    assert len(everything) > 5000
    monkeypatch.setattr("nimstead.engine.model.MAX_VERDICTS", 1000)
    c = lcontent(*recs, late)
    vs = run(doc, c)
    assert len(vs) < 1300 and _held(c) < 1100
    assert _vulns(vs) == _vulns(everything) and ("Debian:13", "linux", "CVE-2026-900") in _vulns(vs)
    assert sum(v.kernel == "running" for v in vs) == 51  # the running kernel is judged first, so never cut short
    said = one(vs, reason="too-many-copies")
    assert said.vuln_id is None and said.product != "linux" and said.outcome == Outcome.UNDETERMINED  # said out loud, and holds no kernel finding open
    r = report.build(Inventory.from_doc(doc), c, vs)
    assert any(u["reason"] == "too-many-copies" and "copies" in u["examples"][0] for u in r["undetermined"])


def test_a_normal_report_says_nothing_of_copies():
    assert not [v for v in run(_kernels_doc(12), lcontent(deb("CVE-2026-1", "linux", "6.12.5-1"))) if v.reason in ("too-many-copies", "too-much-software")]


def test_an_uncomparable_copy_past_the_bound_still_counts_as_doubt(monkeypatch):
    """A finding closes only when every copy was checked: a copy judged past the bound that can't be compared must still say so."""
    monkeypatch.setattr("nimstead.engine.model.MAX_VERDICTS", 100)
    doc = _kernels_doc(100)
    doc["packages"].append({"ecosystem": DEB, "name": "linux-image-zz", "version": "zz-not-a-version", "source": "linux"})
    doc["collection"]["sources"]["package_db"]["count"] += 1
    vs = run(doc, lcontent(*(deb(f"CVE-2026-{i}", "linux", "6.12.0-1") for i in range(20))))
    assert {v.vuln_id for v in vs if v.reason == "incomparable"} == {f"CVE-2026-{i}" for i in range(20)} and len(vs) < 200


def test_each_binary_sets_records_are_shared_not_copied():
    """AlmaLinux and Rocky are matched by binary name: every version with its own set of binaries got its own copy of the records."""
    names = [f"kernel-m{b}" for b in range(7)]
    recs = [r for i in range(100) for r in rlsa(f"ALSA-2026:{i}", f"CVE-2026-{i}", dict.fromkeys(names, f"5.14.0-{i}.el9"))]

    def peak(n):
        inv = Inventory.from_doc(_kernels_doc(n, ALMA, lambda v: [b for j, b in enumerate(names) if v >> j & 1]))
        c = lcontent(*recs, eco=ALMA)
        c.names.update({(i.ecosystem, i.keys[0], i.version): i.names for i in installs(inv)})
        tracemalloc.start()
        try:
            for i in installs(inv):
                c.of(i.ecosystem, i.keys[0], i.names)
            _vectors(c, {(ALMA, "kernel")})
            return tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
    assert peak(240) < 1.5 * peak(120)  # both have every binary: only the number of versions differs


def test_software_that_shares_one_binary_under_many_sources_is_bounded_and_unjudged_is_never_clean(monkeypatch):
    """A binary name counts for every source that claims it (DECISIONS 204), so invented sources each had every notice of it."""
    monkeypatch.setattr("nimstead.engine.model.MAX_VERDICTS", 100)
    recs = [r for i in range(20) for r in rlsa(f"ALSA-2026:{i}", f"CVE-2026-{i}", {"kernel-core": "5.14.0-9.el9"})]
    doc = ldoc(*(pkg("kernel-core", "5.14.0-1.el9", f"src{v:03d}") for v in range(100)), eco=ALMA)
    vs = run(doc, lcontent(*recs, eco=ALMA), prior=[(ALMA, "src099", "CVE-2026-1")])
    judged = {v.product for v in vs if v.outcome == Outcome.VULNERABLE}
    unjudged = {v.product for v in vs if v.reason == "too-much-software"}
    assert 5 <= len(judged) <= 11 and judged | unjudged >= {f"src{v:03d}" for v in range(100)} and not judged & unjudged
    assert one(vs, vuln_id="CVE-2026-1", product="src099").reason == "not-reassessed"  # its open finding stays open


def test_other_software_is_bounded_the_same_way(monkeypatch):
    """Jars on a Linux host, an SBOM, Windows and Mac apps: every list of installs goes through the same bound."""
    monkeypatch.setattr("nimstead.engine.model.MAX_VERDICTS", 200)

    def recs(eco, key, fix="{}.0"):
        return {(eco, key): [{"id": f"CVE-2026-{i}", "modified": "2026-10-20", "affected": [
            {"package": {"ecosystem": eco, "name": key}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fix.format(i)}]}]}]} for i in range(20)]}

    def rows(eco, name, source=None):
        return [{"ecosystem": eco, "name": name, "version": f"{v}.0", "source": source and f"{source}/{v}"} for v in range(1, 101)]
    ok = {"state": "ok", "count": 100}
    jars = ldoc(pkg("bash", "5.2-1"))
    jars["packages"] += rows("Maven", "org.x:lib", "/opt")
    jars["collection"]["sources"]["java_archives"] = ok
    win = {"ecosystem": "Windows", "facts": {}, "packages": rows("Microsoft", "Defender platform"),
           "collection": {"v": 1, "sources": {n: ok for n in ("windows_build", "uninstall", "user_hives", "microsoft_products", "host_facts")}}}
    mac = {"ecosystem": "macOS", "facts": {"os_id": "macos"}, "packages": [{"ecosystem": "Apple", "name": "Safari", "version": f"26.{v}"} for v in range(100)],
           "collection": {"v": 1, "sources": {n: ok for n in ("sw_vers", "safari", "mac_apps")}}}
    for doc, content in ((jars, recs("Maven", "org.x:lib")), (win, recs("Microsoft", "Defender platform")), (mac, recs("Apple", "Safari 26", "26.{}"))):
        eco = next(iter(content))[0]
        vs = run(doc, Content.make(content, feeds={eco, DEB}))
        assert sum(v.vuln_id is not None for v in vs) < 260 and [v for v in vs if v.reason == "too-many-copies"], (eco, len(vs))
        assert len(_vulns(vs)) >= 18, eco


def test_a_machine_with_too_many_copies_gets_every_finding_and_they_still_close(env, monkeypatch, caplog):
    monkeypatch.setattr("nimstead.engine.model.MAX_VERDICTS", 60)
    s = _notices(env, DEB, *(deb(f"CVE-2026-{i}", "linux", f"6.12.{i}-1") for i in range(1, 21)))
    c = user(env)
    aid, h = _deb_host(c, _kernels_doc(40))
    assert set(_open(s, aid)) >= {f"CVE-2026-{i}" for i in range(2, 21)}
    assert "deb-1 reports far more software than a real machine has (too-many-copies)" in caplog.text
    fixed = _kernels_doc(60)
    fixed["packages"] = fixed["packages"][20:]  # every copy left is past every fix, and there are still too many
    fixed["collection"]["sources"]["package_db"]["count"] = 40
    _post(c, h, fixed)
    assert not _open(s, aid)


def test_results_of_new_images_waiting_to_be_stored_are_bounded(env, monkeypatch):
    monkeypatch.setattr("nimstead.engine.model.MAX_VERDICTS", 40)
    s = _notices(env, DEB, *(deb(f"CVE-2026-{i}", "linux", "6.12.99-1") for i in range(15)))
    c = user(env)
    _, h = _deb_host(c, ldoc(pkg("bash", "5.2-1")))
    waiting, real = [], engine.asset_report
    monkeypatch.setattr(engine, "asset_report", lambda s, a, scanned=None: waiting.append(len(scanned[2]) if scanned else None) or real(s, a, scanned))
    image = {k: v for k, v in _kernels_doc(1).items() if k in ("os_name", "ecosystem", "facts", "collection")}
    r = c.post("/api/agent/containers", headers=h, json={"v": 1, "complete": True, "runtimes": {}, "images": [
        {**image, "image_id": f"sha256:{i:064x}", "ref": f"app{i}:1", "containers": [{"id": f"{i:064x}", "name": f"c{i}", "runtime": "docker"}],
         "packages": [{"name": "linux-image-x", "version": "6.12.1-1", "source": "linux"}]} for i in range(6)]})
    assert r.status_code == 200 and len(waiting) == 6
    assert sum(n or 0 for n in waiting) <= 40 and None in waiting  # the rest are judged again, one at a time
    assert len(s.scalars(select(ScanRecord).join(Asset).where(Asset.kind == "image")).all()) == 6  # every image's report is stored
