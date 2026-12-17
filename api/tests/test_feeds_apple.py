"""macOS and Safari advisories (tasks/todo-macos.md T4), from SOFA feeds and Apple CSAF documents recorded on 2026-12-11
(tests/fixtures/macos). The fake client serves only those URLs: any other request fails the test."""

import copy
import json
from pathlib import Path

import httpx
import pytest
from sqlalchemy import select

from nimstead import apple, feeds
from nimstead.db import Advisory, make_sessionmaker
from nimstead.match import Package, match_package

FIX = Path(__file__).parent / "fixtures" / "macos"
UNRECORDED = 6  # releases with a CSAF that wasn't recorded (26.7.2, 26.7.1, 26.7, 15.8.2, 15.8.1, 15.8): each answers 404
MACOS = json.loads((FIX / "sofa_macos_v2.json").read_text(encoding="utf-8"))
SAFARI = json.loads((FIX / "sofa_safari_v2.json").read_text(encoding="utf-8"))


class Apple:
    """The two SOFA feeds and the recorded CSAF documents; a CSAF not recorded answers 404, as Apple's CDN does for a typo."""

    def __init__(self, macos=None, safari=None, csaf=None):
        self.macos, self.safari = macos or copy.deepcopy(MACOS), safari or copy.deepcopy(SAFARI)
        self.csaf = csaf if csaf is not None else {p.stem: json.loads(p.read_text(encoding="utf-8")) for p in (FIX / "csaf").glob("*.json")}
        self.calls, self.throttle, self.sleeps = [], {}, []

    def handler(self, req):
        url = str(req.url)
        self.calls.append(url)
        assert req.headers["user-agent"].startswith("Nimstead-Assure/")
        if url == apple.SOFA_MACOS:
            return httpx.Response(200, json=self.macos)
        if url == apple.SOFA_SAFARI:
            return httpx.Response(200, json=self.safari)
        assert url.startswith(apple.CSAF_PREFIX) and url.endswith(".json"), f"unexpected request {url}"
        num = url[len(apple.CSAF_PREFIX):-5]
        if self.throttle.get(num):
            self.throttle[num] -= 1
            return httpx.Response(429, headers={"Retry-After": "3"})
        return httpx.Response(200, json=self.csaf[num]) if num in self.csaf else httpx.Response(404)

    def sync(self, s):
        return feeds.sync_apple(s, httpx.Client(transport=httpx.MockTransport(self.handler)), sleep=self.sleeps.append)


def rows(s, pkg=None):
    q = select(Advisory.id, Advisory.package, Advisory.record).where(Advisory.ecosystem == "Apple")
    return {(i, p): r for i, p, r in s.execute(q if pkg is None else q.where(Advisory.package == pkg))}


def find(s, cve, pkg):
    got = [r for (_, p), r in rows(s, pkg).items() if r["aliases"] == [cve] and not r.get("withdrawn")]
    assert len(got) == 1, got
    return got[0]


def affected(rec, version):
    return bool(match_package(Package(rec["affected"][0]["package"]["name"], version), "Apple", [rec]))


@pytest.fixture
def s():
    return make_sessionmaker("sqlite://")()


def test_each_major_gets_its_own_rows_from_apples_csaf(s):
    a = Apple()
    n = a.sync(s)
    assert n["rows"] > 1000 and n["inserted"] == n["rows"] and n["csaf_fetched"] == 7 and n["csaf_failed"] == UNRECORDED
    for pkg, fixed, num in (("macOS 27", "27.2.1", "149718"), ("macOS 26", "26.7.3", "149719"), ("macOS 15", "15.8.3", "149720")):
        r = find(s, "CVE-2026-111497", pkg)  # the Brotli fix in all three, each in its own advisory
        assert r["id"] == f"APPLE-{num}-CVE-2026-111497" and r["database_specific"]["source"] == "csaf"
        assert r["affected"][0]["ranges"][0]["events"] == [{"introduced": "0"}, {"fixed": fixed}]
    assert affected(find(s, "CVE-2026-111497", "macOS 26"), "26.7.2") and not affected(find(s, "CVE-2026-111497", "macOS 26"), "26.7.3")
    # Safari on its own line: Safari 27.2's advisory, not a macOS row
    safari = [r for r in rows(s, "Safari 27").values() if r["database_specific"]["advisory"] == "149527"]
    assert len(safari) == 33 and all(r["database_specific"]["source"] == "csaf" for r in safari)


def test_a_release_apple_published_no_csaf_for_keeps_sofas_list_marked_as_sofas(s):
    Apple().sync(s)
    rel = next(r for o in MACOS["OSVersions"] if o["OSVersion"] == "Tahoe 26" for r in o["SecurityReleases"] if r["ProductVersion"] == "26.6.2")
    cve = sorted(rel["CVEs"])[0]
    r = find(s, cve, "macOS 26")
    assert r["database_specific"]["source"] == "sofa" and r["id"] == f"APPLE-148281-{cve}"


def test_a_cve_sofa_lists_that_the_csaf_doesnt_is_dropped_and_counted(s):
    a = Apple()
    doc = a.csaf["149719"]
    gone = doc["vulnerabilities"].pop()["cve"]  # Apple's own document no longer names it for 26.7.3
    n = a.sync(s)
    assert n["dropped"] >= 1
    assert not [r for r in rows(s, "macOS 26").values() if r["aliases"] == [gone] and r["database_specific"]["advisory"] == "149719"]


def test_a_429_backs_off_then_succeeds_and_csafs_are_one_a_second(s):
    a = Apple()
    a.throttle["149718"] = 1
    n = a.sync(s)
    assert n["csaf_failed"] == UNRECORDED and n["csaf_fetched"] == 7
    assert a.calls.count(apple.CSAF_PREFIX + "149718.json") == 2 and 3.0 in a.sleeps
    assert all(0 <= x <= 1.0 for x in a.sleeps if x != 3.0)  # the pacing between documents


def test_a_csaf_that_cant_be_fetched_leaves_sofas_list_and_is_tried_again(s):
    a = Apple()
    doc = a.csaf.pop("149719")
    n = a.sync(s)
    assert n["csaf_failed"] == UNRECORDED + 1 and find(s, "CVE-2026-111497", "macOS 26")["database_specific"]["source"] == "sofa"
    a.csaf["149719"], a.calls = doc, []
    a.sync(s)
    assert a.calls.count(apple.CSAF_PREFIX + "149719.json") == 1 and find(s, "CVE-2026-111497", "macOS 26")["database_specific"]["source"] == "csaf"


def test_unchanged_advisories_arent_fetched_again_and_a_revised_one_is(s):
    a = Apple()
    a.sync(s)
    a.calls = []
    again = a.sync(s)
    assert again["csaf_fetched"] == 0 and again["inserted"] == again["updated"] == again["withdrawn"] == 0
    # nothing but the two SOFA feeds, and the documents that failed last time (tried again each run)
    assert len([c for c in a.calls if c.startswith(apple.CSAF_PREFIX)]) == UNRECORDED and all(c[len(apple.CSAF_PREFIX):-5] not in a.csaf for c in a.calls[2:])
    for o in a.macos["OSVersions"]:
        for r in o["SecurityReleases"]:
            if (r.get("Advisory") or {}).get("Number") == "149719":
                r["Advisory"]["Revision"] = "2"
    gone = a.csaf["149719"]["vulnerabilities"].pop()["cve"]
    a.calls = []
    revised = a.sync(s)
    assert revised["csaf_fetched"] == 1 and a.calls.count(apple.CSAF_PREFIX + "149719.json") == 1
    assert [r for r in rows(s, "macOS 26").values() if r["aliases"] == [gone] and r.get("withdrawn")]


def test_a_withdrawn_release_marks_its_rows_withdrawn_not_deleted(s):
    a = Apple()
    a.sync(s)
    tahoe = next(o for o in a.macos["OSVersions"] if o["OSVersion"] == "Tahoe 26")
    pulled = next(r for r in tahoe["SecurityReleases"] if r["ProductVersion"] == "26.6.2")
    tahoe["SecurityReleases"].remove(pulled)
    n = a.sync(s)
    assert n["withdrawn"] >= 1
    marked = [r for (i, _), r in rows(s, "macOS 26").items() if i.startswith("APPLE-148281-")]
    assert marked and all(r["withdrawn"] for r in marked)


def test_a_background_security_improvement_fixes_only_its_own_release(s):
    Apple().sync(s)
    r = find(s, "CVE-2026-20643", "macOS 26")
    assert r["database_specific"]["bsi"][0]["version"] == "26.3.1 (a)"
    assert affected(r, "26.3.1") and not affected(r, "26.3.1 (a)")
    assert affected(r, "26.3.2") and not affected(r, "26.3.2 (a)")  # 26.3.2 shipped without it; its own BSI fixes it
    assert not affected(r, "26.4") and not affected(r, "26.7.3")


@pytest.mark.parametrize("breakage", [
    lambda m: m.update(Version="3.0"),
    lambda m: m.pop("OSVersions"),
    lambda m: m["OSVersions"][0]["SecurityReleases"][0].update(ProductVersion="27.2.1 beta"),
    lambda m: m["OSVersions"][0].update(OSVersion="Golden Gate"),
    lambda m: m["OSVersions"][0]["SecurityReleases"][0].update(CVEs=["CVE-2026-1"]),  # a list where SOFA promises an object
    lambda m: m.update(BackgroundSecurityImprovements=["26.3.2 (a)"]),
    lambda m: m["BackgroundSecurityImprovements"]["26"][0].update(VersionExtra=""),  # no letter: "26.3.2 " would read as 26.3.2 itself
    lambda m: m["BackgroundSecurityImprovements"]["26"][0].update(Version=26.3),  # a number, not version text
])
def test_a_malformed_feed_rejects_the_whole_run_and_the_last_good_rows_stay(s, breakage):
    a = Apple()
    a.sync(s)
    before = rows(s)
    breakage(a.macos)
    with pytest.raises(ValueError):
        a.sync(s)
    s.rollback()
    assert rows(s) == before


def test_update_all_runs_it_only_when_a_mac_has_reported(monkeypatch, s):
    from nimstead.db import Asset, InstalledPackage, Org
    ran = []
    monkeypatch.setattr(feeds, "rescan", lambda *a, **k: {})
    monkeypatch.setattr(feeds, "sync_apple", lambda session, client=None: ran.append(1) or {"rows": 0})
    for name in ("sync_kev", "sync_epss", "sync_nvd", "sync_metasploit", "sync_exploitdb"):
        monkeypatch.setattr(feeds, name, lambda *a, **k: 0)
    monkeypatch.setattr(feeds.updates, "check", lambda session: {})
    assert "apple" not in feeds.update_all(s) and not ran
    s.add(org := Org(name="o"))
    s.flush()
    s.add(mac := Asset(org_id=org.id, hostname="mac", agent_key_hash="h"))
    s.flush()
    s.add(InstalledPackage(asset_id=mac.id, ecosystem="Apple", name="macOS 26", version="26.7.3"))
    s.commit()
    out = feeds.update_all(s)
    assert out["apple"] == {"rows": 0} and ran == [1] and "Apple" not in out["osv"]


def test_end_of_support_syncs_for_macs_and_a_linux_only_org_syncs_as_before(monkeypatch, s):
    from nimstead import lifecycle
    from nimstead.db import Asset, InstalledPackage, Org
    eol = []
    monkeypatch.setattr(feeds, "rescan", lambda *a, **k: {})
    monkeypatch.setattr(feeds, "sync_apple", lambda session, client=None: {"rows": 0})
    monkeypatch.setattr(feeds, "sync_osv", lambda *a, **k: {})
    monkeypatch.setattr(feeds, "sync_eol", lambda session, client=None: eol.append(1) or {})
    for name in ("sync_kev", "sync_epss", "sync_nvd", "sync_metasploit", "sync_exploitdb"):
        monkeypatch.setattr(feeds, name, lambda *a, **k: 0)
    monkeypatch.setattr(feeds.updates, "check", lambda session: {})
    s.add(org := Org(name="o"))
    s.flush()
    s.add(host := Asset(org_id=org.id, hostname="deb", agent_key_hash="h"))
    s.flush()
    s.add(InstalledPackage(asset_id=host.id, ecosystem="Debian:12", name="openssl", version="3.0.11-1~deb12u2"))
    s.commit()
    assert "eol" not in feeds.update_all(s) and not eol  # as before: Linux alone doesn't run it
    s.add(InstalledPackage(asset_id=host.id, ecosystem="Apple", name="macOS 14", version="14.8.9"))
    s.commit()
    assert "eol" in feeds.update_all(s) and eol == [1]
    assert lifecycle.MACOS_EOL in lifecycle.eol_products()


# --- T13 review and security audit ---

def test_a_bsi_with_no_release_after_it_yet_is_stored_not_a_crash():
    # review: a BSI on the newest release, with no SupersededBy yet (days or weeks after Apple posts one), raised
    # AttributeError and stopped every Apple row refreshing until the next release shipped
    line = {"package": "macOS 26", "product": "macOS",
            "releases": [{"version": "26.3.1", "advisory": "1", "cves": [], "date": "2026-03-01", "url": None, "revision": "1"}],
            "bsis": [{"version": "26.3.1 (a)", "base": "26.3.1", "build": "25D2140", "cves": ["CVE-2026-20643"],
                      "date": "2026-03-17", "superseded_by": None}]}
    rows, n = apple.records([line], {})
    (rid, _), rec = next(iter(rows.items()))
    assert rid == "APPLE-26_3_1_a-CVE-2026-20643" and n["bsi_only"] == 1
    assert "None" not in rec["summary"] and "26.3.1 (a)" in rec["summary"]
    assert affected(rec, "26.3.1") and not affected(rec, "26.3.1 (a)")


def test_a_failed_refetch_keeps_the_last_csaf_list(s):
    # review: a revised advisory whose fetch failed fell back to SOFA's list for a run: grades fell from confirmed to
    # reasonable, a CVE the CSAF left out opened, and the next run closed it as withdrawn with nothing changed on any Mac
    a = Apple()
    a.sync(s)
    before = rows(s)
    for o in a.macos["OSVersions"]:
        for r in o["SecurityReleases"]:
            if (r.get("Advisory") or {}).get("Number") == "149719":
                r["Advisory"]["Revision"] = "2"
    a.throttle["149719"] = 99  # 429 every time
    n = a.sync(s)
    assert n["csaf_failed"] == UNRECORDED + 1 and n["inserted"] == n["updated"] == n["withdrawn"] == 0
    assert rows(s) == before and find(s, "CVE-2026-111497", "macOS 26")["database_specific"]["source"] == "csaf"


def test_a_major_sofa_stops_listing_keeps_its_rows(s):
    # audit: SOFA dropping a major after Apple's support ends closed every CVE finding on those Macs as "withdrawn"
    a = Apple()
    a.sync(s)
    a.macos["OSVersions"] = [o for o in a.macos["OSVersions"] if not o["OSVersion"].endswith(" 15")]
    n = a.sync(s)
    assert n["withdrawn"] == 0 and rows(s, "macOS 15") and not any(r.get("withdrawn") for r in rows(s, "macOS 15").values())


def test_a_feed_that_would_withdraw_most_rows_is_refused_and_the_last_good_rows_stay(s):
    # audit: a valid but emptied SOFA feed withdrew every macOS row, closing every Mac finding in every org
    a = Apple()
    a.sync(s)
    before = rows(s)
    for o in a.macos["OSVersions"]:
        o["SecurityReleases"] = o["SecurityReleases"][:1]
    with pytest.raises(ValueError, match="withdraw"):
        a.sync(s)
    s.rollback()
    assert rows(s) == before


def test_a_csaf_that_drops_most_of_sofas_cves_isnt_trusted_or_kept(s):
    # audit: a CSAF served cut short once was cached until SOFA's revision moved, and its missing CVEs were withdrawn
    a = Apple()
    full = a.csaf["149719"]
    a.csaf["149719"] = {**full, "vulnerabilities": full["vulnerabilities"][:3]}
    n = a.sync(s)
    assert n["csaf_failed"] == UNRECORDED + 1 and find(s, "CVE-2026-111497", "macOS 26")["database_specific"]["source"] == "sofa"
    a.csaf["149719"], a.calls = full, []
    a.sync(s)
    assert a.calls.count(apple.CSAF_PREFIX + "149719.json") == 1  # not cached: read again, and now it's whole
    assert find(s, "CVE-2026-111497", "macOS 26")["database_specific"]["source"] == "csaf"


def test_a_csaf_that_isnt_an_object_is_a_failed_read_not_a_failed_sync(s):
    a = Apple()
    a.csaf["149719"] = ["not", "a", "document"]
    n = a.sync(s)
    assert n["csaf_failed"] == UNRECORDED + 1 and rows(s, "macOS 26")


def test_csaf_fetches_per_run_are_capped_and_the_rest_wait(s, monkeypatch):
    # audit: a hostile SOFA listing thousands of advisory numbers under Apple's prefix stalled the hourly run, one a second
    monkeypatch.setattr(feeds, "APPLE_CSAF_PER_RUN", 3)
    a = Apple()
    n = a.sync(s)
    assert n["csaf_fetched"] + n["csaf_failed"] == 3 and n["csaf_deferred"] > 0
    assert len([c for c in a.calls if c.startswith(apple.CSAF_PREFIX)]) == 3
    assert rows(s, "macOS 26")  # SOFA's lists stand meanwhile


def test_a_revised_csaf_the_per_run_cap_defers_keeps_its_last_list_not_sofas(s, monkeypatch):
    # until its turn comes, a revised advisory's rows stay on Apple's document; SOFA's longer list mustn't reopen what it dropped
    a = Apple()
    a.sync(s)
    for o in a.macos["OSVersions"]:
        for r in o["SecurityReleases"]:
            if (r.get("Advisory") or {}).get("Number") == "149719":
                r["Advisory"]["Revision"] = "2"
    monkeypatch.setattr(feeds, "APPLE_CSAF_PER_RUN", 0)
    n = a.sync(s)
    assert n["csaf_deferred"] >= 1 and find(s, "CVE-2026-111497", "macOS 26")["database_specific"]["source"] == "csaf"


def test_a_csaf_that_names_no_matching_product_is_no_list_at_all():
    doc = json.loads((FIX / "csaf" / "149719.json").read_text(encoding="utf-8"))
    assert apple.csaf_cves(doc, "macOS", "26.7.3")  # the release it is about
    assert apple.csaf_cves(doc, "macOS", "25.9") is None  # another release: SOFA's list stands, not an empty one


def test_a_bsi_on_or_after_the_release_that_fixes_a_cve_doesnt_move_the_fix():
    # 26.4 fixes it for everyone; a later 26.4 (a) naming it too mustn't make 26.4 itself look affected
    line = {"package": "macOS 26", "product": "macOS",
            "releases": [{"version": v, "advisory": n, "cves": ["CVE-2026-20999"] if v == "26.4" else [], "date": "2026-03-01",
                          "url": None, "revision": "1"} for v, n in (("26.3", "1"), ("26.4", "2"))],
            "bsis": [{"version": "26.4 (a)", "base": "26.4", "build": "25E1a", "cves": ["CVE-2026-20999"], "date": "2026-04-01",
                      "superseded_by": None}]}
    rows, _ = apple.records([line], {})
    [rec] = rows.values()
    assert affected(rec, "26.3") and not affected(rec, "26.4") and not affected(rec, "26.4 (a)")


def test_a_bsi_only_cve_with_a_later_release_and_no_superseded_by_yet_stays_open_from_that_release():
    # second review: 26.3.2 shipped without this CVE and SOFA hadn't named the release that carries it, so the CVE got no row
    # at all: Macs read not vulnerable, and a row stored earlier was withdrawn, closing its findings with nothing fixed
    line = {"package": "macOS 26", "product": "macOS",
            "releases": [{"version": v, "advisory": n, "cves": [], "date": "2026-03-01", "url": None, "revision": "1"}
                         for v, n in (("26.3.1", "1"), ("26.3.2", "2"))],
            "bsis": [{"version": "26.3.1 (a)", "base": "26.3.1", "build": "25D2140", "cves": ["CVE-2026-20643"],
                      "date": "2026-03-17", "superseded_by": None}]}
    rows, n = apple.records([line], {})
    [rec] = rows.values()
    assert n["bsi_only"] == 1
    assert affected(rec, "26.3") and affected(rec, "26.3.1") and not affected(rec, "26.3.1 (a)")
    assert affected(rec, "26.3.2")  # no release is known to carry it yet: open, never clean


def test_ranges_take_a_handful_of_comparisons_per_cve_not_one_per_release(monkeypatch):
    # second review: each CVE-BSI pair scanned the whole line for its next release, so a hostile feed of many releases and
    # BSIs, each naming many CVEs, could stall a sync
    calls = [0]
    real = apple.apple_cmp

    def counted(a, b):
        calls[0] += 1
        return real(a, b)
    releases = [{"version": f"26.{i}", "advisory": None, "cves": [], "date": "2026-01-01", "url": None, "revision": "1"}
                for i in range(1, 1001)]
    bsis = [{"version": f"26.{i} (a)", "base": f"26.{i}", "build": "25A1a", "cves": [f"CVE-2026-{j:05}" for j in range(100)],
             "date": "2026-01-01", "superseded_by": None} for i in range(1, 1001, 10)]
    monkeypatch.setattr(apple, "apple_cmp", counted)
    rows, _ = apple.records([{"package": "macOS 26", "product": "macOS", "releases": releases, "bsis": bsis}], {})
    assert len(rows) == 100
    assert calls[0] < 50_000  # 100 CVEs x 100 BSIs: a few each, never a scan of 1,000 releases


def test_a_fix_that_came_first_as_a_background_security_improvement_is_dated_by_it(s):
    # CVE-2026-20643: Apple posted 26.3.1 (a) on 17 March 2026, a week before macOS 26.4 carried the fix for everyone
    from datetime import date

    from nimstead import scan
    Apple().sync(s)
    r = find(s, "CVE-2026-20643", "macOS 26")
    assert r["database_specific"]["released"] == "2026-03-24" and r["database_specific"]["bsi"][0]["date"] == "2026-03-17"
    assert scan.vendor_facts(apple.ECOSYSTEM, [r])[0] == date(2026, 3, 17)
    plain = next(rec for (i, _), rec in rows(s, "macOS 26").items() if not rec.get("withdrawn") and "bsi" not in rec["database_specific"])
    assert scan.vendor_facts(apple.ECOSYSTEM, [plain])[0] == date.fromisoformat(plain["database_specific"]["released"])  # the release that first carried it
