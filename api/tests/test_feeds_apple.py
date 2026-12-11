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
