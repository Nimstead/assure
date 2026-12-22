import gzip
import io
import json
import zipfile

import httpx
import pytest
from sqlalchemy import func, select
from test_api import user

from nimstead.db import Advisory, Asset, Epss, Kev, make_sessionmaker
from nimstead.feeds import sync_epss, sync_kev, sync_osv


def rec(id, modified, pkg="openssl", eco="Ubuntu:22.04:LTS"):
    return {"id": id, "modified": modified, "details": "x" * 900, "upstream": ["CVE-1"],
            "affected": [{"package": {"ecosystem": eco, "name": pkg}, "ranges": []},
                         {"package": {"ecosystem": eco, "name": "other"}, "ranges": []}]}


def zip_of(*recs):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for r in recs:
            z.writestr(r["id"] + ".json", json.dumps(r))
    return b.getvalue()


def client(body=None, status=200):
    return httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(status, content=body)), follow_redirects=True)


def count(s, model):
    return s.scalar(select(func.count()).select_from(model))


def test_osv_upsert_and_incremental_skip():
    s = make_sessionmaker("sqlite://")()
    assert sync_osv(s, ["Ubuntu"], client(zip_of(rec("USN-1", "2024-01-01")))) == {"inserted": 2, "updated": 0, "skipped": 0}
    a = s.get(Advisory, ("USN-1", "Ubuntu:22.04", "openssl"))  # LTS suffix normalized
    assert len(a.record["details"]) == 500 and [x["package"]["name"] for x in a.record["affected"]] == ["openssl"]
    assert sync_osv(s, ["Ubuntu"], client(zip_of(rec("USN-1", "2024-01-01")))) == {"inserted": 0, "updated": 0, "skipped": 2}
    assert sync_osv(s, ["Ubuntu"], client(zip_of(rec("USN-1", "2024-02-01"), rec("USN-2", "2024-02-01")))) == {"inserted": 2, "updated": 2, "skipped": 0}
    assert s.get(Advisory, ("USN-1", "Ubuntu:22.04", "openssl")).modified == "2024-02-01"
    assert count(s, Advisory) == 4


def test_a_notices_own_date_and_the_cves_it_names_are_kept():
    """The fix's release date is the notice's `published` (tasks/spec-release-clock-2.md, rule 9), and `related` is where an
    Ubuntu CVE record names its notice. Neither changes `modified`, so an unchanged record is still skipped."""
    s = make_sessionmaker("sqlite://")()
    usn = rec("USN-7000-1", "2024-09-12") | {"published": "2024-09-12T10:01:43Z", "related": ["CVE-2024-1", "CVE-2024-2"]}
    sync_osv(s, ["Ubuntu"], client(zip_of(usn)))
    stored = s.get(Advisory, ("USN-7000-1", "Ubuntu:22.04", "openssl")).record
    assert (stored["published"], stored["related"]) == ("2024-09-12T10:01:43Z", ["CVE-2024-1", "CVE-2024-2"])
    assert sync_osv(s, ["Ubuntu"], client(zip_of(usn))) == {"inserted": 0, "updated": 0, "skipped": 2}


def test_a_record_in_two_ecosystems_zips_is_stored_once_whichever_zip_comes_second():
    """Seen on a real sync: GHSA-3644-q5cj-c5c7 names a PyPI and an npm package and is in both zips, so npm after PyPI failed on
    the PyPI row it inserted again, and with both in use every hourly npm update was skipped."""
    both = {"id": "GHSA-x", "modified": "2026-01-01", "affected": [{"package": {"ecosystem": "PyPI", "name": "langsmith"}, "ranges": []},
                                                                  {"package": {"ecosystem": "npm", "name": "langsmith"}, "ranges": []}]}
    s = make_sessionmaker("sqlite://")()
    for top in ("PyPI", "npm"):
        sync_osv(s, [top], client(zip_of(both)), only={"PyPI", "npm"})
    assert count(s, Advisory) == 2
    s = make_sessionmaker("sqlite://")()
    for top in ("PyPI", "npm"):  # unfiltered, each zip writes only its own ecosystem
        assert sync_osv(s, [top], client(zip_of(both)))["inserted"] == 1
    assert count(s, Advisory) == 2


def test_osv_http_error_raises():
    with pytest.raises(httpx.HTTPStatusError):
        sync_osv(make_sessionmaker("sqlite://")(), ["Debian"], client(status=404))


def test_kev_parse():
    body = json.dumps({"vulnerabilities": [
        {"cveID": "CVE-2024-1", "dateAdded": "2024-01-01", "dueDate": "2024-01-22", "knownRansomwareCampaignUse": "Known"},
        {"cveID": "CVE-2024-2", "dateAdded": "2024-01-02", "dueDate": "2024-01-23", "knownRansomwareCampaignUse": "Unknown"}]}).encode()
    s = make_sessionmaker("sqlite://")()
    assert sync_kev(s, client(body)) == 2
    assert s.get(Kev, "CVE-2024-1").ransomware is True and s.get(Kev, "CVE-2024-2").ransomware is False
    assert s.get(Kev, "CVE-2024-1").due_date == "2024-01-22"


CSV = "#model_version:v2025.03.14,score_date:2026-01-01T00:00:00Z\ncve,epss,percentile\nCVE-2024-1,0.5,0.9\nCVE-2024-2,0.01,0.1\n"


def test_epss_parse_and_failure_keeps_old_data():
    s = make_sessionmaker("sqlite://")()
    assert sync_epss(s, client(gzip.compress(CSV.encode()))) == 2
    assert s.get(Epss, "CVE-2024-1").score == 0.5
    for bad in (b"not gzip", gzip.compress(b"#m\ncve,epss,percentile\n"), gzip.compress(b"#m\ncve,epss,percentile\nCVE-3,abc,0.1\n")):
        with pytest.raises((OSError, ValueError)):
            sync_epss(s, client(bad))
    with pytest.raises(httpx.HTTPStatusError):
        sync_epss(s, client(status=500))
    assert count(s, Epss) == 2


def test_nvd_prefers_v31_primary_and_upserts():
    from nimstead.db import Cvss
    from nimstead.feeds import sync_nvd

    def m(score, typ):
        return {"type": typ, "cvssData": {"baseScore": score, "vectorString": f"v{score}"}}

    feed = {"vulnerabilities": [
        {"cve": {"id": "CVE-1", "metrics": {"cvssMetricV31": [m(5.0, "Secondary"), m(7.5, "Primary")], "cvssMetricV40": [m(9.0, "Primary")]}}},
        {"cve": {"id": "CVE-2", "metrics": {"cvssMetricV40": [m(6.1, "Secondary")]}}},
        {"cve": {"id": "CVE-3", "metrics": {}}},
    ]}
    s = make_sessionmaker("sqlite://")()
    assert sync_nvd(s, ["2024"], client(gzip.compress(json.dumps(feed).encode()))) == 2
    assert s.get(Cvss, "CVE-1").score == 7.5 and s.get(Cvss, "CVE-2").score == 6.1
    feed["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"] = [m(9.8, "Primary")]
    sync_nvd(s, ["modified"], client(gzip.compress(json.dumps(feed).encode())))
    assert s.get(Cvss, "CVE-1").score == 9.8 and count(s, Cvss) == 2


def test_osv_only_keeps_releases_in_use():
    s = make_sessionmaker("sqlite://")()
    z = zip_of(rec("USN-1", "2024-01-01", eco="Ubuntu:22.04:LTS"), rec("USN-2", "2024-01-01", eco="Ubuntu:24.04:LTS"))
    sync_osv(s, ["Ubuntu"], client(z), only={"Ubuntu:24.04"})
    assert {a.ecosystem for a in s.scalars(select(Advisory))} == {"Ubuntu:24.04"}


def named(id, modified, *pkgs):
    """A record naming (ecosystem, package, fixed version)."""
    return {"id": id, "modified": modified, "aliases": ["CVE-2026-7"], "affected": [
        {"package": {"ecosystem": e, "name": n}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": f}]}]} for e, n, f in pkgs]}


def test_a_package_a_record_no_longer_names_is_withdrawn_and_only_that(caplog):
    s = make_sessionmaker("sqlite://")()
    deb = [("Debian:12", "flask", "3.1"), ("Debian:11", "flask", "2.9"), ("Debian:11", "flask-evil", "2.9")]

    def sync(*recs):
        n = sync_osv(s, ["Debian"], client(zip_of(*recs)), only={"Debian:12"})
        s.expire_all()
        return n, {(a.ecosystem, a.package): bool(a.record.get("withdrawn")) for a in s.scalars(select(Advisory).where(Advisory.id == "D-1"))}
    sync_osv(s, ["Debian"], client(zip_of(named("D-1", "2026-01-01", *deb), named("D-2", "2026-01-01", *deb))))  # when both releases were in use
    seen = s.get(Advisory, ("D-1", "Debian:12", "flask")).fix_seen
    corrected = named("D-1", "2026-02-01", ("Debian:12", "flask-evil", "3.1"), ("Debian:11", "flask-evil", "2.9"))  # every name for Debian 12 changed
    other = named("D-2", "2026-01-01", *deb)
    n, rows = sync(corrected, other)
    assert n["inserted"] == 1 and n["updated"] == 1
    assert rows == {("Debian:12", "flask"): True, ("Debian:12", "flask-evil"): False,
                    ("Debian:11", "flask"): False, ("Debian:11", "flask-evil"): False}  # Debian 11 isn't in use: not this run's to judge
    assert s.get(Advisory, ("D-1", "Debian:12", "flask")).fix_seen == seen
    assert not s.get(Advisory, ("D-2", "Debian:12", "flask")).record.get("withdrawn")  # another record's own row
    assert sync(corrected, other)[0] == {"inserted": 0, "updated": 0, "skipped": 2}  # nothing is written twice
    _, rows = sync(named("D-1", "2026-03-01", *deb), other)
    assert rows["Debian:12", "flask"] is False  # named again: live again
    assert sync(other)[1]["Debian:12", "flask"] is False  # a record missing from the file says nothing (a file cut short)


def test_an_older_copy_of_a_record_never_withdraws_a_row_and_a_repaired_one_restores_it():
    """OSV exports each ecosystem's zip at its own time: npm's can hold last week's copy of a record PyPI's has corrected."""
    s, use = make_sessionmaker("sqlite://")(), {"PyPI", "npm"}
    new = named("GHSA-1", "2026-02-01", ("PyPI", "flask", "3.1"), ("npm", "flask-js", "1"))
    old = named("GHSA-1", "2026-01-01", ("npm", "flask-js", "1"))

    def live(top, rec):
        sync_osv(s, [top], client(zip_of(rec)), only=use)
        s.expire_all()
        return not s.get(Advisory, ("GHSA-1", "PyPI", "flask")).record.get("withdrawn")
    assert live("PyPI", new) and live("npm", old) and live("PyPI", new)
    assert not live("PyPI", named("GHSA-1", "2026-03-01", ("npm", "flask-js", "1")))  # a newer one does
    assert live("PyPI", named("GHSA-1", "2026-03-01", ("PyPI", "flask", "3.1"), ("npm", "flask-js", "1")))  # cut short, then whole under the same date


def test_a_feed_that_renames_a_whole_release_withdraws_nothing(caplog):
    """Most rows dropped at once is a change of naming upstream, not thousands of corrections: closing their findings would be wrong."""
    s = make_sessionmaker("sqlite://")()
    # another distribution's rows, however many, don't raise this one's limit
    sync_osv(s, ["Alpine"], client(zip_of(*(named(f"A-{i}", "2026-01-01", ("Alpine:v3.21", f"p{i}", "1")) for i in range(1000)))), only={"Debian:12", "Alpine:v3.21"})
    sync_osv(s, ["Debian"], client(zip_of(*(named(f"D-{i}", "2026-01-01", ("Debian:12", "openssl", "3.1")) for i in range(60)))), only={"Debian:12", "Alpine:v3.21"})
    n = sync_osv(s, ["Debian"], client(zip_of(*(named(f"D-{i}", "2026-02-01", ("Debian:bookworm", "openssl", "3.1")) for i in range(60)))), only={"Debian:12", "Alpine:v3.21"})
    assert n["updated"] == 0 and not any(a.record.get("withdrawn") for a in s.scalars(select(Advisory))) and "60 of 60" in caplog.text


def test_a_finding_closes_once_its_advisory_no_longer_names_the_package(env):
    from test_engine_apps import SCANNED, app_doc, pypi
    from test_engine_linux import _deb_host

    from nimstead.db import Finding
    from nimstead.scan import rescan
    c, s = user(env), make_sessionmaker(env)()
    sync_osv(s, ["PyPI"], client(zip_of(named("GHSA-1", "2026-01-01", ("PyPI", "flask", "9.0"), ("PyPI", "flask-evil", "9.0")))), only={"PyPI"})
    aid, _ = _deb_host(c, app_doc(pypi("flask", "3.0.0", source="/srv/a"), lines={**SCANNED, "python_packages": {"state": "ok", "count": 1}}))
    f = select(Finding.status).where(Finding.asset_id == aid, Finding.package == "flask")
    assert s.scalar(f) == "open"
    s.rollback()
    sync_osv(s, ["PyPI"], client(zip_of(named("GHSA-1", "2026-02-01", ("PyPI", "flask-evil", "9.0")))), only={"PyPI"})
    rescan(s, s.get(Asset, aid), inventory_received=False)
    assert s.scalar(f) == "resolved"


def test_a_suse_enterprise_host_is_judged_by_its_modules_notices(env):
    """SLES 15 SP7 and 16.0 as they report (sandbox/last_run_rpm_names.json), with notices named as SUSE names them."""
    from nimstead.db import Finding
    from nimstead.scan import rescan
    c, s = user(env), make_sessionmaker(env)()
    want = {}
    for host, eco, osv, old, fixed in (("sles157", "SUSE:Linux Enterprise Server 15 SP7", "SUSE:Linux Enterprise Module for Basesystem 15 SP7", "0:2.38-150600.14.8.2", "2.38-150600.14.32.1"),
                                       ("sles160", "SUSE:Linux Enterprise Server 16 SP0", "SUSE:Linux Enterprise Server 16.0", "0:2.40-160000.2.2", "2.40-160000.3.1")):
        ranges = [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}]
        notice = {"id": f"SUSE-SU-{host}", "modified": "2026-01-01", "upstream": ["CVE-2026-0861"],
                  "affected": [{"package": {"ecosystem": e, "name": "glibc"}, "ranges": ranges} for e in (osv, "SUSE:Linux Enterprise Module for Basesystem 15 SP4")]}
        assert sync_osv(s, ["SUSE"], client(zip_of(notice)), only={eco}) == {"inserted": 1, "updated": 0, "skipped": 0}
        key = c.post("/api/agent/enroll", json={"token": c.post("/api/enroll-tokens").json()["token"], "hostname": host}).json()["agent_key"]
        r = c.post("/api/agent/inventory", headers={"Authorization": f"Bearer {key}"}, json={
            "hostname": host, "ecosystem": eco, "packages": [{"ecosystem": eco, "name": "glibc-locale-base", "version": old, "source": "glibc"}]})
        assert r.status_code == 200, r.text
        want[host] = ("CVE-2026-0861", "glibc", fixed)
    for a in s.scalars(select(Asset)):
        rescan(s, a)
    s.commit()
    assert {h: (v, p, f) for h, v, p, f in s.execute(select(Asset.hostname, Finding.vuln_id, Finding.package, Finding.fixed_version)
                                                     .join(Asset, Asset.id == Finding.asset_id).where(Finding.status == "open"))} == want


def test_the_hourly_rematch_reads_each_host_as_it_is_now(env, monkeypatch):
    """A host that reports while the run is going is re-matched with the facts it just sent, not the ones the run began with."""
    from test_neighbours import Manuf, agent

    from nimstead import feeds
    c = user(env)
    agent(c, "web-1")
    agent(c, "web-2")
    seen = []

    def rescan(session, asset, **k):
        if not seen:  # while the first host is re-matched, both report new facts
            other = make_sessionmaker(env)()
            for a in other.scalars(select(Asset)):
                a.facts = {"fresh": True}
            other.commit()
        seen.append(asset.facts)
    monkeypatch.setattr(feeds, "rescan", rescan)
    feeds.update_all(make_sessionmaker(env)(), client=Manuf())
    assert len(seen) == 2 and seen[1] == {"fresh": True}


# --- The day this server first held a fix (DECISIONS 202) ---

def with_fix(id, modified, version):
    r = rec(id, modified)
    r["affected"][0]["ranges"] = [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": version}]}]
    return r


def test_a_row_remembers_when_this_server_first_held_its_fix():
    from datetime import datetime

    from sqlalchemy import update

    from nimstead.db import now
    s = make_sessionmaker("sqlite://")()

    def held(pkg="openssl"):
        s.expire_all()
        return s.get(Advisory, ("USN-1", "Ubuntu:22.04", pkg)).fix_seen
    sync_osv(s, ["Ubuntu"], client(zip_of(rec("USN-1", "2024-01-01"))))
    assert held() is None  # nothing to install yet
    before = now()
    sync_osv(s, ["Ubuntu"], client(zip_of(with_fix("USN-1", "2024-01-02", "3.0.2-1"))))
    assert before <= held() <= now() and held("other") is None  # the fix arrived: held from this moment, for the package it fixes
    long_ago = datetime(2024, 1, 2, 9)
    s.execute(update(Advisory).values(fix_seen=long_ago))
    s.commit()
    sync_osv(s, ["Ubuntu"], client(zip_of(with_fix("USN-1", "2024-01-03", "3.0.2-1"))))
    assert held() == long_ago  # restated with the same fix: no new arrival
    sync_osv(s, ["Ubuntu"], client(zip_of(with_fix("USN-1", "2024-01-04", "3.0.2-2"))))
    assert held() >= before  # another version fixes it now: that one was first held today, not in 2024
    s.execute(update(Advisory).values(fix_seen=long_ago))
    s.commit()
    sync_osv(s, ["Ubuntu"], client(zip_of(rec("USN-1", "2024-01-05"))))
    assert held() is None  # the fix was withdrawn: nothing is held
    sync_osv(s, ["Ubuntu"], client(zip_of(with_fix("USN-2", "2024-01-05", "1.0"))))
    s.expire_all()
    assert s.get(Advisory, ("USN-2", "Ubuntu:22.04", "openssl")).fix_seen >= before  # a row first stored with its fix


def test_an_apps_row_keeps_the_day_its_fix_was_first_held_when_nvd_restates_it():
    # NVD's rows are replaced whole whenever the CVE changes: the day must outlive that, or every edit of a CVE's text
    # would give a year-old Chrome fix a fresh 14 days
    from datetime import datetime

    from sqlalchemy import update

    from nimstead.feeds import sync_winapps

    def nvd(fixed):
        return {"id": "CVE-2026-0900", "configurations": [{"nodes": [{"cpeMatch": [{
            "vulnerable": True, "criteria": "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", "versionEndExcluding": fixed}]}]}]}
    s = make_sessionmaker("sqlite://")()

    def held():
        s.expire_all()
        return {a.ecosystem: a.fix_seen for a in s.scalars(select(Advisory).where(Advisory.id == "CVE-2026-0900"))}
    sync_winapps(s, [nvd("138.0.7204.96")])
    assert set(held()) == {"WinApp", "MacApp"} and all(held().values())
    long_ago = datetime(2025, 7, 1, 12)
    s.execute(update(Advisory).values(fix_seen=long_ago))
    s.commit()
    sync_winapps(s, [nvd("138.0.7204.96")])
    assert set(held().values()) == {long_ago}
    sync_winapps(s, [nvd("138.0.7204.157")])
    assert all(t > long_ago for t in held().values())  # NVD corrected the fixed version: that version is held from now


def test_a_record_with_a_malformed_range_is_stored_with_no_day_and_stops_nothing():
    s = make_sessionmaker("sqlite://")()
    bad = rec("USN-9", "2024-01-01")
    bad["affected"][0]["ranges"] = [{"type": "ECOSYSTEM", "events": ["x"]}, "y"]
    sync_osv(s, ["Ubuntu"], client(zip_of(bad, with_fix("USN-10", "2024-01-01", "1.0"))))
    assert s.get(Advisory, ("USN-9", "Ubuntu:22.04", "openssl")).fix_seen is None
    assert s.get(Advisory, ("USN-10", "Ubuntu:22.04", "openssl")).fix_seen is not None
    sync_osv(s, ["Ubuntu"], client(zip_of({**bad, "modified": "2024-01-02"})))  # and read again, with a row already stored


def test_the_day_a_fix_was_first_held_passes_from_the_cve_list_row_to_nvds():
    import json
    from datetime import datetime
    from pathlib import Path

    from sqlalchemy import update

    from nimstead.feeds import cvelist_records, sync_winapps
    v5 = json.loads((Path(__file__).parent / "fixtures" / "cvelist" / "CVE-2025-6554.json").read_text())
    s = make_sessionmaker("sqlite://")()

    def held():
        s.expire_all()
        return {a.id: a.fix_seen for a in s.scalars(select(Advisory).where(Advisory.ecosystem == "WinApp"))}
    assert cvelist_records(s, [v5]) == 1 and held()["CVE-2025-6554-v5"] is not None
    long_ago = datetime(2025, 7, 1, 12)
    s.execute(update(Advisory).values(fix_seen=long_ago))
    s.commit()
    assert cvelist_records(s, [v5]) == 1 and held() == {"CVE-2025-6554-v5": long_ago}  # replaced whole, same fix: the day stays
    nvd = {"id": "CVE-2025-6554", "lastModified": "2025-07-02", "descriptions": [{"lang": "en", "value": "V8"}],
           "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*",
                                                         "versionEndExcluding": "138.0.7204.96"}]}]}]}
    sync_winapps(s, [nvd])
    assert held() == {"CVE-2025-6554": long_ago}  # NVD's row takes the CVE List row's place, and its day: the same fix


def test_cvelist_reads_each_days_last_file_and_never_skips_one():
    """The release page as GitHub answered on 2026-12-22 (100 releases, names and URLs only), against a server that last ran
    two days before. end_of_day is the day's complete file; it's published within minutes of the next day's 0000Z file,
    sometimes after it, and that one is always empty, so it must not move the marker past end_of_day."""
    from pathlib import Path

    from nimstead.feeds import sync_cvelist
    page = json.loads((Path(__file__).parent / "fixtures" / "cvelist" / "releases.json").read_text())
    s, read = make_sessionmaker("sqlite://")(), []
    s.add(Advisory(id="CVELIST-STATE", ecosystem="State", package="cvelist", modified="", record={"last": "2026-12-20_delta_CVEs_at_2200Z.zip"}))
    s.commit()

    def run(releases):
        def answer(req):
            if req.url.host == "api.github.com":
                assert req.url.params["per_page"] == "100"
                return httpx.Response(200, json=releases)
            read.append(req.url.path.rsplit("/", 1)[-1])
            return httpx.Response(200, content=zip_of())
        read.clear()
        sync_cvelist(s, httpx.Client(transport=httpx.MockTransport(answer)))
        return [f.removesuffix(".zip").replace("_delta_CVEs_at_", " ") for f in read]

    late = next(i for i, r in enumerate(page) if r["tag_name"] == "cve_2026-12-21_at_end_of_day")
    hours = [f"{h:02}00Z" for h in range(1, 24)]
    assert run(page[late - 1:late] + page[late + 1:]) == ["2026-12-20 end_of_day", *(f"2026-12-21 {h}" for h in hours)]  # 0000Z is out, end_of_day isn't
    assert run(page) == ["2026-12-21 end_of_day", *(f"2026-12-22 {h}" for h in hours[:10])]
    assert run(page) == []
