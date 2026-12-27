import json
from pathlib import Path

import pytest

from nimstead.match import Package, canonical_id, match_package

FIXTURES = sorted((Path(__file__).parent / "fixtures" / "osv").glob("*.json"))


def _cases():
    for f in FIXTURES:
        d = json.loads(f.read_text())
        for version, want in d["oracle"].items():
            yield pytest.param(d, version, want, id=f"{d['ecosystem']}/{d['name']}@{version}")


@pytest.mark.parametrize("d,version,want", list(_cases()))
def test_agrees_with_osv_oracle(d, version, want):
    matches = match_package(Package(d["name"], version), d["ecosystem"], d["records"])
    got = sorted(a for m in matches for a in m.advisory_ids)
    assert got == want


def test_backport_not_flagged():
    rec = {"id": "DSA-1", "aliases": ["CVE-2024-1"], "affected": [{
        "package": {"ecosystem": "Debian:12", "name": "openssl"},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.0.11-1~deb12u2"}]}]}]}
    # upstream 3.0.11 is "older" than many upstream fixes, but Debian backported: no finding
    assert match_package(Package("libssl3", "3.0.11-1~deb12u2", "openssl"), "Debian:12", [rec]) == []
    m = match_package(Package("libssl3", "3.0.11-1~deb12u1", "openssl"), "Debian:12", [rec])
    assert [(x.vuln_id, x.fixed) for x in m] == [("CVE-2024-1", "3.0.11-1~deb12u2")]


def test_duplicates_collapse_and_withdrawn_ignored():
    aff = [{"package": {"ecosystem": "PyPI", "name": "requests"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.32.0"}]}]}]
    recs = [
        {"id": "GHSA-x", "aliases": ["CVE-2024-35195"], "affected": aff},
        {"id": "PYSEC-y", "aliases": ["CVE-2024-35195"], "affected": aff},
        {"id": "GHSA-z", "withdrawn": "2024-01-01T00:00:00Z", "affected": aff},
    ]
    m = match_package(Package("requests", "2.31.0"), "PyPI", recs)
    assert len(m) == 1 and sorted(m[0].advisory_ids) == ["GHSA-x", "PYSEC-y"]


def test_wrong_ecosystem_release_ignored():
    rec = {"id": "A", "affected": [{"package": {"ecosystem": "Debian:11", "name": "openssl"},
                                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]}
    assert match_package(Package("openssl", "1.0"), "Debian:12", [rec]) == []


def test_last_affected_and_unsupported():
    rec = {"id": "B", "affected": [{"package": {"ecosystem": "npm", "name": "x"},
                                    "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"last_affected": "1.2.0"}]}]}]}
    assert len(match_package(Package("x", "1.2.0"), "npm", [rec])) == 1
    assert match_package(Package("x", "1.2.1"), "npm", [rec]) == []
    assert match_package(Package("x", "0.9.0"), "npm", [rec]) == []
    assert match_package(Package("x", "1.0"), "Maven", [rec]) == []


def test_canonical_id_prefers_cve():
    assert canonical_id({"id": "UBUNTU-CVE-2023-1", "upstream": ["CVE-2023-1"]}) == "CVE-2023-1"
    assert canonical_id({"id": "GHSA-abc"}) == "GHSA-abc"


@pytest.mark.parametrize("events, version, want", [
    ([{"fixed": "1.5.0"}, {"introduced": "0"}], "1.4.0", (True, "1.5.0")),  # events out of order: sorted, "0" first
    ([{"fixed": "1.5.0"}, {"introduced": "0"}], "1.6.0", (False, None)),
    ([{"introduced": "0"}, {"fixed": "1.5.0"}, {"introduced": "2.0.0"}, {"fixed": "2.3.0"}], "1.2.0", (True, "1.5.0")),  # lowest fix above
    ([{"introduced": "0"}, {"fixed": "1.5.0"}, {"introduced": "2.0.0"}, {"fixed": "2.3.0"}], "1.7.0", (False, None)),
    ([{"introduced": "0"}, {"fixed": "1.5.0"}, {"introduced": "2.0.0"}, {"fixed": "2.3.0"}], "2.1.0", (True, "2.3.0")),
    ([{"introduced": "1.0.0"}, {"last_affected": "1.2.0"}], "1.2.0", (True, None)),
    ([{"introduced": "1.0.0"}, {"last_affected": "1.2.0"}], "1.2.1", (False, None)),
])
def test_range_order_and_the_fix_it_names(events, version, want):
    aff = [{"package": {"ecosystem": "PyPI", "name": "p"}, "ranges": [{"type": "ECOSYSTEM", "events": events}]}]
    got = match_package(Package("p", version), "PyPI", [{"id": "GHSA-1", "aliases": [], "affected": aff}])
    assert (bool(got), got[0].fixed if got else None) == want


def test_an_incomparable_version_is_logged_not_silent(caplog):
    aff = [{"package": {"ecosystem": "PyPI", "name": "p"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "not a version"}]}]}]
    with caplog.at_level("WARNING", logger="nimstead.match"):
        assert match_package(Package("p", "1.0"), "PyPI", [{"id": "GHSA-bad", "aliases": [], "affected": aff}]) == []
    assert "GHSA-bad" in caplog.text


def test_advisory_text_is_cut_at_a_word_with_an_ellipsis():
    from nimstead.match import clip
    assert clip("short text") == "short text"
    long = "word " * 60
    out = clip(long)
    assert len(out) <= 201 and out.endswith("word…") and "  " not in out


SOURCE = {"krb5-libs": "krb5", "python3": "python3.9"}  # AlmaLinux names the binary, a host reports its source too (DECISIONS 204)


@pytest.mark.parametrize("d,version,want", list(_cases()))
def test_the_engine_agrees_with_osv_oracle(d, version, want):
    """The same outside answer, through the engine's own path (installs, product keys, grouping by CVE), not only match_package.
    Parity with rescan can't catch a fault the two share; OSV's own answer can (refreshed weekly by .github/workflows/oracle.yml)."""
    from nimstead.engine.collection import Inventory, linux
    from nimstead.engine.content import Content
    from nimstead.engine.evaluate import evaluate
    from nimstead.engine.model import Outcome
    from nimstead.match import normalize_ecosystem
    eco, name = d["ecosystem"], d["name"]
    pkg = {"ecosystem": eco, "name": name, "version": version, "source": SOURCE.get(name, name) if linux(eco) else None}
    if linux(eco):
        inv = Inventory.from_doc({"hostname": "oracle", "ecosystem": eco, "agent_version": "0.6.7", "collected_at": "2026-11-09T00:00:00Z", "packages": [pkg],
                                  "collection": {"v": 1, "sources": {"os_release": {"state": "ok", "count": 1}, "package_db": {"state": "ok", "count": 1, "exit": 0}}}})
        key = (normalize_ecosystem(eco), name)
        content = Content.make({key: d["records"]}, feeds={key[0]}, universe={name})
    else:
        inv = Inventory(hostname="oracle", kind="application", received=False, packages=[{**pkg, "origin": "sbom"}], sbom={"received": "2026-11-09T00:00:00"})
        content = Content.make({(eco, name): d["records"]}, feeds={eco})
    got = {v.vuln_id for v in evaluate(inv, content) if v.outcome == Outcome.VULNERABLE and not v.vuln_id.startswith("EOL:")}
    assert got == {canonical_id(r) for r in d["records"] if r["id"] in want}


def test_clip_budget_excludes_the_appended_ellipsis():
    from nimstead.match import clip
    assert clip("abcdefgh", 5) == "abcde…"
    assert len(clip("abcdefgh", 5)) == 6


SLES157, SLES160 = "SUSE:Linux Enterprise Server 15 SP7", "SUSE:Linux Enterprise Server 16 SP0"  # what a host reports


@pytest.mark.parametrize("osv,want", [
    ("SUSE:Linux Enterprise Module for Basesystem 15 SP7", SLES157), ("SUSE:Linux Enterprise Live Patching 15 SP7", SLES157),
    ("SUSE:Linux Enterprise Server for SAP Applications 15 SP7", SLES157), ("SUSE:Package Hub 15 SP7", SLES157), ("SUSE:Real Time Module 15 SP7", SLES157),
    ("SUSE:Linux Enterprise Server 15 SP6-LTSS", "SUSE:Linux Enterprise Server 15 SP6"),
    ("SUSE:Linux Enterprise High Performance Computing 15 SP5-ESPOS", "SUSE:Linux Enterprise Server 15 SP5"),
    ("SUSE:Linux Enterprise Server 16.0", SLES160), ("SUSE:Linux Enterprise Server for SAP applications 16.0", SLES160),
    ("SUSE:Linux Enterprise High Availability Extension 16.0", SLES160), ("SUSE:Linux Enterprise Server 16.1", "SUSE:Linux Enterprise Server 16 SP1"),
    (SLES157, SLES157), (SLES160, SLES160),  # what a host reports is already the key
    # one vendor's own build, another product or another release: not this host's
    *[(e, e) for e in ("SUSE:Linux Enterprise Server 15 SP4-TERADATA", "SUSE:Linux Enterprise Server for NVIDIA 16.1", "SUSE:Linux Enterprise Module for Basesystem 15",
                       "SUSE:Linux Enterprise Server 12 SP5-LTSS", "SUSE:Linux Enterprise Micro 5.5", "SUSE:Manager Client Tools 15", "openSUSE:Leap 15.6", "Debian:12", "PyPI")],
    ("Ubuntu:22.04:LTS", "Ubuntu:22.04")])
def test_every_name_suse_gives_one_release_is_the_name_its_hosts_report(osv, want):
    """SUSE files a notice under each module or extension that ships the package, never under the plain server name (0 of its notices name
    "Server 15 SP7"), so a SUSE Enterprise host had no findings at all."""
    from nimstead.match import normalize_ecosystem
    assert normalize_ecosystem(osv) == want
