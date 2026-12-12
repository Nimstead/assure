"""Curated Mac apps (tasks/todo-macos.md T8a): exact bundle identifiers onto the curated Windows map's keys, and NVD's
advisories written again as MacApp rows for what a Mac can run, so Windows matching can't move."""

import copy
import json
from pathlib import Path

import pytest
from sqlalchemy import select

from nimstead import macapps, winapps
from nimstead.db import Advisory, make_sessionmaker


@pytest.fixture
def s():
    return make_sessionmaker("sqlite://")()


FIX = json.loads((Path(__file__).parent / "fixtures" / "nvd" / "winapps.json").read_text())["vulnerabilities"]


def nvd(cid, criteria, os_=None, start=None, end="2.0"):
    """One NVD CVE: an app's cpeMatch, AND-ed with an operating system's when os_ is given."""
    app = {"criteria": criteria, "vulnerable": True, **({"versionStartIncluding": start} if start else {}), "versionEndExcluding": end}
    if os_ is None:
        cfg = {"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [app]}]}
    else:
        cfg = {"operator": "AND", "nodes": [{"operator": "OR", "negate": False, "cpeMatch": [app]},
                                            {"operator": "OR", "negate": False, "cpeMatch": [{"criteria": os_, "vulnerable": False}]}]}
    return {"id": cid, "lastModified": "2026-12-01T00:00:00", "descriptions": [{"lang": "en", "value": "x"}], "configurations": [cfg]}


CHROME = "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*"
WIN = "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"
MAC = "cpe:2.3:o:apple:macos:-:*:*:*:*:*:*:*"


def keys(cve, platform):
    return {(k, r["affected"][0]["package"]["ecosystem"]) for k, r in winapps.advisories(cve, platform=platform)}


def test_windows_advisories_are_byte_identical_to_before_macos():
    # review: comparing the default call with platform="windows" ran the new code twice. These rows were written by winapps.py
    # as it was before the macOS phase (9be2ad6), for the NVD fixture and an unpinned, a Windows-pinned and a Mac-pinned CVE.
    golden = json.loads((Path(__file__).parent / "fixtures" / "nvd" / "winapps_rows_before_macos.json").read_text(encoding="utf-8"))
    for cid, g in golden.items():
        assert json.loads(json.dumps([[k, r] for k, r in winapps.advisories(g["cve"])])) == g["rows"], cid


def test_an_unpinned_cve_gives_both_platforms_their_own_rows():
    c = nvd("CVE-2099-0001", CHROME)
    assert keys(c, "windows") == {("google:chrome", "WinApp")}
    assert keys(c, "mac") == {("google:chrome", "MacApp")}
    [(_, rec)] = winapps.advisories(c, platform="mac")
    assert rec["affected"][0]["ranges"] == [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0"}]}]


def test_a_windows_only_cve_gives_no_mac_row_and_a_mac_only_cve_no_windows_row():
    assert keys(nvd("CVE-2099-0002", CHROME, WIN), "mac") == set()
    assert keys(nvd("CVE-2099-0002", CHROME, WIN), "windows") == {("google:chrome", "WinApp")}
    assert keys(nvd("CVE-2099-0003", CHROME, MAC), "windows") == set()
    assert keys(nvd("CVE-2099-0003", CHROME, MAC), "mac") == {("google:chrome", "MacApp")}
    ios = nvd("CVE-2099-0004", CHROME, "cpe:2.3:o:apple:iphone_os:-:*:*:*:*:*:*:*")
    assert keys(ios, "mac") == set() and keys(ios, "windows") == set()


@pytest.mark.parametrize("target,mac,win", [("macos", True, False), ("mac_os_x", True, False), ("mac_os", True, False),
                                            ("windows", False, True), ("android", False, False), ("-", True, True)])
def test_target_software(target, mac, win):
    c = nvd("CVE-2099-0005", f"cpe:2.3:a:google:chrome:*:*:*:*:*:{target}:*:*")
    assert bool(keys(c, "mac")) is mac and bool(keys(c, "windows")) is win


def test_a_product_not_on_the_mac_list_gives_no_mac_row():
    c = nvd("CVE-2099-0006", "cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*:*")
    assert "7-zip:7-zip" not in macapps.KEYS
    assert keys(c, "windows") == {("7-zip:7-zip", "WinApp")} and keys(c, "mac") == set()


def test_every_mac_key_is_a_curated_windows_key():
    assert macapps.KEYS <= {p.key for p in winapps.PRODUCTS}
    assert all(k in macapps.KEYS for k, _ in macapps.APPS.values())


@pytest.mark.parametrize("bundle,version,want", [
    ("com.google.Chrome", "158.0.8127.108", ("google:chrome", "158.0.8127.108")),
    ("org.mozilla.firefox", "161.0.1", ("mozilla:firefox", "161.0.1")),
    ("org.mozilla.firefox", "140.6.0esr", ("mozilla:firefox_esr", "140.6.0")),  # the agent says esr when the bundle's channel is
    ("org.mozilla.thunderbird", "140.6.0esr", ("mozilla:thunderbird", "140.6.0")),
    ("us.zoom.xos", "6.2.5 (41239)", ("zoom:workplace_desktop", "6.2.5 (41239)")),
    ("org.libreoffice.script", "24.8.3.2", ("libreoffice:libreoffice", "24.8.3")),
    ("com.google.Chrome", "158.0 beta", ("google:chrome", None)),  # exactly this app, with a version it won't guess at
    ("com.google.Chrome", "", ("google:chrome", None)),
    ("com.google.chrome", "158.0", None),  # exact identifiers only
    ("com.apple.Safari", "27.2", None),  # judged from Apple's own feed
    ("com.adobe.Acrobat.Pro", "25.001.20531", ("adobe:acrobat_dc", "25.001.20531")),  # the continuous track
    ("com.adobe.Acrobat.Pro", "24.001.30356", ("adobe:acrobat_dc", None)),  # the classic track: its own line, refused as on Windows
])
def test_identify(bundle, version, want):
    assert macapps.identify(bundle, version) == want


def test_evidence_labels_say_how_each_rule_was_proven():
    assert macapps.evidence("google:chrome") == "real name"  # seen on a hosted Mac with its version; no upgrade seen yet
    assert macapps.evidence("videolan:vlc_media_player") == "pattern"


def test_sync_writes_mac_rows_beside_windows_rows_and_replaces_both(s):
    from nimstead.feeds import sync_winapps
    c = nvd("CVE-2099-0007", CHROME)
    sync_winapps(s, [c])
    rows = s.execute(select(Advisory.ecosystem, Advisory.package)).all()
    assert sorted(rows) == [("MacApp", "google:chrome"), ("WinApp", "google:chrome")]
    win_before = s.scalar(select(Advisory.record).where(Advisory.ecosystem == "WinApp"))
    pinned = copy.deepcopy(c)
    pinned["configurations"] = nvd("CVE-2099-0007", CHROME, WIN)["configurations"]
    sync_winapps(s, [pinned])  # NVD now says Windows only: the Mac row goes
    assert s.execute(select(Advisory.ecosystem)).scalars().all() == ["WinApp"]
    assert s.scalar(select(Advisory.record).where(Advisory.ecosystem == "WinApp")) == win_before
