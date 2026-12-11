"""The agent on macOS (tasks/spec-macos.md, T1): what `sw_vers` and an app's Info.plist say, read as hostile input.

Fixtures (`fixtures/macos/runner-*`) are real output recorded on GitHub's hosted runners by `.github/workflows/macos-proof.yml`
(T0): an Apple Silicon Mac on macOS 26.7.3 and an Intel Mac on 15.8.3, with each one's Safari, Chrome, Firefox and Edge
Info.plist byte for byte (Safari's is a binary plist)."""

import importlib.util
import json
import os
import plistlib
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location("nimstead_agent", Path(__file__).parents[2] / "agent" / "nimstead_agent.py")
agent = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agent)

FIX = Path(__file__).parent / "fixtures" / "macos"
RUNNERS = {"arm64": ("26.7.3", "25G342"), "x86_64": ("15.8.3", "24H241")}


def sw_vers(arch):
    return (FIX / f"runner-{arch}" / "sw_vers.txt").read_text(encoding="utf-8")


def runs(outputs):
    """A fake `sh` answering each argv with recorded (rc, output); anything else is a test failure."""
    calls = []

    def run(cmd, cwd=None, timeout=1800):
        calls.append(cmd)
        return outputs[tuple(cmd)]
    run.calls = calls
    return run


@pytest.mark.parametrize("arch", RUNNERS)
def test_sw_vers_from_real_macs(arch):
    version, build = RUNNERS[arch]
    assert agent.parse_sw_vers(sw_vers(arch)) == {"name": "macOS", "version": version, "build": build, "extra": None}


def test_sw_vers_with_a_security_response_applied():
    text = "ProductName:\t\tmacOS\nProductVersion:\t\t26.3.1\nProductVersionExtra:\t(a)\nBuildVersion:\t\t25D771280a\n"
    assert agent.parse_sw_vers(text) == {"name": "macOS", "version": "26.3.1", "build": "25D771280a", "extra": "(a)"}


def test_sw_vers_beta_build_is_kept_as_reported():
    text = "ProductName:\tmacOS\nProductVersion:\t27.3\nBuildVersion:\t26D5264n\n"
    assert agent.parse_sw_vers(text)["build"] == "26D5264n"


@pytest.mark.parametrize("text", ["", "garbage\n", "ProductName:\tmacOS\nBuildVersion:\t25G342\n",
                                  "ProductVersion:\t26.7.3; rm -rf /\nBuildVersion:\t25G342\n", "ProductVersion:\t\x1b[31m26\n"])
def test_sw_vers_without_a_clean_version_is_unread(text):
    assert agent.parse_sw_vers(text) is None


def test_sw_vers_drops_a_malformed_build_and_extra_but_keeps_the_version():
    text = "ProductVersion:\t15.8.3\nBuildVersion:\t24H241\x00evil\nProductVersionExtra:\t(a) and more\n"
    assert agent.parse_sw_vers(text) == {"name": "macOS", "version": "15.8.3", "build": None, "extra": None}


@pytest.mark.parametrize("arch", RUNNERS)
@pytest.mark.parametrize("app, ident", [("Safari", "com.apple.Safari"), ("Google Chrome", "com.google.Chrome"),
                                        ("Firefox", "org.mozilla.firefox"), ("Microsoft Edge", "com.microsoft.edgemac")])
def test_real_info_plists_binary_and_xml(arch, app, ident):
    pl = agent.read_plist(str(FIX / f"runner-{arch}" / "plists" / f"{app}.Info.plist"))
    assert pl["CFBundleIdentifier"] == ident
    assert agent.bundle_version(pl)


def test_plist_over_the_cap_is_refused(tmp_path):
    p = tmp_path / "Info.plist"
    p.write_bytes(plistlib.dumps({"CFBundleShortVersionString": "1.0", "pad": "x" * 2000}))
    assert agent.read_plist(str(p), cap=1000) is None


def test_plist_through_a_link_is_refused(tmp_path):
    real = tmp_path / "real.plist"
    real.write_bytes(plistlib.dumps({"CFBundleShortVersionString": "1.0"}))
    try:
        (tmp_path / "Info.plist").symlink_to(real)
    except OSError:
        pytest.skip("this Windows account can't make links")
    assert agent.read_plist(str(tmp_path / "Info.plist")) is None


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="FIFOs are POSIX")
def test_plist_that_is_a_fifo_never_blocks(tmp_path):
    os.mkfifo(tmp_path / "Info.plist")
    assert agent.read_plist(str(tmp_path / "Info.plist")) is None


@pytest.mark.parametrize("body", [b"not a plist", plistlib.dumps(["a", "list"]), b"<?xml version='1.0'?><!DOCTYPE x [<!ENTITY a 'b'>]><x/>"])
def test_plist_that_is_not_a_dict_is_unread(tmp_path, body):
    (tmp_path / "Info.plist").write_bytes(body)
    assert agent.read_plist(str(tmp_path / "Info.plist")) is None


@pytest.mark.parametrize("value, want", [("26.3", "26.3"), ("158.0.8127.108", "158.0.8127.108"), ("6.2.0 (51111)", "6.2.0 (51111)"),
                                         ("1.0\x1b[2J", None), ("", None), (17, None), ("9" * 80, None)])
def test_bundle_version_takes_only_a_clean_short_version(value, want):
    assert agent.bundle_version({"CFBundleShortVersionString": value}) == want


def collected(arch, tmp_path, sw=None, safari=True):
    version, build = RUNNERS[arch]
    plist = FIX / f"runner-{arch}" / "plists" / "Safari.Info.plist"
    paths = (str(tmp_path / "missing" / "Info.plist"), str(plist) if safari else str(tmp_path / "nope"))
    run = runs({("sw_vers",): (0, sw_vers(arch)) if sw is None else sw})
    return agent.collect_macos(run=run, safari=paths, kernel="25.6.0", machine=arch)


@pytest.mark.parametrize("arch", RUNNERS)
def test_collect_macos_on_real_output(arch, tmp_path):
    version, build = RUNNERS[arch]
    inv = collected(arch, tmp_path)
    safari = agent.bundle_version(agent.read_plist(str(FIX / f"runner-{arch}" / "plists" / "Safari.Info.plist")))
    assert inv["os_name"] == f"macOS {version} ({build})"
    assert inv["ecosystem"] == "macOS"
    assert inv["agent_version"] == agent.AGENT_VERSION
    assert inv["facts"] == {"os_id": "macos", "os_version_id": version, "os_build": build, "os_version_extra": None, "arch": arch,
                            "kernel_release": "25.6.0"}
    assert inv["packages"] == [{"ecosystem": "Apple", "name": f"macOS {version.split('.')[0]}", "version": version},
                               {"ecosystem": "Apple", "name": "Safari", "version": safari}]
    assert inv["collection"] == {"v": 1, "sources": {"sw_vers": {"state": "ok", "count": 1}, "safari": {"state": "ok", "count": 1}}}
    json.dumps(inv)


def test_collect_macos_without_sw_vers_has_no_os_row_and_says_why(tmp_path):
    inv = collected("arm64", tmp_path, sw=(127, "No such file or directory"))
    assert [p["name"] for p in inv["packages"]] == ["Safari"]
    assert inv["collection"]["sources"]["sw_vers"] == {"state": "failed", "count": 0, "error": "sw_vers: exit 127"}
    assert inv["facts"]["os_version_id"] == "" and inv["facts"]["os_build"] is None
    assert "os_unmatched" in inv["facts"]


def test_collect_macos_without_safari_says_so(tmp_path):
    inv = collected("x86_64", tmp_path, safari=False)
    assert [p["name"] for p in inv["packages"]] == ["macOS 15"]
    assert inv["collection"]["sources"]["safari"] == {"state": "failed", "count": 0, "error": "Safari's Info.plist not readable"}


def test_collect_dispatches_to_macos_on_darwin(monkeypatch):
    monkeypatch.setattr(agent, "MACOS", True)
    monkeypatch.setattr(agent, "collect_macos", lambda: "mac")
    monkeypatch.setattr(agent, "collect_linux", lambda: "linux")
    assert agent.collect() == "mac"


@pytest.mark.parametrize("step", ["with_runtime", "with_access"])
def test_linux_only_passes_are_off_on_macos(monkeypatch, step):
    monkeypatch.setattr(agent, "MACOS", True)
    monkeypatch.setattr(agent, "safe_runtime", lambda *a: pytest.fail("read /proc on a Mac"))
    monkeypatch.setattr(agent, "safe_access", lambda *a: pytest.fail("read /proc on a Mac"))
    inv = {"facts": {}, "packages": [], "collection": {"v": 1, "sources": {}}}
    out = getattr(agent, step)(inv, {})
    line = "runtime" if step == "with_runtime" else "access"
    assert out["collection"]["sources"] == {line: {"state": "off", "count": 0, "error": "not read on macOS"}}
    assert set(out) == {"facts", "packages", "collection"}


def test_smoke_test_accepts_a_mac_without_sw_vers(tmp_path):
    inv = collected("arm64", tmp_path, sw=(1, ""))
    assert inv["facts"].get("os_unmatched")  # _smoke_test's "packages or os_unmatched" holds even then
