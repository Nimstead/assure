"""Whether a Linux host or a Mac installs updates by itself (DECISIONS 203): what the agent reads, and what the server says of it.

The Linux answers are real output from throwaway Debian 13, Ubuntu 24.04, AlmaLinux 9 and 10 and openSUSE Leap 16.1 systems
(2026-12-22), before and after each vendor's tool was installed and switched on. SLES 15's YaST job is from its source
(yast-online-update-configuration, SLE-15-SP7). The Mac keys are Apple's schema and NIST's macOS security project's checks."""

import copy
import importlib.util
import plistlib
from pathlib import Path

import pytest
from sqlalchemy import select
from test_api import user
from test_runtime import doc, host, pkgs

from nimstead import autoupdate
from nimstead.db import Finding, make_sessionmaker

spec = importlib.util.spec_from_file_location("nimstead_agent", Path(__file__).parents[2] / "agent" / "nimstead_agent.py")
agent = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agent)

DEBIAN = '''APT::Periodic "";
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
Unattended-Upgrade "";
Unattended-Upgrade::Origins-Pattern "";
Unattended-Upgrade::Origins-Pattern:: "origin=Debian,codename=${distro_codename},label=Debian";
Unattended-Upgrade::Origins-Pattern:: "origin=Debian,codename=${distro_codename},label=Debian-Security";
'''
UBUNTU = '''APT::Periodic "";
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
Unattended-Upgrade::Allowed-Origins "";
Unattended-Upgrade::Allowed-Origins:: "${distro_id}:${distro_codename}";
Unattended-Upgrade::Allowed-Origins:: "${distro_id}:${distro_codename}-security";
Unattended-Upgrade::DevRelease "auto";
'''
AUTOMATIC_CONF = "[commands]\n#  comment\nupgrade_type = default\nrandom_sleep = 0\ndownload_updates = yes\napply_updates = no\n[emitters]\nemit_via = stdio\n[base]\ndebuglevel = 1\n"


def linux(tmp_path, distro, units=None, dump="", have=(), files=None):
    """The agent's read on a host of this distro: units is unit -> state ("missing-el9" as EL9's systemd words it)."""
    for name, text in (files or {}).items():
        p = tmp_path / name.lstrip("/")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)

    def query(cmd, timeout=600):
        if cmd == ["apt-config", "dump"]:
            return (0, dump, "") if dump is not None else (100, "", "E: broken")
        state = (units or {}).get(cmd[2], "not-found")
        if state == "missing-el9":
            return 1, "", f"Failed to get unit file state for {cmd[2]}: No such file or directory\n"
        if state is None:  # no systemctl on this host
            return None, "", "[Errno 2] No such file or directory: 'systemctl'"
        return (0 if state == "enabled" else 4 if state == "not-found" else 1), state + "\n", ""
    return agent.linux_updates(distro, query, lambda n: f"/usr/bin/{n}" if n in have else None, root=str(tmp_path))


def said(fact, **facts):
    return autoupdate.judge({"os_updates": fact, **facts})


UU = {"apt-daily-upgrade.timer": "enabled"}


@pytest.mark.parametrize(("distro", "dump"), [("debian", DEBIAN), ("ubuntu", UBUNTU)])
def test_unattended_upgrades_as_debian_and_ubuntu_set_it_up_is_on(tmp_path, distro, dump):
    assert said(linux(tmp_path, distro, UU, dump, ["unattended-upgrade"])) == ("on", "unattended-upgrades")


@pytest.mark.parametrize(("units", "dump", "have", "state", "words"), [
    (UU, "", [], "off", "unattended-upgrades isn't installed"),  # Debian 13 as installed: the timer runs and has nothing to run
    (UU, DEBIAN.replace('Unattended-Upgrade "1"', 'Unattended-Upgrade "0"'), ["unattended-upgrade"], "off", "turned off in apt's settings"),
    (UU, "", ["unattended-upgrade"], "off", "turned off in apt's settings"),  # nothing set: apt's own default is 0
    (UU, DEBIAN + 'APT::Periodic::Enable "0";\n', ["unattended-upgrade"], "off", "turned off in apt's settings"),
    ({"apt-daily-upgrade.timer": "masked"}, DEBIAN, ["unattended-upgrade"], "off", "timer is off"),
    ({"apt-daily-upgrade.timer": "disabled"}, DEBIAN, ["unattended-upgrade"], "off", "timer is off"),
    (UU, DEBIAN.split("Unattended-Upgrade::Origins-Pattern::")[0], ["unattended-upgrade"], "off", "no package source"),
    (UU, DEBIAN.replace(",label=Debian-Security", ",label=Other"), ["unattended-upgrade"], "unknown", "security"),
    (UU, DEBIAN.replace('Lists "1"', 'Lists "0"'), ["unattended-upgrade"], "unknown", "package lists"),
    (UU, DEBIAN.replace('Unattended-Upgrade "1"', 'Unattended-Upgrade "maybe"'), ["unattended-upgrade"], "unknown", "couldn't be read"),
    (UU, None, ["unattended-upgrade"], "unknown", "couldn't be read"),  # apt-config failed
    ({"apt-daily-upgrade.timer": None}, DEBIAN, ["unattended-upgrade"], "unknown", "couldn't be read"),  # no systemctl: never "not found"
])
def test_apt_says_off_only_for_what_it_read(tmp_path, units, dump, have, state, words):
    got = said(linux(tmp_path, "debian", units, dump, have))
    assert got[0] == state and words in got[1]


@pytest.mark.parametrize("value", ["1", "7", "always", "12h", "1d"])
def test_apt_intervals_that_mean_on(tmp_path, value):
    assert said(linux(tmp_path, "ubuntu", UU, UBUNTU.replace('Unattended-Upgrade "1"', f'Unattended-Upgrade "{value}"'), ["unattended-upgrade"]))[0] == "on"


CONF = {"/etc/dnf/automatic.conf": AUTOMATIC_CONF}
APPLIES = {"/etc/dnf/automatic.conf": AUTOMATIC_CONF.replace("apply_updates = no", "apply_updates = yes")}
OFF = dict.fromkeys(agent.UPDATE_TIMERS["dnf"], "disabled")


@pytest.mark.parametrize(("units", "files", "state", "words"), [
    ({}, {}, "off", "dnf-automatic isn't installed"),  # AlmaLinux 10 as installed
    (dict.fromkeys(OFF, "missing-el9"), {}, "off", "dnf-automatic isn't installed"),  # AlmaLinux 9's wording
    (OFF, CONF, "off", "timers are off"),  # installed and never switched on
    ({**OFF, "dnf-automatic-install.timer": "enabled"}, CONF, "on", "dnf-automatic"),  # installs whatever the file says
    ({**OFF, "dnf-automatic.timer": "enabled"}, APPLIES, "on", "dnf-automatic"),
    ({**OFF, "dnf-automatic.timer": "enabled"}, CONF, "off", "doesn't install"),  # the shipped file: it only downloads
    ({**OFF, "dnf-automatic-download.timer": "enabled"}, APPLIES, "off", "doesn't install"),  # this timer overrides the file
    ({**OFF, "dnf-automatic.timer": "enabled"}, {}, "unknown", "couldn't be read"),
    ({**OFF, "dnf-automatic.timer": "enabled"}, {"/etc/dnf/automatic.conf": "not an ini file"}, "unknown", "couldn't be read"),
    ({**OFF, "dnf-automatic-install.timer": None}, CONF, "unknown", "couldn't be read"),
])
@pytest.mark.parametrize("distro", ["almalinux", "rocky"])
def test_dnf_automatic(tmp_path, distro, units, files, state, words):
    got = said(linux(tmp_path, distro, units, files=files))
    assert got[0] == state and words in got[1]


YAST = {"/etc/cron.weekly/opensuse.org-online_update": "#!/bin/bash\n", "/etc/sysconfig/automatic_online_update": '# AOU_ENABLE_CRONJOB="false"\nAOU_ENABLE_CRONJOB="true"\n'}


@pytest.mark.parametrize(("distro", "units", "files", "state", "words"), [
    ("opensuse-leap", {}, {}, "off", "no automatic update tool"),
    ("opensuse-leap", {"os-update.timer": "disabled"}, {}, "off", "timer is off"),
    ("opensuse-leap", {"os-update.timer": "enabled"}, {}, "on", "os-update"),
    ("opensuse-tumbleweed", {"transactional-update.timer": "enabled"}, {}, "on", "transactional-update"),
    ("sles", {}, YAST, "on", "YaST"),
    ("sles", {}, {**YAST, "/etc/sysconfig/automatic_online_update": 'AOU_ENABLE_CRONJOB="false"\n'}, "off", "YaST"),
    ("sles", {}, {k: v for k, v in YAST.items() if "sysconfig" in k}, "off", "no automatic update tool"),  # the switch does nothing without its job
    ("sles", {"os-update.timer": None}, {}, "unknown", "couldn't be read"),
])
def test_suse(tmp_path, distro, units, files, state, words):
    got = said(linux(tmp_path, distro, units, files=files))
    assert got[0] == state and words in got[1]


def test_a_distro_with_no_tool_of_its_own_says_nothing(tmp_path):
    assert linux(tmp_path, "alpine") is None and linux(tmp_path, "linuxmint") is None


def test_the_linux_collector_carries_it_and_a_failure_never_costs_the_report(tmp_path, monkeypatch):
    f = tmp_path / "os-release"
    f.write_text("ID=debian\nVERSION_ID=13\n")
    go = lambda: agent.collect_linux(lambda cmd, timeout=600: (0, "", ""), files=(str(f),), apk_db=str(tmp_path / "x"), kernel="6",  # noqa: E731
                                     which=lambda n: None, reboot=lambda q, w: None)["facts"]
    assert go()["os_updates"]["tool"] == "apt"
    monkeypatch.setattr(agent, "linux_updates", lambda *a: 1 / 0)
    assert "os_updates" not in go()


# ---- macOS

ALL_ON = {"AutomaticDownload": True, "AutomaticallyInstallMacOSUpdates": True, "CriticalUpdateInstall": True}


def mac(tmp_path, local=None, managed=None, ddm=None):
    paths = {}
    for name, d in (("local", local), ("managed", managed), ("ddm", ddm)):
        paths[name] = str(tmp_path / f"{name}.plist")
        if isinstance(d, bytes):
            Path(paths[name]).write_bytes(d)
        elif d is not None:
            Path(paths[name]).write_bytes(plistlib.dumps(
                {"SUCorePersistedStatePolicyFields": {"SUCoreDDMDeclarationGlobalSettings": d}} if name == "ddm" else d, fmt=plistlib.FMT_BINARY))
    return agent.mac_updates(paths)


DDM_ON = {"automaticallyDownload": 1, "automaticallyInstallOSUpdates": 1, "automaticallyInstallSystemAndSecurityUpdates": 1}


@pytest.mark.parametrize(("version", "files", "state", "words"), [
    ("26.2", {"local": ALL_ON}, "on", "macOS"),
    ("26.2", {"local": {**ALL_ON, "AutomaticallyInstallMacOSUpdates": False}}, "off", "Install macOS updates"),
    ("26.2", {"local": {**ALL_ON, "AutomaticDownload": 0}}, "off", "Download new updates"),  # `defaults write` can store a number
    ("26.2", {"local": {**ALL_ON, "CriticalUpdateInstall": False}}, "off", "Install Security Responses"),
    ("26.2", {"local": {}}, "unknown", "not set"),  # Apple doesn't say what an absent key means
    ("26.2", {}, "unknown", "not set"),
    ("26.2", {"local": {"AutomaticDownload": False}}, "off", "Download new updates"),  # one switch off is enough
    ("26.2", {"local": {**ALL_ON, "CriticalUpdateInstall": "yes"}}, "unknown", "Install Security Responses"),
    # a profile wins over the Mac's own setting, both ways, until macOS 27 removed it
    ("26.2", {"local": {**ALL_ON, "AutomaticDownload": False}, "managed": {"AutomaticDownload": True}}, "on", "macOS"),
    ("26.2", {"local": ALL_ON, "managed": {"AutomaticallyInstallMacOSUpdates": False}}, "off", "Install macOS updates"),
    ("27.0", {"local": ALL_ON, "managed": {"AutomaticallyInstallMacOSUpdates": False}}, "on", "macOS"),
    ("27.0", {"local": {**ALL_ON, "AutomaticDownload": False}, "managed": {"AutomaticDownload": True}}, "off", "Download new updates"),
    # declarative management: 1 is "always on" (NIST's checks); no source says what its other numbers mean
    ("27.0", {"local": dict.fromkeys(ALL_ON, False), "ddm": DDM_ON}, "on", "macOS"),
    ("27.0", {"local": ALL_ON, "ddm": {**DDM_ON, "automaticallyInstallOSUpdates": 2}}, "unknown", "Install macOS updates"),
    ("27.0", {"local": {**ALL_ON, "AutomaticallyInstallMacOSUpdates": False}, "ddm": {**DDM_ON, "automaticallyInstallOSUpdates": 0}}, "off", "Install macOS updates"),
    # a file that is there and can't be read may say otherwise
    ("26.2", {"local": ALL_ON, "managed": b"not a plist"}, "unknown", "couldn't be read"),
    ("27.0", {"local": ALL_ON, "managed": b"not a plist"}, "on", "macOS"),
    ("27.0", {"local": ALL_ON, "ddm": b"not a plist"}, "unknown", "couldn't be read"),
    # the old master switch, which macOS 26 no longer shows
    ("15.7", {"local": {**ALL_ON, "AutomaticCheckEnabled": False}}, "off", "Check for updates"),
    ("26.2", {"local": {**ALL_ON, "AutomaticCheckEnabled": False}}, "on", "macOS"),
])
def test_mac(tmp_path, version, files, state, words):
    got = said(mac(tmp_path, **files), os_version_id=version)
    assert got[0] == state and words in got[1], got


def test_a_mac_sends_only_the_listed_switches(tmp_path):
    fact = mac(tmp_path, local={**ALL_ON, "LastRecommendedUpdatesAvailable": 3, "CatalogURL": "https://updates.internal.example"}, ddm={**DDM_ON, "token": "x"})
    assert fact == {"tool": "macos", "local": ALL_ON, "managed": {}, "ddm": DDM_ON}


def test_a_folder_that_refuses_the_agent_is_unread_not_absent(tmp_path, monkeypatch):
    paths = {n: str(tmp_path / n) for n in ("local", "managed", "ddm")}

    def refuse(p, **kw):
        raise PermissionError(p)
    monkeypatch.setattr(agent.os, "lstat", refuse)
    assert agent.mac_updates(paths) == {"tool": "macos", "local": None, "managed": None, "ddm": None}


# ---- the server

@pytest.mark.parametrize("fact", [None, 1, "on", [], {}, {"tool": "x"}, {"tool": ["apt"]}, {"tool": "apt", "settings": 4, "timers": []}, {"tool": "dnf", "timers": "x"},
                                  {"tool": "dnf", "timers": {"dnf-automatic-install.timer": ["enabled"]}}, {"tool": "zypper", "timers": None, "yast": {}},
                                  {"tool": "macos", "local": [1], "managed": 3, "ddm": "x"}])
def test_what_a_host_makes_up_is_never_an_answer_or_a_crash(fact):
    state = said(fact, os_version_id=["26"])
    assert state is None or state[0] == "unknown"
    assert autoupdate.evaluate({"os_updates": fact, "os_version_id": 7}) == []


def test_only_off_is_a_finding(tmp_path):
    assert autoupdate.evaluate({"os_updates": linux(tmp_path, "debian", UU, DEBIAN, ["unattended-upgrade"])}) == []
    [f] = autoupdate.evaluate({"os_updates": linux(tmp_path, "debian", UU)})
    assert (f["vuln_id"], f["package"], f["risk"].priority) == ("CFG:automatic-updates-off", "automatic-updates-off", "low")
    assert "unattended-upgrades isn't installed" in f["summary"] and "or make sure another tool deploys updates" in f["summary"]
    [m] = autoupdate.evaluate({"os_updates": mac(tmp_path, local=dict.fromkeys(ALL_ON, False)), "os_version_id": "26.2"})
    assert m["risk"].priority == "planned" and "Software Update" in m["summary"] and m["summary"].endswith("deploys updates.")  # someone switched it off, as a Windows policy does


def test_it_opens_stays_open_while_unread_and_closes_when_on(env, tmp_path):
    c = user(env)
    aid, h = host(c)

    def report(fact):
        packages = pkgs()
        facts = {"os_id": "debian", **({"os_updates": fact} if fact else {})}
        r = c.post("/api/agent/inventory", headers=h, json={"os_name": "Debian 12", "ecosystem": "Debian:12", "packages": packages, "agent_version": agent.AGENT_VERSION,
                                                            "collection": copy.deepcopy(doc(len(packages))), "facts": facts})
        assert r.status_code == 200, r.text
        with make_sessionmaker(env)() as s:
            return s.scalar(select(Finding.status).where(Finding.asset_id == aid, Finding.ecosystem == autoupdate.ECOSYSTEM)), \
                next(a for a in c.get("/api/assets").json() if a["id"] == aid)["auto_updates"]
    off, on = linux(tmp_path, "debian", UU), linux(tmp_path, "debian", UU, DEBIAN, ["unattended-upgrade"])
    assert report(None) == (None, None)  # an agent that doesn't say: no finding, and nothing claimed
    assert report(off) == ("open", {"state": "off", "how": "unattended-upgrades isn't installed"})
    assert report(linux(tmp_path, "debian", UU, None, ["unattended-upgrade"]))[0] == "open"  # apt-config failed: proves nothing
    assert report(None)[0] == "open"
    # the account read, which Linux's other settings wait for, was never sent: this one doesn't need it
    assert report(on) == ("resolved", {"state": "on", "how": "unattended-upgrades"})


def test_it_closes_when_it_was_read_and_is_no_longer_off_even_if_not_clearly_on(env, tmp_path):
    """A private mirror: unattended-upgrades is there and runs, so "isn't installed" must not stay open for good."""
    c = user(env)
    aid, h = host(c)
    mirror = linux(tmp_path, "debian", UU, DEBIAN.replace(",label=Debian-Security", ",label=Other"), ["unattended-upgrade"])
    for fact, status in ((linux(tmp_path, "debian", UU), "open"), (mirror, "resolved")):
        packages = pkgs()
        r = c.post("/api/agent/inventory", headers=h, json={"os_name": "Debian 12", "ecosystem": "Debian:12", "packages": packages, "agent_version": agent.AGENT_VERSION,
                                                            "collection": copy.deepcopy(doc(len(packages))), "facts": {"os_id": "debian", "os_updates": fact}})
        assert r.status_code == 200, r.text
        with make_sessionmaker(env)() as s:
            assert s.scalar(select(Finding.status).where(Finding.asset_id == aid, Finding.ecosystem == autoupdate.ECOSYSTEM)) == status
