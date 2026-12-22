#!/usr/bin/env python3
"""Nimstead agent: reports installed packages to the server. Single file, stdlib only, Python 3.9+.

  nimstead_agent.py enroll --server https://host  # set NIMSTEAD_TOKEN first
  nimstead_agent.py report
  nimstead_agent.py collect          # print inventory JSON, no server upload
  nimstead_agent.py remediate        # run approved jobs (host must opt in at enroll)
  nimstead_agent.py doctor           # report setup diagnostics without repairs or agent-key upload
"""

import argparse
import base64
import binascii
import calendar
import collections
import configparser
import contextlib
import email.utils
import errno
import glob
import hashlib
import http.client
import io
import ipaddress
import itertools
import json
import ntpath
import os
import platform
import plistlib
import posixpath
import re
import shlex
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import warnings
import zipfile

AGENT_VERSION = "0.17.0"  # the server reads this line to flag outdated agents; bump on every agent change
# Ed25519 public keys (hex) allowed to sign releases (DECISIONS 31): primary (GitHub Actions) and offline backup.
# The server only relays signed releases, so it can withhold an update but never forge one. Empty = never self-update.
RELEASE_KEYS = ["a91fa6539c6c2593009fc71b1c1fba341b5685ba7bc97c127c068b1d732b21d2", "2438f2ccebab5bf26edf9e21a8aa8f09abd1861f52fbe0d6641b28b90f8b0e5a"]  # noqa: E501
# SLH-DSA-SHA2-192s public keys (hex), primary and offline backup: once any is pinned, a release also needs a matching
# SLH-DSA signature, so it stays unforgeable after Ed25519 falls to a quantum computer (DECISIONS 174).
RELEASE_KEYS_SLH = ["1b0b118c0a4c311b02ae8e9f3e84e088b33be27d205fda89da423ce6e4fa10fe8324c3c02c671f702520864355aad3e3", "0182e47e7d558a8615332111d75f0c7046d291aedf47ee7b1e5fc19ed3551fbce08a5f2265f1b15abd92674b8fd20552"]  # noqa: E501
MAX_AGENT_BYTES = 5 * 1024 * 1024


class AgentError(Exception):
    """An expected agent configuration, collection, network, or policy failure."""
    pass


def config_path():
    """Return the configuration path string for the current process platform and identity.

    Windows uses ProgramData/Nimstead/agent.json. Other platforms use /etc/nimstead/agent.json
    for effective UID zero, otherwise ~/.config/nimstead/agent.json. No existence, ownership
    or path validation occurs. Environment/identity/path errors can propagate. No writes occur.
    """
    if os.name == "nt":
        return os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "Nimstead", "agent.json")
    if os.geteuid() == 0:
        return "/etc/nimstead/agent.json"
    return os.path.expanduser("~/.config/nimstead/agent.json")


# ---- collection -------------------------------------------------------------

def parse_os_release(text):
    """Parse string text into an os-release key/value dictionary without evaluating shell syntax.

    Split each line at its first equals sign. Ignore lines starting exactly with #.
    Strip key/value whitespace and edge quote characters. Later duplicate keys replace earlier
    ones. Escapes, interpolation and semantic validity are not checked. Invalid types can raise.
    No I/O or input mutation occurs.
    """
    out = {}
    for line in text.splitlines():
        k, sep, v = line.partition("=")
        if sep and not line.startswith("#"):
            out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def ecosystem_from_os_release(text):
    """Map declared os-release text to an advisory ecosystem string, or empty string.

    Require VERSION_ID even for Tumbleweed. Recognize exact case-sensitive IDs for Debian,
    Ubuntu, Alpine, Rocky, AlmaLinux, Leap, Tumbleweed and dotted-version SLES. Do not infer
    ID_LIKE derivatives, validate version syntax or check feed availability. Parser errors
    propagate. No I/O occurs.
    """
    r = parse_os_release(text)
    ver = r.get("VERSION_ID", "")
    distro = r.get("ID", "")
    if not ver:
        return ""
    # ponytail: derivatives (Mint, Pop!_OS, ...) are not mapped, exact IDs only; add ID_LIKE mapping when needed
    if distro == "debian":
        return "Debian:" + ver.split(".")[0]
    if distro == "ubuntu":
        return "Ubuntu:" + ver
    if distro == "alpine":
        return "Alpine:v" + ".".join(ver.split(".")[:2])
    if distro == "rocky":
        return "Rocky Linux:" + ver.split(".")[0]
    if distro == "almalinux":
        return "AlmaLinux:" + ver.split(".")[0]
    if distro == "opensuse-leap":
        return "openSUSE:Leap " + ver
    if distro == "opensuse-tumbleweed":
        return "openSUSE:Tumbleweed"
    if distro == "sles" and "." in ver:
        major, minor = ver.split(".", 1)
        return f"SUSE:Linux Enterprise Server {major} SP{minor}"
    return ""


def parse_dpkg(text):
    """Return package dictionaries from tab-separated dpkg-query string text.

    Keep rows with at least five fields whose status second character is i, W or t.
    Use binary name/version, source-name fallback, and source_version only when nonempty and
    unequal to binary version. Extra fields are ignored. Short/status-excluded rows are skipped.
    Do not deduplicate or validate field contents. Invalid types can raise. No I/O occurs.
    """
    pkgs = []
    for line in text.splitlines():
        f = line.split("\t")
        # the second letter is the state: "hi" is installed and held (apt-mark hold); "iW"/"it" are installed with triggers still
        # to run, as after an interrupted apt (libc-bin, man-db): every file is on disk. "iU" (unpacked) and "iF" are not.
        if len(f) < 5 or f[4][1:2] not in ("i", "W", "t"):
            continue
        # advisories are keyed by source version, which a binary can differ from (bsdutils 1:2.41-5 from util-linux 2.41-5)
        pkgs.append({"name": f[0], "version": f[1], "source": f[2] or f[0], **({"source_version": f[3]} if f[3] and f[3] != f[1] else {})})
    return pkgs


def parse_rpm(text):
    """Return package dictionaries from tab-separated RPM query string text.

    Require at least three fields and exclude gpg-pubkey. Keep supplied version text verbatim.
    Derive source name from .src.rpm by removing the last two hyphen-separated components.
    Otherwise use the binary name. Extra fields are ignored. No source_version is produced.
    Do not deduplicate or validate names/versions. Invalid types can raise. No I/O occurs.
    """
    pkgs = []
    for line in text.splitlines():
        f = line.split("\t")
        if len(f) < 3 or f[0] == "gpg-pubkey":
            continue
        src = f[2]
        if src.endswith(".src.rpm"):
            src = src[: -len(".src.rpm")].rsplit("-", 2)[0]  # strip -version-release
        else:
            src = f[0]
        # Epoch always kept ("0:1.2-3"): OSV Rocky records use "E:V-R" and the comparator treats absent == 0.
        # No source_version: SOURCERPM has no epoch, and subpackages inherit the parent's E:V-R (DECISIONS 84)
        pkgs.append({"name": f[0], "version": f[1], "source": src})
    return pkgs


def parse_apk(text):
    """Return package dictionaries from blank-line-separated apk database string text.

    Read first P, V and o field occurrences per block. Keep blocks with parsed P/V keys.
    Use o as source or fall back to P. Two-character empty fields are not parsed.
    Whitespace values are retained. No semantic validation, deduplication or I/O occurs.
    Invalid types can raise errors.
    """
    pkgs = []
    for block in text.split("\n\n"):
        d = {}
        for line in block.splitlines():
            if len(line) > 2 and line[1] == ":":
                d.setdefault(line[0], line[2:])
        if "P" in d and "V" in d:
            pkgs.append({"name": d["P"], "version": d["V"], "source": d.get("o", d["P"])})
    return pkgs


def _query(cmd, timeout=600):
    """Run command argv cmd with timeout seconds, default 600, and return status/stdout/stderr.

    Use captured text with replacement decoding and LC_ALL=C. OSError/TimeoutExpired become
    (None, empty stdout, error text). Other errors propagate. No shell is requested. The
    caller chooses the command. This runner does not independently enforce read-only behavior.
    """
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout, env=dict(os.environ, LC_ALL="C"))
        return p.returncode, p.stdout, p.stderr
    except (OSError, subprocess.TimeoutExpired) as e:
        return None, "", str(e)


OS_RELEASE = ("/etc/os-release", "/usr/lib/os-release")  # os-release(5): the first that exists, and only it
APK_DB = "/lib/apk/db/installed"
DPKG_QUERY = ["dpkg-query", "-W", "-f", "${Package}\t${Version}\t${source:Package}\t${source:Version}\t${db:Status-Abbrev}\n"]
RPM_QUERY = ["rpm", "-qa", "--qf", "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{SOURCERPM}\n"]
NOTIFY_REBOOT = "/usr/share/update-notifier/notify-reboot-required"  # Debian/Ubuntu: what writes the flag below, when installed
REBOOT_FLAG = "/run/reboot-required"


def package_db(query=_query, apk_db=APK_DB, which=shutil.which):
    """Return (package list, collection-source dict) from a local package database.

    query accepts argv and optional timeout and returns (status,stdout,stderr). apk_db names
    the installed database. which probes executable names. Defaults read the local system.
    Prefer an existing apk_db, then dpkg-query, then rpm. No distro consistency check occurs.
    Retain parseable rows after command failure. Count malformed line/block shapes separately.
    Nonzero/None command status overrides that warning, using the final stderr line.
    Return numeric exit when available. Empty successful reads remain state=ok,count=0.
    File OSError becomes a source problem. Decode, callback, type and parser errors can
    propagate. This helper performs no upload or package changes.
    """
    if os.path.exists(apk_db):
        try:
            with open(apk_db, encoding="utf-8", errors="replace") as f:  # a package may ship a Latin-1 file name
                text = f.read()
        except OSError as e:
            return [], _source(0, f"{apk_db}: {e}")
        pkgs = parse_apk(text)
        bad = sum(1 for b in text.split("\n\n") if b.strip() and not ("\nP:" in "\n" + b and "\nV:" in "\n" + b))
        return pkgs, {**_source(len(pkgs), f"{bad} entries couldn't be read" if bad else None), "exit": 0}
    if which("dpkg-query"):
        cmd, parse, tabs = DPKG_QUERY, parse_dpkg, 4
    elif which("rpm"):
        cmd, parse, tabs = RPM_QUERY, parse_rpm, 2
    else:
        return [], _source(0, "no package database found (dpkg-query, rpm or the apk database)")
    rc, out, err = query(cmd)
    pkgs = parse(out)
    bad = sum(1 for ln in out.splitlines() if ln and ln.count("\t") != tabs)
    last = (err.strip().splitlines() or [""])[-1]
    problem = f"{bad} lines couldn't be read" if bad else None
    if rc != 0:
        problem = (f"{cmd[0]} couldn't run" if rc is None else f"{cmd[0]} exited {rc}") + (f": {last}" if last else "")
    return pkgs, {**_source(len(pkgs), problem), **({"exit": rc} if rc is not None else {})}


def reboot_pending(query=_query, which=shutil.which, exists=os.path.exists):
    """Return a reported restart Boolean or None using injected query/which/exists callbacks.

    If NOTIFY_REBOOT exists, use REBOOT_FLAG existence without command fallback. Otherwise
    needs-restarting -r uses timeout=120. Status zero means false, one true, others None.
    No available mechanism returns None. Callback errors propagate. No restart is performed.
    """
    if exists(NOTIFY_REBOOT):
        return exists(REBOOT_FLAG)
    if which("needs-restarting"):  # dnf-utils / yum-utils: exit 1 means a reboot is needed
        rc = query(["needs-restarting", "-r"], timeout=120)[0]
        return {0: False, 1: True}.get(rc)
    return None


# ---- automatic updates (DECISIONS 203) ---------------------------------------
# Whether this host installs updates by itself. The agent sends a closed list of values and the server judges them
# (autoupdate.py). A value that couldn't be read is None, never "off". Nothing here changes a setting.

UPDATE_TOOL = {"debian": "apt", "ubuntu": "apt", "rocky": "dnf", "almalinux": "dnf",
               "opensuse-leap": "zypper", "opensuse-tumbleweed": "zypper", "sles": "zypper"}
UPDATE_TIMERS = {"apt": ("apt-daily-upgrade.timer",),
                 "dnf": ("dnf-automatic.timer", "dnf-automatic-install.timer", "dnf-automatic-download.timer", "dnf-automatic-notifyonly.timer"),
                 "zypper": ("os-update.timer", "transactional-update.timer")}
_UNIT_STATES = frozenset(("enabled", "enabled-runtime", "disabled", "masked", "masked-runtime", "static", "linked", "linked-runtime",
                          "indirect", "alias", "generated", "transient", "bad", "not-found"))
_APT_LINE = re.compile(r'(\S+) "(.*)";')
YAST_JOB = "opensuse.org-online_update"  # YaST's link in cron.daily, .weekly or .monthly; its switch does nothing without it


def _unit_state(query, unit):
    """What systemd says of a unit, "not-found" for one that isn't installed, or None when systemd couldn't be asked."""
    rc, out, err = query(["systemctl", "is-enabled", unit], timeout=30)
    if out.strip() in _UNIT_STATES:
        return out.strip()
    # EL9's systemd says this on stderr; rc None is our own failure to run systemctl, which can use the same words
    return "not-found" if rc is not None and "No such file or directory" in err else None


def _apt_updates(query, which):
    """unattended-upgrades and the apt settings its daily job reads, from apt's own merged view of its configuration."""
    rc, out, _ = query(["apt-config", "dump"], timeout=60)
    values, origins = {}, []
    for line in out.splitlines() if rc == 0 else []:
        if m := _APT_LINE.fullmatch(line.strip()):
            key = m.group(1).lower()  # apt's names are case-insensitive
            if key in ("unattended-upgrade::allowed-origins::", "unattended-upgrade::origins-pattern::"):
                origins.append(m.group(2).lower())
            elif key.startswith("apt::periodic::"):
                values[key[15:]] = m.group(2)[:20]
    return {"installed": bool(which("unattended-upgrade")), "settings": None if rc != 0 else {
        "enable": values.get("enable"), "lists": values.get("update-package-lists"), "upgrade": values.get("unattended-upgrade"),
        # what it may install from, as an answer: the entries can name private repositories
        "origins": "none" if not origins else "security" if any("security" in o or "*" in o for o in origins) else "other"}}


def linux_updates(distro, query=_query, which=shutil.which, root=""):
    """What says whether this distribution's own tool installs updates, or None for one with no tool read here (Alpine)."""
    tool = UPDATE_TOOL.get(distro)
    if tool is None:
        return None
    out = {"tool": tool, "timers": {u: _unit_state(query, u) for u in UPDATE_TIMERS[tool]}}
    if tool == "apt":
        out.update(_apt_updates(query, which))
    elif tool == "dnf":
        conf = configparser.ConfigParser(interpolation=None, strict=False)
        try:
            conf.read_string(_text_of(root + "/etc/dnf/automatic.conf") or "")
            out["apply"] = conf.get("commands", "apply_updates", fallback="no")[:20] if conf.has_section("commands") else None
        except configparser.Error:
            out["apply"] = None
    else:
        job = any(os.path.lexists(f"{root}/etc/cron.{d}/{YAST_JOB}") for d in ("daily", "weekly", "monthly"))
        switch = re.findall(r"""(?m)^\s*AOU_ENABLE_CRONJOB=["']?(\w*)""", _text_of(root + "/etc/sysconfig/automatic_online_update") or "")
        out["yast"] = (switch[-1:] == ["true"]) if job else None
    return out


# macOS keeps the switches in System Settings, a profile's, and declarative management's in three files
MAC_UPDATE_FILES = {"local": "/Library/Preferences/com.apple.SoftwareUpdate.plist",
                    "managed": "/Library/Managed Preferences/com.apple.SoftwareUpdate.plist",
                    "ddm": "/private/var/db/softwareupdate/SoftwareUpdateDDMStatePersistence.plist"}
MAC_UPDATE_KEYS = ("AutomaticCheckEnabled", "AutomaticDownload", "AutomaticallyInstallMacOSUpdates", "CriticalUpdateInstall")
MAC_DDM_KEYS = ("automaticallyDownload", "automaticallyInstallOSUpdates", "automaticallyInstallSystemAndSecurityUpdates")


def mac_updates(files=None):
    """A Mac's automatic update switches from each file: {} where it isn't there, None where it is and couldn't be read."""
    out = {"tool": "macos"}
    for name, path in (files or MAC_UPDATE_FILES).items():
        try:
            os.lstat(path)
        except FileNotFoundError:
            out[name] = {}
            continue
        except OSError:  # a folder that refuses us hides whether the file is there
            out[name] = None
            continue
        d = read_plist(path)
        keys = MAC_UPDATE_KEYS
        if name == "ddm" and d is not None:
            keys = MAC_DDM_KEYS
            for k in ("SUCorePersistedStatePolicyFields", "SUCoreDDMDeclarationGlobalSettings"):
                d = d.get(k) if isinstance(d, dict) else None
            d = d if isinstance(d, dict) else {}  # the file is also written with no declaration applied
        # a value of another kind is sent as None, so it reads as unknown and not as unset
        out[name] = None if d is None else {k: d[k] if isinstance(d[k], (bool, int)) and abs(d[k]) < 100 else None for k in keys if k in d}
    return out


def _updates_fact(read, *args):
    """{"os_updates": ...} for the facts, or {} when there is nothing to say: this read must never cost the host its report."""
    try:
        got = read(*args)
    except Exception:  # noqa: BLE001 - anything at all
        got = None
    return {"os_updates": got} if got else {}


def collect_linux(query=_query, files=OS_RELEASE, apk_db=APK_DB, which=shutil.which, kernel=None, reboot=None):
    """Return a base Linux inventory dictionary from local files and package queries.

    query/which are package callbacks. files is an ordered os-release path sequence. Use its
    first existing path, even if unreadable. apk_db selects the optional apk database.
    Truthy kernel overrides os.uname().release. Truthy reboot is called with query and which.
    Return os_name, ecosystem, agent_version, facts, collection and packages. Add ecosystem to
    each package and retain unmatched-platform metadata instead of refusing the inventory.
    No upload or host package changes occur. OS-release OSError becomes a source problem.
    Decode, callback, parser and malformed-value errors can propagate.
    """
    text, problem = "", "no os-release file"
    for path in files:
        if os.path.exists(path):
            try:
                with open(path) as f:
                    text, problem = f.read(), None
            except OSError as e:
                problem = f"{path}: {e}"
            break
    r = parse_os_release(text)
    eco = ecosystem_from_os_release(text)
    pkgs, db = package_db(query, apk_db, which)
    facts = {"os_id": r.get("ID", ""), "os_version_id": r.get("VERSION_ID", ""), "kernel_release": kernel or os.uname().release,
             "pending_reboot": (reboot or reboot_pending)(query, which), **_updates_fact(linux_updates, r.get("ID"), query, which)}
    if not eco:
        facts["os_unmatched"] = f"no advisory feed maps this platform: ID={r.get('ID', '?')} VERSION_ID={r.get('VERSION_ID', '?')}"[:300]
    return {"os_name": r.get("PRETTY_NAME") or r.get("NAME", ""), "ecosystem": eco, "agent_version": AGENT_VERSION, "facts": facts,
            "collection": {"v": 1, "sources": {"os_release": _source(1 if text else 0, problem), "package_db": db}},
            "packages": [dict(p, ecosystem=eco) for p in pkgs]}



# ---- macOS (tasks/spec-macos.md) ---------------------------------------------
# A Mac reports its OS from `sw_vers` and Safari from Safari's own Info.plist; both are judged against Apple's advisories on
# the server. Nothing here changes the Mac. An Info.plist is read like any file a local user could plant: no link, no FIFO,
# capped, parsed as data.

MACOS = sys.platform == "darwin"
# Safari lives in the sealed system volume's cryptex since macOS 13; /Applications/Safari.app is a link to it there, and the
# real folder before that. The fixed system path comes first, so no link is followed.
SAFARI_PLISTS = ("/System/Cryptexes/App/System/Applications/Safari.app/Contents/Info.plist",
                 "/Applications/Safari.app/Contents/Info.plist")
PLIST_MAX = 1024 * 1024  # an app's Info.plist is a few KB; anything this big isn't one
_MAC_VERSION = re.compile(r"\d{1,3}(\.\d{1,4}){0,3}")
_MAC_BUILD = re.compile(r"[0-9A-Za-z]{1,24}")
_BUNDLE_VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+_ ()-]{0,63}")


def parse_sw_vers(text):
    """{name, version, build, extra} from `sw_vers` output, or None without a clean ProductVersion: a Mac whose version we
    couldn't read is undetermined, never clean. A malformed build or ProductVersionExtra (a Rapid Security Response's
    "(a)") is dropped, not guessed."""
    d = {}
    for line in (text or "").splitlines():
        k, sep, v = line.partition(":")
        if sep:
            d.setdefault(k.strip(), v.strip())
    version, build, extra = d.get("ProductVersion", ""), d.get("BuildVersion", ""), d.get("ProductVersionExtra", "")
    if not _MAC_VERSION.fullmatch(version):
        return None
    return {"name": "macOS", "version": version, "build": build if _MAC_BUILD.fullmatch(build) else None,
            "extra": extra if re.fullmatch(r"\([a-z]\)", extra) else None}


def read_plist(path, cap=PLIST_MAX):
    """The dict a property list file holds (XML or binary), or None: not a regular file (a link, a FIFO), over cap bytes,
    or not a plist of a dict."""
    return _read_plist_file(_open_regular(path), cap)


def _read_plist_file(f, cap=PLIST_MAX):
    """read_plist's answer for f, an open file it closes, or None for None."""
    if f is None:
        return None
    try:
        with f:
            data = f.read(cap + 1)
        if len(data) > cap:
            return None
        d = plistlib.loads(data)
    except Exception:  # noqa: BLE001 - any parse failure of a hostile file is "unread", never a crash of the report
        return None
    return d if isinstance(d, dict) else None


def bundle_version(plist):
    """An app's CFBundleShortVersionString if it is a short, printable version, else None."""
    v = plist.get("CFBundleShortVersionString") if isinstance(plist, dict) else None
    return v if isinstance(v, str) and _BUNDLE_VERSION.fullmatch(v) else None


MAC_APP_ROOTS = ("/Applications",)
MAC_USERS = "/Users"  # and each user's own ~/Applications
MAC_APPS_MAX = 2000  # .app bundles looked at per Mac: past this the read stops and says so
MAC_APP_ENTRIES = 50000  # folder entries listed per Mac, apps or not: a folder of millions of files can't exhaust memory
# the curated Mac apps' exact bundle identifiers (the server's macapps.BUNDLES; a test keeps the two equal). Nothing else is sent
MAC_APPS = frozenset({
    "com.adobe.Acrobat.Pro",
    "com.adobe.Reader",
    "com.docker.docker",
    "com.google.Chrome",
    "com.hnc.Discord",
    "com.jetbrains.CLion",
    "com.jetbrains.PhpStorm",
    "com.jetbrains.WebStorm",
    "com.jetbrains.datagrip",
    "com.jetbrains.goland",
    "com.jetbrains.intellij",
    "com.jetbrains.intellij.ce",
    "com.jetbrains.pycharm",
    "com.jetbrains.pycharm.ce",
    "com.jetbrains.rider",
    "com.mattermost.desktop",
    "com.nextcloud.desktopclient",
    "com.operasoftware.Opera",
    "com.paloaltonetworks.GlobalProtect.client",
    "com.philandro.anydesk",
    "com.postmanlabs.mac",
    "com.teamviewer.TeamViewer",
    "com.todesktop.230313mzl4w4u92",
    "com.torusknot.SourceTreeNotMAS",
    "de.filezilla",
    "net.cozic.joplin-desktop",
    "net.kovidgoyal.calibre",
    "org.inkscape.Inkscape",
    "org.libreoffice.script",
    "org.mozilla.firefox",
    "org.mozilla.thunderbird",
    "org.qbittorrent.qBittorrent",
    "org.videolan.vlc",
    "org.virtualbox.app.VirtualBox",
    "org.wireshark.Wireshark",
    "us.zoom.xos",
})


def _real_dir(path):
    try:
        return stat.S_ISDIR(os.lstat(path).st_mode)
    except OSError:
        return False


def _dev(path):
    try:
        return os.lstat(path).st_dev
    except OSError:
        return None


_DIR_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
_BY_FD = os.open in os.supports_dir_fd and os.scandir in os.supports_fd  # POSIX; Windows runs the Mac code only in tests


def _mac_dir(anchor, parts, dev):
    """A descriptor for folder anchor/parts, the caller's to close, or None: each part opened from the last by descriptor,
    never through a link (a user's /net/<host> link mounts that host) and only on volume dev (a share a user mounted is
    theirs), so nothing swapped in after a check is followed. anchor's own parents are root's: /Applications, /Users/<name>."""
    try:
        fd = os.open(anchor, _DIR_FLAGS)
    except OSError:
        return None
    for part in (*parts, None):
        try:
            if os.fstat(fd).st_dev != dev:
                raise OSError(errno.EXDEV, "on another volume")
            if part is None:
                return fd
            nxt = os.open(part, _DIR_FLAGS, dir_fd=fd)
        except OSError:
            os.close(fd)
            return None
        os.close(fd)
        fd = nxt


def _mac_checked(anchor, parts, dev):
    """Without descriptor-relative opens (Windows, in tests): anchor/parts as a path if each part is a real folder on dev."""
    path = anchor
    for part in ("", *parts):
        path = os.path.join(path, part) if part else path
        if not _real_dir(path) or _dev(path) != dev:
            return None
    return path


def _mac_listing(anchor, parts, dev):
    """os.scandir of folder anchor/parts, opened as _mac_dir opens it; OSError if it can't be (it changed under the read)."""
    if not _BY_FD:
        path = _mac_checked(anchor, parts, dev)
        if path is None:
            raise OSError(errno.ENOTDIR, "changed while being read")
        return os.scandir(path)
    fd = _mac_dir(anchor, parts, dev)
    if fd is None:
        raise OSError(errno.ENOTDIR, "changed while being read")
    try:
        return os.scandir(fd)  # scandir reads its own copy of the descriptor
    finally:
        os.close(fd)


def _mac_at(anchor, parts, dev, call):
    """call(name, dir_fd) on the last of parts, from its folder opened as _mac_dir opens it (by checked path on Windows, in
    tests), or None if that folder can't be opened or call raises OSError: no check or open resolves a user's folder by path."""
    if not _BY_FD:
        path = _mac_checked(anchor, parts[:-1], dev)
        try:
            return call(os.path.join(path, parts[-1]), None) if path else None
        except OSError:
            return None
    fd = _mac_dir(anchor, parts[:-1], dev)
    if fd is None:
        return None
    try:
        return call(parts[-1], fd)
    except OSError:
        return None
    finally:
        os.close(fd)


def _mac_lstat(anchor, parts, dev):
    return _mac_at(anchor, parts, dev, lambda name, fd: os.stat(name, dir_fd=fd, follow_symlinks=False))


def _mac_open(anchor, parts, name, dev):
    """File name in folder anchor/parts opened as _open_regular opens it, every folder on the way as _mac_dir opens it; or
    None."""
    return _mac_at(anchor, (*parts, name), dev, lambda n, fd: _open_regular(n, dir_fd=fd))


def _esr_channel(anchor, bundle, dev):
    """Whether a Firefox bundle updates on the ESR channel: its Info.plist version doesn't say."""
    f = _mac_open(anchor, (*bundle, "Contents", "Resources"), "update-settings.ini", dev)
    if f is None:
        return False
    try:
        with f:
            return b"-esr" in f.read(4096)
    except OSError:  # a user's share can fail any read: not ESR, and the report goes on
        return False


def collect_mac_apps(roots=MAC_APP_ROOTS, users=MAC_USERS, cap=MAC_APPS_MAX, entries=MAC_APP_ENTRIES):
    """(rows, source) for the curated apps in /Applications and each user's ~/Applications, and in a vendor folder one level
    down (Acrobat Pro's "Adobe Acrobat DC"): a MacApp row of bundle identifier and CFBundleShortVersionString ("" when that
    isn't a clean version: the server calls it undetermined). Each bundle is hostile: a bundle or Contents folder that's a
    link is skipped and counted, never resolved (Safari's link into the sealed system volume aside: Safari is read on its
    own), a user's folder, bundle or Contents on another volume (a share they mounted) isn't read, and every folder and
    file is opened by descriptor from /Applications or the user's home (_mac_dir), the plist read as read_plist reads it.
    Past cap bundles or `entries` folder entries the read stops and says so."""
    if not any(_real_dir(r) for r in roots):
        return [], _source(0, "no /Applications folder")
    try:
        homes = sorted(os.listdir(users))
    except OSError:
        homes = []
    # (anchor, its volume, the parts below it that are the app folder); a user's folder must be on their home's volume
    dirs = [(r, _dev(r), ()) for r in roots]
    dirs += [(os.path.join(users, h), _dev(os.path.join(users, h)), ("Applications",)) for h in homes if _real_dir(os.path.join(users, h))]
    rows, problems, skipped, looked, listed, stopped, mounted, unread = [], [], 0, 0, 0, None, 0, 0

    def listing(anchor, dev, parts):
        nonlocal listed, stopped
        out = []
        with _mac_listing(anchor, parts, dev) as it:  # one entry at a time: never the whole folder in memory
            for e in it:
                listed += 1
                if listed > entries:
                    stopped = f"more than {entries} entries in the app folders: the rest weren't read"
                    break
                out.append(e.name)
        return sorted(out)

    queue = []
    for anchor, dev, parts in dirs:
        d = os.path.join(anchor, *parts)
        if not _real_dir(d):
            continue
        if _dev(d) != dev:
            mounted += 1
            continue
        try:
            names = listing(anchor, dev, parts)
        except OSError as e:
            problems.append(f"{d}: {e.strerror}")
            continue
        for n in names:
            p = os.path.join(d, n)
            if n.endswith(".app"):
                queue.append((anchor, dev, (*parts, n)))
            elif not stopped and (st := _mac_lstat(anchor, (*parts, n), dev)) and stat.S_ISDIR(st.st_mode) and st.st_dev == dev:
                # a vendor folder: its own .app bundles, one level
                try:
                    queue += [(anchor, dev, (*parts, n, m)) for m in listing(anchor, dev, (*parts, n)) if m.endswith(".app")]
                except OSError as e:
                    problems.append(f"{p}: {e.strerror}")
        if stopped:
            break
    for anchor, dev, bundle in queue:
        if looked >= cap:
            stopped = f"more than {cap} apps: the rest weren't read"
            break
        looked += 1
        st = _mac_lstat(anchor, bundle, dev)  # every check from its folder's descriptor: a folder swapped for a link isn't followed
        if st is None or not stat.S_ISDIR(st.st_mode):
            # a link: read where it points as text, never follow it (a user's /net/<host> link mounts that host)
            to = _mac_at(anchor, bundle, dev, lambda name, fd: os.readlink(name, dir_fd=fd)) if st and stat.S_ISLNK(st.st_mode) else None
            skipped += not (to or "").startswith("/System/")
            continue
        contents = _mac_lstat(anchor, (*bundle, "Contents"), dev)
        if st.st_dev != dev or (contents and stat.S_ISDIR(contents.st_mode) and contents.st_dev != dev):
            mounted += 1
            continue
        if not contents or not stat.S_ISDIR(contents.st_mode):
            skipped += 1
            continue
        plist = _read_plist_file(_mac_open(anchor, (*bundle, "Contents"), "Info.plist", dev))
        bundle_id = plist.get("CFBundleIdentifier") if plist else None
        if not isinstance(bundle_id, str):  # can't tell which app it is: not read in full, so nothing closes as uninstalled
            unread += 1
            continue
        if bundle_id not in MAC_APPS:
            continue
        v = bundle_version(plist) or ""
        if v and bundle_id == "org.mozilla.firefox" and not v.lower().endswith("esr") and _esr_channel(anchor, bundle, dev):
            v += "esr"
        rows.append({"ecosystem": "MacApp", "name": bundle_id, "version": v})
    if stopped:
        problems.append(stopped)
    if mounted:
        problems.append(f"{mounted} app folders on another volume not read")
    if skipped:
        problems.append(f"{skipped} app bundles skipped: links out of the folder or not folders")
    if unread:
        problems.append(f"{unread} app bundles unread: no readable Info.plist with a bundle identifier")
    return rows, _source(len(rows), "; ".join(problems) or None)


def collect_macos(run=None, safari=SAFARI_PLISTS, kernel=None, machine=None, apps=None, updates=None):
    """A Mac's base inventory: the OS from `sw_vers` as one Apple row ("macOS <major>"), Safari's version as another, and the
    build, any Rapid Security Response and the architecture as facts. A part that couldn't be read is a failed source with
    its reason, never an empty answer. Runs nothing that changes the Mac."""
    rc, out = (run or sh)(["sw_vers"], timeout=30)
    sv = parse_sw_vers(out) if rc == 0 else None
    problem = None if sv else (f"sw_vers: exit {rc}" if rc else "sw_vers: no ProductVersion")
    facts = {"os_id": "macos", "os_version_id": sv["version"] if sv else "", "os_build": sv and sv["build"],
             "os_version_extra": sv and sv["extra"], "arch": machine or os.uname().machine, "kernel_release": kernel or os.uname().release,
             **_updates_fact(mac_updates, updates)}
    pkgs = []
    if sv:
        pkgs.append({"ecosystem": "Apple", "name": f"macOS {sv['version'].split('.')[0]}", "version": sv["version"]})
    else:
        facts["os_unmatched"] = f"macOS version unreadable ({problem})"
    found = next((v for v in (bundle_version(read_plist(p)) for p in safari) if v), None)
    if found:
        pkgs.append({"ecosystem": "Apple", "name": "Safari", "version": found})
    app_rows, app_source = collect_mac_apps(**(apps or {}))
    name = f"macOS {sv['version']}" + (f" {sv['extra']}" if sv and sv["extra"] else "") + (f" ({sv['build']})" if sv and sv["build"] else "") if sv else "macOS"
    return {"os_name": name, "ecosystem": "macOS", "agent_version": AGENT_VERSION, "facts": facts,
            "collection": {"v": 1, "sources": {"sw_vers": _source(1 if sv else 0, problem),
                                               "safari": _source(1 if found else 0, None if found else "Safari's Info.plist not readable"),
                                               "mac_apps": app_source}},
            "packages": pkgs + app_rows}

# ---- containers (DECISIONS 138) ---------------------------------------------
# A running container's files are read through /proc/<pid>/root as hostile input: every path is resolved one component at a
# time inside that root, a link never leaves it, only regular files are opened, and nothing from the container ever runs.

CONTAINER_READ_MAX = 64 * 1024 * 1024  # one file; a package database far larger than any real image's is refused, not truncated
CONTAINER_LINK_HOPS = 8
DPKG_INSTALLED = ("installed", "triggers-awaited", "triggers-pending")  # dpkg-query's "i", "W" and "t": every file is on disk


class ContainerReadError(Exception):
    """A path in a container that can't be read safely; the message says why, in the collection document's words."""


def _mount_id(fd):
    """The id of the mount a descriptor was opened through (/proc/self/fdinfo, Linux 3.15+), or None where it isn't said."""
    try:
        with open(f"/proc/self/fdinfo/{fd}") as f:
            return next((line.split()[1] for line in f if line.startswith("mnt_id:")), None)
    except OSError:
        return None


class ContainerRoot:
    """A container's filesystem through a descriptor for its root. Opened with O_PATH, so nothing is opened for real until
    it is known to be a regular file: a device or FIFO planted in an image is never opened, and a file can't be swapped
    for one between the check and the read (the reopen goes through the descriptor itself, /proc/self/fd)."""

    def __init__(self, fd):
        self.fd = fd
        self.mount = _mount_id(fd)

    @classmethod
    def of_dir(cls, path):
        """A directory taken as a container's root (tests, and any root that isn't a process's)."""
        return cls(os.open(path, os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC))

    @classmethod
    def of_pid(cls, pid, own_ns=None, container_id=None):
        """The root of a process in another mount namespace, still the container that was listed. Its mount namespace and
        its cgroup are read before and after the root is taken: a PID that exited and was reused by a host process (whose
        namespace is ours), or by any process outside that container (whose cgroup doesn't name it), is refused."""
        own = own_ns if own_ns is not None else os.stat("/proc/self/ns/mnt").st_ino

        def cgroup_ok():  # Docker's and Podman's cgroups name the container: docker-<id>.scope, /docker/<id>, libpod-<id>
            if container_id is None:
                return True
            with open(f"/proc/{int(pid)}/cgroup") as f:
                return container_id in f.read(1 << 16)
        before = os.stat(f"/proc/{int(pid)}/ns/mnt").st_ino
        named = cgroup_ok()
        fd = os.open(f"/proc/{int(pid)}/root", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            after, named = os.stat(f"/proc/{int(pid)}/ns/mnt").st_ino, named and cgroup_ok()
        except OSError:
            after = None
        if before == own or after != before or not named:
            os.close(fd)
            raise ContainerReadError("the process isn't that container any more")
        return cls(fd)

    def close(self):
        """Release the root's descriptor."""
        os.close(self.fd)

    def _resolve(self, path):
        """An O_PATH descriptor for `path` inside the root, links followed inside it; the caller closes it.

        O_PATH with O_NOFOLLOW gives a descriptor for a link itself, so each component's type is read from that descriptor:
        a link is resolved from its directory (an absolute one from the container's root, never the host's), and ".." never
        climbs above the root. FileNotFoundError when a component isn't there."""
        parts = collections.deque(p for p in path.split("/") if p)
        stack = [os.dup(self.fd)]  # descriptors from the root down
        hops = 0
        try:
            while parts:
                name = parts.popleft()
                if name == ".":
                    continue
                if name == "..":
                    if len(stack) > 1:
                        os.close(stack.pop())
                    continue
                fd = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=stack[-1])
                mode = os.fstat(fd).st_mode
                if stat.S_ISLNK(mode):
                    os.close(fd)
                    hops += 1
                    if hops > CONTAINER_LINK_HOPS:
                        raise ContainerReadError(f"{path}: too many links")
                    target = os.readlink(name, dir_fd=stack[-1])  # swapped meanwhile? Still resolved inside the root
                    if target.startswith("/"):
                        while len(stack) > 1:
                            os.close(stack.pop())
                    parts.extendleft(reversed([p for p in target.split("/") if p]))
                    continue
                stack.append(fd)
                if _mount_id(fd) != self.mount:  # a mount inside the container (procfs, a volume, FUSE) is never read (security review)
                    raise ContainerReadError(f"{path}: crosses into another mount")
                if parts and not stat.S_ISDIR(mode):
                    raise ContainerReadError(f"{path}: not a directory on the way")
            return os.dup(stack[-1])
        finally:
            for d in stack:
                os.close(d)

    def read(self, path, limit=CONTAINER_READ_MAX):
        """The bytes of a regular file, or ContainerReadError (FileNotFoundError when it doesn't exist)."""
        pfd = self._resolve(path)
        try:
            st = os.fstat(pfd)
            if not stat.S_ISREG(st.st_mode):
                raise ContainerReadError(f"{path}: not a regular file")
            if st.st_size > limit:
                raise ContainerReadError(f"{path}: larger than {limit // (1024 * 1024)} MB")
            fd = os.open(f"/proc/self/fd/{pfd}", os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)  # the same inode, checked above
        finally:
            os.close(pfd)
        try:
            chunks, size = [], 0
            while size <= limit:
                b = os.read(fd, 1 << 20)
                if not b:
                    return b"".join(chunks)
                chunks.append(b)
                size += len(b)
            raise ContainerReadError(f"{path}: larger than {limit // (1024 * 1024)} MB")
        finally:
            os.close(fd)

    def exists(self, path):
        """Whether path resolves to anything inside the root (a link leading nowhere inside it doesn't)."""
        try:
            os.close(self._resolve(path))
            return True
        except (OSError, ContainerReadError):
            return False

    def listdir(self, path):
        """Names in a directory (entries aren't followed: each is read through read() and resolved again)."""
        pfd = self._resolve(path)
        try:
            if not stat.S_ISDIR(os.fstat(pfd).st_mode):
                raise ContainerReadError(f"{path}: not a directory")
            fd = os.open(f"/proc/self/fd/{pfd}", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        finally:
            os.close(pfd)
        try:
            with os.scandir(fd) as it:
                return sorted(e.name for e in it)
        finally:
            os.close(fd)

    # The walk (DECISIONS 155): folders are opened one at a time from their parent's descriptor, so nothing is ever
    # resolved by path again; a link is never followed and another mount (a volume, a pod's secrets) is never entered.
    def open_file(self, dirfd, name, limit=None):
        """A read-only descriptor for the regular file `name` in the folder dirfd (from walk), or None when it is anything
        else (a link, FIFO, device, folder, or gone). ContainerReadError when it is larger than limit. The caller closes it."""
        try:
            pfd = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dirfd)
        except OSError:
            return None
        try:
            if _mount_id(pfd) != self.mount:  # a bind-mounted file (a volume, a hostPath, a pod's token) isn't the image's (security audit)
                return None
            st = os.fstat(pfd)
            if not stat.S_ISREG(st.st_mode):
                return None
            if limit is not None and st.st_size > limit:
                raise ContainerReadError(f"{name}: larger than {limit // (1024 * 1024)} MB")
            return os.open(f"/proc/self/fd/{pfd}", os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)  # the inode just checked
        except OSError:
            return None
        finally:
            os.close(pfd)

    def _subdir(self, dirfd, name):
        """An O_PATH descriptor for the folder `name` in dirfd, or None for a link, anything but a folder, or another mount."""
        try:
            fd = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=dirfd)
        except OSError:
            return None
        if _mount_id(fd) == self.mount and stat.S_ISDIR(os.fstat(fd).st_mode):  # the mount first: fstat on FUSE could block
            return fd
        os.close(fd)
        return None

    @staticmethod
    def _entries(fd, budget):
        """(folder names, other names) in the folder fd, each entry charged to the budget; ([], []) if it can't be listed."""
        try:
            rfd = os.open(f"/proc/self/fd/{fd}", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        except OSError:
            budget.unread += 1
            return [], []
        dirs, files = [], []
        try:
            with os.scandir(rfd) as it:
                for e in it:
                    if budget.spent():
                        break
                    try:
                        (dirs if e.is_dir(follow_symlinks=False) else files).append(e.name)
                    except OSError:
                        files.append(e.name)
        except OSError:
            budget.unread += 1
        finally:
            os.close(rfd)
        return sorted(dirs, reverse=True), sorted(files)  # folders are popped from the end: ascending

    def walk(self, budget, depth=None):
        """Yield (path, dirfd, names) for each folder of the root, top down, where names are its entries that aren't
        folders (open them with open_file, never by path) and dirfd is an O_PATH descriptor valid until the next step.

        `budget` is a _Budget with `deep` and `unread` counters: it stops the walk when spent; folders below `depth`
        levels (CONTAINER_WALK_DEPTH) are counted in `deep`, unlistable ones in `unread`. At most depth + 1 descriptors
        are open at once, however wide a folder is."""
        depth = CONTAINER_WALK_DEPTH if depth is None else depth
        stack, fd, path, level = [], os.dup(self.fd), "", 0
        try:
            while True:
                if fd is not None:
                    dirs, files = self._entries(fd, budget)
                    stack.append((path, fd, level, dirs))
                    fd = None
                    yield path or "/", stack[-1][1], files
                    if budget.stopped:
                        return
                if not stack:
                    return
                top_path, top_fd, top_level, todo = stack[-1]
                if not todo:
                    os.close(top_fd)
                    stack.pop()
                elif top_level >= depth:
                    budget.deep += len(todo)
                    todo.clear()
                else:
                    name = todo.pop()
                    fd = self._subdir(top_fd, name)
                    path, level = f"{top_path}/{name}", top_level + 1
        finally:
            for frame in stack:
                os.close(frame[1])


def parse_dpkg_status(text, require_status=True):
    """Return package dictionaries from a dpkg status file (or a distroless status.d entry) in parse_dpkg's form.

    Keep installed stanzas (DPKG_INSTALLED); a distroless entry carries no Status line (require_status False). Source and
    source_version follow dpkg-query's ${source:Package} and ${source:Version}: the Source field's name and parenthesised
    version, else the binary's own; source_version only where it differs. Continuation lines are ignored. No I/O."""
    pkgs = []
    for block in re.split(r"\n[ \t]*\n", text):
        f = {}
        for line in block.splitlines():
            if line[:1] not in (" ", "\t") and ":" in line:
                k, _, v = line.partition(":")
                f.setdefault(k.strip().lower(), v.strip())
        status = f.get("status", "").split()
        if (status or require_status) and (len(status) != 3 or status[2] not in DPKG_INSTALLED):
            continue
        name, ver = f.get("package"), f.get("version")
        if not name or not ver:
            continue
        m = re.fullmatch(r"(\S+)(?:\s+\((\S+)\))?", f.get("source", ""))
        source, sv = (m[1], m[2] or "") if m else (name, "")
        pkgs.append({"name": name, "version": ver, "source": source, **({"source_version": sv} if sv and sv != ver else {})})
    return pkgs


_RPM_TAGS = {1000: "name", 1001: "version", 1002: "release", 1003: "epoch", 1044: "sourcerpm"}


def parse_rpm_header(blob):
    """(name, "E:V-R", SOURCERPM) from one header blob as rpm stores it in its database, or None if it isn't one.

    The blob is the header without its lead: index count and data length (big-endian int32), 16-byte index entries (tag,
    type, offset, count), then the data. Every offset and length is checked against the blob; nothing is trusted."""
    if len(blob) < 8:
        return None
    il, dl = int.from_bytes(blob[0:4], "big"), int.from_bytes(blob[4:8], "big")
    if not (0 < il <= 0xFFFF and dl <= 256 * 1024 * 1024 and 8 + 16 * il + dl <= len(blob)):
        return None
    data = blob[8 + 16 * il: 8 + 16 * il + dl]
    got = {}
    for i in range(il):
        e = blob[8 + 16 * i: 24 + 16 * i]
        tag, typ, off, count = (int.from_bytes(e[j:j + 4], "big") for j in (0, 4, 8, 12))
        key = _RPM_TAGS.get(tag)
        if key is None or off >= dl:
            continue
        if typ == 6 and key != "epoch":  # STRING, NUL-terminated
            end = data.find(b"\0", off)
            if end < 0:
                return None
            got[key] = data[off:end].decode("utf-8", "replace")
        elif typ == 4 and key == "epoch" and count >= 1 and off + 4 <= dl:  # INT32
            got[key] = int.from_bytes(data[off:off + 4], "big")
    if not all(k in got for k in ("name", "version", "release")):
        return None
    return got["name"], f"{got.get('epoch', 0)}:{got['version']}-{got['release']}", got.get("sourcerpm", "")


CONTAINER_MAX_PACKAGES = 10_000  # far more than any real image; past it a database is refused before it costs memory
RPM_SCHEMA = [("hnum", "INTEGER", 1, 0), ("blob", "BLOB", 0, 0)]  # (name, type, pk, hidden), as rpm creates its Packages table


def parse_rpm_sqlite(raw, wal=None, seconds=30, max_rows=CONTAINER_MAX_PACKAGES):
    """Package dictionaries in parse_rpm's form from the bytes of rpm's SQLite database (and its -wal file, if any).

    The bytes are written to a private temporary folder and opened there, with SQLite's own defences for untrusted files
    on, and read only if the Packages table is laid out exactly as rpm creates it: a generated or virtual column could make
    one SELECT build gigabyte blobs (security review). Bounded besides: a time limit through the progress handler, a heap
    limit, a 16 MB value limit (Python 3.11+), and max_rows. Each header blob is parsed by parse_rpm_header. Raises
    ContainerReadError when SQLite isn't available or any of this doesn't hold."""
    try:
        import sqlite3
    except ImportError:
        raise ContainerReadError("this Python has no sqlite3 module, so rpm's SQLite database can't be read") from None
    with tempfile.TemporaryDirectory(prefix="nimstead-rpmdb-") as d:
        path = os.path.join(d, "rpmdb.sqlite")
        with open(path, "wb") as f:
            f.write(raw)
        if wal:
            with open(path + "-wal", "wb") as f:
                f.write(wal)
        con = None
        try:
            con = sqlite3.connect(path)
            deadline = time.monotonic() + seconds
            con.set_progress_handler(lambda: time.monotonic() > deadline, 10_000)
            if hasattr(con, "setlimit"):  # Python 3.11+
                con.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 16 * 1024 * 1024)
            if hasattr(con, "setconfig") and hasattr(sqlite3, "SQLITE_DBCONFIG_DEFENSIVE"):  # Python 3.12+
                con.setconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE, True)
            for pragma in ("trusted_schema = OFF", "cell_size_check = ON", "mmap_size = 0", "hard_heap_limit = 268435456"):
                con.execute("PRAGMA " + pragma)
            master = con.execute("SELECT type, sql FROM sqlite_master WHERE name = 'Packages'").fetchone()
            # table_xinfo shows a generated column as hidden; a SQLite too old for it (before 3.26) is too old for those too
            cols = [(r[1], (r[2] or "").upper(), r[5], r[6]) for r in con.execute("PRAGMA table_xinfo(Packages)")] or \
                [(r[1], (r[2] or "").upper(), r[5], 0) for r in con.execute("PRAGMA table_info(Packages)")]
            if not master or master[0] != "table" or (master[1] or "").lstrip().upper().startswith("CREATE VIRTUAL") or cols != RPM_SCHEMA:
                raise ContainerReadError("rpmdb.sqlite isn't laid out as rpm's database")
            rows = []
            for (b,) in con.execute("SELECT blob FROM Packages"):
                if len(rows) >= max_rows:
                    raise ContainerReadError(f"more than {max_rows:,} packages, more than any real image")
                rows.append(parse_rpm_header(bytes(b)) if isinstance(b, bytes) else None)
        except sqlite3.Error as e:
            raise ContainerReadError(f"rpmdb.sqlite: {e}") from None
        finally:
            if con is not None:
                con.close()
    return parse_rpm("".join(f"{n}\t{v}\t{s}\n" for n, v, s in (r for r in rows if r)))


CONTAINER_OS_RELEASE = ("/etc/os-release", "/usr/lib/os-release")
DPKG_STATUS, DPKG_STATUS_D = "/var/lib/dpkg/status", "/var/lib/dpkg/status.d"
RPM_SQLITE = ("/var/lib/rpm/rpmdb.sqlite", "/usr/lib/sysimage/rpm/rpmdb.sqlite")
RPM_UNREAD = {"/var/lib/rpm/Packages": "rpm's Berkeley DB format", "/usr/lib/sysimage/rpm/Packages.db": "rpm's ndb format",
              "/var/lib/rpm/Packages.db": "rpm's ndb format"}


def container_package_db(root):
    """(packages, collection-source line) from the package database inside a container root, as package_db does on a host.

    Same order: the apk database, then dpkg (its status file, or distroless's status.d entries), then rpm's SQLite database.
    A database in a format this agent doesn't read, or none at all, is a failed line saying so, never an empty success."""
    def line(pkgs, bad=0):
        return _source(len(pkgs), f"{bad} entries couldn't be read" if bad else None)

    def counted(text, field):  # stanzas counted before any is parsed: tiny ones would cost ~30x their size in memory (security review)
        if text.count("\n" + field) + text.startswith(field) > CONTAINER_MAX_PACKAGES:
            raise ContainerReadError(f"more than {CONTAINER_MAX_PACKAGES:,} packages, more than any real image")
        return text
    try:
        if root.exists(APK_DB):
            text = counted(root.read(APK_DB).decode("utf-8", "replace"), "P:")
            pkgs = parse_apk(text)
            return pkgs, line(pkgs, sum(1 for b in text.split("\n\n") if b.strip() and not ("\nP:" in "\n" + b and "\nV:" in "\n" + b)))
        if root.exists(DPKG_STATUS):
            return (pkgs := parse_dpkg_status(counted(root.read(DPKG_STATUS).decode("utf-8", "replace"), "Package:"))), line(pkgs)
        if root.exists(DPKG_STATUS_D):
            entries = [name for name in root.listdir(DPKG_STATUS_D) if not name.endswith(".md5sums")]
            if len(entries) > CONTAINER_MAX_PACKAGES:
                raise ContainerReadError(f"more than {CONTAINER_MAX_PACKAGES:,} packages, more than any real image")
            pkgs, total = [], 0
            for name in entries:
                data = root.read(f"{DPKG_STATUS_D}/{name}")
                total += len(data)
                if total > CONTAINER_READ_MAX:  # one entry each is capped; all of them together are too
                    raise ContainerReadError(f"{DPKG_STATUS_D}: larger than {CONTAINER_READ_MAX // (1024 * 1024)} MB in all")
                pkgs += parse_dpkg_status(counted(data.decode("utf-8", "replace"), "Package:"), require_status=False)
                if len(pkgs) > CONTAINER_MAX_PACKAGES:
                    raise ContainerReadError(f"more than {CONTAINER_MAX_PACKAGES:,} packages, more than any real image")
            return pkgs, line(pkgs)
        for path in RPM_SQLITE:
            if root.exists(path):
                wal = root.read(path + "-wal") if root.exists(path + "-wal") else None
                return (pkgs := parse_rpm_sqlite(root.read(path), wal)), line(pkgs)
        unread = next((what for path, what in RPM_UNREAD.items() if root.exists(path)), None)
        return [], _source(0, f"{unread} isn't read yet" if unread else "no package database found (apk, dpkg or rpm SQLite)")
    except (OSError, ContainerReadError, UnicodeError) as e:
        return [], _source(0, str(e) if isinstance(e, ContainerReadError) else f"{e.strerror or e}")


def read_container(root):
    """What a host inventory says of itself, for a container root: os_name, ecosystem, facts, collection and packages.

    The os-release file is the first of CONTAINER_OS_RELEASE that exists (a link to the other resolves inside the root).
    No kernel or restart facts: a container has neither of its own. Never raises for anything inside the container."""
    text, problem = "", "no os-release file"
    for path in CONTAINER_OS_RELEASE:
        if root.exists(path):
            try:
                text, problem = root.read(path, 1 << 16).decode("utf-8", "replace"), None
            except (OSError, ContainerReadError) as e:
                problem = str(e) if isinstance(e, ContainerReadError) else f"{path}: {e.strerror or e}"
            break
    r = parse_os_release(text)
    eco = ecosystem_from_os_release(text)
    pkgs, db = container_package_db(root)
    facts = {"os_id": r.get("ID", "")[:100], "os_version_id": r.get("VERSION_ID", "")[:100]}
    if not eco:
        facts["os_unmatched"] = f"no advisory feed maps this platform: ID={r.get('ID', '?')} VERSION_ID={r.get('VERSION_ID', '?')}"[:300]
    return {"os_name": (r.get("PRETTY_NAME") or r.get("NAME", ""))[:255], "ecosystem": eco, "facts": facts,
            "collection": {"v": 1, "sources": {"os_release": _source(1 if text else 0, problem), "package_db": db}},
            "packages": pkgs}


# ---- applications inside containers (DECISIONS 155-157) ---------------------------------------------------------
# What an image's build added outside its package manager: Python, npm and Java metadata read by the host scans' own rules
# (DECISIONS 92, plan T35), and Go binaries' build information. One walk of the root, every byte treated as hostile.

CONTAINER_WALK_ENTRIES = 200_000  # entries one image's walk visits; a node image with a big node_modules has ~100,000
CONTAINER_WALK_SECONDS = 60       # one image's walk, inside the pass's CONTAINER_SECONDS
CONTAINER_WALK_DEPTH = 48         # folder levels read; npm's deepest real trees are about 20
CONTAINER_APPS_MAX = 20_000       # application packages one image carries, as the host scans
CONTAINER_JAR_MAX = 512 * 1024 * 1024  # a jar is read through its central directory, never whole
ZIP_MAX_DIRECTORY = 8 * 1024 * 1024    # zipfile parses the central directory into memory whole; a crafted one could take gigabytes
GO_BUILDINFO_MAX = 64 * 1024
GO_MAGIC = b"\xff Go buildinf:"
APP_LINES = {"PyPI": "python_packages", "npm": "npm_packages", "Maven": "java_archives", "Go": "go_modules"}
_NOT_BINARY = (".py", ".pyc", ".pyi", ".js", ".mjs", ".cjs", ".ts", ".map", ".json", ".md", ".txt", ".html", ".css", ".h",
               ".c", ".png", ".svg", ".gz", ".jar", ".war", ".ear", ".class", ".xml", ".yml", ".yaml", ".sh", ".pem", ".conf")
_GO_PATH = re.compile(r"[A-Za-z0-9][A-Za-z0-9._~/+-]{0,254}")
_GO_TOOLCHAIN = re.compile(r"go(\d+)\.(\d+)(?:\.(\d+))?(?:(rc|beta)(\d+))?(?:\s|$)")
GO_RPM_TREES = re.compile(r"/usr/(?:s?bin|libexec)/")
CONTAINER_OWNED_MAX = 2_000_000  # paths an image's package manager lists; a real one has tens of thousands (security audit)  # rpm's file lists live in header blobs: as RPM_TREES, its usual places


def _uvarint(b, i):
    """Go's unsigned varint at b[i:]: (value, index after it). ValueError past the end or past 64 bits."""
    x = shift = 0
    while i < len(b) and shift < 64:
        c = b[i]
        i += 1
        x |= (c & 0x7F) << shift
        if c < 0x80:
            return x, i
        shift += 7
    raise ValueError("bad varint")


def parse_go_buildinfo(data, read_at=None):
    """(stdlib version or None, [(module path, version)]) from the bytes of a Go binary's .go.buildinfo section, as
    debug/buildinfo reads it. Go 1.18+ writes the two strings inline; older Go writes two pointers to string headers, which
    read_at(address, length) resolves in the binary (None without it, or when they don't resolve). The main module counts
    when it carries a version; `=>` replaces the module before it (a local path, with no version, drops it). Versions lose
    their leading v, as OSV writes Go versions; "(devel)" is dropped. No I/O of its own."""
    if len(data) < 32 or not data.startswith(GO_MAGIC):
        return None
    if data[15] & 2:  # Go 1.18+: varint-prefixed strings right after the 32-byte header
        try:
            n, i = _uvarint(data, 32)
            ver, i = data[i:i + n], i + n
            m, j = _uvarint(data, i)
            mod = data[j:j + m]
        except ValueError:
            return None
        if len(ver) != n or len(mod) != m:
            return None
    else:  # before 1.18: pointers to Go string headers (data pointer, length) in the binary's address space
        ps, end = data[14], "big" if data[15] & 1 else "little"
        if read_at is None or ps not in (4, 8):
            return None

        def string(addr):
            hdr = read_at(addr, 2 * ps)
            if len(hdr) != 2 * ps or (n := int.from_bytes(hdr[ps:], end)) > GO_BUILDINFO_MAX:
                return None
            got = read_at(int.from_bytes(hdr[:ps], end), n)
            return got if len(got) == n else None
        ver, mod = string(int.from_bytes(data[16:16 + ps], end)), string(int.from_bytes(data[16 + ps:16 + 2 * ps], end))
        if ver is None or mod is None:
            return None
    mod = mod[16:-16] if len(mod) >= 33 and mod[-17] == 0x0A else b""  # framed by 16-byte sentinels
    ver, mod = ver.decode("utf-8", "replace"), mod.decode("utf-8", "replace")
    mods = []
    for ln in mod.split("\n"):
        f = ln.split("\t")
        if f[0] in ("mod", "dep") and len(f) >= 3:
            mods.append([f[0], f[1], f[2]])
        elif f[0] == "=>" and mods:
            if len(f) >= 3 and f[2]:
                mods[-1][1:] = [f[1], f[2]]
            else:
                mods.pop()
    out = []
    for _, path, v in mods:
        v = v.removeprefix("v")
        if v != "(devel)" and _GO_PATH.fullmatch(path) and len(v) <= 100 and SAFE_VERSION.match(v):
            out.append((path, v))
    t = _GO_TOOLCHAIN.match(ver)
    stdlib = f"{t[1]}.{t[2]}.{t[3] or 0}" + (f"-{t[4]}.{t[5]}" if t and t[4] else "") if t else None
    return stdlib, out


def go_buildinfo_section(f, size):
    """(the first GO_BUILDINFO_MAX bytes of an ELF file's .go.buildinfo section, read_at), or None (not ELF, no such
    section, or headers that don't fit the file). read_at(address, length) reads at most GO_BUILDINFO_MAX bytes at a
    virtual address from the sections that hold file data, b"" when no one section holds them all (older Go's pointers).
    f is a binary file object, used again by read_at; every offset is checked against size."""
    head = f.read(64)
    if len(head) < 52 or head[:4] != b"\x7fELF" or head[4] not in (1, 2) or head[5] not in (1, 2):
        return None
    end = "little" if head[5] == 1 else "big"

    def u(b):
        return int.from_bytes(b, end)
    if head[4] == 2:
        if len(head) < 64:
            return None
        shoff, shentsize, shnum, shstrndx, ent = u(head[0x28:0x30]), u(head[0x3A:0x3C]), u(head[0x3C:0x3E]), u(head[0x3E:0x40]), 64
    else:
        shoff, shentsize, shnum, shstrndx, ent = u(head[0x20:0x24]), u(head[0x2E:0x30]), u(head[0x30:0x32]), u(head[0x32:0x34]), 40
    if shentsize != ent or not 0 < shnum <= 4096 or shstrndx >= shnum or shoff + shnum * ent > size:
        return None
    f.seek(shoff)
    table = f.read(shnum * ent)

    def section(k):  # (name offset, file offset, size, type, address)
        e = table[k * ent:(k + 1) * ent]
        if ent == 64:
            return u(e[0:4]), u(e[0x18:0x20]), u(e[0x20:0x28]), u(e[4:8]), u(e[0x10:0x18])
        return u(e[0:4]), u(e[0x10:0x14]), u(e[0x14:0x18]), u(e[4:8]), u(e[0x0C:0x10])
    _, stroff, strsize, _, _ = section(shstrndx)
    if stroff + min(strsize, 65536) > size:
        return None
    f.seek(stroff)
    names = f.read(min(strsize, 65536))
    mapped = [(a, o, z) for o, z, t, a in (section(k)[1:] for k in range(shnum)) if a and t != 8 and o + z <= size]  # 8: NOBITS (.bss)

    def read_at(addr, n):
        if n > GO_BUILDINFO_MAX:
            return b""
        for a, o, z in mapped:
            if a <= addr and addr + n <= a + z:
                f.seek(o + addr - a)
                return f.read(n)
        return b""
    for k in range(shnum):
        name, off, sz, _, _ = section(k)
        if names[name:name + 14] == b".go.buildinfo\0" and off + 32 <= size:
            f.seek(off)
            return f.read(min(sz, GO_BUILDINFO_MAX)), read_at
    return None


def _zip_too_big(f, size):
    """Whether a zip's central directory is larger than ZIP_MAX_DIRECTORY (zipfile reads and parses it whole). It asks
    zipfile's own end-record reader, so the size checked is the one zipfile will use, zip64 included: a backwards search of
    our own could be shown another record (security audit). False when there is no end record: zipfile refuses the file."""
    try:
        rec = zipfile._EndRecData(f)  # private, but in every CPython since 2.x; its absence refuses every jar rather than none
    except AttributeError:
        return True
    except (OSError, zipfile.BadZipFile, ValueError, OverflowError):
        return False
    finally:
        f.seek(0)
    return bool(rec) and rec[zipfile._ECD_SIZE] > ZIP_MAX_DIRECTORY


def _zip_read(z, info, cap):
    """An entry's bytes; None past cap or compressed with anything but deflate, which zipfile doesn't bound before Python 3.15.
    The read asks for a number: without one, zipfile expands the whole entry and only then cuts it to its declared size."""
    if info.file_size > cap or info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
        return None
    with z.open(info) as f:
        return f.read(info.file_size + 1)  # one more than declared, so the end is reached and the checksum compared


def container_owned(root, budget=None):
    """(owned(path), problem or None): whether a path in the image was installed by its own package manager, which its
    OS package list already judges (DECISIONS 156). apk's F:/R: lines, else dpkg's info/*.list files, else for rpm (whose
    lists live in header blobs) its usual trees. /bin, /sbin and /lib paths count under /usr too (merged /usr)."""
    owned, rpm = set(), False

    def add(p):
        owned.add(p)
        if p.startswith(("/bin/", "/sbin/", "/lib/", "/lib32/", "/lib64/", "/libx32/")):
            owned.add("/usr" + p)
        if len(owned) > CONTAINER_OWNED_MAX:
            raise ContainerReadError(f"more than {CONTAINER_OWNED_MAX:,} paths, more than any real image")
    try:
        if root.exists(APK_DB):
            d = ""
            for ln in io.StringIO(root.read(APK_DB).decode("utf-8", "replace")):  # a line at a time: add() stops it past the cap (security audit)
                ln = ln.rstrip("\r\n")
                if ln.startswith("F:"):
                    d = "/" + ln[2:].strip()
                    add(d)
                elif ln.startswith("R:"):
                    add(f"{d}/{ln[2:].strip()}")
        elif root.exists(DPKG_INFO):
            total, names = 0, [n for n in root.listdir(DPKG_INFO) if n.endswith(".list")]
            if len(names) > CONTAINER_MAX_PACKAGES:
                raise ContainerReadError(f"more than {CONTAINER_MAX_PACKAGES:,} file lists, more than any real image")
            for n in names:
                if budget is not None and budget.late():
                    raise ContainerReadError("the walk's time budget ran out reading them")
                data = root.read(f"{DPKG_INFO}/{n}")
                total += len(data)
                if total > CONTAINER_READ_MAX:
                    raise ContainerReadError(f"{DPKG_INFO}: larger than {CONTAINER_READ_MAX // (1024 * 1024)} MB in all")
                for ln in io.StringIO(data.decode("utf-8", "replace")):  # a line at a time: add() stops it past the cap
                    add(ln.rstrip("\r\n"))
        else:
            rpm = any(root.exists(p) for p in (*RPM_SQLITE, *RPM_UNREAD))
    except (OSError, ContainerReadError) as e:  # without the list, the base image's packages would be judged twice: say so
        problem = f"the package manager's file list couldn't be read: {e if isinstance(e, ContainerReadError) else e.strerror or e}"
        return (lambda p: p in owned or p + "/package.json" in owned), problem
    if rpm:
        return (lambda p: bool(RPM_TREES.match(p + "/") or GO_RPM_TREES.match(p))), None
    return (lambda p: p in owned or p + "/package.json" in owned), None


def _read_head(fd, n):
    """Up to n bytes from the start of a descriptor, which is closed."""
    try:
        chunks, size = [], 0
        while size < n:
            b = os.read(fd, min(1 << 20, n - size))
            if not b:
                break
            chunks.append(b)
            size += len(b)
        return b"".join(chunks)
    finally:
        os.close(fd)


JAVA_ARCHIVES = (".jar", ".war", ".ear", ".hpi", ".jpi")  # Jenkins plugins (.hpi, .jpi) are jars of jars too
JAR_NESTING = 2  # archives inside an archive: a war's jars, and a war's Jenkins plugins' jars (found on the real run)


def _jar_tree(z, where, out, budget, depth=0):
    """pom.properties in an open archive and in the archives nested in it, JAR_NESTING levels deep, each nested one at most
    MAX_NESTED bytes and its central directory checked first; one nested archive that can't be read is skipped."""
    _poms(z, where, out, budget)
    if depth >= JAR_NESTING:
        return
    for inner in z.infolist():
        if inner.filename.lower().endswith(JAVA_ARCHIVES) and not budget.spent():
            try:
                if (got := _zip_read(z, inner, MAX_NESTED)) is None:
                    continue
                data = io.BytesIO(got)
                if not _zip_too_big(data, len(got)):  # not getbuffer(), which copies all of it
                    with zipfile.ZipFile(data) as zz:
                        _jar_tree(zz, f"{where}!/{inner.filename}"[-1000:], out, budget, depth + 1)  # a name can be 64 KB, and is kept per package
            except Exception:  # noqa: BLE001, S112 — a crafted nested archive is that archive unread, not its parent
                continue


def _container_jar(root, dfd, name, where, out, budget):
    """Maven coordinates from one Java archive (JAVA_ARCHIVES) and the archives nested in it; False if it couldn't be read.
    A FIFO, device or link named like one is skipped (None from open_file), so it's True with nothing found."""
    try:
        fd = root.open_file(dfd, name, CONTAINER_JAR_MAX)
    except ContainerReadError:  # past the size cap: this jar unread, the walk goes on (security audit)
        return False
    if fd is None:
        return True
    try:
        with os.fdopen(fd, "rb") as f:
            if _zip_too_big(f, os.fstat(f.fileno()).st_size):
                return False
            with zipfile.ZipFile(f) as z:
                _jar_tree(z, where, out, budget)
        return True
    except Exception:  # noqa: BLE001 — a crafted archive can raise anything from zipfile or zlib; it's one file unread
        return False


def _container_go(root, dfd, name, where, out):
    """Go modules and the toolchain (`stdlib`) of one executable; None if it isn't a Go binary, False if it is one whose
    build information we can't read (its pointers don't resolve, or it isn't laid out as Go writes it)."""
    fd = root.open_file(dfd, name)
    if fd is None:
        return None
    try:
        with os.fdopen(fd, "rb") as f:
            found = go_buildinfo_section(f, os.fstat(f.fileno()).st_size)
            got = parse_go_buildinfo(*found) if found else None  # inside: read_at reads the file
    except Exception:  # noqa: BLE001 — a crafted ELF is one file unread, never the walk
        return False
    if found is None:
        return None
    if got is None:
        return False
    stdlib, mods = got
    for path, v in [*mods, *([("stdlib", stdlib)] if stdlib else [])]:
        out[("Go", path, v, where)] = None
    return True


def container_apps(root, budget=None, owned=None):
    """(application package rows, {collection line name: line}) from one walk of a container root (DECISIONS 155).

    Python: *.dist-info/METADATA and *.egg-info (folder or file) directly in site-packages or dist-packages. npm:
    node_modules/<name>/package.json and node_modules/@scope/<name>/package.json. Java: every .jar, .war and .ear, with one
    level of nested jars. Go: every executable ELF file's build information. What the image's package manager installed
    is left to it and counted as owned (container_owned). Rows are (ecosystem, name, version, source = location), sorted,
    at most CONTAINER_APPS_MAX; the walk's budget, folders too deep and folders or files that couldn't be read make the
    lines partial, never silently. Never raises for anything inside the container."""
    b = budget or _Budget(CONTAINER_WALK_SECONDS, CONTAINER_WALK_ENTRIES)
    b.deep, b.unread = getattr(b, "deep", 0), getattr(b, "unread", 0)
    is_owned, problem = owned or container_owned(root, b)
    out, unread = {}, dict.fromkeys(APP_LINES, 0)  # (ecosystem, name, version, location) -> None

    def keep(eco, path, got):
        if got:
            out[(eco, *got, path)] = None
        else:
            unread[eco] += 1

    def text(fd, limit):
        return _read_head(fd, limit).decode("utf-8", "replace") if fd is not None else ""
    try:
        for path, dfd, files in root.walk(b):
            parts = path.rsplit("/", 3)
            base, parent, grand = parts[-1], parts[-2] if len(parts) > 1 else "", parts[-3] if len(parts) > 2 else ""
            if parent in ("site-packages", "dist-packages") and base.endswith((".dist-info", ".egg-info")) and not is_owned(path):
                meta = "METADATA" if base.endswith(".dist-info") else "PKG-INFO"
                keep("PyPI", path, parse_dist_meta(text(root.open_file(dfd, meta), MAX_METADATA)) if meta in files else None)
            if "package.json" in files and not base.startswith((".", "@")) and not is_owned(path) and (
                    parent == "node_modules" or (parent.startswith("@") and grand == "node_modules")):
                try:
                    keep("npm", path, parse_package_json(text(root.open_file(dfd, "package.json", MAX_PACKAGE_JSON), MAX_PACKAGE_JSON + 1)))
                except ContainerReadError:
                    unread["npm"] += 1
            for n in files:
                if b.late() or len(out) > CONTAINER_APPS_MAX:  # per file, not per folder: hard links make one folder endless (security audit)
                    break
                where, low = f"{path.rstrip('/')}/{n}", n.lower()
                if is_owned(where):
                    continue
                if base in ("site-packages", "dist-packages") and n.endswith(".egg-info"):
                    fd = root.open_file(dfd, n)
                    if fd is not None:  # a link or FIFO named like one isn't a package
                        keep("PyPI", where, parse_dist_meta(text(fd, MAX_METADATA)))
                elif low.endswith(JAVA_ARCHIVES):
                    jars = {}
                    if not _container_jar(root, dfd, n, where, jars, b):
                        unread["Maven"] += 1
                    out.update(dict.fromkeys(("Maven", *k) for k in jars))
                elif not low.endswith(_NOT_BINARY):
                    try:
                        s = os.stat(n, dir_fd=dfd, follow_symlinks=False)
                    except OSError:
                        continue
                    if stat.S_ISREG(s.st_mode) and s.st_mode & 0o111 and s.st_size >= 1024 and _container_go(root, dfd, n, where, out) is False:
                        unread["Go"] += 1
            if len(out) > CONTAINER_APPS_MAX:
                b.stopped = f"stopped at {CONTAINER_APPS_MAX:,} packages (budget)"
            if b.stopped:
                break
    except (OSError, ContainerReadError) as e:  # the root itself went away mid-walk: what was read stands, partial
        b.stopped = b.stopped or f"walk stopped: {e if isinstance(e, ContainerReadError) else e.strerror or e}"
    if b.stopped and not b.stopped.startswith(("stopped at", "walk stopped")):  # _Budget's words carry seconds and counts
        b.stopped = (f"stopped at its {CONTAINER_WALK_ENTRIES:,}-entry budget" if b.n > CONTAINER_WALK_ENTRIES
                     else "stopped at its time budget")
    rows = {(e, n, v, _where(w)): None for e, n, v, w in sorted(out)}
    rows = [{"ecosystem": e, "name": n, "version": v, "source": w} for e, n, v, w in rows][:CONTAINER_APPS_MAX]
    said = [*([problem] if problem else []), *([f"{b.deep} folders deeper than {CONTAINER_WALK_DEPTH} levels not read"] if b.deep else []),
            *([f"{b.unread} folders couldn't be listed"] if b.unread else [])]
    lines = {line: _app_line(sum(r["ecosystem"] == eco for r in rows), unread[eco], b.stopped, said) for eco, line in APP_LINES.items()}
    return rows, lines


CONTAINER_RUNTIMES = ("docker", "podman")  # each asked through its own CLI, read-only: ps and inspect (DECISIONS 138)
CONTAINER_RUNTIME_DIRS = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin"  # systemd's PATH and snap's: cron's is shorter
CONTAINER_MAX = 128         # containers read per report; the rest wait for the next one
CONTAINER_SECONDS = 120     # the whole pass
CONTAINER_BODY_MAX = 8 * 1024 * 1024  # under the server's 10 MB request cap, with room for the JSON around it
_CONTAINER_ID = re.compile(r"^[0-9a-f]{64}\Z")
_IMAGE_ID = re.compile(r"^(?:sha256:)?([0-9a-f]{64})\Z")  # Docker says "sha256:<id>", Podman the bare id: the same digest


def _last_line(err):
    return (err.strip().splitlines() or [""])[-1][:200]


CONTAINER_LISTED_MAX = 4096  # ids one runtime's listing may carry, as the server's own cap


def list_containers(runtime, query=_query):
    """(running containers, problem or None, every running container's id or None) from one runtime's CLI.

    `ps -q --no-trunc` names them and one `inspect --type container` describes them: id, name, PID, image id and reference.
    A container that stopped in between is left out (it isn't running); anything else unexpected (the CLI failing,
    unreadable output, an entry without a PID or image id) is a problem. The third value is the whole `ps` listing, which the
    server takes as proof of which containers stopped (DECISIONS 140): None unless `ps` answered with nothing but ids."""
    rc, out, err = query([runtime, "ps", "-q", "--no-trunc"], timeout=60)
    if rc != 0:
        return [], f"{runtime} ps " + ("couldn't run" if rc is None else f"exited {rc}") + (f": {_last_line(err)}" if err.strip() else ""), None
    listed = [x.strip() for x in out.splitlines() if x.strip()]
    ids = [x for x in listed if _CONTAINER_ID.match(x)]
    problems = [f"{len(listed) - len(ids)} unreadable container ids"] if len(ids) != len(listed) else []
    whole = ids if not problems and len(ids) <= CONTAINER_LISTED_MAX else None
    if not ids:
        return [], "; ".join(problems) or None, whole
    rc, out, err = query([runtime, "inspect", "--type", "container", *ids[:CONTAINER_LISTED_MAX]], timeout=60)
    try:
        items = json.loads(out) if out.strip() else []
    except ValueError:
        return [], f"{runtime} inspect: unreadable output", whole
    found = []
    for it in items if isinstance(items, list) else []:
        state = it.get("State") if isinstance(it, dict) and isinstance(it.get("State"), dict) else {}
        if state.get("Running") is not True:  # stopped since ps: not running, so not a problem
            continue
        cid, pid = it.get("Id"), state.get("Pid")
        m = _IMAGE_ID.match(str(it.get("Image") or ""))
        ref = (it.get("Config") or {}).get("Image") if isinstance(it.get("Config"), dict) else None
        if not (isinstance(cid, str) and _CONTAINER_ID.match(cid) and type(pid) is int and pid > 0 and m):
            problems.append(f"{runtime} described a container without its id, PID or image")
            continue
        found.append({"id": cid, "name": str(it.get("Name") or "").lstrip("/")[:255], "runtime": runtime, "pid": pid,
                      "image_id": "sha256:" + m[1], "ref": str(ref or it.get("ImageName") or "")[:255]})
    if rc != 0 and not found and ids:  # one that vanished makes inspect exit non-zero; one that answered nothing at all is a failure
        problems.append(f"{runtime} inspect " + ("couldn't run" if rc is None else f"exited {rc}") + (f": {_last_line(err)}" if err.strip() else ""))
    return found, "; ".join(problems)[:300] or None, whole


# Kubernetes nodes (DECISIONS 158): the node's own crictl, through its own configured endpoint, read-only (version, ps,
# inspect, images); never a socket of ours and never the Kubernetes API.
CRI_RUNTIMES = {"containerd": "containerd", "cri-o": "crio"}  # crictl's RuntimeName -> its daemon, for "installed nowhere"
CRI_INSPECT_MAX = 512  # containers described per report: CRI-O's inspect is ~30 KB each, and a node runs 110 pods by default
_DIGEST = re.compile(r"^(?:sha256:)?([0-9a-f]{64})\Z")


def _json_values(text):
    """Every JSON value in text, one after another (crictl prints one object per container), lists flattened."""
    dec, i, out = json.JSONDecoder(), 0, []
    text = text.strip()
    while i < len(text):
        v, i = dec.raw_decode(text, i)
        out += v if isinstance(v, list) else [v]
        while i < len(text) and text[i].isspace():
            i += 1
    return out


def _failed(what, rc, err):
    return f"crictl {what} " + ("couldn't run" if rc is None else f"exited {rc}") + (f": {_last_line(err)}" if err.strip() else "")


def _cri_entry(it, runtime, by_name, problems):
    """One running container from one `crictl inspect` object, or None (stopped since ps, which isn't a problem; anything
    unexpected is, and is added to problems). by_name maps the tags and registry digests `crictl images` gave to image ids."""
    st = it.get("status") if isinstance(it, dict) and isinstance(it.get("status"), dict) else {}
    if st.get("state") != "CONTAINER_RUNNING":
        return None
    info = it.get("info") if isinstance(it.get("info"), dict) else {}
    spec = st.get("image") if isinstance(st.get("image"), dict) else {}
    labels = st.get("labels") if isinstance(st.get("labels"), dict) else {}
    cid, pid = st.get("id"), info.get("pid")
    image_id = None
    for c in (st.get("imageId"), st.get("imageRef"), spec.get("image")):  # the running image's digest before a tag that may have moved
        d = _DIGEST.match(str(c or ""))
        image_id = image_id or ("sha256:" + d[1] if d else by_name.get(str(c or "")))
    if not (isinstance(cid, str) and _CONTAINER_ID.match(cid) and type(pid) is int and pid > 0 and image_id):
        problems.append("crictl described a container without its id, PID or image")
        return None
    k8s = [str(labels.get(f"io.kubernetes.{k}") or "") for k in ("pod.namespace", "pod.name", "container.name")]
    name = "/".join(k8s) if all(k8s) else str((st.get("metadata") or {}).get("name") or "")
    ref = spec.get("userSpecifiedImage") or ("" if _DIGEST.match(str(spec.get("image") or "")) else spec.get("image")) or st.get("imageRef")
    return {"id": cid, "name": name[:255], "runtime": runtime, "pid": pid, "image_id": image_id, "ref": str(ref or "")[:255]}


def list_cri(query=_query):
    """(runtime, running containers, problem or None, every running container's id or None) from the node's crictl.

    The runtime is crictl's RuntimeName (containerd or cri-o; anything else, such as cri-dockerd's Docker, is read through
    its own CLI or not at all). Each container's image id is the image config's digest, as Docker and Podman report it:
    crictl names the image by tag and registry digest, so one `crictl images` maps those to it. The name is
    namespace/pod/container from the kubelet's labels. The id list is the whole listing, as list_containers'."""
    rc, out, err = query(["crictl", "version"], timeout=60)
    m = re.search(r"^RuntimeName:\s*(\S+)", out or "", re.M)
    if rc != 0 or not m:
        return None, [], _failed("version", rc, err) if rc != 0 else "crictl version: no runtime name", None
    runtime = m[1].lower()
    if runtime not in CRI_RUNTIMES:
        return None, [], f"crictl talks to {runtime[:40]}, whose containers aren't read through crictl", None
    rc, out, err = query(["crictl", "ps", "-q", "--state", "running"], timeout=60)
    if rc != 0:
        return runtime, [], _failed("ps", rc, err), None
    listed = [x.strip() for x in out.splitlines() if x.strip()]
    ids = [x for x in listed if _CONTAINER_ID.match(x)]
    problems = [f"{len(listed) - len(ids)} unreadable container ids"] if len(ids) != len(listed) else []
    whole = ids if not problems and len(ids) <= CONTAINER_LISTED_MAX else None
    if not ids:
        return runtime, [], "; ".join(problems) or None, whole
    if len(ids) > CRI_INSPECT_MAX:
        problems.append(f"{len(ids) - CRI_INSPECT_MAX} more containers than one report describes ({CRI_INSPECT_MAX})")
    rc, out, err = query(["crictl", "inspect", "-o", "json", *ids[:CRI_INSPECT_MAX]], timeout=120)
    irc, iout, ierr = query(["crictl", "images", "-o", "json"], timeout=60)
    try:
        items = _json_values(out)
        imgs = (_json_values(iout) or [{}])[0].get("images") or [] if irc == 0 else []
    except (ValueError, AttributeError):
        return runtime, [], "crictl: unreadable output", whole
    by_name = {}
    for im in imgs if isinstance(imgs, list) else []:
        d = _DIGEST.match(str(im.get("id") or "")) if isinstance(im, dict) else None
        if d:
            for n in [*(im.get("repoTags") or []), *(im.get("repoDigests") or [])]:
                by_name.setdefault(str(n), "sha256:" + d[1])
    if rc != 0:  # crictl stops at the first id it can't describe (cri-tools' resourceStatus): ask for the rest one at a time
        seen = {it["status"].get("id") for it in items if isinstance(it, dict) and isinstance(it.get("status"), dict)}
        for cid in [x for x in ids[:CRI_INSPECT_MAX] if x not in seen]:
            orc, oout, oerr = query(["crictl", "inspect", "-o", "json", cid], timeout=60)
            try:
                more = _json_values(oout) if orc == 0 else []
            except ValueError:
                more = []
            if more:
                items += more
            elif "not found" not in oerr.lower() and "notfound" not in oerr.lower():  # removed meanwhile: not running, not a problem
                problems.append(_failed("inspect", orc, oerr))
    found = [c for c in (_cri_entry(it, runtime, by_name, problems) for it in items) if c]
    if irc != 0:
        problems.append(_failed("images", irc, ierr))
    return runtime, found, "; ".join(problems)[:300] or None, whole


def containers(query=_query, which=shutil.which, root_of=ContainerRoot.of_pid, read=read_container, clock=time.monotonic, euid=None,
               apps=True, read_apps=container_apps):
    """The body for POST /api/agent/containers: each running container's image and what is installed in it.

    Containers of one image with the same contents are read and sent once, listed together. `listed` carries each runtime's
    whole `ps` listing, so the server can take a container missing from its own runtime's listing as stopped (DECISIONS
    140) however many were read; a runtime installed nowhere lists none, so a host that dropped Docker for Podman closes
    Docker's. `complete` says every runtime answered and every container was read. Budgets
    (CONTAINER_MAX, CONTAINER_SECONDS, CONTAINER_BODY_MAX) end the pass early, never silently; an image that would carry
    the body past its budget is left out. `line` is the host inventory's collection line for it."""
    start = clock()
    if (os.geteuid() if euid is None else euid) != 0:
        why = "the agent isn't running as root, so it can't read containers"
        return {"v": 1, "complete": False, "runtimes": {}, "listed": {}, "images": [], "error": why, "line": _source(0, why, failed=True)}
    runtimes, whole, listed, problems = {}, {}, {}, []
    for rt in CONTAINER_RUNTIMES:
        if which(rt):
            found, problem, ids = list_containers(rt, query)
            runtimes[rt] = _source(len(found), problem, failed=bool(problem and not found))
            if ids is not None:
                whole[rt] = ids
            for c in found:
                listed.setdefault(c["id"], c)  # podman-docker answers as docker too: one container, once
        elif not which(rt, path=CONTAINER_RUNTIME_DIRS):  # not installed at all: the containers it ran have stopped
            whole[rt] = []
    if which("crictl"):
        rt, found, problem, ids = list_cri(query)
        runtimes[rt or "crictl"] = _source(len(found), problem, failed=bool(problem and not found))
        if rt and ids is not None:
            whole[rt] = ids
        for c in found:
            listed.setdefault(c["id"], c)
    elif not which("crictl", path=CONTAINER_RUNTIME_DIRS):  # no crictl anywhere: a runtime that isn't installed either runs nothing
        whole.update({rt: [] for rt, daemon in CRI_RUNTIMES.items() if not which(daemon, path=CONTAINER_RUNTIME_DIRS)})
    complete = all(r["state"] == "ok" for r in runtimes.values())
    images, size, own = {}, 0, os.stat("/proc/self/ns/mnt").st_ino if listed else None
    todo = sorted(listed.values(), key=lambda c: (c["image_id"], c["id"]))
    if len(todo) > CONTAINER_MAX:
        problems.append(f"{len(todo) - CONTAINER_MAX} more containers than one report reads ({CONTAINER_MAX})")
        todo = todo[:CONTAINER_MAX]
    for i, c in enumerate(todo):
        if clock() - start > CONTAINER_SECONDS:
            problems.append(f"{len(todo) - i} containers not read: the pass reached its time budget")
            break
        try:
            root = root_of(c["pid"], own, c["id"])
        except (OSError, ContainerReadError):
            problems.append(f"container {c['name'] or c['id'][:12]} stopped before it was read")
            continue
        try:
            got = read(root)
            key = hashlib.sha256(json.dumps([c["image_id"], got["ecosystem"], got["packages"]], sort_keys=True).encode()).hexdigest()
            img = images.get(key)
            if img is None:  # one walk per image: its replicas share its files (DECISIONS 156)
                if apps:
                    budget = _Budget(max(1, min(CONTAINER_WALK_SECONDS, CONTAINER_SECONDS - (clock() - start))), CONTAINER_WALK_ENTRIES)
                    rows, lines = read_apps(root, budget)
                else:
                    rows, lines = [], {line: {"state": "off", "count": 0} for line in APP_LINES.values()}
                got = {**got, "apps": rows, "collection": {**got["collection"], "sources": {**got["collection"]["sources"], **lines}}}
        finally:
            root.close()
        if img is None:
            img = {"image_id": c["image_id"], "ref": c["ref"], **got, "containers": []}
            cost = len(json.dumps(img))
            if size + cost > CONTAINER_BODY_MAX:  # left out whole, never cut: the server's cap would refuse the whole report
                problems.append(f"container {c['name'] or c['id'][:12]} not sent: the report reached its size budget")
                continue
            images[key], size = img, size + cost
        img["containers"].append({"id": c["id"], "name": c["name"], "runtime": c["runtime"]})
        size += 200  # one container's entry, generously
    complete = complete and not problems
    said = [f"{name}: {r['error']}" for name, r in runtimes.items() if r.get("error")] + problems
    n = sum(len(img["containers"]) for img in images.values())
    return {"v": 1, "complete": complete, "runtimes": runtimes, "listed": whole, "images": list(images.values()),
            "error": "; ".join(said)[:300] or None, "line": _source(n, "; ".join(said) or None)}


def safe_containers(read=None, apps=True):
    """containers(), but an error it didn't expect becomes a failed body: the host's own inventory goes out regardless.
    apps False is the host's local opt-out from reading applications inside containers (DECISIONS 155)."""
    try:
        return containers(apps=apps) if read is None else read()
    except Exception as e:  # noqa: BLE001 — anything at all: a container must never cost the host its report
        why = f"containers not read: {type(e).__name__}: {e}"[:300]
        return {"v": 1, "complete": False, "runtimes": {}, "listed": {}, "images": [], "error": why, "line": _source(0, why, failed=True)}


# ---- runtime (DECISIONS 161) ---------------------------------------------------------------------------------------
# What runs, read from /proc at each report: each program's executable and mapped files (what it has loaded), the ones
# replaced on disk since it started (what a restart would change) and its listening sockets, matched to installed
# packages by the package manager's own file lists. Process names, file names and cgroup paths are chosen by users, so
# each is bounded and sanitised. A command line is read only to see which script an interpreter runs, matched here and
# never sent; environments are never read.

RUNTIME_PROCESSES = 4096            # processes read per report; a busy host runs a few hundred
RUNTIME_MAPS_MAX = 4 * 1024 * 1024  # one process's /proc/<pid>/maps; a JVM's is under 1 MB
RUNTIME_FDS = 65536                 # descriptors looked at per process; a database server holds a few thousand
RUNTIME_FDS_TOTAL = 262144          # and in all: one user's processes full of descriptors can't spend the pass (security audit)
RUNTIME_PATHS = 2_000_000           # file-list paths streamed; a big host lists a few hundred thousand
RUNTIME_SECONDS = 20                # the whole pass
RUNTIME_PROGRAMS = 1024             # programs sent
RUNTIME_LOADS = 100_000             # (program, package) pairs sent in all, about 2 MB of JSON
RUNTIME_ELF_CHECKS = 20_000         # executables whose first four bytes are read to tell a package that ships native code
RUNTIME_CMDLINE_MAX = 64 * 1024
_RT_LISTEN, _RT_USERS = 32, 8       # kept per program
_RT_NAME = re.compile(r"[^A-Za-z0-9._@:+() -]")
_RT_UNIT = re.compile(r"[A-Za-z0-9:_.\\@-]{1,200}\.service")
_RT_SO = re.compile(r"\.so(?:\.\d[\d.]*)?\Z")
_RT_BIN = re.compile(r"/(?:s?bin|libexec)/[^/]+\Z")
_RT_RPM_TMP = re.compile(r";[0-9a-f]{8,}\Z")  # rpm renames a file it replaces to <name>;<hex> just before unlinking it
_RT_INTERPRETER = re.compile(r"(?:python|perl|ruby|node|nodejs|php|bash|dash|sh|java)[0-9.]*\Z")
_RT_ARCHIVES = (".jar", ".war", ".ear")
_RT_ARCHIVES_GONE = tuple(a + " (deleted)" for a in _RT_ARCHIVES)
_RT_MERGED = ("/bin/", "/sbin/", "/lib/", "/lib32/", "/lib64/", "/libx32/")  # merged /usr: the kernel names the file under /usr
RPM_FILES = ["rpm", "-qa", "--qf", "[%{=NAME}\t%{FILENAMES}\n]"]
# Services a fix never restarts, even when they run a replaced copy (DECISIONS 163, 164): the system manager's own, D-Bus, the
# login and display managers, terminals, users' sessions, networking (a restart can cut the machine off mid-job), clusters (a
# restart moves resources or fences the node), container runtimes and virtualisation (a restart stops what runs under them),
# auditd (it refuses a manual stop), and this agent. needrestart's list, plus these; units that refuse a manual stop or that a
# socket starts per connection are left too, whatever their name.
RESTART_NEVER = re.compile(r"(?:systemd-.*|dbus.*|getty@.*|serial-getty@.*|console-getty|container-getty@.*|user@.*|user-runtime-dir@.*|elogind"
                           r"|(?:gdm|gdm3|kdm|nodm|sddm|wdm|xdm|lightdm|slim|lxdm|display-manager)"
                           r"|network.*|NetworkManager.*|ModemManager|wpa_supplicant.*|iwd|openvpn.*|wg-quick@.*|(?:open|free|libre|strong)swan.*"
                           r"|ifup@.*|ifupdown.*|wicked.*|dhcpcd.*|dhclient.*|connman.*|ovs-vswitchd|ovsdb-server|openvswitch.*|tailscaled|zerotier-one"
                           r"|bird.*|quagga|frr|tinc.*|bluetooth|corosync|pacemaker|sbd|keepalived"
                           r"|docker.*|containerd|crio|podman.*|kubelet|k3s.*|rke2.*|lxcfs|libvirt.*|virtlogd|virtlockd|xendomains"
                           r"|emergency|rescue|cloud-init.*|rc-local|unattended-upgrades|apt-daily.*|auditd|nimstead.*)\.service\Z")


def parse_maps(text):
    """(mapped, replaced): file paths in /proc/<pid>/maps text. A file-backed line has an inode other than 0 and a path that
    starts "/" (anonymous memory, the heap and the stack have neither). A path ending " (deleted)" was unlinked or replaced
    on disk after it was mapped; rpm's temporary "<name>;<hex>" is the file it replaced. The kernel writes a newline in a
    name as \\012, so a line is one mapping. No I/O."""
    mapped, replaced = set(), set()
    for ln in text.splitlines():
        f = ln.split(None, 5)
        if len(f) < 6 or f[4] == "0" or not f[5].startswith("/"):
            continue
        if f[5].endswith(" (deleted)"):
            replaced.add(_RT_RPM_TMP.sub("", f[5][:-10]))
        else:
            mapped.add(f[5])
    return mapped, replaced


def parse_cgroup_unit(text):
    """The systemd system service a process runs in, from /proc/<pid>/cgroup text (cgroup v2's "0::" line, else v1's
    name=systemd hierarchy), or None: under user.slice the names are the user's own choosing, and a scope (a session, a
    container) or init.scope is not a service. A service's own sub-cgroups count as the service. No I/O."""
    found = {}
    for ln in text.splitlines():
        hid, _, rest = ln.partition(":")
        ctl, _, path = rest.partition(":")
        if hid == "0" and ctl == "":
            found.setdefault("v2", path)
        elif ctl == "name=systemd":
            found.setdefault("v1", path)
    path = next((p for p in (found.get("v2"), found.get("v1")) if p and p != "/"), "")
    parts = path.strip("/").split("/")
    if parts[0] != "system.slice":
        return None
    unit = next((p for p in parts[1:] if not p.endswith(".slice")), "")
    return unit if _RT_UNIT.fullmatch(unit) else None


def parse_net(text, proto):
    """[(address, inode)] for the listening sockets in /proc/net/<proto> text (proto: tcp, tcp6, udp or udp6): TCP in LISTEN,
    UDP bound and unconnected. The address reads "0.0.0.0:443/tcp" or "[::1]:53/udp". Lines that don't parse are skipped.
    No I/O."""
    out = []
    for ln in text.splitlines()[1:]:
        f = ln.split()
        if len(f) < 10:
            continue
        local, remote, st, inode = f[1], f[2], f[3], f[9]
        if (st != "0A") if proto.startswith("tcp") else (st != "07" or not remote.endswith(":0000")):
            continue
        try:
            host, port = local.split(":")
            raw, port = bytes.fromhex(host), int(port, 16)
            if len(raw) == 4:
                ip = ipaddress.IPv4Address(raw[::-1])  # one 32-bit word in the host's (little-endian) order
            elif len(raw) == 16:
                ip = ipaddress.IPv6Address(b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4)))
            else:
                continue
        except ValueError:
            continue
        if port and inode.isdigit() and inode != "0":
            where = str(ip) if ip.version == 4 else f"[{ip.compressed}]"
            out.append((f"{where}:{port}/{proto[:3]}", int(inode)))
    return out


def package_files(query=_query, which=shutil.which, dpkg_info=None, apk_db=APK_DB):
    """Yield (package, path) from the package manager's own file lists, in package_db's order: apk's installed database,
    dpkg's info/*.list files (the architecture suffix dropped, as dpkg-query names packages), else rpm's FILENAMES. Raises
    OSError or AgentError when the list can't be read."""
    dpkg_info = dpkg_info or DPKG_INFO  # defined with the remediation code, further down
    if os.path.exists(apk_db):
        with open(apk_db, encoding="utf-8", errors="replace") as f:
            pkg, d = None, ""
            for ln in f:
                ln = ln.rstrip("\n")
                if ln.startswith("P:"):
                    pkg, d = ln[2:], ""
                elif ln.startswith("F:"):
                    d = ln[2:].strip("/")
                elif ln.startswith("R:") and pkg:
                    yield pkg, f"/{d}/{ln[2:]}" if d else f"/{ln[2:]}"
    elif which("dpkg-query"):
        for n in sorted(os.listdir(dpkg_info)):
            if n.endswith(".list"):
                with open(os.path.join(dpkg_info, n), encoding="utf-8", errors="replace") as f:
                    pkg = n[:-5].split(":")[0]
                    for ln in f:
                        yield pkg, ln.rstrip("\n")
    elif which("rpm"):
        rc, out, err = query(RPM_FILES)
        if rc != 0:
            raise AgentError(f"rpm exited {rc}: {(err.strip().splitlines() or [''])[-1]}"[:200])
        for ln in out.splitlines():
            name, _, path = ln.partition("\t")
            if path.startswith("/"):
                yield name, path
    else:
        raise AgentError("no package database found (dpkg, rpm or the apk database)")


def _so_names(path):
    """The shorter names a versioned shared object goes by, longest first (libz.so.1.3.1: libz.so.1.3, libz.so.1; never the
    bare libz.so, which a -dev package owns). An upgrade that renames the file leaves only these in the package's list, as
    links, so they name the package a replaced copy came from."""
    m = re.match(r"(.*\.so)((?:\.\d+)+)\Z", path)
    parts = m.group(2).split(".")[1:] if m else []
    return [m.group(1) + "".join("." + x for x in parts[:i]) for i in range(len(parts) - 1, 0, -1)]


def _is_elf(path):
    """Whether a regular file (never through a link, never blocking on a FIFO) starts with the ELF magic."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return False
    try:
        return stat.S_ISREG(os.fstat(fd).st_mode) and os.read(fd, 4) == b"\x7fELF"
    except OSError:
        return False
    finally:
        os.close(fd)


def runtime_owners(wanted, files, late=lambda: False, is_elf=_is_elf):
    """(owners, native, problem): owners maps each wanted path to the packages whose lists name it (a merged-/usr list path
    counts under /usr too); native is every package that ships native code: a shared object, or an ELF executable in a
    bin, sbin or libexec folder (only native code can be said not loaded: a Python module is read, not mapped). files
    yields (package, path). problem says why the stream stopped early, or is None."""
    owners, native, bins, n, problem = {}, set(), {}, 0, None
    try:
        for pkg, p in files:
            n += 1
            if n > RUNTIME_PATHS or (n % 4096 == 0 and late()):
                problem = (f"stopped at its file-list budget ({RUNTIME_PATHS:,} paths)" if n > RUNTIME_PATHS
                           else f"stopped at its time budget ({RUNTIME_SECONDS} s)")
                break
            for q in (p, "/usr" + p) if p.startswith(_RT_MERGED) else (p,):
                if q in wanted:
                    owners.setdefault(q, set()).add(pkg)
            if pkg not in native:
                if _RT_SO.search(p):
                    native.add(pkg)
                elif _RT_BIN.search(p) and len(bins.setdefault(pkg, [])) < 8:
                    bins[pkg].append(p)
    except (OSError, AgentError) as e:
        problem = f"the package manager's file list couldn't be read: {e.strerror if isinstance(e, OSError) and e.strerror else e}"[:200]
    checks = 0
    for pkg, paths in bins.items():
        for p in paths if pkg not in native else ():
            if checks >= RUNTIME_ELF_CHECKS:
                break
            checks += 1
            if is_elf(p):
                native.add(pkg)
                break
    return owners, native, problem


def _rt_read(path, cap):
    """Up to cap + 1 bytes of a /proc file (so a caller can tell it was cut), as text with bad bytes replaced."""
    with open(path, "rb") as f:
        return f.read(cap + 1).decode("utf-8", "replace")


def runtime_read(proc="/proc", files=None, euid=None, clock=time.monotonic, user_of=None, own_pid=None):
    """What runs on this host, as the inventory's `runtime` object: {"v", "state", "problem", "programs", "native",
    "other_roots"}. A program is a systemd system service, else a process's own short name; its processes merge into
    one entry with users, count, listen (addresses), loads (packages whose files it has mapped or runs, replaced copies
    included) and replaced (packages it runs a copy of that has since been replaced on disk). Processes under another root
    (containers, chroots) are counted, not read: their files are their image's. A service systemd sandboxes (PrivateTmp,
    ProtectSystem) has a mount namespace of its own over the host's root, so the root, not the namespace, is what's
    compared. The agent's own process and units are left out. Every budget stops the
    pass with the same words and a partial state: what was seen still counts, nothing is concluded from what wasn't.
    files yields (package, path) (package_files by default); user_of maps a uid to a name."""
    t0 = clock()
    late = lambda: clock() - t0 > RUNTIME_SECONDS  # noqa: E731
    euid = os.geteuid() if euid is None else euid
    own_pid = os.getpid() if own_pid is None else own_pid
    problems, other, unreadable, big = [], 0, 0, 0
    if euid != 0:
        problems.append("not run as root: other users' programs can't be read")
    if user_of is None:
        try:
            import pwd
            names = {}

            def user_of(uid):
                if uid not in names:
                    try:
                        names[uid] = pwd.getpwuid(uid).pw_name
                    except KeyError:
                        names[uid] = str(uid)
                return names[uid]
        except ImportError:
            user_of = str
    empty = {"v": 1, "programs": [], "native": [], "other_roots": 0}
    try:
        st = os.stat(f"{proc}/self/root")
        own = (st.st_dev, st.st_ino)
        own_ns = os.stat(f"{proc}/self/ns/mnt").st_ino
        pids = sorted(int(p) for p in os.listdir(proc) if p.isdigit())
    except OSError as e:
        return {**empty, "state": "failed", "problem": f"{proc} couldn't be read: {e.strerror or e}"[:300]}
    seen = []  # (program, unit, user, mapped, replaced, socket inodes)
    fds_left, n_read = RUNTIME_FDS_TOTAL, 0
    for pid in pids:
        if pid == own_pid:
            continue
        if late():
            problems.append(f"stopped at its time budget ({RUNTIME_SECONDS} s)")
            break
        d = f"{proc}/{pid}"
        try:
            try:
                exe = os.readlink(f"{d}/exe")
            except FileNotFoundError:
                continue  # a kernel thread, or a process that has just exited: not a process the budget counts (code review)
            if n_read >= RUNTIME_PROCESSES:
                problems.append(f"stopped at its process budget ({RUNTIME_PROCESSES:,} processes)")
                break
            st = os.stat(f"{d}/root")
            same_root, same_ns = (st.st_dev, st.st_ino) == own, os.stat(f"{d}/ns/mnt").st_ino == own_ns
            unit = parse_cgroup_unit(_rt_read(f"{d}/cgroup", 65536))
            # A container has a root and a mount namespace of its own: its files are its image's. A chroot (named -t) keeps the
            # host's namespace, so its mappings name host paths: read. A namespace of its own over the host's root is systemd's
            # sandboxing of a service (read) or a user's unshare, which can mount anything over a package's path (not believed)
            if not same_ns and (not same_root or not unit):
                other += 1
                continue
            if unit and unit.startswith("nimstead"):
                continue  # the agent's own run
            n_read += 1
            comm = _RT_NAME.sub("?", _rt_read(f"{d}/comm", 64).strip())[:64] or "?"
            uid = next((int(ln.split()[1]) for ln in _rt_read(f"{d}/status", 65536).splitlines() if ln.startswith("Uid:")), -1)
            text = _rt_read(f"{d}/maps", RUNTIME_MAPS_MAX)
            if len(text) > RUNTIME_MAPS_MAX:
                big += 1
                text = text[:text.rfind("\n", 0, RUNTIME_MAPS_MAX)]
            mapped, replaced = parse_maps(text)
            (replaced if exe.endswith(" (deleted)") else mapped).add(_RT_RPM_TMP.sub("", exe.removesuffix(" (deleted)")))
            socks = set()
            with os.scandir(f"{d}/fd") as it:
                for i, e in enumerate(it):
                    if i >= RUNTIME_FDS:
                        break
                    if fds_left <= 0:
                        problems.append(f"stopped at its descriptor budget ({RUNTIME_FDS_TOTAL:,} descriptors in all)")
                        break
                    fds_left -= 1
                    try:
                        t = os.readlink(e.path)
                    except OSError:
                        continue
                    if t.startswith("socket:["):
                        socks.add(int(t[8:-1]) if t[8:-1].isdigit() else 0)
                    elif t.endswith(_RT_ARCHIVES):
                        mapped.add(t)  # a JVM reads its jars through descriptors, not mappings
                    elif t.endswith(_RT_ARCHIVES_GONE):
                        replaced.add(t[:-10])
            if _RT_INTERPRETER.fullmatch(os.path.basename(exe.removesuffix(" (deleted)"))):
                with open(f"{d}/cmdline", "rb") as f:
                    args = f.read(RUNTIME_CMDLINE_MAX).split(b"\0")[1:4]
                script = next((a.decode("utf-8", "replace") for a in args if a.startswith(b"/")), None)
                if script:  # matched against the package lists here; never sent
                    mapped.add(script)
        except (FileNotFoundError, ProcessLookupError):
            continue  # exited while being read
        except OSError:
            unreadable += 1
            continue
        seen.append((unit or comm, bool(unit), user_of(uid) if uid >= 0 else "?", mapped, replaced, socks))
    if big:
        problems.append(f"a program's memory map was larger than {RUNTIME_MAPS_MAX // (1024 * 1024)} MB")
    if unreadable and euid == 0:
        problems.append("some programs couldn't be read")
    listening = collections.defaultdict(set)
    for t in ("tcp", "tcp6", "udp", "udp6"):
        try:
            for where, inode in parse_net(_rt_read(f"{proc}/net/{t}", 64 * 1024 * 1024), t):
                listening[inode].add(where)
        except OSError:
            pass  # IPv6 off: no tcp6 table
    gone_paths = set().union(*(r for _, _, _, _, r, _ in seen)) if seen else set()
    wanted = set().union(*(m for _, _, _, m, _, _ in seen), gone_paths, *(_so_names(p) for p in gone_paths)) if seen else set()
    t1 = clock()  # matching has its own time: a pass that spent its own can still say what it saw (security audit)
    owners, native, problem = runtime_owners(wanted, files if files is not None else package_files(), lambda: clock() - t1 > RUNTIME_SECONDS)
    if problem:
        problems.append(problem)
    for p in gone_paths:  # a replaced copy whose file was renamed by the upgrade: the package's own shorter name for it
        if p not in owners and (alias := next((q for q in _so_names(p) if q in owners), None)):
            owners[p] = owners[alias]
    programs = {}
    for name, unit, user, mapped, replaced, socks in seen:
        # a service and a process that names itself after it are two entries: a name alone can't steer a restart (security audit)
        g = programs.setdefault((name, unit), {"name": name, "unit": unit, "users": set(), "count": 0, "listen": set(), "loads": set(), "replaced": set()})
        g["count"] += 1
        g["users"].add(_RT_NAME.sub("?", user)[:32])
        g["listen"] |= {a for s in socks for a in listening.get(s, ())}
        gone = {pkg for p in replaced for pkg in owners.get(p, ())}
        g["loads"] |= {pkg for p in mapped for pkg in owners.get(p, ())} | gone
        g["replaced"] |= gone
    out, pairs = [], 0
    for g in sorted(programs.values(), key=lambda g: (g["name"], g["unit"]))[:RUNTIME_PROGRAMS]:
        loads = sorted(g["loads"])[:max(0, RUNTIME_LOADS - pairs)]
        pairs += len(loads)
        out.append({**g, "users": sorted(g["users"])[:_RT_USERS], "listen": sorted(g["listen"])[:_RT_LISTEN], "loads": loads,
                    "replaced": sorted(g["replaced"])})
    if len(programs) > RUNTIME_PROGRAMS or pairs >= RUNTIME_LOADS:
        problems.append(f"stopped at its size budget ({RUNTIME_PROGRAMS:,} programs, {RUNTIME_LOADS:,} loaded packages)")
    problems = list(dict.fromkeys(problems))  # each said once
    return {**empty, "state": "partial" if problems else "ok", **({"problem": "; ".join(problems)[:300]} if problems else {}),
            "programs": out, "native": sorted(native), "other_roots": other}


def safe_runtime(read=None):
    """runtime_read(), but an error it didn't expect becomes a failed read: the host's own inventory goes out regardless."""
    try:
        return runtime_read() if read is None else read()
    except Exception as e:  # noqa: BLE001 — anything at all: what runs must never cost the host its report
        return {"v": 1, "state": "failed", "problem": f"not read: {type(e).__name__}: {e}"[:300], "programs": [], "native": [], "other_roots": 0}


def with_runtime(inv, cfg):
    """Add the runtime read and its collection line to inventory inv on Linux; "runtime": false in the local configuration
    leaves it out (the server can't turn it back on). Windows sends neither (V2). Returns inv."""
    if MACOS:  # read from /proc: Linux only (tasks/spec-macos.md, V1)
        if isinstance((inv.get("collection") or {}).get("sources"), dict):
            inv["collection"]["sources"]["runtime"] = {"state": "off", "count": 0, "error": "not read on macOS"}
        return inv
    if os.name == "nt":
        return inv
    rt = safe_runtime() if cfg.get("runtime", True) else None
    if rt is not None:
        inv["runtime"] = rt
    if isinstance((inv.get("collection") or {}).get("sources"), dict):
        inv["collection"]["sources"]["runtime"] = (_source(len(rt["programs"]), rt.get("problem"), failed=rt["state"] == "failed")
                                                   if rt is not None else {"state": "off", "count": 0})
    return inv


# ---- access (DECISIONS 165) ----------------------------------------------------------------------------------------
# Who can get in and what they hold, for attack paths (tasks/spec-paths.md): sshd's effective settings, the accounts that
# matter and which of them equal root, files root runs that someone else can write, the private keys held and the public
# keys trusted (as SHA-256 fingerprints, exactly as ssh-keygen -l prints them) and which credential files exist. Homes are
# their owners' to fill, so a file there is opened without following links, must be a regular file owned by its account or
# root, and is read only up to its cap. A private key is read only as far as its public half; comments, forced commands
# and credential contents are never sent. Nothing found here is ever used: the agent signs in nowhere.

ACCESS_ACCOUNTS = 64                # accounts read; a server has a handful with homes
ACCESS_KEY_FILES = 16               # private key files looked at per account
ACCESS_KEY_BYTES = 64 * 1024        # one private key file: a 16,384-bit RSA key is under 13 KB
ACCESS_TRUSTED = 1000               # trusted keys per account
ACCESS_TRUSTED_TOTAL = 5000         # and in all, about 600 KB of JSON
ACCESS_KEYS_BYTES = 1024 * 1024     # one authorized_keys file
ACCESS_ROOT_RUN = 512               # files root runs, checked for who else can write them
ACCESS_WRITABLE = 50                # writable ones sent
ACCESS_SUDO = 32                    # accounts asked about with sudo -l
ACCESS_SUDO_SECONDS = 3             # each: -n never waits for a password, but PAM or a directory can be slow
ACCESS_SECONDS = 10                 # the whole pass
ACCESS_FROM = 16                    # from= patterns read per key, each at most 64 characters; a line with more isn't counted
ACCESS_HELD = 256                   # private keys sent
ACCESS_CREDS = 100                  # credential files named
ACCESS_GROUPS = 64                  # groups per account
ACCESS_LISTED = 64                  # files read from a cron or sshd_config.d folder
ACCESS_SSH_ENTRIES = 256            # entries listed in one ~/.ssh: a user can fill theirs (security audit)
ROOT_EQUIVALENT = ("docker", "lxd", "incus-admin", "disk")  # a member runs as root at will (a container, the raw disk)
SSHD_SETTINGS = ("permitrootlogin", "pubkeyauthentication", "passwordauthentication", "kbdinteractiveauthentication",
                 "permitemptypasswords", "authorizedkeysfile", "authorizedkeyscommand", "allowusers", "denyusers", "allowgroups",
                 "denygroups", "port", "listenaddress", "strictmodes", "usepam", "authenticationmethods", "forcecommand")
_SSHD_LISTS = ("authorizedkeysfile", "allowusers", "denyusers", "allowgroups", "denygroups", "port", "listenaddress", "authenticationmethods")
KEY_TYPES = ("ssh-ed25519", "ssh-rsa", "ssh-dss", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
             "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com")
# signature names sshd also takes as a key line's type (security audit); short names like ED25519 it refuses (ssh-keygen -l)
KEY_ALIASES = {"rsa-sha2-256": "ssh-rsa", "rsa-sha2-512": "ssh-rsa",
               "webauthn-sk-ecdsa-sha2-nistp256@openssh.com": "sk-ecdsa-sha2-nistp256@openssh.com"}
_KEY_FIELDS = re.compile(r"[ \t]+")  # sshd splits a key line's fields on spaces and tabs alone
_ACCESS_NAME = re.compile(r"[^A-Za-z0-9._@+-]")


def ssh_fingerprint(blob):
    """SHA256:<base64, no padding> of a public key blob, as ssh-keygen -l prints it. No I/O."""
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def _ssh_string(buf, at):
    """(bytes, next offset) of an SSH wire string at buf[at:], or raise ValueError past the end."""
    if at + 4 > len(buf):
        raise ValueError("short")
    n = int.from_bytes(buf[at:at + 4], "big")
    if n > len(buf) - at - 4:
        raise ValueError("short")
    return buf[at + 4:at + 4 + n], at + 4 + n


def _blob_type(blob):
    kind, _ = _ssh_string(blob, 0)
    return kind.decode("ascii")


def parse_private_key(data):
    """{"type", "fp", "passphrase", "format"} for a private key file's bytes, or None when it isn't one.

    OpenSSH's own format stores the public key unencrypted before the private part, so its fingerprint is read without
    decoding anything secret; "passphrase" is its cipher not being "none". A PEM key (RSA, EC, DSA, PKCS#8) carries no
    public half: fp is None (the .pub beside it identifies it), and "passphrase" is its ENCRYPTED header. No I/O."""
    text = data.decode("ascii", "replace")
    if "-----BEGIN OPENSSH PRIVATE KEY-----" in text:
        body = text.split("-----BEGIN OPENSSH PRIVATE KEY-----", 1)[1].split("-----END OPENSSH PRIVATE KEY-----", 1)[0]
        try:
            raw = base64.b64decode("".join(body.split()), validate=True)
            if not raw.startswith(b"openssh-key-v1\0"):
                return None
            at = len(b"openssh-key-v1\0")
            cipher, at = _ssh_string(raw, at)
            _, at = _ssh_string(raw, at)  # kdf name
            _, at = _ssh_string(raw, at)  # kdf options
            if at + 4 > len(raw) or int.from_bytes(raw[at:at + 4], "big") < 1:
                return None
            blob, at = _ssh_string(raw, at + 4)
            kind = _blob_type(blob)
            checked = _private_matches(blob, raw, at) if cipher == b"none" else None
        except (ValueError, UnicodeDecodeError, binascii.Error):
            return None
        if checked is False:  # its private half belongs to another key: a planted claim, never counted
            return {"type": kind if kind in KEY_TYPES else "other", "fp": None, "passphrase": False, "format": "openssh", "mismatch": True}
        return {"type": kind if kind in KEY_TYPES else "other", "fp": ssh_fingerprint(blob), "passphrase": cipher != b"none", "format": "openssh",
                "checked": checked is True}
    m = re.search(r"-----BEGIN (RSA |EC |DSA |ENCRYPTED |)PRIVATE KEY-----", text)
    if not m:
        return None
    kind = {"RSA ": "ssh-rsa", "EC ": "ecdsa", "DSA ": "ssh-dss"}.get(m.group(1), "other")
    head = text[m.end():m.end() + 200]
    return {"type": kind, "fp": None, "passphrase": m.group(1) == "ENCRYPTED " or "Proc-Type: 4,ENCRYPTED" in head, "format": "pem"}


def _mpint(buf, at):
    b, at = _ssh_string(buf, at)
    return int.from_bytes(b, "big"), at


def _private_matches(blob, raw, at):
    """Whether an unencrypted OpenSSH key's private half belongs to its public half: Ed25519 by deriving the public key from
    the seed, RSA by n = p*q with the public n and e. None when it can't be checked here (ECDSA and others: no curve
    arithmetic in the agent), False on a mismatch. In memory only; nothing of the private half is kept or sent."""
    try:
        section, _ = _ssh_string(raw, at)
        if len(section) < 8 or section[:4] != section[4:8]:  # the two check integers match when the section isn't encrypted
            return False
        kind, p = _ssh_string(section, 8)
        if kind != _blob_type(blob).encode():
            return False
        if kind == b"ssh-ed25519":
            pub, p = _ssh_string(section, p)
            priv, _ = _ssh_string(section, p)
            outer, _ = _ssh_string(blob, len(kind) + 4)
            return pub == outer and len(priv) == 64 and priv[32:] == pub and ed25519_public_of(priv[:32]) == pub
        if kind == b"ssh-rsa":
            n, p = _mpint(section, p)
            e, p = _mpint(section, p)
            _, p = _mpint(section, p)  # d
            _, p = _mpint(section, p)  # iqmp
            q1, p = _mpint(section, p)
            q2, _ = _mpint(section, p)
            e_pub, b = _mpint(blob, len(kind) + 4)
            n_pub, _ = _mpint(blob, b)
            return n == n_pub == q1 * q2 and e == e_pub and q1 > 1 and q2 > 1
    except ValueError:
        return False
    return None


def _key_blob(text):
    """A key line's base64 field decoded as sshd's reader does it, passing over whitespace other than spaces and tabs.
    Raises binascii.Error when it isn't base64. No I/O."""
    return base64.b64decode(re.sub(r"[\n\v\f\r]", "", text), validate=True)


def parse_public_key(line):
    """(type, fp) for an OpenSSH public key line ("<type> <base64> [comment]"), or None. The blob must name the same type
    as the line (a signature name in KEY_ALIASES reads as its key type), as sshd checks. No I/O."""
    f = _KEY_FIELDS.split(line)
    kind = KEY_ALIASES.get(f[0], f[0])
    if len(f) < 2 or kind not in KEY_TYPES:
        return None
    try:
        blob = _key_blob(f[1])
        if _blob_type(blob) != kind:
            return None
    except (ValueError, UnicodeDecodeError, binascii.Error):
        return None
    return kind, ssh_fingerprint(blob)


def _key_options(line):
    """(options text, rest of the line) when an authorized_keys line starts with options: everything up to the first space
    or tab outside double quotes. As sshd reads it, a backslash escapes only a quote, inside quotes or out (security audit:
    escaping any character ended the options early, before a decoy key). No I/O."""
    quoted, i = False, 0
    while i < len(line):
        c = line[i]
        if c == "\\" and line[i + 1:i + 2] == '"':
            i += 2
            continue
        if c == '"':
            quoted = not quoted
        elif c in " \t" and not quoted:
            return line[:i], line[i:].lstrip(" \t")
        i += 1
    return line, ""  # a quote left open runs to the end, so no key follows it: refused, as sshd does


def _split_options(opts):
    """[(name, value or None)] from an options text, split on commas outside quotes; values unquoted, \\" read as a quote and
    any other backslash kept, as sshd does. No I/O."""
    out, cur, quoted, i = [], "", False, 0
    while i < len(opts):
        c = opts[i]
        if c == "\\" and opts[i + 1:i + 2] == '"':
            cur += '"'
            i += 2
            continue
        if c == '"':
            quoted = not quoted
        elif c == "," and not quoted:
            out.append(cur)
            cur = ""
        else:
            cur += c
        i += 1
    out.append(cur)
    pairs = []
    for o in out:
        name, eq, value = o.partition("=")
        pairs.append((name.strip().lower(), value if eq else None))
    return pairs


def _unknown_key(line):
    """Whether a line is "<type> <base64> ..." of a type not in KEY_TYPES whose blob names that same type: a key a newer
    sshd may take, not a broken line. A certificate type isn't one: sshd never matches a certificate pasted as a key
    (security audit). No I/O."""
    f = _KEY_FIELDS.split(line)
    if len(f) < 2 or KEY_ALIASES.get(f[0], f[0]) in KEY_TYPES or re.search(r"-cert-v\d+@openssh\.com$", f[0]):
        return False
    try:
        return _blob_type(_key_blob(f[1])) == f[0]
    except (ValueError, UnicodeDecodeError, binascii.Error):
        return False


def parse_authorized_keys(text):
    """(keys, skipped, long from=, unknown type, cert-authority) from authorized_keys text: each key's fp, type, from=
    patterns, and whether command= (forced) or restrict applies. Lines are split on \\n alone and fields on spaces and tabs,
    as sshd reads them. Comments are dropped; expired keys and lines that don't parse are counted as skipped; lines whose
    from= is longer than is read, well-formed keys of a type this agent doesn't know, and cert-authority lines (certificate
    trust, V2) are counted apart. No I/O."""
    keys, skipped, long_from, unknown, cas = [], 0, 0, 0, 0
    for raw in text.split("\n"):  # security audit: splitlines also broke at form feeds and Unicode line breaks, sshd doesn't
        line = raw.lstrip(" \t")
        if not line.strip(" \t\r") or line.startswith("#"):
            continue
        opts = []
        first = _KEY_FIELDS.split(line, 1)[0]
        if KEY_ALIASES.get(first, first) not in KEY_TYPES and not _unknown_key(line):
            otext, line = _key_options(line)
            opts = _split_options(otext)
        names = {n for n, _ in opts}
        parsed = parse_public_key(line)
        if any(n == "expiry-time" and _expired(v) for n, v in opts) or (parsed is None and not _unknown_key(line)):
            skipped += 1
            continue
        if "cert-authority" in names:
            cas += 1  # anyone with a certificate it signed gets in: not read (V2), so the read can't call itself complete
            continue
        if parsed is None:
            unknown += 1  # sshd may let it in, so the read can't call itself complete
            continue
        frm = [p.strip() for n, v in opts if n == "from" and v for p in v.split(",") if p.strip()]
        if len(frm) > ACCESS_FROM or any(len(x) > 64 for x in frm):
            long_from += 1  # read in part, the one left out could be the negation that refuses: not counted (test review)
            continue
        keys.append({"type": parsed[0], "fp": parsed[1], "from": frm, "forced": "command" in names, "restrict": "restrict" in names})
    return keys, skipped, long_from, unknown, cas


def _expired(value, now=None):
    """Whether an expiry-time= value has passed, as sshd judges it (YYYYMMDD[HHMM[SS]], local time, or UTC with Z or UTC in
    any case); one it can't parse refuses the key too (code review: an expired key still made a link). No I/O."""
    m = re.fullmatch(r"(\d{8}|\d{12}|\d{14})(z|utc)?", value or "", re.IGNORECASE | re.ASCII)
    if not m:
        return True
    try:
        t = time.strptime(m[1].ljust(14, "0"), "%Y%m%d%H%M%S")
    except ValueError:
        return True
    at = calendar.timegm(t) if m[2] else time.mktime(t)
    return at <= (now if now is not None else time.time())


def expand_keys_file(pattern, home, user, uid):
    """An AuthorizedKeysFile entry as an absolute path (%h, %u, %U and %% expanded, a relative path taken from the home),
    or None for "none" or a token sshd wouldn't accept. No I/O."""
    if pattern.lower() == "none":
        return None
    out, i = "", 0
    while i < len(pattern):
        c = pattern[i]
        if c == "%":
            t = pattern[i + 1:i + 2]
            rep = {"h": home, "u": user, "U": str(uid), "%": "%"}.get(t)
            if rep is None:
                return None
            out += rep
            i += 2
            continue
        out += c
        i += 1
    return out if out.startswith("/") else home.rstrip("/") + "/" + out


def parse_sshd_t(text):
    """The settings in SSHD_SETTINGS from `sshd -T` output, lists for the keywords that take several values (sshd prints
    some once per value, some on one line), or None when the output isn't sshd's dump (an error, an empty read). No I/O."""
    out = {}
    for ln in text.splitlines():
        k, _, v = ln.strip().partition(" ")
        k = k.lower()
        if k not in SSHD_SETTINGS:
            continue
        if k in _SSHD_LISTS:
            out.setdefault(k, []).extend(v.split())
        else:
            out[k] = v.strip()
    if "permitrootlogin" not in out or "port" not in out:
        return None
    out["authorizedkeyscommand"] = out.get("authorizedkeyscommand", "none").lower() != "none"
    out["forcecommand"] = out.get("forcecommand", "none").lower() != "none"  # whether one is set; what it runs never leaves
    for k in _SSHD_LISTS:
        out.setdefault(k, [])
        out[k] = out[k][:64]
    return out


def sshd_has_match(texts):
    """Whether any of the sshd configuration texts has a Match block (settings then differ per user or address). No I/O."""
    return any(re.match(r"\s*match\s", ln, re.IGNORECASE) for t in texts for ln in t.splitlines())


def parse_passwd(text):
    """[(name, uid, gid, home, shell)] from /etc/passwd text; lines that don't parse are skipped. No I/O."""
    out = []
    for ln in text.splitlines():
        f = ln.split(":")
        if len(f) >= 7 and f[2].isdigit() and f[3].isdigit() and f[0] and not f[0].startswith(("+", "-")):
            out.append((f[0], int(f[2]), int(f[3]), f[5], f[6]))
    return out


def parse_group(text):
    """{group: (gid, [members])} from /etc/group text. No I/O."""
    out = {}
    for ln in text.splitlines():
        f = ln.split(":")
        if len(f) >= 4 and f[2].isdigit() and f[0]:
            out[f[0]] = (int(f[2]), [m for m in f[3].split(",") if m])
    return out


def login_shell(shell):
    """Whether a passwd shell lets someone sign in (not nologin, false or sync). No I/O."""
    base = shell.rsplit("/", 1)[-1]
    return bool(shell) and base not in ("nologin", "false", "sync", "shutdown", "halt")


def parse_sudo_l(text):
    """Whether `sudo -l -U <account>` output grants every command with no password (NOPASSWD: ALL, under any runas): only
    that equals root. Tags combine ("NOPASSWD: SETENV: ALL"); a later PASSWD: undoes NOPASSWD. No I/O."""
    for ln in text.splitlines():
        s = ln.strip()
        if s.startswith("("):
            s = s.partition(")")[2].strip()
        nopasswd = False
        while True:
            m = re.match(r"([A-Z_]+):\s*", s)
            if not m:
                break
            tag = m.group(1)
            nopasswd = True if tag == "NOPASSWD" else False if tag == "PASSWD" else nopasswd
            s = s[m.end():]
        if nopasswd and "ALL" in [c.strip() for c in s.split(",")]:
            return True
    return False


def who_can_write(mode, uid, gid, is_dir=False, user_of=None, group_of=None):
    """Who other than root can replace a file or folder with this mode and owner, the broadest first: "everyone",
    "group:<name>" or "user:<name>", else None. A sticky folder (as /tmp) lets no one replace another's entry, so its
    group and other bits don't count; group root (gid 0) is root's. No I/O beyond the name lookups passed in."""
    def name(n, f):
        try:
            return _ACCESS_NAME.sub("?", f(n))[:64] if f else str(n)
        except (KeyError, OSError):
            return str(n)
    sticky = is_dir and mode & 0o1000
    if mode & 0o002 and not sticky:
        return "everyone"
    if mode & 0o020 and gid != 0 and not sticky:
        return "group:" + name(gid, group_of)
    if uid != 0:
        return "user:" + name(uid, user_of)
    return None


_PRIVATE_V4 = (ipaddress.IPv4Network("10.0.0.0/8"), ipaddress.IPv4Network("172.16.0.0/12"), ipaddress.IPv4Network("192.168.0.0/16"))


def parse_peers(text):
    """["addr:port"] of established TCP connections to private-range IPv4 addresses, from /proc/net/tcp text (the remote
    end), at most 64, as the Windows agent reports them (DECISIONS 112): public addresses are never sent. No I/O."""
    out = []
    for ln in text.splitlines()[1:]:
        f = ln.split()
        if len(f) < 4 or f[3] != "01":
            continue
        try:
            host, port = f[2].split(":")
            ip = ipaddress.IPv4Address(bytes.fromhex(host)[::-1])
        except ValueError:
            continue
        p = f"{ip}:{int(port, 16)}"
        if any(ip in n for n in _PRIVATE_V4) and p not in out:
            out.append(p)
            if len(out) == 64:
                break
    return out


_ACCESS_FILE = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
_ACCESS_DIR = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
_NOT_KEYS = frozenset(("authorized_keys", "authorized_keys2", "known_hosts", "known_hosts.old", "config", "environment", "rc"))
CREDENTIAL_FILES = ((".aws/credentials", "aws"), (".kube/config", "kubernetes"), (".docker/config.json", "docker"),
                    (".pgpass", "postgresql"), (".netrc", "netrc"), (".git-credentials", "git"))
CRON_PLACES = ("/etc/crontab", "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly",
               "/etc/crontabs", "/etc/periodic/15min", "/etc/periodic/hourly", "/etc/periodic/daily", "/etc/periodic/weekly",
               "/etc/periodic/monthly")
SUDO_GROUPS = ("sudo", "wheel", "admin")


def _read_owned(name, owners, cap, dir_fd=None):
    """(bytes, stat, why) for a regular file opened without following a link or blocking on a FIFO, owned by one of owners
    (uids), at most cap bytes (why says so when there was more); (None, None, why) when it isn't such a file, why None when
    it simply isn't there."""
    try:
        fd = os.open(name, _ACCESS_FILE, dir_fd=dir_fd)
    except OSError as e:
        return None, None, ("a link, not read" if e.errno == errno.ELOOP else None if e.errno == errno.ENOENT else f"not read ({e.strerror})")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, None, "not a regular file, not read"
        if st.st_uid not in owners:
            return None, None, "owned by another account, not read"
        chunks, n = [], 0
        while n <= cap:
            b = os.read(fd, min(65536, cap + 1 - n))
            if not b:
                break
            chunks.append(b)
            n += len(b)
        data = b"".join(chunks)
        return data[:cap], st, (f"over {cap // 1024} KB: the first {cap // 1024} KB read" if len(data) > cap else None)
    except OSError as e:
        return None, None, f"not read ({e.strerror})"
    finally:
        os.close(fd)


def _text_of(path, cap=4 * 1024 * 1024):
    try:
        with open(path, "rb") as f:
            return f.read(cap).decode("utf-8", "replace")
    except OSError:
        return None


def _shadow_states(text):
    """{account: "usable" | "locked" | "none" | "empty"} from /etc/shadow text, never the hash: "locked" is a password
    disabled with "!" (passwd -l; RHEL's "!!"), which an sshd without PAM refuses even for keys; "none" is "*", no password
    at all, which keys still open."""
    out = {}
    for ln in (text or "").splitlines():
        f = ln.split(":")
        if len(f) >= 2 and f[0]:
            out[f[0]] = "empty" if f[1] == "" else "locked" if f[1][:1] == "!" else "none" if f[1][:1] == "*" else "usable"
    return out


def parse_systemctl_show(text):
    """[{Id, FragmentPath, User, ExecStart: [paths]}] from `systemctl show -p Id -p FragmentPath -p User -p ExecStart` over
    several units (blocks separated by blank lines). ExecStart's executables are its "path=" fields. No I/O."""
    out, cur = [], {}
    for ln in text.splitlines() + [""]:
        if not ln.strip():
            if cur:
                out.append(cur)
            cur = {}
            continue
        k, _, v = ln.partition("=")
        if k == "ExecStart":
            cur.setdefault("ExecStart", []).extend(re.findall(r"path=([^ ;]+)", v))
        elif k in ("Id", "FragmentPath", "User"):
            cur[k] = v
    return out


def _access_run(argv, timeout):
    """(returncode, stdout) of a command, with its stderr after stdout when it failed (sshd -T says why there), or (None, why)
    when it couldn't run or ran past timeout seconds."""
    try:
        p = subprocess.run(argv, capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL)
        return p.returncode, (p.stdout + (p.stderr if p.returncode else b"")).decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        return None, "timed out"
    except OSError as e:
        return None, e.strerror or "not run"


def _running_uids(proc):
    """Real uids of running processes, from /proc/<pid>/status, at most RUNTIME_PROCESSES read."""
    out = set()
    try:
        pids = [d for d in os.listdir(proc) if d.isdigit()][:RUNTIME_PROCESSES]
    except OSError:
        return out
    for pid in pids:
        t = _text_of(os.path.join(proc, pid, "status"), 8192) or ""
        m = re.search(r"^Uid:\s+(\d+)", t, re.MULTILINE)
        if m:
            out.add(int(m.group(1)))
    return out


def own_ipv4():
    """This machine's IPv4 addresses (at most 16) from own_addresses(): the list the Windows agent sends as "addresses"."""
    return [ip for ip in own_addresses()["ips"] if ipaddress.ip_address(ip).version == 4][:16]


def access_read(root="/", run=None, euid=None, clock=time.monotonic):
    """Return what this machine says about who can get in and what they hold (tasks/spec-paths.md Module 1): sshd's
    effective settings, the accounts that matter, files root runs that others can write, who can read /etc/shadow, keys
    held and trusted, credential files present and ssh-agent sockets. root prefixes every path (tests use a fake tree), run
    runs a command as (argv, timeout) -> (returncode or None, stdout). Each budget stops the pass in the same words and
    makes it partial; a file a user planted to mislead (a link, a FIFO, another account's file) is named and never read."""
    start, run = clock(), run or _access_run
    euid = os.geteuid() if euid is None else euid
    p = lambda path: os.path.join(root, path.lstrip("/"))  # noqa: E731
    problems, partial = [], []

    def say(x, stop=False):
        if x not in problems and len(problems) < 24:
            problems.append(x)
        if stop and x not in partial:
            partial.append(x)

    def late():
        if clock() - start > ACCESS_SECONDS:
            say(f"stopped at the {ACCESS_SECONDS}-second limit", stop=True)
            return True
        return False

    if euid != 0:
        say("not run as root: other accounts' files, /etc/shadow and sudo can't be read", stop=True)
    users = parse_passwd(_text_of(p("/etc/passwd")) or "")
    groups = parse_group(_text_of(p("/etc/group")) or "")
    shadow = _shadow_states(_text_of(p("/etc/shadow"))) if euid == 0 else {}
    running = _running_uids(p("/proc"))
    by_uid = {u[1]: u for u in reversed(users)}
    unknown = sorted(running - set(by_uid))[:16]
    if unknown:  # directory users running a program: one getent call for them all (code review: one each could take 48 s)
        rc, out = run(["getent", "passwd", *map(str, unknown)], 3)
        if rc is None:
            say(f"getent: {out}", stop=True)
        for u in parse_passwd(out if rc in (0, 2) else ""):  # 2: some weren't found, the rest are listed
            users.append(u)
            by_uid.setdefault(u[1], u)
    homes = set()
    try:
        for e in os.scandir(p("/home")):
            if e.is_dir(follow_symlinks=False):
                homes.add(e.stat(follow_symlinks=False).st_uid)
    except OSError:
        pass
    order = [0, *sorted(running), *(u[1] for u in users if login_shell(u[4])), *sorted(homes)]
    picked, seen = [], set()
    for uid in order:
        if uid in by_uid and uid not in seen:
            seen.add(uid)
            picked.append(by_uid[uid])
    if len(picked) > ACCESS_ACCOUNTS:
        say(f"more than {ACCESS_ACCOUNTS} accounts: the first {ACCESS_ACCOUNTS} read", stop=True)
        picked = picked[:ACCESS_ACCOUNTS]
    gname = {gid: g for g, (gid, _) in groups.items()}
    uname = {u[1]: u[0] for u in users}
    accounts = []
    for name, uid, gid, home, shell in picked:
        mine = sorted({gname.get(gid, str(gid)), *(g for g, (_, members) in groups.items() if name in members)})
        if len(mine) > ACCESS_GROUPS:
            say(f"an account in more than {ACCESS_GROUPS} groups: the first {ACCESS_GROUPS} read", stop=True)
        accounts.append({"name": _ACCESS_NAME.sub("?", name)[:64], "uid": uid, "groups": [_ACCESS_NAME.sub("?", g)[:64] for g in mine][:ACCESS_GROUPS],
                         "login": login_shell(shell), "password": shadow.get(name), "sudo_all": None,
                         "_home": home, "_raw": name})

    # sshd's effective settings, and whether a Match block can change them per user or address
    sshd_path = next((x for x in ("/usr/sbin/sshd", "/usr/bin/sshd", "/sbin/sshd") if os.path.exists(p(x))), None)
    sshd = {"installed": False}
    if sshd_path:
        rc, out = run([sshd_path, "-T"], 5)
        parsed = parse_sshd_t(out) if rc == 0 else None
        dropins = sorted(glob.glob(p("/etc/ssh/sshd_config.d/*.conf")))
        if len(dropins) > ACCESS_LISTED:
            say(f"more than {ACCESS_LISTED} files in sshd_config.d: the first {ACCESS_LISTED} read", stop=True)
        conf = [_text_of(p("/etc/ssh/sshd_config")) or ""] + [_text_of(f) or "" for f in dropins[:ACCESS_LISTED]]
        ports = {m for t in conf for m in re.findall(r"(?im)^\s*port\s+(\d{1,5})\s*$", t)} or {"22"}
        held_port = any(a.rsplit(":", 1)[1].split("/")[0] in ports for proto in ("tcp", "tcp6")
                        for a, _ in parse_net(_text_of(p(f"/proc/net/{proto}")) or "", proto))
        if parsed is None and "privilege separation directory" in out and not held_port:  # Debian: /run/sshd exists only while it runs
            sshd = {"installed": True, "running": False}
        elif parsed is None:  # its settings unread (or socket activation holds its port): nothing may be concluded, so partial
            sshd = None
            say("sshd -T: " + (out.strip().splitlines() or ["no output"])[0][:120], stop=True)
        else:
            sshd = {"installed": True, **parsed, "match": sshd_has_match(conf)}

    # sudo: only NOPASSWD: ALL equals root; -n never waits for a password
    sudo = next((x for x in ("/usr/bin/sudo", "/bin/sudo", "/usr/local/bin/sudo") if os.path.exists(p(x))), None)
    asked = 0
    for a in accounts:
        if a["uid"] == 0:
            continue
        if not sudo:
            a["sudo_all"] = False
            continue
        if euid != 0 or late():
            continue
        if not (a["login"] or a["uid"] in running or set(a["groups"]) & set(SUDO_GROUPS)):
            a["sudo_all"] = False  # sudo -l for an account no one signs in as and nothing runs as answers nothing new
            continue
        if asked >= ACCESS_SUDO:
            say(f"sudo -l asked for the first {ACCESS_SUDO} accounts only", stop=True)
            continue
        asked += 1
        rc, out = run([sudo, "-n", "-l", "-U", a["_raw"]], ACCESS_SUDO_SECONDS)
        if rc is None:
            say(f"sudo -l: {out}", stop=True)
        else:
            a["sudo_all"] = parse_sudo_l(out)

    # files root runs, and whether anyone else can replace them or a folder above them
    root_run = [(x, "cron") for x in CRON_PLACES]
    for c in CRON_PLACES[1:]:
        names = _listed(p(c), ACCESS_LISTED)
        if names is None:
            continue
        if len(names) > ACCESS_LISTED:
            say(f"more than {ACCESS_LISTED} files in {c}: the first {ACCESS_LISTED} checked", stop=True)
        root_run += [(c + "/" + n, "cron") for n in sorted(names)[:ACCESS_LISTED]]
    if os.path.isdir(p("/run/systemd/system")) and not late():
        rc, out = run(["systemctl", "list-units", "--type=service", "--state=running", "--no-legend", "--plain"], 10)
        if rc != 0:  # services' files unread: a writable one may be missing, so nothing about them is concluded (code review)
            say(f"systemctl list-units: {(out or 'failed').strip()[:100]}", stop=True)
        units = [ln.split()[0] for ln in (out if rc == 0 else "").splitlines() if ln.split() and ln.split()[0].endswith(".service")][:ACCESS_ROOT_RUN]
        if units:
            rc, out = run(["systemctl", "show", "-p", "Id", "-p", "FragmentPath", "-p", "User", "-p", "ExecStart", "--", *units], 10)
            if rc != 0:
                say(f"systemctl show: {(out or 'failed').strip()[:100]}", stop=True)
            for u in parse_systemctl_show(out if rc == 0 else ""):
                if u.get("User", "") in ("", "root", "0"):
                    root_run += [(u["FragmentPath"], "unit")] if u.get("FragmentPath") else []
                    root_run += [(x, "service") for x in u.get("ExecStart", [])]
    if len(root_run) > ACCESS_ROOT_RUN:
        say(f"more than {ACCESS_ROOT_RUN} files root runs: the first {ACCESS_ROOT_RUN} checked", stop=True)
    writable, checked = [], set()
    user_of = lambda n: uname[n]  # noqa: E731
    group_of = lambda n: gname[n]  # noqa: E731
    base = os.path.realpath(root)
    for path, kind in root_run[:ACCESS_ROOT_RUN]:
        if late():
            break
        real = os.path.realpath(p(path))
        # and the folder holding the path as written: a link in a folder someone else can write is theirs to point anywhere,
        # whatever it points at now (security audit)
        starts = (real,) + tuple({os.path.realpath(os.path.dirname(p(path)))} - {os.path.dirname(real)})
        if not os.path.exists(real) or starts in checked:
            continue
        checked.add(starts)
        for at in starts:
            who = None
            while at != base:  # "/" itself is root's on any machine that boots; under a test's root it's the test's folder
                try:
                    st = os.stat(at)
                except OSError:
                    break
                who = who_can_write(st.st_mode, st.st_uid, st.st_gid, stat.S_ISDIR(st.st_mode), user_of, group_of)
                if who:
                    rel = os.path.relpath(at, base)
                    shown = "/" + ("" if rel == "." else rel.replace(os.sep, "/"))
                    writable.append({"path": _where(path), "kind": kind, "by": who, "at": _where(shown)})
                    break
                if os.path.dirname(at) == at:
                    break
                at = os.path.dirname(at)
            if who:
                break
    if len(writable) > ACCESS_WRITABLE:
        say(f"more than {ACCESS_WRITABLE} writable files root runs: the first {ACCESS_WRITABLE} sent")
        writable = writable[:ACCESS_WRITABLE]

    shadow_by = None
    try:
        st = os.stat(p("/etc/shadow"))
        shadow_by = [*(["everyone"] if st.st_mode & 0o004 else []),
                     *([f"group:{gname.get(st.st_gid, st.st_gid)}"] if st.st_mode & 0o040 and st.st_gid != 0 and gname.get(st.st_gid) != "shadow" else []),
                     *([f"user:{uname.get(st.st_uid, st.st_uid)}"] if st.st_uid != 0 else [])]
    except OSError:
        pass

    # keys held in each account's ~/.ssh, keys trusted by its authorized_keys files, credential files present
    held, trusted, creds, unidentified = [], [], [], 0
    patterns = (sshd or {}).get("authorizedkeysfile") or [".ssh/authorized_keys", ".ssh/authorized_keys2"]  # sshd's default when unread
    strict = not sshd or sshd.get("strictmodes", "yes") != "no"
    for a in accounts:
        if late():
            break
        uid, home = a["uid"], a["_home"]
        if not home.startswith("/"):
            continue
        sshdir = p(home.rstrip("/") + "/.ssh")
        dfd = None
        try:
            dfd = os.open(sshdir, _ACCESS_DIR)
            if os.fstat(dfd).st_uid != uid:
                say("a ~/.ssh owned by another account is not read")
                os.close(dfd)
                dfd = None
        except OSError as e:
            if e.errno == errno.ELOOP or (e.errno == errno.ENOTDIR and os.path.islink(sshdir)):
                say("a ~/.ssh that is a link is not read")
        try:
            if dfd is not None:
                names = _listed(dfd, ACCESS_SSH_ENTRIES) or []
                if len(names) > ACCESS_SSH_ENTRIES:
                    say(f"more than {ACCESS_SSH_ENTRIES} entries in a ~/.ssh: the first {ACCESS_SSH_ENTRIES} read", stop=True)
                names = sorted(names[:ACCESS_SSH_ENTRIES])
                files = [n for n in names if not n.endswith(".pub") and n not in _NOT_KEYS and not n.startswith(".")]
                if len(files) > ACCESS_KEY_FILES:
                    say(f"more than {ACCESS_KEY_FILES} files in a ~/.ssh: the first {ACCESS_KEY_FILES} read", stop=True)
                for n in files[:ACCESS_KEY_FILES]:
                    data, _, why = _read_owned(n, {uid}, ACCESS_KEY_BYTES, dfd)
                    if data is None:
                        if why:
                            say(f"a file in a ~/.ssh: {why}")
                        continue
                    k = parse_private_key(data)
                    if k is None:
                        continue
                    if k.get("mismatch"):
                        say("a key file whose private half belongs to another key, not counted")
                        continue
                    if k["fp"] is None and n + ".pub" in names:
                        pub, _, _ = _read_owned(n + ".pub", {uid}, 16384, dfd)
                        pk = parse_public_key(pub.decode("ascii", "replace").split("\n", 1)[0].lstrip(" \t")) if pub else None
                        if pk:
                            k = {**k, "type": pk[0], "fp": pk[1]}
                    if k["fp"] is None:
                        unidentified += 1
                        continue
                    if len(held) >= ACCESS_HELD:
                        say(f"more than {ACCESS_HELD} private keys: the first {ACCESS_HELD} sent", stop=True)
                        break
                    held.append({"account": a["name"], "path": _where(home.rstrip("/") + "/.ssh/" + n), "type": k["type"], "fp": k["fp"],
                                 "passphrase": k["passphrase"], "checked": k.get("checked") is True})
            mine = 0
            for pat in patterns:
                path = expand_keys_file(pat, home.rstrip("/"), a["_raw"], uid)
                if path is None:
                    continue
                inside = os.path.dirname(path) == home.rstrip("/") + "/.ssh"
                if inside and dfd is None:
                    continue  # no readable ~/.ssh: nothing sshd would accept there either
                if inside:
                    data, st, why = _read_owned(os.path.basename(path), {uid, 0}, ACCESS_KEYS_BYTES, dfd)
                else:  # elsewhere: each folder opened without following a link (security audit: a user's link in the middle)
                    pfd = _dir_fd(os.path.dirname(p(path)))
                    if pfd is None:
                        say("an authorized_keys file: a folder above it is a link or can't be opened, not read")
                        continue
                    try:
                        data, st, why = _read_owned(os.path.basename(path), {uid, 0}, ACCESS_KEYS_BYTES, pfd)
                    finally:
                        os.close(pfd)
                if data is None:
                    if why:
                        say(f"an authorized_keys file: {why}")
                    continue
                if why:
                    say(f"an authorized_keys file {why}", stop=True)
                if strict and not _strict_ok(st, p(path), p(home.rstrip("/")) if inside else base, uid):
                    say("sshd ignores an authorized_keys file (StrictModes: bad ownership or modes)")
                    continue
                keys, _, long_from, new_types, cas = parse_authorized_keys(data.decode("utf-8", "replace"))
                if long_from:
                    say(f"an authorized_keys line with more than {ACCESS_FROM} from= patterns or a longer one: not counted", stop=True)
                if new_types:
                    say("an authorized_keys line of a key type not read: not counted", stop=True)
                if cas:
                    say("a cert-authority line in authorized_keys: who it lets in not read", stop=True)
                for k in keys:
                    if mine >= ACCESS_TRUSTED or len(trusted) >= ACCESS_TRUSTED_TOTAL:
                        say(f"more than {ACCESS_TRUSTED} trusted keys for an account or {ACCESS_TRUSTED_TOTAL} in all: the rest not read", stop=True)
                        break
                    mine += 1
                    trusted.append({"account": a["name"], **k})
        finally:
            if dfd is not None:
                os.close(dfd)
        for rel, kind in CREDENTIAL_FILES:
            if _regular_beneath(p(home.rstrip("/") + "/" + rel)):
                if len(creds) >= ACCESS_CREDS:
                    say(f"more than {ACCESS_CREDS} credential files: the first {ACCESS_CREDS} named", stop=True)
                    break
                creds.append({"kind": kind, "account": a["name"], "path": _where(home.rstrip("/") + "/" + rel)})
    if _regular_beneath(p("/etc/krb5.keytab")) and len(creds) >= ACCESS_CREDS:
        say(f"more than {ACCESS_CREDS} credential files: the first {ACCESS_CREDS} named", stop=True)
    elif _regular_beneath(p("/etc/krb5.keytab")):
        creds.append({"kind": "keytab", "account": "root", "path": "/etc/krb5.keytab"})
    sockets = _agent_sockets(p("/tmp"))  # noqa: S108 — where ssh-agent puts its sockets; only counted, never opened
    for a in accounts:
        del a["_home"], a["_raw"]
    return {"v": 1, "state": "partial" if partial else "ok", "problem": "; ".join(problems)[:300] or None, "sshd": sshd,
            "accounts": accounts, "writable": writable, "shadow_readable_by": shadow_by, "held": held, "trusted": trusted,
            "credentials": creds, "agent_sockets": sockets, "unidentified_keys": unidentified}


def _listed(where, cap):
    """Up to cap + 1 names in a folder (a path or a descriptor), without listing the rest: one more than cap says there are
    more; None when it can't be opened."""
    try:
        with os.scandir(where) as it:
            return [e.name for e in itertools.islice(it, cap + 1)]
    except OSError:
        return None


def _dir_fd(path):
    """A descriptor for folder path, opened one component at a time without following a link, or None: a link a user put in
    the middle of a path is refused, never followed (security audit)."""
    try:
        fd = os.open("/", _ACCESS_DIR)
    except OSError:
        return None
    try:
        for part in [x for x in path.split("/") if x]:
            nfd = os.open(part, _ACCESS_DIR, dir_fd=fd)
            os.close(fd)
            fd = nfd
        return fd
    except OSError:
        os.close(fd)
        return None


def _regular_beneath(path):
    """Whether path is a regular file reached without following a link anywhere on the way."""
    fd = _dir_fd(os.path.dirname(path))
    if fd is None:
        return False
    try:
        return stat.S_ISREG(os.stat(os.path.basename(path), dir_fd=fd, follow_symlinks=False).st_mode)
    except OSError:
        return False
    finally:
        os.close(fd)


AGENT_SOCKET_SCAN = 4096  # /tmp entries looked at; a user can fill /tmp, and the count is only a hint


def _agent_sockets(tmp):
    """How many ssh-agent sockets (/tmp/ssh-*/agent.*) there are, at most 64: never through a link, at most AGENT_SOCKET_SCAN
    entries of /tmp and 16 of each folder (security audit: glob followed links and listed everything before it sliced)."""
    n = seen = 0
    try:
        with os.scandir(tmp) as it:
            for e in it:
                seen += 1
                if seen > AGENT_SOCKET_SCAN or n >= 64:
                    break
                if not (e.name.startswith("ssh-") and e.is_dir(follow_symlinks=False)):
                    continue
                with os.scandir(e.path) as inner:
                    for k, s in enumerate(inner):
                        if k >= 16:
                            break
                        if s.name.startswith("agent.") and stat.S_ISSOCK(s.stat(follow_symlinks=False).st_mode):
                            n += 1
    except OSError:
        pass
    return min(n, 64)


def _strict_ok(st, path, stop, uid):
    """Whether sshd's StrictModes accepts an authorized_keys file: it and each folder up to stop (the home, or / for a file
    outside it) owned by root or the account and not writable by group or others."""
    if st.st_uid not in (0, uid) or st.st_mode & 0o022:
        return False
    at = os.path.dirname(path)
    for _ in range(64):
        try:
            d = os.stat(at)
        except OSError:
            return False
        if d.st_uid not in (0, uid) or d.st_mode & 0o022:
            return False
        if at == stop or os.path.dirname(at) == at:
            return True
        at = os.path.dirname(at)
    return False


def safe_access(read=None):
    """access_read(), but an error it didn't expect becomes a failed read: the host's own inventory goes out regardless."""
    try:
        return access_read() if read is None else read()
    except Exception as e:  # noqa: BLE001 — anything at all: who can get in must never cost the host its report
        return {"v": 1, "state": "failed", "problem": f"not read: {type(e).__name__}: {e}"[:300], "sshd": None, "accounts": [],
                "writable": [], "shadow_readable_by": None, "held": [], "trusted": [], "credentials": [], "agent_sockets": 0,
                "unidentified_keys": 0}


def with_access(inv, cfg, read=None, addresses=None, peers=None):
    """Add the access read, this machine's addresses and its private-range peers, and the `access` collection line, to
    inventory inv on Linux. "paths": false in the local configuration leaves all three out (the server can't turn them back
    on). Windows sends its own addresses and peers already. Returns inv."""
    if MACOS:  # read from /proc: Linux only (tasks/spec-macos.md, V1)
        if isinstance((inv.get("collection") or {}).get("sources"), dict):
            inv["collection"]["sources"]["access"] = {"state": "off", "count": 0, "error": "not read on macOS"}
        return inv
    if os.name == "nt":
        return inv
    on = cfg.get("paths", True)
    acc = safe_access(read) if on else None
    if acc is not None:
        inv["access"] = acc
        facts = dict(inv.get("facts") or {})
        try:
            facts["addresses"] = own_ipv4() if addresses is None else addresses
        except Exception:  # noqa: BLE001 — an interface that won't answer: "not read", never "none"
            facts["addresses"] = None
        facts["peers"] = parse_peers(_text_of("/proc/net/tcp") or "") if peers is None else peers
        inv["facts"] = facts
    if isinstance((inv.get("collection") or {}).get("sources"), dict):
        line = {"state": "off", "count": 0} if acc is None else {"state": acc["state"], "count": len(acc["accounts"])}
        if acc is not None and acc.get("problem"):
            line["error"] = acc["problem"]
        inv["collection"]["sources"]["access"] = line
    return inv


# MSRC names Windows Server by build; client names come from the feature-update version.
_SERVER_BY_BUILD = {9200: "Windows Server 2012", 9600: "Windows Server 2012 R2", 14393: "Windows Server 2016",
                    17763: "Windows Server 2019", 20348: "Windows Server 2022", 26100: "Windows Server 2025",
                    25398: "Windows Server 2022, 23H2 Edition"}  # 23H2: the Annual Channel, Server Core only
_MSRC_ARCH = {"AMD64": "x64-based", "X86": "32-bit", "ARM64": "ARM64-based"}


def msrc_product_name(build, display_version, installation_type, machine):
    """Return a constructed MSRC-style OS label, or an empty string.

    build is an integer. Server installation types use the fixed build table.
    Clients require display_version and a recognized machine string. Build thresholds
    select Windows 10 or 11. Client labels are not checked against the MSRC catalog.
    Invalid argument types can raise AttributeError or TypeError."""
    if installation_type.startswith("Server"):
        name = _SERVER_BY_BUILD.get(build)
        return name + (" (Server Core installation)" if installation_type == "Server Core" else "") if name else ""
    arch = _MSRC_ARCH.get(machine.upper())
    if not arch or not display_version:
        return ""
    if build >= 22000:  # Windows 11 still says "Windows 10" in the ProductName registry value
        return f"Windows 11 Version {display_version} for {arch} Systems"
    if 10240 <= build < 22000:
        return ("Windows 10" if display_version == "1507" else f"Windows 10 Version {display_version}") + f" for {arch} Systems"
    return ""


UNINSTALL = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"


USER_SID = re.compile(r"^S-1-5-21-[0-9-]+\Z")


def _read_problem(where, e):
    """A failed read in words we write ourselves: the state comes from the error's type, never its translated text (DECISIONS 68, 80)."""
    denied = isinstance(e, PermissionError) or getattr(e, "winerror", None) == 5
    return f"{where}: access denied" if denied else f"{where}: {type(e).__name__} {getattr(e, 'winerror', '') or ''}".strip()


def _list_ended(e):
    """Accept enumeration end for winerror 259 or an OSError without winerror.

    Other winerror values indicate a read problem. An error without winerror can
    therefore terminate enumeration without a recorded problem."""
    return getattr(e, "winerror", None) in (None, 259)


def _parent_fd(root, rel, make=False):
    """Open rel's folder below root and return its descriptor, never through a link a non-root user could plant.

    A service account that owns a folder a package uses (postgres owns /var/lib/pgsql) could swap a path for a link
    to /etc and have the root rollback chown or write through it. So each step opens with O_NOFOLLOW, and a link is
    followed only out of a folder only root can change (merged /usr's /lib -> usr/lib). make creates missing folders
    as tarfile would; otherwise a missing one raises FileNotFoundError. Linux only (dir_fd)."""
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in rel.strip("/").split("/")[:-1]:
            if part in ("", "."):
                continue
            if make:
                try:
                    os.mkdir(part, 0o755, dir_fd=fd)
                except FileExistsError:
                    pass
            try:
                nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            except OSError as e:
                st = os.fstat(fd)
                if e.errno not in (errno.ELOOP, errno.ENOTDIR) or st.st_uid != 0 or st.st_mode & 0o022:
                    raise
                nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=fd)  # only root placed this link
            os.close(fd)
            fd = nxt
        return fd
    except BaseException:
        os.close(fd)
        raise


def _own(fd, m):
    """Give the open file or folder fd member m's owner, mode and time; owner first, as chown clears setuid."""
    os.fchown(fd, m.uid, m.gid)
    os.fchmod(fd, m.mode)
    os.utime(fd, (m.mtime, m.mtime))


def _restore_member(tar, m, root):
    """Restore member m of our own snapshot below root, as rpm and apk install: a file or hardlink as a new inode
    renamed over its path (writing in place fails on a running binary, ETXTBSY, and can crash services that map a
    library), a link replaced, a folder's owner and mode set through its own handle. Nothing goes through a link a
    non-root user could have planted (_parent_fd; a folder that became a link is left alone), and a new file takes
    the old one's SELinux label and file capabilities, which tarfile doesn't restore (sshd_exec_t would become bin_t,
    and newuidmap would lose cap_setuid). Before 3.13, tarfile wrote a hardlink into the existing path's inode."""
    pfd = _parent_fd(root, m.name, make=True)
    name, tmp = os.path.basename(m.name.rstrip("/")), os.path.basename(m.name.rstrip("/")) + ".nimstead-restore"
    try:
        if m.isdir():
            try:
                os.mkdir(name, 0o700, dir_fd=pfd)
            except FileExistsError:
                pass
            try:
                fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=pfd)
            except OSError:
                return  # a link (or file) where the folder was: never chown through it
            try:
                _own(fd, m)
            finally:
                os.close(fd)
            return
        if not (m.isreg() or m.islnk() or m.issym()):
            raise OSError(f"{m.name}: a device or FIFO in the snapshot; restore it by hand")
        try:
            os.unlink(tmp, dir_fd=pfd)
        except FileNotFoundError:
            pass
        try:
            if m.issym():
                os.symlink(m.linkname, tmp, dir_fd=pfd)
                os.chown(tmp, m.uid, m.gid, dir_fd=pfd, follow_symlinks=False)
            elif m.islnk():  # its target sorts first, so it's already restored
                spfd = _parent_fd(root, m.linkname)
                try:
                    os.link(os.path.basename(m.linkname), tmp, src_dir_fd=spfd, dst_dir_fd=pfd, follow_symlinks=False)
                finally:
                    os.close(spfd)
            else:
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=pfd)
                try:
                    with tar.extractfile(m) as src, os.fdopen(fd, "wb", closefd=False) as out:
                        shutil.copyfileobj(src, out)
                    os.fchown(fd, m.uid, m.gid)
                    os.fchmod(fd, m.mode)
                    for attr in ("security.selinux", "security.capability"):  # after chown, which clears capabilities
                        try:
                            os.setxattr(fd, attr, os.getxattr(f"/proc/self/fd/{pfd}/{name}", attr, follow_symlinks=False))
                        except OSError:  # no SELinux, no capability, or no old file
                            pass
                    os.utime(fd, (m.mtime, m.mtime))
                finally:
                    os.close(fd)
            os.replace(tmp, name, src_dir_fd=pfd, dst_dir_fd=pfd)
        except BaseException:
            try:
                os.unlink(tmp, dir_fd=pfd)  # never leave a restored copy (setuid bits and all) lying beside the path
            except OSError:
                pass
            raise
    finally:
        os.close(pfd)


def windows_apps(reg, users=None, problems=None, machine_only=False):
    """Return sorted WinApp rows from registry Uninstall entries.

    reg supplies the winreg interface. Default scope is both HKLM views, loaded
    SID-shaped HKU keys and HKCU. A supplied users iterable limits scope to those
    HKU keys. Offline profiles require offline_user_apps. machine_only reads the HKLM views alone.

    Deduplicate clipped name/version/publisher triples. Skip SystemComponent=1
    and missing or blank string names/versions. Publisher becomes source or None.
    Append detected key/enumeration errors to the supplied problems list. Missing
    keys and individual value-read errors are ignored. Partial rows survive these
    errors. Malformed adapter values and unexpected callback errors can propagate."""
    seen, out = set(), []
    problems = problems if problems is not None else []
    if users is not None:
        places = [(reg.HKEY_USERS, u + "\\" + UNINSTALL, 0) for u in users]
    else:
        places = [(reg.HKEY_LOCAL_MACHINE, UNINSTALL, reg.KEY_WOW64_64KEY), (reg.HKEY_LOCAL_MACHINE, UNINSTALL, reg.KEY_WOW64_32KEY)]
        if not machine_only:
            places += [(reg.HKEY_USERS, sid + "\\" + UNINSTALL, 0) for sid in _subkeys(reg, reg.HKEY_USERS, "", problems) if USER_SID.match(sid)]
            places.append((reg.HKEY_CURRENT_USER, UNINSTALL, 0))
    for hive, path, view in places:
        try:
            root = reg.OpenKey(hive, path, 0, reg.KEY_READ | view)
        except FileNotFoundError:
            continue
        except OSError as e:
            problems.append(_read_problem(path, e))
            continue
        with root:
            i = 0
            while True:
                try:
                    sub = reg.EnumKey(root, i)
                except OSError as e:
                    if not _list_ended(e):
                        problems.append(_read_problem(path, e))
                    break
                i += 1
                try:
                    with reg.OpenKey(root, sub) as k:
                        def val(n, k=k):
                            try:
                                return reg.QueryValueEx(k, n)[0]
                            except OSError:
                                return None
                        name, ver, pub, sysc = val("DisplayName"), val("DisplayVersion"), val("Publisher"), val("SystemComponent")
                except FileNotFoundError:  # uninstalled while we read
                    continue
                except OSError as e:
                    problems.append(_read_problem(path + "\\" + sub, e))
                    continue
                if sysc == 1 or not isinstance(name, str) or not isinstance(ver, str) or not name.strip() or not ver.strip():
                    continue
                pub = pub.strip()[:255] if isinstance(pub, str) and pub.strip() else None
                item = (name.strip()[:255], ver.strip()[:255], pub)
                if item not in seen:
                    seen.add(item)
                    out.append({"ecosystem": "WinApp", "name": item[0], "version": item[1], "source": pub})
    return sorted(out, key=lambda p: (p["name"], p["version"]))


PROFILES = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"


def offline_user_apps(reg, run=None, loaded=None, problems=None):
    """Return WinApp rows from eligible unloaded profile hives.

    reg supplies winreg. run defaults to sh and receives reg load/unload argv.
    loaded supplies already loaded hive names, otherwise enumerate HKU. Append
    detected read/load problems to the supplied problems list.

    Skip loaded/nonmatching SIDs, absent NTUSER.DAT files and linked profile
    directories. Each successful load uses a deterministic temporary HKU name.
    A finally block attempts unload, but ignores its returned status. A hive can
    remain mounted. Runner/filesystem errors can propagate, including from unload.
    No global deduplication combines rows from different profiles."""
    run = run or sh
    problems = problems if problems is not None else []
    loaded = set(loaded if loaded is not None else _subkeys(reg, reg.HKEY_USERS, "", problems))
    out = []
    for sid in _subkeys(reg, reg.HKEY_LOCAL_MACHINE, PROFILES, problems):
        if not USER_SID.match(sid) or sid in loaded:
            continue
        try:
            with reg.OpenKey(reg.HKEY_LOCAL_MACHINE, PROFILES + "\\" + sid) as k:
                home = os.path.expandvars(str(reg.QueryValueEx(k, "ProfileImagePath")[0]))
        except OSError as e:
            problems.append(_read_problem("profile " + sid, e))
            continue
        hive = os.path.join(home, "NTUSER.DAT")
        if not os.path.isfile(hive):  # a profile that was never used has no hive and no apps
            continue
        if is_link(home):
            problems.append(f"profile {sid}: its folder is a link, not read")
            continue
        tmp = "NimsteadOffline_" + sid.replace("-", "_")
        rc, _ = run(["reg", "load", "HKU\\" + tmp, hive])
        if rc != 0:  # in use (signed in after all) or no privilege: skip it
            problems.append(f"profile {sid}: its hive couldn't be loaded")
            continue
        try:
            out += windows_apps(reg, users=[tmp], problems=problems)
        finally:
            run(["reg", "unload", "HKU\\" + tmp])
    return out


def _subkeys(reg, root, path, problems=None):
    problems = problems if problems is not None else []
    try:
        k = reg.OpenKey(root, path) if path else root
    except FileNotFoundError:
        return []
    except OSError as e:
        problems.append(_read_problem(path or "HKEY_USERS", e))
        return []
    names, i = [], 0
    while True:
        try:
            names.append(reg.EnumKey(k, i))
        except OSError as e:
            if not _list_ended(e):
                problems.append(_read_problem(path or "HKEY_USERS", e))
            return names
        i += 1


def collect_windows(winreg=None, run=None, machine=None, dotnet_dirs=None):
    """Return Windows inventory, facts, packages and per-source collection status.

    Omitted winreg imports the local module and enables offline hive reads.
    Any supplied adapter selects remote semantics and skips offline hives.
    run supplies most commands. Offline hive load/unload still uses sh.
    machine overrides the local architecture.
    dotnet_dirs supplies runtime directory names for windows_microsoft.

    Read OS values, then Microsoft products, host facts, drivers and applications.
    Concatenate package groups without global deduplication. Missing modern UBR
    marks partial collection but uses revision zero. Client OS labels are inferred.
    Detected source failures preserve other rows, but malformed registry values,
    unexpected runner errors and invalid nested JSON can abort the collection.
    Local collection can temporarily mount hives and create policy export files."""
    remote = winreg is not None
    if not remote:
        import winreg
    build, ubr, dv, product, itype, edition, read_error = 0, None, "", "", "", "", None
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", 0,
                            winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
            def val(name, default=""):
                try:
                    return winreg.QueryValueEx(k, name)[0]
                except OSError:
                    return default
            build, ubr = int(val("CurrentBuild", 0) or 0), val("UBR", None)
            dv = val("DisplayVersion") or val("ReleaseId")
            product, itype = val("ProductName"), val("InstallationType")
            edition = val("EditionID")
    except OSError as e:  # still report the apps, and say the build wasn't read
        read_error = _read_problem(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion", e)
    build_read = _source(0, read_error or "CurrentBuild not found", failed=True) if read_error or not build else None
    if build >= 10240 and ubr is None:
        build_read = _source(1, "UBR not found: the build's revision is unknown")
    ubr = int(ubr or 0)
    machine = machine or platform.machine()
    name = msrc_product_name(build, dv, itype, machine)
    version = f"10.0.{build}.{ubr}"
    if build >= 22000:
        product = product.replace("Windows 10", "Windows 11")
    facts = {"edition_id": edition, "installation_type": itype, "esu": esu_active(name, run, edition=edition or "")}
    os_pkg = []
    if not name or not build:  # still report apps; the server shows why the OS isn't matched
        facts["os_unmatched"] = f"no exact MSRC product for {product} {dv} build {build} {itype} {machine}"
    elif build < 10240:  # 2012/R2 keep no update build revision: matched by end of support only, never by CVE
        facts["os_product"], facts["os_unmatched"] = name, f"{name} has no update build revision to compare with MSRC fixes"
    else:
        os_pkg = [{"ecosystem": "Windows", "name": name, "version": version, "source": None}]
    ms, ms_problem = windows_microsoft(winreg, run, dotnet_dirs)
    if ms_problem:
        facts["microsoft_check"] = ms_problem
    host, host_problem = windows_host_facts(run)
    facts.update(host)
    if host_problem:
        facts["host_check"] = host_problem
    drivers, driver_scan = windows_drivers(run)
    facts["driver_scan"] = driver_scan
    app_problems, hive_problems = [], []
    apps = windows_apps(winreg, problems=app_problems)
    offline = [] if remote else offline_user_apps(winreg, problems=hive_problems)
    unread = [k for k in ("pending_reboot", "baseline") if host.get(k) is None]
    # no judgement here: it only says what was read and how far it got (R4.3, spec section 14). The server decides what follows
    sources = {"windows_build": build_read or _source(len(os_pkg)),
               "uninstall": _source(len(apps), "; ".join(app_problems)),
               "user_hives": ({"state": "partial", "count": 0, "error": "profiles of users who aren't signed in aren't read over remoting"}
                              if remote else _source(len(offline), "; ".join(hive_problems))),
               "microsoft_products": _source(len(ms), ms_problem),
               "host_facts": _source(0, host_problem, failed=True) if host_problem else _source(len(host), f"not read: {', '.join(unread)}" if unread else None),
               "drivers": _source(len(drivers), None if driver_scan.get("complete") else driver_scan.get("problem") or "not every driver file was read")}
    return {"os_name": f"{product} {dv} ({machine}) build {version}", "ecosystem": "Windows", "agent_version": AGENT_VERSION,
            "facts": facts, "collection": {"v": 1, "sources": sources}, "packages": [*os_pkg, *apps, *offline, *ms, *drivers]}


def _source(count, problem=None, failed=False):
    """One line of the collection document: a list that was read and came back empty must not look like a read that failed (DECISIONS 80)."""
    d = {"state": "failed" if failed or (problem and not count) else "partial" if problem else "ok", "count": count}
    if problem:
        d["error"] = problem[:300]
        if "access denied" in problem:  # our own wording (_read_problem), never Windows'
            d["code"] = "access-denied"
    return d


# ---- agentless: an admin scans hosts from their own machine, as themselves. PowerShell remoting carries their identity,
# without a separate Windows password prompt. Report keys are cached locally (DECISIONS 65). What comes back is treated like any agent's report.
PS_REMOTE_DUMP = r"""
$ErrorActionPreference = 'SilentlyContinue'
$keys = [ordered]@{}
$denied = New-Object Collections.ArrayList
# a read that failed, as against a key that isn't there: by error category, whose name isn't translated
function Note($p, $errs) { foreach ($e in $errs) { if ($e.CategoryInfo.Category -ne 'ObjectNotFound' -and $denied.Count -lt 50) { [void]$denied.Add($p.ToLower()); break } } }
function Dump($p) {
  $ev = $null; $k = Get-Item -LiteralPath "Registry::$p" -ErrorVariable ev
  Note $p $ev
  if (-not $k) { return @() }
  $v = @{}
  foreach ($n in $k.GetValueNames()) { $d = $k.GetValue($n); if ($d -is [string] -or $d -is [int] -or $d -is [long]) { $v[$n] = $d } }
  $subs = @($k.GetSubKeyNames())
  $keys[$p.ToLower()] = @{ values = $v; subkeys = $subs }
  return $subs
}
$un = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
$roots = @("HKEY_LOCAL_MACHINE\$un", "HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall")
foreach ($sid in (Get-ChildItem 'Registry::HKEY_USERS').PSChildName) { if ($sid -match '^S-1-5-21-[0-9-]+$') { $roots += "HKEY_USERS\$sid\$un" } }
foreach ($r in $roots) { foreach ($s in Dump $r) { Dump "$r\$s" | Out-Null } }
$lm = 'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft'
foreach ($p in "$lm\Windows NT\CurrentVersion", "$lm\Office\ClickToRun\Configuration", "$lm\NET Framework Setup\NDP\v4\Full", "$lm\Microsoft SQL Server\Instance Names\SQL") { Dump $p | Out-Null }
$sql = $keys["$lm\Microsoft SQL Server\Instance Names\SQL".ToLower()]
if ($sql) { foreach ($id in $sql.values.Values) { Dump "$lm\Microsoft SQL Server\$id\Setup" | Out-Null } }
$dirs = @{}
foreach ($r in "$env:ProgramFiles\dotnet", "$env:ProgramFiles\dotnet\x64", "${env:ProgramFiles(x86)}\dotnet") {
  foreach ($s in 'shared\Microsoft.NETCore.App', 'shared\Microsoft.AspNetCore.App', 'sdk') {
    $ev = $null; $dirs[("$r\$s").ToLower()] = @(Get-ChildItem -LiteralPath "$r\$s" -Directory -ErrorVariable ev | ForEach-Object Name); Note "$r\$s" $ev
  }
}
ConvertTo-Json -Compress -Depth 6 -InputObject @{ host = $env:COMPUTERNAME; machine = $env:PROCESSOR_ARCHITECTURE; keys = $keys; dirs = $dirs; denied = @($denied) }
"""
SAFE_HOSTNAME = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,252})\Z")


class RemoteReg:
    """Partial in-memory winreg adapter over a trusted remote dump.

    keys is retained by reference and must use lowercased full paths. denied is
    copied to a set without normalization. No live registry handles or ACL checks
    exist. Nested values/subkey lists remain shared with the supplied mapping.
    """
    HKEY_LOCAL_MACHINE, HKEY_USERS, HKEY_CURRENT_USER = "hkey_local_machine", "hkey_users", "hkey_current_user"
    KEY_READ, KEY_WOW64_64KEY, KEY_WOW64_32KEY = 0, 0x100, 0x200

    class Key:
        """Collected path and shared values/subkeys, defaulting falsey fields to empty.

        Context entry returns this object. Exit returns False and closes no handle.
        """
        def __init__(self, path, d):
            self.path, self.values, self.subkeys = path, d.get("values") or {}, d.get("subkeys") or []

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def __init__(self, keys, denied=()):
        self.keys, self.denied = keys, set(denied)

    def OpenKey(self, root, path, reserved=0, access=0):
        """Return a collected registry Key under root and path strings, respecting the 32-bit view flag.

        root may also be a Key. reserved is accepted for winreg compatibility. Raise PermissionError
        for exactly listed denied paths or FileNotFoundError for absent paths.
        Only path is lowercased. The 32-bit flag rewrites an initial software path.
        Other access bits are ignored. Malformed mapping/key shapes can raise."""
        base = root.path if isinstance(root, self.Key) else root
        path = path.lower()
        if access & self.KEY_WOW64_32KEY and path.startswith("software\\"):
            path = "software\\wow6432node\\" + path[len("software\\"):]
        full = f"{base}\\{path}".rstrip("\\")
        if full in self.denied:
            raise PermissionError(full)
        if full not in self.keys:
            raise FileNotFoundError(full)
        return self.Key(full, self.keys[full])

    def EnumKey(self, k, i):
        """Return subkey at integer i from Key order or sorted derived hive names.

        Derived hive names are uppercase. Raise OSError at/past the end. Negative
        indices retain Python list behavior, including IndexError when too small.
        """
        subs = k.subkeys if isinstance(k, self.Key) else sorted({x[len(k) + 1:].split("\\")[0].upper() for x in self.keys if x.startswith(k + "\\")})  # a hive
        if i >= len(subs):
            raise OSError("no more")
        return subs[i]

    def EnumValue(self, k, i):
        """Return (name, value, 1) in dictionary order from collected Key k.

        The type value 1 is a placeholder. Raise OSError at/past the end. Negative
        indices retain Python list behavior, including IndexError when too small.
        """
        items = list(k.values.items())
        if i >= len(items):
            raise OSError("no more")
        return (*items[i], 1)

    def QueryValueEx(self, k, name):
        """Return (value, 1) for exact case-sensitive name in collected Key k.

        The type value 1 is a placeholder. Raise OSError when absent. This adapter
        does not implement Windows registry value-name case insensitivity.
        """
        if name not in k.values:
            raise OSError(name)
        return k.values[name], 1


def collect_remote(host, run=None):
    """Return (reported_hostname, inventory) through PowerShell remoting to host.

    host must match SAFE_HOSTNAME or AgentError is raised before execution.
    run defaults to sh. Each call writes a temporary UTF-8 BOM script, executes
    Invoke-Command and attempts file removal. The initial dump has timeout 600.

    A failed dump or invalid outer keys/dirs shape raises AgentError. Nested values
    remain trusted. Only AMD64 and ARM64 are recognized. Other architecture text
    falls back to AMD64. Later checks use separate remote calls, with no atomic
    snapshot. Offline profiles are skipped. Runner, file and shape errors can
    propagate. Temporary-file removal can also raise."""
    if not SAFE_HOSTNAME.match(host):
        raise AgentError(f"not a host name: {host!r}")
    run = run or sh

    def remote(cmd, **kw):  # a file, because a script as an argument hits the command line limit
        fd, path = tempfile.mkstemp(suffix=".ps1")
        try:
            with os.fdopen(fd, "w", encoding="utf-8-sig") as f:
                f.write(cmd[-1])
            return run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
                        PS_UTF8 + f"Invoke-Command -ComputerName {host} -FilePath '{path}' -ErrorAction Stop"], **kw)
        finally:
            os.unlink(path)
    rc, out = ps(remote, PS_REMOTE_DUMP, timeout=600)
    try:
        d = json.loads(out.strip().splitlines()[-1]) if rc == 0 else None
    except (ValueError, IndexError):
        d = None
    if not isinstance(d, dict) or not isinstance(d.get("keys"), dict) or not isinstance(d.get("dirs"), dict):
        raise AgentError(f"{host}: couldn't read it over PowerShell remoting: {out.strip()[-300:]}")
    dirs = {str(k).lower(): v for k, v in d["dirs"].items()}
    denied = {str(x).lower() for x in d.get("denied") or [] if isinstance(x, str)}

    def dotnet_dirs(path):
        if path.lower() in denied:
            raise PermissionError(path)
        got = dirs.get(path.lower()) or []
        return [str(x) for x in got] if isinstance(got, list) else [str(got)]
    machine = {"AMD64": "AMD64", "ARM64": "ARM64"}.get(str(d.get("machine")), "AMD64")
    return str(d.get("host") or host)[:255], collect_windows(RemoteReg(d["keys"], denied), remote, machine, dotnet_dirs)


def scan_remote(server, hosts, token, insecure_http=False, keys_path=None, run=None, post_fn=None):
    """Collect and report hosts sequentially, returning {input_host: error} failures.

    server is the exact cache key and reporting URL. token enrols cache misses.
    insecure_http passes through to post. keys_path defaults to the current user's
    .nimstead-remote-scan.json. run supplies collection commands and post_fn replaces
    post. Keys use lowercased reported hostnames and exact server strings; a host typed by
    name must report that name (first label), an address may report any.

    Unreadable/invalid JSON starts an empty cache. A new asset's key is saved before
    inventory upload. Cache writes truncate in place. Mode 0600 applies at creation,
    without repairing existing permissions or creating parent directories.

    AgentError, OSError, KeyError and subprocess.SubprocessError are recorded per
    host. Other failures, including invalid cache shapes, can abort the loop.
    Earlier server/local effects remain. Repeated input failures overwrite a key.
    Existing keys are reused without automatic re-enrolment or credential repair."""
    keys_path = keys_path or os.path.join(os.path.expanduser("~"), ".nimstead-remote-scan.json")
    send = post_fn or post
    try:
        with open(keys_path) as f:
            keys = json.load(f)
    except (OSError, ValueError):
        keys = {}
    failed = {}
    for host in hosts:
        try:
            name, inv = collect_remote(host, run)
            try:
                ipaddress.ip_address(host)
            except ValueError:  # typed by name: keys are cached by the reported name, so a host can't report as another one
                if host.split(".")[0][:15].lower() != name.split(".")[0][:15].lower():  # COMPUTERNAME is NetBIOS: 15 at most
                    raise AgentError(f"reports itself as {name}: scan it by that name") from None
            if server not in keys.get(name.lower(), {}):
                if not token:
                    raise AgentError("not enrolled yet: an enrolment token is required (NIMSTEAD_TOKEN)")
                res = send(server, "/api/agent/enroll", {"token": token, "hostname": name, "os_name": inv["os_name"], "ecosystem": inv["ecosystem"]}, insecure_http)
                keys.setdefault(name.lower(), {})[server] = res["agent_key"]
                fd = os.open(keys_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w") as f:
                    json.dump(keys, f)
            inv = with_link(inv, server, insecure_http, send)  # its key travels over this machine's link: that one counts
            send(server, "/api/agent/inventory", inv, insecure_http, key=keys[name.lower()][server])
            print(f"{name}: reported {len(inv['packages'])} packages")
        except (AgentError, OSError, KeyError, subprocess.SubprocessError) as e:
            failed[host] = str(e)
            print(f"{host}: {e}", file=sys.stderr)
    return failed


# Microsoft products MSRC publishes exact builds for (server: msproducts.py). Facts only, from fixed places; the server
# decides what they are compared with. Store packages: exactly these families (kept equal to msproducts.STORE_PACKAGES).
STORE_PACKAGES = ("Microsoft.Paint", "Microsoft.SecHealthUI", "Microsoft.HEVCVideoExtension", "Microsoft.MPEG2VideoExtension",
                  "Microsoft.RawImageExtension", "Microsoft.GamingServices")
PS_MICROSOFT = r"""
$o = [ordered]@{}
$ex = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\ExchangeServer\v15\Setup' -ErrorAction SilentlyContinue).MsiInstallPath
if ($ex -and (Test-Path -LiteralPath (Join-Path $ex 'Bin\ExSetup.exe'))) { $o.exchange = (Get-Item -LiteralPath (Join-Path $ex 'Bin\ExSetup.exe')).VersionInfo.FileVersionRaw.ToString() }
$sp = Join-Path $env:CommonProgramFiles 'microsoft shared\Web Server Extensions\16\ISAPI\Microsoft.SharePoint.dll'
if (Test-Path -LiteralPath $sp) { $o.sharepoint = (Get-Item -LiteralPath $sp).VersionInfo.FileVersionRaw.ToString() }
$fx = Join-Path $env:windir $(if ([Environment]::Is64BitOperatingSystem) { 'Microsoft.NET\Framework64\v4.0.30319\mscorlib.dll' } else { 'Microsoft.NET\Framework\v4.0.30319\mscorlib.dll' })
if (Test-Path -LiteralPath $fx) { $o.netfx = (Get-Item -LiteralPath $fx).VersionInfo.FileVersion }
$short = @()  # what couldn't be read in full, as against a product that isn't there
$apps = try { Get-AppxPackage -AllUsers -ErrorAction Stop } catch { $short += 'Store apps of other users'  # -AllUsers needs elevation; SYSTEM has it
  # over remoting on Server Core this one throws ("type initializer for '<Module>'"), which -ErrorAction can't silence: it lost the
  # whole block, .NET Framework and Defender too, in a scan across real hosts
  try { Get-AppxPackage -ErrorAction Stop } catch { $short += 'Store apps'; @() } }
$o.store = @($apps | Where-Object { @(%STORE%) -contains $_.Name } | ForEach-Object { @{ name = $_.Name; version = $_.Version.ToString() } })
$mp = Get-MpComputerStatus -ErrorAction SilentlyContinue
if ($mp) { $o.defender = @{ platform = $mp.AMProductVersion; engine = $mp.AMEngineVersion; mode = "$($mp.AMRunningMode)" } }
elseif (Get-Service -Name WinDefend -ErrorAction SilentlyContinue) { $short += 'Defender status' }
$o.short = @($short)
ConvertTo-Json -Compress -Depth 4 -InputObject $o
""".replace("%STORE%", ", ".join(f"'{n}'" for n in STORE_PACKAGES))


def _reg_values(reg, path, view, problems=None):
    """Value names and data under HKLM\\path in one registry view; [] if missing. A failed read goes in `problems`."""
    problems = problems if problems is not None else []
    try:
        k = reg.OpenKey(reg.HKEY_LOCAL_MACHINE, path, 0, reg.KEY_READ | view)
    except FileNotFoundError:
        return []
    except OSError as e:
        problems.append(_read_problem(path, e))
        return []
    out, i = [], 0
    with k:
        while True:
            try:
                name, data, _ = reg.EnumValue(k, i)
            except OSError as e:
                if not _list_ended(e):
                    problems.append(_read_problem(path, e))
                return out
            out.append((name, data))
            i += 1


def _dirs(path):
    return [e.name for e in os.scandir(path) if e.is_dir(follow_symlinks=False)]


def windows_microsoft(reg, run=None, dotnet_dirs=None):
    """Return (Microsoft package rows, problem string or None) from fixed sources.

    reg supplies winreg. run defaults to sh. dotnet_dirs(path) supplies directory
    names, otherwise use local directories. Select the newest numeric runtime
    patch per major/minor and SDK patch per feature band. This does not prove
    an application's selected runtime. Rows include Office, SQL, selected Store
    families, Defender, Exchange, SharePoint and .NET Framework when observed.

    Deduplicate name/version/source triples. Clip versions to 100 characters.
    Detected directory/registry failures append problems. Failed PowerShell output
    retains earlier rows. Individual unreported read errors can still omit facts.
    Malformed nested values and unexpected runner errors can abort collection."""
    out, seen, problems = [], set(), []

    def folders(path):
        try:
            return (dotnet_dirs or _dirs)(path)
        except FileNotFoundError:
            return []
        except OSError as e:
            problems.append(_read_problem(path, e))
            return []

    def add(name, version, source=None):
        item = (name, str(version).strip()[:100], source)
        if item[1] and item not in seen:
            seen.add(item)
            out.append({"ecosystem": "Microsoft", "name": name, "version": item[1], "source": source})
    # .NET from the runtime folders themselves (the registry keeps versions long uninstalled). Only the newest patch
    # of each major.minor. This is a collection heuristic, not proof of an application's runtime selection.
    pf, pf86 = os.environ.get("ProgramFiles", r"C:\Program Files"), os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
    for root, arch in ((ntpath.join(pf, "dotnet"), "native"), (ntpath.join(pf, "dotnet", "x64"), "x64"), (ntpath.join(pf86, "dotnet"), "x86")):
        for fx, name in (("Microsoft.NETCore.App", ".NET runtime"), ("Microsoft.AspNetCore.App", "ASP.NET Core")):
            newest = {}
            for v in folders(ntpath.join(root, "shared", fx)):
                if re.fullmatch(r"\d+\.\d+\.\d+", v):
                    mm = tuple(v.split(".")[:2])
                    if mm not in newest or version_tuple(v) > version_tuple(newest[mm]):
                        newest[mm] = v
            for v in newest.values():
                add(name, v, arch)
        newest = {}  # SDKs: newest of each feature band (8.0.1xx, 8.0.4xx), which Microsoft patches separately
        for v in folders(ntpath.join(root, "sdk")):
            if re.fullmatch(r"\d+\.\d+\.\d{3,}", v):
                band = (*v.split(".")[:2], v.split(".")[2][:-2])
                if band not in newest or version_tuple(v) > version_tuple(newest[band]):
                    newest[band] = v
        for v in newest.values():
            add(".NET SDK", v, arch)
    c2r = dict(_reg_values(reg, r"SOFTWARE\Microsoft\Office\ClickToRun\Configuration", reg.KEY_WOW64_64KEY, problems))
    if c2r.get("VersionToReport"):  # Microsoft 365 Apps / Office LTSC; a policy-set UpdateChannel wins over the CDN it came from
        add("Microsoft 365 Apps", c2r["VersionToReport"], str(c2r.get("UpdateChannel") or c2r.get("CDNBaseUrl") or "")[:200] or None)
    for inst, iid in _reg_values(reg, r"SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL", reg.KEY_WOW64_64KEY, problems):
        for n, v in _reg_values(reg, rf"SOFTWARE\Microsoft\Microsoft SQL Server\{iid}\Setup", reg.KEY_WOW64_64KEY, problems):
            if n == "PatchLevel":
                add("SQL Server", v, str(inst)[:100])
    rc, text = ps(run or sh, PS_MICROSOFT)
    try:
        d = json.loads(text.strip().splitlines()[-1]) if rc == 0 else None
    except (ValueError, IndexError):
        d = None
    if not isinstance(d, dict):
        return out, "; ".join([*problems, f"Microsoft product check failed: {text.strip()[-200:]}"])
    if d.get("exchange"):
        add("Exchange Server", d["exchange"])
    if d.get("sharepoint"):
        add("SharePoint Server", d["sharepoint"])
    release = dict(_reg_values(reg, r"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full", reg.KEY_WOW64_64KEY)).get("Release")
    if d.get("netfx") and release:  # "4.8.9363.0 built by: NET481REL1": mscorlib carries the build MSRC names as the fix
        add(".NET Framework", str(d["netfx"]).split()[0], str(release))
    for s in d.get("store") or []:
        if isinstance(s, dict) and s.get("name") in STORE_PACKAGES:
            add(s["name"], s.get("version", ""))
    df = d.get("defender") if isinstance(d.get("defender"), dict) else {}
    for part in ("platform", "engine"):
        if df.get(part):
            add(f"Defender {part}", df[part], df.get("mode") or None)
    short = [str(x)[:60] for x in d.get("short") or []][:5] if isinstance(d.get("short"), list) else []
    return out, "; ".join([*problems, *(f"not read: {x}" for x in short)]) or None


# Host state the server evaluates (winconfig.py, plan T10-T12, T36, T37, T42): a closed list read from fixed places.
# The server never names a registry path or setting. Some failed reads become null, others false or empty.
PS_HOST = r"""
$ErrorActionPreference = 'SilentlyContinue'
function Reg($path, $name) { $v = (Get-ItemProperty -LiteralPath "Registry::$path" -Name $name -ErrorAction SilentlyContinue).$name; if ($null -eq $v) { $null } else { $v } }
function UserWritable($p) {
  if (-not $p -or -not (Test-Path -LiteralPath $p)) { return $false }
  $acl = Get-Acl -LiteralPath $p
  foreach ($r in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
    if ($r.AccessControlType -ne 'Allow') { continue }
    if ($r.IdentityReference.Value -notin 'S-1-5-32-545', 'S-1-5-11', 'S-1-1-0', 'S-1-5-4') { continue }  # Users, Authenticated Users, Everyone, INTERACTIVE: by SID, names are localised
    if ($r.FileSystemRights -band 0x40116) { return $true }  # write data/add file, append, write attributes/EA, write DAC, owner
  }
  return $false
}
function FwAllows($rules, $port, $path) {  # an inbound allow rule covers this port for this program
  foreach ($r in $rules) {
    if ($r.prog -ne 'Any' -and [Environment]::ExpandEnvironmentVariables($r.prog) -ine $path) { continue }
    foreach ($lp in $r.ports) { if ("$lp" -eq 'Any' -or "$lp" -eq "$port" -or ("$lp" -match '^(\d+)-(\d+)$' -and [int]$Matches[1] -le $port -and $port -le [int]$Matches[2])) { return $true } }
  }
  return $false
}
$c = [ordered]@{}
$sb = $null; try { $sb = Confirm-SecureBootUEFI } catch { }
$c.secure_boot = $sb
$svc = 'HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing'
$c.uefica2023_status = Reg $svc 'UEFICA2023Status'; $c.uefica2023_error = Reg $svc 'UEFICA2023Error'
$ev = Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-TPM-WMI'; Id = 1801, 1808 } -MaxEvents 1
$c.secure_boot_last_event = if ($ev) { $ev.Id } else { $null }
$c.dbx_pca2011_revoked = $null
if ($sb) { try { $c.dbx_pca2011_revoked = [Text.Encoding]::ASCII.GetString((Get-SecureBootUEFI -Name dbx).Bytes) -match 'Microsoft Windows Production PCA 2011' } catch { } }
$c.cert_padding_check = @((Reg 'HKLM\SOFTWARE\Microsoft\Cryptography\Wintrust\Config' 'EnableCertPaddingCheck'), (Reg 'HKLM\SOFTWARE\WOW6432Node\Microsoft\Cryptography\Wintrust\Config' 'EnableCertPaddingCheck'))
$mm = 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management'
$c.spectre_override = Reg $mm 'FeatureSettingsOverride'; $c.spectre_mask = Reg $mm 'FeatureSettingsOverrideMask'
$smb = Get-SmbServerConfiguration
$c.smb1_server = if ($smb) { $smb.EnableSMB1Protocol } else { $null }
$c.smb_signing_required = if ($smb) { $smb.RequireSecuritySignature } else { $null }
$c.llmnr = Reg 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast'
$c.netbios_adapters = @(Get-ChildItem 'Registry::HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces' | ForEach-Object { (Get-ItemProperty $_.PSPath).NetbiosOptions } | Where-Object { $_ -ne 2 }).Count
$lsa = 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa'
$c.lm_compat = Reg $lsa 'LmCompatibilityLevel'; $c.run_as_ppl = Reg $lsa 'RunAsPPL'
$c.wdigest = Reg 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential'
$c.rdp_enabled = (Reg 'HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections') -eq 0
$c.rdp_nla = Reg 'HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication'
foreach ($t in 'TLS 1.0', 'TLS 1.1') { $c["$($t.Replace(' ','').ToLower())_server"] = Reg "HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\$t\Server" 'Enabled' }
$ntds = 'HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters'
$c.ldap_signing = Reg $ntds 'LDAPServerIntegrity'; $c.ldap_channel_binding = Reg $ntds 'LdapEnforceChannelBinding'
$c.always_install_elevated = Reg 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated'
$pol = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$c.uac_lua = Reg $pol 'EnableLUA'; $c.uac_admin_prompt = Reg $pol 'ConsentPromptBehaviorAdmin'; $c.remote_uac_off = Reg $pol 'LocalAccountTokenFilterPolicy'
$c.restrict_anonymous_sam = Reg $lsa 'RestrictAnonymousSAM'; $c.restrict_anonymous = Reg $lsa 'RestrictAnonymous'
$c.everyone_includes_anonymous = Reg $lsa 'EveryoneIncludesAnonymous'; $c.no_lm_hash = Reg $lsa 'NoLMHash'
$c.autorun = Reg 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun'
$c.smb_client_signing = Reg 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters' 'RequireSecuritySignature'
$c.insecure_guest_auth = Reg 'HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation' 'AllowInsecureGuestAuth'
$wr = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service'
$c.winrm_basic = Reg $wr 'AllowBasic'; $c.winrm_unencrypted = Reg $wr 'AllowUnencryptedTraffic'
$c.rdp_encryption = Reg 'HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'MinEncryptionLevel'
$c.safe_dll_search = Reg 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager' 'SafeDllSearchMode'
$c.auto_update_off = Reg 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'NoAutoUpdate'
$wl = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
$c.autologon_stored = ("$(Reg $wl 'AutoAdminLogon')" -eq '1') -and ("$(Reg $wl 'DefaultPassword')" -ne '')  # only whether one is stored, never the value
$c.script_block_logging = Reg 'HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging'
$c.ssl3_server = Reg 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 3.0\Server' 'Enabled'
$c.remote_registry_running = (Get-Service RemoteRegistry).Status -eq 'Running'
$snmp = 'Registry::HKLM\SYSTEM\CurrentControlSet\Services\SNMP\Parameters\ValidCommunities'
$c.snmp_default_community = if (Test-Path -LiteralPath $snmp) { $null -ne (Get-ItemProperty -LiteralPath $snmp).public -or $null -ne (Get-ItemProperty -LiteralPath $snmp).private } else { $false }
$c.guest_enabled = @(Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' -and $_.Enabled }).Count -gt 0
$c.password_policy = $null
$sp = Join-Path $env:TEMP ('nimstead-sec-' + [guid]::NewGuid() + '.inf')  # this process's own temp, not ProgramData: enrol runs before that is locked
secedit /export /areas SECURITYPOLICY /cfg $sp /quiet 2>$null | Out-Null
if (Test-Path -LiteralPath $sp) {
  $pp = [ordered]@{}; foreach ($l in Get-Content -LiteralPath $sp) { if ($l -match '^(MinimumPasswordLength|PasswordComplexity|LockoutBadCount|ClearTextPassword)\s*=\s*(\d+)') { $pp[$Matches[1]] = [int]$Matches[2] } }
  Remove-Item -LiteralPath $sp -Force; if ($pp.Count) { $c.password_policy = $pp }
}
$c.spooler_running = (Get-Service Spooler).Status -eq 'Running'
$unq = @(); $wsvc = @()
foreach ($s in Get-CimInstance Win32_Service) {
  $p = "$($s.PathName)".Trim()
  if (-not $p -or $p.StartsWith('"')) { $exe = ($p -split '"')[1] } else {
    $exe = if ($p -match '^(.+?\.exe)') { $Matches[1] } else { $p }
    if ($exe -match ' ' -and $exe -notmatch '^[A-Za-z]:\\Windows\\') {
      $parts = $exe -split ' '; $cand = ''
      for ($i = 0; $i -lt $parts.Count - 1; $i++) { $cand = ($cand + ' ' + $parts[$i]).Trim(); if (UserWritable (Split-Path $cand -Parent)) { $unq += $s.Name; break } }
    }
  }
  if ($exe -and $exe -notmatch '^[A-Za-z]:\\Windows\\' -and ((UserWritable $exe) -or (UserWritable (Split-Path $exe -Parent)))) { $wsvc += $s.Name }
}
$c.unquoted_service_paths = @($unq | Select-Object -Unique -First 20); $c.writable_service_binaries = @($wsvc | Select-Object -Unique -First 20)
$ps2 = Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root
$c.powershell2 = if ($ps2) { "$($ps2.State)" -eq 'Enabled' } else { $null }
$mp = Get-MpComputerStatus
$c.defender = if ($mp) { @{ mode = "$($mp.AMRunningMode)"; realtime = $mp.RealTimeProtectionEnabled; signature_age = $mp.AntivirusSignatureAge } } else { $null }
$c.firewall_off = @(Get-NetFirewallProfile | Where-Object { -not $_.Enabled } | ForEach-Object { "$($_.Name)" })
$bl = Get-BitLockerVolume -MountPoint $env:SystemDrive
$c.bitlocker_os = if ($bl) { "$($bl.ProtectionStatus)" } else { $null }
$certs = @()
foreach ($x in @(Get-ChildItem Cert:\LocalMachine\My, Cert:\LocalMachine\WebHosting | Select-Object -First 30)) {
  $bits = $null; try { $bits = $x.PublicKey.Key.KeySize } catch { }  # .NET Framework can't read every key type: null = can't tell
  $sub = "$($x.Subject)"
  $certs += [ordered]@{ subject = $sub.Substring(0, [Math]::Min(120, $sub.Length)); self_signed = $x.Subject -eq $x.Issuer; private_key = $x.HasPrivateKey
    not_after = $x.NotAfter.ToUniversalTime().ToString('o'); signature_oid = $x.SignatureAlgorithm.Value; key_oid = $x.PublicKey.Oid.Value; key_bits = $bits }
}
$fwr = $null
try {
  # only rules for a profile in use, and not a Store app's (Program Any, Port Any, but with an Owner: only that user's app container).
  # On a real Windows 11 those made every port read as allowed.
  # shortcut: interface and address scopes aren't read, so "WFD Driver-only" (System, any port, Wi-Fi Direct only) still reads System's listeners
  # (445, 139) as allowed; that raises priority, never hides one. Upgrade if it shows as noise.
  $act = @((Get-NetConnectionProfile -ErrorAction Stop).NetworkCategory | ForEach-Object { "$_" -replace 'DomainAuthenticated', 'Domain' })
  $on = @{}; Get-NetFirewallRule -PolicyStore ActiveStore -Enabled True -Direction Inbound -Action Allow -ErrorAction Stop |
    Where-Object { -not $_.Owner -and ("$($_.Profile)" -eq 'Any' -or @("$($_.Profile)" -split ',\s*' | Where-Object { $_ -in $act }).Count) } |
    ForEach-Object { $on[$_.InstanceID] = 1 }
  $apps = @{}; Get-NetFirewallApplicationFilter -PolicyStore ActiveStore -ErrorAction Stop | ForEach-Object { $apps[$_.InstanceID] = "$($_.Program)" }
  $fwr = @(Get-NetFirewallPortFilter -PolicyStore ActiveStore -ErrorAction Stop | Where-Object { $on[$_.InstanceID] -and "$($_.Protocol)" -in 'TCP', '6', 'Any' } | ForEach-Object { @{ ports = @($_.LocalPort); prog = $apps[$_.InstanceID] } })
} catch { }
$lis = [ordered]@{}
foreach ($t in Get-NetTCPConnection -State Listen) {
  $k = "$($t.LocalPort)/$($t.OwningProcess)"
  if ($t.LocalAddress -match '^(127\.|::1$)' -or $lis.Contains($k) -or $lis.Count -ge 60) { continue }
  $pr = Get-Process -Id $t.OwningProcess
  $fw = if (@($c.firewall_off).Count) { 'off' } elseif ($null -eq $fwr) { $null } elseif (FwAllows $fwr ([int]$t.LocalPort) "$($pr.Path)") { 'allowed' } else { 'blocked' }
  $lis[$k] = [ordered]@{ port = [int]$t.LocalPort; process = "$($pr.ProcessName)"; firewall = $fw }
}
# for attack paths across hosts (DECISIONS 112): this host's own addresses, the private addresses it has a connection open to
# (routing seen, nothing probed), its Administrators group by SID, and the domain accounts signed in here with their groups.
# Each is null when it can't be read, never an empty list that would read as "none"
$addrs = $null; try { $addrs = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop | Where-Object { $_.IPAddress -notmatch '^(127\.|169\.254\.)' } | ForEach-Object { "$($_.IPAddress)" } | Select-Object -Unique -First 16) } catch { }
$peers = $null; try { $peers = @(Get-NetTCPConnection -State Established -ErrorAction Stop | Where-Object { "$($_.RemoteAddress)" -match '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)' } | ForEach-Object { "$($_.RemoteAddress):$($_.RemotePort)" } | Select-Object -Unique -First 64) } catch { }
$admins = $null; try { $admins = @(Get-LocalGroupMember -SID S-1-5-32-544 -ErrorAction Stop | ForEach-Object { "$($_.SID)" } | Select-Object -First 50) } catch { }
$signed = $null
try {
  $s = [ordered]@{}; $partial = $false
  $me = (Get-LocalUser -ErrorAction Stop | Select-Object -First 1).SID.AccountDomainSid.Value  # this machine's own accounts
  foreach ($u in @(Get-CimInstance Win32_LoggedOnUser -ErrorAction Stop)) {
    $sid = $null; try { $sid = (New-Object Security.Principal.NTAccount("$($u.Antecedent.Domain)", "$($u.Antecedent.Name)")).Translate([Security.Principal.SecurityIdentifier]).Value } catch { }
    if (-not $sid -or $sid -notlike 'S-1-5-21-*' -or $s.Contains($sid)) { continue }
    $s[$sid] = 1
    if ((New-Object Security.Principal.SecurityIdentifier($sid)).AccountDomainSid.Value -eq $me) { continue }  # a local account: no AD groups
    # a domain account's groups are what B's Administrators group names (Domain Admins): without them the list would hide an
    # edge, so one failed lookup makes the whole fact unreadable (real lab, 2026-11-06: a lookup failed after a ticket purge)
    try { $o = [ADSI]"LDAP://<SID=$sid>"; $o.RefreshCache(@('tokenGroups')); $gs = @($o.Properties['tokenGroups']); if (-not $gs.Count) { $partial = $true }
      foreach ($g in $gs) { $s[(New-Object Security.Principal.SecurityIdentifier($g, 0)).Value] = 1 } } catch { $partial = $true }
  }
  if (-not $partial) { $signed = @($s.Keys | Select-Object -First 100) }
} catch { }
$cs = Get-CimInstance Win32_ComputerSystem
$wu = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
$roles = if (Get-Command Get-WindowsFeature) { @(Get-WindowsFeature | Where-Object Installed | ForEach-Object Name) } else {
  @(Get-WindowsOptionalFeature -Online | Where-Object State -eq 'Enabled' | ForEach-Object FeatureName) }
$last = $null; try { $last = (New-Object -ComObject Microsoft.Update.AutoUpdate).Results.LastInstallationSuccessDate.ToString('o') } catch { }
$pending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
ConvertTo-Json -Compress -Depth 4 -InputObject ([ordered]@{ config = $c; roles = @($roles | Select-Object -First 400);
  machine_certs = @($certs); listening = @($lis.Values); addresses = $addrs; peers = $peers; local_admins = $admins; signed_in_sids = $signed;
  domain_role = [int]$cs.DomainRole; domain = "$($cs.Domain)"; cluster = Reg 'HKLM\Cluster' 'ClusterName';
  wsus = if ((Reg "$wu\AU" 'UseWUServer') -eq 1) { Reg $wu 'WUServer' } else { $null };
  wufb_quality_deferral_days = Reg $wu 'DeferQualityUpdatesPeriodInDays'; pending_reboot = $pending; last_update_success = $last })
"""
HOST_FACTS = ("config", "roles", "domain_role", "domain", "cluster", "wsus", "wufb_quality_deferral_days", "pending_reboot",
              "last_update_success", "machine_certs", "listening", "addresses", "peers", "local_admins", "signed_in_sids")


# Benchmark settings the server judges (winbaseline.py, DECISIONS 75): a closed list in the signed agent, generated once from
# the STIGs by scripts/xccdf_rules.py and reviewed. The server can't add to it or choose from it (DECISIONS 7, 27); a rule whose
# value isn't here simply reads "not assessed". Each entry is "HKLM path|value name".
BASELINE_REG = (
    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon|CachedLogonsCount",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\CredUI|EnumerateAdministrators",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer|NoAutorun",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\policies\Explorer|NoDriveTypeAutoRun",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer|NoWebServices",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer|PreXPSP2ShellProtocolBehavior",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit|ProcessCreationIncludeCmdLine_Enabled",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters|DevicePKInitEnabled",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters|SupportedEncryptionTypes",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|ConsentPromptBehaviorAdmin",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|ConsentPromptBehaviorUser",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|DisableAutomaticRestartSignOn",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|EnableInstallerDetection",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|EnableLUA",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|EnableSecureUIAPaths",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|EnableUIADesktopToggle",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|EnableVirtualization",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|FilterAdministratorToken",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|InactivityTimeoutSecs",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|LocalAccountTokenFilterPolicy",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|MSAOptional",
    r"SOFTWARE\Policies\Microsoft\Cryptography|ForceKeyProtection",
    r"SOFTWARE\Policies\Microsoft\Internet Explorer\Feeds|AllowBasicAuthInClear",
    r"SOFTWARE\Policies\Microsoft\Internet Explorer\Feeds|DisableEnclosureDownload",
    r"SOFTWARE\Policies\Microsoft\MicrosoftAccount|DisableUserAuth",
    r"SOFTWARE\Policies\Microsoft\Power\PowerSettings\0e796bdb-100d-47d6-a2d5-f7d2daa51f51|ACSettingIndex",
    r"SOFTWARE\Policies\Microsoft\Power\PowerSettings\0e796bdb-100d-47d6-a2d5-f7d2daa51f51|DCSettingIndex",
    r"SOFTWARE\Policies\Microsoft\Windows NT\Printers|DisableHTTPPrinting",
    r"SOFTWARE\Policies\Microsoft\Windows NT\Printers|DisableWebPnPDownload",
    r"SOFTWARE\Policies\Microsoft\Windows NT\Rpc|RestrictRemoteClients",
    r"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services|DisablePasswordSaving",
    r"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services|fAllowToGetHelp",
    r"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services|fDisableCdm",
    r"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services|fEncryptRPCTraffic",
    r"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services|fPromptForPassword",
    r"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services|MinEncryptionLevel",
    r"SOFTWARE\Policies\Microsoft\Windows\AppCompat|DisableInventory",
    r"SOFTWARE\Policies\Microsoft\Windows\AppPrivacy|LetAppsActivateWithVoice",
    r"SOFTWARE\Policies\Microsoft\Windows\AppPrivacy|LetAppsActivateWithVoiceAboveLock",
    r"SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation|AllowProtectedCreds",
    r"SOFTWARE\Policies\Microsoft\Windows\DataCollection|AllowTelemetry",
    r"SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization|DODownloadMode",
    r"SOFTWARE\Policies\Microsoft\Windows\Explorer|NoAutoplayfornonVolume",
    r"SOFTWARE\Policies\Microsoft\Windows\Explorer|NoDataExecutionPrevention",
    r"SOFTWARE\Policies\Microsoft\Windows\Explorer|NoHeapTerminationOnCorruption",
    r"SOFTWARE\Policies\Microsoft\Windows\Group Policy\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}|NoGPOListChanges",
    r"SOFTWARE\Policies\Microsoft\Windows\Installer|AlwaysInstallElevated",
    r"SOFTWARE\Policies\Microsoft\Windows\Installer|EnableUserControl",
    r"SOFTWARE\Policies\Microsoft\Windows\Installer|SafeForScripting",
    r"Software\Policies\Microsoft\Windows\Kernel DMA Protection|DeviceEnumerationPolicy",
    r"SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation|AllowInsecureGuestAuth",
    r"SOFTWARE\Policies\Microsoft\Windows\Network Connections|NC_ShowSharedAccessUI",
    r"SOFTWARE\Policies\Microsoft\Windows\Personalization|NoLockScreenSlideshow",
    r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging|EnableScriptBlockLogging",
    r"SOFTWARE\Policies\Microsoft\Windows\System|DontDisplayNetworkSelectionUI",
    r"SOFTWARE\Policies\Microsoft\Windows\System|EnumerateLocalUsers",
    r"SOFTWARE\Policies\Microsoft\Windows\WcmSvc\GroupPolicy|fBlockNonDomain",
    r"SOFTWARE\Policies\Microsoft\Windows\WcmSvc\GroupPolicy|fMinimizeConnections",
    r"SOFTWARE\Policies\Microsoft\Windows\Windows Search|AllowIndexingEncryptedStoresOrItems",
    r"SOFTWARE\Policies\Microsoft\Windows\WinRM\Client|AllowBasic",
    r"SOFTWARE\Policies\Microsoft\Windows\WinRM\Client|AllowDigest",
    r"SOFTWARE\Policies\Microsoft\Windows\WinRM\Client|AllowUnencryptedTraffic",
    r"SOFTWARE\Policies\Microsoft\Windows\WinRM\Service|AllowBasic",
    r"SOFTWARE\Policies\Microsoft\Windows\WinRM\Service|AllowUnencryptedTraffic",
    r"SOFTWARE\Policies\Microsoft\Windows\WinRM\Service|DisableRunAs",
    r"SYSTEM\CurrentControlSet\Control\Lsa\FIPSAlgorithmPolicy|Enabled",
    r"SYSTEM\CurrentControlSet\Control\LSA\MSV1_0|allownullsessionfallback",
    r"SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0|NTLMMinClientSec",
    r"SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0|NTLMMinServerSec",
    r"SYSTEM\CurrentControlSet\Control\LSA\pku2u|AllowOnlineID",
    r"SYSTEM\CurrentControlSet\Control\Lsa|EveryoneIncludesAnonymous",
    r"SYSTEM\CurrentControlSet\Control\Lsa|LimitBlankPasswordUse",
    r"SYSTEM\CurrentControlSet\Control\Lsa|LmCompatibilityLevel",
    r"SYSTEM\CurrentControlSet\Control\Lsa|NoLMHash",
    r"SYSTEM\CurrentControlSet\Control\Lsa|RestrictAnonymous",
    r"SYSTEM\CurrentControlSet\Control\Lsa|RestrictAnonymousSAM",
    r"SYSTEM\CurrentControlSet\Control\Lsa|RestrictRemoteSAM",
    r"SYSTEM\CurrentControlSet\Control\Lsa|SCENoApplyLegacyAuditPolicy",
    r"SYSTEM\CurrentControlSet\Control\LSA|UseMachineId",
    r"SYSTEM\CurrentControlSet\Control\SecurityProviders\Wdigest|UseLogonCredential",
    r"SYSTEM\CurrentControlSet\Control\Session Manager\kernel|DisableExceptionChainValidation",
    r"SYSTEM\CurrentControlSet\Control\Session Manager|ProtectionMode",
    r"SYSTEM\CurrentControlSet\Services\LanManServer\Parameters|EnableSecuritySignature",
    r"SYSTEM\CurrentControlSet\Services\LanManServer\Parameters|RequireSecuritySignature",
    r"SYSTEM\CurrentControlSet\Services\LanManServer\Parameters|RestrictNullSessAccess",
    r"SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters|EnablePlainTextPassword",
    r"SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters|EnableSecuritySignature",
    r"SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters|RequireSecuritySignature",
    r"SYSTEM\CurrentControlSet\Services\LDAP|LDAPClientIntegrity",
    r"SYSTEM\CurrentControlSet\Services\Netbt\Parameters|NoNameReleaseOnDemand",
    r"SYSTEM\CurrentControlSet\Services\Netlogon\Parameters|DisablePasswordChange",
    r"SYSTEM\CurrentControlSet\Services\Netlogon\Parameters|MaximumPasswordAge",
    r"SYSTEM\CurrentControlSet\Services\Netlogon\Parameters|RefusePasswordChange",
    r"SYSTEM\CurrentControlSet\Services\Netlogon\Parameters|RequireSignOrSeal",
    r"SYSTEM\CurrentControlSet\Services\Netlogon\Parameters|RequireStrongKey",
    r"SYSTEM\CurrentControlSet\Services\Netlogon\Parameters|SealSecureChannel",
    r"SYSTEM\CurrentControlSet\Services\Netlogon\Parameters|SignSecureChannel",
    r"SYSTEM\CurrentControlSet\Services\NTDS\Parameters|LDAPServerEnforceIntegrity",
    r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters|DisableIPSourceRouting",
    r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters|DisableIPSourceRouting",
    r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters|EnableICMPRedirect",
)
BASELINE_AUDIT = (  # audit subcategories, by GUID: Windows translates their names
    "{0CCE9210-69AE-11D9-BED3-505054503030}",
    "{0CCE9211-69AE-11D9-BED3-505054503030}",
    "{0CCE9212-69AE-11D9-BED3-505054503030}",
    "{0CCE9213-69AE-11D9-BED3-505054503030}",
    "{0CCE9214-69AE-11D9-BED3-505054503030}",
    "{0CCE9215-69AE-11D9-BED3-505054503030}",
    "{0CCE9216-69AE-11D9-BED3-505054503030}",
    "{0CCE9217-69AE-11D9-BED3-505054503030}",
    "{0CCE921B-69AE-11D9-BED3-505054503030}",
    "{0CCE921C-69AE-11D9-BED3-505054503030}",
    "{0CCE9224-69AE-11D9-BED3-505054503030}",
    "{0CCE9227-69AE-11D9-BED3-505054503030}",
    "{0CCE9228-69AE-11D9-BED3-505054503030}",
    "{0CCE922B-69AE-11D9-BED3-505054503030}",
    "{0CCE922F-69AE-11D9-BED3-505054503030}",
    "{0CCE9230-69AE-11D9-BED3-505054503030}",
    "{0CCE9231-69AE-11D9-BED3-505054503030}",
    "{0CCE9232-69AE-11D9-BED3-505054503030}",
    "{0CCE9234-69AE-11D9-BED3-505054503030}",
    "{0CCE9235-69AE-11D9-BED3-505054503030}",
    "{0CCE9236-69AE-11D9-BED3-505054503030}",
    "{0CCE9237-69AE-11D9-BED3-505054503030}",
    "{0CCE923A-69AE-11D9-BED3-505054503030}",
    "{0CCE923B-69AE-11D9-BED3-505054503030}",
    "{0CCE923C-69AE-11D9-BED3-505054503030}",
    "{0CCE923F-69AE-11D9-BED3-505054503030}",
    "{0CCE9244-69AE-11D9-BED3-505054503030}",
    "{0CCE9248-69AE-11D9-BED3-505054503030}",
    "{0CCE9249-69AE-11D9-BED3-505054503030}",
)
BASELINE_RIGHTS = (  # user rights, by constant: Windows translates their names too
    "SeAuditPrivilege", "SeBackupPrivilege", "SeCreateGlobalPrivilege", "SeCreatePagefilePrivilege",
    "SeCreatePermanentPrivilege", "SeCreateTokenPrivilege", "SeDebugPrivilege", "SeDenyBatchLogonRight",
    "SeDenyInteractiveLogonRight", "SeDenyNetworkLogonRight", "SeDenyRemoteInteractiveLogonRight", "SeDenyServiceLogonRight",
    "SeEnableDelegationPrivilege", "SeImpersonatePrivilege", "SeIncreaseBasePriorityPrivilege", "SeInteractiveLogonRight",
    "SeLoadDriverPrivilege", "SeLockMemoryPrivilege", "SeMachineAccountPrivilege", "SeManageVolumePrivilege",
    "SeNetworkLogonRight", "SeProfileSingleProcessPrivilege", "SeRemoteInteractiveLogonRight", "SeRemoteShutdownPrivilege",
    "SeRestorePrivilege", "SeSystemEnvironmentPrivilege", "SeSystemtimePrivilege", "SeTakeOwnershipPrivilege",
    "SeTcbPrivilege", "SeTrustedCredManAccessPrivilege",
)
# A value that isn't there is null; one that can't be read, or has a type no rule expects, is left out: "not assessed", not a fail.
PS_BASELINE = r"""
$ErrorActionPreference = 'SilentlyContinue'
$reg = [ordered]@{}
$lm = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
foreach ($e in '__REG__' -split ';') {
  $p, $n = $e -split '\|', 2
  try {
    $k = $lm.OpenSubKey($p)
    if ($null -eq $k -or $k.GetValueNames() -notcontains $n) { $reg[$e] = $null; continue }
    $v = $k.GetValue($n, $null, 'DoNotExpandEnvironmentNames')
    if ($v -is [int]) { $v = [BitConverter]::ToUInt32([BitConverter]::GetBytes($v), 0) }  # a DWORD reads back signed
    if ($v -is [uint32] -or $v -is [string]) { $reg[$e] = $v }
  } catch { }
}
# No translated word is read (DECISIONS 68, 76). auditpol's table: its numeric last column, found from the GUID, whatever the other
# columns say. secedit's file: rights by constant and holders by SID. A name secedit couldn't turn into a SID is resolved here;
# one that won't resolve is "?", which reads "not assessed". Both files go in this process's own temp (enrol runs before ProgramData\Nimstead is locked).
$dir = $env:TEMP
$audit = [ordered]@{}
$f = Join-Path $dir ('audit-' + [guid]::NewGuid() + '.csv')
auditpol /backup /file:$f 2>$null | Out-Null
if (Test-Path -LiteralPath $f) {
  foreach ($l in Get-Content -LiteralPath $f) { if ($l -match '(\{[0-9A-Fa-f-]{36}\}),.*,([0-3])\s*$') { $audit[$Matches[1].ToUpper()] = [int]$Matches[2] } }
  Remove-Item -LiteralPath $f -Force
}
$rights = [ordered]@{}
$f = Join-Path $dir ('rights-' + [guid]::NewGuid() + '.inf')
secedit /export /areas USER_RIGHTS /cfg $f /quiet 2>$null | Out-Null
if (Test-Path -LiteralPath $f) {
  $held = @{}; $found = $false; $in = $false
  foreach ($l in Get-Content -LiteralPath $f) {
    if ($l -match '^\[') { $in = $l -match '^\[Privilege Rights\]'; if ($in) { $found = $true }; continue }
    if ($in -and $l -match '^(Se\w+)\s*=\s*(.*)$') {
      $right = $Matches[1]; $sids = @()
      foreach ($h in ($Matches[2] -split ',')) {
        $h = $h.Trim(); if (-not $h) { continue }
        if ($h.StartsWith('*')) { $sids += $h.Substring(1) } else {
          try { $sids += (New-Object Security.Principal.NTAccount($h)).Translate([Security.Principal.SecurityIdentifier]).Value } catch { $sids += '?' }
        }
      }
      $held[$right] = $sids
    }
  }
  Remove-Item -LiteralPath $f -Force
  if ($found) { foreach ($r in '__RIGHTS__' -split ';') { if ($held.ContainsKey($r)) { $rights[$r] = [object[]]$held[$r] } else { $rights[$r] = [object[]]@() } } }
}
ConvertTo-Json -Compress -Depth 4 -InputObject ([ordered]@{ reg = $reg; audit = $audit; rights = $rights })
""".replace("__REG__", ";".join(BASELINE_REG)).replace("__RIGHTS__", ";".join(BASELINE_RIGHTS))
BASELINE_HOLDER = re.compile(r"^(S-1-[0-9-]{1,180}|\?)\Z")
BASELINE_MAX_BYTES = 20_000  # the server drops a whole report's facts over 64 KB (app.py, facts_ok); these must never cost the rest


def baseline_id(entry):
    """Return the first eight hex digits of SHA-256 for lowercased UTF-8 entry.

    entry is a registry path/value string. This 32-bit identifier is not a
    collision-free identity or a security signature. Invalid types can raise."""
    return hashlib.sha256(entry.lower().encode()).hexdigest()[:8]


def last_json(out):
    """Decode the last output line whose first character is an opening brace.

    out is command-output text. Ignore later lines without that prefix. An invalid
    selected JSON line raises ValueError without trying an earlier object. Leading
    spaces on an interior line prevent selection. Raise ValueError if none matches."""
    for line in reversed(out.strip().splitlines()):
        if line.startswith("{"):
            return json.loads(line)
    raise ValueError("no JSON object in the output")


def windows_baseline_facts(run=None):
    """Return filtered reg/audit/rights facts, or None for failed/oversize output.

    run defaults to sh and executes PS_BASELINE, including temporary policy exports.
    Registry keys use baseline_id. Keep null, non-bool integers and strings clipped
    to 100 characters. Only configured audit GUIDs and rights survive. Audit values
    use membership in 0..3, which also accepts equal Boolean/numeric values.
    Rights permit at most 30 SID-shaped strings or question-mark placeholders.

    Missing entries stay absent. Null registry values remain explicit. Above
    20,000 serialized characters, drop all rights and check again. This check uses
    json.dumps length, not the encoded request size. Unexpected runner errors
    propagate. Missing facts do not prove a successful benchmark assessment."""
    rc, out = ps(run or sh, PS_BASELINE)
    try:
        d = last_json(out) if rc == 0 else None
    except ValueError:
        d = None
    if not isinstance(d, dict) or not isinstance(d.get("reg"), dict):
        return None
    reg = {}
    for e in BASELINE_REG:
        v = d["reg"].get(e, reg)  # reg itself is just "not in the answer"
        if v is None or (isinstance(v, int) and not isinstance(v, bool)):
            reg[baseline_id(e)] = v
        elif isinstance(v, str):
            reg[baseline_id(e)] = v[:100]
    audit = d.get("audit") if isinstance(d.get("audit"), dict) else {}
    rights = d.get("rights") if isinstance(d.get("rights"), dict) else {}
    facts = {"reg": reg, "audit": {g: audit[g] for g in BASELINE_AUDIT if audit.get(g) in (0, 1, 2, 3)},
             "rights": {r: rights[r] for r in BASELINE_RIGHTS if isinstance(rights.get(r), list) and len(rights[r]) <= 30
                        and all(isinstance(s, str) and BASELINE_HOLDER.match(s) for s in rights[r])}}
    if len(json.dumps(facts)) > BASELINE_MAX_BYTES:  # only a host with very long rights lists gets here
        facts["rights"] = {}
    return facts if len(json.dumps(facts)) <= BASELINE_MAX_BYTES else None


def windows_host_facts(run=None):
    """Return (host facts, None), or ({}, problem) for failed PS_HOST output.

    run defaults to sh. Copy only HOST_FACTS keys without validating their nested
    values. Missing keys become None. Add a baseline from a separate command when
    available. An absent baseline alone does not produce a problem string.
    Output can mix observations and approximations. Runner errors can propagate."""
    rc, out = ps(run or sh, PS_HOST)
    try:
        d = last_json(out) if rc == 0 else None
    except ValueError:
        d = None
    if not isinstance(d, dict):
        return {}, f"host check failed: {out.strip()[-200:]}"
    facts = {k: d.get(k) for k in HOST_FACTS}
    if (baseline := windows_baseline_facts(run)) is not None:  # its own script: a failure here costs only these rules
        facts["baseline"] = baseline
    return facts, None


# Driver files' SHA-256 (DECISIONS 71): loaded drivers first, then *.sys directly in System32\drivers, which is also how a
# planted driver that isn't loaded yet is seen. Read only, fixed places, no driver is opened as anything but a file.
# Hash values and CIM's Started flag don't change with Windows' language (DECISIONS 68). The file and time caps keep it bounded.
PS_DRIVERS = r"""
$ErrorActionPreference = 'SilentlyContinue'
$native = Join-Path $env:SystemRoot 'Sysnative'  # a 32-bit process asking for System32 gets SysWOW64
$sys = if (Test-Path -LiteralPath $native) { $native } else { Join-Path $env:SystemRoot 'System32' }
$found = [ordered]@{}; $bad = 0; $big = 0; $stopped = $false
$loaded = @(Get-CimInstance Win32_SystemDriver -Filter 'Started = TRUE')
if (-not $loaded.Count) { $bad++ }
foreach ($d in $loaded) {
  $p = "$($d.PathName)".Trim().Trim('"') -replace '^\\\?\?\\', ''
  if ($p -imatch '^\\SystemRoot\\(.*)$') { $p = $Matches[1] }
  if ($p -notmatch '^[A-Za-z]:\\') { $p = Join-Path $env:SystemRoot $p }
  $found[($p -ireplace '\\system32\\', ('\' + (Split-Path $sys -Leaf) + '\')).ToLowerInvariant()] = $true
}
foreach ($f in Get-ChildItem -LiteralPath (Join-Path $sys 'drivers') -Filter '*.sys' -File -Force) {
  $k = $f.FullName.ToLowerInvariant(); if (-not $found.Contains($k)) { $found[$k] = $false }
}
$rows = New-Object Collections.ArrayList
$clock = [Diagnostics.Stopwatch]::StartNew()
foreach ($k in $found.Keys) {
  if ($rows.Count -ge 3000 -or $clock.Elapsed.TotalSeconds -gt 180) { $stopped = $true; break }
  $i = Get-Item -LiteralPath $k -Force
  if (-not $i) { $bad++; continue }
  if ($i.Length -gt 134217728) { $big++; continue }  # 128 MiB
  $h = Get-FileHash -LiteralPath $k -Algorithm SHA256
  if ($h) { [void]$rows.Add(@($i.Name, $h.Hash.ToLowerInvariant(), [bool]$found[$k])) } else { $bad++ }
}
ConvertTo-Json -Compress -Depth 3 -InputObject ([ordered]@{ drivers = @($rows); unreadable = $bad; too_large = $big; stopped = $stopped })
"""
SAFE_SHA256 = re.compile(r"[0-9a-f]{64}\Z")


def windows_drivers(run=None):
    """Return (WinDriver package rows, scan summary) from PS_DRIVERS via run or sh.

    Failed/invalid/empty outer output returns no rows and complete=False. Validate
    each row's shape, filename length and lowercase SHA-256. Source is loaded only
    for literal True, otherwise on disk. Invalid rows are silently discarded.

    For a nonempty raw driver list, complete requires unreadable==0 and stopped
    is False. It does not count rejected rows or too_large. A complete result can
    therefore contain zero packages or omit oversized files. Summary counters are
    copied without type validation. Unexpected runner errors propagate."""
    rc, out = ps(run or sh, PS_DRIVERS)
    try:
        d = json.loads(out.strip().splitlines()[-1]) if rc == 0 else None
    except (ValueError, IndexError):
        d = None
    if not isinstance(d, dict) or not isinstance(d.get("drivers"), list) or not d["drivers"]:
        return [], {"complete": False, "problem": f"driver check failed: {out.strip()[-200:]}"}
    pkgs = [{"ecosystem": "WinDriver", "name": r[0].lower(), "version": r[1], "source": "loaded" if r[2] is True else "on disk"}
            for r in d["drivers"] if isinstance(r, list) and len(r) == 3 and isinstance(r[0], str) and 0 < len(r[0]) <= 255
            and isinstance(r[1], str) and SAFE_SHA256.match(r[1])]
    return pkgs, {"hashed": len(pkgs), "too_large": d.get("too_large"), "unreadable": d.get("unreadable"), "stopped": d.get("stopped"),
                  "complete": d.get("unreadable") == 0 and d.get("stopped") is False}


# (product prefix, first UTC day ESU applies, editions or None for any): Microsoft Lifecycle, reviewed 2026-12-04.
# 21H2 is also plain Enterprise (ended 2024, no ESU) and IoT LTSC (supported to 2032), so only LTSC 2021 editions count
ESU_PRODUCTS = [(re.compile(r"^Windows (10 Version 22H2|Server 2012)"), "", None),
                (re.compile(r"^Windows Server 2016"), "2027-01-13", None),
                (re.compile(r"^Windows 10 Version 21H2"), "2027-01-13", {"EnterpriseS", "EnterpriseSN"})]
PS_ESU = ("@(Get-CimInstance SoftwareLicensingProduct -Filter \"LicenseStatus=1 and PartialProductKey is not null\" | "
          "Where-Object { $_.Name -match 'ESU' }).Count")
PS_EDITION = "(Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion').EditionID"


def esu_active(product, run=None, today=None, edition=None):
    """Return an ESU licence-name observation as True, False or None.

    Only a product (and edition) in ESU_PRODUCTS whose support has ended by today (ISO date,
    default the UTC date) is asked; otherwise return None, so a supported machine is never told
    it lacks a licence. edition is the registry EditionID when the caller has it; otherwise it
    is read only where a rule needs it. run defaults to sh. Successful digit output means whether
    an active licensing product with ESU in its name was found. Failed/unparseable output returns
    None. Runner errors propagate. This does not establish that a specific security update is
    available or installed."""
    pattern, starts, editions = next((r for r in ESU_PRODUCTS if r[0].match(product or "")), (None, "", None))
    if not pattern or (today or time.strftime("%Y-%m-%d", time.gmtime())) < starts:
        return None
    run = run or sh
    if editions:
        if edition is None:
            rc, edition = ps(run, PS_EDITION)
            edition = edition if rc == 0 else ""
        if edition.strip() not in editions:
            return None
    rc, out = ps(run, PS_ESU)
    return int(out.strip()) > 0 if rc == 0 and out.strip().isdigit() else None


# The machine's own neighbour (ARP/NDP) table: addresses it has already talked to on its links. Read only; nothing is
# sent on the network (tasks/plan-network.md N6). The server lists the ones no agent accounts for.
NEIGHBOURS_MAX = 1024
PROC_ARP = "/proc/net/arp"
NEIGH_STATES = {"REACHABLE", "STALE", "DELAY", "PROBE", "PERMANENT"}  # a live or recently confirmed entry, not FAILED/INCOMPLETE
# Get-NetNeighbor's State is an enum, the same in every Windows language (DECISIONS 68)
PS_NEIGHBOURS = ("Get-NetNeighbor -State Reachable,Stale,Permanent -ErrorAction SilentlyContinue | "
                 "Select-Object IPAddress,LinkLayerAddress,InterfaceAlias | ConvertTo-Json -Compress")
_MAC = re.compile(r"^([0-9a-f]{2})[:-]([0-9a-f]{2})[:-]([0-9a-f]{2})[:-]([0-9a-f]{2})[:-]([0-9a-f]{2})[:-]([0-9a-f]{2})$")


def unicast_mac(mac):
    """mac lower case with colons, or None if it isn't one device's: unparseable, all zeros, broadcast or multicast."""
    m = _MAC.match(str(mac or "").strip().lower())
    if not m or int(m[1], 16) & 1 or m.groups() == ("00",) * 6:  # the group bit marks broadcast and multicast MACs
        return None
    return ":".join(m.groups())


def unicast_ip(ip):
    """ip as a canonical string (any %zone dropped), or None for multicast, broadcast, unspecified, loopback or unparseable."""
    try:
        addr = ipaddress.ip_address(str(ip).split("%")[0])
    except ValueError:
        return None
    return None if addr.is_multicast or addr.is_unspecified or addr.is_loopback or str(addr) == "255.255.255.255" else str(addr)


def neighbour(ip, mac, interface):
    """One {ip, mac, interface} row, or None when either half is unusable (unicast_ip, unicast_mac)."""
    ip, mac = unicast_ip(ip), unicast_mac(mac)
    return {"ip": ip, "mac": mac, "interface": str(interface or "")[:64]} if ip and mac else None


def parse_proc_arp(text):
    """Rows from /proc/net/arp (IPv4). Flags 0x0 is an incomplete entry, so it's dropped."""
    out = []
    for line in text.splitlines()[1:]:
        f = line.split()
        if len(f) >= 6 and f[2] != "0x0":
            out.append(neighbour(f[0], f[3], f[5]))
    return [r for r in out if r]


def parse_ip_neigh(text):
    """Rows from `ip -j neigh` (IPv4 and IPv6), live or recently confirmed entries only."""
    try:
        rows = json.loads(text or "[]")
    except ValueError:
        return []
    out = [neighbour(r.get("dst"), r.get("lladdr"), r.get("dev")) for r in rows if isinstance(r, dict) and NEIGH_STATES & set(r.get("state") or [])]
    return [r for r in out if r]


def parse_net_neighbor(text):
    """Rows from Get-NetNeighbor's JSON (one object when there's a single entry)."""
    try:
        rows = json.loads(text or "[]")
    except ValueError:
        return []
    rows = [rows] if isinstance(rows, dict) else rows if isinstance(rows, list) else []
    out = [neighbour(r.get("IPAddress"), r.get("LinkLayerAddress"), r.get("InterfaceAlias")) for r in rows if isinstance(r, dict)]
    return [r for r in out if r]


def neighbours(run=None, read=None, which=shutil.which, nt=os.name == "nt"):
    """This machine's neighbour table as unique {ip, mac, interface} rows, at most NEIGHBOURS_MAX; [] where unreadable."""
    rows = []
    if nt:
        rc, out = ps(run or sh, PS_NEIGHBOURS, timeout=60)
        rows = parse_net_neighbor(out) if rc == 0 else []
    else:
        try:
            rows = parse_proc_arp((read or (lambda p: open(p, encoding="ascii", errors="replace").read()))(PROC_ARP))
        except OSError:
            pass
        if which("ip"):
            rc, out = (run or sh)(["ip", "-j", "neigh"], timeout=30)
            rows += parse_ip_neigh(out) if rc == 0 else []
    unique = {(r["ip"], r["mac"]): r for r in rows}
    return list(unique.values())[:NEIGHBOURS_MAX]


def network_view():
    """The inventory's "neighbours" field: {"seen": this machine's neighbour table, "own": its own addresses}."""
    return {"seen": neighbours(), "own": own_addresses()}


PS_OWN_ADDRESSES = ("ConvertTo-Json -Compress -InputObject @{ ips = @(Get-NetIPAddress -ErrorAction SilentlyContinue | "
                    "ForEach-Object { \"$($_.IPAddress)/$($_.PrefixLength)\" }); "
                    "macs = @(Get-NetAdapter -ErrorAction SilentlyContinue | ForEach-Object MacAddress) }")


def interfaces(run=None, which=shutil.which, nt=os.name == "nt"):
    """(["address/prefix", ...], [mac, ...]) as this machine's interfaces report them, unvalidated; ([], []) if unreadable."""
    cidrs, macs = [], []
    try:
        if nt:
            rc, out = ps(run or sh, PS_OWN_ADDRESSES, timeout=60)
            d = json.loads(out) if rc == 0 else {}
            cidrs, macs = d.get("ips") or [], d.get("macs") or []
            cidrs, macs = [cidrs] if isinstance(cidrs, str) else cidrs, [macs] if isinstance(macs, str) else macs  # one value isn't a list
        elif which("ip"):
            rc, out = (run or sh)(["ip", "-j", "addr"], timeout=30)
            for link in json.loads(out) if rc == 0 else []:
                macs.append(link.get("address"))
                cidrs += [f"{a.get('local')}/{a.get('prefixlen')}" for a in link.get("addr_info") or []]
    except (ValueError, AttributeError, TypeError):  # output that isn't the JSON shape asked for: say nothing rather than guess
        return [], []
    return [str(c) for c in cidrs], macs


def own_addresses(run=None, which=shutil.which, nt=os.name == "nt"):
    """This machine's own interface addresses and MACs, {"ips": [...], "macs": [...]}, so the server can tell a neighbour
    that is another managed machine. Unusable entries are dropped (unicast_ip, unicast_mac); at most 64 of each."""
    cidrs, macs = interfaces(run, which, nt)
    ips = list(dict.fromkeys(filter(None, (unicast_ip(c.split("/")[0]) for c in cidrs))))
    macs = list(dict.fromkeys(filter(None, map(unicast_mac, macs))))
    return {"ips": ips[:64], "macs": macs[:64]}


RFC1918 = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")


def own_networks(run=None, which=shutil.which, nt=os.name == "nt"):
    """The private IPv4 subnets this machine is directly attached to, /16 or smaller (DECISIONS 129): the only places
    network checks may go. shortcut: IPv4 only; IPv6 neighbours aren't checked yet."""
    out = []
    for c in interfaces(run, which, nt)[0]:
        try:
            net = ipaddress.ip_interface(c).network
        except ValueError:
            continue
        # RFC 1918 only: Python's is_private also counts documentation and other reserved ranges
        if net.version == 4 and 16 <= net.prefixlen <= 30 and any(net.subnet_of(ipaddress.ip_network(r)) for r in RFC1918):
            out.append(net)
    return list(dict.fromkeys(out))


# Network checks (DECISIONS 129): only with the local --allow-network-checks opt-in, only devices in this machine's own
# neighbour table on its own private subnets, only these fixed read-only checks. The server names nothing: no address,
# port, path or rule. The agent sends what it observed; the server judges it with the engine's evaluator.
NET_CHECK_PORTS = (21, 22, 23, 25, 80, 110, 143, 443, 445, 1433, 2121, 2222, 2375, 3306, 3389, 5432, 5900, 6379, 9200, 11211, 27017)
NET_BANNER_PORTS = (21, 22, 25, 110, 143, 2121, 2222)
# The web paths and the marker that shows each is really exposed, as the server's engine has them (a test keeps them equal).
# The agent judges the body here and sends only facts, so a file's contents never leave the network it's on (DECISIONS 129).
NET_WEB_MARKERS = {"/.git/config": re.compile(rb"\[core\]", re.I), "/.env": re.compile(rb"(?mi)^[A-Z][A-Z0-9_]+\s*=")}
NET_CHECK_MAX = 32          # devices per run, rotating through the rest run by run
NET_CHECK_SECONDS = 300     # the whole run; devices not reached are left for the next one
NET_DEVICE_SECONDS = 60     # one device's ports; a port not done by then reads as no answer
NET_DEVICE_TAIL = 30  # then its TLS and web reads; a device not done by both sends nothing this run
NET_TIMEOUT = 3.0  # as the server's prober: Windows reports a refused connection only after about 2 s of retries
NET_TLS_REFUSALS = ("ALERT_PROTOCOL_VERSION", "ALERT_HANDSHAKE_FAILURE", "ALERT_INSUFFICIENT_SECURITY", "UNSUPPORTED_PROTOCOL",
                    "WRONG_VERSION_NUMBER", "VERSION_TOO_LOW")  # as the server's


def _connect_state(ip, port):
    try:
        with socket.create_connection((ip, port), timeout=NET_TIMEOUT):
            return "open"
    except (ConnectionRefusedError, ConnectionResetError):
        return "closed"  # something answered and nothing listens: evidence
    except OSError:
        return "filtered"  # a drop proves nothing either way


def _exchange(ip, port, payload=b"", limit=512, whole=False):
    """One read-only connection: send payload (if any), read at most limit bytes within NET_TIMEOUT * 3 in all, so a reply
    dripped a byte at a time can't hold it. b"" on any failure. A partial greeting is kept (still evidence); with whole,
    a reply cut off before the device closed or the limit was reached is b"": part of a page is not a page."""
    data, done, end = b"", False, time.monotonic() + NET_TIMEOUT * 3
    try:
        with socket.create_connection((ip, port), timeout=NET_TIMEOUT) as sock:
            if payload:
                sock.sendall(payload)
            while len(data) < limit:
                left = end - time.monotonic()
                if left <= 0:
                    break
                sock.settimeout(min(NET_TIMEOUT, left))
                chunk = sock.recv(limit - len(data))
                if not chunk:
                    done = True
                    break
                data += chunk
            done = done or len(data) >= limit
    except OSError:
        pass
    return data if done or not whole else b""


def _no_verify(minimum=None, maximum=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE  # content, not trust: the server judges the certificate
    if minimum:
        with warnings.catch_warnings():  # offering TLS 1.0/1.1 is the point of the legacy check: keep the run's output clean
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version, ctx.maximum_version = minimum, maximum
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    return ctx


def _tls_facts(ip):
    """The certificate 443 presents (DER, base64), whether TLS 1.0/1.1 completes (None: this Python can't offer them), and
    lost: True when the handshake was cut, reset or timed out (nothing learnt), not when the service simply isn't TLS."""
    der, lost = None, False
    try:
        with socket.create_connection((ip, 443), timeout=NET_TIMEOUT) as raw, _no_verify().wrap_socket(raw) as s:
            der = s.getpeercert(binary_form=True)
    except OSError as e:  # only a reply that wasn't TLS at all means "not TLS"; a cut, timeout or TLS alert taught us nothing
        lost = getattr(e, "reason", None) != "WRONG_VERSION_NUMBER"
    try:
        legacy_ctx = _no_verify(ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1)
    except (ValueError, ssl.SSLError):
        legacy = None
    else:
        try:
            with socket.create_connection((ip, 443), timeout=NET_TIMEOUT) as raw, legacy_ctx.wrap_socket(raw):
                legacy = True
        except OSError as e:  # only a TLS refusal is "no"; a cut, reset or timeout taught us nothing (the server's legacy_refused)
            text = f"{getattr(e, 'reason', None) or ''} {e}".upper().replace(" ", "_")
            refused = isinstance(e, ssl.SSLError) and "NO_PROTOCOLS" not in text and any(k in text for k in NET_TLS_REFUSALS)
            legacy = False if refused else None
    return {"der": base64.b64encode(der).decode() if der else None, "legacy": legacy, "lost": lost}


def _web_fact(ip, path, marker):
    """[status or None, marker matched (None for the control), body SHA-256, body had content] for one GET with Host: the
    address. Headers that never end within the read mean no page was read (status None), not an empty one."""
    data = _exchange(ip, 80, f"GET {path} HTTP/1.1\r\nHost: {ip}\r\nUser-Agent: nimstead-agent\r\nConnection: close\r\n\r\n".encode(), 65536, whole=True)
    head, sep, body = data.partition(b"\r\n\r\n")
    try:
        status = int(head.split(b" ", 2)[1]) if sep else None
    except (IndexError, ValueError):
        status = None
    return [status, bool(marker.search(body)) if marker is not None else None, hashlib.sha256(body).hexdigest(), bool(body.strip())]


def check_device(ip, mac):
    """Observations of one device: each fixed port's state, banner greetings with a nonce echo test, 443's certificate,
    and the negative control plus the fixed web paths on 80. Read only; one connection per endpoint at a time."""
    done = {}

    def port(p):
        st = _connect_state(ip, p)
        row = {"state": st}
        if st == "open" and p in NET_BANNER_PORTS:
            nonce = os.urandom(8).hex().encode()
            row["banner"] = base64.b64encode(_exchange(ip, p)).decode()
            row["reflects"] = nonce in _exchange(ip, p, b"NIMSTEAD-CTRL-" + nonce + b"\r\n")
        done[p] = row
    # daemon threads, 8 at a time, within NET_DEVICE_SECONDS: a port that never finishes reads as no answer (proves nothing),
    # and can't keep the process alive at exit the way a thread pool's workers would
    end = time.monotonic() + NET_DEVICE_SECONDS
    for i in range(0, len(NET_CHECK_PORTS), 8):
        batch = [threading.Thread(target=port, args=(p,), daemon=True) for p in NET_CHECK_PORTS[i:i + 8]]
        for th in batch:
            th.start()
        for th in batch:
            th.join(max(0.0, end - time.monotonic()))
    ports = {p: done.get(p, {"state": "filtered"}) for p in NET_CHECK_PORTS}
    obs = {"ip": ip, "mac": mac, "ports": {str(p): r for p, r in ports.items()}, "tls": None, "http": None}
    if ports[443]["state"] == "open":
        obs["tls"] = _tls_facts(ip)
    if ports[80]["state"] == "open":
        control = f"/nimstead-{os.urandom(8).hex()}"
        obs["http"] = {"control": _web_fact(ip, control, None), **{p: _web_fact(ip, p, m) for p, m in NET_WEB_MARKERS.items()}}
    return obs


def network_check_targets(seen, networks, own_ips, start):
    """At most NET_CHECK_MAX (ip, mac) from this machine's own neighbour rows that sit in its own private subnets and
    aren't its own addresses, taken in address order from offset start (wrapping) so a larger subnet is covered over runs,
    and returned in address order. A MAC at more than one address is left out: an extender or proxy ARP puts one MAC on
    several devices, which the server won't judge as one (DECISIONS 132)."""
    rows = sorted({(r["ip"], r["mac"]) for r in seen if r["ip"] not in own_ips
                   and any(ipaddress.ip_address(r["ip"]) in n for n in networks)}, key=lambda r: ipaddress.ip_address(r[0]))
    addresses_of = collections.Counter(m for _, m in rows)
    rows = [r for r in rows if addresses_of[r[1]] == 1]
    start %= len(rows) or 1
    return sorted((rows[start:] + rows[:start])[:NET_CHECK_MAX], key=lambda r: ipaddress.ip_address(r[0]))


def network_checks(seen, networks=None, own_ips=None, check=check_device, clock=time.monotonic):
    """{"devices": [observations]} for this run's targets, within NET_CHECK_SECONDS; devices not reached are left for later runs.

    Each run starts at a random point in the list: a clock-based rotation lined up with the report timer and kept
    checking the same half. The run itself is a daemon thread the agent stops waiting for at the deadline, so a device
    that never lets go can't stop this report or the ones after it."""
    networks = own_networks() if networks is None else networks
    own_ips = set(own_addresses()["ips"]) if own_ips is None else own_ips
    targets = network_check_targets(seen, networks, own_ips, int.from_bytes(os.urandom(4), "big"))
    deadline, out = clock() + NET_CHECK_SECONDS, []

    def run():
        for ip, mac in targets:
            if clock() > deadline:
                return
            got = []  # each device in its own daemon thread: one that never finishes sends nothing and holds up no other
            th = threading.Thread(target=lambda into, i, m: into.append(check(i, m)), args=(got, ip, mac), daemon=True)  # bound: a late one fills its own list
            th.start()
            th.join(NET_DEVICE_SECONDS + NET_DEVICE_TAIL)
            out.extend(got[:1])
    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(NET_CHECK_SECONDS + NET_DEVICE_SECONDS)
    return {"devices": list(out)}


def collect():
    """Return base inventory from collect_windows on Windows, otherwise collect_linux.

    Uses platform files/commands. Does not enable optional application scans or upload data.
    The selected collector determines partial results and propagated errors.
    """
    if MACOS:
        return collect_macos()
    return collect_windows() if os.name == "nt" else collect_linux()


# ---- remediation ------------------------------------------------------------
# Manager-specific handlers validate job fields and record attempted steps.
# Rollback availability depends on the manager and result. Reporting has separate failure paths.

SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._-]{0,200}\Z")  # \Z: $ also matches before a final newline
SAFE_VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+~:_^-]{0,200}\Z")
ROLLBACK_ROOT = "/var/lib/nimstead/rollback"
MIN_FREE_BYTES = 1 << 30  # refuse a change rather than fill the disk with its rollback copy
APT_CACHE = "/var/cache/apt/archives"


def sh(cmd, cwd=None, timeout=1800):
    """Run command argv cmd in optional cwd with timeout seconds, default 1800.

    Return (status,combined stdout/stderr) as replacement-decoded text. Set LC_ALL=C and
    DEBIAN_FRONTEND=noninteractive. A command's nonzero status is returned, not raised.
    OSError/TimeoutExpired become status 127 and error text. Other argument/runtime errors
    propagate. Output is captured without a size cap. The caller controls command effects.
    """
    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive", LC_ALL="C")
    enc = "utf-8" if cmd[:1] == ["powershell"] else None  # ps() makes PowerShell write UTF-8; Python would read the ANSI code page
    try:
        p = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, encoding=enc, errors="replace", timeout=timeout)
        return p.returncode, p.stdout + p.stderr
    except (OSError, subprocess.TimeoutExpired) as e:
        return 127, str(e)


INSTALL_TIMEOUT = 7200  # a Windows cumulative update install, in seconds


class StepFailed(Exception):
    """A recorded remediation step failed and execution must stop or enter rollback."""
    pass


DPKG_INFO = "/var/lib/dpkg/info"
_CONTROL_DROP = ("Status", "Conffiles", "Config-Version")
_INFO_FILES = ("preinst", "postinst", "prerm", "postrm", "config", "templates", "triggers", "shlibs", "symbols", "conffiles", "md5sums")


def repack_deb(run, name, version, arch, outdir, info_dir=DPKG_INFO, root="/"):
    """Build a recovery .deb from live installed files and selected dpkg metadata.

    run supplies commands. name/version/arch identify the package. outdir must
    exist. info_dir and root override metadata and file sources for trusted tests.
    Return (archive path, copied/absent-path note). Copy regular files, directories
    and links. Skip absent/special paths. This is not an atomic or exact host image.

    Raise StepFailed for metadata/version/build checks. Filesystem and runner
    errors propagate. Some failures leave the build directory or output archive.
    Neither argument paths nor installed-file contents are independently trusted
    here. The caller validates job identities before using this helper."""
    qual = f"{name}:{arch}" if os.path.exists(os.path.join(info_dir, f"{name}:{arch}.list")) else name
    rc, control = run(["dpkg-query", "-s", qual])
    if rc != 0:
        raise StepFailed(f"cannot read dpkg metadata for {qual}")
    fields, keep = [], True
    for line in control.splitlines():
        if line and not line[0].isspace():
            keep = line.split(":", 1)[0] not in _CONTROL_DROP
        if keep and line.strip():
            fields.append(line)
    if f"Version: {version}" not in fields:
        raise StepFailed(f"installed {qual} is not version {version}")
    build = tempfile.mkdtemp(prefix=f"repack-{name}-", dir=outdir)
    debian = os.path.join(build, "DEBIAN")
    os.makedirs(debian, mode=0o755)
    with open(os.path.join(debian, "control"), "w") as f:
        f.write("\n".join(fields) + "\n")
    for kind in _INFO_FILES:
        src = os.path.join(info_dir, f"{qual}.{kind}")
        if os.path.exists(src):
            shutil.copy2(src, os.path.join(debian, kind))
    with open(os.path.join(info_dir, f"{qual}.list")) as f:
        paths = [ln.rstrip("\n") for ln in f if ln.strip() and ln.strip() != "/."]
    missing = 0
    for path in paths:
        src = os.path.join(root, path.lstrip("/"))
        dst = os.path.join(build, path.lstrip("/"))
        if os.path.islink(src):
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            os.symlink(os.readlink(src), dst)
        elif os.path.isdir(src):
            os.makedirs(dst, exist_ok=True)
            shutil.copystat(src, dst)
        elif os.path.isfile(src):
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy2(src, dst)
        else:
            missing += 1  # e.g. excluded by dpkg path-exclude, or deleted by an admin: not restorable, wasn't there
            continue
        if hasattr(os, "lchown"):
            st = os.lstat(src)
            os.lchown(dst, st.st_uid, st.st_gid)
            if not os.path.islink(src):
                os.chmod(dst, st.st_mode & 0o7777)  # after chown, which clears setuid bits
    out = os.path.join(outdir, "{}_{}_{}.deb".format(name, version.replace(":", "%3a"), arch))
    rc, msg = run(["dpkg-deb", "--build", build, out])
    shutil.rmtree(build, ignore_errors=True)
    if rc != 0:
        raise StepFailed(f"dpkg-deb --build failed for {qual}: {msg[-300:]}")
    rc, got = run(["dpkg-deb", "-f", out, "Package", "Version"])
    if rc != 0 or f"Package: {name}" not in got or f"Version: {version}" not in got:
        raise StepFailed(f"rebuilt package for {qual} does not identify as {name} {version}")
    return out, f"rebuilt from installed files ({len(paths) - missing} paths, {missing} absent on disk)"


def apk_owned(db_text, names):
    """Return listed paths for package names in an APK installed-database string.

    Match P fields exactly against names. F sets the current directory and R adds
    a file below it. Preserve duplicates/order. No normalization, filesystem access
    or traversal validation occurs. Invalid input types can raise."""
    out = []
    for block in db_text.split("\n\n"):
        lines = block.splitlines()
        if not any(ln[2:] in names for ln in lines if ln.startswith("P:")):
            continue
        cur = ""
        for ln in lines:
            if ln.startswith("F:"):
                cur = ln[2:]
                out.append("/" + cur)
            elif ln.startswith("R:"):
                out.append("/" + (cur + "/" if cur else "") + ln[2:])
    return out


DNF_SECTIONS = ("Installing", "Upgrading", "Removing", "Downgrading", "Reinstalling", "Obsoleting")
ZYPPER_SECTIONS = ("to-install", "to-upgrade", "to-downgrade", "to-remove", "to-reinstall", "to-upgrade-change-arch")


def dnf_touched(out, sections=DNF_SECTIONS):
    """Return names parsed from selected English dnf4 transaction-table sections.

    out is text. sections defaults to DNF_SECTIONS. Stop at Transaction Summary.
    Recognized headings toggle selection. Indented rows contribute their first
    token. This parser does not prove the complete transaction or validate names.
    Unexpected table formats can omit changes."""
    names, section = set(), False
    for ln in out.splitlines():
        s = ln.strip()
        if s.startswith("Transaction Summary"):
            break
        if s.endswith(":") and s.rstrip(":").split()[0] in DNF_SECTIONS:
            section = s.rstrip(":").split()[0] in sections
            continue
        if section and ln.startswith(" ") and s:
            names.add(s.split()[0])
    return names


def zypper_touched(xml, sections=ZYPPER_SECTIONS):
    """Return package names from selected zypper XML transaction sections.

    xml is trusted local command output. sections defaults to ZYPPER_SECTIONS.
    Parse from the first <stream when present. Missing solvable names can add
    None. Malformed XML raises ParseError. No schema validation occurs."""
    import xml.etree.ElementTree as ET
    names = set()
    # local root-run zypper output, not network input; the agent is stdlib-only so defusedxml isn't available
    tree = ET.fromstring(xml[xml.index("<stream"):] if "<stream" in xml else xml)  # noqa: S314
    for section in sections:
        for el in tree.iter(section):
            names |= {s.get("name") for s in el.iter("solvable") if s.get("type", "package") == "package"}
    return names


TOOLS = {"apt": "apt-get", "apk": "apk", "dnf": "dnf", "zypper": "zypper"}
APT_WAIT = ("-o", "DPkg::Lock::Timeout=600")  # wait out unattended-upgrades' dpkg lock instead of failing (older apt ignores it)
APT_LISTS_RETRY_SECONDS = 10  # apt-get update can't wait for apt's lists lock (that option is dpkg's only): retried, 10 min at most


class Job:
    """Linux package execution with in-process recovery metadata.

    job supplies manager, packages, health_units and optional settle_seconds.
    run supplies commands. Filesystem paths and fail_after_apply are trusted
    local overrides. Constructors can raise on malformed job fields. Direct use
    does not enforce server approval, local consent or process locking.

    execute returns an outcome/steps/error tuple. Recovery covers selected package
    files/databases or a snapper pair. Manager-script effects, other filesystems
    and incomplete dry-run parsing can exceed that scope. There is no durable
    Linux phase journal for resumption after process failure."""

    def __init__(self, job, run=sh, rollback_root=ROLLBACK_ROOT, apt_cache=APT_CACHE, dpkg_info=DPKG_INFO, root="/",
                 fail_after_apply=False, read_runtime=None):
        self.run, self.steps, self.artefacts = run, [], []
        # what runs is the real machine's: with another runner or root (tests, a simulated host) no programs are read unless the
        # caller says how
        self.read_runtime = read_runtime or (runtime_read if root == "/" and run is sh else lambda files: {"state": "ok", "programs": []})
        self.mgr = job.get("manager")
        self.pkgs = job.get("packages") or []
        self.units = job.get("health_units") or []
        self.restarts = {}  # unit -> systemd's NRestarts when the change (or rollback) began
        self.restarted = []  # services this job restarted because they ran a replaced copy of its packages (DECISIONS 163)
        # services often fail a few seconds after a library upgrade, not instantly
        self.settle = min(max(int(job.get("settle_seconds", 15) or 0), 0), 300)
        self.dir = os.path.join(rollback_root, re.sub(r"[^A-Za-z0-9]", "", str(job.get("id", ""))) or "unknown")
        self.apt_cache, self.dpkg_info, self.root = apt_cache, dpkg_info, root
        self.fail_after_apply = fail_after_apply  # sandbox fault injection (run-job only; never from the server)

    def path(self, p):
        """Join p after stripping leading slashes below self.root.

        This is lexical joining, without traversal containment or link checks."""
        return os.path.join(self.root, p.lstrip("/"))

    def step(self, name, cmd=None, ok=None, output="", cwd=None):
        """Run cmd or record an explicit result, append a bounded step log, and return output text.

        name labels the step; cmd is an optional argument list; cwd is its working directory.
        Without cmd, ok and output supply the result. Raise StepFailed when the result is false."""
        if cmd is not None:
            rc, output = self.run(cmd, cwd=cwd)
            ok = rc == 0
        self.steps.append({"step": name, "ok": bool(ok), "output": output[-1500:]})
        if not ok:
            raise StepFailed(f"{name} failed: {output[-300:].strip()}")
        return output

    # --- state --------------------------------------------------------------

    def versions(self):
        """Return planned names mapped to observed installed versions or None.

        APK read failure acts as an empty database. Apt preserves successful text.
        RPM requires exactly one whitespace token. No target-version assertion is
        made. Malformed package data and runner errors can propagate."""
        out = {}
        if self.mgr == "apk":
            try:
                with open(self.path("/lib/apk/db/installed"), encoding="utf-8", errors="surrogateescape") as f:
                    installed = {p["name"]: p["version"] for p in parse_apk(f.read())}
            except OSError:
                installed = {}
            return {p["name"]: installed.get(p["name"]) for p in self.pkgs}
        for p in self.pkgs:
            if self.mgr == "apt":
                rc, v = self.run(["dpkg-query", "-W", "-f=${Version}", p["name"]])
            else:
                rc, v = self.run(["rpm", "-q", "--qf", "%{EPOCHNUM}:%{VERSION}-%{RELEASE}\\n", p["name"]])
                if rc == 0 and len(v.split()) != 1:  # several installed (install-only packages like kernels): refuse
                    rc = 1
            out[p["name"]] = v.strip() if rc == 0 else None
        return out

    def owned_paths(self):
        """Return the set of file paths owned by the planned APK or RPM packages.

        Raise StepFailed when RPM cannot list files; APK database I/O errors propagate."""
        names = {p["name"] for p in self.pkgs}
        if self.mgr == "apk":
            with open(self.path("/lib/apk/db/installed"), encoding="utf-8", errors="surrogateescape") as f:  # paths still match the disk
                return set(apk_owned(f.read(), names))
        paths = set()
        for n in sorted(names):
            rc, out = self.run(["rpm", "-ql", n])
            if rc != 0:
                raise StepFailed(f"cannot list files of {n}")
            paths |= {ln.strip() for ln in out.splitlines() if ln.startswith("/")}
        return paths

    def can_restart(self, unit):
        """Whether systemd lets the agent restart a unit: not one that refuses a manual stop (auditd's RefuseManualStop, which
        would fail the restart and roll back every glibc or openssl fix on the RHEL family), nor an instance a socket starts per
        connection (it has none to take over after a restart)."""
        rc, out = self.run(["systemctl", "show", "-p", "CanStop", "-p", "TriggeredBy", "--", unit])
        props = dict(ln.split("=", 1) for ln in out.splitlines() if "=" in ln)
        return rc == 0 and props.get("CanStop") == "yes" and not props.get("TriggeredBy", "").strip()

    def job_files(self):
        """(package, path) from the file lists of this job's packages only: what runtime_read needs to see who runs them."""
        for n in sorted({str(p["name"]) for p in self.pkgs}):
            if self.mgr == "apt":
                lists = glob.glob(os.path.join(self.dpkg_info, glob.escape(n) + ".list")) + glob.glob(os.path.join(self.dpkg_info, glob.escape(n) + ":*.list"))
                for path in lists:
                    with open(path, encoding="utf-8", errors="replace") as f:
                        for ln in f:
                            yield n, ln.rstrip("\n")
            elif self.mgr == "apk":
                with open(self.path(APK_DB), encoding="utf-8", errors="replace") as f:
                    for path in apk_owned(f.read(), {n}):
                        yield n, path
            else:
                rc, out = self.run(["rpm", "-ql", n])
                for ln in out.splitlines() if rc == 0 else ():
                    if ln.startswith("/"):
                        yield n, ln

    def restart_replaced(self):
        """After the package step: restart each system service still running a replaced copy of this job's packages, so the
        health checks judge the new code and the fix takes effect (DECISIONS 163). Services RESTART_NEVER names, programs
        that aren't system services and machines without systemd are left running and named in a step; the server keeps
        the job waiting for a restart until they are. A restart that fails raises StepFailed (the rollback restarts them on
        the restored version)."""
        try:
            rt = self.read_runtime(files=self.job_files())
        except Exception as e:  # noqa: BLE001 — the change itself worked: a read that fails restarts nothing, and says so
            self.steps.append({"step": "read of running programs", "ok": True, "output": f"failed, so nothing was restarted: {type(e).__name__}: {e}"[:1500]})
            return
        systemd = os.path.isdir(self.path("/run/systemd/system"))
        held = [p for p in rt["programs"] if p["replaced"]]
        go = set()
        for p in held:  # only a system service; a process can name itself anything (security audit)
            if p["unit"] and systemd and not RESTART_NEVER.fullmatch(p["name"]) and self.can_restart(p["name"]):
                go.add(p["name"])
        for u in sorted(go):
            # touched before it's tried: one that won't start on the new files is what the rollback must bring back (the real
            # run found it left down when recorded only after a restart that worked)
            self.restarted.append(u)
            if u not in self.units:
                self.units.append(u)
            self.step(f"restart {u}: it ran the copy this fix replaced", ["systemctl", "restart", "--", u])
            self.restarts[u] = self.restart_count(u)  # restarts from here on count against it
        if left := sorted({p["name"] for p in held} - go):
            self.steps.append({"step": "still running the replaced copy", "ok": True,
                               "output": f"{', '.join(left)}: not restarted by the agent; restart {'it' if len(left) == 1 else 'them'} (or the machine) to finish the fix"[:1500]})
        if rt["state"] != "ok":
            self.steps.append({"step": "read of running programs", "ok": True, "output": f"partial: {rt.get('problem') or 'not all read'}"[:1500]})

    def health(self, when):
        """Check each configured service is active without additional restarts since the recorded baseline.

        when is a label for the step log. Raise StepFailed for an unhealthy service."""
        for u in self.units:
            rc, state = self.run(["systemctl", "is-active", u])  # prints the state, so a failure says why
            # one sample can catch a crash-looping service in its moment of "active": restarts since the mark count too
            more = self.restart_count(u) - self.restarts[u] if u in self.restarts else 0
            why = f"service is {state.strip() or ('active' if rc == 0 else 'not active')}" + (f", restarted {more} times since the change" if more > 0 else "")
            self.step(f"{u} active {when}", ok=rc == 0 and more <= 0, output=why)

    def restart_count(self, u):
        """Return systemd NRestarts for service-name string u, or zero when its output is not numeric."""
        out = self.run(["systemctl", "show", "-p", "NRestarts", "--value", u])[1].strip()
        return int(out) if out.isdigit() else 0

    def mark_restarts(self):
        """Store the current restart count for each configured health-check service."""
        self.restarts = {u: self.restart_count(u) for u in self.units}

    def newer(self, to, cur):
        """Compare target to current with dpkg/apk for those managers.

        to/cur are version strings. RPM managers return True without comparison.
        Their dry-run parsing supplies a separate downgrade check. Runner errors
        propagate. Command failure returns False for dpkg/apk."""
        if self.mgr == "apt":
            return self.run(["dpkg", "--compare-versions", to, "gt", cur])[0] == 0
        if self.mgr == "apk":
            rc, out = self.run(["apk", "version", "-t", to, cur])
            return rc == 0 and out.strip() == ">"
        return True

    def snapper_ok(self):
        """Return whether snapper can list the root configuration through the job command runner."""
        rc, out = self.run(["snapper", "-c", "root", "list", "--columns", "number"])
        return rc == 0

    def _snap_post(self):
        if getattr(self, "snap_pre", None) and not getattr(self, "snap_post", None):
            rc, out = self.run(["snapper", "-c", "root", "create", "--type", "post", "--pre-number", self.snap_pre, "--print-number"])
            self.step("snapper post-change snapshot", ok=rc == 0 and out.strip().isdigit(), output=out)
            self.snap_post = out.strip()

    def targets(self):
        """Return manager-specific install specs from planned names and optional to.

        Dnf uses name-version. Other managers use name=version. An absent/falsey
        target leaves the name unpinned. No canary or version validation occurs here."""
        if self.mgr == "dnf":
            return [f"{p['name']}-{p['to']}" if p.get("to") else p["name"] for p in self.pkgs]
        return [f"{p['name']}={p['to']}" if p.get("to") else p["name"] for p in self.pkgs]

    # --- dry run ------------------------------------------------------------

    def simulate(self):
        """Run the manager dry run and refuse parsed extra packages or downgrades.

        Only parsed names are compared with the plan. Empty/incomplete parsed
        sets can pass. Dnf requires Transaction Summary even for Nothing to do.
        Command/parser failures raise. Host metadata/cache changes can occur."""
        down = set()  # apt: --only-upgrade, and pins are compared with dpkg before this (newer_than_installed)
        if self.mgr == "apt":
            out = self.step("simulate upgrade", ["apt-get", "-s", "install", "--only-upgrade", "--no-remove", *self.targets()])
            touched = {ln.split()[1] for ln in out.splitlines() if ln.split()[:1] in (["Inst"], ["Remv"], ["Purg"])}
        elif self.mgr == "apk":
            out = self.step("simulate upgrade", ["apk", "add", "-s", "--upgrade", *self.targets()])
            touched = set(re.findall(r"\b(?:Upgrading|Installing|Purging|Downgrading|Replacing|Reinstalling) (\S+)", out))
            down = set(re.findall(r"\bDowngrading (\S+)", out))
        elif self.mgr == "zypper":
            out = self.step("simulate upgrade", ["zypper", "--non-interactive", "--xmlout", "install", "--dry-run", *self.targets()])
            touched, down = zypper_touched(out), zypper_touched(out, ("to-downgrade",))
        else:
            rc, out = self.run(["dnf", "upgrade", "--assumeno", *self.targets()])  # exits 1 after printing the plan
            self.steps.append({"step": "simulate upgrade", "ok": "Transaction Summary" in out or "Nothing to do" in out,
                               "output": out[-1500:]})
            if "Transaction Summary" not in out:
                raise StepFailed("simulate upgrade failed: " + out[-300:].strip())
            touched, down = dnf_touched(out), dnf_touched(out, ("Downgrading",))
        # a fix only ever moves forward: an older build (with its known flaws) is never installed on a server's say-so
        self.step("no package downgraded", ok=not down, output=("would downgrade: " + ", ".join(sorted(down))) if down else "")
        planned = {p["name"] for p in self.pkgs}
        extra = sorted(touched - planned)
        self.step("change limited to planned packages", ok=not extra,
                  output=("would also change: " + ", ".join(extra)) if extra else "touches: " + ", ".join(sorted(touched)))
        # an empty plan passes the checks above, then "applies" with nothing changed (e.g. a fix only ESM or a newer mirror has)
        self.step("repository has a newer version", ok=bool(touched & planned),
                  output="" if touched & planned else "the package source offers no upgrade for: " + ", ".join(sorted(planned)))

    # --- rollback artefacts -------------------------------------------------

    def save_rollback(self):
        """Create a new rollback directory and save package, filesystem, or snapper recovery state.

        Mutates recovery metadata on this job. Existing directories and I/O errors propagate;
        failed snapshot commands raise StepFailed. Call before applying the plan."""
        os.makedirs(os.path.dirname(self.dir), mode=0o700, exist_ok=True)
        os.mkdir(self.dir, mode=0o700)  # new, never reused: the precheck refused a job whose folder exists
        self.made_dir = True
        if self.mgr == "apt":
            return self._save_debs()
        if self.mgr == "zypper" and self.snapper_ok():
            # Snapper recovery covers its configured snapshot scope, which can omit other mounts/subvolumes.
            rc, out = self.run(["snapper", "-c", "root", "create", "--type", "pre", "--print-number",
                                "--cleanup-algorithm", "number", "--description", f"nimstead job {os.path.basename(self.dir)}"])
            self.step("snapper pre-change snapshot", ok=rc == 0 and out.strip().isdigit(), output=out)
            self.snap_pre = out.strip()
            return
        self.old_paths = self.owned_paths()
        tar_path = os.path.join(self.dir, "files.tar")
        with tarfile.open(tar_path, "w") as tar:
            for p in sorted(self.old_paths):
                if os.path.lexists(self.path(p)):
                    tar.add(self.path(p), arcname=p.lstrip("/"), recursive=False)
        self.artefacts.append((tar_path, _sha256(tar_path)))
        dbs = ["/lib/apk/db", "/etc/apk/world"] if self.mgr == "apk" else ["/var/lib/rpm"]
        self.db_backups = []
        for i, d in enumerate(dbs):
            real = os.path.realpath(self.path(d))  # newer rpm systems: /var/lib/rpm -> /usr/lib/sysimage/rpm
            dest = os.path.join(self.dir, f"db{i}")
            (shutil.copytree if os.path.isdir(real) else shutil.copy2)(real, dest)
            self.db_backups.append((d, dest, _tree_sha256(dest), real))
        self.step("rollback snapshot saved", ok=True,
                  output=f"{len(self.old_paths)} owned paths, package database; sha256 {self.artefacts[0][1]}")

    def _save_debs(self):
        for p in self.pkgs:
            n, v = p["name"], p["from"]
            rc, arch = self.run(["dpkg-query", "-W", "-f=${Architecture}", n])
            arch = arch.strip() if rc == 0 and SAFE_NAME.match(arch.strip()) else "*"
            deb = "{}_{}_{}.deb".format(n, v.replace(":", "%3a"), arch)
            found = glob.glob(os.path.join(self.dir, deb)) or glob.glob(os.path.join(self.apt_cache, deb))
            if not found:  # pristine copy from the archive if it still carries this version
                rc, out = self.run(["apt-get", "download", f"{n}={v}"], cwd=self.dir)
                self.steps.append({"step": f"archive copy of {n}={v}" + ("" if rc == 0 else " not available (superseded); rebuilding"),
                                   "ok": True, "output": out[-500:]})
                found = glob.glob(os.path.join(self.dir, deb))
            if not found and arch != "*":  # superseded everywhere: rebuild it from the installed files
                path, why = repack_deb(self.run, n, v, arch, self.dir, self.dpkg_info, self.root)
                self.step(f"rollback package {n}={v}", ok=True, output=why)
                found = [path]
            if not found:
                self.step(f"rollback package for {n}={v} present", ok=False, output="not available; refusing an irreversible change")
            dest = os.path.join(self.dir, os.path.basename(found[0]))
            if os.path.abspath(found[0]) != os.path.abspath(dest):
                shutil.copyfile(found[0], dest)
            digest = _sha256(dest)
            self.artefacts.append((dest, digest))
            self.step("rollback package saved " + os.path.basename(dest), ok=True, output="sha256 " + digest)

    # --- change -------------------------------------------------------------

    def apply(self):
        """Upgrade the planned packages, validate the package database where supported, and record versions.

        Changes this host. Requires prechecks and saved rollback state; failed commands or an
        injected test failure raise StepFailed. Other filesystem errors propagate."""
        if self.mgr == "apt":
            self.step("upgrade", ["apt-get", "install", "-y", "--only-upgrade", "--no-remove",
                                  "-o", "Dpkg::Options::=--force-confold", *APT_WAIT, *self.targets()])
            out = self.step("package database check", ["dpkg", "--audit"])
            if out.strip():
                self.step("package database consistent", ok=False, output=out)
        elif self.mgr == "apk":
            try:
                self.step("upgrade", ["apk", "add", "--upgrade", *self.targets()])
            finally:  # `apk add` would also record these packages (and pins) in the world file: keep it as it was
                world_bak = next(b for d, b, *_ in self.db_backups if d == "/etc/apk/world")
                shutil.copy2(world_bak, self.path("/etc/apk/world"))
        elif self.mgr == "zypper":
            try:
                self.step("upgrade", ["zypper", "--non-interactive", "install", "--no-recommends", *self.targets()])
            finally:
                self._snap_post()
        else:
            self.step("upgrade", ["dnf", "upgrade", "-y", *self.targets()])
        self.result_versions = self.versions()
        if self.fail_after_apply:
            self.step("injected failure (sandbox test)", ok=False, output="--fail-after-apply")

    def rollback(self):
        """Verify and restore saved package/filesystem state, then check versions and service health.

        Changes this host. Raise StepFailed for corrupt recovery artefacts, failed restore commands,
        version mismatch, or failed health checks. Filesystem errors propagate."""
        for path, digest in self.artefacts:
            intact = os.path.exists(path) and _sha256(path) == digest
            self.step("rollback artefact intact " + os.path.basename(path), ok=intact, output="" if intact else "sha256 mismatch or missing")
        if self.mgr == "apt":
            # apt, not dpkg -i: it waits for the lock and keeps changed config files without asking
            self.step("rollback install", ["apt-get", "install", "-y", "--allow-downgrades", "--no-remove",
                                           "-o", "Dpkg::Options::=--force-confold", *APT_WAIT, *[p for p, _ in self.artefacts]])
        elif getattr(self, "snap_pre", None):
            self._snap_post()
            self.step("snapper undo of all changes", ["snapper", "-c", "root", "undochange", f"{self.snap_pre}..{self.snap_post}"])
        else:
            for d, bak, digest, _real in self.db_backups:
                self.step(f"database backup intact {d}", ok=_tree_sha256(bak) == digest, output="sha256 mismatch")
            added = sorted(self.owned_paths() - self.old_paths, reverse=True)  # files the new version brought in
            for p in added:
                try:
                    pfd = _parent_fd(self.root, p)  # as the restore: never through a planted link
                except FileNotFoundError:
                    continue
                name = os.path.basename(p.rstrip("/"))
                try:
                    if stat.S_ISDIR(os.stat(name, dir_fd=pfd, follow_symlinks=False).st_mode):
                        os.rmdir(name, dir_fd=pfd)  # only if empty; shared dirs stay
                    else:
                        os.unlink(name, dir_fd=pfd)
                except OSError:
                    pass
                finally:
                    os.close(pfd)
            with tarfile.open(self.artefacts[0][0]) as tar:  # our own, sha-verified above
                for m in tar.getmembers():  # sorted when saved: folders and hardlink targets come first
                    _restore_member(tar, m, self.root)
            for _d, bak, _, real in self.db_backups:
                if os.path.isdir(bak):
                    shutil.rmtree(real)
                    shutil.copytree(bak, real)
                else:
                    shutil.copy2(bak, real)
            self.step("rollback restore", ok=True, output=f"removed {len(added)} new paths, restored files and package database")
        now_v = self.versions()
        bad = [p["name"] for p in self.pkgs if now_v.get(p["name"]) != p["from"]]
        self.step("versions restored", ok=not bad, output=("mismatch: " + ", ".join(bad)) if bad else "all restored")
        for u in self.units:  # a service the bad version crashed stays down until restarted on the restored files
            # one this job restarted runs the new files, which the rollback just replaced again: back onto the restored version too
            if u in self.restarted or self.run(["systemctl", "is-active", "--quiet", u])[0] != 0:
                rc, out = self.run(["systemctl", "restart", "--", u])
                self.steps.append({"step": f"restart {u} on the restored version", "ok": rc == 0, "output": out[-500:]})
        self.mark_restarts()
        if self.units and self.settle:
            time.sleep(self.settle)  # let restarted services come back before judging
        self.health("after rollback")

    def discard_rollback(self, outcome):
        """Attempt removal of this run's recovery directory unless rollback_failed.

        outcome is a status string. Existing directories not created by this object
        are preserved. rmtree errors are ignored. The caller decides when to call."""
        if outcome != "rollback_failed" and getattr(self, "made_dir", False):
            shutil.rmtree(self.dir, ignore_errors=True)

    def execute(self):
        """Return (applied|rolled_back|rollback_failed|aborted,steps,error).

        Validate identities, query versions, check services/space, refresh metadata,
        parse a dry run and save recovery state. Pre-apply errors return aborted,
        possibly after cache, directory or snapshot effects. After apply begins,
        ordinary exceptions trigger a rollback attempt. BaseException propagates.

        Applied requires command/database/service checks, but does not independently
        require result_versions to reach targets. Empty health units skip service
        checks. Restart counters and a settling delay are limited observations."""
        try:  # preparation can refresh caches and leave recovery files even before apply
            ok = (self.mgr in TOOLS and bool(self.pkgs)
                  and all(SAFE_NAME.match(str(p.get("name", ""))) and SAFE_VERSION.match(str(p.get("from", ""))) for p in self.pkgs)
                  and all(SAFE_VERSION.match(str(p["to"])) for p in self.pkgs if p.get("to"))
                  and all(SAFE_NAME.match(str(u)) for u in self.units))
            self.step("job validated", ok=ok, output="" if ok else "unsupported manager, or invalid package name, version or unit")
            tool = TOOLS[self.mgr]
            self.step(f"{tool} available", [tool, "--version"])
            if self.mgr == "apt":
                # shortcut: one architecture per package, because the dry run and the rollback copy handle one; multi-arch support needs both
                # only "ii" lines: rc (config kept) is not installed, and a missing package's error text has no status at all
                multi = [p["name"] for p in self.pkgs if sum(ln.startswith("ii") for ln in self.run(
                    ["dpkg-query", "-W", "-f=${db:Status-Abbrev}${Architecture}\n", p["name"]])[1].splitlines()) > 1]
                self.step("installed for one architecture only", ok=not multi,
                          output=("installed for several architectures, not supported yet: " + ", ".join(multi)) if multi else "")
            cur = self.versions()
            drift = [p["name"] for p in self.pkgs if cur.get(p["name"]) != p["from"]]
            self.step("installed versions match plan", ok=not drift, output=("drifted: " + ", ".join(drift)) if drift else "")
            older = [f"{p['name']} {p['to']}" for p in self.pkgs if p.get("to") and not self.newer(p["to"], p["from"])]
            self.step("fix is newer than installed", ok=not older, output=("not newer: " + ", ".join(older)) if older else "")
            self.step("no rollback copy kept from an earlier job with this id", ok=not os.path.lexists(self.dir),
                      output=f"{self.dir} exists (a failed rollback keeps it for repair); remove it once the host is fixed")
            free = free_bytes(self.dir)
            self.step("free space for the rollback copy", ok=free >= MIN_FREE_BYTES,
                      output=f"{free // 2**20} MiB free; at least {MIN_FREE_BYTES // 2**20} MiB needed")
            self.health("before change")
            refresh = {"apt": ["apt-get", "update"], "apk": ["apk", "update"], "dnf": ["dnf", "makecache"],
                       "zypper": ["zypper", "--non-interactive", "refresh"]}[self.mgr]
            rc, out = self.run(refresh)
            for _ in range(60):  # apt-daily holds apt's lists lock while it refreshes them
                if not (rc == 100 and "Could not get lock" in out):
                    break
                time.sleep(APT_LISTS_RETRY_SECONDS)
                rc, out = self.run(refresh)
            self.step("refresh package index", ok=rc == 0, output=out)
            self.simulate()
            self.save_rollback()
        except Exception as e:
            return "aborted", self.steps, f"No changes made: {e}"
        try:
            self.mark_restarts()
            self.apply()
            self.restart_replaced()
            if self.units and self.settle:
                time.sleep(self.settle)
            self.health("after change")
            return "applied", self.steps, None
        except Exception as e:
            err = str(e)
        try:
            self.rollback()
            return "rolled_back", self.steps, f"Change failed and was rolled back: {err}"
        except Exception as e:
            return "rollback_failed", self.steps, f"ROLLBACK FAILED, host needs attention. Change error: {err}; rollback error: {e}"


# ---- Windows apps and settings (plan T17, T21, T38) ---------------------------------------------------------------
# Closed maps held here, never sent by the server: a job names only a key from them and versions (strict regexes), so a
# local maps restrict selected identities/settings. Handlers still rely on manager output and can partly fail.
WINGET_IDS = {  # curated product key (server: winapps.py / msproducts.py) -> winget package id
    "google:chrome": "Google.Chrome", "mozilla:firefox": "Mozilla.Firefox", "mozilla:firefox_esr": "Mozilla.Firefox.ESR",
    "7-zip:7-zip": "7zip.7zip", "notepad-plus-plus:notepad++": "Notepad++.Notepad++", "videolan:vlc_media_player": "VideoLAN.VLC",
    "zoom:workplace_desktop": "Zoom.Zoom", "adobe:acrobat_reader": "Adobe.Acrobat.Reader.64-bit", "git-scm:git": "Git.Git",
    "putty:putty": "PuTTY.PuTTY", "rarlab:winrar": "RARLab.WinRAR", "wireshark:wireshark": "WiresharkFoundation.Wireshark",
    "winscp:winscp": "WinSCP.WinSCP",  # not FileZilla: winget has no package for it (checked 2026-12-21)
    "keepass:keepass": "DominikReichl.KeePass", "vivaldi:vivaldi": "Vivaldi.Vivaldi", "opera:opera_browser": "Opera.Opera",
    "mozilla:thunderbird": "Mozilla.Thunderbird", "libreoffice:libreoffice": "TheDocumentFoundation.LibreOffice",
    "foxit:pdf_reader": "Foxit.FoxitReader", "teamviewer:teamviewer": "TeamViewer.TeamViewer", "anydesk:anydesk": "AnyDesk.AnyDesk",
    "oracle:vm_virtualbox": "Oracle.VirtualBox", "docker:desktop": "Docker.DockerDesktop",
    "Microsoft Edge": "Microsoft.Edge", "Visual Studio Code": "Microsoft.VisualStudioCode",
    # batch 4, winget's upgrade replaced the old version on a real VM. Not PostgreSQL, MariaDB or IntelliJ: side by side or one id per major
    "irfanview:irfanview": "IrfanSkiljan.IrfanView", "gimp:gimp": "GIMP.GIMP.3", "golang:go": "GoLang.Go", "grafana:grafana": "GrafanaLabs.Grafana.OSS",
    "calibre-ebook:calibre": "calibre.calibre", "tigervnc:tigervnc": "TigerVNC.TigerVNC", "sumatrapdfreader:sumatrapdf": "SumatraPDF.SumatraPDF",
    "nextcloud:desktop": "Nextcloud.NextcloudDesktop", "nomachine:nomachine": "NoMachine.NoMachine", "gpg4win:gpg4win": "GnuPG.Gpg4win",
    "qbittorrent:qbittorrent": "qBittorrent.qBittorrent", "imagemagick:imagemagick": "ImageMagick.ImageMagick",
    "pdf-xchange:pdf-xchange_editor": "TrackerSoftware.PDF-XChangeEditor", "devolutions:remote_desktop_manager": "Devolutions.RemoteDesktopManager",
    "uvnc:ultravnc": "uvncbvba.UltraVNC", "anysphere:cursor": "Anysphere.Cursor"}
# product key -> (DisplayName, Publisher or None) full-match patterns, the server's own (winapps.py, msproducts.py; a test keeps
# them equal): winget runs only when this exact product is installed at the planned version, so a server can't install an app
# that isn't there or move one to an older build
WINGET_NAMES = {
    "google:chrome": (r"Google Chrome", None),
    "mozilla:firefox": (r"Mozilla Firefox(?: [\d.]+)? \((?:x64|x86|arm64) [A-Za-z-]+\)", None),
    "mozilla:firefox_esr": (r"Mozilla Firefox ESR(?: [\d.]+)? \((?:x64|x86|arm64) [A-Za-z-]+\)", None),
    "7-zip:7-zip": (r"7-Zip \d+\.\d+(?: \((?:x64|x86|arm64)(?: edition)?\))?", None),
    "notepad-plus-plus:notepad++": (r"Notepad\+\+ \((?:64-bit x64|32-bit x86|ARM 64-bit|x64|x86|arm64)\)", None),
    "videolan:vlc_media_player": (r"VLC media player", None),
    "zoom:workplace_desktop": (r"Zoom(?: Workplace| Meetings)?(?: \((?:32|64)-bit\))?", r"Zoom(?: Video Communications, Inc\.)?"),
    "adobe:acrobat_reader": (r"Adobe Acrobat Reader(?: DC)?(?: \((?:32|64)-bit\))?", None),
    "git-scm:git": (r"Git", r"The Git Development Community"),
    "putty:putty": (r"PuTTY release \d+\.\d+(?: \((?:32|64)-bit\))?", None),
    "rarlab:winrar": (r"WinRAR \d+\.\d+(?: \((?:32|64)-bit\))?", None),
    "wireshark:wireshark": (r"Wireshark \d+\.\d+\.\d+(?: (?:x64|x86|arm64|(?:32|64)-bit))?", None),
    "winscp:winscp": (r"WinSCP \d+\.\d+(?:\.\d+)?", r"Martin Prikryl"),
    "keepass:keepass": (r"KeePass(?: Password Safe)? 2\.\d+(?:\.\d+)?", None),
    "vivaldi:vivaldi": (r"Vivaldi", r"Vivaldi Technologies AS\.?"),
    "opera:opera_browser": (r"Opera Stable [\d.]+", r"Opera Software"),
    "mozilla:thunderbird": (r"Mozilla Thunderbird(?: [\d.]+)? \((?:x64|x86|arm64) [A-Za-z-]+\)", None),
    "libreoffice:libreoffice": (r"LibreOffice \d+\.\d+(?:\.\d+)*", r"The Document Foundation"),
    "foxit:pdf_reader": (r"Foxit PDF Reader", r"Foxit Software Inc\."),
    "teamviewer:teamviewer": (r"TeamViewer(?: \d+)?", r"TeamViewer(?: Germany GmbH)?"),
    "anydesk:anydesk": (r"AnyDesk", r"AnyDesk Software GmbH"),
    "oracle:vm_virtualbox": (r"Oracle VirtualBox \d+\.\d+\.\d+|Oracle VM VirtualBox \d+\.\d+\.\d+", r"Oracle Corporation|Oracle and/or its affiliates"),
    "docker:desktop": (r"Docker Desktop", r"Docker Inc\."),
    "Microsoft Edge": (r"Microsoft Edge", r"Microsoft Corporation"),
    "Visual Studio Code": (r"Microsoft Visual Studio Code(?: \((?:User|System)\))?", r"Microsoft Corporation"),
    "irfanview:irfanview": (r"IrfanView \d+\.\d+ \((?:32|64)-bit\)", r"Irfan Skiljan"),
    "gimp:gimp": (r"GIMP \d+\.\d+\.\d+", r"The GIMP Team"),
    "golang:go": (r"Go Programming Language (?:amd64|386|arm64) go\d+\.\d+(?:\.\d+)?", None),
    "grafana:grafana": (r"GrafanaOSS", r"Grafana Labs"),
    "calibre-ebook:calibre": (r"calibre (?:32|64)bit", r"Kovid Goyal"),
    "tigervnc:tigervnc": (r"TigerVNC \d+\.\d+\.\d+ \(\)", r"TigerVNC team"),
    "sumatrapdfreader:sumatrapdf": (r"SumatraPDF", r"Krzysztof Kowalczyk"),
    "nextcloud:desktop": (r"Nextcloud", r"Nextcloud GmbH"),
    "nomachine:nomachine": (r"NoMachine", r"NoMachine S\.a\.r\.l\."),
    "gpg4win:gpg4win": (r"Gpg4win \(\d+\.\d+\.\d+\)", r"The Gpg4win Project"),
    "qbittorrent:qbittorrent": (r"qBittorrent", r"The qBittorrent project"),
    "imagemagick:imagemagick": (r"ImageMagick \d+\.\d+\.\d+-\d+ Q\d+(?:-HDRI)? \((?:32|64)-bit\) \(\d{4}-\d\d-\d\d\)", r"ImageMagick Studio LLC"),
    "pdf-xchange:pdf-xchange_editor": (r"PDF-XChange Editor", r"PDF-XChange Co Ltd\."),
    "devolutions:remote_desktop_manager": (r"Remote Desktop Manager", r"Devolutions inc\."),
    "uvnc:ultravnc": (r"UltraVNC", r"uvnc"),
    "anysphere:cursor": (r"Cursor(?: \(User\))?", r"Anysphere")}
# check id (server: winconfig.py) -> (registry key, value name, type, secure value); rollback restores what was there
CONFIG_FIXES = {
    "wdigest": (r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", "UseLogonCredential", "REG_DWORD", "0"),
    "ntlmv1": (r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", "LmCompatibilityLevel", "REG_DWORD", "5"),
    "llmnr": (r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast", "REG_DWORD", "0"),
    "smb-signing": (r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "RequireSecuritySignature", "REG_DWORD", "1"),
    "smb1": (r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1", "REG_DWORD", "0"),
    "cert-padding-check": (r"HKLM\SOFTWARE\Microsoft\Cryptography\Wintrust\Config", "EnableCertPaddingCheck", "REG_SZ", "1"),
    "anonymous-sam": (r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", "RestrictAnonymousSAM", "REG_DWORD", "1"),
    "lm-hash": (r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", "NoLMHash", "REG_DWORD", "1"),
    "autorun": (r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoDriveTypeAutoRun", "REG_DWORD", "255"),
    "insecure-guest-auth": (r"HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation", "AllowInsecureGuestAuth", "REG_DWORD", "0"),
    "winrm-basic": (r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service", "AllowBasic", "REG_DWORD", "0"),
    "winrm-unencrypted": (r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service", "AllowUnencryptedTraffic", "REG_DWORD", "0"),
    "script-block-logging": (r"HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging", "EnableScriptBlockLogging", "REG_DWORD", "1"),
}
# Microsoft's fix is both registry views, and the finding reads both
CONFIG_ALSO = {"cert-padding-check": (r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Cryptography\Wintrust\Config", "EnableCertPaddingCheck", "REG_SZ", "1")}
WIN_APP_MANAGERS = ("winget", "office", "winconfig")
SAFE_BUILD = re.compile(r"^\d{1,6}(\.\d{1,8}){1,4}\Z")
C2R = r"C:\Program Files\Common Files\microsoft shared\ClickToRun\OfficeC2RClient.exe"
OFFICE_APPS = ("WINWORD", "EXCEL", "POWERPNT", "OUTLOOK", "MSACCESS", "ONENOTE", "MSPUB", "VISIO", "WINPROJ")
# Only admins can write under WindowsApps: its root is TrustedInstaller's; package folders belong to an admin-equivalent
# owner (seen for real on Windows 11 26H2: BUILTIN\Administrators). Owners compared by SID: group names are localised.
PS_WINDOWSAPP_FILE = r"""$sid = { (Get-Acl -LiteralPath $args[0]).GetOwner([Security.Principal.SecurityIdentifier]).Value }
$ti = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'; $root = "$env:ProgramFiles\WindowsApps"
if ((Test-Path -LiteralPath $root) -and (& $sid $root) -eq $ti) {
 (Get-ChildItem -LiteralPath $root -Directory -Filter '%PKG%_*_x64__8wekyb3d8bbwe' -ErrorAction SilentlyContinue |
  Where-Object { (& $sid $_.FullName) -in @($ti, 'S-1-5-18', 'S-1-5-32-544') -and (Test-Path -LiteralPath (Join-Path $_.FullName '%FILE%')) } |
  Sort-Object Name -Descending | Select-Object -First 1 | ForEach-Object { Join-Path $_.FullName '%FILE%' }) }"""
PS_WINGET = PS_WINDOWSAPP_FILE.replace("%PKG%", "Microsoft.DesktopAppInstaller").replace("%FILE%", "winget.exe")
# As SYSTEM nothing puts winget's C++ runtime on the DLL path, so it exits with C0000135 before doing anything (real Windows 11 26H2);
# the folder is run from, under the same ownership check
PS_VCLIBS = PS_WINDOWSAPP_FILE.replace("%PKG%", "Microsoft.VCLibs.140.00.UWPDesktop").replace("%FILE%", "msvcp140.dll")


class WinAppJob:
    """Execute one allowlisted winget, Office or registry-setting action.

    job supplies manager/packages/health_units. run supplies commands.
    fail_after_apply is a local test override. Direct use checks no server approval
    or local consent. execute returns (outcome,steps,error).

    Handlers set changed just before their first host change and undo once they
    can undo it, so an error after that point is rolled back (or reported as
    needing attention), never as "No changes made". Office/settings recovery
    is in memory only. Winget has no undo. Services are sampled, not exhaustively
    tested. Invalid input/runner shapes can fail during construction or execution."""

    def __init__(self, job, run=sh, fail_after_apply=False, apps=None):
        self.run, self.steps, self.mgr = run, [], job.get("manager")
        # machine-wide installs only: the fix installs --scope machine, and a standard user can write a per-user row
        self.apps = apps or (lambda: windows_apps(__import__("winreg"), machine_only=True))
        self.pkgs, self.units = job.get("packages") or [], job.get("health_units") or []
        self.inject, self.result_versions = fail_after_apply, None
        self.changed, self.undo = False, None  # set by the handler before its first change

    def step(self, name, cmd=None, ok=None, output="", cwd=None):
        """Run optional cmd and append a bounded step result; return output text or raise StepFailed.

        name labels the step; cwd is the working directory. Explicit ok overrides the command
        exit status when supplied; without cmd, ok and output are the recorded result."""
        if cmd is not None:
            rc, output = self.run(cmd, cwd=cwd)
            ok = rc == 0 if ok is None else ok
        self.steps.append({"step": name, "ok": bool(ok), "output": str(output)[-1500:]})
        if not ok:
            raise StepFailed(f"{name} failed: {str(output)[-300:].strip()}")
        return output

    def health(self, when):
        """Wait for each configured Windows service to run and record a step labelled by when.

        Raise StepFailed if a service does not reach Running."""
        for u in self.units:
            rc, out = ps(self.run, PS_SERVICE_UP.replace("%SVC%", u), timeout=SERVICE_UP_WAIT + 60)
            self.step(f"{u} running {when}", ok=rc == 0 and out.strip().splitlines()[-1:] == ["Running"], output=out)

    def valid(self):
        """Return whether the job has one allowlisted product/setting and valid service/version fields."""
        p = self.pkgs[0] if len(self.pkgs) == 1 and isinstance(self.pkgs[0], dict) else {}
        keys = {"winget": WINGET_IDS, "office": {"Microsoft 365 Apps": 1}, "winconfig": CONFIG_FIXES}.get(self.mgr, {})
        return (p.get("name") in keys and all(SAFE_NAME.match(str(u)) for u in self.units)
                and (self.mgr == "winconfig" or (SAFE_BUILD.match(str(p.get("from", ""))) and SAFE_BUILD.match(str(p.get("to", ""))))))

    def execute(self):
        """Return (outcome,steps,error) for one Windows application/setting action.

        Validate shape, compare numeric planned versions and check services before
        invoking the handler. An error before the handler's first change returns
        aborted. Any later failure, inside the handler or in the checks after it,
        attempts its undo, or reports rollback_failed when there is none (winget).
        A successful undo does not repeat health or version verification."""
        try:
            self.step("job validated", ok=self.valid(), output="" if self.valid() else "unknown product or setting, or invalid version")
            p = self.pkgs[0]
            if self.mgr != "winconfig":
                self.step("fix is newer than installed", ok=windows_version_key(p["to"]) > windows_version_key(p["from"]),
                          output=f"{p['from']} -> {p['to']}")
            self.health("before change")
            getattr(self, f"_{self.mgr}")(p)
            self.health("after change")
            if self.inject:
                self.step("injected failure (sandbox test)", ok=False, output="--fail-after-apply")
            return "applied", self.steps, None
        except Exception as e:
            if not self.changed:
                return "aborted", self.steps, f"No changes made: {e}"
            err = str(e)
        undo = self.undo
        if undo is None:
            return "rollback_failed", self.steps, f"Change failed and can't be undone (forward-only, approved as such): {err}"
        try:
            undo()
            return "rolled_back", self.steps, f"Change failed and was rolled back: {err}"
        except Exception as e:
            return "rollback_failed", self.steps, f"ROLLBACK FAILED, host needs attention. Change error: {err}; rollback error: {e}"

    def _winget(self, p):
        wid, (name, pub) = WINGET_IDS[p["name"]], WINGET_NAMES[p["name"]]
        rc, exe = ps(self.run, PS_WINGET)
        exe = exe.strip().splitlines()[-1] if rc == 0 and exe.strip() else ""
        self.step("winget found (App Installer under WindowsApps, admin-owned)", ok=bool(exe), output=exe or "winget unavailable")
        rc, vc = ps(self.run, PS_VCLIBS)
        cwd = ntpath.dirname(vc.strip().splitlines()[-1]) if rc == 0 and vc.strip() else None
        # the planned version is the registry's, maybe cut to three parts or stripped of "esr" / "ad " (winapps.py): compare numbers
        found = [m[0] for a in self.apps() if re.fullmatch(name, a["name"]) and (pub is None or re.fullmatch(pub, a["source"] or ""))
                 and (m := re.search(r"\d+(?:\.\d+)*", a["version"]))]
        want = windows_version_key(p["from"])
        cur = next((v for v in found if windows_version_key(v)[:len(want)] == want), None)
        self.step(f"installed at {p['from']} and older than {p['to']}", ok=cur is not None and windows_version_key(p["to"]) > windows_version_key(cur),
                  output=", ".join(found) or "not installed")
        common = ["--id", wid, "--exact", "--source", "winget", "--version", p["to"], "--accept-source-agreements", "--disable-interactivity"]
        out = self.step(f"winget lists {wid} {p['to']} with an installer hash", [exe, "show", *common], cwd=cwd)
        self.step("installer SHA-256 published", ok=bool(re.search(r"(?im):\s*[0-9a-f]{64}\s*$", out)), output=out)  # by the value: winget's labels are localised
        self.changed = True  # forward-only: a failed install may have changed the app, with no undo
        self.step(f"{wid} upgraded to {p['to']}", [exe, "install", *common, "--silent", "--force", "--accept-package-agreements",
                                                    "--scope", "machine"], cwd=cwd)
        self.result_versions = {p["name"]: p["to"]}
        return None  # forward-only

    def _office(self, p):
        rc, out = ps(self.run, "(Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Office\\ClickToRun\\Configuration').VersionToReport")
        self.step("installed build matches plan", ok=rc == 0 and out.strip() == p["from"], output=out)
        rc, out = ps(self.run, "@(Get-Process -Name " + ",".join(OFFICE_APPS) + " -ErrorAction SilentlyContinue).Count")
        self.step("no Office app open (never force-closed)", ok=rc == 0 and out.strip() == "0", output=f"{out.strip()} Office app(s) open")

        def go(build):
            cmd = [C2R, "/update", "user", f"updatetoversion={build}", "displaylevel=false", "forceappshutdown=false"]
            self.step(f"Office updated to {build}", cmd)
            for i in range(60):  # the client returns at once; the update finishes in the background
                if i and i % 4 == 0:  # it can drop a request with exit 0 (real VM: nothing for 10 min, a repeat worked in under 3)
                    self.run(cmd)
                rc, cur = ps(self.run, "(Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Office\\ClickToRun\\Configuration').VersionToReport")
                if cur.strip() == build:
                    return
                time.sleep(30)
            self.step(f"Office reports {build}", ok=False, output=f"still {cur.strip()}")
        self.changed, self.undo = True, lambda: go(p["from"])  # Click-to-Run may take the update after we stop waiting
        go(p["to"])
        self.result_versions = {p["name"]: p["to"]}

    def _winconfig(self, p):
        undos = []

        def undo():
            for u in reversed(undos):
                u()
        self.undo = undo  # restores whatever was set before a later step failed
        undos.append(self._set_value(*CONFIG_FIXES[p["name"]]))
        if p["name"] in CONFIG_ALSO:
            undos.append(self._set_value(*CONFIG_ALSO[p["name"]]))
        self.result_versions = {p["name"]: "fixed"}

    def _set_value(self, key, name, typ, value):
        rc, out = self.run(["reg", "query", key, "/v", name])
        m = re.search(rf"{re.escape(name)}\s+(REG_\w+)\s+(\S*)", out) if rc == 0 else None
        before = (m[1], m[2]) if m else None  # None: absent, restored by deleting it again
        self.step(f"recorded {name} before the change", ok=True, output=f"{before or 'not set'}")
        self.changed = True
        self.step(f"{name} set to {value}", ["reg", "add", key, "/v", name, "/t", typ, "/d", value, "/f"])

        def undo():
            if before:
                self.step(f"{name} restored to {before[1]}", ["reg", "add", key, "/v", name, "/t", before[0], "/d", before[1], "/f"])
            else:
                self.step(f"{name} removed again", ["reg", "delete", key, "/v", name, "/f"])
        return undo

    def discard_rollback(self, outcome):
        """No-op compatibility hook; these jobs do not keep Linux-style rollback artefacts.

        outcome is accepted for the shared job interface."""
        pass


def free_bytes(path):
    """Return free bytes from disk_usage at path or its first existing directory ancestor.

    No writes occur. Relative nonexistent paths can terminate at an empty ancestor and fail.
    Filesystem and argument errors propagate. This is available space, not a reservation.
    """
    while not os.path.isdir(path) and os.path.dirname(path) != path:
        path = os.path.dirname(path)
    return shutil.disk_usage(path).free


def _tree_sha256(path):
    """sha256 over a file, or over every file (name + content) under a directory."""
    if os.path.isfile(path):
        return _sha256(path)
    h = hashlib.sha256()
    for base, dirs, files in os.walk(path):
        dirs.sort()
        for fn in sorted(files):
            fp = os.path.join(base, fn)
            h.update(os.path.relpath(fp, path).encode() + b"\0" + _sha256(fp).encode())
    return h.hexdigest()


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ---- local log (DECISIONS 69) ------------------------------------------------------
LOG_PATH = (os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "Nimstead", "agent.log") if os.name == "nt"
            else "/var/lib/nimstead/agent.log")
LOG_MAX_BYTES = 1 << 20  # the log and one rotated copy, agent.log.1
LOGGED_COMMANDS = ("report", "remediate", "resume-job")  # each locks the folder first; `collect` must never write here
LOG_SECRET = re.compile(r"\bnm[a-z]_[A-Za-z0-9_-]+")  # the server's agent keys and tokens, whatever text echoes one
_log_on = False  # set once this run's command has locked the folder; a planted link there must never be written through
_agent_key = None


def log_event(text):
    """Append a bounded UTC-stamped log line for text when global logging is enabled.

    Stringify text, redact the saved agent key/environment token and token-pattern matches,
    collapse whitespace, and keep 2000 payload characters. Rotate one previous file before
    append when the current file is at least 1MiB. Create the log directory as needed.
    Suppress OSError, ValueError and TypeError. Other failures can propagate. Redaction is not
    a general secret detector, and rotation is not an exact two-file byte cap. Return None.
    """
    if not _log_on:
        return
    try:
        text = str(text)
        for secret in (_agent_key, os.environ.get("NIMSTEAD_TOKEN")):
            if secret:
                text = text.replace(secret, "[secret]")
        line = " ".join(LOG_SECRET.sub("[secret]", text).split())[:2000]  # server text: one line, bounded
        os.makedirs(os.path.dirname(LOG_PATH), mode=0o700, exist_ok=True)
        if os.path.exists(LOG_PATH) and os.path.getsize(LOG_PATH) >= LOG_MAX_BYTES:
            os.replace(LOG_PATH, LOG_PATH + ".1")
        fd = os.open(LOG_PATH, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "a", encoding="utf-8", errors="replace") as f:
            f.write(time.strftime("%Y-%m-%dT%H:%M:%SZ ", time.gmtime()) + line + "\n")
    except (OSError, ValueError, TypeError):
        pass


OUTCOME_DIR = (os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "Nimstead", "outcomes") if os.name == "nt"
               else "/var/lib/nimstead/outcomes")


REPORT_MAX_STEPS = 200  # JobReport.steps on the server: the first and last 100 say how it started and how it ended


def run_jobs(server, key, insecure_http, run=sh, outcome_dir=None, win_state=None, ran=None, **job_kw):
    """Retry saved reports, execute fetched jobs and return (problem_count,reboot_needed).

    server/key/insecure_http supply post credentials/options. run supplies host
    commands. outcome_dir and win_state override local paths. job_kw reaches only
    Linux Job construction. ran receives IDs after outcome writes, including
    malformed jobs. Direct calls do not check configuration consent or lock state.

    Retry sorted outcome JSON files first. Persist each terminal report before its
    immediate send attempt. Writes truncate in place and can fail. Corrupt files
    become .invalid. Reports rejected with detected 404/409 become .rejected.
    Other AgentError reports remain for retry. Other I/O/shape errors can propagate.

    Count failed outcomes, report errors and invalid records separately, so the
    count is not a distinct-job total. Windows pending state can return early.
    Applied Windows results clear state before the outcome write. Some failures
    can therefore lose that local result. Earlier host effects are not undone by
    reporting failure. Linux recovery copies are discarded after record returns,
    even when the immediate upload failed, except after rollback_failed."""
    outcome_dir = outcome_dir or OUTCOME_DIR
    win_state = win_state or WIN_STATE
    os.makedirs(outcome_dir, mode=0o700, exist_ok=True)
    problems = 0

    def send(path):
        nonlocal problems
        try:
            with open(path) as f:
                rec = json.load(f)
            if not SAFE_NAME.match(str(rec.get("id"))):
                raise ValueError("bad job id")
        except (OSError, ValueError, AttributeError) as e:
            os.replace(path, path + ".invalid")
            print(f"outcome file {path} is unreadable or invalid ({e}); set aside", file=sys.stderr)
            problems += 1
            return
        try:
            post(server, "/api/agent/jobs/{}/report".format(rec["id"]), rec["report"], insecure_http, key)
            os.remove(path)
        except AgentError as e:
            if " 409:" in str(e) or " 404:" in str(e):  # server no longer accepts it; keep a local copy, stop retrying
                os.replace(path, path + ".rejected")
            print("job {}: report failed: {}".format(rec["id"], e), file=sys.stderr)
            log_event("job {}: report failed: {}".format(rec["id"], e))
            problems += 1

    def record(job_id, report):
        nonlocal problems
        path = os.path.join(outcome_dir, re.sub(r"[^A-Za-z0-9]", "", str(job_id)) + ".json")
        if len(report.get("steps") or ()) > REPORT_MAX_STEPS:  # the server refuses more, and a refused outcome is retried for ever
            half = REPORT_MAX_STEPS // 2
            report = {**report, "steps": report["steps"][:half] + report["steps"][-half:]}
        write_json(path, {"id": job_id, "report": report})
        print("job {}: {}{}".format(job_id, report["outcome"], f" ({report['error']})" if report.get("error") else ""))
        log_event("job {}: {}{}".format(job_id, report["outcome"], f" ({report['error']})" if report.get("error") else ""))
        if ran is not None:
            ran.append(job_id)
        problems += report["outcome"] != "applied"
        send(path)

    for path in sorted(glob.glob(os.path.join(outcome_dir, "*.json"))):
        send(path)
    if os.name == "nt" and os.path.exists(win_state):  # a Windows job is mid-flight across a reboot: finish it first
        try:
            w = WinJob(run=run, state_path=win_state)
        except (AgentError, OSError, ValueError) as e:
            os.replace(win_state, win_state + ".invalid")
            print(f"pending Windows job not resumed: {e}; set aside, host needs attention", file=sys.stderr)
            log_event(f"pending Windows job not resumed: {e}")
            problems += 1
        else:
            # whether its restart happened is read from the boot, not Windows' restart flag, which something else can keep set
            if w.not_yet():
                w.pending()
                return problems, True
            res = w.advance()
            if res["outcome"] == "pending_reboot":  # put off, or still "start": servicing was busy, look again next poll without a restart
                return problems, w.s["phase"] != "start"
            record(w.s["job"]["id"], res)
    jobs = post(server, "/api/agent/jobs", None, insecure_http, key)
    if not (isinstance(jobs, list) and all(isinstance(j, dict) for j in jobs)):  # e.g. an intercepting proxy's answer
        raise AgentError("the server's answer to /api/agent/jobs isn't a list of jobs")  # handled like a failed request, not a crash
    for job in jobs:
        try:
            mgr = job.get("manager")
            runner = (WinJob(job, run=run, state_path=win_state) if mgr == "windows" else WinAppJob(job, run=run)
                      if mgr in WIN_APP_MANAGERS else Job(job, run=run, **job_kw))
        except Exception as e:  # malformed job from the server: report it, keep going
            record(job.get("id"), {"outcome": "aborted", "steps": [], "error": f"No changes made: malformed job: {e}"[:500],
                                   "versions": None})
            continue
        if isinstance(runner, WinJob):
            res = runner.advance()
            if res["outcome"] == "pending_reboot":
                return problems, True  # the server keeps it dispatched; the next run after the reboot reports it
            record(job.get("id"), res)
            continue
        j = runner
        outcome, steps, error = j.execute()
        record(job.get("id"), {"outcome": outcome, "steps": steps, "error": error, "versions": getattr(j, "result_versions", None)})
        j.discard_rollback(outcome)
    return problems, False


# ---- Windows remediation -------------------------------------------------------
# One cumulative update by KB through the Windows Update Agent, run as SYSTEM. It needs a reboot, so the job is a
# small state machine persisted to disk: apply -> reboot -> verify/health -> done, or -> remove the new package with
# DISM -> reboot -> verify the original build is back. Rollback = DISM removal of the newly added RollupFix package;
# if Windows marks that package permanent the change can't be undone, which is reported loudly, never as success.

WIN_STATE = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "Nimstead", "pending-job.json")
SAFE_KB = re.compile(r"^[0-9]{6,8}\Z")
# DISM/CBS "busy" results: servicing still running (RPC disconnected, CBS busy/pending, file in use)
DISM_TRANSIENT = ("0x80010108", "0x800f0816", "0x800f082f", "0x80070020", "0x800f0805", "0x80004005")
DISM_RETRIES = 15
SAFE_PRODUCT = re.compile(r"^(?:\.NET Framework 4[0-9.]* on )?Windows [A-Za-z0-9 .()-]{1,120}\Z")
# .NET's rollup is Package_for_DotNetRollup_481~ on Windows 11 and Package_for_DotNetRollup~ on Server 2022 (real VMs, DECISIONS 118)
ROLLUP = re.compile(r"Package Identity : (Package_for_(?:RollupFix|DotNetRollup(?:_\d+)?)~[^\s]+)\s+State : ([A-Za-z ]+)")
ROLLUP_NAME = re.compile(r"^Package_for_(?:RollupFix|DotNetRollup(?:_\d+)?)~[A-Za-z0-9._~-]{1,200}\Z")
TRUSTED_OWNERS = {"S-1-5-18", "S-1-5-32-544"}  # SYSTEM, Administrators

PS_FIND = r"""
$s = New-Object -ComObject Microsoft.Update.Session
$q = $s.CreateUpdateSearcher(); %WU_SOURCE%
$r = $q.Search("IsInstalled=0 and Type='Software'")
$hit = [ordered]@{}
foreach ($kb in @(%KBS%)) { $hit[$kb] = @($r.Updates | Where-Object { $_.KBArticleIDs -contains $kb } | ForEach-Object {
  [pscustomobject]@{ title = $_.Title; uninstallable = $_.IsUninstallable; reboot = $_.InstallationBehavior.RebootBehavior } }) }
ConvertTo-Json -Compress -Depth 3 -InputObject $hit
ConvertTo-Json -Compress -InputObject @($r.Updates | Where-Object { @($_.Categories | ForEach-Object { $_.CategoryID }) -contains '0fa1201d-4330-4fa8-8ae9-b877473b6441' } |
  Select-Object -First 10 | ForEach-Object { [pscustomobject]@{ kb = [string]@($_.KBArticleIDs)[0]; title = $_.Title } })
"""
# PS_FIND searches once for every KB a job may install: a real Server 2022 VM's second search, for the hotpatch, hung 30
# minutes. Its first line maps each KB to its matches. Its second line: the security updates this search offers at all, picked by the classification's ID because titles are
# translated (decision 68). Only reported when none of the job's KBs is offered, so the server can plan a step (decision 95)
PS_DOWNLOAD = r"""
$s = New-Object -ComObject Microsoft.Update.Session
$q = $s.CreateUpdateSearcher(); %WU_SOURCE%
$r = $q.Search("IsInstalled=0 and Type='Software'")
$c = New-Object -ComObject Microsoft.Update.UpdateColl
$r.Updates | Where-Object { $_.KBArticleIDs -contains '%KB%' } | ForEach-Object { [void]$c.Add($_) }
if ($c.Count -ne 1) { throw "expected exactly one update for KB%KB%, found $($c.Count)" }
$d = $s.CreateUpdateDownloader(); $d.Updates = $c; [int]$d.Download().ResultCode
"""
# Whether the downloaded packages are permanent, read from their own top-level manifests (update.mum) BEFORE installing.
# WUA's IsUninstallable can't be used: on Server 2025 it says False for cumulative updates that DISM removes fine.
# Windows 11 downloads "express" updates: Windows Update's own install plan (ActionList.xml) lists every package it will
# install (the cumulative update plus companions: servicing stack, Safe OS, enablement), and the cumulative update's
# manifests are already expanded under its ExpressPackagePath at download time. Without an ActionList (Server 2025) the
# update is one .wim (mounted read-only) or .cab. Anything else, or a manifest that can't be read: fail, never guess.
PS_PERMANENCE = r"""
$dl = 'C:\Windows\SoftwareDistribution\Download'
function Read-Manifest($path, $reason, $partition) {
  $tmp = $null; $mounted = $false
  try {
    if (Test-Path -LiteralPath $path -PathType Container) { $dir = $path } else {
      $tmp = Join-Path $env:ProgramData ('Nimstead\mum-' + [guid]::NewGuid()); New-Item -ItemType Directory $tmp | Out-Null; $dir = $tmp
      if ($path -like '*.wim') {
        dism /mount-wim "/wimfile:$path" /index:1 "/mountdir:$tmp" /readonly /english | Out-Null
        if ($LASTEXITCODE) { throw "mounting $path failed: $LASTEXITCODE" }
        $mounted = $true
      } elseif ($path -like '*.cab') { expand.exe "-F:*.mum" $path $tmp | Out-Null } else { throw "unknown package format: $path" }
    }
    $x = [xml](Get-Content -LiteralPath (Join-Path $dir 'update.mum') -Raw -ErrorAction Stop)
    [pscustomobject]@{ file = (Split-Path $path -Leaf); reason = $reason; partition = $partition;
      permanent = (@($x.assembly.permanence, $x.assembly.package.permanence) -contains 'permanent');
      permanent_parts = @(Get-ChildItem -LiteralPath $dir -File -Filter *.mum | Select-String -Pattern 'permanence="permanent"' -List | ForEach-Object { $_.Filename }) }
  } finally {
    if ($mounted) { dism /unmount-wim "/mountdir:$tmp" /discard | Out-Null }
    if ($tmp) { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
  }
}
$al = Get-ChildItem $dl -Directory | ForEach-Object { Get-Item -LiteralPath (Join-Path $_.FullName 'ActionList.xml') -ErrorAction SilentlyContinue } |
  Where-Object { (Get-Content -LiteralPath $_.FullName -Raw) -match 'FeatureId="CumulativeUpdate_KB%KB%"' } |
  Sort-Object LastWriteTime -Descending | Select-Object -First 1
if ($al) {
  $root = $al.DirectoryName
  $plan = ([xml](Get-Content -LiteralPath $al.FullName -Raw)).ActionList
  $acts = @($plan.Actions.InstallPackage)
  if (-not $acts) { throw "no packages in $($al.FullName)" }
  function Inside($rel) {
    $p = [IO.Path]::GetFullPath((Join-Path $root $rel))
    if (-not $p.StartsWith($root + '\', [StringComparison]::OrdinalIgnoreCase)) { throw "package path outside the download folder: $rel" }
    $p
  }
  $out = @(foreach ($a in $acts) {
    Read-Manifest (Inside $(if ($a.PayloadType -eq 'Express') { $a.ExpressPackagePath } else { $a.FilePath })) $a.Reason $a.Partition
  })
  if (-not @($out | Where-Object reason -eq 'CumulativeUpdate')) {  # Windows 10: the plan's actions are the servicing stack; the update is only a download
    $out += @($plan.Downloads.Package | Where-Object FeatureId -eq 'CumulativeUpdate_KB%KB%' | ForEach-Object { Read-Manifest (Inside $_.Payload.SourceName) $_.Reason 'MainOS' })
  }
} else {
  $f = Get-ChildItem $dl -Recurse -Depth 1 -File -Include '*KB%KB%*.wim','*KB%KB%*.cab' |
    Where-Object { $_.FullName -notmatch '\\Metadata\\' } | Sort-Object LastWriteTime -Descending | Select-Object -First 1
  if (-not $f) { throw "downloaded package for KB%KB% not found" }
  $out = Read-Manifest $f.FullName 'CumulativeUpdate' 'MainOS'
}
ConvertTo-Json -Compress -Depth 4 -InputObject @($out)
"""
# A forward-only servicing step (DECISIONS 105): the downloaded package's own update.mum must say it updates the servicing stack
# (selfUpdate) and is permanent, for this KB. Attributes, so the same in every language; Server 2016's names it Package_for_KB.
PS_SERVICING = r"""
$f = Get-ChildItem 'C:\Windows\SoftwareDistribution\Download' -Recurse -Depth 1 -File -Include '*KB%KB%*.cab' |
  Where-Object { $_.FullName -notmatch '\\Metadata\\' } | Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (-not $f) { throw "downloaded package for KB%KB% not found" }
$tmp = Join-Path $env:TEMP ('nimstead-ssu-' + [guid]::NewGuid()); New-Item -ItemType Directory $tmp | Out-Null
try {
  expand.exe "-F:update.mum" $f.FullName $tmp | Out-Null
  $p = ([xml](Get-Content -LiteralPath (Join-Path $tmp 'update.mum') -Raw -ErrorAction Stop)).assembly.package
  "$($p.identifier)|selfUpdate=$($p.selfUpdate)|$($p.permanence)"
} finally { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
"""
PS_HOTFIX = r"""[bool](Get-HotFix -Id 'KB%KB%' -ErrorAction SilentlyContinue)"""
# A service that starts by itself is given time to after a restart: read once, a cluster node's ClusSvc was still starting
# 15 s after boot, so a good update was rolled back and then the rollback read as failed (real cluster, 2026-11-06).
# Anything else, or one still not running after the wait, is judged as it is.
SERVICE_UP_WAIT = 300
PS_SERVICE_UP = r"""$s = Get-Service -Name '%SVC%' -ErrorAction Stop; $end = (Get-Date).AddSeconds(%WAIT%)
while ($s.Status -ne 'Running' -and "$($s.StartType)" -eq 'Automatic' -and (Get-Date) -lt $end) { Start-Sleep -Seconds 10; $s.Refresh() }
$s.Status""".replace("%WAIT%", str(SERVICE_UP_WAIT))
# Companions Windows ships as permanent with every Windows 11 cumulative update. Neither changes the OS build that
# rollback restores, so like permanent Feature-on-Demand parts they stay after a rollback and are reported, not refused.
PERMANENT_COMPANIONS = {("ServicingStackUpdate", "MainOS"), ("SafeOSDU", "WinRE")}


def removable(pkgs):
    """Return (allowed,detail) for trusted downloaded-package manifest dictionaries.

    Require exactly one CumulativeUpdate reason with permanent is False. Other
    packages must be nonpermanent or a configured permanent companion. Companion
    parts can remain after rollback. This predicate does not execute removal or
    prove runtime recovery. Invalid outer/nested types can raise."""
    main = [p for p in pkgs if p.get("reason") == "CumulativeUpdate"]
    if len(main) != 1:
        return False, f"expected one cumulative update package, found {len(main)}: {json.dumps(pkgs)[:600]}"
    rest = [p for p in pkgs if p is not main[0]]
    bad = [p for p in [main[0], *rest] if p.get("permanent") is not False
           and not (p is not main[0] and p.get("permanent") is True and (p.get("reason"), p.get("partition")) in PERMANENT_COMPANIONS)]
    if bad:
        return False, "permanent or unreadable: " + ", ".join(f"{p.get('file')} ({p.get('reason')}, {p.get('partition')})" for p in bad)
    stays = ", ".join(f"{p.get('file')} ({p.get('reason')}, {p.get('partition')}{', permanent' if p['permanent'] else ''})" for p in rest)
    return True, (f"{main[0].get('file')}: update.mum not permanent; permanent parts: {', '.join(main[0].get('permanent_parts') or []) or 'none'}"
                  + (f"; also installed, stays after rollback: {stays}" if stays else ""))
PS_INSTALL = r"""
$s = New-Object -ComObject Microsoft.Update.Session
$q = $s.CreateUpdateSearcher(); %WU_SOURCE%
$r = $q.Search("IsInstalled=0 and Type='Software'")
$c = New-Object -ComObject Microsoft.Update.UpdateColl
$r.Updates | Where-Object { $_.KBArticleIDs -contains '%KB%' } | ForEach-Object { if (-not $_.EulaAccepted) { $_.AcceptEula() }; [void]$c.Add($_) }
if ($c.Count -ne 1) { throw "expected exactly one update for KB%KB%, found $($c.Count)" }
$d = $s.CreateUpdateDownloader(); $d.Updates = $c; $dr = $d.Download()
$i = $s.CreateUpdateInstaller(); $i.Updates = $c; $ir = $i.Install()
[pscustomobject]@{ download = [int]$dr.ResultCode; install = [int]$ir.ResultCode; reboot = $ir.RebootRequired } | ConvertTo-Json -Compress
"""
PS_REBOOT_PENDING = r"""
(Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
(Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
"""


# Service Control Manager crash/stop events (7031, 7034, 7024) for one service since a moment, as "id time" lines
PS_CRASHES = r"""
$dn = (Get-Service -Name '%SVC%' -ErrorAction Stop).DisplayName
$t = [DateTimeOffset]::FromUnixTimeSeconds(%SINCE%).LocalDateTime
# from the last boot at the earliest: a slow host's shutdown ends services with 7031 too, and the update's restart is that shutdown
# (a real cluster node's ClusSvc, twice); a crash on the new build after it boots still counts
$boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime; if ($boot -gt $t) { $t = $boot }
@(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Service Control Manager'; Id = 7031, 7034, 7024; StartTime = $t } -ErrorAction SilentlyContinue |
  Where-Object { $_.Properties[0].Value -eq $dn } | ForEach-Object { "event $($_.Id) at $($_.TimeCreated.ToString('s'))" }) -join "; "
"""
# Battery below half and not on mains power: an update must not start (plan T41); no battery = fine
PS_ON_BATTERY = r"""
$b = @(Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue)
if ($b.Count -and ($b | Where-Object { $_.BatteryStatus -ne 2 -and $_.EstimatedChargeRemaining -lt 50 })) { "battery $($b[0].EstimatedChargeRemaining)%" }
"""
# Whole GB free on the system drive. A Windows 11 VM with 40 GB filled up after one install + rollback (WinSxS 19.6 GB)
# and the next download failed with a bare code 4; refuse before downloading instead
PS_FREE_GB = "[math]::Floor((Get-PSDrive $env:SystemDrive.TrimEnd(':')).Free / 1GB)"
WIN_MIN_FREE_GB = 10
# Why Windows Update offered nothing for a KB (plan T14): its source and deferrals; ESU only where it applies (esu_active),
# never on a Server or LTSC still in support: a real Server 2022 VM was told it needed a licence
PS_WHY_NOT_OFFERED = r"""
$wu = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
$p = Get-ItemProperty $wu -ErrorAction SilentlyContinue; $au = Get-ItemProperty "$wu\AU" -ErrorAction SilentlyContinue
$why = @()
if ($au.UseWUServer -eq 1) { $why += "this machine gets updates from WSUS ($($p.WUServer)); WSUS hasn't approved KB%KB% for it" }
if ($p.DeferQualityUpdates -eq 1 -or $p.DeferQualityUpdatesPeriodInDays) { $why += "quality updates are deferred $($p.DeferQualityUpdatesPeriodInDays) days by policy" }
if ($p.PauseQualityUpdatesStartTime) { $why += "quality updates are paused by policy since $($p.PauseQualityUpdatesStartTime)" }
$why -join "; "
"""
# Failover cluster node: drain its roles before the update, bring it back after (plan T42)
PS_CLUSTER_NODE = r"""if (Get-ItemProperty 'HKLM:\Cluster' -ErrorAction SilentlyContinue) { $env:COMPUTERNAME }"""
PS_CLUSTER_DRAIN = r"""Suspend-ClusterNode -Name $env:COMPUTERNAME -Drain -Wait -ErrorAction Stop | Out-Null; (Get-ClusterNode -Name $env:COMPUTERNAME).State"""
PS_CLUSTER_RESUME = r"""Resume-ClusterNode -Name $env:COMPUTERNAME -Failback Immediate -ErrorAction Stop | Out-Null; (Get-ClusterNode -Name $env:COMPUTERNAME).State"""
# Someone signed in at the console or over RDP: their restart can be put off until the job's deadline (plan T41)
PS_SIGNED_IN = r"""@(Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" -ErrorAction SilentlyContinue).Count"""


WU_SOURCE = None  # "microsoft": search Microsoft Update directly, not WSUS (enroll --windows-update-source; local only)


def offered_instead(out):
    """Parse offered-update JSON text to at most ten {kb,title} rows.

    Consider only the first ten raw list entries. Keep dictionary entries with
    SAFE_KB text. Convert KB/title to strings and clip titles to 200 characters.
    Invalid JSON or a non-list returns []. Unexpected input types can raise."""
    try:
        items = json.loads(out)
    except ValueError:
        return []
    return [{"kb": str(x["kb"]), "title": str(x.get("title") or "")[:200]} for x in (items if isinstance(items, list) else [])[:10]
            if isinstance(x, dict) and SAFE_KB.match(str(x.get("kb", "")))]


def clause_tail(text, n=300):
    """Return stripped text, or an ellipsis plus a suffix near a clause boundary.

    text is stringified. n defaults to 300. Long output uses its final n characters,
    possibly dropping through an early semicolon-space. The ellipsis can make the
    result longer than n. Invalid n types can raise."""
    t = str(text).strip()
    if len(t) <= n:
        return t
    t = t[-n:]
    i = t.find("; ")
    return "..." + (t[i + 2:] if 0 <= i < n // 2 else t)


def wu(script):
    """Return script text with its WU_SOURCE placeholder replaced from process state.

    script is a string. Exact WU_SOURCE=microsoft inserts the ServerSelection=2 fragment.
    Other values insert empty text. No query is executed or configuration changed.
    Missing placeholders leave text unchanged. Invalid types can raise errors.
    """
    return script.replace("%WU_SOURCE%", "$q.ServerSelection = 2" if WU_SOURCE == "microsoft" else "")


def ps(run, script, **kw):
    """Invoke PowerShell through callable run and return its (exit code, output) result.

    script is unvalidated PowerShell text. Build a fixed powershell argv with no profile,
    noninteractive mode and ExecutionPolicy Bypass. Keyword arguments pass through to run.
    Runner errors and command effects belong to the supplied callable. No result validation
    or independent timeout/output bound is added here."""
    return run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", PS_UTF8 + script], **kw)


# PowerShell 5.1 writes the OEM code page ("Intel®" came back "Intel©"); no console to set (rare) leaves it as it was
PS_UTF8 = "try { [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false) } catch {}; "


def boot_time():
    """Return estimated boot epoch seconds from time.time minus GetTickCount64.

    Non-Windows returns zero. Windows uses ctypes and propagates platform/API
    errors. The estimate is not an immutable boot identifier."""
    if os.name != "nt":
        return 0
    import ctypes
    ctypes.windll.kernel32.GetTickCount64.restype = ctypes.c_ulonglong
    return time.time() - ctypes.windll.kernel32.GetTickCount64() / 1000


def windows_build():
    """Read and return the Windows registry build as 10.0.CurrentBuild.UBR.

    Requires Windows; registry access and malformed numeric-value errors propagate."""
    import winreg
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", 0,
                        winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
        return "10.0.{}.{}".format(int(winreg.QueryValueEx(k, "CurrentBuild")[0]), int(winreg.QueryValueEx(k, "UBR")[0]))


def netfx_build(run=sh):
    """Return the first token of Framework64 mscorlib.dll file-version output.

    run defaults to sh. Require command success and a four-part numeric prefix.
    The remaining token is not fully validated. Raise AgentError for failed or
    unmatched output. Runner errors propagate. This reads a fixed 64-bit path."""
    rc, out = ps(run, r"(Get-Item (Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319\mscorlib.dll')).VersionInfo.FileVersion")
    if rc != 0 or not re.match(r"\d+\.\d+\.\d+\.\d+", out.strip()):
        raise AgentError(f"couldn't read the .NET Framework version: {out.strip()[-200:]}")
    return out.split()[0]


class WinJob:
    """Windows update state machine with ordinary JSON persistence across boots.

    job starts state or None loads state_path. run/build/booted supply host probes.
    settle, fail_after_apply and retry_wait are trusted local test overrides.
    New state retains the job object. Loaded state receives partial validation.
    Invalid arguments, state, files and runner results can raise.

    advance returns a report or pending_reboot. Phases are start, verify and
    rolled_back_pending. Direct use checks neither approval nor local consent.
    Recovery is best effort and can leave companion packages or cluster effects.
    JSON writes are not atomic. A terminal result clears state before returning
    its product version, so later failures can lose resumable state."""

    def __init__(self, job=None, run=sh, state_path=WIN_STATE, build=windows_build, settle=None, fail_after_apply=False,
                 retry_wait=60, booted=None):
        self.run, self.state_path, self.build, self.retry_wait = run, state_path, build, retry_wait
        self.booted = booted or boot_time
        self.offered = None  # what Windows Update offers instead of the job's KBs, sent with an abort (decision 95)
        if job is not None:
            p = (job.get("packages") or [{}])[0]
            alt = p.get("alt") if isinstance(p.get("alt"), dict) else None  # the same fix as a hotpatch (DECISIONS 52)
            reboot_by = job.get("reboot_by") if re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", str(job.get("reboot_by", ""))) else None
            self.s = {"job": job, "phase": "start", "steps": [], "kb": str(p.get("kb", "")), "from": p.get("from"),
                      "to": p.get("to"), "product": p.get("name"), "units": job.get("health_units") or [],
                      "alt": {"kb": str(alt.get("kb", "")), "to": alt.get("to")} if alt else None, "reboot_by": reboot_by,
                      "settle": min(max(int(job.get("settle_seconds", 60) or 0), 0), 900) if settle is None else int(settle),
                      "inject": bool(fail_after_apply),  # sandbox fault injection (run-job only; never from the server)
                      "servicing": p.get("servicing") is True}  # its alt is a servicing stack update: forward-only (DECISIONS 105)
        else:
            with open(state_path) as f:
                self.s = json.load(f)
            if not self.valid():  # never trust the file: it decides what runs as SYSTEM after the reboot
                raise AgentError(f"{state_path} failed validation; not resumed")
        if str(self.s.get("product")).startswith(".NET Framework"):
            self.build = lambda: netfx_build(self.run)

    def valid(self):
        """Return whether selected persisted execution fields pass local predicates.

        Validate recognized phases, product/KB/build patterns, selected types,
        service names and settle 0..900. The job object, step contents, baseline
        states and every nested field are not comprehensively validated. Date
        text checks shape only. TypeError/AttributeError return False."""
        s = self.s
        try:
            return bool(
                s.get("phase") in ("start", "verify", "rolled_back_pending") and isinstance(s.get("steps"), list)
                and SAFE_KB.match(str(s.get("kb", ""))) and SAFE_PRODUCT.match(str(s.get("product")))
                and (s.get("named_kb") is None or SAFE_KB.match(str(s["named_kb"])))  # it goes into PowerShell too
                # builds, compared as numbers after the install: a version that only fails then would roll back a good update
                and SAFE_BUILD.match(str(s.get("from") or "")) and (s.get("to") is None or SAFE_BUILD.match(str(s["to"])))
                and (s.get("alt") is None or (isinstance(s["alt"], dict) and SAFE_KB.match(str(s["alt"].get("kb", "")))
                                              and SAFE_BUILD.match(str(s["alt"].get("to") or ""))))
                and (s.get("reboot_by") is None or re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", str(s["reboot_by"])))
                and s.get("asked_again") in (None, "verify", "rolled_back_pending")
                and (s.get("changed_at") is None or (isinstance(s["changed_at"], int) and not isinstance(s["changed_at"], bool)))
                and isinstance(s.get("cluster", False), bool) and isinstance(s.get("notified_at", 0), (int, float))
                and isinstance(s.get("late_removal", False), bool) and isinstance(s.get("installing", False), bool)
                and isinstance(s.get("servicing", False), bool)
                and isinstance(s.get("boot", 0), int) and not isinstance(s.get("boot", 0), bool)
                and isinstance(s.get("units"), list) and all(SAFE_NAME.match(str(u)) for u in s["units"])
                and isinstance(s.get("settle"), int) and 0 <= s["settle"] <= 900
                and all(ROLLUP_NAME.match(str(x)) for x in [*s.get("new_packages", []), *s.get("baseline", {})]))
        except (TypeError, AttributeError):
            return False

    # -- plumbing
    def save(self):
        """Create the parent directory and truncate/write current state as JSON.

        Inherits existing folder permissions, without an independent ACL check.
        The write replaces the file whole, so a failure leaves the previous state.
        Filesystem/serialization failures propagate."""
        os.makedirs(os.path.dirname(self.state_path), exist_ok=True)
        write_json(self.state_path, self.s)  # inherits the locked-down folder ACL (secure_windows_dir)

    def clear(self):
        """Delete the saved job state if present; filesystem errors propagate."""
        if os.path.exists(self.state_path):
            os.remove(self.state_path)

    def step(self, name, ok, output=""):
        """Append a bounded step with name, boolean ok, and output; raise StepFailed when ok is false."""
        self.s["steps"].append({"step": name, "ok": bool(ok), "output": str(output)[-1500:]})
        if not ok:
            raise StepFailed(f"{name} failed: {clause_tail(output)}")

    def _resume_cluster(self):
        """Attempt cluster resume when marked paused and not already resumed.

        Record command status without checking final Up state. Runner errors can
        propagate. A zero command status sets resumed even with unexpected output.
        """
        if self.s.get("cluster") and not self.s.get("resumed"):
            rc, out = ps(self.run, PS_CLUSTER_RESUME)
            self.s["resumed"] = rc == 0
            self.s["steps"].append({"step": "cluster node resumed", "ok": rc == 0, "output": str(out)[-1500:]})

    def result(self, outcome, error=None, build=None):
        """Resume any paused cluster node, clear job state, and return a terminal result dictionary.

        outcome is the terminal status; error is optional text. build is the product build an applied
        result was verified at. Recovery and state I/O errors can propagate."""
        self._resume_cluster()
        self.clear()
        return {"outcome": outcome, "steps": self.s["steps"], "error": error,
                "versions": {self.s["product"]: build} if build else None,
                **({"offered": self.offered} if self.offered and outcome == "aborted" else {})}

    def pending(self):
        """Record the current boot identity, persist state, and return a pending_reboot result dictionary."""
        self.s["boot"] = int(self.booted())  # the restart it waits for is a new boot, not just time passing
        self.save()
        return {"outcome": "pending_reboot", "steps": self.s["steps"], "error": None, "versions": None}

    def restarted(self):
        """Return True when the estimated boot time differs by over 120 seconds.

        Absent saved boot also returns True. booted supplies an epoch estimate.
        This heuristic can miss smaller differences or accept clock changes."""
        return self.s.get("boot") is None or abs(self.booted() - self.s["boot"]) > 120

    def not_yet(self):
        """True, once for each phase, when the boot time says the restart happened but Windows' flag is still set and the build
        hasn't moved: a clock step reads like a restart (a time sync, a resumed VM), and judging then would undo a good update."""
        phase = self.s["phase"]
        if phase == "start" or self.s.get("asked_again") == phase or not self.restarted():
            return False
        rc, flag = ps(self.run, PS_REBOOT_PENDING)
        try:
            if rc != 0 or flag.strip().lower() != "true" or (self.build() == self.s["from"]) != (phase == "verify"):
                return False
        except Exception:  # noqa: BLE001 — a build that can't be read: advance() reads it again and handles the failure
            return False
        self.s["asked_again"] = phase
        return True

    def rollups(self):
        """Return relevant Windows or .NET rollup package names mapped to DISM states.

        Run DISM in English; raise StepFailed when the package listing fails."""
        rc, out = self.run(["dism", "/online", "/get-packages", "/format:list", "/english"])
        if rc != 0:
            raise StepFailed("dism /get-packages failed: " + out[-300:])
        netfx = str(self.s.get("product")).startswith(".NET Framework")  # each job removes only its own kind of package
        return {k: v for k, v in ROLLUP.findall(out.replace("\r", "")) if ("DotNetRollup" in k) == netfx}

    def health(self, when):
        """Check selected services and selected SCM crash/stop events via run.

        when labels steps. Wait for automatic services using PS_SERVICE_UP. When
        changed_at is truthy, query events since max(change time,last boot).
        Non-running state, crash text or failed query raises StepFailed. Empty
        units skip checks. Other runner errors propagate."""
        since = self.s.get("changed_at")
        for u in self.s["units"]:
            rc, out = ps(self.run, PS_SERVICE_UP.replace("%SVC%", u), timeout=SERVICE_UP_WAIT + 60)
            ok = rc == 0 and out.strip() == "Running"
            if ok and since:
                rc2, crashes = ps(self.run, PS_CRASHES.replace("%SVC%", u).replace("%SINCE%", str(int(since))))
                ok = rc2 == 0 and not crashes.strip()
                out = out.strip() + (f"; since the change: {crashes.strip()[-300:]}" if crashes.strip() else "")
            self.step(f"{u} running {when}", ok, out)

    # -- phases
    def advance(self):
        """Advance state to a terminal report or pending_reboot.

        Verify/rollback phases first wait for the boot-time heuristic. Start errors
        attempt aborted results. Verify errors attempt removal, except servicing
        steps return rollback_failed (installed for good, needs attention).
        Rollback-phase errors attempt rollback_failed results. Recovery/result
        errors can still propagate. Host effects can precede any outcome,
        including aborted."""
        phase = self.s["phase"]
        if phase in ("verify", "rolled_back_pending") and not self.restarted():
            return {"outcome": "pending_reboot", "steps": self.s["steps"], "error": None, "versions": None}  # judge nothing yet
        try:
            if phase == "start":
                return self._start()
            if phase == "verify":
                return self._verify()
            if phase == "rolled_back_pending":
                return self._after_rollback()
            raise StepFailed(f"unknown phase {phase}")
        except Exception as e:
            now = self.s["phase"]  # where we were when it failed decides what is safe
            if now == "verified":  # only reporting it failed: the saved state is still there, so the next run checks it again
                raise
            if now == "start":
                return self.result("aborted", f"No changes made: {e}")
            if now == "verify" and self.ssu():  # nothing to roll back to: it stays installed, and the report says so
                return self.result("rollback_failed", f"Servicing stack update installed, then a check failed; it can't be removed and stays installed: {e}")
            if now == "verify":
                return self._rollback(str(e))
            return self.result("rollback_failed", f"ROLLBACK FAILED, host needs attention: {e}")

    def _interrupted(self):
        """The machine stopped during the install (seen for real, Windows 10). Anything new goes the way of a failed update;
        nothing new means nothing changed, and a drained cluster node comes back either way (DECISIONS 78)."""
        s = self.s
        if self.ssu():  # it adds no cumulative package: whether the KB is there is what tells
            rc, out = ps(self.run, PS_HOTFIX.replace("%KB%", s["kb"]))
            if rc == 0 and out.strip().splitlines()[-1:] == ["True"]:
                s["phase"] = "verify"
                return self._verify()
            return self.result("aborted", "No changes made: the machine stopped during the install and the servicing stack update isn't installed. Plan it again.")
        try:
            new = sorted(set(self.rollups()) - set(s["baseline"]))
        except StepFailed:  # servicing still busy: look again at the next poll, never guess
            return {"outcome": "pending_reboot", "steps": s["steps"], "error": None, "versions": None}
        s["steps"].append({"step": "stopped during the install, checked what it left", "ok": True, "output": ", ".join(new) or "nothing new"})
        if new:
            s["phase"], s["new_packages"] = "verify", new
            return self._verify()
        return self.result("aborted", "No changes made: the machine stopped during the install and nothing new is installed. Plan the fix again.")

    def _start(self):
        s = self.s
        if s.get("installing"):
            return self._interrupted()
        ok = self.valid()
        self.step("job validated", ok, "" if ok else "invalid KB, product, version or service name")
        s["steps"] = s["steps"][-1:]  # a resume after a power cut starts its checks again
        self.save()  # nothing has changed yet: a machine that stops here starts the job over at its next run
        cur = self.build()
        self.step("installed build matches plan", cur == s["from"], f"installed {cur}, planned {s['from']}")
        rc, out = ps(self.run, PS_REBOOT_PENDING)
        self.step("no reboot already pending", rc == 0 and out.strip().lower() == "false", out)
        self.health("before change")
        rc, out = ps(self.run, PS_ON_BATTERY)
        self.step("on mains power or battery above half", rc == 0 and not out.strip(), out.strip() or "ok")
        rc, out = ps(self.run, PS_FREE_GB)
        self.step(f"at least {WIN_MIN_FREE_GB} GB free on the system drive", rc == 0 and out.strip().isdigit()
                  and int(out) >= WIN_MIN_FREE_GB, f"{out.strip()} GB free")
        kbs = [(s["kb"], s["to"]), *([(s["alt"]["kb"], s["alt"]["to"])] if s.get("alt") else [])]  # valid(): digits only
        rc, out = ps(self.run, wu(PS_FIND).replace("%KBS%", ",".join(f"'{kb}'" for kb, _ in kbs)))
        first, _, others = out.strip().replace("\r", "").partition("\n")
        try:
            hits = json.loads(first) if rc == 0 else None
        except ValueError:
            hits = None
        hits = hits if isinstance(hits, dict) else {}
        found = {kb: (to, len(hits[kb]) if isinstance(hits.get(kb), list) else 0,  # KB -> (target, how many offered, evidence)
                      json.dumps(hits.get(kb, [])) if rc == 0 else f"Windows Update search failed: {clause_tail(out, 200)}")
                 for kb, to in kbs}
        offered = [kb for kb, (_, n, _) in found.items() if n == 1]
        if not offered:  # say why, from this machine's own update settings (plan T14)
            rc, why = ps(self.run, PS_WHY_NOT_OFFERED.replace("%KB%", s["kb"]))
            if esu_active(s.get("product"), self.run) is False:
                why = "; ".join(x for x in (why.strip(), "no Extended Security Updates licence is active") if x)
            self.offered = offered_instead(others)
            if str(s.get("product")).startswith(".NET Framework"):  # only its own kind: a server's combined .NET cumulative (DECISIONS 118)
                self.offered = [x for x in self.offered or [] if ".NET Framework" in x["title"]] or None
            why = (why.strip() or "Windows Update didn't offer it (not needed, superseded, or not released for this build)") + (
                "; it offers instead: " + ", ".join(f"KB{x['kb']} ({x['title']})" for x in self.offered) if self.offered else "")
            for kb in found:
                found[kb] = (found[kb][0], found[kb][1], (found[kb][2].strip() + "; " if found[kb][2].strip() else "") + why)
        if len(found) == 1:
            self.step(f"Windows Update offers exactly KB{s['kb']}", offered, found[s["kb"]][2])
        else:  # cumulative or hotpatch: whichever this host is offered, never both
            self.step(f"Windows Update offers exactly one of KB{' / KB'.join(found)}", len(offered) == 1,
                      "; ".join(f"KB{kb}: {n} offered" for kb, (_, n, _) in found.items()) + ("" if offered else f"; {found[s['kb']][2]}"))
            s["named_kb"], s["kb"], s["to"] = s["kb"], offered[0], found[offered[0]][0]
        s["baseline"] = self.rollups()
        self.step("rollback baseline recorded", any(v.strip() == "Installed" for v in s["baseline"].values()),
                  "installed cumulative packages: " + ", ".join(k for k, v in s["baseline"].items() if v.strip() == "Installed"))
        rc, out = ps(self.run, wu(PS_DOWNLOAD).replace("%KB%", s["kb"]))
        self.step(f"KB{s['kb']} downloaded", rc == 0 and out.strip().splitlines()[-1:] in (["2"], ["3"]), out)
        if self.ssu():  # the one update that can't be rolled back: installed only as what its own manifest says it is
            rc, out = ps(self.run, PS_SERVICING.replace("%KB%", s["kb"]))
            name = out.strip().splitlines()[-1] if rc == 0 and out.strip() else out
            self.step("update is a servicing stack update (its own manifest)", rc == 0 and name == f"KB{s['kb']}|selfUpdate=true|permanent", name)
        else:
            rc, out = ps(self.run, PS_PERMANENCE.replace("%KB%", s["kb"]))
            if rc != 0 and str(s.get("product")).startswith(".NET Framework") and s.get("named_kb", s["kb"]) != s["kb"]:
                # .NET's combined cumulative downloads as the per-version package the job names (KB5128923 arrives as
                # Windows10.0-KB5127666-x64.cab, real Server 2019, DECISIONS 118): judge that package's own manifest
                rc, out = ps(self.run, PS_PERMANENCE.replace("%KB%", s["named_kb"]))
            # permanent sub-packages (Features on Demand) stay behind on removal; rollback is judged by the build returning
            ok, detail = removable(json.loads(out)) if rc == 0 and out.strip().startswith("[") else (False, out)
            self.step("update is removable (manifest checked before install)", ok, detail)
        rc, node = ps(self.run, PS_CLUSTER_NODE)
        if rc == 0 and node.strip():  # a failover cluster node: move its roles off first; a failed drain changes nothing
            rc, out = ps(self.run, PS_CLUSTER_DRAIN)
            s["cluster"] = True
            if rc != 0 or out.strip().splitlines()[-1:] != ["Paused"]:
                self._resume_cluster()
            self.step("cluster node drained", rc == 0 and out.strip().splitlines()[-1:] == ["Paused"], out)
        s["changed_at"] = int(time.time())  # health checks look for crashes after this
        s["installing"] = True
        self.save()  # a power cut from here on must leave something to resume from
        s["phase"], s["installing"] = "verify", False  # from here on, failures roll back
        # seen for real (Windows 11, user signed in): a reinstall of the cumulative update ran past 30 minutes
        rc, out = ps(self.run, wu(PS_INSTALL).replace("%KB%", s["kb"]), timeout=INSTALL_TIMEOUT)
        try:
            res = last_json(out) if rc == 0 else {}  # an error line can follow it
        except ValueError:
            res = {}
        self.step(f"KB{s['kb']} downloaded and installed", res.get("install") in (2, 3), out)
        if not self.ssu():
            new = sorted(set(self.rollups()) - set(s["baseline"]))
            s["new_packages"] = new
            self.step("new cumulative package identified", len(new) >= 1, ", ".join(new) or "none")
        if res.get("reboot"):
            self.s["steps"].append({"step": "reboot required to finish", "ok": True, "output": ""})
            return self.pending()
        return self._verify()

    def ssu(self):
        """Return whether servicing is truthy and current KB equals the alt KB.

        This is state classification only. Manifest/hotfix checks occur elsewhere."""
        s = self.s
        return bool(s.get("servicing") and s.get("alt") and s["kb"] == s["alt"].get("kb"))

    def _verify(self):
        s = self.s
        cur = self.build()
        if self.ssu():  # the build doesn't move; the KB is what must now be there
            rc, out = ps(self.run, PS_HOTFIX.replace("%KB%", s["kb"]))
            self.step(f"KB{s['kb']} installed", rc == 0 and out.strip().splitlines()[-1:] == ["True"], out.strip() or "not listed")
        else:
            reached = (windows_version_key(cur) >= windows_version_key(s["to"])) if s.get("to") else cur != s["from"]
            self.step("build updated", reached, f"now {cur}, target {s.get('to')}")
        if s["units"] and s["settle"]:
            time.sleep(s["settle"])
        self.health("after change")
        if s.get("inject"):
            self.step("injected failure (sandbox test)", False, "--fail-after-apply")
        s["phase"] = "verified"
        return self.result("applied", build=cur)

    def _rollback(self, err):
        s = self.s
        s["error"] = err
        try:
            if not s.get("new_packages") and "baseline" in s:  # the install step failed before it listed them
                s["new_packages"] = sorted(set(self.rollups()) - set(s["baseline"]))
            for pkg in s.get("new_packages", []):
                # Right after the reboot Windows is still finalising the update and DISM fails with transient
                # errors (seen for real: 0x80010108 at +30 s, success 13 min later). Retry those; fail on anything else.
                for attempt in range(1, DISM_RETRIES + 1):
                    rc, out = self.run(["dism", "/online", "/remove-package", f"/packagename:{pkg}", "/quiet", "/norestart"])
                    if rc in (0, 3010) or not any(code in out for code in DISM_TRANSIENT) or attempt == DISM_RETRIES:
                        break
                    self.s["steps"].append({"step": f"servicing busy, retry {attempt} removing {pkg}", "ok": True, "output": out[-300:]})
                    time.sleep(self.retry_wait)
                self.step(f"remove {pkg}", rc in (0, 3010), out)  # 3010 = success, reboot required
            s["phase"] = "rolled_back_pending"
            self.s["steps"].append({"step": "reboot required to finish rollback", "ok": True, "output": ""})
            return self.pending()
        except Exception as e:
            return self.result("rollback_failed", f"ROLLBACK FAILED, host needs attention. Change error: {err}; rollback error: {e}")

    def _after_rollback(self):
        s = self.s
        cur = self.build()
        # Windows Update keeps installing after the agent stops waiting for it (seen for real: the install call timed
        # out, the update landed during the rollback restart); remove what arrived late, once
        late = sorted(set(self.rollups()) - set(s.get("baseline", {})) - set(s.get("new_packages", []))) if cur != s["from"] else []
        if late and not s.get("late_removal"):
            s["late_removal"], s["new_packages"] = True, late
            self.s["steps"].append({"step": "update finished installing after the agent stopped waiting", "ok": True, "output": ", ".join(late)})
            return self._rollback(s.get("error") or "")
        if cur != s["from"]:
            return self.result("rollback_failed", f"ROLLBACK FAILED: build is {cur}, expected {s['from']}. Change error: {s.get('error')}")
        self.s["steps"].append({"step": "original build restored", "ok": True, "output": cur})
        try:
            self.health("after rollback")
        except StepFailed as e:
            return self.result("rollback_failed", f"ROLLBACK FAILED: {e}")
        return self.result("rolled_back", f"Change failed and was rolled back: {s.get('error')}")


def restart_for_update(run=None, state_path=None, client=None, now=None):
    """Load validated pending Windows state and return (now|later,message).

    run defaults to sh and state_path to WIN_STATE. client overrides workstation
    detection. now supplies epoch seconds, with falsey values using current time.
    Explorer-process count approximates signed-in users. A client with such users
    waits until reboot_by, with at most hourly msg attempts. Notification status
    is ignored and the attempt time is saved.

    Otherwise request shutdown /r with 900 seconds when users are detected,
    60 seconds otherwise. Return now after command acceptance, not an actual boot.
    This helper does not check the maintenance window or phase eligibility beyond
    WinJob validation. Missing/deformed state, invalid calendar dates and runner
    errors can propagate. Failed shutdown status raises AgentError."""
    run, state_path = run or sh, state_path or WIN_STATE
    w = WinJob(run=run, state_path=state_path)
    if client is None:
        rc, it = ps(run, "(Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion').InstallationType")
        client = rc == 0 and it.strip() == "Client"
    rc, users = ps(run, PS_SIGNED_IN)
    signed_in = rc == 0 and users.strip().isdigit() and int(users.strip()) > 0
    t = now or time.time()
    import calendar
    deadline = calendar.timegm(time.strptime(w.s["reboot_by"], "%Y-%m-%dT%H:%M:%SZ")) if w.s.get("reboot_by") else t
    if client and signed_in and t < deadline:
        if t - w.s.get("notified_at", 0) >= 3600:
            run(["msg", "*", "/TIME:3600", "A security update needs a restart. Please restart when convenient; it will restart "
                 f"automatically after {time.strftime('%Y-%m-%d %H:%M', time.localtime(deadline))}. Windows may restart it sooner, outside active hours."])
            w.s["notified_at"] = t
            w.save()
        return "later", f"restart put off until {w.s['reboot_by']}: someone is signed in"
    warn = 900 if signed_in else 60
    rc, out = run(["shutdown", "/r", "/t", str(warn), "/c", "Nimstead: restarting to finish a security update"])
    if rc != 0:
        raise AgentError(f"could not schedule the restart the update needs: {out.strip()}")
    return "now", f"restarting in {warn} s to finish the update"


# Enabled computer objects in this machine's own domain, read with the machine's identity (plan T43): no credentials,
# no network probing, names and OS strings only.
PS_AD_COMPUTERS = r"""
$s = [adsisearcher]'(&(objectCategory=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))'
$s.PageSize = 1000; $s.SizeLimit = 20000
[void]$s.PropertiesToLoad.AddRange(@('name', 'operatingsystem', 'operatingsystemversion', 'lastlogontimestamp'))
ConvertTo-Json -Compress -InputObject ([ordered]@{ domain = "$((Get-CimInstance Win32_ComputerSystem).Domain)"; computers = @($s.FindAll() | ForEach-Object {
  $p = $_.Properties
  [ordered]@{ name = "$($p['name'])"; os = "$($p['operatingsystem'])"; os_version = "$($p['operatingsystemversion'])";
    last_logon = if ($p['lastlogontimestamp'].Count) { [DateTime]::FromFileTimeUtc([int64]"$($p['lastlogontimestamp'])").ToString('s') + 'Z' } else { $null } } }) })
"""


def ad_computers(run=None):
    """Return the PowerShell domain/computers object using run or sh.

    PS_AD_COMPUTERS queries enabled computer objects in the current domain, with
    page size 1000 and size limit 20000. These are directory records, not a live
    host scan. Parse the last stdout line. Require a truthy domain and computers
    list, without validating row shapes or proving the directory result complete.
    Failed command/outer shape raises AgentError. Runner errors can propagate."""
    rc, out = ps(run or sh, PS_AD_COMPUTERS)
    try:
        d = json.loads(out.strip().splitlines()[-1]) if rc == 0 else None
    except (ValueError, IndexError):
        d = None
    if not (isinstance(d, dict) and isinstance(d.get("computers"), list) and d.get("domain")):
        raise AgentError(f"Active Directory read failed: {out.strip()[-200:]}")
    return d


def windows_version_key(v):
    """Return tuple(int(component)) for every dotted component of str(v).

    Preserve tuple length for lexicographic comparison. No padding, nonnegative
    check or build grammar validation occurs. Malformed components raise ValueError."""
    return tuple(int(x) for x in str(v).split("."))


# ---- network ----------------------------------------------------------------

# --- Ed25519 verification (RFC 8032 5.1.7), stdlib only, for release signatures. Verify only: no signing code here.
_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _ed_add(a, b):  # extended homogeneous coordinates (RFC 8032 5.1.4)
    x1, y1, z1, t1 = a
    x2, y2, z2, t2 = b
    pa, pb = (y1 - x1) * (y2 - x2) % _P, (y1 + x1) * (y2 + x2) % _P
    pc, pd = 2 * t1 * t2 * _D % _P, 2 * z1 * z2 % _P
    e, f, g, h = pb - pa, pd - pc, pd + pc, pb + pa
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _ed_mul(s, pt):
    q = (0, 1, 1, 0)
    while s:
        if s & 1:
            q = _ed_add(q, pt)
        pt, s = _ed_add(pt, pt), s >> 1
    return q


def _ed_decode(b):
    """Point decompression (RFC 8032 5.1.3); None for anything that isn't a valid encoding."""
    if len(b) != 32:
        return None
    y = int.from_bytes(b, "little")
    sign, y = y >> 255, y & ((1 << 255) - 1)
    if y >= _P:
        return None
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    if x2 == 0:
        if sign:
            return None
        return (0, y, 1, 0)
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P:
        return None
    if x & 1 != sign:
        x = _P - x
    return (x, y, 1, x * y % _P)


_ED_BASE = _ed_decode((4 * pow(5, _P - 2, _P) % _P).to_bytes(32, "little"))


def ed25519_public_of(seed):
    """The Ed25519 public key a 32-byte private seed gives (RFC 8032 5.1.5): only to check that a key file's private half
    matches the public half it shows (security audit: a user could plant a file claiming someone else's public key). Never
    signs anything."""
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little") & ((1 << 254) - 8) | (1 << 254)
    x, y, z, _ = _ed_mul(a, _ED_BASE)
    zi = pow(z, _P - 2, _P)
    x, y = x * zi % _P, y * zi % _P
    return (y | (x & 1) << 255).to_bytes(32, "little")


def ed25519_verify(pub, msg, sig):
    """Return the Ed25519 verification equation result for pub, msg and sig.

    pub/sig must be bytes of length 32/64, otherwise return False. Reject invalid
    point encodings and scalar S >= L. msg must support byte concatenation and is
    not bounded here. Invalid message types can raise TypeError after key/signature
    shape checks. No low-order/subgroup rejection or public-key trust selection
    occurs. Release verification supplies pinned public keys separately.
    """
    if not (isinstance(pub, bytes) and isinstance(sig, bytes)) or len(pub) != 32 or len(sig) != 64:
        return False
    a, r = _ed_decode(pub), _ed_decode(sig[:32])
    s = int.from_bytes(sig[32:], "little")
    if a is None or r is None or s >= _L:  # s < L rules out malleable signatures
        return False
    h = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % _L
    x1, y1, z1, _ = _ed_mul(s, _ED_BASE)
    x2, y2, z2, _ = _ed_add(r, _ed_mul(h, a))
    return (x1 * z2 - x2 * z1) % _P == 0 and (y1 * z2 - y2 * z1) % _P == 0


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):  # never forward the agent key to another URL
        return None


TLS_LINK = {}  # the last HTTPS connection to the server: the key-exchange group it negotiated, or why that isn't known
SAFE_GROUP = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")


def link_group(sock, openssl=None):
    """Return {tls_group, tls_group_problem} for connected TLS socket sock.

    tls_group is the negotiated key-exchange group (X25519MLKEM768 is the hybrid, quantum-safe one), or "classical"
    when this machine's OpenSSL predates ML-KEM (3.5), so no other group was possible, or None when it can't be known:
    SSLSocket.group() is new in Python 3.15. openssl is a version tuple for tests (default ssl.OPENSSL_VERSION_INFO)."""
    if hasattr(sock, "group"):
        g = sock.group()
        if isinstance(g, str) and SAFE_GROUP.match(g):
            return {"tls_group": g, "tls_group_problem": None}
        return {"tls_group": None, "tls_group_problem": "TLS reported no group name"}
    if (ssl.OPENSSL_VERSION_INFO if openssl is None else openssl) < (3, 5):
        return {"tls_group": "classical", "tls_group_problem": f"this machine's {ssl.OPENSSL_VERSION} has no ML-KEM"[:200]}
    return {"tls_group": None, "tls_group_problem": f"Python {sys.version_info[0]}.{sys.version_info[1]} can't report it"}


class _GroupConnection(http.client.HTTPSConnection):
    def connect(self):
        super().connect()  # through a proxy: the TLS inside the CONNECT tunnel, so the group is the server's
        TLS_LINK.clear()
        TLS_LINK.update(link_group(self.sock))


class _GroupHTTPS(urllib.request.HTTPSHandler):
    """urllib's HTTPS handler, recording each connection's key-exchange group in TLS_LINK."""

    def https_open(self, req):
        return self.do_open(_GroupConnection, req, context=self._context)


def with_link(inv, server, insecure_http, send=None):
    """Return inv with the link's key-exchange group (tls_group, tls_group_problem): the last HTTPS connection's, or a
    health check's (through send, default post) when this run hasn't reached the server yet. Plain HTTP has none."""
    if not server.startswith("https://"):
        return {**inv, "tls_group": None, "tls_group_problem": "plain HTTP: no TLS"}
    if not TLS_LINK:
        try:
            (send or post)(server, "/api/health", None, insecure_http)
        except AgentError:
            pass  # the inventory post says what's wrong
    return {**inv, "tls_group": TLS_LINK.get("tls_group"), "tls_group_problem": TLS_LINK.get("tls_group_problem", "couldn't reach the server")}


_opener = urllib.request.build_opener(_NoRedirect, _GroupHTTPS())
_proxy = None
SAFE_PROXY = re.compile(r"^https?://[A-Za-z0-9.\-\[\]:]{1,255}\Z")


def winhttp_proxy(run=None):
    """Return the first usable machine WinHTTP proxy string, or None.

    run defaults to sh and accepts argv. Parse netsh's first label/value line only on status
    zero. For per-scheme text, choose an exact https= entry. Prefix bare targets with http://.
    This helper does not validate the returned URL or change the opener. Callback/type errors
    can propagate. The command reads local proxy configuration.
    """
    rc, out = (run or sh)(["netsh", "winhttp", "show", "proxy"])
    m = re.search(r"(?m)^[ \t]*[^:\r\n]+:[ \t]*(\S+)", out) if rc == 0 else None  # first "label: value" line: labels are localised
    if not m:
        return None
    v = m.group(1)
    if "=" in v:
        v = next((p.split("=", 1)[1] for p in v.split(";") if p.startswith("https=")), "")
    return f"http://{v}" if v and "://" not in v else v or None


def use_proxy(url, run=None):
    """Select proxy string url or machine WinHTTP fallback on Windows and return it or None.

    run is the optional WinHTTP command callback. A selected URL must match SAFE_PROXY or
    AgentError is raised. Selection replaces process-global _proxy and _opener, with redirects
    disabled. No selection returns None without resetting an earlier opener/proxy.
    Initial default openers can use environment proxy settings. No persistent settings are
    written. Callback/type/opener-construction errors can propagate.
    """
    global _opener, _proxy
    url = url or (winhttp_proxy(run) if os.name == "nt" else None)
    if not url:
        return None
    if not SAFE_PROXY.match(url):
        raise AgentError(f"proxy must be http://host:port or https://host:port, not {url!r}")
    _proxy = url
    _opener = urllib.request.build_opener(_NoRedirect, _GroupHTTPS(), urllib.request.ProxyHandler({"https": url, "http": url}))
    return url


class run_lock:
    """Context manager for a nonblocking process run lock in a state directory.

    Optional class/instance dir selects a path. Otherwise use platform default state storage.
    Entering creates parents, opens/truncates agent.lock and tries the platform advisory lock.
    OSError becomes AgentError. Failed entry can retain an open handle until object cleanup.
    Successful exit closes the handle and does not suppress exceptions. The file remains.
    This only coordinates callers that acquire this same lock. It does not guard every command.
    """
    dir = None  # default: the agent's state folder

    def __enter__(self):
        d = self.dir or (os.path.dirname(WIN_STATE) if os.name == "nt" else "/var/lib/nimstead")
        try:
            os.makedirs(d, exist_ok=True)
            self.f = open(os.path.join(d, "agent.lock"), "w")
        except OSError as e:  # e.g. `report` run as a non-root user: callers decide whether that matters
            raise AgentError(f"cannot take the run lock in {d}: {e}") from None
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(self.f.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise AgentError("another nimstead-agent run is in progress") from None
        return self

    def __exit__(self, *exc):
        self.f.close()


def post(server, path, body, insecure_http, key=None, raw=False, limit=MAX_AGENT_BYTES):
    """Request server+path using the process opener and return parsed JSON or raw bytes.

    server is an HTTPS origin string, or HTTP when insecure_http is true. A selected _proxy
    still refuses HTTP. path is concatenated after trailing server slashes are removed.
    body=None uses GET, otherwise POST with JSON. Truthy key supplies Bearer authorization.
    raw returns bytes. limit defaults to 5MiB and should be a nonnegative integer. Read one
    extra byte to detect excess. Arguments and JSON responses receive no schema validation.
    Pass timeout=60 to the opener. Default redirects are disabled. Empty JSON bodies become {}.
    HTTP/URL/OSError, garbled replies and response decode/value errors become AgentError. Request preparation
    and serialization errors can propagate separately. No retry or request-body cap exists.
    """
    if not server.startswith("https://") and not (insecure_http and server.startswith("http://")):
        raise AgentError(f"refusing non-HTTPS server {server!r} (use --insecure-http for local dev)")
    if _proxy and not server.startswith("https://"):
        raise AgentError("refusing to send the agent key to a plain-http server through a proxy")
    headers = {"Content-Type": "application/json"}
    if key:
        headers["Authorization"] = "Bearer " + key
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(server.rstrip("/") + path, data, headers, method="GET" if body is None else "POST")
    try:
        try:
            with _opener.open(req, timeout=60) as r:
                data = r.read(limit + 1)  # JSON too: a server can't exhaust a root process's memory
                if len(data) > limit:
                    raise AgentError(f"response from {path} is larger than {limit} bytes")
                return data if raw else json.loads(data or b"{}")
        except urllib.error.HTTPError as e:  # inside the other: reading its body can fail too
            raise AgentError("server returned {}: {}".format(e.code, e.read(300).decode(errors="replace")))
    except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException, RecursionError) as e:  # RecursionError: JSON nested without end
        raise AgentError(f"request to {server} failed: {e}")


def version_tuple(v):
    """Return three integer components for an exact major.minor.patch string.

    Other values return None. Leading zeros and Unicode decimal digits are
    accepted by the regex/int conversion. No SemVer suffixes or numeric bounds
    are enforced. Extremely long integer text can raise ValueError.
    """
    m = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", v) if isinstance(v, str) else None
    return tuple(int(x) for x in m.groups()) if m else None


RUNTIME_ARCH = {"AMD64": "amd64", "ARM64": "arm64", "X86": "win32"}  # platform.machine() -> the release's runtime name
MAC_RUNTIME_ARCH = ("arm64", "x86_64")  # platform.machine() on a Mac, as the signed mac_runtimes names them


# --- slh-dsa verify (copied from api/src/nimstead/slhdsa.py: change it there, a test keeps the copies identical) ---
SLH_N, SLH_H, SLH_D, SLH_HP, SLH_A, SLH_K, SLH_W, SLH_M = 24, 63, 7, 9, 14, 17, 16, 39  # FIPS 205 Table 2, SHA2-192s
SLH_LEN1, SLH_LEN2, SLH_LEN = 48, 3, 51  # WOTS+ chains: 8n/lg_w message digits and 3 checksum digits
SLH_PK_BYTES = 2 * SLH_N
SLH_SIG_BYTES = (1 + SLH_K * (1 + SLH_A) + SLH_H + SLH_D * SLH_LEN) * SLH_N  # 16,224


class _SlhHash:
    """F, H, T_l and PRF of FIPS 205 section 11.2.2 (security categories 3 and 5), keyed by PK.seed.

    The padded PK.seed is exactly one SHA-256 or SHA-512 block, so its state is computed once and copied."""

    def __init__(self, pk_seed):
        self.s256 = hashlib.sha256(pk_seed + bytes(64 - SLH_N))
        self.s512 = hashlib.sha512(pk_seed + bytes(128 - SLH_N))

    def f(self, adrs, m):
        """F, and PRF when m is SK.seed: SHA-256."""
        h = self.s256.copy()
        h.update(adrs + m)
        return h.digest()[:SLH_N]

    def h(self, adrs, m):
        """H and T_l: SHA-512."""
        h = self.s512.copy()
        h.update(adrs + m)
        return h.digest()[:SLH_N]


def _slh_adrs(layer, tree, typ, kp=0, c=0, i=0):
    """Compressed address ADRSc: layer, tree, type, key pair, chain or tree height, hash or tree index."""
    return (bytes((layer,)) + tree.to_bytes(8, "big") + bytes((typ,))
            + kp.to_bytes(4, "big") + c.to_bytes(4, "big") + i.to_bytes(4, "big"))


def _slh_base_2b(x, b, out_len):
    """Algorithm 4 (base_2b): the first out_len b-bit digits of x, most significant first."""
    out, i, bits, total = [], 0, 0, 0
    for _ in range(out_len):
        while bits < b:
            total, i, bits = (total << 8) | x[i], i + 1, bits + 8
        bits -= b
        out.append((total >> bits) & ((1 << b) - 1))
    return out


def _slh_wots_digits(m):
    """Algorithm 7 lines 1-9: the message digits followed by the checksum digits."""
    msg = _slh_base_2b(m, 4, SLH_LEN1)
    csum = sum(SLH_W - 1 - v for v in msg) << 4  # (8 - (len2 * lg_w) % 8) % 8 = 4
    return msg + _slh_base_2b(csum.to_bytes(2, "big"), 4, SLH_LEN2)


def _slh_chain(hs, x, start, steps, layer, tree, kp, c):
    """Algorithm 5 (chain)."""
    for j in range(start, start + steps):
        x = hs.f(_slh_adrs(layer, tree, 0, kp, c, j), x)
    return x


def _slh_wots_pk_from_sig(hs, sig, m, layer, tree, kp):
    """Algorithm 8 (wots_pkFromSig)."""
    d = _slh_wots_digits(m)
    tmp = b"".join(_slh_chain(hs, sig[i * SLH_N:(i + 1) * SLH_N], d[i], SLH_W - 1 - d[i], layer, tree, kp, i)
                   for i in range(SLH_LEN))
    return hs.h(_slh_adrs(layer, tree, 1, kp), tmp)


def _slh_xmss_pk_from_sig(hs, idx, sig, m, layer, tree):
    """Algorithm 11 (xmss_pkFromSig)."""
    node = _slh_wots_pk_from_sig(hs, sig[:SLH_LEN * SLH_N], m, layer, tree, idx)
    auth = sig[SLH_LEN * SLH_N:]
    for k in range(SLH_HP):
        a = auth[k * SLH_N:(k + 1) * SLH_N]
        node = hs.h(_slh_adrs(layer, tree, 2, 0, k + 1, idx >> (k + 1)), node + a if (idx >> k) & 1 == 0 else a + node)
    return node


def _slh_ht_verify(hs, m, sig, idx_tree, idx_leaf, pk_root):
    """Algorithm 13 (ht_verify)."""
    xl = (SLH_LEN + SLH_HP) * SLH_N
    node = _slh_xmss_pk_from_sig(hs, idx_leaf, sig[:xl], m, 0, idx_tree)
    for j in range(1, SLH_D):
        idx_leaf, idx_tree = idx_tree & ((1 << SLH_HP) - 1), idx_tree >> SLH_HP
        node = _slh_xmss_pk_from_sig(hs, idx_leaf, sig[j * xl:(j + 1) * xl], node, j, idx_tree)
    return node == pk_root


def _slh_fors_pk_from_sig(hs, sig, md, tree, kp):
    """Algorithm 17 (fors_pkFromSig)."""
    idx, roots, part = _slh_base_2b(md, SLH_A, SLH_K), [], (SLH_A + 1) * SLH_N
    for i in range(SLH_K):
        s = sig[i * part:(i + 1) * part]
        t = (i << SLH_A) + idx[i]
        node = hs.f(_slh_adrs(0, tree, 3, kp, 0, t), s[:SLH_N])
        for j in range(SLH_A):
            a = s[(j + 1) * SLH_N:(j + 2) * SLH_N]
            node = hs.h(_slh_adrs(0, tree, 3, kp, j + 1, t >> 1), node + a if t & 1 == 0 else a + node)
            t >>= 1
        roots.append(node)
    return hs.h(_slh_adrs(0, tree, 4, kp), b"".join(roots))


def _slh_digest(r, pk_seed, pk_root, m):
    """H_msg (section 11.2.2, MGF1-SHA-512) split as Algorithm 19 lines 7-12: (md, idx_tree, idx_leaf)."""
    seed = r + pk_seed + hashlib.sha512(r + pk_seed + pk_root + m).digest()
    d = hashlib.sha512(seed + bytes(4)).digest()[:SLH_M]  # one MGF1 block covers m = 39 bytes
    md_len, tree_len = (SLH_K * SLH_A + 7) // 8, (SLH_H - SLH_HP + 7) // 8
    idx_tree = int.from_bytes(d[md_len:md_len + tree_len], "big") & ((1 << (SLH_H - SLH_HP)) - 1)
    idx_leaf = int.from_bytes(d[md_len + tree_len:], "big") & ((1 << SLH_HP) - 1)
    return d[:md_len], idx_tree, idx_leaf


def slh_verify_internal(pk, m, sig):
    """Algorithm 20 (slh_verify_internal); False on any malformed input."""
    if not (isinstance(pk, bytes) and isinstance(m, bytes) and isinstance(sig, bytes)
            and len(pk) == SLH_PK_BYTES and len(sig) == SLH_SIG_BYTES):
        return False
    pk_seed, pk_root = pk[:SLH_N], pk[SLH_N:]
    hs, fl = _SlhHash(pk_seed), SLH_K * (SLH_A + 1) * SLH_N
    md, idx_tree, idx_leaf = _slh_digest(sig[:SLH_N], pk_seed, pk_root, m)
    pk_fors = _slh_fors_pk_from_sig(hs, sig[SLH_N:SLH_N + fl], md, idx_tree, idx_leaf)
    return _slh_ht_verify(hs, pk_fors, sig[SLH_N + fl:], idx_tree, idx_leaf, pk_root)


def slh_verify(pk, msg, sig, ctx=b""):
    """Algorithm 24 (slh_verify, pure); False on any malformed input, a context over 255 bytes included."""
    if not (isinstance(msg, bytes) and isinstance(ctx, bytes) and len(ctx) <= 255):
        return False
    return slh_verify_internal(pk, bytes((0, len(ctx))) + ctx + msg, sig)


# SubjectPublicKeyInfo for id-slh-dsa-sha2-192s (2.16.840.1.101.3.4.3.22, no parameters), so `openssl` reads the key
_SPKI_PREFIX = bytes.fromhex("3040300b0609608648016503040316033100")


def public_from_pem(pem):
    """The 48-byte key inside an SLH-DSA-SHA2-192s PEM SubjectPublicKeyInfo; ValueError for anything else."""
    import base64
    body = b"".join(ln.strip() for ln in pem.strip().splitlines()[1:-1])
    der = base64.b64decode(body, validate=True)
    if len(der) != len(_SPKI_PREFIX) + SLH_PK_BYTES or not der.startswith(_SPKI_PREFIX):
        raise ValueError("not an SLH-DSA-SHA2-192s public key")
    return der[len(_SPKI_PREFIX):]


# --- end slh-dsa verify ---


def _hex(v, n):
    """Whether v is a string of exactly n lowercase hex digits (a JSON number of digits is not)."""
    return isinstance(v, str) and re.fullmatch(f"[0-9a-f]{{{n}}}", v) is not None


def verify_release(manifest, sig_b64, keys=None, slh_sig_b64=None, slh_keys=None):
    """Return validated manifest fields after exact-byte Ed25519 and, once an SLH-DSA key is pinned, SLH-DSA verification.

    manifest is bytes and sig_b64 is strict base64 text/bytes. keys optionally
    supplies public-key hex strings, otherwise RELEASE_KEYS applies; slh_keys likewise
    for RELEASE_KEYS_SLH, and slh_sig_b64 is the release.json.slh-dsa.sig text. With
    any SLH-DSA key pinned, both signatures must verify (DECISIONS 174). Require version,
    agent_version, agent_sha256 and commit. Optional runtimes must be a nonempty
    subset of supported architectures with version/hash fields. Channel is not
    validated here. Unknown fields remain. Does not read files or fetch updates.
    Refused signatures/field shapes raise AgentError. Invalid key hex, signed bad
    JSON and incompatible argument types can propagate ValueError or TypeError."""
    keys = RELEASE_KEYS if keys is None else keys
    if not keys:
        raise AgentError("no release keys are pinned in this agent")
    try:
        sig = base64.b64decode(sig_b64, validate=True)
    except (ValueError, TypeError):
        raise AgentError("release signature is not base64") from None
    if not any(ed25519_verify(bytes.fromhex(k), manifest, sig) for k in keys):
        raise AgentError("release signature doesn't match any pinned release key")
    slh_keys = RELEASE_KEYS_SLH if slh_keys is None else slh_keys
    if slh_keys:
        if not slh_sig_b64:
            raise AgentError("release isn't signed with the pinned quantum-safe (SLH-DSA) key")
        try:
            slh_sig = base64.b64decode(slh_sig_b64, validate=True)
        except (ValueError, TypeError):
            raise AgentError("release's quantum-safe signature is not base64") from None
        if not any(slh_verify(bytes.fromhex(k), manifest, slh_sig) for k in slh_keys):
            raise AgentError("release's quantum-safe (SLH-DSA) signature doesn't match any pinned quantum-safe key")
    rel = json.loads(manifest)
    if not (isinstance(rel, dict) and version_tuple(rel.get("version")) and version_tuple(rel.get("agent_version"))
            and _hex(rel.get("agent_sha256"), 64) and _hex(rel.get("commit"), 40)):
        raise AgentError("signed release manifest is malformed")
    rt = rel.get("runtimes")  # the Windows agent's bundled Python (absent before 0.6.0)
    if rt is not None and not (isinstance(rt, dict) and rt and all(
            a in RUNTIME_ARCH.values() and isinstance(r, dict) and version_tuple(r.get("version"))
            and _hex(r.get("sha256"), 64) for a, r in rt.items())):
        raise AgentError("signed release manifest has a malformed runtimes entry")
    mrt = rel.get("mac_runtimes")  # the Mac agent's Python: its own key, which agents before 0.14.0 never look at
    if mrt is not None and not (isinstance(mrt, dict) and mrt and all(
            a in MAC_RUNTIME_ARCH and isinstance(r, dict) and version_tuple(r.get("version"))
            and _hex(r.get("sha256"), 64) for a, r in mrt.items())):
        raise AgentError("signed release manifest has a malformed mac_runtimes entry")
    return rel


FAILED_RETRY_SECONDS = 24 * 3600
CHANNELS = ("preview", "beta", "stable")  # least to most proven, as the server's updates.CHANNELS


def release_channel(rel):
    """Return a recognised channel from manifest dictionary rel, defaulting to preview for older manifests."""
    return rel.get("channel") if rel.get("channel") in CHANNELS else "preview"  # manifests from before channels (0.3.0)


def channel_ok(rel, cfg):
    """Return whether manifest dictionary rel is eligible for configuration dictionary cfg.

    Missing/unknown channels default to preview for both dictionaries. A host accepts
    its channel and more stable channels. Does not verify signatures or mutate inputs.
    Incompatible mappings can raise AttributeError."""
    mine = cfg.get("channel") if cfg.get("channel") in CHANNELS else "preview"
    return CHANNELS.index(release_channel(rel)) >= CHANNELS.index(mine)


def _failed_releases(memo):
    try:
        with open(memo) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _remember_failed(memo, sha):
    try:
        write_json(memo, {**_failed_releases(memo), sha: time.time()})
    except OSError:
        pass


def self_update(cfg, insecure_http, path=None, keys=None, smoke=None, memo=None, slh_keys=None):
    """Replace this agent file with a newer signed release relayed by the server.

    cfg supplies server, agent_key and local update/channel choices. insecure_http
    permits the client's development HTTP mode. path optionally names the agent file,
    keys overrides public hex keys, smoke(path) returns a problem or None, and memo
    optionally names the failed-hash cache file. Defaults use this file, pinned keys,
    a collect subprocess, and failed-updates.json beside configuration.

    Return (new_version, None) on agent replacement, (None, None) for no agent change,
    or (None, reason) for a handled refusal/failure. Runtime update can precede the
    agent decision and can change runtime/tasks even without an agent replacement.
    Verify channel, newer agent version, signature/hash and self-test before replacing
    the agent. Keep path.prev. A failed self-test delays that hash for 24 hours.
    Errors within the update attempt become a reason of at most 500 characters.
    Invalid cfg/path inputs before that protected attempt can still raise errors."""
    if not cfg.get("auto_update", True):
        return None, None
    if os.name == "nt" and os.path.exists(WIN_STATE):  # never swap the agent while a Windows job waits for its reboot
        return None, None
    path = path or os.path.abspath(__file__)
    tmp = path + ".new"
    memo = memo or os.path.join(os.path.dirname(config_path()), "failed-updates.json")
    try:
        m = post(cfg["server"], "/api/agent/manifest", None, insecure_http, cfg["agent_key"])
        if not isinstance(m, dict):
            raise AgentError("manifest response is not a JSON object")
        if m.get("paused") or not m.get("release") or not m.get("sig"):
            return None, None
        rel = verify_release(str(m["release"]).encode(), m["sig"], keys, m.get("slh_sig"), slh_keys)
        # never from a release older than this agent: a replayed old manifest can't move a host to an older runtime
        runtime_problem = (runtime_update_mac if MACOS else runtime_update)(cfg, rel, insecure_http, memo) \
            if channel_ok(rel, cfg) and version_tuple(rel["agent_version"]) >= version_tuple(AGENT_VERSION) else None
        if version_tuple(rel["agent_version"]) <= version_tuple(AGENT_VERSION):  # anti-rollback: only strictly newer
            return None, runtime_problem
        if not channel_ok(rel, cfg):  # the channel is signed: a server can't hand a stable host a preview build
            return None, f"skipping agent {rel['agent_version']}: signed for {release_channel(rel)}, this host takes {cfg.get('channel', 'preview')}"
        failed = _failed_releases(memo)
        if 0 <= time.time() - failed.get(rel["agent_sha256"], 0) < FAILED_RETRY_SECONDS:  # don't redo a failing self-test every poll
            return None, f"skipping agent {rel['agent_version']}: it failed its self-test on this host in the last 24 hours"
        body = post(cfg["server"], "/agent/nimstead_agent.py", None, insecure_http, raw=True)
        if hashlib.sha256(body).hexdigest() != rel["agent_sha256"]:
            raise AgentError("downloaded agent doesn't match the signed release")
        with open(tmp, "wb") as f:
            f.write(body)
            f.flush()
            os.fsync(f.fileno())  # as write_json: a power cut never leaves an empty agent
        os.chmod(tmp, stat.S_IMODE(os.stat(path).st_mode))  # same mode as the agent it replaces
        smoke = smoke or _smoke_test
        problem = smoke(tmp)
        if problem:
            _remember_failed(memo, rel["agent_sha256"])
            raise AgentError(f"new agent {rel['agent_version']} failed its self-test, kept {AGENT_VERSION}: {problem}")
        shutil.copy2(path, path + ".prev")  # kept for manual recovery
        os.replace(tmp, path)
        return rel["agent_version"], None
    except Exception as e:  # nothing about an update may stop the run that follows it
        try:
            os.remove(tmp)
        except OSError:
            pass
        return None, f"self-update failed: {e}"[:500]


# ---- the Windows agent's bundled Python (plan decision 9) ---------------------------------------------------------
RUNTIME_ROOT = os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Nimstead", "runtime")
MAX_RUNTIME_BYTES = 40 * 1024 * 1024
PS_PSF_SIGNED = ("@(Get-ChildItem -LiteralPath %DIR% -Recurse -File | Where-Object { @('.exe', '.dll', '.pyd') -contains "
                 "$_.Extension.ToLower() } | Where-Object { "
                 "$s = Get-AuthenticodeSignature -LiteralPath $_.FullName; $s.Status -ne 'Valid' -or -not "
                 "($s.SignerCertificate.Subject -match '^CN=Python Software Foundation,' -or ($_.Name -match "
                 "'^vcruntime140(_1)?\\.dll$' -and $s.SignerCertificate.Subject -match ', O=Microsoft Corporation,')) }).Count")


def _runtime_dirs(root):
    try:
        return [os.path.join(root, n) for n in os.listdir(root) if re.fullmatch(r"[0-9a-f]{12}", n)]
    except OSError:
        return []


def runtime_update(cfg, rel, insecure_http, memo, run=None, root=None, executable=None, smoke=None, machine=None):
    """Select/install a Windows runtime from previously verified manifest dictionary rel.

    cfg supplies server and scheduling choices. insecure_http controls development
    transport. memo names the failed-hash cache file: a bundle that failed its self-test waits 24 hours.
    Optional run executes shell commands, root names runtime storage,
    executable identifies current Python, smoke(agent_path, python_path) tests it,
    and machine overrides the architecture string (also permits non-Windows tests).
    Defaults use sh, RUNTIME_ROOT, sys.executable, collect, and platform.machine().
    Skip missing architectures and pending Windows jobs. Block older Python only
    when the current executable is already bundled under root. Remove unused old
    runtime directories, verify bytes/program signatures, self-test and reschedule.
    Mutate cfg.python once the new runtime passed its self-test, before rescheduling, so a failed
    reschedule never deletes the runtime the tasks may already start. Scheduling can persist configuration and task changes.
    Return None on success/no-op or a problem string on handled failure. Cleanup is
    not a transaction over task/config changes. Malformed inputs before the protected
    download/install attempt can raise attribute, type, path or conversion errors."""
    arch = RUNTIME_ARCH.get((machine or platform.machine()).upper())
    want = (rel.get("runtimes") or {}).get(arch)
    if (os.name != "nt" and machine is None) or not want or os.path.exists(WIN_STATE):
        return None
    run, root, exe = run or sh, root or RUNTIME_ROOT, executable or sys.executable
    target = os.path.join(root, want["sha256"][:12])
    keep = {os.path.normcase(os.path.dirname(exe)), os.path.normcase(target)}
    for d in _runtime_dirs(root):  # what an earlier switch left behind; never the one running
        if os.path.normcase(d) not in keep:
            shutil.rmtree(d, ignore_errors=True)
    if os.path.normcase(os.path.dirname(exe)) == os.path.normcase(target):
        return None
    bundled = os.path.normcase(os.path.dirname(os.path.dirname(exe))) == os.path.normcase(root)
    if bundled and version_tuple(want["version"]) < version_tuple(platform.python_version()):
        return f"skipping runtime {want['version']}: older than the Python {platform.python_version()} this agent runs on"
    if 0 <= time.time() - _failed_releases(memo).get(want["sha256"], 0) < FAILED_RETRY_SECONDS:  # don't download it again every poll
        return f"skipping runtime {want['version']}: it failed its self-test on this host in the last 24 hours"
    tmp = target + ".new"
    try:
        body = post(cfg["server"], f"/agent/runtime/{arch}.zip", None, insecure_http, raw=True, limit=MAX_RUNTIME_BYTES)
        if hashlib.sha256(body).hexdigest() != want["sha256"]:
            raise AgentError("downloaded runtime doesn't match the signed release")
        shutil.rmtree(tmp, ignore_errors=True)
        with zipfile.ZipFile(io.BytesIO(body)) as z:
            if any(n.startswith(("/", "\\")) or ":" in n or ".." in n.replace("\\", "/").split("/") for n in z.namelist()):
                raise AgentError("runtime archive has unsafe paths")
            z.extractall(tmp)  # noqa: S202 - every member name checked just above, and the bytes match the signed hash
        rc, out = ps(run, PS_PSF_SIGNED.replace("%DIR%", _ps_quote(tmp)))
        if rc != 0 or out.strip() != "0" or not os.path.exists(os.path.join(tmp, "python.exe")):
            raise AgentError(f"runtime isn't signed by the Python Software Foundation: {out.strip()[-200:]}")
        shutil.rmtree(target, ignore_errors=True)
        os.replace(tmp, target)
        new_exe = os.path.join(target, "python.exe")
        problem = (smoke or _smoke_test)(os.path.abspath(__file__), new_exe)
        if problem:
            _remember_failed(memo, want["sha256"])
            raise AgentError(f"agent failed on runtime {want['version']}: {problem}")
        cfg.update(python=new_exe)  # first: a schedule() that fails after moving the tasks must not have this folder deleted
        schedule(cfg, run=run)  # the tasks now start the new runtime; the old folder goes on the next run
        return None
    except Exception as e:  # the host keeps its runtime and tasks exactly as they were
        shutil.rmtree(tmp, ignore_errors=True)
        if cfg.get("python") != os.path.join(target, "python.exe"):
            shutil.rmtree(target, ignore_errors=True)
        return f"runtime update failed: {e}"[:500]


MAC_APP_SUPPORT = "/Library/Application Support/Nimstead"  # the bundled runtime lives in runtime/ below it
MAC_RUNTIME_ROOT = MAC_APP_SUPPORT + "/runtime"


def _unsafe_tar(t):
    """Why tar archive t isn't safe to extract, or None: every member must stay inside the folder (no absolute path, no
    .., no link pointing out of it, nothing below a link, no link whose target passes through a link, no name used twice
    but a folder's) and be a file, a folder or a link. A hard link, device or FIFO is refused outright. Links each staying
    inside can still place a file above the folder when chained (a -> ., a/b -> .., or z -> d/L/../.. with d/L -> .), and
    a file named as a link is written through it: hence the last rules, with every link known before any member is judged."""
    def fold(name):  # a Mac's disk ignores case and Unicode normalisation: A is a, and é is e + accent, there
        return unicodedata.normalize("NFD", "/".join(p for p in name.replace("\\", "/").split("/") if p not in ("", "."))).casefold()
    named = [(m, fold(m.name)) for m in t.getmembers()]
    links = {c for m, c in named if m.issym()}
    seen = {}
    for m, c in named:
        parts = m.name.replace("\\", "/").split("/")
        if m.name.startswith(("/", "\\")) or ".." in parts:
            return f"unsafe member {m.name!r}"
        if c in seen and not (m.isdir() and seen[c]):
            return f"unsafe member {m.name!r}: named twice"
        seen[c] = m.isdir()
        steps = c.split("/")
        if any("/".join(steps[:i]) in links for i in range(1, len(steps))):
            return f"unsafe member {m.name!r}: extracted through a link"
        if not (m.isfile() or m.isdir() or m.issym()):
            return f"unsafe member {m.name!r}: not a file, folder or link"
        if m.issym():
            to = posixpath.normpath(posixpath.join(posixpath.dirname(m.name), m.linkname))
            if m.linkname.startswith("/") or to == ".." or to.startswith("../"):
                return f"unsafe member {m.name!r}: links out to {m.linkname!r}"
            hops = [p for p in posixpath.join(posixpath.dirname(c), fold(m.linkname)).split("/") if p not in ("", ".")]
            walk = []
            for i, hop in enumerate(hops):  # .. after a link goes up from where the link points, not from its name
                if hop == "..":
                    walk = walk[:-1]
                else:
                    walk.append(hop)
                if i < len(hops) - 1 and "/".join(walk) in links:
                    return f"unsafe member {m.name!r}: links through a link"
    return None


def runtime_update_mac(cfg, rel, insecure_http, memo, run=None, root=None, executable=None, smoke=None, machine=None):
    """The Mac agent's bundled Python, as runtime_update does it on Windows: the signed mac_runtimes entry for this Mac's
    architecture, downloaded from the server, its SHA-256 checked against the signed release, every archive member checked
    (_unsafe_tar), extracted root-owned and not writable by others, self-tested, then the LaunchDaemon re-pointed. There is
    no PSF signature to check on these builds: trust is the signed hash (DECISIONS, macOS phase). Returns None or a problem;
    any failure leaves the runtime and the daemon as they were."""
    arch = machine or platform.machine()
    want = (rel.get("mac_runtimes") or {}).get(arch)
    if not want:
        return None
    root, exe = root or MAC_RUNTIME_ROOT, executable or sys.executable
    target = os.path.join(root, want["sha256"][:12])
    rel_exe = os.path.relpath(exe, root)
    running = os.path.join(root, rel_exe.split(os.sep)[0]) if not rel_exe.startswith("..") else None  # <root>/<sha12>
    for d in _runtime_dirs(root):  # what an earlier switch left behind; never the one running
        if d not in (running, target):
            shutil.rmtree(d, ignore_errors=True)
    if running == target:
        return None
    if running and version_tuple(want["version"]) < version_tuple(platform.python_version()):
        return f"skipping runtime {want['version']}: older than the Python {platform.python_version()} this agent runs on"
    if 0 <= time.time() - _failed_releases(memo).get(want["sha256"], 0) < FAILED_RETRY_SECONDS:  # don't download it again every poll
        return f"skipping runtime {want['version']}: it failed its self-test on this host in the last 24 hours"
    tmp = target + ".new"
    new_exe = os.path.join(target, "python", "bin", "python3")
    try:
        body = post(cfg["server"], f"/agent/runtime/darwin-{arch}.tar.gz", None, insecure_http, raw=True, limit=MAX_RUNTIME_BYTES)
        if hashlib.sha256(body).hexdigest() != want["sha256"]:
            raise AgentError("downloaded runtime doesn't match the signed release")
        shutil.rmtree(tmp, ignore_errors=True)
        with tarfile.open(fileobj=io.BytesIO(body), mode="r:gz") as t:
            if why := _unsafe_tar(t):
                raise AgentError(f"runtime archive is unsafe: {why}")
            if "python/bin/python3" not in t.getnames():
                raise AgentError("runtime archive has no python/bin/python3")
            os.makedirs(tmp)
            t.extractall(tmp, **({"filter": "data"} if hasattr(tarfile, "data_filter") else {}))  # noqa: S202 - checked above
        for d, dirs, files in os.walk(tmp):  # root-owned, nobody else may write: launchd runs it as root
            for n in [d, *(os.path.join(d, f) for f in dirs + files)]:
                if not os.path.islink(n):
                    if hasattr(os, "geteuid") and os.geteuid() == 0:
                        os.chown(n, 0, 0)
                    os.chmod(n, stat.S_IMODE(os.lstat(n).st_mode) & ~(0o022 | stat.S_ISUID | stat.S_ISGID))  # nothing setuid
        shutil.rmtree(target, ignore_errors=True)
        os.replace(tmp, target)
        problem = (smoke or _smoke_test)(os.path.abspath(__file__), new_exe)
        if problem:
            _remember_failed(memo, want["sha256"])
            raise AgentError(f"agent failed on runtime {want['version']}: {problem}")
        cfg.update(python=new_exe)  # first: a schedule() that fails after re-pointing the daemon must not have this folder deleted
        schedule(cfg, run=run or sh)
        return None
    except Exception as e:  # noqa: BLE001 - the Mac keeps its runtime and daemon exactly as they were
        shutil.rmtree(tmp, ignore_errors=True)
        if cfg.get("python") != new_exe:
            shutil.rmtree(target, ignore_errors=True)
        return f"runtime update failed: {e}"[:500]


def _smoke_test(path, python=None):
    """The new agent must run on this host and collect a real inventory (no network). Returns a problem or None."""
    try:
        p = subprocess.run([python or sys.executable, "-I", path, "collect"], capture_output=True, text=True, errors="replace", timeout=600)
    except (OSError, subprocess.TimeoutExpired) as e:
        return str(e)
    if p.returncode != 0:
        return (p.stderr or p.stdout).strip()[-300:] or f"exit {p.returncode}"
    try:
        inv = json.loads(p.stdout)
    except ValueError:
        return "collect printed no JSON"
    if not (isinstance(inv, dict) and isinstance(inv.get("packages"), list)
            and (inv["packages"] or (inv.get("facts") or {}).get("os_unmatched"))):
        return "collect returned no packages"
    return None


def load_config():
    """Read the platform configuration JSON, apply proxy state and return its decoded value.

    Expected shape is a dictionary, but it is not validated. Set global Windows update source
    and agent-key redaction state after proxy selection. File OSError/JSON ValueError become
    AgentError. Proxy, structure and other errors can propagate. No file writes occur.
    """
    try:
        with open(config_path()) as f:
            cfg = json.load(f)
    except (OSError, ValueError) as e:
        raise AgentError(f"cannot read {config_path()} (run enroll first): {e}")
    use_proxy(cfg.get("proxy"))  # every command that talks to the server loads the config first
    global WU_SOURCE, _agent_key
    WU_SOURCE = cfg.get("windows_update_source")  # set at enrol on this host; the server never sends it
    _agent_key = cfg.get("agent_key")  # so the log can leave it out
    return cfg


def save_config(cfg):
    """Write configuration cfg as JSON and return the platform path string.

    Secure the Windows directory first. Create parents, then replace the file whole with mode
    0600 (write_json), so a failure leaves the previous configuration. File OSError becomes AgentError. JSON/type and directory-security errors can propagate.
    This does not enrol an asset or validate cfg. Windows ACL behavior belongs to its helper.
    """
    p = config_path()
    if os.name == "nt":  # chmod is a no-op on Windows and ProgramData is open to all users: lock it before the key lands
        secure_windows_dir(d=os.path.dirname(p))
    try:
        os.makedirs(os.path.dirname(p), exist_ok=True)
        write_json(p, cfg)
    except OSError as e:
        raise AgentError(f"cannot write {p}: {e}")
    return p


def write_json(path: str, obj) -> None:
    """Replace path with obj as JSON, mode 0600, so a full disk or power cut leaves the old file whole, never an empty one."""
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(obj, f)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)  # in case a stale .tmp pre-existed with looser perms
        os.replace(tmp, path)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


# Lists the folder without ever following a junction or symlink (Windows PowerShell 5.1's -Recurse would): path|owner|link
PS_OWNERS = r"""
function Walk($p) { Get-ChildItem -LiteralPath $p -Force | ForEach-Object {
  $link = [int][bool]($_.Attributes -band [IO.FileAttributes]::ReparsePoint)
  $owner = if ($link) { '' } else { (Get-Acl -LiteralPath $_.FullName).GetOwner([Security.Principal.SecurityIdentifier]).Value }
  $_.FullName + '|' + $owner + '|' + $link
  if ($_.PSIsContainer -and -not $link) { Walk $_.FullName } } }
Walk '%DIR%'
"""


def is_link(path):
    """Return whether current lstat identifies path as a symlink or Windows reparse point.

    OSError, including missing/inaccessible paths, returns False. Other errors propagate.
    This is a point-in-time check, not a lock on a later path operation. No writes occur.
    """
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & 0x400)  # FILE_ATTRIBUTE_REPARSE_POINT


def remove_link(path):
    """Remove path using rmdir when isdir is true, otherwise remove; return None.

    Directory detection can follow the target. The removal call and platform determine whether
    it succeeds for that link type. No target contents are recursively deleted by this helper.
    Filesystem/type errors propagate. The caller supplies the path and guards its ownership.
    """
    (os.rmdir if os.path.isdir(path) else os.remove)(path)  # removes the link itself, not what it points at


def dir_owner(path):
    """Return (is a link, owner SID) of path itself on Windows, both read through one handle that never follows a link.

    Read separately, a user could swap the folder for a junction between the two reads. OSError if it can't be opened."""
    import ctypes
    from ctypes import wintypes as w
    k32, adv = ctypes.WinDLL("kernel32", use_last_error=True), ctypes.WinDLL("advapi32", use_last_error=True)
    k32.CreateFileW.restype, k32.CreateFileW.argtypes = w.HANDLE, [w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID, w.DWORD, w.DWORD, w.HANDLE]
    k32.GetFileInformationByHandle.argtypes, k32.CloseHandle.argtypes, k32.LocalFree.argtypes = [w.HANDLE, w.LPVOID], [w.HANDLE], [w.LPVOID]
    adv.GetSecurityInfo.argtypes = [w.HANDLE, ctypes.c_int, w.DWORD, ctypes.POINTER(w.LPVOID), w.LPVOID, w.LPVOID, w.LPVOID, ctypes.POINTER(w.LPVOID)]
    adv.ConvertSidToStringSidW.argtypes = [w.LPVOID, ctypes.POINTER(w.LPWSTR)]
    # READ_CONTROL, share everything, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS (a folder) | FILE_FLAG_OPEN_REPARSE_POINT (the link itself)
    h = k32.CreateFileW(path, 0x20000, 7, None, 3, 0x02200000, None)
    if h in (None, w.HANDLE(-1).value):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        info, sid, sd, text = (w.DWORD * 13)(), w.LPVOID(), w.LPVOID(), w.LPWSTR()  # BY_HANDLE_FILE_INFORMATION starts with the attributes
        if not k32.GetFileInformationByHandle(h, info):
            raise ctypes.WinError(ctypes.get_last_error())
        err = adv.GetSecurityInfo(h, 1, 1, ctypes.byref(sid), None, None, None, ctypes.byref(sd))  # SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION
        if err:
            raise ctypes.WinError(err)
        try:
            if not adv.ConvertSidToStringSidW(sid, ctypes.byref(text)):
                raise ctypes.WinError(ctypes.get_last_error())
            owner = text.value
            k32.LocalFree(text)
        finally:
            k32.LocalFree(sd)
        return bool(info[0] & 0x400), owner  # FILE_ATTRIBUTE_REPARSE_POINT
    finally:
        k32.CloseHandle(h)


def secure_windows_dir(run=sh, d=None):
    """Apply Windows state-directory ownership/ACL commands and attempt selected child cleanup.

    run accepts argv and PowerShell runner keywords, returning (status,output). d defaults to
    WIN_STATE's parent. Remove a linked root, move aside a root a non-admin owns (a user who
    made it may hold a handle opened before the lockdown, which keeps its access), create the
    directory protected, set root ownership and ACLs, read original descendant owners, then
    reset descendant ownership/ACLs.
    Attempt removal of listed links and entries whose recorded owners are outside TRUSTED_OWNERS.
    Return selected cleanup paths. Ignored directory-removal errors mean this is not proof
    that every path disappeared. Earlier ACL/deletion effects remain after a later failure.
    Nonzero command status or a root that can't be moved aside raises AgentError. Filesystem,
    malformed listing and runner errors can propagate. Listing/point-in-time path guards are
    not a general filesystem isolation proof. The supplied runner and directory must be trusted.
    No rollback occurs.
    """
    d = d or os.path.dirname(WIN_STATE)
    if os.path.lexists(d):
        link, owner = dir_owner(d)
        if link:  # our folder itself planted as a junction would aim the lockdown, and our files, somewhere else
            remove_link(d)
        elif owner not in TRUSTED_OWNERS:  # a user made it: never reuse it, or they could swap it for a junction mid-lockdown
            aside = f"{d}.untrusted-{os.urandom(4).hex()}"
            try:
                os.rename(d, aside)  # by name: moves whatever is there now, link or folder, never a link's target
            except OSError as e:
                raise AgentError(f"{d} was created by a non-admin user and can't be moved aside ({e}): delete it, then rerun")
            print(f"moved {d} aside to {aside}: a non-admin user created it", file=sys.stderr)
    if not os.path.lexists(d):
        # shortcut: created SYSTEM + Administrators only from Python 3.13 (the bundled runtime is 3.15); older Pythons ignore
        # the mode, leaving a moment before /inheritance:r when a user could open it, so move such hosts to the runtime
        os.mkdir(d, 0o700)
    take = [["icacls", d, "/setowner", "*S-1-5-32-544", "/Q"],  # an owner can always rewrite the ACL, so owner first
            # no /reset here: it would open the folder to ProgramData's inherited user ACEs until the next step
            ["icacls", d, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "/grant:r", "*S-1-5-32-544:(OI)(CI)F", "/Q"]]
    for cmd in take:
        rc, out = run(cmd)
        if rc != 0:
            raise AgentError(f"could not lock down {d}: {out.strip()[-300:]}")
    rc, out = ps(run, PS_OWNERS.replace("%DIR%", d.replace("'", "''")))
    if rc != 0:
        raise AgentError(f"cannot read owners in {d}: {out.strip()[-300:]}")
    entries = [line.strip().rsplit("|", 2) for line in out.splitlines() if line.count("|") >= 2]
    # after this no user can change anything inside, so what was listed is what gets removed
    give = [["icacls", d, "/setowner", "*S-1-5-32-544", "/T", "/C", "/Q"]]
    if os.listdir(d):  # children: drop any explicit ACEs, inherit only the folder's
        give.append(["icacls", os.path.join(d, "*"), "/reset", "/T", "/C", "/Q"])
    for cmd in give:
        rc, out = run(cmd)
        if rc != 0:
            raise AgentError(f"could not lock down {d}: {out.strip()[-300:]}")
    root, removed = os.path.realpath(d), []
    for path, sid, link in sorted(entries, key=lambda e: e[2] != "1"):  # links first, so no removal can go through one
        if not os.path.lexists(path):
            continue
        if link == "1" or is_link(path):
            remove_link(path)
        elif sid in TRUSTED_OWNERS or os.path.commonpath([root, os.path.realpath(path)]) != root:
            continue
        else:
            shutil.rmtree(path, ignore_errors=True) if os.path.isdir(path) else os.remove(path)
        removed.append(path)
    for path in removed:
        print(f"cleanup attempted for {path}: link or untrusted recorded owner", file=sys.stderr)
    return removed


# ---- schedule -----------------------------------------------------------------
# The agent owns its schedule, so an updated agent can change it without a reinstall. Bump SCHEDULE_VERSION whenever
# the units or tasks below change; an updated agent re-applies them once.
SCHEDULE_VERSION = 2  # 2: random delay and below-normal priority on Windows (plan T44)
SYSTEMD_DIR = "/etc/systemd/system"
_SERVICE = "[Unit]\nDescription={desc}\nAfter=network-online.target\n[Service]\nType=oneshot\nExecStart={cmd}\n"
_TIMER = "[Unit]\nDescription={desc}\n[Timer]\n{when}\n[Install]\nWantedBy=timers.target\n"
JOB_UNITS = ("nimstead-agent-jobs.service", "nimstead-agent-jobs.timer")


def _agent_cmd(cfg):
    return [cfg.get("python") or sys.executable, "-I", os.path.abspath(__file__), *(["--insecure-http"] if cfg["server"].startswith("http://") else [])]


def _join(args):
    return " ".join(f'"{a}"' if " " in a else a for a in args)


def schedule_units(cfg):
    """Return filename-to-text systemd unit definitions from trusted configuration cfg.

    Expect server and optional python/allow_remediation fields. Use the configured interpreter
    or sys.executable and this agent's absolute path. Main command is remediate when opted in,
    otherwise report. Main timer uses 5min boot delay, 6h activation interval and 15min jitter.
    Opt-in adds a 2min boot/15min interval job poll with 2min jitter and --if-jobs.
    No files are written or services enabled. Template/type/key errors can propagate.
    Argument quoting handles spaces only, not arbitrary shell/systemd input syntax.
    """
    cmd = _join(_agent_cmd(cfg))
    verb = "remediate" if cfg.get("allow_remediation") else "report"
    units = {"nimstead-agent.service": _SERVICE.format(desc="Nimstead agent", cmd=f"{cmd} {verb}"),
             "nimstead-agent.timer": _TIMER.format(desc="Run Nimstead agent periodically",
                                                   when="OnBootSec=5min\nOnUnitActiveSec=6h\nRandomizedDelaySec=15min")}
    if cfg.get("allow_remediation"):
        units["nimstead-agent-jobs.service"] = _SERVICE.format(desc="Nimstead agent: approved fixes", cmd=f"{cmd} remediate --if-jobs")
        units["nimstead-agent-jobs.timer"] = _TIMER.format(desc="Check for approved Nimstead fixes",
                                                           when="OnBootSec=2min\nOnUnitActiveSec=15min\nRandomizedDelaySec=2min")
    return units


def _ps_quote(v):
    return "'" + v.replace("'", "''") + "'"


def schedule_windows_script(cfg):
    """Return PowerShell registration text for SYSTEM tasks from trusted cfg.

    Use the selected interpreter and agent arguments. Main task combines startup and a
    repeating 6h trigger starting after 5min, with 30min periodic random delay. Startup has
    no added delay. Opt-in adds a 15min job poll starting after 2min with 2min random delay.
    Settings request priority 7, StartWhenAvailable and IgnoreNew. Without opt-in, remove the
    old jobs task. No task is created until the caller executes the text. Quoting is limited
    by the argument builder. Config/type errors can propagate.
    """
    py, *args = _agent_cmd(cfg)
    base = _join(args)
    verb = "remediate" if cfg.get("allow_remediation") else "report"
    # a random delay spreads a fleet's reports over half an hour (polls over 2 minutes), and below-normal priority keeps
    # the agent out of the way of the host's own work (plan T44); the startup run stays immediate to finish a fix
    lines = ["$ErrorActionPreference = 'Stop'",
             f"$py = {_ps_quote(py)}",
             "$set = New-ScheduledTaskSettingsSet -Priority 7 -StartWhenAvailable -MultipleInstances IgnoreNew",
             "$main = @((New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(5) -RepetitionInterval (New-TimeSpan -Hours 6) "
             "-RandomDelay (New-TimeSpan -Minutes 30)), (New-ScheduledTaskTrigger -AtStartup))",
             f"Register-ScheduledTask -TaskName 'Nimstead agent' -Action (New-ScheduledTaskAction -Execute $py -Argument {_ps_quote(base + ' ' + verb)}) "
             "-Trigger $main -Settings $set -User 'SYSTEM' -RunLevel Highest -Force | Out-Null"]
    if cfg.get("allow_remediation"):
        lines += ["$poll = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(2) -RepetitionInterval (New-TimeSpan -Minutes 15) "
                  "-RandomDelay (New-TimeSpan -Minutes 2)",
                  "Register-ScheduledTask -TaskName 'Nimstead jobs' -Action (New-ScheduledTaskAction -Execute $py -Argument "
                  f"{_ps_quote(base + ' remediate --if-jobs')}) -Trigger $poll -Settings $set -User 'SYSTEM' -RunLevel Highest -Force | Out-Null"]
    else:
        # only if it's there: a silenced "not found" still sets $?, and powershell -Command exits 1 on the last statement's $?
        lines.append("Get-ScheduledTask | Where-Object TaskName -eq 'Nimstead jobs' | Unregister-ScheduledTask -Confirm:$false")
    return "\n".join(lines)


def _in_program_files(exe):
    trusted = [os.environ.get(v) for v in ("ProgramFiles", "ProgramFiles(x86)") if os.environ.get(v)]
    return any(os.path.normcase(exe).startswith(os.path.normcase(t.rstrip("\\") + "\\")) for t in trusted)


LAUNCHD_DIR = "/Library/LaunchDaemons"
LAUNCHD_LABEL = "systems.nimstead.agent"
MAC_ADMIN_GID = 80  # admin: the accounts that may sudo anyway; /Applications ships root:admin 0775


def launchd_plist(cfg, cmd=None):
    """The LaunchDaemon that reports every 6 hours and at load, as root, running cmd (default _agent_cmd(cfg)). Never
    remediate on a Mac: V1 is read only and the server refuses Macs' fixes (tasks/spec-macos.md M8)."""
    return plistlib.dumps({"Label": LAUNCHD_LABEL, "ProgramArguments": [*(cmd or _agent_cmd(cfg)), "report"], "RunAtLoad": True,
                           "StartInterval": 6 * 3600, "ProcessType": "Background"})


def _root_only(path, lstat=os.lstat, realpath=os.path.realpath):
    """None if only root (or admin, by group) can change path and every folder above it, else why not. launchd runs the
    agent's interpreter as root, so a Python a user can replace (Homebrew's, under /opt/homebrew) would be a way to root."""
    p = realpath(path)
    while True:
        try:
            st = lstat(p)
        except OSError as e:
            return f"{p}: {e}"
        if st.st_uid != 0:
            return f"{p} is owned by uid {st.st_uid}, not root"
        if st.st_mode & 0o002:
            return f"{p} is writable by everyone"
        if st.st_mode & 0o020 and st.st_gid not in (0, MAC_ADMIN_GID):
            return f"{p} is writable by group {st.st_gid}"
        parent = posixpath.dirname(p)
        if parent == p:
            return None
        p = parent


def _state_dirs():
    """The folders an uninstall removes by default: the configuration and state, and on a Mac the bundled runtime's."""
    return [os.path.dirname(config_path()), "/var/lib/nimstead", *([MAC_APP_SUPPORT] if MACOS else [])]


def mac_schedule_check(run=sh):
    """doctor's schedule line on a Mac: the LaunchDaemon is loaded in the system domain."""
    if run(["launchctl", "print", f"system/{LAUNCHD_LABEL}"])[0] != 0:
        raise _DoctorFail(f"{LAUNCHD_LABEL} is not loaded", "Run `nimstead_agent.py schedule` as root.")
    return f"{LAUNCHD_LABEL} loaded"


def schedule(cfg, run=sh, unit_dir=SYSTEMD_DIR, systemd=None, launchd_dir=LAUNCHD_DIR):
    """Install a schedule from cfg and return a status/instruction string.

    run accepts argv/runner keywords. unit_dir defaults to SYSTEMD_DIR and must exist for unit
    writes. systemd=None detects systemctl plus /run/systemd/system on non-Windows.
    Windows checks the interpreter's lexical Program Files prefix, then invokes registration.
    Non-systemd returns cron instructions without installation or a config-version write.
    Systemd writes units sequentially, reloads and enables timers. Removing old jobs units
    ignores a disable command's status. Successful Windows/systemd paths save schedule_version.
    No rollback or atomic multi-file update exists. Command refusal becomes AgentError where
    checked. Filesystem/runner/config errors can propagate after partial installation.
    Success does not prove task execution, health or a completed fix.
    """
    remediation = bool(cfg.get("allow_remediation"))
    poll = ", approved fixes checked every 15 minutes" if remediation else ""
    if MACOS:
        cmd = _agent_cmd(cfg)
        cmd[0], cmd[2] = os.path.realpath(cmd[0]), os.path.realpath(cmd[2])  # launchd runs what was checked, not a link
        for p in (cmd[0], cmd[2]):  # the interpreter and the script: either, changed by a user, would run as root
            if why := _root_only(p):
                raise AgentError(f"won't run {p} as root from launchd: {why} (rerun the install command: it brings its own "
                                 "Python and puts the agent where only root can change it)")
        path = os.path.join(launchd_dir, LAUNCHD_LABEL + ".plist")
        with open(path + ".new", "wb") as f:
            f.write(launchd_plist(cfg, cmd))
        os.chmod(path + ".new", 0o644)
        os.replace(path + ".new", path)
        if os.environ.get("XPC_SERVICE_NAME") == LAUNCHD_LABEL:
            # inside the LaunchDaemon's own run (a runtime update, a new SCHEDULE_VERSION): bootout would stop this very
            # run before bootstrap. A helper in its own session waits for the job (its process group leader) to end, then
            # reloads; the 31 seconds keep the reload's RunAtLoad report clear of the server's inventory rate limit.
            leader, label = os.getpgid(0), shlex.quote(f"system/{LAUNCHD_LABEL}")
            leader = leader if leader > 1 else os.getpid()  # never wait on launchd itself; at most an hour either way
            subprocess.Popen(["/bin/sh", "-c", f"i=0; while kill -0 {leader} 2>/dev/null && [ $i -lt 3600 ]; do sleep 1; "
                              "i=$((i+1)); done; sleep 31; "
                              f"launchctl bootout {label}; launchctl bootstrap system {shlex.quote(path)}"],
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             close_fds=True, start_new_session=True)
            msg = "scheduled: inventory every 6 hours and at startup (the LaunchDaemon reloads once this run ends)"
        else:
            run(["launchctl", "bootout", f"system/{LAUNCHD_LABEL}"])  # loaded or not: bootstrapping a loaded label fails (T0)
            rc, out = run(["launchctl", "bootstrap", "system", path])
            if rc != 0:
                raise AgentError(f"launchctl bootstrap failed (exit {rc}): {out.strip()[-300:]}")
            msg = "scheduled: inventory every 6 hours and at startup"
    elif os.name == "nt":
        exe = _agent_cmd(cfg)[0]
        if not _in_program_files(exe):
            raise AgentError(f"{exe} is not a Python under Program Files; the SYSTEM task must not run an interpreter "
                             "other users can modify (rerun the install command: it brings its own)")
        rc, out = ps(run, schedule_windows_script(cfg))
        if rc != 0:
            raise AgentError(f"could not register the scheduled tasks (PowerShell exit {rc}): {out.strip()[-300:]}")
        msg = "scheduled: every 6 hours and at startup" + poll
    else:
        if systemd is None:
            systemd = bool(shutil.which("systemctl")) and os.path.isdir("/run/systemd/system")
        cmd = _join(_agent_cmd(cfg))
        if not systemd:
            return (f"no systemd: schedule '{cmd} {'remediate' if remediation else 'report'}' every 6 hours with cron"
                    + (f", and '{cmd} remediate --if-jobs' every 15 minutes" if remediation else ""))
        units = schedule_units(cfg)
        if not remediation:  # host not (or no longer) opted in: no job poll
            run(["systemctl", "disable", "--now", "nimstead-agent-jobs.timer"])
            for name in JOB_UNITS:
                try:
                    os.remove(os.path.join(unit_dir, name))
                except FileNotFoundError:
                    pass
        for name, text in units.items():
            with open(os.path.join(unit_dir, name), "w") as f:
                f.write(text)
        for c in (["systemctl", "daemon-reload"], *(["systemctl", "enable", "--now", n] for n in units if n.endswith(".timer"))):
            rc, out = run(c)
            if rc != 0:
                raise AgentError(f"{' '.join(c)} failed: {out.strip()[-300:]}")
        msg = "scheduled: inventory every 6 hours" + poll
    save_config({**cfg, "schedule_version": SCHEDULE_VERSION})
    return msg


def uninstall(run=sh, unit_dir=SYSTEMD_DIR, state_dirs=None, agent_path=None, launchd_dir=LAUNCHD_DIR):
    """Attempt local agent/schedule/state cleanup and return recorded removed/deferred paths.

    run accepts argv/runner keywords. unit_dir selects systemd units. state_dirs and agent_path
    use platform defaults when falsey. Windows refuses whenever WIN_STATE exists, before
    cleanup. Scheduler unregister/disable return codes are not checked. Cron is not managed.
    Remove nonlinked state directories, agent files and selected runtime directories. The
    running Windows runtime uses an unmonitored detached cleanup attempt. Its returned label
    is not proof of completion. Unit/task removals are not all represented in the result list.
    No server asset or ledger deletion occurs. Side effects are not rolled back. Some cleanup
    OSError becomes AgentError with progress text. Earlier unit/runner errors can propagate
    separately. Call only with trusted installation paths and appropriate privileges.
    """
    if os.name == "nt" and os.path.exists(WIN_STATE):
        raise AgentError("a Windows update is waiting for its restart; uninstall after it has finished and reported")
    removed = []
    if MACOS:
        run(["launchctl", "bootout", f"system/{LAUNCHD_LABEL}"])
        state_dirs = state_dirs or _state_dirs()
        plist = os.path.join(launchd_dir, LAUNCHD_LABEL + ".plist")
        if os.path.exists(plist):
            os.remove(plist)
            removed.append(plist)
    elif os.name == "nt":
        ps(run, "foreach ($t in 'Nimstead agent', 'Nimstead jobs') { Unregister-ScheduledTask -TaskName $t -Confirm:$false -ErrorAction SilentlyContinue }")
        state_dirs = state_dirs or [os.path.dirname(config_path())]
    else:
        run(["systemctl", "disable", "--now", "nimstead-agent.timer", "nimstead-agent-jobs.timer"])
        units = [os.path.join(unit_dir, f"nimstead-agent{j}.{k}") for j in ("", "-jobs") for k in ("service", "timer")]
        state_dirs = state_dirs or [os.path.dirname(config_path()), "/var/lib/nimstead"]
        if any(os.path.exists(u) for u in units):
            for u in units:
                if os.path.exists(u):
                    os.remove(u)
            run(["systemctl", "daemon-reload"])
    agent_path = agent_path or os.path.abspath(__file__)
    try:
        for d in state_dirs:
            if os.path.isdir(d) and not is_link(d):
                shutil.rmtree(d)  # removes links inside without following them
                removed.append(d)
        for f in (agent_path, agent_path + ".prev", agent_path + ".new"):
            if os.path.exists(f):
                os.remove(f)
                removed.append(f)
        if os.name == "nt":  # bundled runtimes; the running one is removed by a detached cmd once this process exits
            root = os.path.join(os.path.dirname(agent_path), "runtime")
            mine = os.path.normcase(os.path.dirname(sys.executable))
            for d in _runtime_dirs(root):
                if os.path.normcase(d) != mine:
                    shutil.rmtree(d)
                    removed.append(d)
            if any(os.path.normcase(d) == mine for d in _runtime_dirs(root)):
                later = f'ping -n 6 127.0.0.1 >nul & rmdir /s /q "{mine}" & rmdir "{root}" & rmdir "{os.path.dirname(agent_path)}"'
                # one string, not a list: list2cmdline would escape the inner quotes as \" which cmd doesn't read (VM proof)
                subprocess.Popen(f'cmd /c "{later}"', creationflags=getattr(subprocess, "DETACHED_PROCESS", 0), close_fds=True)
                removed.append(mine + " (once this process exits)")
            else:
                try:
                    os.rmdir(root)
                except OSError:
                    pass
        try:
            os.rmdir(os.path.dirname(agent_path))  # only if nothing else is in it
        except OSError:
            pass
    except OSError as e:
        raise AgentError(f"uninstall stopped: {e} (removed so far: {', '.join(removed) or 'nothing'})")
    return removed


_update_error = None  # this run's self-update failure, reported with the inventory so admins see it


def inventory(cfg):
    # auto_update None = can't (no pinned keys), so the server asks for a reinstall rather than blaming an opt-out
    """Return collected inventory with local update state and optional configured scans.

    cfg is a dictionary of local flags/roots. auto_update uses its truthy/default value when
    release keys exist, otherwise None. update_error uses this process's last update result.
    with_apps adds optional data and can mutate the collected nested dictionaries. Errors
    follow collectors/scanners. This helper performs no upload. "neighbours": false in the
    config leaves the neighbour table out.
    """
    inv = {**collect(), "auto_update": bool(cfg.get("auto_update", True)) if RELEASE_KEYS else None, "update_error": _update_error}
    if cfg.get("neighbours", True):
        inv["neighbours"] = network_view()
    return fit_inventory(with_access(with_runtime(with_apps(inv, cfg), cfg), cfg))


INVENTORY_BODY_MAX = 9 * 1024 * 1024  # the server refuses a request over 10 MB, and with it the whole report


def fit_inventory(inv, limit=INVENTORY_BODY_MAX):
    """inv, with application rows left out (Maven, then npm, then PyPI) while it is over limit as JSON. Each scan has its
    own cap but their sum has none; a line left out turns partial, so the server holds its findings open, never closes them."""
    for eco, line in (("Maven", "java_archives"), ("npm", "npm_packages"), ("PyPI", "python_packages")):
        if len(json.dumps(inv)) <= limit:
            break
        inv["packages"] = [p for p in inv["packages"] if p.get("ecosystem") != eco]
        src = (inv.get("collection") or {}).get("sources")
        if isinstance(src, dict) and line in src:
            src[line] = {**src[line], "state": "partial", "error": "left out: the report would pass the server's 10 MB limit"}
    return inv


def with_apps(inv, cfg):
    """Extend and return the same inventory dictionary inv using local configuration cfg.

    Truthy scan_jars/scan_apps enable metadata scans. app_roots supplies extra application
    roots. Ownership lookup runs when either scan is enabled. No package code is executed.
    Replace inv.packages with a combined list. Add scan facts and mutate existing collection
    sources when that mapping exists. Disabled sources receive off/count=0 lines.
    Do not synthesize a missing collection mapping. Scanner/type/key errors can propagate.
    No upload occurs. Callback/scanner contracts determine partial coverage.
    """
    lines = {k: {"state": "off", "count": 0} for k in ("java_archives", "python_packages", "npm_packages")}
    pkgs, facts = [], {}
    if cfg.get("scan_jars") or cfg.get("scan_apps"):
        owned, problem = package_owned()
        if cfg.get("scan_jars"):
            jars, facts["jar_scan"] = scan_jars(local_roots(), owned=owned)
            pkgs += jars
            lines["java_archives"] = _app_line(len(jars), 0, facts["jar_scan"].get("partial"), [problem] if problem else [])
        if cfg.get("scan_apps"):
            apps, py, npm, facts["app_scan"] = scan_apps(cfg.get("app_roots") or [], owned, [problem] if problem else [])
            pkgs += apps
            lines.update(python_packages=py, npm_packages=npm)
    inv["packages"] = [*inv["packages"], *pkgs]
    if facts:
        inv["facts"] = {**(inv.get("facts") or {}), **facts}
    if isinstance((inv.get("collection") or {}).get("sources"), dict):
        inv["collection"]["sources"].update(lines)
    return inv


def _app_line(count, unread, stopped, problems):
    """A scan's collection line: stopping at its budget or skipping an install it couldn't read leaves it partial, never ok."""
    said = [*([stopped] if stopped else []), *([f"{unread} installs' metadata couldn't be read"] if unread else []), *problems]
    if not said:
        return {"state": "ok", "count": count}
    return {"state": "partial" if count or stopped else "failed", "count": count, "error": "; ".join(said)[:300]}


def _where(path):
    """A location as the server stores it (255 characters): the end of a long path says more than its start. A file name
    that isn't UTF-8 (scandir returns its bytes as lone surrogates) gets U+FFFD instead, which JSON and the database carry."""
    path = path.encode("utf-8", "surrogateescape").decode("utf-8", "replace")
    return path if len(path) <= 255 else "..." + path[-252:]


def net_mounts():
    """Return mountpoint strings for recognized network filesystem rows in /proc/mounts.

    NET_FS is a finite allowlist. Escaped mountpoint text is not decoded. OSError returns an
    empty list. Decode/type errors can propagate. This is not complete network-mount discovery.
    No writes or network requests occur.
    """
    try:
        with open("/proc/mounts") as f:
            return [ln.split()[1] for ln in f if len(ln.split()) > 2 and ln.split()[2] in NET_FS]
    except OSError:
        return []


# ---- Java libraries on disk (plan T35): jar/war/ear files and the archives nested in them -> Maven packages -------
JAR_SKIP = re.compile(r"(?i)^(?:[a-z]:\\(?:windows|\$recycle\.bin|system volume information)|/(?:proc|sys|dev|run|snap))(?:[\\/]|$)")
NET_FS = {"nfs", "nfs4", "cifs", "smb3", "smbfs", "fuse.sshfs", "9p", "afs"}
POM = re.compile(r"(?:^|/)META-INF/maven/([^/]+)/([^/]+)/pom\.properties$")
MAX_NESTED = 50 * 1024 * 1024


def local_roots():
    """Return slash on non-Windows, otherwise fixed-drive roots from C through Z.

    Windows uses GetDriveTypeW through ctypes. Exclude A/B and nonfixed drive types.
    No mount/link validation occurs here. Platform/API errors can propagate. No writes occur.
    """
    if os.name != "nt":
        return ["/"]
    import ctypes
    return [f"{d}:\\" for d in "CDEFGHIJKLMNOPQRSTUVWXYZ" if ctypes.windll.kernel32.GetDriveTypeW(f"{d}:\\") == 3]  # DRIVE_FIXED


def _poms(z, where, out, budget):
    """Add validated Maven coordinate/version/location tuples from ZipFile z to out.

    where is the location label. Read matching pom.properties entries with declared size at
    most 64KiB. Later duplicate properties win. An entry that can't be read is skipped alone.
    No extraction or package execution occurs. budget, the walk's, is asked before each entry
    is read, and stopped once out holds more than APP_MAX_PACKAGES.
    """
    for n in z.namelist():
        if m := POM.search(n):
            if len(out) > APP_MAX_PACKAGES:  # here, not per file: one small jar of jars can name millions
                budget.stopped = budget.stopped or f"stopped at {APP_MAX_PACKAGES} jar packages (budget)"
            if budget.late():
                return
            try:
                if (data := _zip_read(z, z.getinfo(n), 64 * 1024)) is None:
                    continue
                props = dict(ln.split("=", 1) for ln in data.decode("utf-8", "replace").splitlines() if "=" in ln and not ln.startswith("#"))
            except Exception:  # noqa: BLE001, S112 — a corrupt or encrypted entry (zlib.error, RuntimeError) is that entry unread, not its jar
                continue
            g, a, v = props.get("groupId", m[1]).strip(), props.get("artifactId", m[2]).strip(), props.get("version", "").strip()
            # bounded so one planted jar can't make the server refuse the whole inventory (names <= 255)
            if v and len(v) <= 100 and SAFE_VERSION.match(v) and re.fullmatch(r"[A-Za-z0-9._-]{1,120}", g) and re.fullmatch(r"[A-Za-z0-9._-]{1,120}", a):
                out[f"{g}:{a}", v, where] = None


def _seen_filesystem(d, devs, top=False):
    """True for a mount point showing a filesystem already being walked: a bind mount is the same files under another name
    (seen on WSL: WSLg mounts the distro's own root again at /mnt/wslg/distro, so every jar was found twice)."""
    if not (top or os.path.ismount(d)):
        return False
    try:
        dev = os.stat(d).st_dev
    except OSError:
        return True
    if dev in devs and not top:
        return True
    devs.add(dev)
    return False


def scan_jars(roots, max_seconds=300, max_files=500_000, mounts=None, owned=lambda p: False, max_packages=20_000):
    """Return (Maven package dictionaries, scan summary) from root path strings.

    max_seconds defaults to 300 and max_files to 500000. max_packages (20000, as scan_apps) caps
    the rows so a big build server's inventory stays under the server's body limit. Budgets are checked between files,
    nested archives (each counts as an entry) and pom.properties entries, not during one read. mounts=None reads net_mounts.
    owned(path) excludes known OS-owned archives. Keep locations in source, truncated to 255
    characters. Deduplicate by full coordinate/version/location before output truncation.
    Read jar/war/ear files as a container's are (_jar_tree): JAR_NESTING levels, a nested archive up to
    50MiB and pom.properties up to 64KiB. Prune observed child links and selected path/mount
    patterns, without guaranteeing isolation for caller roots or changing filesystem paths.
    Summary complete means no budget stop. Unreadable/corrupt archives and walk failures can
    be skipped without making it false. Unexpected callback/ZIP/type errors can propagate.
    No archive extraction, package execution, host writes or upload occurs.
    """
    if mounts is None:
        mounts = net_mounts()
    b, files, found, skipped, devs = _Budget(max_seconds, max_files), 0, {}, 0, set()
    for root in roots:
        for d, dirs, names in os.walk(root, followlinks=False):
            if JAR_SKIP.match(d) or d in mounts or _seen_filesystem(d, devs, d == root):
                dirs[:] = []
                continue
            dirs[:] = [x for x in dirs if not is_link(os.path.join(d, x))]
            for n in names:
                if b.spent():
                    break
                files += 1
                if not n.lower().endswith((".jar", ".war", ".ear")):
                    continue
                p = os.path.join(d, n)
                if owned(p):
                    skipped += 1
                    continue
                if (f := _open_regular(p)) is None:
                    continue
                try:
                    with f:
                        if _zip_too_big(f, os.fstat(f.fileno()).st_size):  # zipfile reads the central directory whole
                            continue
                        with zipfile.ZipFile(f) as z:
                            _jar_tree(z, p, found, b)
                except Exception:  # noqa: BLE001, S112 — a corrupt or crafted archive can raise anything from zipfile or zlib; it's one file unread
                    continue
            if b.stopped:
                break
        if b.stopped:
            break
    partial = b.stopped
    if len(found) > max_packages:
        partial = partial or f"stopped at {max_packages} jar packages (budget)"
    pkgs = [{"ecosystem": "Maven", "name": k[0], "version": k[1], "source": _where(k[2])} for k in sorted(found)[:max_packages]]
    return pkgs, {"files": files, "complete": partial is None, **({"partial": partial} if partial else {}), "owned": skipped,
                  "locations": [[k[0], k[1], k[2][-300:]] for k in sorted(found)[:100]]}


# ---- language packages on disk (DECISIONS 92): each install's own metadata file, read; never an interpreter or package manager run ----
PY_ROOTS = ("/usr/lib/python3*/site-packages", "/usr/lib/python3*/dist-packages", "/usr/lib/python3/dist-packages", "/usr/lib64/python3*/site-packages",
            "/usr/local/lib/python3*/site-packages", "/usr/local/lib/python3*/dist-packages", "/usr/local/lib64/python3*/site-packages",
            "/root/.local/lib/python3*/site-packages", "/home/*/.local/lib/python3*/site-packages")
NPM_ROOTS = ("/usr/lib/node_modules", "/usr/local/lib/node_modules")
# shortcut: Windows' well-known roots assume the system drive is C:; read %ProgramFiles% and the profile list if hosts differ
PY_ROOTS_NT = (r"C:\Program Files\Python*\Lib\site-packages", r"C:\Program Files (x86)\Python*\Lib\site-packages", r"C:\Python*\Lib\site-packages",
               r"C:\Users\*\AppData\Local\Programs\Python\Python*\Lib\site-packages", r"C:\Users\*\AppData\Roaming\Python\Python*\site-packages")
NPM_ROOTS_NT = (r"C:\Program Files\nodejs\node_modules", r"C:\Users\*\AppData\Roaming\npm\node_modules")
APP_MAX_SECONDS, APP_MAX_ENTRIES, APP_MAX_PACKAGES = 120, 300_000, 20_000
APP_MAX_DEPTH = 8  # below a configured root, where site-packages and node_modules folders are looked for
NPM_MAX_DEPTH = 6  # node_modules inside node_modules
MAX_METADATA, MAX_PACKAGE_JSON = 64 * 1024, 1024 * 1024
PY_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,118}[A-Za-z0-9])?")  # PEP 508
NPM_NAME = re.compile(r"(?:@[a-z0-9~-][a-z0-9._~-]*/)?[a-z0-9~-][a-z0-9._~-]*")  # npm's rule for package names
_OWNED_KEEP = (".dist-info", ".egg-info", ".jar", ".war", ".ear", "/package.json")
# rpm's database isn't a file we can read without rpm, so there the distribution's own trees are taken as its
RPM_TREES = re.compile(r"/usr/lib(?:64)?/python3[^/]*/site-packages/|/usr/(?:share|lib)/java/|/usr/lib/node_modules/")


def package_owned(dpkg_info=DPKG_INFO, apk_db=APK_DB, which=shutil.which, nt=os.name == "nt"):
    """Return (ownership predicate, optional problem string) for package metadata paths.

    dpkg_info and apk_db select local file lists. which detects rpm. nt defaults to the
    platform value captured at import and returns an always-false predicate when true.
    Prefer apk data, then dpkg lists, then an RPM_TREES location heuristic. Keep selected
    metadata/archive paths only. Predicate tests exact path or its package.json child.
    OSError returns the partial known set plus a problem. No query verifies RPM ownership.
    Type/other errors can propagate. No package changes or uploads occur.
    """
    if nt:
        return (lambda p: False), None
    owned = set()
    try:
        if os.path.exists(apk_db):
            d = ""
            with open(apk_db, encoding="utf-8", errors="replace") as f:
                for ln in f:
                    if ln.startswith(("F:", "R:")):
                        p = "/" + ln[2:].strip() if ln[0] == "F" else f"{d}/{ln[2:].strip()}"
                        d = p if ln[0] == "F" else d
                        if p.endswith(_OWNED_KEEP):
                            owned.add(p)
        elif os.path.isdir(dpkg_info):
            for n in os.listdir(dpkg_info):
                if n.endswith(".list"):
                    with open(os.path.join(dpkg_info, n), encoding="utf-8", errors="replace") as f:
                        owned.update(x for x in (ln.rstrip("\n") for ln in f) if x.endswith(_OWNED_KEEP))
        elif which("rpm"):
            return (lambda p: bool(RPM_TREES.match(p))), None
    except OSError as e:  # without the list, what the package manager installed would be judged twice: say so
        return (lambda p: p in owned or p + "/package.json" in owned), f"the package manager's file list couldn't be read: {e.strerror or e}"
    return (lambda p: p in owned or p + "/package.json" in owned), None


def _open_regular(path, mode="rb", dir_fd=None, **kw):
    """path (relative to folder descriptor dir_fd, if given) opened for reading if it is a regular file at open time, else
    None: never through a link and never blocking on a FIFO, which a local user can rename over a file between a check and
    the open (as _is_elf)."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0)
    if os.name == "nt" and not regular(path):  # Windows has no O_NOFOLLOW: refuse a link before opening, as before
        return None
    try:
        fd = os.open(path, flags, dir_fd=dir_fd)
    except OSError:
        return None
    try:
        if stat.S_ISREG(os.fstat(fd).st_mode):
            return os.fdopen(fd, mode, **kw)
    except OSError:
        pass
    os.close(fd)
    return None


def regular(path):
    """Return whether lstat currently identifies path as a regular file.

    OSError returns False, including missing paths. Symlink/FIFO entries return False.
    The check does not bind a later open or prevent concurrent replacement. Other errors
    can propagate. No file contents are read or changed.
    """
    try:
        return stat.S_ISREG(os.lstat(path).st_mode)
    except OSError:
        return False


def _dist_meta(path):
    """Return normalized Python name/version from local metadata path, or None.

    Require a current regular-file check. Read at most 65536 text characters with replacement
    decoding. Accept exact Name/Version headers before the first blank line, with first values
    winning. Normalize name separators/case and validate declared shapes, not installed state.
    Listed I/O problems return None. Paths can change after checks. No code is executed.
    """
    if (f := _open_regular(path, "r", encoding="utf-8", errors="replace")) is None:
        return None
    try:
        with f:
            head = f.read(MAX_METADATA)
    except OSError:
        return None
    return parse_dist_meta(head)


def parse_dist_meta(head):
    """(normalized name, version) from the start of a METADATA or PKG-INFO file, or None; _dist_meta's rules. No I/O."""
    got = {}
    for ln in head.split("\n"):
        if not ln.strip():  # the headers end at the first blank line; the description follows
            break
        k, sep, v = ln.partition(":")
        if sep and k in ("Name", "Version"):
            got.setdefault(k, v.strip())
    name, ver = got.get("Name", ""), got.get("Version", "")
    if PY_NAME.fullmatch(name) and len(ver) <= 100 and SAFE_VERSION.match(ver):
        return re.sub(r"[-_.]+", "-", name).lower(), ver
    return None


def _package_json(path):
    """Return validated npm name/version strings from path, otherwise None.

    Require a current regular-file and at-most-1MiB size check, then json.load the file.
    This is not a race-free read cap. OSError/ValueError return None. Recursion and unexpected
    errors can propagate. No package code is executed and installed/runtime state is not proved.
    """
    if (f := _open_regular(path, "r", encoding="utf-8")) is None:
        return None
    try:
        with f:
            if os.fstat(f.fileno()).st_size > MAX_PACKAGE_JSON:
                return None
            return parse_package_json(f.read(MAX_PACKAGE_JSON + 1))
    except (OSError, ValueError):
        return None


def parse_package_json(text):
    """(name, version) from a package.json's text, or None; _package_json's rules. A crafted file nested past Python's
    recursion limit is None too, since containers are hostile input. No I/O."""
    if len(text) > MAX_PACKAGE_JSON:
        return None
    try:
        d = json.loads(text)
    except (ValueError, RecursionError):
        return None
    name, ver = (d.get("name"), d.get("version")) if isinstance(d, dict) else (None, None)
    if isinstance(name, str) and isinstance(ver, str) and len(name) <= 214 and NPM_NAME.fullmatch(name) and len(ver) <= 100 and SAFE_VERSION.match(ver):
        return name, ver
    return None


class _Budget:
    def __init__(self, seconds, entries):
        self.start, self.seconds, self.entries, self.n, self.stopped = time.time(), seconds, entries, 0, None

    def spent(self):
        self.n += 1
        if not self.stopped and (self.n > self.entries or time.time() - self.start > self.seconds):
            self.stopped = f"stopped after {self.n - 1} entries / {int(time.time() - self.start)} s (budget)"
        return bool(self.stopped)

    def late(self):
        """spent() for work that isn't an entry (reading a file): only the time counts."""
        if not self.stopped and time.time() - self.start > self.seconds:
            self.stopped = f"stopped after {self.n} entries / {int(time.time() - self.start)} s (budget)"
        return bool(self.stopped)


def _python_dir(sp, out, owned, b, st):
    try:
        names = sorted(os.listdir(sp))
    except OSError:
        st["unread"] += 1
        return
    for n in names:
        if not n.endswith((".dist-info", ".egg-info")):
            continue
        if b.spent():
            return
        p = os.path.join(sp, n)
        if is_link(p):
            continue
        if owned(p):
            st["owned"] += 1
            continue
        got = _dist_meta(os.path.join(p, "METADATA" if n.endswith(".dist-info") else "PKG-INFO") if os.path.isdir(p) else p)  # an egg-info can be a file
        if got:
            out[("PyPI", *got, p)] = None
        else:
            st["unread"] += 1


def _npm_dir(nm, out, owned, b, st, depth=0):
    try:
        names = sorted(os.listdir(nm))
    except OSError:
        st["unread"] += 1
        return
    for n in names:
        p = os.path.join(nm, n)
        if n.startswith(".") or is_link(p) or not os.path.isdir(p):  # .bin, .package-lock.json; linked packages (npm link, pnpm) aren't followed
            continue
        if n.startswith("@"):
            try:
                inner = [os.path.join(p, x) for x in sorted(os.listdir(p))]
            except OSError:
                st["unread"] += 1
                continue
            pkgs = [x for x in inner if not is_link(x) and os.path.isdir(x)]
        else:
            pkgs = [p]
        for pkg in pkgs:
            if b.spent():
                return
            if owned(pkg):
                st["owned"] += 1
                continue
            got = _package_json(os.path.join(pkg, "package.json"))
            if got:
                out[("npm", *got, pkg)] = None
            else:
                st["unread"] += 1
            sub = os.path.join(pkg, "node_modules")
            if depth < NPM_MAX_DEPTH and os.path.isdir(sub) and not is_link(sub):
                _npm_dir(sub, out, owned, b, st, depth + 1)


def _app_dirs(roots, b, mounts, missing, known):
    """site-packages and node_modules folders: the well-known ones, and any within APP_MAX_DEPTH of a configured root (a venv, a project)."""
    py_globs, npm_globs = known or ((PY_ROOTS_NT, NPM_ROOTS_NT) if os.name == "nt" else (PY_ROOTS, NPM_ROOTS))
    py =[p for g in py_globs for p in sorted(glob.glob(g)) if os.path.isdir(p) and not is_link(p)]
    nm = [p for g in npm_globs for p in sorted(glob.glob(g)) if os.path.isdir(p) and not is_link(p)]
    for root in roots:
        if not os.path.isdir(root):
            missing.append(f"{root[-120:]}: not a folder")
            continue
        top = os.path.basename(root.rstrip("\\/"))
        if top in ("site-packages", "dist-packages", "node_modules"):  # the root is itself an install folder
            (nm if top == "node_modules" else py).append(root)
            continue
        base, devs = os.path.abspath(root).rstrip("\\/").count(os.sep), set()
        for d, dirs, _ in os.walk(root, followlinks=False):
            if b.spent() or JAR_SKIP.match(d) or d in mounts or d.count(os.sep) - base >= APP_MAX_DEPTH or _seen_filesystem(d, devs, d == root):
                dirs[:] = []
                continue
            keep = []
            for x in dirs:
                p = os.path.join(d, x)
                if is_link(p) or x in (".git", "__pycache__"):
                    continue
                if x in ("site-packages", "dist-packages"):
                    py.append(p)
                elif x == "node_modules":
                    nm.append(p)
                else:
                    keep.append(x)
            dirs[:] = keep
    return list(dict.fromkeys(py)), list(dict.fromkeys(nm))


def scan_apps(roots, owned=lambda p: False, problems=(), seconds=APP_MAX_SECONDS, entries=APP_MAX_ENTRIES, max_packages=APP_MAX_PACKAGES,
              mounts=None, known=None):
    """Return packages, Python source line, npm source line and summary for metadata scans.

    roots is a sequence of extra paths. owned(path) excludes known OS-owned metadata.
    problems supplies shared warning strings. seconds/entries share one discovery/scan budget,
    default 120/300000. max_packages defaults to 20000 and caps the returned sorted list.
    The package threshold is checked after a folder, not each install. Internal work can exceed
    it. mounts=None uses net_mounts. known is a pair of Python/npm glob sequences or defaults.
    Recognized/default or direct install-folder roots can bypass discovery walk exclusions.
    Extra-root discovery depth is eight. Nested node_modules depth uses NPM_MAX_DEPTH=6.
    Metadata reads, directory listing and callbacks are not hard wall-clock bounded.
    Return source lines using retained package counts, unread counts, budget stops and shared
    problems. Summary reports owned/folders/entries/seconds and at most 20 root labels.
    Do not execute discovered application code, write host files or upload. Callback/type,
    recursion and unexpected filesystem errors can propagate. Inputs are not mutated.
    """
    b, missing = _Budget(seconds, entries), [*problems]
    py_dirs, npm_dirs = _app_dirs(roots, b, net_mounts() if mounts is None else mounts, missing, known)
    out, st, stopped = {}, {"PyPI": {"unread": 0, "owned": 0}, "npm": {"unread": 0, "owned": 0}}, {}
    for eco, dirs, scan in (("PyPI", py_dirs, _python_dir), ("npm", npm_dirs, _npm_dir)):
        for d in dirs:
            if b.stopped:
                break
            scan(d, out, owned, b, st[eco])
            if len(out) > max_packages:
                b.stopped = f"stopped at {max_packages} installs (budget)"
        stopped[eco] = b.stopped  # where it stopped: what was read in full before that stays ok
    pkgs = [{"ecosystem": e, "name": n, "version": v, "source": _where(w)} for e, n, v, w in sorted(out)][:max_packages]
    lines = [_app_line(sum(p["ecosystem"] == e for p in pkgs), st[e]["unread"], stopped[e], missing) for e in ("PyPI", "npm")]
    return pkgs, *lines, {"owned": st["PyPI"]["owned"] + st["npm"]["owned"], "folders": len(py_dirs) + len(npm_dirs), "entries": b.n,
                          "seconds": int(time.time() - b.start), "roots": [r[-300:] for r in roots[:20]]}


# ---- doctor: setup diagnostics without repairs or agent-key upload ----------------
MAX_CLOCK_SKEW = 300  # seconds
PS_DOCTOR_TASKS = "Get-ScheduledTask | Where-Object TaskName -like 'Nimstead *' | ForEach-Object { $_.TaskName + '|' + $_.State }"
PS_DOCTOR_WU = "$s = Get-Service -Name wuauserv -ErrorAction Stop; $s.Status.ToString() + '|' + $s.StartType"
# SIDs only: names like Administratoren are translated (DECISIONS 68). Owner, whether inheritance is off, then who is allowed
PS_DOCTOR_ACL = r"""
$a = Get-Acl -LiteralPath %DIR% -ErrorAction Stop
$a.GetOwner([Security.Principal.SecurityIdentifier]).Value
$a.AreAccessRulesProtected
$a.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object AccessControlType -eq 'Allow' | ForEach-Object { $_.IdentityReference.Value }
"""


class _DoctorFail(Exception):
    def __init__(self, problem, fix):
        super().__init__(problem)
        self.fix = fix


def _read_config():
    with open(config_path()) as f:
        return json.load(f)


def _server_reply(url):
    """(HTTP status, Date header) from a GET that carries no key. Any answer proves the server is there."""
    try:
        with _opener.open(urllib.request.Request(url), timeout=15) as r:
            return r.status, r.headers.get("Date")
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("Date")


def doctor(insecure_http=False, run=sh, read=_read_config, fetch=_server_reply, connect=socket.create_connection, now=time.time,
           disk=free_bytes, exists=os.path.exists, windows=None, state_dir=None, systemd=None, version=None):
    """Print diagnostic results and return 1 if a check fails, otherwise 0.

    insecure_http permits the local-development HTTP health check. run accepts command argv
    and runner keywords. read() supplies a config dictionary. fetch(url) returns status/Date.
    connect(address,timeout) returns a closable socket. now() supplies epoch seconds. disk(path)
    returns free bytes and exists(path) checks paths. Defaults use local tools/files/network.
    windows selects Windows checks, otherwise os.name decides. state_dir overrides the state
    folder. systemd overrides detection. version overrides the runtime major/minor sequence.
    Check config readability, selected proxy, health, clock, schedule, disk and runtime. Windows
    adds ACL and Update-service checks. A missing systemd environment skips cron verification.
    Print per-check exceptions and continue. Do not repair state, send an agent key or write
    an agent log. Process proxy selection and network/read commands still occur. Injected
    callbacks control their own side effects. Success does not authenticate the saved key
    or prove inventory, update, scheduling execution or remediation success.
    """
    windows = os.name == "nt" if windows is None else windows
    state = state_dir or (os.path.dirname(WIN_STATE) if windows else "/var/lib/nimstead")
    as_admin = "Administrator" if windows else "root"
    cfg, date = None, None

    def need_config():
        if cfg is None:
            raise _DoctorFail("not checked: no readable config", "Fix the config check first.")

    def config():
        nonlocal cfg
        try:
            cfg = read()
        except (OSError, ValueError) as e:
            raise _DoctorFail(f"cannot read {config_path()}: {e}",
                              f"Run this as {as_admin}; if it still fails, rerun the install command from Add a machine.") from None
        return config_path()

    def proxy():
        need_config()
        try:
            url = use_proxy(cfg.get("proxy"), run)
        except AgentError as e:
            raise _DoctorFail(str(e), "Rerun enroll with --proxy http://host:port.") from None
        if not url:
            return "no explicit proxy selected. Environment or existing process settings can still apply"
        u = urllib.parse.urlsplit(url)
        try:
            connect((u.hostname, u.port or (443 if u.scheme == "https" else 80)), 10).close()
        except (OSError, ValueError) as e:
            raise _DoctorFail(f"cannot connect to {url}: {e}", "Check the proxy is running and this machine's firewall allows it.") from None
        return url

    def server():
        nonlocal date
        need_config()
        s = str(cfg.get("server"))
        if not s.startswith("https://") and not (insecure_http and s.startswith("http://")):
            raise _DoctorFail(f"{s} is not HTTPS", "Put the server behind HTTPS (docs/install.md), or add --insecure-http for local dev only.")
        if _proxy and not s.startswith("https://"):
            raise _DoctorFail("a plain-http server is refused through a proxy", "Put the server behind HTTPS (docs/install.md).")
        try:
            status, date = fetch(s.rstrip("/") + "/api/health")
        except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException) as e:
            raise _DoctorFail(f"cannot reach {s}: {e}", "Check DNS, the firewall, the proxy and the server's certificate from this machine.") from None
        if status != 200:
            raise _DoctorFail(f"{s} answered HTTP {status}", "Check the server address and that the server is healthy; agents don't follow redirects.")
        return s

    def clock():
        parsed = email.utils.parsedate_tz(date) if date else None
        if not parsed:
            raise _DoctorFail("not checked: no usable Date header from the server", "Fix the server check first; a reverse proxy must not remove Date.")
        skew = now() - email.utils.mktime_tz(parsed)
        if abs(skew) > MAX_CLOCK_SKEW:
            sync = "w32tm /resync" if windows else "sntp -sS time.apple.com" if MACOS else "timedatectl set-ntp true"
            raise _DoctorFail(f"this machine is {int(abs(skew))} seconds {'ahead of' if skew > 0 else 'behind'} the server", f"Set the time: {sync}.")
        return f"within {int(abs(skew))} seconds of the server"

    def tasks():
        jobs = bool(cfg and cfg.get("allow_remediation"))
        if MACOS and not windows:
            return mac_schedule_check(run)
        if windows:
            rc, out = ps(run, PS_DOCTOR_TASKS)
            if rc != 0:
                raise _DoctorFail(f"cannot list scheduled tasks: {out.strip()[-200:]}", f"Run this as {as_admin}.")
            found = dict(line.strip().rsplit("|", 1) for line in out.splitlines() if "|" in line)
            names = ["Nimstead agent", *(["Nimstead jobs"] if jobs else [])]
            bad = [n for n in names if found.get(n, "Disabled") == "Disabled"]  # State's names aren't translated
        else:
            on_systemd = (bool(shutil.which("systemctl")) and os.path.isdir("/run/systemd/system")) if systemd is None else systemd
            if not on_systemd:
                return "no systemd here: a cron schedule isn't checked"
            names = ["nimstead-agent.timer", *(["nimstead-agent-jobs.timer"] if jobs else [])]
            bad = [n for n in names if run(["systemctl", "is-enabled", n])[0] != 0]
        if bad:
            raise _DoctorFail(f"missing or disabled: {', '.join(bad)}", f"Run `nimstead_agent.py schedule` as {as_admin}.")
        return ", ".join(names)

    def folder_acl():
        fix = "Run `nimstead_agent.py report` as Administrator: every run locks the folder again."
        if is_link(state):
            raise _DoctorFail(f"{state} is a link", fix)
        rc, out = ps(run, PS_DOCTOR_ACL.replace("%DIR%", _ps_quote(state)))
        lines = [line.strip() for line in out.splitlines() if line.strip()]
        if rc != 0 or len(lines) < 2:
            raise _DoctorFail(f"cannot read {state}: {out.strip()[-200:]}", f"Run this as Administrator; if {state} is missing, rerun the install command.")
        owner, protected, *allowed = lines
        others = sorted(set(allowed) - TRUSTED_OWNERS)
        if owner not in TRUSTED_OWNERS or protected != "True" or others:
            raise _DoctorFail(f"{state} is open: owner {owner}, inheritance off: {protected}, also allowed: {', '.join(others) or 'nobody'}", fix)
        return f"{state}: only SYSTEM and Administrators"

    def windows_update():
        rc, out = ps(run, PS_DOCTOR_WU)
        parts = out.strip().rsplit("|", 1)
        if rc != 0 or len(parts) != 2:
            raise _DoctorFail(f"cannot read the service: {out.strip()[-200:]}", "Run this as Administrator; Windows fixes need the service wuauserv.")
        if parts[1] == "Disabled":  # stopped is normal: it starts on demand and stops itself when idle
            raise _DoctorFail("the service wuauserv is disabled", "Run: Set-Service wuauserv -StartupType Manual (and check no policy disables it).")
        return f"{parts[0]}, start type {parts[1]}"

    def free_disk():
        free = disk(state)
        if free < MIN_FREE_BYTES:
            raise _DoctorFail(f"{free // 2**20} MiB free for {state}; fixes need {MIN_FREE_BYTES // 2**20} MiB", "Free up space on that disk.")
        return f"{free // 2**20} MiB free"

    def runtime():
        exe = (cfg or {}).get("python") or sys.executable
        have = version or sys.version_info[:2]
        reinstall = "Rerun the install command: on Windows it brings its own Python."
        if tuple(have) < (3, 9):
            raise _DoctorFail(f"Python {have[0]}.{have[1]} is older than 3.9", reinstall)
        if not exists(exe):
            raise _DoctorFail(f"{exe} doesn't exist", reinstall)
        if windows and not _in_program_files(exe):
            raise _DoctorFail(f"{exe} isn't under Program Files, so other users may be able to change what SYSTEM runs", reinstall)
        return f"agent {AGENT_VERSION} on Python {have[0]}.{have[1]}: {exe}"

    checks = [("config", config), ("proxy", proxy), ("server", server), ("clock", clock), ("schedule", tasks),
              *([("state folder", folder_acl), ("Windows Update", windows_update)] if windows else []),
              ("disk", free_disk), ("runtime", runtime)]
    failed = 0
    for name, check in checks:
        try:
            print(f"ok    {name}: {check()}")
        except _DoctorFail as e:
            failed += 1
            print(f"FAIL  {name}: {e}. Fix: {e.fix}")
        except Exception as e:  # a check that can't run is a failure, and the others still run
            failed += 1
            print(f"FAIL  {name}: could not check: {e!r}. Fix: Run this as {as_admin}; if it persists, report it with this line.")
    print(f"{failed} of {len(checks)} checks failed" if failed else f"all {len(checks)} checks passed")
    print(f"log: {LOG_PATH}")
    return 1 if failed else 0


def _update_then_rerun(a, argv):
    """Self-update before a report/remediate run. After an update, run the same command with the new agent and return
    its exit code; otherwise None and this agent carries on."""
    global _update_error
    cfg = load_config()
    try:
        with run_lock():
            new, _update_error = self_update(cfg, a.insecure_http)
    except AgentError:  # another run (e.g. the 15-minute job poll) holds the lock: update next time
        return None
    if _update_error:
        print(f"nimstead-agent: warning: {_update_error}", file=sys.stderr)
        log_event(f"warning: {_update_error}")
    if not new:
        return None
    print(f"updated nimstead-agent {AGENT_VERSION} -> {new}", flush=True)  # before the new agent's own output
    log_event(f"updated {AGENT_VERSION} -> {new}")
    args = list(sys.argv[1:] if argv is None else argv)
    new_agent = [sys.executable, *(["-I"] if sys.flags.isolated else []), os.path.abspath(__file__), "--no-self-update"]
    if "schedule_version" in cfg:  # installed with a schedule: the new agent re-applies it if its units changed
        subprocess.call([*new_agent, "schedule", "--if-changed"])
    return subprocess.call([*new_agent, *args])


def main(argv=None):
    """Run CLI arguments argv, or sys.argv[1:] when None, and return a normal command status.

    Commands select collection, enrolment, reporting, scheduling, updates and host changes.
    AgentError inside dispatch prints an error and returns 1. Selected job/problem outcomes
    return 2. Argparse SystemExit and unexpected errors can propagate. Logging records normal
    completion or unexpected Exception where enabled, then finally disables the logging flag.
    This does not imply every command or failure writes a log. See agent-cli.md for scope.
    """
    global _log_on
    try:
        rc = _main(argv)
        log_event(f"run end: exit {rc}")
        return rc
    except Exception as e:  # leave a trace of what stopped the run, then fail as before
        log_event(f"run crashed: {e!r}")
        raise
    finally:
        _log_on = False


def app_flags(p):
    """Add scan-apps and repeatable app-root arguments to parser p in place; return None.

    p is an argparse-compatible parser. Existing-option conflicts and parser errors propagate.
    This helper defines options only. It does not inspect roots or enable collection.
    """
    p.add_argument("--scan-apps", action="store_true",
                   help="also read Python and npm packages' own metadata (site-packages, node_modules) in the usual install folders "
                        "and under each --app-root, with a 2-minute soft budget")
    p.add_argument("--app-root", action="append", default=[], metavar="DIR",
                   help="with --scan-apps: a folder holding virtualenvs or projects, searched 8 levels deep (repeatable)")


def app_roots(a):
    """Return absolute paths for the first 20 app_root strings in argparse Namespace a.

    Require scan_apps when app_root is nonempty, otherwise raise AgentError. Extra roots are
    silently omitted. Do not expand tildes, check existence or deduplicate. Current-directory
    and malformed-namespace/path errors can propagate. No filesystem writes occur.
    """
    if a.app_root and not a.scan_apps:
        raise AgentError("--app-root needs --scan-apps")
    return [os.path.abspath(r) for r in a.app_root[:20]]


def _report(cfg, insecure_http, lock):
    """Send what this host reports every 6 hours: its inventory, containers, network checks and the domain's computers.
    lock is held from collecting the inventory until it is sent: a fix finishing in between would be judged by the packages
    from before it. The containers, up to CONTAINER_SECONDS of reading, are read without it."""
    ctr, line = None, {"state": "off", "count": 0, **({"error": "not read on macOS"} if MACOS else {})}  # Linux only (V1)
    if os.name != "nt" and not MACOS and cfg.get("containers", True):  # before the inventory, whose collection document says how far it got
        ctr = safe_containers(apps=cfg.get("container_apps", True))
        line = ctr.pop("line")
    with lock:
        inv = inventory(cfg)
        if (MACOS or os.name != "nt") and isinstance((inv.get("collection") or {}).get("sources"), dict):
            inv["collection"]["sources"]["containers"] = line
        post(cfg["server"], "/api/agent/inventory", with_link(inv, cfg["server"], insecure_http), insecure_http, cfg["agent_key"])
    print(f"reported {len(inv['packages'])} packages")
    log_event(f"reported {len(inv['packages'])} packages")
    # after the inventory: a refusal here never costs the host's own report. Nothing read, nothing listed (not root, every
    # runtime failing) would change nothing on the server; the inventory's collection line already says why
    if ctr is not None and (ctr["images"] or ctr["complete"] or ctr["listed"]):
        n = sum(len(i["containers"]) for i in ctr["images"])
        try:
            post(cfg["server"], "/api/agent/containers", ctr, insecure_http, cfg["agent_key"])
            print(f"reported {n} containers in {len(ctr['images'])} images")
            log_event(f"reported {n} containers in {len(ctr['images'])} images" + (f" ({ctr['error']})" if ctr["error"] else ""))
        except AgentError as e:
            if not str(e).startswith("server returned 404"):  # a server older than 0.10.0 doesn't take them: nothing to say
                print(f"nimstead-agent: containers not sent: {e}", file=sys.stderr)
                log_event(f"containers not sent: {e}")
    if cfg.get("network_checks") and inv.get("neighbours"):  # local opt-in only (DECISIONS 129): the agent picks every target
        checked = network_checks(inv["neighbours"]["seen"])
        try:
            post(cfg["server"], "/api/agent/network-checks", checked, insecure_http, cfg["agent_key"])
            print(f"checked {len(checked['devices'])} devices on this machine's networks")
            log_event(f"checked {len(checked['devices'])} devices: {', '.join(d['ip'] for d in checked['devices'])}")
        except AgentError as e:  # the inventory went through: say why the checks didn't
            print(f"nimstead-agent: network checks not sent: {e}", file=sys.stderr)
            log_event(f"network checks not sent: {e}")
    if cfg.get("ad_discovery") and os.name == "nt":  # local opt-in only: which domain computers have no agent
        d = ad_computers()
        try:
            post(cfg["server"], "/api/agent/directory", d, insecure_http, cfg["agent_key"])
            print(f"reported {len(d['computers'])} computers from {d['domain']}")
        except AgentError as e:  # the inventory went through: say why the list didn't (an admin chooses the source, DECISIONS 102)
            print(f"nimstead-agent: directory not sent: {e}", file=sys.stderr)
            log_event(f"directory not sent: {e}")


def _main(argv):
    global _log_on
    if MACOS:  # sudo on a Mac keeps the caller's PATH (/usr/local/bin first, a Homebrew user's): only the system's tools as root
        os.environ["PATH"] = "/usr/bin:/bin:/usr/sbin:/sbin"
    ap = argparse.ArgumentParser(prog="nimstead-agent")
    ap.add_argument("--insecure-http", action="store_true", help="allow plain http (local dev only)")
    ap.add_argument("--no-self-update", action="store_true", help="skip the signed self-update check for this run")
    sub = ap.add_subparsers(dest="cmd", required=True)
    en = sub.add_parser("enroll")
    en.add_argument("--server", required=True)
    en.add_argument("--token", default=os.environ.get("NIMSTEAD_TOKEN"),
                    help="enrolment token (or set NIMSTEAD_TOKEN, which keeps it out of the process list)")
    en.add_argument("--allow-remediation", action="store_true",
                    help="let this host run approved package upgrades (local opt-in; the server cannot enable it)")
    en.add_argument("--allow-network-checks", action="store_true",
                    help="after each report, check up to 32 devices from this machine's own neighbour table on its own private "
                         "subnets with fixed read-only checks (local opt-in; the server cannot enable it or choose targets)")
    en.add_argument("--windows-update-source", choices=("default", "microsoft"), default="default",
                    help="Windows: where fixes are searched for; 'microsoft' bypasses WSUS for Nimstead's jobs (local choice)")
    en.add_argument("--ad-discovery", action="store_true",
                    help="Windows, domain member: also report the domain's enabled computers, to list those with no agent")
    en.add_argument("--scan-jars", action="store_true",
                    help="also look for Java libraries (jar/war/ear) on local disks at each report, with a 5-minute soft budget")
    en.add_argument("--no-containers", action="store_true",
                    help="Linux: don't read the packages inside this host's running Docker, Podman and Kubernetes (containerd, CRI-O) containers "
                         "(default: read them at each report; local choice, the server cannot turn it back on)")
    en.add_argument("--no-runtime", action="store_true",
                    help="Linux: don't read which packages running programs have loaded, which listen on the network and which run "
                         "a replaced copy (default: read them at each report; local choice, the server cannot turn it back on)")
    en.add_argument("--no-paths", action="store_true",
                    help="Linux: don't read sshd's settings, accounts and sudo, files root runs, SSH key fingerprints held and trusted, "
                         "credential files present, or this machine's addresses and private-range peers, which attack paths use "
                         "(default: read them at each report; key contents never leave the machine; local choice, the server cannot turn it back on)")
    en.add_argument("--no-container-apps", action="store_true",
                    help="Linux: read only the OS packages inside containers, not the Python, npm, Java and Go packages their "
                         "images added (default: read both; local choice, the server cannot turn it back on)")
    app_flags(en)
    en.add_argument("--no-auto-update", action="store_true",
                    help="never replace this agent with newer signed releases (default: update automatically)")
    en.add_argument("--proxy", help="send all traffic to the server through this proxy (http://host:port); "
                    "default: the machine's WinHTTP proxy on Windows, if set")
    en.add_argument("--channel", choices=CHANNELS, default="stable",
                    help="least proven signed releases this agent takes (the installer passes its server's channel)")
    sub.add_parser("report")
    co = sub.add_parser("collect", help="print this host's inventory; the opt-in scans run only if named here")
    co.add_argument("--scan-jars", action="store_true", help="include Java libraries on local disks")
    app_flags(co)
    sub.add_parser("doctor", help="check this host's setup without repairs or agent-key upload")
    sr = sub.add_parser("scan-remote", help="Windows: scan other hosts with no agent, over PowerShell remoting, as you (no stored credentials)")
    sr.add_argument("--server", help="report here; NIMSTEAD_TOKEN enrols hosts the first time")
    sr.add_argument("--print", action="store_true", dest="print_only", help="print each host's inventory instead of reporting it")
    sr.add_argument("hosts", nargs="+")
    rm = sub.add_parser("remediate", help="run approved remediation jobs, then re-report inventory")
    rm.add_argument("--if-jobs", action="store_true", help="re-report inventory only if a job ran (the 15-minute poll)")
    un = sub.add_parser("uninstall", help="remove the agent, its schedule, key and saved state from this host")
    un.add_argument("--yes", action="store_true", help="confirm")
    sc = sub.add_parser("schedule", help="install or update this host's systemd timers / scheduled tasks")
    sc.add_argument("--if-changed", action="store_true", help="only if this agent's schedule differs from the installed one")
    rj = sub.add_parser("run-job", help="run one JSON job from stdin without Assure API reporting (manager commands can use network; sandbox testing)")
    rj.add_argument("--yes", action="store_true", help="confirm: this changes installed packages on this host")
    sub.add_parser("resume-job", help="Windows: continue the pending job after reboot without Assure API reporting")
    vr = sub.add_parser("verify-release", help="check a release manifest's signature against the pinned keys; print it if valid")
    vr.add_argument("manifest")
    vr.add_argument("sig")
    vr.add_argument("--slh-sig", help="the release.json.slh-dsa.sig file: required once this agent pins an SLH-DSA key")
    rj.add_argument("--fail-after-apply", action="store_true", help="sandbox testing: force a failure after the change to exercise rollback")
    a = ap.parse_args(argv)
    failed = 1
    try:
        if os.name == "nt" and a.cmd in ("report", "remediate", "resume-job", "schedule", "uninstall"):  # before reading anything from the folder
            secure_windows_dir()
        if a.cmd in LOGGED_COMMANDS:
            _log_on = True
            log_event(f"run start: {a.cmd}, agent {AGENT_VERSION}")
        if a.cmd == "collect":
            print(json.dumps({**with_access(with_runtime(with_apps(collect(), {"scan_jars": a.scan_jars, "scan_apps": a.scan_apps, "app_roots": app_roots(a)}), {}), {}),
                              "neighbours": network_view(), **({"containers": safe_containers()} if os.name != "nt" and not MACOS else {})}, indent=2))
        elif a.cmd == "doctor":
            return doctor(a.insecure_http)
        elif a.cmd == "scan-remote":
            if a.print_only:
                for h in a.hosts:
                    print(json.dumps(collect_remote(h)[1]))
                return 0
            if not a.server:
                raise AgentError("--server is required, or --print")
            return 2 if scan_remote(a.server, a.hosts, os.environ.get("NIMSTEAD_TOKEN"), a.insecure_http) else 0
        elif a.cmd == "enroll":
            if not a.token:
                raise AgentError("an enrolment token is required (--token or NIMSTEAD_TOKEN)")
            use_proxy(a.proxy)
            inv = collect()
            body = {"token": a.token, "hostname": socket.gethostname(), "os_name": inv["os_name"], "ecosystem": inv["ecosystem"]}
            res = post(a.server, "/api/agent/enroll", body, a.insecure_http)
            if "agent_key" not in res:
                raise AgentError("enroll response missing agent_key")
            # only the fields we expect from the server, and local choices last: the server can't opt a host in
            cfg = {"asset_id": res.get("asset_id"), "agent_key": res["agent_key"], "server": a.server,
                   "allow_remediation": a.allow_remediation, "network_checks": a.allow_network_checks,
                   "auto_update": not a.no_auto_update, "channel": a.channel, "containers": not a.no_containers, "container_apps": not a.no_container_apps, "runtime": not a.no_runtime, "paths": not a.no_paths,
                   "scan_jars": a.scan_jars, "scan_apps": a.scan_apps, "app_roots": app_roots(a), "ad_discovery": a.ad_discovery,
                   **({"windows_update_source": "microsoft"} if a.windows_update_source == "microsoft" else {}),
                   **({"proxy": a.proxy} if a.proxy else {})}
            print("enrolled as asset {}; config saved to {}".format(res.get("asset_id"), save_config(cfg)))
        elif a.cmd == "uninstall":
            if not a.yes:
                raise AgentError("uninstall removes the agent and its key from this host; pass --yes to confirm")
            for r in uninstall():
                print(f"removed {r}")
            print("Nimstead agent uninstalled. Delete this host on the Assets page to remove its findings, inventory, reports and jobs. Ledger events remain.")
        elif a.cmd == "schedule":
            cfg = load_config()
            if not (a.if_changed and cfg.get("schedule_version") == SCHEDULE_VERSION):
                print(schedule(cfg))
        elif a.cmd == "verify-release":
            slh = None
            if a.slh_sig:
                with open(a.slh_sig) as h:
                    slh = h.read().strip()
            with open(a.manifest, "rb") as f, open(a.sig) as g:
                print(json.dumps(verify_release(f.read(), g.read().strip(), slh_sig_b64=slh)))
        elif a.cmd == "run-job":
            if not a.yes:
                raise AgentError("run-job changes installed packages; pass --yes to confirm")
            job = json.load(sys.stdin)
            if job.get("manager") == "windows":
                res = WinJob(job, fail_after_apply=a.fail_after_apply).advance()
                print(json.dumps(res))
                return 0 if res["outcome"] in ("applied", "pending_reboot") else 2
            j = (WinAppJob if job.get("manager") in WIN_APP_MANAGERS else Job)(job, fail_after_apply=a.fail_after_apply)
            outcome, steps, error = j.execute()
            print(json.dumps({"outcome": outcome, "steps": steps, "error": error, "versions": getattr(j, "result_versions", None)}))
            j.discard_rollback(outcome)
            return 0 if outcome == "applied" else 2
        elif a.cmd == "resume-job":  # Windows: continue a job after the reboot it asked for
            if not os.path.exists(WIN_STATE):
                raise AgentError("no pending job")
            with run_lock():  # the startup run may be advancing the same job
                res = WinJob().advance()
            print(json.dumps(res))
            return 0 if res["outcome"] in ("applied", "pending_reboot", "rolled_back") else 2
        elif a.cmd in ("report", "remediate") and not a.no_self_update and (new := _update_then_rerun(a, argv)) is not None:
            return new
        elif a.cmd == "remediate":
            cfg = load_config()
            if not cfg.get("allow_remediation"):
                raise AgentError("remediation is not enabled on this host (re-enroll with --allow-remediation)")
            with run_lock():
                ran = []
                problems, reboot = run_jobs(cfg["server"], cfg["agent_key"], a.insecure_http, ran=ran)
                if reboot:  # Windows update needs a restart; the startup run resumes the job and reports it
                    when, msg = restart_for_update()
                    print(msg)
                    log_event(msg)
                    return 0
                if ran:  # server verifies the fix; at once, because the full report below can meet a poll holding the lock
                    post(cfg["server"], "/api/agent/inventory", with_link(inventory(cfg), cfg["server"], a.insecure_http), a.insecure_http,
                         cfg["agent_key"])
            if problems:
                failed = 2
            if not a.if_jobs:
                _report(cfg, a.insecure_http, run_lock())
            if problems:
                return failed
        else:
            _report(load_config(), a.insecure_http, contextlib.nullcontext())
    except AgentError as e:
        print(f"nimstead-agent: error: {e}", file=sys.stderr)
        log_event(f"error: {e}")
        return failed
    return 0


if __name__ == "__main__":
    sys.exit(main())
