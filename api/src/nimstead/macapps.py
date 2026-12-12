"""Curated Mac apps (tasks/spec-macos.md M7): an exact bundle identifier onto a curated Windows product's key, so NVD's CPEs
are the same. Their advisories are written again as MacApp rows, from only what a Mac can run (winapps.advisories with
platform="mac"), so Windows matching can't move. The agent embeds BUNDLES and sends nothing else."""

import re
from collections.abc import Callable

from nimstead.versions import appver_parts

ECOSYSTEM = "MacApp"


def _first3(v: str) -> str:
    return ".".join(v.split(".")[:3])


def _acrobat(v: str) -> str:
    return "" if re.fullmatch(r"\d+\.\d+\.3\d{4}", v) else v  # the classic track (24.001.30356): refused, as on Windows


# bundle identifier -> (curated key, CFBundleShortVersionString -> NVD-style version). Kept to the products
# sandbox/macapps_candidates.py found with a Mac build and NVD data a Mac can match.
APPS: dict[str, tuple[str, Callable[[str], str]]] = {
    "com.google.Chrome": ("google:chrome", str),
    "org.mozilla.firefox": ("mozilla:firefox", str),  # "<version>esr" (the agent's, from the bundle's update channel) is ESR's
    "org.mozilla.thunderbird": ("mozilla:thunderbird", lambda v: re.sub(r"(?i)\s*esr$", "", v)),
    "org.videolan.vlc": ("videolan:vlc_media_player", str),
    "us.zoom.xos": ("zoom:workplace_desktop", str),
    "com.adobe.Reader": ("adobe:acrobat_reader", str),
    "com.adobe.Acrobat.Pro": ("adobe:acrobat_dc", _acrobat),
    "org.wireshark.Wireshark": ("wireshark:wireshark", str),
    "com.operasoftware.Opera": ("opera:opera_browser", str),
    "org.libreoffice.script": ("libreoffice:libreoffice", _first3),  # 24.8.3.2 = release 24.8.3, build 2
    "com.teamviewer.TeamViewer": ("teamviewer:teamviewer", str),
    "com.philandro.anydesk": ("anydesk:anydesk", str),
    "com.docker.docker": ("docker:desktop", str),
    "org.virtualbox.app.VirtualBox": ("oracle:vm_virtualbox", str),
    "com.jetbrains.intellij": ("jetbrains:intellij_idea", str),
    "com.jetbrains.intellij.ce": ("jetbrains:intellij_idea", str),
    "com.jetbrains.pycharm": ("jetbrains:pycharm", str),
    "com.jetbrains.pycharm.ce": ("jetbrains:pycharm", str),
    "com.jetbrains.WebStorm": ("jetbrains:webstorm", str),
    "com.jetbrains.goland": ("jetbrains:goland", str),
    "com.jetbrains.PhpStorm": ("jetbrains:phpstorm", str),
    "com.jetbrains.CLion": ("jetbrains:clion", str),
    "com.jetbrains.datagrip": ("jetbrains:datagrip", str),
    "com.jetbrains.rider": ("jetbrains:rider", str),
    "com.todesktop.230313mzl4w4u92": ("anysphere:cursor", str),
    "net.kovidgoyal.calibre": ("calibre-ebook:calibre", str),
    "de.filezilla": ("filezilla-project:filezilla_client", str),
    "com.nextcloud.desktopclient": ("nextcloud:desktop", _first3),
    "org.qbittorrent.qBittorrent": ("qbittorrent:qbittorrent", str),
    "com.hnc.Discord": ("discord:discord", str),
    "com.torusknot.SourceTreeNotMAS": ("atlassian:sourcetree", str),
    "com.postmanlabs.mac": ("postman:postman", str),
    "com.mattermost.desktop": ("mattermost:mattermost_desktop", str),
    "net.cozic.joplin-desktop": ("joplin_project:joplin", str),
    "org.inkscape.Inkscape": ("inkscape:inkscape", str),
    "com.paloaltonetworks.GlobalProtect.client": ("paloaltonetworks:globalprotect", str),
}
ESR = {"org.mozilla.firefox": "mozilla:firefox_esr"}
BUNDLES = frozenset(APPS)
KEYS = frozenset({k for k, _ in APPS.values()} | set(ESR.values()))
# how far each rule was proven on a real Mac, on W13's scale: "real name" is seen with its version on a real Mac (GitHub's
# hosted Macs, tests/fixtures/macos/runner-*/apps.tsv) with no upgrade seen yet; "pattern" is its published bundle identifier alone
SEEN = {"google:chrome": "runner-arm64/apps.tsv", "mozilla:firefox": "runner-arm64/apps.tsv"}


def identify(bundle: str, version: str) -> tuple[str, str | None] | None:
    """(curated key, NVD-style version) for an exact bundle identifier, the version None when it can't be read (refused, never
    guessed: that app is undetermined), or None when the bundle isn't curated."""
    if bundle not in APPS:
        return None
    key, norm = APPS[bundle]
    v = version.strip()
    if bundle in ESR and re.search(r"(?i)esr$", v):
        key, v = ESR[bundle], re.sub(r"(?i)\s*esr$", "", v)
    try:
        v = norm(v)
        appver_parts(v)
    except (ValueError, IndexError):
        return key, None
    return key, v


def evidence(key: str) -> str:
    """How a key's rule was proven: "real name" when it was seen on a real Mac with its version, else "pattern"."""
    return "real name" if key in SEEN else "pattern"
