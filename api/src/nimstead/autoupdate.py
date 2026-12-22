"""Whether a Linux host or a Mac installs updates by itself, judged from the agent's read (facts.os_updates, DECISIONS 203):
the counterpart of winconfig's windows-update-off, ecosystem "UpdateConfig". Cyber Essentials asks for automatic updates
"where possible", so the evidence pack names the machines and changes no status.

"off" and "on" are said only of what was read; anything else is "unknown", which opens nothing. A finding closes once the
settings were read and are no longer off; UNREAD leaves it open. Every word returned is written here: nothing a host sends reaches a reason, a page or a prompt.
"""

import re

from nimstead.risk import Risk

ECOSYSTEM = "UpdateConfig"
CHECK = "automatic-updates-off"
ON, OFF = ("enabled", "enabled-runtime"), ("disabled", "masked", "masked-runtime", "not-found")  # systemctl is-enabled
UNREAD = ("unknown", "its settings couldn't be read")
FIX = {"apt": "Install unattended-upgrades and run dpkg-reconfigure -plow unattended-upgrades",
       "dnf": "Install dnf-automatic and run systemctl enable --now dnf-automatic-install.timer",
       "zypper": "Install os-update and run systemctl enable --now os-update.timer (on SLES 15, YaST's Online Update Configuration)",
       "macos": "Turn on every automatic update option in System Settings, General, Software Update, or set them from your MDM"}
# a Mac's switches: the setting's name in the property list, in declarative management's state, and on the screen
MAC = (("AutomaticDownload", "automaticallyDownload", "Download new updates when available"),
       ("AutomaticallyInstallMacOSUpdates", "automaticallyInstallOSUpdates", "Install macOS updates"),
       ("CriticalUpdateInstall", "automaticallyInstallSystemAndSecurityUpdates", "Install Security Responses and system files"))


def _apt(d: dict, timer) -> tuple[str, str]:
    s = d.get("settings")
    if d.get("installed") is False:
        return "off", "unattended-upgrades isn't installed"
    if timer("apt-daily-upgrade.timer") is False:
        return "off", "unattended-upgrades' timer is off"
    if not isinstance(s, dict) or d.get("installed") is not True:
        return UNREAD
    if s.get("enable") == "0" or s.get("upgrade") in (None, "", "0"):  # apt's own default is 0
        return "off", "unattended-upgrades is turned off in apt's settings"
    if s.get("origins") == "none":
        return "off", "unattended-upgrades has no package source to install from"
    if s.get("lists") in (None, "", "0"):
        return "unknown", "unattended-upgrades is on, but apt doesn't refresh its package lists by itself"
    if s.get("origins") != "security":
        return "unknown", "unattended-upgrades is on, but none of its package sources is named as a security one"
    if timer("apt-daily-upgrade.timer") and re.fullmatch(r"always|[1-9]\d{0,5}[smhd]?", str(s["upgrade"])):
        return "on", "unattended-upgrades"
    return UNREAD


def _dnf(d: dict, timer) -> tuple[str, str]:
    names = ("dnf-automatic-install.timer", "dnf-automatic.timer", "dnf-automatic-download.timer", "dnf-automatic-notifyonly.timer")
    install, base, *others = (timer(n) for n in names)
    apply = d.get("apply")
    if install or base and str(apply).lower() in ("yes", "true", "1", "on"):
        return "on", "dnf-automatic"
    if install is None or base is None or base and not isinstance(apply, str):
        return UNREAD
    if base or any(others):
        return "off", "dnf-automatic runs but doesn't install what it finds"
    if all(d["timers"].get(n) == "not-found" for n in names):
        return "off", "dnf-automatic isn't installed"
    return "off", "dnf-automatic's timers are off"


def _zypper(d: dict, timer) -> tuple[str, str]:
    os_update, transactional, yast = timer("os-update.timer"), timer("transactional-update.timer"), d.get("yast")
    if os_update or transactional or yast is True:
        return "on", "os-update" if os_update else "transactional-update" if transactional else "YaST online update"
    if os_update is None or transactional is None or yast not in (None, False):
        return UNREAD
    if yast is False:
        return "off", "YaST's automatic online update is switched off"
    return "off", "no automatic update tool is installed" if {d["timers"].get(n) for n in ("os-update.timer", "transactional-update.timer")} == {"not-found"} \
        else "the automatic update timer is off"


def _macos(d: dict, version) -> tuple[str, str]:
    m = re.match(r"\d{1,3}", version) if isinstance(version, str) else None
    major = int(m[0]) if m else None
    if major is None:
        return UNREAD
    files = [d.get("local"), d.get("managed") if major < 27 else {}]  # macOS 27 removed the profile; its file can be left behind
    ddm = d.get("ddm")

    def switch(key):
        """What the profile, else the Mac's own setting, says: True, False, or None for not set or not readable."""
        value = next((f[key] for f in reversed(files) if isinstance(f, dict) and key in f), None)
        return bool(value) if isinstance(value, (bool, int)) else None
    off, unsure = [], []
    if major < 26 and switch("AutomaticCheckEnabled") is False:  # the older versions' master switch
        off.append("Check for updates")
    for key, declared, label in MAC:
        # 1 is "always on" (NIST's macOS checks); Apple publishes no meaning for the other numbers, so they only cast doubt
        told = ddm.get(declared) if isinstance(ddm, dict) else None
        if isinstance(told, int) and told == 1:
            continue
        value = switch(key)
        if value is False:
            off.append(label)
        elif value is None or isinstance(ddm, dict) and declared in ddm:
            unsure.append(label)
    if not all(isinstance(f, dict) for f in (*files, ddm)):  # a file that is there and unreadable could say otherwise
        return UNREAD
    names = ", ".join(f'"{x}"' for x in off or unsure)
    if off:
        return "off", f"macOS has {names} turned off"
    if unsure:
        return "unknown", f"macOS has {names} not set, or set in a way Apple doesn't document"
    return "on", "macOS Software Update"


def judge(facts: dict) -> tuple[str, str] | None:
    """("on" | "off" | "unknown", how) for a host, or None when the agent sent no such read (Windows, whose policy winconfig
    judges, Alpine, or an older agent). The fact is a host's word: a value of the wrong kind is unread, never an error."""
    d = facts.get("os_updates")
    if not isinstance(d, dict) or not isinstance(d.get("tool"), str) or d["tool"] not in FIX:
        return None
    if d["tool"] == "macos":
        return _macos(d, facts.get("os_version_id"))
    if not isinstance(d.get("timers"), dict):
        return UNREAD

    def timer(name):
        state = d["timers"].get(name)
        return True if state in ON else False if state in OFF else None
    return {"apt": _apt, "dnf": _dnf, "zypper": _zypper}[d["tool"]](d, timer)


def evaluate(facts: dict) -> list[dict]:
    """The finding for a host whose automatic updates are off, or []. Low on Linux, where no distribution but Ubuntu turns
    them on and many teams patch on a schedule; planned on a Mac, where someone turned them off, as with Windows' policy."""
    got = judge(facts)
    if got is None or got[0] != "off":
        return []
    tool = facts["os_updates"]["tool"]
    summary, fix = f"Automatic updates are off: {got[1]}", f"{FIX[tool]}, or make sure another tool deploys updates"
    return [{"package": CHECK, "version": got[1], "vuln_id": f"CFG:{CHECK}", "summary": f"{summary}. {fix}.",
             "risk": Risk(40, "planned", [summary, fix]) if tool == "macos" else Risk(20, "low", [summary, fix])}]
