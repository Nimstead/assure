"""Real-world risk scoring with a plain-English reason for every score.

Order of evidence: known exploitation (CISA KEV) is a hard override, then
probability of exploitation (FIRST EPSS), then impact (CVSS), adjusted by
what the asset is (criticality, internet exposure) and whether a fix exists.
"""

from dataclasses import dataclass, field
from functools import lru_cache

from cvss import CVSS3, CVSS4

CRITICALITY = {"low": 0.6, "medium": 0.8, "high": 1.0, "critical": 1.15}
# Vendors' own rating words, most severe first: Microsoft's and the Red Hat family's (critical, important, moderate, low),
# Ubuntu's priority (critical, high, medium, low, negligible) and Debian's urgency (unimportant). The words every vendor
# rated a real feed with on 2026-12-17 (tasks/todo-release-clock-2.md, T1). A word not listed is no rating read.
VENDOR_WORDS = ("critical", "important", "high", "moderate", "medium", "low", "negligible", "unimportant")
# ponytail: hand-tuned weights; calibrate against real remediation outcomes once we have them


def vendor_word(words) -> str | None:
    """Return the most severe known vendor rating word among words (any case, None allowed), or None where none is known."""
    known = {str(w).strip().lower() for w in words if w} & set(VENDOR_WORDS)
    return min(known, key=VENDOR_WORDS.index, default=None)


@dataclass
class Risk:
    """Risk result: integer score from 0 to 100, priority label, and plain-text reasons.

    This is a data container; its constructor does not enforce those bounds."""
    score: int  # 0-100
    priority: str  # fix-now | next | planned | low
    reasons: list[str] = field(default_factory=list)


@lru_cache(maxsize=65536)  # a rescan pass scores the same few thousand vectors once per finding
def _vector_score(kind: str, vector: str):
    try:
        if kind == "CVSS_V3":
            return CVSS3(vector).scores()[0]
        if kind == "CVSS_V4":
            return CVSS4(vector).base_score
    except Exception:  # noqa: S110 — malformed vector in feed: ignore that vector only
        pass
    return None


def cvss_base(severity: list[dict] | None) -> float | None:
    """Return the highest supported CVSS base score from OSV severity dictionaries, or None.

    severity is a list of dictionaries with type and score keys, or None. Only CVSS_V3 and
    CVSS_V4 string vectors are evaluated. Missing, unsupported and malformed vectors are
    ignored; malformed list-entry structures can raise AttributeError."""
    scores = [v for s in severity or [] if isinstance(s.get("score"), str)
              and (v := _vector_score(s.get("type"), s["score"])) is not None]
    return float(max(scores)) if scores else None


# CVRF component tags (DECISIONS 51) -> the Windows Server roles or client optional features that expose them. A tag
# not listed here changes nothing; the finding stays open either way (plan decision 6: the build is still vulnerable).
ROLE_TAGS = {
    "Role: DNS Server": ("DNS",), "Windows DHCP Server": ("DHCP",),
    "Windows Routing and Remote Access Service (RRAS)": ("RemoteAccess", "Routing", "DirectAccess-VPN"),
    "Windows Hyper-V": ("Hyper-V", "Microsoft-Hyper-V", "Microsoft-Hyper-V-All"),
    "Windows Message Queuing Queue Manager": ("MSMQ", "MSMQ-Server", "MSMQ-Container"),
    "Remote Desktop Gateway Service": ("RDS-Gateway",), "Network Policy Server (NPS)": ("NPAS",),
    "Active Directory Federation Services (AD FS)": ("ADFS-Federation",), "Active Directory Domain Services": ("AD-Domain-Services",),
    "WebDAV": ("Web-DAV-Publishing", "IIS-WebDAV"), "Windows Subsystem for Linux": ("Microsoft-Windows-Subsystem-Linux",),
}
PRIORITY = [(75, "fix-now"), (50, "next"), (25, "planned"), (0, "low")]


def _tier(s: int) -> str:
    return next(p for t, p in PRIORITY if s >= t)


def _av(vector) -> str | None:
    return next((part[3:] for part in str(vector).split("/") if part.startswith("AV:") and part[3:] in ("N", "A", "L", "P")), None)


def attack_vectors(severity: list[dict] | None, nvd: dict[str, str] | None = None, cves: list[str] = ()) -> set[str]:
    """The CVSS attack vectors (N, A, L, P) a finding's flaws are reached by: the advisory's own and NVD's for each of its
    CVEs, together, with "?" for a flaw nobody has scored. One advisory can carry one vector for several CVEs (Rocky's
    RLSAs), so it speaks for them all only when it covers a single CVE (code review: a bundle's network vector once lowered
    a local flaw). Malformed vectors are skipped."""
    own = {v for x in severity or [] if str(x.get("type", "")).startswith("CVSS_V") and (v := _av(x.get("score")))}
    by_cve = {c: v for c in cves if (v := _av((nvd or {}).get(c)))}
    unscored = [c for c in cves if c not in by_cve]
    unknown = not (own or by_cve) or (unscored and (len(cves) > 1 or not own))
    return own | set(by_cve.values()) | ({"?"} if unknown else set())


def context(r: Risk, *, kev: bool, ransomware: bool = False, public_exploit: bool = False, exploit_db: bool = False, msrc: dict | None = None,
            roles: list | None = None, listening: str | None = None, runtime: tuple[str, str | None] | None = None,
            vectors: set[str] | None = None) -> Risk:
    """Return r with additional threat and exposure reasons and an adjusted priority.

    kev, ransomware, public_exploit, and exploit_db are boolean signals. msrc is optional
    Microsoft threat metadata; roles lists installed Windows features; listening is an optional
    exposure explanation. Known exploitation is never reduced for an absent role. runtime is (state, reason) from what runs
    on the host (DECISIONS 161) and vectors the flaws' CVSS attack vectors: a flaw reachable over the network in a package a
    network listener has loaded gains 15; one in native code nothing has loaded for seven days loses a quarter, only when
    every vector is network or adjacent and nothing says it's exploited or has a public exploit. A local flaw is never
    lowered: a local user runs the program themselves.
    Signals are trusted rather than cross-validated. Empty or absent roles do not establish
    that a feature is absent. The input Risk is not mutated; unchanged results reuse it."""
    msrc = msrc or {}
    s, reasons = r.score, list(r.reasons)
    if ransomware:
        reasons.insert(1, "Used in ransomware campaigns (CISA KEV)")
    if msrc.get("exploited") and not kev:
        s = max(s, 90)
        reasons.insert(0, "Exploited in the wild (Microsoft)")
    elif not kev and msrc.get("exploitability") in ("Exploitation More Likely", "Exploitation Detected"):
        s = min(100, s + 10)
        reasons.append(f"Microsoft rates it: {msrc['exploitability']}")
    if public_exploit and not kev:
        s = min(100, s + 10)
        reasons.append("Public exploit (Metasploit module)")
    if exploit_db and not kev:
        s = s if public_exploit else min(100, s + 10)  # a second source is another reason, not more points
        reasons.append("Public exploit (Exploit-DB)")
    if msrc.get("disclosed"):
        reasons.append("Publicly disclosed before the fix")
    feats = ROLE_TAGS.get(msrc.get("tag", ""))
    if feats and isinstance(roles, list) and roles and not kev and not msrc.get("exploited") and not set(feats) & set(roles):
        s = round(s * 0.6)
        reasons.append(f"{msrc['tag'].removeprefix('Role: ')} isn't installed here: lower priority until it is")
    if listening:  # this host's copy of the product is reachable over the network, as read by the agent (DECISIONS 72)
        s = min(100, s + 15) if not kev else s
        reasons.append(listening)
    state, why = runtime or (None, None)
    vectors = vectors or set()
    # "?" is a flaw nobody scored: it may be reached over the network, so a listener raises it, but it never lowers anything
    if state == "listening" and (not vectors - {"?"} or vectors & {"N", "A"}):
        s = min(100, s + 15) if not kev else s
        reasons.append(why)
    elif state in ("listening", "loaded") and why:
        reasons.append(why)
    elif (state == "not_loaded" and vectors and vectors <= {"N", "A"} and not kev and not msrc.get("exploited")
          and not public_exploit and not exploit_db):
        s = round(s * 0.75)
        reasons.append(why)
    if s == r.score and reasons == r.reasons:
        return r
    return Risk(s, "fix-now" if kev or msrc.get("exploited") else _tier(s), reasons)


def score(
    *,
    kev: bool,
    epss: float | None,
    cvss: float | None,
    criticality: str = "medium",
    internet_facing: bool = False,
    fix_available: bool = True,
    likelihood: float | None = None,
    likelihood_reason: str | None = None,
) -> Risk:
    """Return a Risk score and reasons from exploitation, impact, and asset context.

    Args:
        kev (bool): Whether CISA lists known exploitation; forces fix-now and a score of at least 90.
        epss (float | None): Exploitation probability from 0 to 1, or unavailable.
        cvss (float | None): Base impact score from 0 to 10, or unavailable (uses 5).
        criticality (str): low, medium, high, or critical; unknown names use the medium weight.
        internet_facing (bool): Whether the asset is exposed to the internet.
        fix_available (bool): Whether a fix exists; false reduces the raw score. KEV retains its 90-point floor.
        likelihood (float | None): Alternative 0-to-1 estimate when EPSS is absent.
        likelihood_reason (str | None): Explanation for that alternative estimate.

    Inputs are trusted finite internal values; ranges are not validated here. Negative EPSS is unsupported.
    If EPSS and alternative likelihood are absent, the likelihood factor defaults to 0.1.
    Invalid numeric values can propagate arithmetic or rounding errors.

    >>> score(kev=True, epss=None, cvss=None).priority
    'fix-now'"""
    reasons: list[str] = []
    if kev:
        reasons.append("Exploited in the wild (CISA KEV)")
        likelihood = 1.0
    elif epss is not None:
        likelihood = epss**0.5  # spreads the long tail of small probabilities
        if epss >= 0.1:
            reasons.append(f"{epss:.0%} chance of exploitation in 30 days (EPSS)")
    elif likelihood is not None:
        if likelihood_reason:
            reasons.append(likelihood_reason)
    else:
        likelihood = 0.1

    impact = (cvss if cvss is not None else 5.0) / 10
    if cvss is not None and cvss >= 9:
        reasons.append(f"Critical severity (CVSS {cvss:.1f})")

    raw = 0.55 * likelihood + 0.45 * impact
    raw *= CRITICALITY.get(criticality, 0.8)
    raw *= 1.0 if internet_facing else 0.75
    if internet_facing:
        reasons.append("Internet-facing asset")
    if criticality in ("high", "critical"):
        reasons.append(f"Asset criticality: {criticality}")
    if fix_available:
        reasons.append("Fix available")
    else:
        raw *= 0.7
        reasons.append("No fix yet — mitigate or accept")

    s = max(0, min(100, round(raw * 100)))
    if kev:
        s = max(s, 90)
    priority = "fix-now" if kev or s >= 75 else "next" if s >= 50 else "planned" if s >= 25 else "low"
    if not reasons:
        reasons.append("Low likelihood of exploitation")
    return Risk(s, priority, reasons)
