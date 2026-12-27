"""Match installed packages against OSV advisories.

Low-noise rules:
- Only ECOSYSTEM/SEMVER ranges for the asset's exact ecosystem; never guess
  across ecosystems or with an unknown comparator.
- Distro packages are matched by *source* package name (what Debian, Ubuntu,
  Alpine and RHEL advisories reference), so distro backports are honoured.
- Withdrawn advisories are ignored; duplicate advisories for one CVE
  (e.g. DSA + DEBIAN-CVE) collapse into one finding.
"""

import functools
import logging
import re
from dataclasses import dataclass, field
from datetime import date, datetime

from nimstead.versions import Cmp, comparator_for, sort_key

log = logging.getLogger(__name__)


@functools.lru_cache(maxsize=4096)  # once per distinct case, and bounded: the hourly re-match repeats them all

def clip(text: str, n: int = 200) -> str:
    """Normalize whitespace in text and shorten its prefix to the integer budget n.

    Prefer the last word boundary in the sliced prefix. If no boundary exists, slice the
    word. Truncation appends an ellipsis, so the result can contain n+1 characters.
    n is not range-validated. Results are cached by the original text and n arguments.

    >>> clip('abcdefgh', 5)
    'abcde…'
    """
    text = " ".join(text.split())
    return text if len(text) <= n else text[:n].rsplit(" ", 1)[0].rstrip(",;:") + "…"

def _incomparable(ecosystem: str, name: str, version: str, advisory: str, error: str) -> None:
    log.warning("%s %s %s: not compared with %s (%s), so not matched", ecosystem, name, version, advisory, error)


@dataclass(frozen=True)
class Package:
    """Installed package identity. name and version are strings; source optionally names the distro source package."""
    name: str  # binary/installed name
    version: str
    source: str | None = None  # source package (distros); falls back to name


@dataclass
class Match:
    """One canonical vulnerability match.

    vuln_id is a CVE where available; advisory_ids lists contributing records. fixed is the lowest
    candidate fixing version above the installed version from contributing matched ranges, or None.
    Each advisory contributes its first affected supported range. summary is display text; record
    retains one contributing OSV dictionary for risk and evidence processing."""
    vuln_id: str  # canonical id, CVE where known
    advisory_ids: list[str]
    fixed: str | None  # minimum candidate from contributing matched ranges, or None
    summary: str
    record: dict = field(repr=False)
    released: date | None = None  # the vendor's release date of the fix, where its records give one (scan.vendor_facts)
    vendor_severity: str | None = None  # the vendor's own rating word, lower case
    fix_held: datetime | None = None  # when this server had first held every fix its records name (scan.fix_held)


# OSV files a SUSE notice under each module, extension or support level that ships the package, never under the server name alone.
# They patch one system: in the data of 2026-12-22 no notice gave a package different fixes under two of them.
_SUSE15 = re.compile(r"SUSE:(?:Linux Enterprise .+|Package Hub|Real Time Module) 15 SP(\d+)(?:-LTSS|-ESPOS)?")
_SUSE16 = re.compile(r"SUSE:Linux Enterprise (?:Server(?: for SAP applications)?|High Availability Extension) 16\.(\d+)")


@functools.lru_cache(maxsize=4096)
def normalize_ecosystem(eco: str) -> str:
    """Return the one name that a release's hosts and all its advisories share.

    A trailing Ubuntu LTS component is removed. SUSE Linux Enterprise 15 and 16 product names become
    the server name an agent reports. Other strings are returned unchanged.
    """
    parts = eco.split(":")
    if parts[0] == "Ubuntu" and parts[-1] == "LTS":
        return ":".join(parts[:-1])
    if m := _SUSE15.fullmatch(eco):
        return f"SUSE:Linux Enterprise Server 15 SP{m[1]}"
    if m := _SUSE16.fullmatch(eco):
        return f"SUSE:Linux Enterprise Server 16 SP{m[1]}"
    return eco


def canonical_id(record: dict) -> str:
    """Return the lexically first CVE among record id, aliases, and upstream IDs, otherwise record["id"].

    record is an OSV dictionary with string id and optional string lists aliases/upstream.
    Missing id raises KeyError. Invalid nested ID types can propagate AttributeError or TypeError."""
    ids = [record["id"], *record.get("aliases", []), *record.get("upstream", [])]
    cves = sorted(i for i in ids if i.startswith("CVE-"))
    return cves[0] if cves else record["id"]


def _affected(version: str, events: list[dict], cmp: Cmp) -> bool:
    """OSV spec evaluation of one range's events."""
    key = sort_key(cmp)

    def ev_version(e: dict) -> str:
        return next(iter(e.values()))

    def order(e: dict):
        v = ev_version(e)
        return (0, None) if v == "0" else (1, key(v))

    affected = False
    for e in sorted((e for e in events if "limit" not in e), key=order):
        if "introduced" in e:
            if e["introduced"] == "0" or cmp(version, e["introduced"]) >= 0:
                affected = True
        elif "fixed" in e:
            if cmp(version, e["fixed"]) >= 0:
                affected = False
        elif "last_affected" in e:
            if cmp(version, e["last_affected"]) > 0:
                affected = False
    return affected


def _fixed_above(version: str, events: list[dict], cmp: Cmp) -> str | None:
    fixes = [e["fixed"] for e in events if "fixed" in e and cmp(e["fixed"], version) > 0]
    return min(fixes, key=sort_key(cmp)) if fixes else None


def match_package(pkg: Package, ecosystem: str, records: list[dict]) -> list[Match]:
    """Return deduplicated vulnerability matches for pkg in ecosystem.

    records is a list of OSV dictionaries already selected for the package name. Match the
    source name when present, using the ecosystem comparator. Withdrawn records and unsupported
    comparators are skipped. Version-comparison ValueError is logged and skipped, so an empty
    result alone does not prove the package safe. Malformed OSV structures can propagate
    errors such as KeyError, TypeError, AttributeError or StopIteration. This is not a schema
    validator. The function does not mutate pkg or the source records."""
    cmp = comparator_for(ecosystem)
    if cmp is None:
        return []
    eco = normalize_ecosystem(ecosystem)
    name = pkg.source or pkg.name
    by_id: dict[str, Match] = {}
    for rec in records:
        if rec.get("withdrawn"):
            continue
        for aff in rec.get("affected", []):
            p = aff.get("package", {})
            if p.get("name") != name or normalize_ecosystem(p.get("ecosystem", "")) != eco:
                continue
            try:
                hit, fixed = False, None
                for r in aff.get("ranges", []):
                    if r.get("type") not in ("ECOSYSTEM", "SEMVER"):
                        continue
                    if _affected(pkg.version, r["events"], cmp):
                        hit, fixed = True, _fixed_above(pkg.version, r["events"], cmp)
                        break
                if not hit and pkg.version in aff.get("versions", []):
                    hit = True
            except ValueError as e:  # a version one side can't parse: a miss, so it is logged rather than silent
                _incomparable(eco, name, pkg.version, rec.get("id", "?"), str(e)[:200])
                continue
            if not hit:
                continue
            cid = canonical_id(rec)
            if cid in by_id:
                m = by_id[cid]
                m.advisory_ids.append(rec["id"])
                if fixed and (m.fixed is None or cmp(fixed, m.fixed) < 0):
                    m.fixed = fixed
            else:
                by_id[cid] = Match(cid, [rec["id"]], fixed, rec.get("summary") or clip(rec.get("details", "")), rec)
            break
    return list(by_id.values())
