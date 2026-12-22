"""macOS and Safari advisories (tasks/plan-macos.md, T4): SOFA's feeds are the index of Apple's releases, Apple's own CSAF
document is the record of what each release fixed wherever Apple published one, and SOFA's list stands (graded lower by the
engine) where it didn't. Pure: feeds.sync_apple fetches and stores.

Rows are OSV-shaped: id `APPLE-<advisory>-<CVE>`, ecosystem `Apple`, package `macOS <major>` or `Safari <major>`, one range per
CVE. A Background Security Improvement ("26.3.1 (a)") fixes only the release it applies to, so its range closes at the BSI and
opens again at the next release, until the release that carries the fix for everyone."""

import bisect
import re

from nimstead.versions import apple_cmp, sort_key

ECOSYSTEM = "Apple"
SOFA_MACOS = "https://sofafeed.macadmins.io/v2/macos_data_feed.json"
SOFA_SAFARI = "https://sofafeed.macadmins.io/v2/safari_data_feed.json"
CSAF_PREFIX = "https://support.apple.com/content/dam/edam/applecare/images/en_US/otherassets/security/"
_CVE = re.compile(r"CVE-\d{4}-\d{4,7}")
_LINE = re.compile(r"(?:.* )?(\d{1,3})")  # "Tahoe 26", "Safari 27"
_DOC = re.compile(r"(?:/en-us/(\d{5,7})|/kb/(HT\d{6}))/?$")  # what an advisory without a CSAF number is called
_KEY = sort_key(apple_cmp)


def _version(v) -> str:
    if not isinstance(v, str):
        raise ValueError(f"release version {v!r} isn't text")
    apple_cmp(v, "0")  # raises for anything the comparator can't order
    return v


def lines(feed: dict, kind: str) -> list[dict]:
    """The release lines in a SOFA v2 feed (kind "macOS" or "Safari"): [{package, releases, bsis}], each release
    {version, date, cves, advisory, revision, csaf, url}. A schema SOFA doesn't promise in v2 raises ValueError, so a run that
    can't read the whole feed writes nothing and the last good rows stay."""
    if not (isinstance(feed, dict) and str(feed.get("Version", "")).startswith("2.")):
        raise ValueError(f"SOFA {kind} feed isn't schema v2")
    groups = feed.get("OSVersions" if kind == "macOS" else "AppVersions")
    if not (isinstance(groups, list) and groups):
        raise ValueError(f"SOFA {kind} feed lists no release lines")
    bsis = feed.get("BackgroundSecurityImprovements") or {}
    if not isinstance(bsis, dict):
        raise ValueError("SOFA BackgroundSecurityImprovements isn't an object")
    out = []
    for g in groups:
        m = _LINE.fullmatch(str(g.get("OSVersion" if kind == "macOS" else "AppVersion", "")).strip()) if isinstance(g, dict) else None
        rels = g.get("SecurityReleases") if m else None
        if not (m and isinstance(rels, list)):
            raise ValueError(f"SOFA {kind} line {g!r:.80} isn't readable")
        major, releases = m[1], []
        for r in rels:
            if not (isinstance(r, dict) and isinstance(r.get("CVEs", {}), dict)):
                raise ValueError(f"SOFA {kind} {major} release {r!r:.80} isn't readable")
            adv = r.get("Advisory") or {}
            doc = _DOC.search(str(r.get("SecurityInfo") or ""))
            releases.append({"version": _version(r.get("ProductVersion")), "date": str(r.get("ReleaseDate") or "")[:10],
                             "cves": sorted(c for c in (r.get("CVEs") or {}) if _CVE.fullmatch(c)),
                             "advisory": str(adv.get("Number") or (doc and (doc[1] or doc[2])) or "") or None,
                             "revision": str(adv.get("Revision") or ""), "csaf": adv.get("CSAF") if isinstance(adv.get("CSAF"), str) else None,
                             "url": r.get("SecurityInfo") if isinstance(r.get("SecurityInfo"), str) else None})
        line_bsis = []
        for b in (bsis.get(major) or []) if kind == "macOS" else []:
            if not (isinstance(b, dict) and re.fullmatch(r"\([a-z]\)", str(b.get("VersionExtra", "")))):
                raise ValueError(f"SOFA BSI {b!r:.80} isn't readable")
            line_bsis.append({"base": _version(b.get("Version")), "version": f"{b['Version']} {b['VersionExtra']}", "build": b.get("Build"),
                              "date": str(b.get("PostingDate") or "")[:10], "cves": sorted(c for c in b.get("CVEs") or [] if _CVE.fullmatch(c)),
                              "superseded_by": ((b.get("SupersededBy") or {}).get("ProductVersion") or None)})
        out.append({"package": f"{kind} {major}", "product": kind, "releases": sorted(releases, key=lambda r: _KEY(r["version"])),
                    "bsis": sorted(line_bsis, key=lambda b: _KEY(b["version"]))})
    return out


def csaf_cves(doc: dict, product: str, version: str) -> set[str] | None:
    """The CVEs Apple's CSAF document `doc` says `product` ("macOS" or "Safari") `version` fixed, or None when the document
    names no such product version (then SOFA's list stands). Product ids are read from the product tree, not guessed from
    their spelling, which varies ("APPLE-macos-27", "APPLE-macos_tahoe-26_7_3")."""
    ids = set()

    def walk(branch, names):
        for b in branch.get("branches") or []:
            walk(b, {**names, b.get("category"): str(b.get("name", ""))})
        p = branch.get("product") or {}
        name, ver = names.get("product_name", ""), names.get("product_version", "")
        try:
            same = name.lower().startswith(product.lower()) and apple_cmp(ver, version) == 0
        except ValueError:
            same = False
        if p.get("product_id") and same:
            ids.add(p["product_id"])
    walk(doc.get("product_tree") or {}, {})
    if not ids:
        return None
    return {v["cve"] for v in doc.get("vulnerabilities") or [] if isinstance(v, dict) and _CVE.fullmatch(str(v.get("cve", "")))
            and set((v.get("product_status") or {}).get("fixed") or []) & ids}


def _events(fix: str | None, bsis: list[dict], after: dict[str, str | None]) -> list[dict]:
    """One CVE's range: affected from the start; each BSI fixes its own release only, so the range opens again at the next
    release, until `fix`, the release that carries it for everyone. No `fix` yet (SOFA hasn't named it): open from there.
    `after`: each BSI's base release -> the line's next release, or None."""
    events = [{"introduced": "0"}]
    for b in bsis:
        if fix and apple_cmp(b["version"], fix) >= 0:
            break
        events.append({"fixed": b["version"]})
        nxt = after[b["base"]]  # the next release, which lacks this BSI
        if nxt is None or (fix and apple_cmp(nxt, fix) >= 0):
            return events  # nothing ships between this BSI and the fix for everyone
        events.append({"introduced": nxt})
    return [*events, {"fixed": fix}] if fix else events


def records(line_list: list[dict], csaf: dict[str, set[str] | None], details: dict | None = None) -> tuple[dict, dict]:
    """(rows, counts): rows {(id, package): OSV record} for every CVE each line's releases fixed, keyed by the release that
    first fixed it. `csaf`: advisory number -> the CSAF's CVEs for that release (None: SOFA's list, source "sofa").
    counts: csaf/sofa releases and CVEs SOFA listed that the CSAF didn't (dropped: the CSAF wins)."""
    details = details or {}
    rows, n = {}, {"csaf_releases": 0, "sofa_releases": 0, "dropped": 0, "bsi_only": 0}
    for ln in line_list:
        first: dict[str, dict] = {}
        for r in ln["releases"]:
            got = csaf.get(r["advisory"]) if r["advisory"] else None
            if got is not None:
                n["csaf_releases"] += 1
                n["dropped"] += len(set(r["cves"]) - got)
                found, source = sorted(got), "csaf"
            else:
                n["sofa_releases"] += bool(r["cves"])
                found, source = r["cves"], "sofa"
            for cve in found:
                first.setdefault(cve, {**r, "source": source})
        versions, key = [r["version"] for r in ln["releases"]], sort_key(apple_cmp)  # releases come sorted (lines)
        after = {}
        for b in ln["bsis"]:  # once per BSI, by bisection: a pair of CVE and BSI never scans the line
            i = bisect.bisect_right(versions, key(b["base"]), key=key)
            after[b["base"]] = versions[i] if i < len(versions) else None
        by_cve: dict[str, list] = {}
        for b in ln["bsis"]:
            for cve in b["cves"]:
                by_cve.setdefault(cve, []).append(b)
        for cve in sorted(set(first) | set(by_cve)):
            rel, bsis = first.get(cve), by_cve.get(cve, [])
            fix = rel["version"] if rel else next((b["superseded_by"] for b in bsis if b["superseded_by"]), None)
            events = _events(fix, bsis, after)
            if rel is None:
                n["bsi_only"] += 1
                rel = {"advisory": None, "date": bsis[0]["date"], "url": None, "source": "sofa"}
            shown = fix or bsis[-1]["version"]  # a BSI with nothing after it yet: its own version is the fix there
            num = rel["advisory"] or re.sub(r"\W+", "_", shown).strip("_")
            d = details.get(cve) or {}
            what = ": ".join(x for x in (d.get("Component"), d.get("Impact")) if isinstance(x, str) and x)[:400]
            rid = f"APPLE-{num}-{cve}"
            rows[(rid, ln["package"])] = {
                "id": rid, "aliases": [cve], "modified": rel["date"],
                "summary": f"{what} (fixed in {ln['package']}, {shown})" if what else f"Fixed in {ln['product']} {shown}",
                "database_specific": {"advisory": rel["advisory"], "source": rel["source"], "released": rel["date"], "url": rel["url"],
                                      # each BSI's own day: the fix first shipped then, often days before the release that carries it for everyone
                                      **({"bsi": [{"version": b["version"], "build": b["build"], "date": b["date"]} for b in bsis]} if bsis else {})},
                "affected": [{"package": {"ecosystem": ECOSYSTEM, "name": ln["package"]}, "ranges": [{"type": "ECOSYSTEM", "events": events}]}]}
    return rows, n
