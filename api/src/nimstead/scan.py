"""Turn an asset's inventory into findings, and close findings the inventory proves fixed."""

import functools
import hashlib
import json
import logging
import re
from collections import defaultdict
from datetime import date, datetime, timedelta

from sqlalchemy import Text, bindparam, cast, or_, select, tuple_, update
from sqlalchemy.orm import Session

from nimstead import (
    apple,
    autoupdate,
    containers,
    evidence,
    lifecycle,
    linconfig,
    macapps,
    msproducts,
    risk,
    runtime,
    winapps,
    winconfig,
    windrivers,
)
from nimstead.db import Advisory, Asset, AssetAccess, Cvss, Epss, Finding, InstalledPackage, Kev, now
from nimstead.match import Match, canonical_id
from nimstead.notify import notify
from nimstead.versions import comparator_for

log = logging.getLogger(__name__)
HOTPATCH = " (Hotpatch)"  # advisory package suffix for MSRC hotpatch fixes (DECISIONS 52)
INVENTORY_LOG_EVERY = timedelta(days=1)  # an unchanged inventory is written to the ledger at most this often
# the collection sources (engine/collection.py) each finding ecosystem is read from: one that wasn't read proves nothing is gone
READ_FROM = {"Windows": ("windows_build",), winapps.ECOSYSTEM: ("uninstall", "user_hives"),
             msproducts.ECOSYSTEM: ("microsoft_products", "uninstall")}


def unread(collection: dict | None) -> set[str]:
    """Finding ecosystems whose sources the agent says it couldn't read in full (failed, partial, or an empty Uninstall list)."""
    sources = (collection or {}).get("sources") or {}

    def bad(name):
        s = sources.get(name)
        return s is not None and (s.get("state") in ("failed", "partial") or (name == "uninstall" and not s.get("count")))
    return {eco for eco, names in READ_FROM.items() if any(bad(n) for n in names)}


def unproven(asset: Asset) -> set[str]:
    """Finding ecosystems asset's latest report proves nothing about: those unread() names, and Windows settings when the
    report carries no settings read (facts.config), since the agent's check failed or timed out."""
    out = unread(asset.collection)
    if not isinstance((asset.facts or {}).get("config"), dict):
        out.add(winconfig.ECOSYSTEM)
    if (((asset.collection or {}).get("sources") or {}).get("access") or {}).get("state") != "ok":  # Linux settings: only a complete read closes one
        out.add(linconfig.ECOSYSTEM)
    if autoupdate.judge(asset.facts or {}) in (None, autoupdate.UNREAD):  # settings nobody read can't close "automatic updates are off"
        out.add(autoupdate.ECOSYSTEM)
    return out


def _eol_unread(key: tuple, collection: dict | None) -> bool:
    """Whether a Windows, Microsoft or app end-of-support finding's source failed or stopped early, so its absence proves nothing.

    Stricter than `unread`: an empty Uninstall list is a real answer here, or a host with no apps would keep these open for ever."""
    sources = (collection or {}).get("sources") or {}
    names = READ_FROM["Windows" if lifecycle.os_key(key[2]) else winapps.ECOSYSTEM if key[2].startswith("EOL:app-") else msproducts.ECOSYSTEM]
    return any((sources.get(n) or {}).get("state") in ("failed", "partial") for n in names)


@functools.lru_cache(maxsize=20_000)  # a fleet's distinct app names: few, where (name, version) pairs are not
def _named(name: str, source: str | None) -> bool:
    """Whether any curated rule names this app at all. Most installed apps match none, whatever their version."""
    return winapps.names_product(name, source) or msproducts.names_product(name, source)


def app_assessed(name: str, source: str | None, version: str) -> bool:
    # the name decides for most apps (1,000 hosts x 150 apps: 1.7 s a page load when every version was its own cache entry)
    """Return whether Windows app name, publisher source, and version match a curated product identity."""
    return _named(name, source) and bool(winapps.identify(name, source, version) or msproducts.from_winapp(name, source, version))


# A .NET runtime's Uninstall entry, judged through the agent's own ".NET runtime" / "ASP.NET Core" fact rather than its name
_RUNTIME = re.compile(r"Microsoft (?:(?P<asp>ASP\.NET Core)|Windows Desktop Runtime|\.NET Runtime)(?: -)? (?P<v>\d+\.\d+\.\d+)(?: .*)?")


def runtime_fact(name: str) -> tuple[str, str] | None:
    """(fact name, version) the same host reports for this Uninstall entry, if it's a .NET runtime."""
    m = _RUNTIME.fullmatch(name)
    return ("ASP.NET Core" if m["asp"] else ".NET runtime", m["v"]) if m else None


def app_coverage(s: Session, org_id: str) -> tuple[dict[str, dict], dict[tuple[str, str | None], set[str]]]:
    """Windows apps we check against those we only list: counts per asset, and the assets holding each unchecked app. A runtime
    counts as checked only when its host also reports the matching fact at that version: that fact is what the server checks."""
    per_asset: dict[str, dict] = defaultdict(lambda: {"assessed": 0, "inventory_only": 0})
    missed: dict[tuple[str, str | None], set[str]] = defaultdict(set)
    base = (select(InstalledPackage.asset_id, InstalledPackage.name, InstalledPackage.source, InstalledPackage.version)
            .join(Asset, Asset.id == InstalledPackage.asset_id).where(Asset.org_id == org_id))
    facts = {(a, n, v) for a, n, _, v in s.execute(base.where(InstalledPackage.ecosystem == msproducts.ECOSYSTEM,
                                                              InstalledPackage.name.in_([".NET runtime", "ASP.NET Core"])))}
    for asset_id, name, source, version in s.execute(base.where(InstalledPackage.ecosystem == winapps.ECOSYSTEM)):
        if app_assessed(name, source, version) or ((f := runtime_fact(name)) and (asset_id, *f) in facts):
            per_asset[asset_id]["assessed"] += 1
        else:
            per_asset[asset_id]["inventory_only"] += 1
            missed[name, source].add(asset_id)
    return per_asset, missed


def cve_ids(m: Match) -> list[str]:
    """Every CVE one match stands for: a distro fix record (RLSA, DSA) names several, and the finding carries the lowest."""
    r = m.record
    return sorted({m.vuln_id, *(i for i in (r.get("id", ""), *r.get("aliases", []), *r.get("upstream", [])) if i.startswith("CVE-"))})


# ecosystems whose advisory rows carry the vendor's release date of the fix (feeds.sync_msrc, office.sync, apple.records), each checked
# against the vendor's own record before it was read (tasks/release-clock-2-source-check.md)
RELEASE_DATED = ("Windows", msproducts.ECOSYSTEM, apple.ECOSYSTEM)
RELEASE_BACKFILL = ("RELEASE-BACKFILL", "State", "release-clock")  # left by the migration: old findings are still to be filled


# Vendor notices whose own `published` day is the day the fix was released, each checked against the vendor's own record
# (tasks/release-clock-2-source-check.md). AlmaLinux's (ALSA) aren't here: OSV gives them Red Hat's day, not AlmaLinux's.
# A CVE record's `published` (UBUNTU-CVE, DEBIAN-CVE, ALPINE-CVE) is the CVE's, never the fix's, and is never read.
NOTICE_DATED = ("USN-", "DSA-", "DLA-", "RLSA-", "SUSE-SU-")
# their trackers name a fixed version while it still waits in proposed-updates, where a stable machine can't install it
# from: a fix this server holds is not yet a fix that is out, so its day is not used for them (DECISIONS 202)
HELD_BEFORE_OUT = ("Debian", "Ubuntu")
NOTICE_RATED = ("ALSA-", "RLSA-", "RHSA-")  # Red Hat's family starts a notice's summary with its rating: "Important: ..."


def notices(recs: list[dict]) -> dict[str, list[tuple[date, str]]]:
    """One package's dated vendor notices among its records recs, by each CVE a notice names: [(its day, a version it fixes)].

    recs are the records stored for one package in one release of a distribution, so a notice for another release is
    not among them. A withdrawn notice, one with no readable date, one that fixes no version of this package and one
    that isn't shaped as a record give nothing: a bad record upstream must not stop every host that has the package.
    No I/O; recs is not changed."""
    out: dict[str, list[tuple[date, str]]] = defaultdict(list)
    for r in recs:
        if r.get("withdrawn") or not str(r.get("id", "")).startswith(NOTICE_DATED):
            continue
        try:
            day = date.fromisoformat(str(r.get("published") or "")[:10])
            fixed = [e["fixed"] for a in r.get("affected") or [] for rg in a.get("ranges") or [] for e in rg.get("events") or []
                     if isinstance(e.get("fixed"), str)]
            cves = {i for k in ("aliases", "upstream", "related") for i in r.get(k) or [] if str(i).startswith("CVE-")}
        except (ValueError, TypeError, AttributeError):
            continue
        for cve in cves:
            out[cve] += [(day, f) for f in fixed]
    return out


def vendor_facts(eco: str, recs: list[dict], named: list[tuple[date, str]] = (), installed: str | None = None) -> tuple[date | None, str | None]:
    """What the vendor says of one finding's fix: (release date, rating word).

    recs are the advisory records the finding was matched on. named are the vendor notices naming its CVE for this
    package (notices()) and installed the version the host has: the date is that of the earliest notice whose fix the
    host still lacks. A notice it has installed says nothing of what it lacks now, which is a later fix. A version that
    can't be compared dates nothing. For Windows and Microsoft products the date is the one feeds.sync_msrc stored.
    Several dates give the earliest: the first fix the host could have installed. A missing or malformed date is no
    date. Never a CVE's publication date or a feed's own timestamps (DECISIONS 188, 197).
    The rating is the vendor's own word, read where each vendor's records carry it, the most severe where records differ;
    a word that isn't a known rating ("not yet assigned") is none (risk.vendor_word). Never a third party's: a GitHub
    advisory's severity is GitHub's reading, not the package's vendor's, and Debian's urgency is read on Debian only.
    A record that isn't shaped as one says nothing."""
    released, words = None, []
    cmp = comparator_for(eco) if named and installed else None
    for day, fixed in named if cmp else ():
        try:
            lacks = cmp(fixed, installed) > 0
        except (ValueError, TypeError, AttributeError):
            continue
        if lacks and (released is None or day < released):
            released = day
    for r in recs:
        try:
            words += [s.get("score") for s in r.get("severity") or [] if s.get("type") == "Ubuntu"]  # Ubuntu's priority
            if eco.startswith("Debian"):
                words += [(a.get("ecosystem_specific") or {}).get("urgency") for a in r.get("affected") or []]  # Debian's urgency
        except (TypeError, AttributeError):
            continue
        if str(r.get("id", "")).startswith(NOTICE_RATED):
            words.append(str(r.get("summary") or "").partition(":")[0])
        if eco not in RELEASE_DATED:
            continue
        ds = r.get("database_specific") or {}
        words.append(ds.get("severity"))  # Microsoft's rating of this product (feeds.sync_msrc)
        # Apple: the release that first carried the fix, or a Background Security Improvement posted before it
        for day in (ds.get("released"), *(b.get("date") for b in ds.get("bsi") or [])):
            try:
                d = date.fromisoformat(str(day))
            except ValueError:
                continue
            released = d if released is None else min(released, d)
    return released, risk.vendor_word(words)


def backfill_vendor_facts(s: Session) -> int:
    """Fill the vendor's facts for findings that hold none, from the stored advisories. Return how many gained one.

    For findings the re-match will never reach again: those resolved before the columns existed (feeds.update_all runs it
    once after an upgrade). It reads what the re-match reads: the live records each finding's id list names, stored for
    its own package (a Windows product's hotpatch rows with it), and the vendor notices stored for that package, against
    the version it had installed. Never another package's rows under the same id: Debian rates each package apart, and
    one kernel CVE is stored once per flavour. It works on every finding with no date, and on every Microsoft and Apple
    one: a re-match between the upgrade and the feeds being read again wrote what the old rows held (for Microsoft the
    month's date, which the re-match alone would never move later; for a Linux finding a rating and no date), so those
    are restated from the rows as read again. Thousands of findings share one answer, so each is worked out once.
    A finding whose id list is no list is left alone. Commits s batch by batch. Database errors propagate."""
    # in id order, as the re-match's own writes take their row locks: the two can't deadlock on PostgreSQL
    rows = s.execute(select(Finding.id, Finding.ecosystem, Finding.package, Finding.vuln_id, Finding.installed_version,
                            cast(Finding.advisory_ids, Text), Finding.released, Finding.vendor_severity)
                     .where(or_(Finding.released.is_(None), Finding.ecosystem.in_(RELEASE_DATED))).order_by(Finding.id)).all()
    lists = {raw: ids if isinstance(ids := json.loads(raw), list) else () for raw in {r[5] for r in rows if r[5]}}
    wanted = sorted({(i, eco, p) for _, eco, pkg, _, _, raw, *_ in rows for i in lists.get(raw, ())
                     for p in ((pkg, pkg + HOTPATCH) if eco == "Windows" else (pkg,))})
    recs: dict[tuple, list] = defaultdict(list)
    for i in range(0, len(wanted), 300):  # stay under SQL parameter limits
        for aid, eco, pkg, rec in s.execute(select(Advisory.id, Advisory.ecosystem, Advisory.package, Advisory.record)
                                            .where(tuple_(Advisory.id, Advisory.ecosystem, Advisory.package).in_(wanted[i:i + 300]))):
            if not rec.get("withdrawn"):
                recs[aid, eco, pkg.removesuffix(HOTPATCH) if eco == "Windows" else pkg].append(rec)
    dated: dict[tuple, dict] = {}
    products = sorted({(eco, pkg) for _, eco, pkg, *_ in rows if eco not in RELEASE_DATED and comparator_for(eco)})
    is_notice = or_(*(Advisory.id.like(p + "%") for p in NOTICE_DATED))
    for i in range(0, len(products), 200):
        by_product = defaultdict(list)
        for eco, pkg, rec in s.execute(select(Advisory.ecosystem, Advisory.package, Advisory.record)
                                       .where(tuple_(Advisory.ecosystem, Advisory.package).in_(products[i:i + 200]), is_notice)):
            by_product[eco, pkg].append(rec)
        dated.update({k: notices(v) for k, v in by_product.items()})
    facts: dict[tuple, tuple] = {}
    found = []
    for fid, eco, pkg, vuln, installed, raw, *held in rows:
        key = (eco, pkg, vuln, installed, raw)
        if key not in facts:
            facts[key] = vendor_facts(eco, [r for i in lists.get(raw, ()) for r in recs.get((i, eco, pkg), ())],
                                      dated.get((eco, pkg), {}).get(vuln, ()), installed)
        released, severity = facts[key]
        if (released or severity) and [released, severity] != held:
            found.append({"b_id": fid, "b_was": installed, "b_released": released, "b_severity": severity})
    # only where the host still has what was read: a report that landed meanwhile wrote the finding's facts itself, for
    # what is installed now, and this answer is for what was
    t = Finding.__table__
    write = (update(t).where(t.c.id == bindparam("b_id"), t.c.installed_version.is_not_distinct_from(bindparam("b_was")))
             .values(released=bindparam("b_released"), vendor_severity=bindparam("b_severity")))
    wrote = 0
    for i in range(0, len(found), 5000):
        n = s.execute(write, found[i:i + 5000]).rowcount
        wrote += n if n >= 0 else len(found[i:i + 5000])  # a driver that can't count many statements: every one, as before
        s.commit()  # batch by batch: PostgreSQL holds each written row's lock until then, and agents' reports write these rows too
    return wrote


def fix_held(recs: list[dict], stamps: dict) -> datetime | None:
    """The moment by which this server held every fix these records name: the latest of their rows' moments (stamps, by
    advisory id, from feeds._held). The fix a host lacks is one of them, so it can't have been released after that. None
    when a record that names a fix has no moment: then nothing is known, and the finding counts from detection."""
    out = None
    for r in recs:
        try:
            fixed = any(e.get("fixed") for a in r.get("affected") or [] for rg in a.get("ranges") or [] for e in rg.get("events") or [])
        except (TypeError, AttributeError):
            return None
        if fixed:
            if (at := stamps.get(r.get("id"))) is None:
                return None
            out = at if out is None or at > out else out
    return out


def hotpatch_track(hot: list[dict], version: str) -> tuple[set[str], list[dict]] | None:
    """A host whose build is a hotpatch build is on the hotpatch track: (CVEs with a hotpatch fix, those records).
    Every other host is compared with cumulative builds only, the stricter answer (DECISIONS 52)."""
    if not any(r["affected"][0]["ranges"][0]["events"][-1].get("fixed") == version for r in hot):
        return None
    return {a for r in hot for a in r["aliases"]}, hot


def host_checks(pkgs: list, facts: dict, today, eol: dict | None = None, drivers: dict | None = None,
                access_data: dict | None = None, ssh: tuple[bool, str] | None = None) -> list[dict]:
    """Findings from the host's own state rather than an advisory: end of support (lifecycle.py), Windows
    configuration (winconfig.py), listed driver files (windrivers.py), Linux settings from the access read (linconfig.py,
    with whether sshd listens beyond loopback) and automatic updates off on Linux and Macs (autoupdate.py).
    `risk` None = score it as the CVE it names (KEV, EPSS, CVSS)."""
    out = []
    for x in lifecycle.findings(pkgs, facts, today, eol):
        out.append({**x, "ecosystem": lifecycle.ECOSYSTEM, "risk": risk.Risk(
            90 if x["ended"] else 40, "fix-now" if x["ended"] else "planned",
            [x["summary"], "Upgrade, or enrol in Extended Security Updates" if x["ended"] else "Plan the upgrade"])})
    os_version = next((p.version for p in pkgs if p.ecosystem == "Windows"), "")
    out += [{**x, "ecosystem": winconfig.ECOSYSTEM} for x in winconfig.evaluate(facts, os_version, today)]
    out += [{**x, "ecosystem": windrivers.ECOSYSTEM} for x in windrivers.findings(pkgs, drivers or {})]
    out += [{**x, "ecosystem": linconfig.ECOSYSTEM} for x in linconfig.evaluate(access_data, ssh)]
    out += [{**x, "ecosystem": autoupdate.ECOSYSTEM} for x in autoupdate.evaluate(facts)]
    return out


def _engine_eol(key: tuple) -> bool:
    """A Linux release's or a macOS major's end of support (`EOL:<distro>-<release>`, `EOL:macos-<major>`), which only the engine
    judges (DECISIONS 85). Windows and app end of support share the `EOL:` prefix but come from host_checks, so the name
    after it tells them apart."""
    return key[0] == lifecycle.ECOSYSTEM and key[2].startswith(tuple(f"EOL:{p}-" for p in (*lifecycle.DISTRO_EOL.values(), lifecycle.MACOS_EOL)))


def _closing_index(verdicts: list | None) -> tuple[dict, dict] | None:
    """The engine's answers for _held_open, built once per rescan: by finding key, and what each says of a product as a whole
    (None for every product of an ecosystem whose list was cut short)."""
    if verdicts is None:
        return None
    from nimstead.engine.collection import AGENT_APPS
    lists = {f"product:{src}" for src, *_ in AGENT_APPS}
    by_key: dict[tuple, list] = defaultdict(list)
    products: dict[tuple, list] = defaultdict(list)
    for v in verdicts:
        if v.vuln_id:
            by_key[v.ecosystem, v.product, v.vuln_id].append(v)
        else:
            products[v.ecosystem, None if v.check in lists else v.product].append(v)
    return by_key, products


def _held_open(key: tuple, index: tuple[dict, dict] | None, asset: Asset) -> str | None:
    """Phase 4 of tasks/plan-engine-findings.md: why an in-slice finding rescan no longer matches stays open, or None to close it.
    Closes when it doesn't apply (removed, withdrawn, or the product not installed), or when a copy is judged not vulnerable and
    no other copy is in doubt: one fixed copy says nothing of another whose version can't be compared, or that a scan cut short
    didn't reach. Anything else is no evidence of a fix. An agent without a collection document can't say what it read, so
    nothing of it closes."""
    from nimstead.engine import parity
    from nimstead.engine.model import REASONS, Outcome
    if index is None or not (parity.in_slice(key[0]) or _engine_eol(key)):
        return None
    if not asset.collection and asset.kind == "host":  # an SBOM application asset has no agent, so no document
        return REASONS["no-collection-document"][0]
    answer, product = index[0].get(key, []), index[1].get(key[:2], [])
    if any(v.outcome == Outcome.NOT_APPLICABLE for v in (*answer, *product)):
        return None
    # "end-of-life": a fixed version judged not vulnerable, held back from the report only because the release gets no more advisories
    fixed = [v for v in answer if v.proves_absent or v.reason == "end-of-life"]
    # "other-stream" beside a fixed copy: a binary its source numbers apart (nodejs 24 builds npm 11), which no scan can ever compare
    doubt = [v for v in (*answer, *product, *index[1].get((key[0], None), [])) if v not in fixed and not (fixed and v.reason == "other-stream")]
    if fixed and not doubt:
        return None
    return REASONS[next((v.reason for v in doubt if v.reason in REASONS), "not-reassessed")][0]


def _live_by_id(c, product: tuple, names: tuple = ()) -> dict:
    """A product's live advisory records by canonical id, built once per feed pass (`c.memo`), not once per finding per host.
    `names`: the installed binaries its notices may name (Content.of)."""
    if (out := c.memo.get(("scan", "by_id", *product, names))) is None:
        out = c.memo["scan", "by_id", *product, names] = defaultdict(list)
        for r in c.of(*product, names):
            if not r.get("withdrawn"):
                out[canonical_id(r)].append(r)
    return out


def _engine(s: Session, asset: Asset, pkgs: list, matches: list, seen: set, prior: list, cache: dict, keep: bool) -> tuple[list, dict, list | None]:
    """The engine decides which findings exist in its slice (Windows OS, Microsoft products, curated apps, distro packages, language
    packages, SBOMs) and Linux end of support: each VULNERABLE verdict opens one, and nothing else does (phase 5 of
    tasks/plan-engine-findings.md, DECISIONS 125). Returns (matches, other affected installs by finding key, the verdicts closing
    reads, or None). If the engine fails, nothing in its slice opens and nothing closes: a crash isn't evidence of a fix (R4.6)."""
    from nimstead import engine
    from nimstead.engine import parity
    from nimstead.engine.model import Outcome
    matches = list(matches)  # the caller keeps its own list
    try:
        verdicts, c = engine.judge(s, asset, pkgs, prior, cache, keep)
    except Exception:
        log.exception("engine failed on %s; no findings opened or closed", asset.hostname)
        seen.update(prior)
        return matches, {}, None
    if cut := {v.reason for v in verdicts if v.reason in ("too-many-copies", "too-much-software")}:  # the scan report has the details
        log.warning("%s reports far more software than a real machine has (%s): check it", asset.hostname, ", ".join(sorted(cut)))
    vulnerable: dict[tuple, list] = defaultdict(list)
    for v in verdicts:
        if v.vuln_id and v.outcome == Outcome.VULNERABLE:
            vulnerable[v.ecosystem, v.product, v.vuln_id].append(v)
    also: dict[tuple, dict[str, str | None]] = {}
    for key, vs in sorted(vulnerable.items()):
        engine_eol = _engine_eol(key)
        if key in seen or not (parity.in_slice(key[0]) or engine_eol):
            continue
        seen.add(key)
        if engine_eol:
            v = vs[0]
            rec = {"_risk": (90, "fix-now", [v.summary or key[2], "Upgrade to a supported release"])}  # as Windows end of support (host_checks)
            matches.append((key, key[0], key[1], v.instance or key[1], Match(key[2], [key[2]], None, v.summary or "", rec)))
            continue
        if key[0] in (winapps.ECOSYSTEM, msproducts.ECOSYSTEM, macapps.ECOSYSTEM):  # the oldest affected install is the finding's row, later ones named in its summary (DECISIONS 73)
            vs = sorted(vs, key=lambda v: winapps.appver_parts(v.version))
            also[key] = {o.version: o.fixed for o in vs[1:]}
        # one source, binaries numbered apart: the row shows the package itself, or the version most of its binaries have
        held_as = {x.version: c.names.get((*key[:2], x.version), ()) for x in vs}
        v = max(vs, key=lambda x: (key[1] in held_as[x.version], len(held_as[x.version])))
        names = held_as[v.version]
        recs = _live_by_id(c, key[:2], names).get(key[2]) or []
        if (facts := c.memo.get(("scan", "facts", key, v.version, names))) is None:  # hosts on one version share the answer: read once per pass
            if (dated := c.memo.get(("scan", "notices", *key[:2], names))) is None:
                dated = c.memo["scan", "notices", *key[:2], names] = notices(c.of(*key[:2], names))
            stamps = [c.memo.get(("engine", "held", key[0], n), {}) for n in (key[1], *names)]  # the latest of a notice's entries: the fix shown can be any of theirs
            held = {i: max(at for m in stamps if (at := m.get(i))) for i in {r["id"] for r in recs} if any(m.get(i) for m in stamps)}
            facts = c.memo["scan", "facts", key, v.version, names] = (*vendor_facts(key[0], recs, dated.get(key[2], ()), v.version), fix_held(recs, held))
        matches.append((key, key[0], key[1], v.version, Match(key[2], sorted(r["id"] for r in recs) or [key[2]], v.fixed, v.summary or "",
                                                             recs[0] if recs else {}, *facts)))
    return matches, also, verdicts


def rescan(s: Session, asset: Asset, inventory_received: bool = True, cache: dict | None = None) -> dict:
    """`cache`: decoded advisory records by (ecosystem, package), shared across hosts within one feed-update pass.

    Commits s, including the caller's pending changes (a new package list). A caller that appended a ledger entry commits
    it first: the append locks the org row, which would otherwise be held while the engine runs (audit)."""
    if asset.kind in ("external", "device"):  # no inventory: findings come from network scans and checks; only re-score here
        from nimstead import external
        return external.rescore(s, asset)
    # one asset's rescans queue: its own report and the hourly pass would otherwise both insert the same new finding, and
    # for an image a report resolving it and the pass reopening it from a stale "running" can't interleave (code review)
    s.execute(select(Asset.id).where(Asset.id == asset.id).with_for_update())
    if asset.kind == "image":
        if not containers.is_running(s, asset):  # every host that ran it reported without it (DECISIONS 140)
            resolved = containers.resolve_not_running(s, asset)
            s.commit()
            return {"open": 0, "resolved": resolved}
    t = now()
    pkgs = s.scalars(select(InstalledPackage).where(InstalledPackage.asset_id == asset.id)).all()
    existing = {
        (f.ecosystem, f.package, f.vuln_id): f
        for f in s.scalars(select(Finding).where(Finding.asset_id == asset.id))
    }
    prior = [k for k, f in existing.items() if f.status in ("open", "accepted")]  # before this rescan changes them
    was_open = set(prior)
    rv = runtime.view(s, asset, t)  # what runs (DECISIONS 161): every state unknown for a host that never sent a read
    binaries = defaultdict(list)  # source package -> its installed binaries: findings name sources, the agent's lists binaries
    for p in pkgs:
        if p.ecosystem == asset.ecosystem:
            binaries[p.source or p.name].append(p)
    seen: set[tuple[str, str, str]] = set()
    inv = sorted((p.ecosystem, p.name, p.version, p.source or "", *([p.source_version] if p.source_version else [])) for p in pkgs)
    events: list[tuple[str, Finding]] = []
    fix_now: list[str] = []  # findings that became fix-now in this rescan

    advisories = cache if cache is not None else {}
    matches: list = []
    # findings that aren't advisory matches (end of support, configuration) carry their own score and reasons
    if ("eol",) not in advisories:  # endoflife.date cycles, once per feed-update pass
        advisories[("eol",)] = {pkg: rec["cycles"] for pkg, rec in s.execute(
            select(Advisory.package, Advisory.record).where(Advisory.ecosystem == "EOL"))}
    # LOLDrivers' hashes, once per pass, and only for a host that reported drivers (every Linux report loaded them)
    if ("drivers",) not in advisories and any(p.ecosystem == windrivers.ECOSYSTEM for p in pkgs):
        stored = s.scalar(select(Advisory.record).where(Advisory.ecosystem == windrivers.ECOSYSTEM)) or {}
        advisories[("drivers",)] = stored.get("drivers", {})
    acc = s.get(AssetAccess, asset.id) if asset.kind == "host" else None  # who can get in (DECISIONS 165)
    sshd = acc.data.get("sshd") if acc else None
    ssh = linconfig.ssh_listening(runtime.recent_programs(rv.row, t), sshd) if acc else None
    for x in host_checks(pkgs, asset.facts or {}, t.date(), advisories[("eol",)], advisories.get(("drivers",), {}), acc.data if acc else None, ssh):
        key = (x["ecosystem"], x["package"], x["vuln_id"])
        seen.add(key)
        rec = {"_risk": (x["risk"].score, x["risk"].priority, x["risk"].reasons)} if x.get("risk") else {}
        matches.append((key, x["ecosystem"], x["package"], x["version"],
                        Match(x["vuln_id"], [x["vuln_id"]], x.get("fixed"), x["summary"], rec)))
    matches, also, verdicts = _engine(s, asset, pkgs, matches, seen, prior, advisories, inventory_received)
    # exploitation and severity context in three queries, not three lookups per CVE
    cves = sorted({c for *_, m in matches for c in cve_ids(m) if c.startswith("CVE-")})
    kevs, ransomware, epss, nvd, nvd_vector = set(), set(), {}, {}, {}
    for i in range(0, len(cves), 500):
        part = cves[i:i + 500]
        for cve, ransom in s.execute(select(Kev.cve, Kev.ransomware).where(Kev.cve.in_(part))):
            kevs.add(cve)
            if ransom:
                ransomware.add(cve)
        epss |= dict(s.execute(select(Epss.cve, Epss.score).where(Epss.cve.in_(part))).all())
        for cve, score, vector in s.execute(select(Cvss.cve, Cvss.score, Cvss.vector).where(Cvss.cve.in_(part))):
            nvd[cve], nvd_vector[cve] = score, vector
    if ("exploits",) not in advisories:  # CVEs with a public exploit by source (Metasploit, Exploit-DB), once per pass
        advisories[("exploits",)] = {pkg: set(rec.get("cves", [])) for pkg, rec in s.execute(
            select(Advisory.package, Advisory.record).where(Advisory.ecosystem == "Exploit"))}
    exploits = advisories[("exploits",)]
    roles = (asset.facts or {}).get("roles")
    listeners = winconfig.reachable_listeners(asset.facts or {})

    for key, eco, name, version, m in matches:
        ids = cve_ids(m)  # one fix for several CVEs is as exploited, as likely and as severe as the worst of them
        kev = any(c in kevs for c in ids)
        ep = max((epss[c] for c in ids if c in epss), default=None)
        cvss = risk.cvss_base(m.record.get("severity"))
        if cvss is None:
            cvss = max((nvd[c] for c in ids if c in nvd), default=None)
        r = risk.Risk(*m.record["_risk"]) if "_risk" in m.record else risk.score(
            kev=kev,
            epss=ep,
            cvss=cvss,
            criticality=asset.criticality,
            internet_facing=asset.internet_facing,
            fix_available=m.fixed is not None or eco in ("WinConfig", linconfig.ECOSYSTEM, autoupdate.ECOSYSTEM),  # a setting is fixed by changing it
        )
        # a distribution package on a host whose agent reads what runs: its state ranks the finding (DECISIONS 161)
        bins = [b.name for b in binaries.get(name, [])]
        # a kernel is judged by the engine's running-kernel rule, never by what runs (code review)
        state, binary = rv.state(bins) if eco == asset.ecosystem and "_risk" not in m.record and not runtime.is_kernel(name, bins) else (None, None)
        if "_risk" not in m.record:
            r = risk.context(r, kev=kev, ransomware=any(c in ransomware for c in ids),
                             runtime=(state, rv.reason(name, binary, state)),
                             vectors=risk.attack_vectors(m.record.get("severity"), nvd_vector, [c for c in ids if c.startswith("CVE-")]),
                             public_exploit=any(c in exploits.get("metasploit", ()) for c in ids),
                             exploit_db=any(c in exploits.get("exploitdb", ()) for c in ids),
                             msrc=(m.record.get("database_specific") or {}), roles=roles,
                             listening=next((why for keys, why in listeners if eco in (winapps.ECOSYSTEM, msproducts.ECOSYSTEM) and name.startswith(keys)), None))
        f = existing.get(key)
        was_fix_now = f is not None and f.status == "open" and f.priority == "fix-now"
        fresh = f is None or f.status == "resolved"  # opened or back now: its first_seen is this moment
        # first seen now, missing a fix this server has held since an earlier day, with no vendor date to count from: the
        # fix is no newer than that day, so the 14 days run from it and not from a machine's enrolment (DECISIONS 202).
        # Not for a finding that came back: that is a new exposure, timed from its return (DECISIONS 137)
        early = m.fix_held if f is None and m.released is None and m.fix_held and m.fix_held.date() < t.date() else None
        if eco.startswith(HELD_BEFORE_OUT):
            early = None
        if f is None:
            f = Finding(org_id=asset.org_id, asset_id=asset.id, ecosystem=eco, package=name, vuln_id=m.vuln_id, first_seen=t)
            s.add(f)
            events.append(("finding_opened", f))
        elif f.status == "resolved":  # regression: vulnerable version came back
            # a new exposure, timed (and due) from now, as the evidence pack times it; the ledger keeps the first detection
            f.status, f.resolved_at, f.first_seen = "open", None, t
            f.released = f.fix_seen = None  # and dated afresh: what it lacks now may be a later fix than the one it installed
            events.append(("finding_reopened", f))
        elif f.status == "accepted" and f.accepted_until and f.accepted_until < t:
            f.status, f.accepted_until = "open", None
            events.append(("acceptance_expired", f))
        if f.installed_version and f.installed_version != version:  # the host installed something else and is still open
            if eco not in RELEASE_DATED:
                f.released = None  # a notice's date is that of the fix the host lacks: read afresh. Microsoft's and Apple's
                # don't depend on what is installed, and keep to "only ever earlier"
            if not m.fixed:
                f.fix_seen = None  # nothing fixes what it has now: watched without a fix again
        f.installed_version = version  # normalised for WinApp (Python: 3.14-64 -> 3.14.5)
        f.advisory_ids = sorted(m.advisory_ids)
        if f.fix_seen is not None and f.fix_seen.date() < f.first_seen.date() and (m.fix_held is None or m.fix_held > f.fix_seen):
            # counted from a day before it was seen: right only while every fix its records name had been held by
            # then. The vendor has since named another, or the day is no longer known: the fix this host lacks may be
            # newer than that day, so it counts as any finding seen with its fix does, from detection
            f.fix_seen = m.fix_held if m.fix_held is not None and m.fix_held.date() < f.first_seen.date() else f.first_seen
        if m.fixed and f.fix_seen is None and (fresh or (key in was_open and not f.fixed_version)):
            # the moment a fix was first held. At detection for a finding seen with its fix, which reads as no arrival;
            # later for one watched with nothing to install, whose 14 days then start (DECISIONS 194). Written once: a
            # fix that drops out of the feed and returns is not a fix arriving (DECISIONS 201)
            f.fix_seen = early or t
        f.fixed_version = m.fixed
        # while a finding stays open its release date only ever moves earlier: a feed restating the fix can't buy time
        if m.released and (f.released is None or m.released < f.released):
            f.released = m.released
        f.vendor_severity = m.vendor_severity  # the vendor's current word, as the score beside it is the current score
        locs = (((asset.facts or {}).get("jar_scan") or {}).get("locations") or []) if eco == "Maven" else []
        loc = next((x[2] for x in locs if isinstance(x, list) and len(x) == 3 and x[:2] == [name, version]), None)
        others = [f"{v} (fixed in {fix})" if fix else v for v, fix in also.get(key, {}).items() if v != version]
        same_fix = [c for c in ids if c != m.vuln_id]
        f.summary = ((m.summary or "") + (f" (in {loc})" if loc else "")  # a jar the agent found on disk
                     + (f" Also affected on this host: {', '.join(others[:5])}." if others else "")
                     + (f" The same fix covers {', '.join(same_fix[:10])}{' and more' if len(same_fix) > 10 else ''}." if same_fix else ""))[:1000]
        f.cvss, f.epss, f.kev = cvss, ep, kev
        f.score, f.priority, f.reasons = r.score, r.priority, r.reasons
        f.runtime = state
        f.last_seen = t
        if f.priority == "fix-now" and f.status in (None, "open") and not was_fix_now:  # status None: new row, default not yet applied
            fix_now.append(m.vuln_id)

    resolved = 0
    scan = (asset.facts or {}).get("driver_scan")
    drivers_complete = isinstance(scan, dict) and scan.get("complete") is True
    blocked = unproven(asset)  # the latest report's: the hourly re-match reads the same short list
    index = None  # built on the first finding that needs a closing decision: most rescans close none
    for key, f in existing.items():
        if key[0] == windrivers.ECOSYSTEM and not drivers_complete:  # a scan that failed or stopped early proves nothing is gone
            continue
        if key[0] in blocked:  # e.g. Uninstall access denied: the apps' findings stay as they were until a full read
            continue
        if key[0] == lifecycle.ECOSYSTEM and not _engine_eol(key) and _eol_unread(key, asset.collection):
            continue
        if key not in seen and f.status in ("open", "accepted"):
            # the fix is on disk but a program still runs the copy it replaced: the vulnerable code is still running, so it isn't
            # fixed yet. Only a sighting holds it (the latest read named the program), and only once the version has changed
            bins = binaries.get(f.package, []) if key[0] == asset.ecosystem else []
            if ((who := rv.replaced_by([b.name for b in bins], f.package) if key[0] == asset.ecosystem else [])
                    and f.installed_version not in {v for b in bins for v in (b.version, b.source_version) if v}):
                f.reasons = [r for r in f.reasons or [] if not r.startswith(runtime.RESTART)] + [runtime.restart_reason(who, not bins)]
                f.runtime = "restart"
                continue
            if f.runtime == "restart":  # no longer held for a restart: whatever holds it now says so itself (code review)
                f.runtime = None
            index = index or _closing_index(verdicts)
            if (why := _held_open(key, index, asset)) is not None:  # phase 4: in the engine's slice, only evidence closes (R4.6)
                f.reasons = [r for r in f.reasons or [] if not r.startswith("Still open: ")] + [f"Still open: {why}"]
                continue
            f.status, f.resolved_at = "resolved", t  # inventory proves the vulnerable version is gone
            resolved += 1
            events.append(("finding_resolved", f))
    s.flush()
    # ledger entries last: the first append locks the org row until the commit below, so matching above never holds it
    if inventory_received:
        digest = hashlib.sha256(json.dumps(inv).encode()).hexdigest()
        # an unchanged inventory goes on the record once a day, not every report: hourly agents made the ledger (and every
        # evidence pack, which must hold a period's entries whole) grow by 24 rows per host a day (DECISIONS 121)
        if (digest != asset.inventory_logged_sha256 or not asset.inventory_logged_at
                or asset.inventory_logged_at <= t - INVENTORY_LOG_EVERY):
            evidence.append(s, asset.org_id, "inventory_received", asset.id, {
                "hostname": asset.hostname, "packages": len(inv), "inventory_sha256": digest})
            asset.inventory_logged_sha256, asset.inventory_logged_at = digest, t
    for kind, f in events:
        evidence.append(s, asset.org_id, kind, f.id, {
            "host": asset.hostname, "vuln_id": f.vuln_id, "package": f.package,
            "installed_version": f.installed_version, "fixed_version": f.fixed_version, "priority": f.priority,
        })
    s.commit()
    if fix_now:  # one message per rescan (per host), not per CVE
        shown = ", ".join(fix_now[:5]) + (f" and {len(fix_now) - 5} more" if len(fix_now) > 5 else "")
        notify(s, asset.org_id, "fix_now", f"{len(fix_now)} new fix-now finding{'s' * (len(fix_now) > 1)} on {asset.hostname}: {shown}")
    return {"open": len(seen), "resolved": resolved}
