"""The proof database for tasks/todo-release-clock-2.md (T1): real feeds, synced today, against real inventories.

Scope and release-date numbers measured on a demo database were wrong once (it held no NVD scores), so they are measured
here instead: a fresh database, the feeds a live install reads, one real host per platform, the hourly re-match, then counts.

Run from api/ (DIR is a new folder outside the repository; HOSTS.db is any Assure database to take real hosts from):
  uv run python ../sandbox/release_clock_proof.py build DIR HOSTS.db     feeds, hosts, re-match; times in DIR/build.json
  uv run python ../sandbox/release_clock_proof.py msrc DIR               Microsoft's last 12 documents kept raw, and their dates
  uv run python ../sandbox/release_clock_proof.py measure DIR            the counts, as JSON (kept as DIR/measure.json for `check`)
  uv run python ../sandbox/release_clock_proof.py check DIR              each date source beside its vendor's own page (rule 8)
"""

import json
import re
import sqlite3
import sys
import time
from collections import Counter, defaultdict
from datetime import date
from pathlib import Path

import httpx
from sqlalchemy import delete, select

from nimstead import apple, feeds, msproducts
from nimstead.db import Advisory, Asset, Finding, InstalledPackage, LedgerEntry, Org, make_sessionmaker, now
from nimstead.engine.collection import LINUX_SOURCES, MAC_SOURCES, WINDOWS_SOURCES
from nimstead.scan import rescan

NOTICES = ("USN-", "DSA-", "DLA-", "ALSA-", "RLSA-", "SUSE-SU-")  # vendor notices: their `published` is the fix's release
WINDOWS = "Windows 11 Version 24H2 for x64-based Systems"


def session(folder: Path):
    return make_sessionmaker(f"sqlite:///{(folder / 'proof.db').as_posix()}")()


def build(folder: Path, hosts_db: str) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    s = session(folder)
    s.execute(delete(Finding))  # the feeds are kept between runs; the hosts and their findings are made again
    s.execute(delete(InstalledPackage))
    s.execute(delete(LedgerEntry))
    s.execute(delete(Asset))
    s.execute(delete(Org))
    org = Org(name="proof")
    s.add(org)
    s.flush()
    src = sqlite3.connect(f"file:{hosts_db}?mode=ro", uri=True)

    def host(name: str, eco: str, pkgs: list[tuple], sources: tuple, facts: dict) -> None:
        a = Asset(org_id=org.id, hostname=name, ecosystem=eco, agent_key_hash=name, agent_version="0.15.0", facts=facts, last_inventory_at=now(),
                  collection={"v": 1, "sources": {k: {"state": "ok", "count": len(pkgs)} for k in sources}})
        s.add(a)
        s.flush()
        s.add_all(InstalledPackage(asset_id=a.id, ecosystem=e, name=n, version=v, source=so, source_version=sv) for e, n, v, so, sv in pkgs)

    for eco in ("Ubuntu:24.04", "Debian:13", "AlmaLinux:9", "Alpine:v3.21"):  # the first host of each: the demo's real ones
        aid, facts = src.execute("select id, facts from asset where ecosystem=? and kind='host' order by first_seen, hostname limit 1", (eco,)).fetchone()
        pkgs = src.execute("select ecosystem, name, version, source, source_version from installed_package where asset_id=?", (aid,)).fetchall()
        host(eco, eco, pkgs, LINUX_SOURCES, json.loads(facts))
        if eco == "AlmaLinux:9":  # derived, not real: the same packages judged against Rocky's own errata
            host("Rocky Linux:9 (AlmaLinux's packages)", "Rocky Linux:9", [("Rocky Linux:9", n, v.replace(".alma.1", "").replace(".alma", ""), so, sv)
                                                                           for _, n, v, so, sv in pkgs], LINUX_SOURCES, json.loads(facts))
    s.commit()
    times, out = {}, {}

    def timed(name, fn):
        t = time.monotonic()
        out[name] = fn()
        times[name] = round(time.monotonic() - t, 1)
        print(name, times[name], str(out[name])[:300], flush=True)

    if s.scalar(select(Advisory.id).limit(1)) is None:
        in_use = {"Ubuntu:24.04", "Debian:13", "AlmaLinux:9", "Rocky Linux:9", "Alpine:v3.21"}
        for top in ("Ubuntu", "Debian", "AlmaLinux", "Rocky Linux", "Alpine"):
            timed(f"osv {top}", lambda top=top: feeds.sync_osv(s, [top], only=in_use))
        timed("kev", lambda: feeds.sync_kev(s))
        timed("nvd", lambda: feeds.sync_nvd(s, [*map(str, range(2002, date.today().year + 1)), "modified"]))
        timed("msrc", lambda: feeds.sync_msrc(s, 12))
        timed("apple", lambda: feeds.sync_apple(s))
    # a Windows 11 PC three months behind and a Mac one release behind: built from what the feeds just stored
    builds = sorted({e["fixed"] for (rec,) in s.execute(select(Advisory.record).where(Advisory.ecosystem == "Windows", Advisory.package == WINDOWS))
                     for a in rec["affected"] for g in a["ranges"] for e in g["events"] if "fixed" in e}, key=lambda b: [int(x) for x in b.split(".")])
    host("windows-11", "Windows", [("Windows", WINDOWS, builds[-4] if len(builds) > 3 else builds[0], None, None)], WINDOWS_SOURCES,
         {"pending_reboot": False, "edition_id": "Professional"})
    line = max((p for p in s.scalars(select(Advisory.package).where(Advisory.ecosystem == apple.ECOSYSTEM).distinct()) if re.fullmatch(r"macOS \d+", p)),
               key=lambda p: int(p.split()[1]), default=None)
    if line:
        fixed = sorted({e["fixed"] for (rec,) in s.execute(select(Advisory.record).where(Advisory.ecosystem == apple.ECOSYSTEM, Advisory.package == line))
                        for a in rec["affected"] for g in a["ranges"] for e in g["events"] if "fixed" in e and re.fullmatch(r"[\d.]+", e["fixed"])},
                       key=lambda b: [int(x) for x in b.split(".")])
        v = fixed[-3] if len(fixed) > 2 else fixed[0]
        host("mac", "macOS", [(apple.ECOSYSTEM, line, v, None, None)], MAC_SOURCES, {"os_id": "macos", "os_version_id": v, "arch": "arm64"})
    s.commit()
    cache: dict = {}
    t = time.monotonic()
    for a in s.scalars(select(Asset)).all():
        print(a.hostname, rescan(s, a, inventory_received=False, cache=cache), flush=True)
    times["re-match"] = round(time.monotonic() - t, 1)
    if out:  # a run that synced: its times are the record
        (folder / "build.json").write_text(json.dumps({"times_s": times, "synced": {k: str(v)[:500] for k, v in out.items()}}, indent=1), encoding="utf-8")
    print(times, flush=True)


def msrc(folder: Path) -> None:
    raw = folder / "msrc"
    raw.mkdir(parents=True, exist_ok=True)
    http = httpx.Client(follow_redirects=True, timeout=httpx.Timeout(60, read=300), headers={"Accept": "application/json"})

    def get(url):
        for attempt in range(5):
            try:
                r = http.get(url)
                r.raise_for_status()
                return r.json()
            except httpx.TransportError:
                if attempt == 4:
                    raise

    docs = sorted((d for d in get(feeds.MSRC_URL + "updates")["value"] if re.fullmatch(r"\d{4}-[A-Z][a-z]{2}", d["ID"])),
                  key=lambda d: d["InitialReleaseDate"])[-12:]
    first: dict[str, dict] = defaultdict(dict)  # cve -> month -> its first revision date there
    products: dict[str, dict] = defaultdict(dict)  # cve -> month -> products with a fixed build
    words, deltas, unsorted, none = Counter(), Counter(), 0, 0
    for d in docs:
        f = raw / f"{d['ID']}.json"
        if not f.exists():
            f.write_text(json.dumps(get(feeds.MSRC_URL + "cvrf/" + d["ID"])), encoding="utf-8")
        doc = json.loads(f.read_text(encoding="utf-8"))
        names = {p["ProductID"]: p["Value"] for p in doc["ProductTree"]["FullProductName"]}
        month = d["InitialReleaseDate"][:10]
        for v in doc["Vulnerability"]:
            pids = {pid for r in v.get("Remediations", []) if re.fullmatch(r"\d+(\.\d+){2,3}", r.get("FixedBuild") or "") for pid in r["ProductID"]}
            ours = {pid for pid in pids if re.match(r"Windows (10|11|Server)\b", names.get(pid, "")) or msproducts.key_for(names.get(pid, ""), "1.0")}
            if not v["CVE"].startswith("CVE-") or not ours:
                continue
            revs = [r["Date"][:10] for r in v.get("RevisionHistory", []) if r.get("Date")]
            if not revs:
                none += 1
                continue
            unsorted += revs[0] != min(revs)
            first[v["CVE"]][d["ID"]] = min(revs)
            products[v["CVE"]][d["ID"]] = sorted(ours)
            if min(revs)[:7] >= month[:7]:  # new this month, not a restatement of an older CVE
                deltas[(date.fromisoformat(min(revs)) - date.fromisoformat(month)).days] += 1
            for t in v.get("Threats", []):
                if t.get("Type") == 3 and set(t.get("ProductID", [])) & ours:
                    words[(t.get("Description") or {}).get("Value")] += len(set(t["ProductID"]) & ours)
    restated = {c: m for c, m in first.items() if len(m) > 1}
    out = {"documents": [d["ID"] for d in docs], "cves_with_a_fix_for_our_products": len(first), "with_no_revision_history": none,
           "first_entry_is_not_the_earliest": unsorted,
           "days_from_document_date_to_first_publication (new CVEs)": dict(sorted(deltas.items())),
           "new_cves_on_the_document_date": deltas[0], "new_cves_on_another_date": sum(n for k, n in deltas.items() if k),
           "cves_in_two_or_more_documents": len(restated),
           "of_those_first_date_differs_between_documents": sum(len(set(m.values())) > 1 for m in restated.values()),
           "of_those_a_later_document_adds_a_product": sum(any(set(products[c][b]) - set(products[c][a]) for a, b in zip(list(m), list(m)[1:], strict=False))
                                                           for c, m in restated.items()),
           "severity_words (product rows)": dict(words.most_common())}
    (folder / "msrc.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
    print(json.dumps(out, indent=1))


def measure(folder: Path) -> None:
    s = session(folder)
    eco_of = {a.id: a.hostname for a in s.scalars(select(Asset))}
    out: dict = {}
    recs: dict[tuple, list] = {}

    def product(eco, pkg):
        if (eco, pkg) not in recs:
            recs[eco, pkg] = [r for (r,) in s.execute(select(Advisory.record).where(Advisory.ecosystem == eco, Advisory.package == pkg))]
        return recs[eco, pkg]

    samples: dict[str, set] = defaultdict(set)
    for f in s.scalars(select(Finding).where(Finding.status == "open")):
        if f.ecosystem in ("Lifecycle", "WinConfig", "LinuxConfig", "UpdateConfig"):
            continue
        m = out.setdefault(eco_of[f.asset_id], Counter())
        m["open"] += 1
        m["known exploited"] += f.kev
        m["cvss 7 or more"] += (f.cvss or 0) >= 7
        m["no score held"] += f.cvss is None
        m["with a fixed version"] += bool(f.fixed_version)
        scope = f.kev or (f.cvss or 0) >= 7 or f.cvss is None
        m["in scope (V1 rule)"] += scope
        m["in scope and fixable"] += scope and bool(f.fixed_version)
        named = [r for r in product(f.ecosystem, f.package) if r["id"].startswith(NOTICES) and r.get("published")
                 and f.vuln_id in (r["id"], *r.get("aliases", []), *r.get("upstream", []), *r.get("related", []))]
        m["in scope, fixable, a notice names it"] += scope and bool(f.fixed_version) and bool(named)
        m["a release date stored on its records"] += any((r.get("database_specific") or {}).get("released") for r in product(f.ecosystem, f.package)
                                                         if r["id"] in f.advisory_ids)
        for r in named:
            samples[re.match(r"[A-Z]+(-SU)?", r["id"])[0]].add((r["id"], r["published"]))
        for r in product(f.ecosystem, f.package):
            if r["id"] in f.advisory_ids:
                for x in r.get("severity") or []:
                    if not x.get("type", "").startswith("CVSS"):
                        m[f"word: severity {x.get('type')}={x.get('score')}"] += 1
                for a in r.get("affected", []):
                    if u := (a.get("ecosystem_specific") or {}).get("urgency"):
                        m[f"word: urgency={u}"] += 1
                if r["id"].startswith(("ALSA-", "RLSA-", "RHSA-", "SUSE-")) and (w := re.match(r"(\w+):", r.get("summary") or "")):
                    m[f"word: summary {w[1]}"] += 1
    print(json.dumps({"platforms": out, "notice samples (20 each, for T2)": {k: sorted(v)[:: max(1, len(v) // 20)][:20] for k, v in samples.items()}}, indent=1))


def check(folder: Path) -> None:
    """Rule 8: for each date source, 20 records' stored date beside the date on the vendor's own page, as a Markdown table."""
    import io
    import zipfile
    s = session(folder)
    http = httpx.Client(follow_redirects=True, timeout=60, headers={"User-Agent": "release-date-check"})
    picked = json.loads((folder / "measure.json").read_text(encoding="utf-8"))["notice samples (20 each, for T2)"]

    def text(url):
        for attempt in range(4):
            try:
                r = http.get(url)
                if r.status_code == 200:
                    return r.text
            except httpx.TransportError:
                pass
            time.sleep(2 * attempt)
        return ""

    def debian(kind):  # Debian's own list: "[30 Jul 2026] DSA-6404-1 pkg - security update"
        out = {}
        for d, i in re.findall(r"^\[(\d+ \w+ \d+)\] (D[SL]A-[\d-]+)", text(f"https://salsa.debian.org/security-tracker-team/security-tracker/-/raw/master/data/{kind}/list"), re.M):
            out[i] = time.strftime("%Y-%m-%d", time.strptime(d, "%d %b %Y"))
        return out

    rows = []
    for i, d in picked.get("USN", []):
        said = (json.loads(text(f"https://ubuntu.com/security/notices/{i}.json") or "{}").get("published") or "")[:10]
        if not said:  # ubuntu.com has no page for a few notices: Canonical's own notices repository is the vendor's record too
            raw = text(f"https://raw.githubusercontent.com/canonical/ubuntu-security-notices/main/osv/usn/{i}.json")
            said = (json.loads(raw or "{}").get("published") or "")[:10] + " (Canonical's notices repository; no page on ubuntu.com)"
        rows.append(("USN", i, d[:10], said))
    dsa = debian("DSA")
    for i, d in picked.get("DSA", []):
        rows.append(("DSA", i, d[:10], dsa.get(i, "")))
    for i, d in sorted(debian("DLA").items(), reverse=True)[:20]:  # no Debian LTS host here: the stored date is OSV's own
        rows.append(("DLA", i, (json.loads(text(f"https://api.osv.dev/v1/vulns/{i}") or "{}").get("published") or "")[:10], d))
    for i, d in picked.get("ALSA", []):
        m = re.search(r"Release date:\s*(?:<[^>]*>\s*)*(\d{4}-\d\d-\d\d)", text(f"https://errata.almalinux.org/9/{i.replace(':', '-')}.html"))
        rows.append(("ALSA", i, d[:10], m[1] if m else ""))
    for i, d in picked.get("RLSA", []):
        j = json.loads(text(f"https://apollo.build.resf.org/api/v3/advisories/{i}") or "{}")
        rows.append(("RLSA", i, d[:10], f"{(j.get('published_at') or '')[:10]} (rocky_published_at {(j.get('rocky_published_at') or '')[:10]})"))
    z = zipfile.ZipFile(io.BytesIO(http.get(feeds.OSV_URL.format("SUSE")).content))  # no SUSE host here: OSV's own records, newest first
    for name in sorted((n for n in z.namelist() if n.startswith("SUSE-SU-2026")), reverse=True)[:400:20]:
        rec = json.loads(z.read(name))
        n = rec["id"].removeprefix("SUSE-SU-").replace(":", "")
        page = text(f"https://www.suse.com/support/update/announcement/{rec['id'][8:12]}/suse-su-{n}/")
        m = re.search(r"Release Date:\s*(?:<[^>]*>\s*)*(\d{4}-\d\d-\d\d)", page)
        rows.append(("SUSE-SU", rec["id"], rec.get("published", "")[:10], m[1] if m else ""))
    page = re.sub(r"<[^>]*>", "|", text("https://support.apple.com/en-us/100100"))  # Apple's own list of security releases
    apple_said = {v: time.strftime("%Y-%m-%d", time.strptime(d, "%d %b %Y"))
                  for v, d in re.findall(r"macOS [A-Za-z ]+?(\d+(?:\.\d+)+)\|[^0-9]*?(\d{2} \w{3} \d{4})", page)}
    stored = {}
    for (rec,) in s.execute(select(Advisory.record).where(Advisory.ecosystem == apple.ECOSYSTEM, Advisory.package.like("macOS %"))):
        for a in rec["affected"]:
            for g in a["ranges"]:
                for e in g["events"]:
                    if "fixed" in e and (d := (rec.get("database_specific") or {}).get("released")):
                        stored[e["fixed"]] = min(d, stored.get(e["fixed"], d))
    for v in sorted(set(stored) & set(apple_said), key=lambda v: [int(x) for x in v.split(".")], reverse=True)[:20]:
        rows.append(("Apple", f"macOS {v}", stored[v], apple_said[v]))
    docs = sorted((folder / "msrc").glob("*.json"))
    seen = 0
    for f in docs[-4:]:  # Microsoft: the first revision date beside the release date its update guide's own API gives
        doc = json.loads(f.read_text(encoding="utf-8"))
        names = {p["ProductID"]: p["Value"] for p in doc["ProductTree"]["FullProductName"]}
        windows = [v for v in doc["Vulnerability"] if any(re.match(r"Windows (10|11|Server)\b", names.get(pid, ""))
                                                           for r in v.get("Remediations", []) if r.get("FixedBuild") for pid in r["ProductID"])]
        first = lambda v: min((r["Date"][:10] for r in v.get("RevisionHistory", []) if r.get("Date")), default="")  # noqa: E731
        off = [v for v in windows if first(v) != doc["DocumentTracking"]["InitialReleaseDate"][:10]]  # the ones the month's date gets wrong
        for v in (off[:: max(1, len(off) // 4)][:4] + windows[3:4]):
            revs = [r["Date"][:10] for r in v.get("RevisionHistory", []) if r.get("Date")]
            j = json.loads(text(f"https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability?$filter=cveNumber eq '{v['CVE']}'") or "{}")
            rows.append(("Microsoft", v["CVE"], min(revs, default=""), ((j.get("value") or [{}])[0].get("releaseDate") or "")[:10]))
            seen += 1
    print("| Source | Record | Stored | Vendor's own | Same |\n|---|---|---|---|---|")
    for src, i, ours, theirs in rows:
        print(f"| {src} | {i} | {ours} | {theirs} | {'yes' if ours and ours == theirs[:10] else 'NO'} |")
    print({k: f"{sum(o and o == t[:10] for s_, _, o, t in rows if s_ == k)}/{sum(s_ == k for s_, *_ in rows)}" for k in dict.fromkeys(r[0] for r in rows)})


if __name__ == "__main__":
    {"build": build, "msrc": msrc, "measure": measure, "check": check}[sys.argv[1]](Path(sys.argv[2]), *sys.argv[3:4])
