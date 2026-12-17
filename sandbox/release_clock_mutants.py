"""Apply one small change at a time to a scratch copy of the source and check the release-clock tests notice. Args: COPY_SRC API_DIR"""
import os
import subprocess
import sys
from pathlib import Path

src, api = Path(sys.argv[1]), sys.argv[2]
MUTANTS = [
    ("evidence.py", "    if (cvss or 0) >= 7:\n        return \"cvss\"", "    if (cvss or 0) > 7:\n        return \"cvss\"", "score of exactly 7 left out"),
    ("evidence.py", "    if vendor_severity in VENDOR_HIGH:", "    if vendor_severity in ():", "vendor rating ignored"),
    ("evidence.py", "VENDOR_HIGH = frozenset(risk.VENDOR_WORDS[:3])", "VENDOR_HIGH = frozenset(risk.VENDOR_WORDS[:1])", "important and high not counted as high"),
    ("evidence.py", "return \"unrated\" if vendor_severity is None and cvss is None", "return \"unrated\" if cvss is None", "a rating below high treated as unrated"),
    ("evidence.py", "    if kev:\n        return \"kev\"", "    if False:\n        return \"kev\"", "known exploited dropped"),
    ("evidence.py", "(released <= day and not came_back)", "(released < day and not came_back)", "release on the detection day not used"),
    ("evidence.py", "(released <= day and not came_back)", "(released <= day)", "a finding that came back timed from release"),
    ("evidence.py", "(released > day and fix_seen is not None and released <= fix_seen.date())", "(released > day)", "a later date used without a fix seen arriving"),
    ("evidence.py", "(released > day and fix_seen is not None and released <= fix_seen.date())", "(released > day and fix_seen is not None)", "a date after the fix was seen restarts the count"),
    ("evidence.py", "    if fix_seen is not None and fix_seen > first_seen and (released is None or released > day):", "    if False:", "fix-seen clock removed"),
    ("evidence.py", "        ce_late = age > 14", "        ce_late = age > 15", "15 days allowed"),
    ("scan.py", "            lacks = cmp(fixed, installed) > 0", "            lacks = cmp(fixed, installed) >= 0", "a notice the host installed dates it"),
    ("scan.py", "        if lacks and (released is None or day < released):", "        if lacks and (released is None or day > released):", "the later notice wins"),
    ("scan.py", "        if m.released and (f.released is None or m.released < f.released):", "        if m.released:", "a release date may move later"),
    ("scan.py", "            f.released = f.fix_seen = None  # and dated afresh", "            pass  # and dated afresh", "a returning finding keeps its old date"),
    ("scan.py", "        if m.fixed and f.fix_seen is None and (fresh or (key in was_open and not f.fixed_version)):", "        if m.fixed and f.fix_seen is None and (key in was_open and not f.fixed_version):", "a fix held from the start is not recorded"),
    ("scan.py", 'NOTICE_DATED = ("USN-", "DSA-", "DLA-", "RLSA-", "SUSE-SU-")', 'NOTICE_DATED = ("USN-", "DSA-", "DLA-", "RLSA-", "SUSE-SU-", "ALSA-", "UBUNTU-CVE-")', "unchecked sources read"),
    ("feeds.py", "    return min(days, default=document[:10])", "    return days[0] if days else document[:10]", "first revision entry, not the earliest"),
    ("feeds.py", "            if (aid, pkg) in new and was and was < new[aid, pkg][\"released\"]:", "            if False:", "a re-read may store a later date"),
    # the Findings filter (SQL) and the facts on each finding
    ("evidence.py", "Finding.cvss >= 7, Finding.kev,", "Finding.cvss > 7, Finding.kev,", "filter: score of exactly 7 left out"),
    ("evidence.py", "    in_scope = or_(Finding.vendor_severity.in_(VENDOR_HIGH), ", "    in_scope = or_(Finding.vendor_severity.in_(()), ", "filter: vendor rating ignored"),
    ("evidence.py", "and_(Finding.released <= seen_day, ~back)", "and_(Finding.released <= seen_day)", "filter: a finding that came back timed from release"),
    ("evidence.py", "and_(Finding.released <= seen_day, ~back)", "and_(Finding.released < seen_day, ~back)", "filter: release on the detection day not used"),
    ("evidence.py", "and_(Finding.released > seen_day, Finding.fix_seen.is_not(None), Finding.released <= func.date(Finding.fix_seen))", "and_(Finding.released > seen_day)", "filter: a later date used without a fix seen arriving"),
    ("evidence.py", "and_(Finding.released > seen_day, Finding.fix_seen.is_not(None), Finding.released <= func.date(Finding.fix_seen))",
     "and_(Finding.released > seen_day, Finding.fix_seen.is_not(None))", "filter: a date after the fix was seen restarts the count"),
    ("evidence.py", "Finding.fix_seen > Finding.first_seen, or_(Finding.released.is_(None), Finding.released > seen_day))",
     "Finding.fix_seen > Finding.first_seen, Finding.released.is_(None))", "filter: the fix-seen count dropped when a later date is held"),
    ("evidence.py", "(from_release, Finding.released < cut.date())", "(from_release, Finding.released <= cut.date())", "filter: late on the 14th day"),
    ("evidence.py", "(from_fix_seen, Finding.fix_seen < cut)", "(from_fix_seen, Finding.first_seen < cut)", "filter: fix-seen clock ignored"),
    ("evidence.py", "    return and_(Finding.status == \"open\", in_scope, late, ~no_fix)", "    return and_(Finding.status == \"open\", in_scope, late)", "filter: findings with no fix listed as late"),
    ("evidence.py", "    return and_(Finding.status == \"open\", in_scope, late, ~no_fix)", "    return and_(in_scope, late, ~no_fix)", "filter: accepted findings listed"),
    ("evidence.py", "and_(Finding.vendor_severity.is_(None), Finding.cvss.is_(None), Finding.ecosystem.not_in(NOT_UPDATES)))\n    no_fix",
     "and_(Finding.cvss.is_(None), Finding.ecosystem.not_in(NOT_UPDATES)))\n    no_fix", "filter: a rating below high treated as unrated"),
    ("evidence.py", "    return not fixed_version and released is None and fix_seen is None and ecosystem not in NOT_UPDATES", "    return not fixed_version and fix_seen is None and ecosystem not in NOT_UPDATES", "a dated finding called fixless"),
    ("evidence.py", "    return not fixed_version and released is None and fix_seen is None and ecosystem not in NOT_UPDATES", "    return not fixed_version and released is None and ecosystem not in NOT_UPDATES", "a finding that held a fix called fixless"),
    ('evidence.py', '    counted = f.status == "open" and not ce_no_fix(f.fixed_version, f.released, f.fix_seen, f.ecosystem)', '    counted = not ce_no_fix(f.fixed_version, f.released, f.fix_seen, f.ecosystem)', 'a deadline on an accepted finding'),
    ("evidence.py", "    last = since + timedelta(days=14)", "    last = since + timedelta(days=15)", "the finding's last day one late"),
    ("evidence.py", "             and m[\"ce_unsupported_open\"] == 0 and m[\"ce_unsupported_accepted\"] == 0)", "             and m[\"ce_unsupported_open\"] == 0)", "accepted unsupported software passes"),
    ("evidence.py", "        if vuln_id == AUTO_UPDATE_OFF and status != \"resolved\":", "        if vuln_id == AUTO_UPDATE_OFF:", "a policy put right still named"),
    ("evidence.py", "        age = days if clock == \"detection\" else days_since(since, closed or end)", "        age = days", "the report always counts from detection"),
    ("evidence.py", "    return head if release else \"Settings and exposures\" if ecosystem in NOT_UPDATES else \"Application packages\"", "    return head", "platforms not grouped"),
    ("scan.py", "        for day in (ds.get(\"released\"), *(b.get(\"date\") for b in ds.get(\"bsi\") or [])):", "        for day in (ds.get(\"released\"),):", "Apple's earlier background fix ignored"),
    # what the independent review found (T20)
    ("scan.py", "        if m.fixed and f.fix_seen is None and (fresh or (key in was_open and not f.fixed_version)):", "        if m.fixed and (fresh or (key in was_open and not f.fixed_version)):", "a fix that returns restarts the count"),
    ("scan.py", "            if eco not in RELEASE_DATED:\n                f.released = None", "            if True:\n                f.released = None", "a new Windows build re-reads a date the row restated later"),
    ("scan.py", "            if not m.fixed:\n                f.fix_seen = None", "            if False:\n                f.fix_seen = None", "a host that installed the fix is still counted with nothing to install"),
    ("scan.py", "        f.vendor_severity = m.vendor_severity  #", "        f.vendor_severity = m.vendor_severity or f.vendor_severity  #", "a rating the vendor withdrew stays"),
    ('scan.py', '            if eco.startswith("Debian"):', '            if True:', "another ecosystem's stray urgency read as a rating"),
    ('scan.py', '        if r.get("withdrawn") or not str(r.get("id", "")).startswith(NOTICE_DATED):', '        if not str(r.get("id", "")).startswith(NOTICE_DATED):', 'a withdrawn notice dates a finding'),
    ('scan.py', 'NOTICE_DATED = ("USN-", ', 'NOTICE_DATED = ("GHSA-", "RHSA-", "ALSA-", "USN-", ', 'a source that failed the check is read'),
    ('scan.py', 'for k in ("aliases", "upstream", "related")', 'for k in ("aliases", "upstream")', "Debian's related CVEs not read"),
    ('scan.py', '        except (ValueError, TypeError, AttributeError):\n            continue\n        if lacks', '        except (TypeError, AttributeError):\n            continue\n        if lacks', "a version that can't be compared stops the re-match"),
    ('scan.py', '            if not rec.get("withdrawn"):', '            if True:', 'the fill reads a withdrawn record'),
    ("evidence.py", "if fix_seen and fix_seen > first_seen else None,", "if fix_seen else None,", "the pack shows a fix-seen moment that was no arrival"),
    ("evidence.py", "Finding.released.is_(None), Finding.fix_seen.is_(None), Finding.ecosystem.not_in(NOT_UPDATES))\n    return", "Finding.released.is_(None), Finding.ecosystem.not_in(NOT_UPDATES))\n    return", "filter: a fix that left the feed excuses the finding"),
    ('feeds.py', 'for (i, _), m in have.items() if not i.startswith("M365-")}', 'for (i, _), m in have.items()}', 'a month is skipped because Office synced'),
    ('feeds.py', '                elif (rec["id"], name) in marked:', '                elif have[(rec["id"], name)] == "":', 'a row two old months carry keeps the older build'),
    ('feeds.py', 'd := str(r.get("Date") or "")[:10]) and d >= floor]', 'd := str(r.get("Date") or "")[:10])]', 'a revision date before the CVE existed is used'),
    ('feeds.py', 'out.get("msrc"), out.get("office"), out.get("apple"))', 'out.get("msrc"), out.get("apple"))', 'the fill runs though Office failed'),
    ('feeds.py', '    dated = (*out["osv"].values(), out.get("msrc")', '    dated = (out.get("msrc")', "the fill runs though a distribution's feed failed"),
    ('app.py', 'a.kind, bool(evidence.came_back(s, f.org_id, [f.id]))),', 'a.kind, False),', "a finding's own page forgets it came back"),
    ("app.py", "                back = evidence.came_back(s2, org_id)", "                back = set()", "the CSV forgets a finding came back"),
    ("scan.py", "        if f.installed_version and f.installed_version != version:", "        if False:", "a finding keeps the date of a fix the host has installed"),
    ("scan.py", "for p in ((pkg, pkg + HOTPATCH) if eco == \"Windows\" else (pkg,))})", "for p in (pkg,)})", "the fill misses a Windows product's hotpatch rows"),
    ("scan.py", ".where(or_(Finding.released.is_(None), Finding.ecosystem.in_(RELEASE_DATED))).order_by", ".where(or_(Finding.released.is_(None), Finding.ecosystem.in_(()))).order_by", "the fill leaves a Microsoft date written in the upgrade window"),
    ("scan.py", ".where(or_(Finding.released.is_(None), Finding.ecosystem.in_(RELEASE_DATED))).order_by", ".where(or_(Finding.released.is_(None) & Finding.vendor_severity.is_(None), Finding.ecosystem.in_(RELEASE_DATED))).order_by", "the fill leaves a finding rated in the upgrade window undated"),
    ("scan.py", "        if (released or severity) and [released, severity] != held:", "        if released or severity:", "the fill counts what it did not change"),
    ('feeds.py', 'name + suffix) not in marked:\n                        continue', 'name + suffix) not in marked or True:\n                        continue', "an old month's Windows rows never read again"),
    ("app.py", "        return [finding_json(x, h, due, kind, x.id in back) for x, h, due, kind in rows]", "        return [finding_json(x, h, due, kind) for x, h, due, kind in rows]", "the list forgets a finding came back"),
]
env = {**os.environ, "PYTHONPATH": str(src)}
tests = ["tests/test_release_clock.py", "tests/test_msrc_products.py", "tests/test_feeds_apple.py", "tests/test_windows.py"]
survived = []
for name, old, new, what in MUTANTS:
    path = src / "nimstead" / name
    text = path.read_text(encoding="utf-8")
    if text.count(old) != 1:
        print("NOT APPLIED", what, text.count(old))
        survived.append(what + " (not applied)")
        continue
    path.write_text(text.replace(old, new), encoding="utf-8")
    try:
        r = subprocess.run(["uv", "run", "pytest", "-q", "-x", "-p", "no:cacheprovider", *tests], cwd=api, env=env, capture_output=True, text=True)
    finally:
        path.write_text(text, encoding="utf-8")
    caught = r.returncode != 0
    print("caught  " if caught else "SURVIVED", what, flush=True)
    if not caught:
        survived.append(what)
print("survivors:", survived)
