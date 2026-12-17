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
    ("evidence.py", "(released > day and fix_seen is not None)", "(released > day)", "a later date used without a fix seen arriving"),
    ("evidence.py", "    if released is None and fix_seen is not None and fix_seen > first_seen:", "    if False:", "fix-seen clock removed"),
    ("evidence.py", "        ce_late = age > 14", "        ce_late = age > 15", "15 days allowed"),
    ("scan.py", "            lacks = cmp(fixed, installed) > 0", "            lacks = cmp(fixed, installed) >= 0", "a notice the host installed dates it"),
    ("scan.py", "        if lacks and (released is None or day < released):", "        if lacks and (released is None or day > released):", "the later notice wins"),
    ("scan.py", "        if m.released and (f.released is None or m.released < f.released):", "        if m.released:", "a release date may move later"),
    ("scan.py", "            f.released = f.fix_seen = None  # and dated afresh", "            pass  # and dated afresh", "a returning finding keeps its old date"),
    ("scan.py", "        if key in was_open and not f.fixed_version and m.fixed:", "        if not f.fixed_version and m.fixed:", "fix_seen set on a finding first seen with its fix"),
    ("scan.py", 'NOTICE_DATED = ("USN-", "DSA-", "DLA-", "RLSA-", "SUSE-SU-")', 'NOTICE_DATED = ("USN-", "DSA-", "DLA-", "RLSA-", "SUSE-SU-", "ALSA-", "UBUNTU-CVE-")', "unchecked sources read"),
    ("feeds.py", "    return min(days, default=document[:10])", "    return days[0] if days else document[:10]", "first revision entry, not the earliest"),
    ("feeds.py", "            if (aid, pkg) in new and was and was < new[aid, pkg][\"released\"]:", "            if False:", "a re-read may store a later date"),
]
env = {**os.environ, "PYTHONPATH": str(src)}
tests = ["tests/test_release_clock.py", "tests/test_msrc_products.py"]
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
