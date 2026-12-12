"""Dev only: load the OSV test fixtures (+ one fake KEV entry) into ./nimstead.db so the UI has findings.

    cd api && uv run python ../web/scripts/seed.py
"""
import json
from pathlib import Path

from sqlalchemy.orm import sessionmaker

from nimstead.db import Advisory, Kev, make_engine
from nimstead.match import normalize_ecosystem

fixtures = Path(__file__).resolve().parents[2] / "api" / "tests" / "fixtures" / "osv"
s = sessionmaker(make_engine())()
for f in fixtures.glob("*.json"):
    d = json.loads(f.read_text())
    if "records" not in d:
        continue
    for r in d["records"]:
        s.merge(Advisory(id=r["id"], ecosystem=normalize_ecosystem(d["ecosystem"]), package=d["name"], record=r))
s.merge(Kev(cve="CVE-2024-35195", date_added="2024-06-01"))
W11 = "Windows 11 Version 25H2 for x64-based Systems"
s.merge(Advisory(id="MSRC-CVE-2026-100201-1", ecosystem="Windows", package=W11, record={  # shaped as feeds.sync_msrc stores it
    "id": "MSRC-CVE-2026-100201-1", "aliases": ["CVE-2026-100201"], "modified": "2026-10-14", "summary": "Windows bug (KB5127648)",
    "database_specific": {"kb": "5127648", "hotpatch": False, "released": "2026-10-14"},
    "affected": [{"package": {"ecosystem": "Windows", "name": W11},
                  "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "10.0.26200.9711"}]}]}]}))
# a Mac (tasks/todo-macos.md T9): one macOS 26 fix as feeds.sync_apple stores Apple's CSAF, and one Chrome fix as a MacApp row
s.merge(Advisory(id="APPLE-149719-CVE-2026-111497", ecosystem="Apple", package="macOS 26", record={
    "id": "APPLE-149719-CVE-2026-111497", "aliases": ["CVE-2026-111497"], "modified": "2026-12-01", "summary": "Brotli: processing a file may lead to memory corruption",
    "database_specific": {"advisory": "149719", "source": "csaf", "released": "2026-12-01", "url": "https://support.apple.com/en-us/149719"},
    "affected": [{"package": {"ecosystem": "Apple", "name": "macOS 26"},
                  "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "26.7.3"}]}]}]}))
s.merge(Advisory(id="CVE-2026-150001", ecosystem="MacApp", package="google:chrome", record={
    "id": "CVE-2026-150001", "aliases": [], "modified": "2026-12-01", "summary": "Chrome: use after free in V8",
    "affected": [{"package": {"ecosystem": "MacApp", "name": "google:chrome"},
                  "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "158.0.8127.110"}]}]}]}))
s.commit()
print("seeded")
