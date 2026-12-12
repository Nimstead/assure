"""Accuracy oracle for macOS and Safari (tasks/todo-macos.md Checkpoint B). For every release of every line in the recorded
feeds, the CVEs the engine finds open on that release must be exactly those a later release of the same line fixed and no
release up to it did. "Fixed" is read here straight from the feeds, not through apple.records: Apple's CSAF document for
the release where one is recorded (Apple's own statement), else SOFA's list for it. Background Security Improvements aren't
applied: each release is judged as shipped.

--apple-pages also reads Apple's security page for 3 releases per line (the newest with a page) and compares its CVEs
with the release's fixed list: the check of SOFA's index against Apple's own words.

Run from api/:  uv run python ../sandbox/macos_oracle.py [--apple-pages]
Writes sandbox/last_run_macos_oracle.json; exits 1 on any unexplained difference.
"""

import json
import re
import sys
import time
from datetime import date
from pathlib import Path

from nimstead import apple
from nimstead.engine.collection import Inventory
from nimstead.engine.content import Content
from nimstead.engine.evaluate import evaluate
from nimstead.engine.model import Outcome

FIX = Path(__file__).parents[1] / "api" / "tests" / "fixtures" / "macos"
CVE = re.compile(r"CVE-\d{4}-\d{4,7}")


def load():
    feeds = {k: json.loads((FIX / f"sofa_{k.lower()}_v2.json").read_text(encoding="utf-8")) for k in ("macOS", "Safari")}
    line_list = [ln for k, feed in feeds.items() for ln in apple.lines(feed, k)]
    docs = {p.stem: json.loads(p.read_text(encoding="utf-8")) for p in (FIX / "csaf").glob("*.json")}
    return line_list, docs


def fixed_by(release: dict, product: str, docs: dict) -> tuple[set[str], str]:
    """A release's fixed CVEs, from Apple's CSAF where recorded, else SOFA's list."""
    doc = docs.get(release["advisory"] or "")
    got = apple.csaf_cves(doc, product, release["version"]) if doc else None
    return (got, "csaf") if got is not None else (set(release["cves"]), "sofa")


def inventory(ln: dict, version: str) -> Inventory:
    mac = ln["product"] == "macOS"
    pkgs = [{"ecosystem": "Apple", "name": ln["package"] if mac else "Safari", "version": version}]
    src = {"sw_vers": {"state": "ok" if mac else "failed", "count": int(mac)}, "safari": {"state": "failed" if mac else "ok", "count": int(not mac)},
           "mac_apps": {"state": "ok", "count": 0}}
    return Inventory.from_doc({"hostname": "oracle", "os_name": f"macOS {version}" if mac else "macOS", "ecosystem": "macOS", "agent_version": "0.14.0",
                               "collected_at": "2026-12-11T00:00:00Z", "facts": {"os_id": "macos", "os_version_id": version if mac else ""},
                               "packages": pkgs, "collection": {"v": 1, "sources": src}})


def compare(line_list: list[dict], docs: dict) -> dict:
    rows, _ = apple.records(line_list, {r["advisory"]: (apple.csaf_cves(docs[r["advisory"]], ln["product"], r["version"]))
                                        for ln in line_list for r in ln["releases"] if r["advisory"] in docs})
    recs: dict = {}
    for (_, pkg), rec in rows.items():
        recs.setdefault(("Apple", pkg), []).append(rec)
    content = Content.make(recs)
    out, bad = [], 0
    for ln in line_list:
        fixes = [(r, *fixed_by(r, ln["product"], docs)) for r in ln["releases"]]
        for k, (r, _, _) in enumerate(fixes):
            before = set().union(*(f for _, f, _ in fixes[:k + 1]))
            want = set().union(*(f for _, f, _ in fixes[k + 1:])) - before
            vs = [v for v in evaluate(inventory(ln, r["version"]), content) if v.ecosystem == "Apple" and v.vuln_id]
            got = {v.vuln_id for v in vs if v.outcome == Outcome.VULNERABLE}
            unsure = sorted({v.vuln_id for v in vs if v.outcome == Outcome.UNDETERMINED})
            missing, extra = sorted(want - got), sorted(got - want)
            bad += bool(missing or extra)
            out.append({"line": ln["package"], "release": r["version"], "open": len(got), "expected": len(want),
                        "missing": missing, "extra": extra, "undetermined": unsure})
    return {"releases": len(out), "differences": bad, "by_release": out}


def apple_pages(line_list: list[dict], docs: dict, per_line: int = 3) -> list[dict]:
    import httpx
    out = []
    with httpx.Client(timeout=60, follow_redirects=True, headers={"User-Agent": "nimstead-sandbox"}) as client:
        for ln in line_list:
            for r in [r for r in reversed(ln["releases"]) if r["url"] and r["cves"]][:per_line]:
                time.sleep(1)
                page = client.get(r["url"])
                theirs = set(CVE.findall(page.text)) if page.status_code == 200 else None
                ours, source = fixed_by(r, ln["product"], docs)
                out.append({"line": ln["package"], "release": r["version"], "url": r["url"], "status": page.status_code, "source": source,
                            "agree": theirs == ours if theirs is not None else None,
                            "only_apple_page": sorted((theirs or set()) - ours), "only_ours": sorted(ours - (theirs or set()))})
                print(out[-1]["line"], out[-1]["release"], out[-1]["status"], "agree" if out[-1]["agree"] else out[-1], flush=True)
    return out


def main() -> int:
    line_list, docs = load()
    result = {"date": date.today().isoformat(), "fixtures": "api/tests/fixtures/macos (SOFA v2, 7 Apple CSAF documents)",
              **compare(line_list, docs)}
    if "--apple-pages" in sys.argv:
        result["apple_pages"] = apple_pages(line_list, docs)
    path = Path(__file__).with_name("last_run_macos_oracle.json")
    path.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    print(f"{result['releases']} releases, {result['differences']} with differences; wrote {path}")
    return 1 if result["differences"] else 0


if __name__ == "__main__":
    sys.exit(main())
