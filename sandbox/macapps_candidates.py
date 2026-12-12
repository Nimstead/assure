"""Which curated Mac apps (macapps.APPS) have NVD data a Mac can match (tasks/todo-macos.md T8a). For each curated key's CPEs,
NVD's CVE API lists every CVE naming the product; winapps.advisories(platform="mac") says how many give a MacApp row and
how many only a Windows one. A key with no Mac rows comes out of macapps.APPS. It never edits macapps.py.

NVD's public API allows 5 requests in 30 seconds without a key: about a minute a product.

Run from api/:  uv run python ../sandbox/macapps_candidates.py
Writes sandbox/last_run_macapps_candidates.json.
"""

import json
import sys
import time
from datetime import date
from pathlib import Path

import httpx

from nimstead import macapps, winapps

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE = 2000


def cves(client: httpx.Client, cpe: str):
    start = 0
    while True:
        for attempt in range(5):
            time.sleep(6.5)  # NVD's public rate: 5 requests in a rolling 30 seconds
            r = client.get(API, params={"virtualMatchString": f"cpe:2.3:a:{cpe}", "startIndex": start, "resultsPerPage": PAGE})
            if r.status_code == 200:
                break
            print(f"  {cpe}: HTTP {r.status_code}, retrying", file=sys.stderr)
            time.sleep(30 * (attempt + 1))
        else:
            r.raise_for_status()
        body = r.json()
        yield from (v["cve"] for v in body["vulnerabilities"])
        start += PAGE
        if start >= body["totalResults"]:
            return


def main() -> None:
    by_key = {p.key: p for p in winapps.PRODUCTS}
    out = {}
    with httpx.Client(timeout=120, headers={"User-Agent": "nimstead-sandbox"}) as client:
        for key in sorted(macapps.KEYS):
            mac, win, seen = 0, 0, set()
            for cpe in by_key[key].cpes or (key,):
                for c in cves(client, cpe):
                    if c["id"] in seen or c.get("vulnStatus") == "Rejected":
                        continue
                    seen.add(c["id"])
                    mac += any(k == key for k, _ in winapps.advisories(c, platform="mac"))
                    win += any(k == key for k, _ in winapps.advisories(c))
            out[key] = {"nvd_cves": len(seen), "mac_rows": mac, "windows_rows": win}
            print(key, out[key], flush=True)
    keep = sorted(k for k, v in out.items() if v["mac_rows"])
    path = Path(__file__).with_name("last_run_macapps_candidates.json")
    path.write_text(json.dumps({"date": date.today().isoformat(), "products": out, "keep": keep,
                                "drop": sorted(set(out) - set(keep))}, indent=1) + "\n", encoding="utf-8")
    print(f"keep {len(keep)}, drop {sorted(set(out) - set(keep))}; wrote {path}")


if __name__ == "__main__":
    main()
