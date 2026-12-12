"""Performance check at realistic scale: N hosts x ~600 packages, ~100k advisories, ~300 findings per host.

Run from api/:  uv run python ../sandbox/perf.py [--assets 1000] [--containers 10] [--apps 500] [--tickets] [--runtime] [--db postgresql+psycopg://...]
Sizes follow the real-host runs (Debian 13: 164 pkgs / 274 findings, Ubuntu 24.04: 523 / 369). Times every
user-facing endpoint the home page and findings views hit, agent inventory ingest, and the hourly re-match.
--containers N: each host also reports N running containers drawn from IMAGES shared images (tasks/plan-containers.md
C12), timing those reports and the hourly re-match before and after the images exist.
--apps N (with --containers): each image also carries N npm packages read inside it, 5 of them vulnerable
(tasks/spec-workloads.md success criterion 7).
--tickets: after the re-match, time a ticket sync's own work against an in-process GitLab fake (tasks/spec-tickets.md).
--paths [--entry-every N]: each inventory also carries an access read (tasks/spec-paths.md criterion 7); one host in N (20)
is a way in.
--macs N: N of the hosts are Macs (tasks/spec-macos.md criterion 6), spread through the fleet, each reporting an older
release of macOS 14, 15 or 26, Safari and 10 curated apps (a handful behind), as agent 0.14.0 sends them. Apple's rows are
the recorded SOFA and CSAF feeds' (api/tests/fixtures/macos), and each curated app has 100 synthetic advisories.
With --macs-patched each Mac runs the newest release of its major and the newest Safari, its apps current but one a few
versions behind: a managed fleet, where --macs alone is the unpatched worst case.
--runtime: each inventory also carries what runs (tasks/spec-runtime.md criterion 7): 60 programs loading 25 of the host's
packages each, 3 of them listening on the network, every package native, and on every tenth host one program running a
replaced copy; a second report per host 7 days later exercises the memory.
Writes sandbox/last_run_perf_<sqlite|postgresql>[_containers][_apps][_tickets][_runtime][_macs].json.
"""

import functools
import json
import os
import random
import statistics
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TMP = Path(tempfile.mkdtemp(prefix="nimstead-perf-"))
os.environ.update(NIMSTEAD_SECURE_COOKIES="0", NIMSTEAD_INVENTORY_MIN_SECONDS="0", NIMSTEAD_SIGNING_KEY_FILE=str(TMP / "k.pem"),
                  NIMSTEAD_CHECKPOINT_DIR=str(TMP / "cp"), NIMSTEAD_SECRET_KEY_FILE=str(TMP / "secret.key"))

from agentdoc import with_document  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from signin import signup  # noqa: E402  first account + its admin's TOTP sign-in
from sqlalchemy import insert  # noqa: E402

from nimstead.app import create_app  # noqa: E402
from nimstead.db import Advisory, make_sessionmaker  # noqa: E402

ASSETS = int(sys.argv[sys.argv.index("--assets") + 1]) if "--assets" in sys.argv else 1000
CONTAINERS = int(sys.argv[sys.argv.index("--containers") + 1]) if "--containers" in sys.argv else 0
TICKETS = "--tickets" in sys.argv
APPS = int(sys.argv[sys.argv.index("--apps") + 1]) if "--apps" in sys.argv else 0
RUNTIME = "--runtime" in sys.argv
MACS = int(sys.argv[sys.argv.index("--macs") + 1]) if "--macs" in sys.argv else 0
MACS_PATCHED = "--macs-patched" in sys.argv
MAC_APP_ADVISORIES, MAC_APPS_PER_HOST = 100, 10
PATHS = "--paths" in sys.argv  # tasks/spec-paths.md criterion 7; implies a runtime read
HELD, TRUSTED = 3, 20  # keys each host holds and trusts
# one host in 20 listens on the network (about 50 ways in); --entry-every 1 makes every host a way in, as Debian 13's sshd flaw
# does on each host whose sshd listens (ship review: a walk per start took 10 s)
ENTRY_EVERY = int(sys.argv[sys.argv.index("--entry-every") + 1]) if "--entry-every" in sys.argv else 20


def fp(k):
    return "SHA256:" + f"{k:043d}"


def access_read(n):
    """A host's access read, as agent 0.11.0 sends it: its own keys (root's and deploy's), 20 trusted from the whole fleet's,
    so each key opens about seven other machines, and on every tenth host a cron file anyone can write (a way up)."""
    keys = [fp(n * HELD + j) for j in range(HELD)]
    trusted = rnd.sample(range(ASSETS * HELD), TRUSTED)
    return {"v": 1, "state": "ok", "problem": None,
            "sshd": {"installed": True, "permitrootlogin": "prohibit-password", "pubkeyauthentication": "yes", "passwordauthentication": "no",
                     "kbdinteractiveauthentication": "no", "permitemptypasswords": "no", "strictmodes": "yes", "authorizedkeysfile": [".ssh/authorized_keys"],
                     "authorizedkeyscommand": False, "allowusers": [], "denyusers": [], "allowgroups": [], "denygroups": [], "port": ["22"],
                     "listenaddress": ["0.0.0.0:22"], "match": False, "usepam": "yes"},
            "accounts": [{"name": "root", "uid": 0, "groups": ["root"], "login": True, "password": "locked", "sudo_all": None},
                         {"name": "deploy", "uid": 1000, "groups": ["deploy"], "login": True, "password": "locked", "sudo_all": False}],
            "writable": [{"path": "/etc/cron.d/backup", "kind": "cron", "by": "everyone", "at": "/etc/cron.d/backup"}] if n % 10 == 0 else [],
            "shadow_readable_by": [],
            "held": [{"account": "root" if j == 0 else "deploy", "path": f"/{'root' if j == 0 else 'home/deploy'}/.ssh/id_{j}", "type": "ssh-ed25519",
                      "fp": keys[j], "passphrase": False} for j in range(HELD)],
            "trusted": [{"account": "root" if k % HELD == 0 else "deploy", "fp": fp(k), "type": "ssh-ed25519", "from": [], "forced": False, "restrict": False}
                        for k in trusted if k // HELD != n],
            "credentials": [], "agent_sockets": 0, "unidentified_keys": 0}


def runtime_read(n, names):
    """A host's read of what runs, as agent 0.10.0 sends it: programs loading packages, a few listening, one replaced copy.
    With --paths only one host in ENTRY_EVERY listens beyond loopback, as a fleet has a handful of ways in."""
    net = not PATHS or n % ENTRY_EVERY == 0
    progs = [{"name": f"svc{k}.service", "unit": True, "users": ["root"], "count": 2,
              "listen": [f"{'0.0.0.0' if net else '127.0.0.1'}:{8000 + k}/tcp"] if k < 3 else [f"127.0.0.1:{9000 + k}/tcp"] if k < 6 else [],  # noqa: S104 — a listen address in test data, nothing binds
              "loads": sorted({f"pkg{p}" for p in rnd.sample(names, 25)}), "replaced": []} for k in range(60)]
    if n % 10 == 0:
        progs[5]["replaced"] = progs[5]["loads"][:1]
    if PATHS:  # every host's sshd listens, loading only patched packages (names[:VULN_PER_HOST] are the vulnerable ones), so it opens no way in
        progs.append({"name": "ssh.service", "unit": True, "users": ["root"], "count": 1, "listen": ["0.0.0.0:22/tcp"],
                      "loads": sorted(f"pkg{p}" for p in names[-5:]), "replaced": []})
    return {"v": 1, "state": "ok", "programs": progs, "native": sorted(f"pkg{p}" for p in names), "other_roots": 0}
APP_UNIVERSE, APP_VULN = 5000, 5  # npm packages an image's build may add, and how many of an image's are vulnerable
IMAGES, IMAGE_PKGS, IMAGE_VULN = 50, 200, 5  # a fleet's distinct images: far fewer than its containers
DB = sys.argv[sys.argv.index("--db") + 1] if "--db" in sys.argv else f"sqlite:///{(TMP / 'perf.db').as_posix()}"
ECO, UNIVERSE, PER_HOST, ADV_PER_PKG, VULN_PER_HOST = "Debian:12", 3000, 600, 33, 9
rnd = random.Random(7)  # noqa: S311 — reproducible test data, not security
result: dict = {"assets": ASSETS, "db": DB.split(":")[0]}


def timed(label, fn, n=1):
    xs = []
    for _ in range(n):
        t = time.perf_counter()
        out = fn()
        xs.append(time.perf_counter() - t)
    result[label] = {"median_s": round(statistics.median(xs), 3), "max_s": round(max(xs), 3)}
    print(f"{label:40s} median {statistics.median(xs):7.3f}s  max {max(xs):7.3f}s", flush=True)
    return out


def chain_perf():
    """Full verify_chain with and without its SLH-DSA checks (the pack above took the day's composite checkpoint), and
    one composite checkpoint check: a year of daily ones costs 365 of those on every full check (budget: under 10%)."""
    from nimstead import evidence
    from nimstead.db import Org
    with make_sessionmaker(DB)() as s:
        org_id = s.query(Org.id).scalar()
        cps = evidence.load_checkpoints(org_id)
        composite = [cp for cp in cps if "slh_sig" in cp]
        assert composite and timed("verify_chain full", lambda: evidence.verify_chain(s, org_id), 3) == []
        real = evidence.slh_public_keys
        evidence.slh_public_keys = list  # no SLH-DSA key: its checks are skipped (and reported), the rest is the same work
        timed("verify_chain full, SLH-DSA checks skipped", lambda: evidence.verify_chain(s, org_id), 3)
        evidence.slh_public_keys = real
        pubs, slh_pks = evidence.verification_keys(), real()
        timed("one composite checkpoint check", lambda: evidence.checkpoint_valid(composite[0], pubs, slh_pks), 5)
    with_slh, without = result["verify_chain full"]["median_s"], result["verify_chain full, SLH-DSA checks skipped"]["median_s"]
    result["verify_chain_slh"] = {"checkpoints": len(cps), "composite": len(composite),
                                  "slowdown_pct": round(100 * (with_slh - without) / without, 1),
                                  "a_year_of_daily_composites_s": round(365 * result["one composite checkpoint check"]["median_s"], 2)}
    print("verify_chain SLH-DSA", result["verify_chain_slh"], flush=True)


def advisories():
    rows = []
    for p in range(UNIVERSE):
        for k in range(ADV_PER_PKG):
            cve = f"CVE-2025-{p * ADV_PER_PKG + k:06d}"
            rows.append({"id": f"DEBIAN-{cve}", "ecosystem": ECO, "package": f"pkg{p}", "record": {
                "id": f"DEBIAN-{cve}", "upstream": [cve],
                "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
                "affected": [{"package": {"name": f"pkg{p}", "ecosystem": ECO},
                              "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": f"2.{k}-1"}]}]}]}})
    for p in range(APP_UNIVERSE if APPS else 0):
        for k in range(2):
            ghsa = f"GHSA-perf-{p:05d}-{k}"
            rows.append({"id": ghsa, "ecosystem": "npm", "package": f"npkg{p}", "record": {
                "id": ghsa, "aliases": [f"CVE-2026-{p * 2 + k:06d}"],
                "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
                "affected": [{"package": {"name": f"npkg{p}", "ecosystem": "npm"},
                              "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": f"2.{k}.0"}]}]}]}})
    return rows


def apple_rows():
    """The recorded macOS and Safari feeds as feeds.sync_apple stores them, and the lines (for each host's release)."""
    from nimstead import apple
    fix = ROOT / "api" / "tests" / "fixtures" / "macos"
    lines = [ln for k in ("macOS", "Safari") for ln in apple.lines(json.loads((fix / f"sofa_{k.lower()}_v2.json").read_text(encoding="utf-8")), k)]
    docs = {q.stem: json.loads(q.read_text(encoding="utf-8")) for q in (fix / "csaf").glob("*.json")}
    csaf = {r["advisory"]: apple.csaf_cves(docs[r["advisory"]], ln["product"], r["version"]) for ln in lines for r in ln["releases"] if r["advisory"] in docs}
    rows, _ = apple.records(lines, csaf)
    return [{"id": rid, "ecosystem": "Apple", "package": pkg, "record": rec} for (rid, pkg), rec in rows.items()], {ln["package"]: ln for ln in lines}


def mac_app_rows():
    from nimstead import macapps
    return [{"id": f"CVE-2026-9{i:02d}{k:03d}", "ecosystem": "MacApp", "package": key, "record": {
        "id": f"CVE-2026-9{i:02d}{k:03d}", "aliases": [], "modified": "2026-12-01", "summary": "s",
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"}],
        "affected": [{"package": {"ecosystem": "MacApp", "name": key}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": f"5.{k}"}]}]}]}}
        for i, key in enumerate(sorted(macapps.KEYS)) for k in range(MAC_APP_ADVISORIES)]


def mac_body(lines):
    """A Mac's report, as agent 0.14.0 sends it: an older release of its major, the Safari it shipped with, curated apps."""
    from nimstead import macapps
    from nimstead.versions import apple_cmp
    major = rnd.choice(("14", "15", "26"))
    if MACS_PATCHED:  # the newest release and Safari; one app four versions behind
        rel = max((r["version"] for r in lines[f"macOS {major}"]["releases"]), key=functools.cmp_to_key(apple_cmp))
        safari = max((r["version"] for r in lines["Safari 26"]["releases"]), key=functools.cmp_to_key(apple_cmp))
    else:
        rel = rnd.choice(lines[f"macOS {major}"]["releases"][:-1])["version"]
        safari = rnd.choice(lines["Safari 26"]["releases"])["version"]
    bundles = rnd.sample(sorted(b for b in macapps.BUNDLES if b not in macapps.ESR), MAC_APPS_PER_HOST)
    if MACS_PATCHED:
        apps = [{"ecosystem": "MacApp", "name": b, "version": "5.95" if j == 0 else "6.0"} for j, b in enumerate(bundles)]
    else:  # most apps current; three behind, so each Mac has a few app findings as well as the OS's
        apps = [{"ecosystem": "MacApp", "name": b, "version": "5.90" if j >= 3 else "5.10"} for j, b in enumerate(bundles)]
    return {"os_name": f"macOS {rel}", "ecosystem": "macOS", "agent_version": "0.14.0",
            "facts": {"os_id": "macos", "os_version_id": rel, "os_build": "25G300", "os_version_extra": None, "arch": "arm64"},
            "packages": [{"ecosystem": "Apple", "name": f"macOS {major}", "version": rel}, {"ecosystem": "Apple", "name": "Safari", "version": safari}, *apps],
            "collection": {"v": 1, "sources": {"sw_vers": {"state": "ok", "count": 1}, "safari": {"state": "ok", "count": 1},
                                               "mac_apps": {"state": "ok", "count": len(apps)}}}}


def rematch() -> float:
    """The hourly re-match of every asset (feeds.update_all's loop), in seconds."""
    from nimstead.db import Asset
    from nimstead.scan import rescan
    with make_sessionmaker(DB)() as s:
        assets = s.query(Asset).all()
        t = time.perf_counter()
        cache: dict = {}  # as feeds.update_all does
        for a in assets:
            rescan(s, a, inventory_received=False, cache=cache)
        s.commit()
        took = round(time.perf_counter() - t, 1)
        print(f"re-match all {len(assets)} assets (hourly feed update): {took}s", flush=True)
        return took


def older(img):
    """The same image as an agent before 0.9.0 sends it (no application rows or lines): with --apps, every other host, so the
    lookup that joins an OS-only reading to the image's fuller one is measured too (code review)."""
    keep = ("os_release", "package_db")
    return {**{k: v for k, v in img.items() if k != "apps"}, "collection": {**img["collection"], "sources": {k: v for k, v in img["collection"]["sources"].items() if k in keep}}}


def tickets_perf():
    """A sync's own cost at this scale (tasks/spec-tickets.md success criterion 5). GitLab is faked in-process (tests/trackers.py),
    so only Nimstead's time is measured: reading and grouping every open finding (every priority: the worst case), diffing
    them against the tickets it opened, rendering each ticket and recording the sync."""
    sys.path.insert(0, str(ROOT / "api" / "tests"))
    from trackers import FakeGitLab, client_for

    from nimstead import sso, tickets
    from nimstead.db import Org, TicketSettings
    fake = FakeGitLab()
    with make_sessionmaker(DB)() as s:
        org_id = s.query(Org.id).scalar()
        s.add(TicketSettings(org_id=org_id, kind="gitlab", site="https://gitlab.example.com", token=sso.seal("glpat-tok"),
                             default_project="platform/ops", routes=[], min_priority="low", enabled=True))
        s.commit()
        cfg = s.get(TicketSettings, org_id)
        want = timed("tickets: desired (group every open finding)", lambda: tickets.desired(s, org_id, cfg)[0], 3)
        result["tickets_groups"] = len(want)
        timed("tickets: preview", lambda: tickets.preview(s, org_id, cfg), 3)
        tickets.MAX_WRITES = 10**6  # open them all in one go, so the next syncs have nothing to change
        first = timed("tickets: first sync (opens every ticket)", lambda: tickets.sync(s, org_id, http=client_for(fake)))
        assert first["opened"] == len(want) and not first["failed"], first
        fake.calls.clear()
        again = timed("tickets: sync with nothing to change", lambda: tickets.sync(s, org_id, http=client_for(fake)), 3)
        assert not (again["opened"] or again["updated"] or again["failed"]), again
        result["tickets_no_change_tracker_calls"] = {"reads": sum(m == "GET" for m, _ in fake.calls) // 3, "writes": len(fake.writes)}
        print("tickets:", len(want), "groups;", result["tickets_no_change_tracker_calls"], flush=True)


def main():
    app = create_app(DB)
    with make_sessionmaker(DB)() as s:
        rows = advisories()
        mac_lines = {}
        if MACS:
            apple, mac_lines = apple_rows()
            rows += apple + mac_app_rows()
            result["macs"], result["macs_patched"] = MACS, MACS_PATCHED
            result["apple_advisories"] = len(apple)
        t = time.perf_counter()
        for i in range(0, len(rows), 5000):
            s.execute(insert(Advisory), rows[i:i + 5000])
        s.commit()
        result["advisories"] = len(rows)
        print(f"loaded {len(rows)} advisories in {time.perf_counter() - t:.1f}s", flush=True)
    c = TestClient(app)
    signup(c, {"email": "perf@example.com", "password": "perf-test-password", "org_name": "Perf"})
    token = c.post("/api/enroll-tokens").json()["token"]

    ingest, headers, mac_ingest = [], [], []
    for n in range(ASSETS):
        if MACS and n * MACS // ASSETS != (n + 1) * MACS // ASSETS:  # MACS of them, evenly spread
            a = c.post("/api/agent/enroll", json={"token": token, "hostname": f"mac{n}", "ecosystem": "macOS"}).json()
            t = time.perf_counter()
            r = c.post("/api/agent/inventory", json=mac_body(mac_lines), headers={"Authorization": f"Bearer {a['agent_key']}"})
            mac_ingest.append(time.perf_counter() - t)
            ingest.append(mac_ingest[-1])
            assert r.status_code == 200, r.text
            continue
        a = c.post("/api/agent/enroll", json={"token": token, "hostname": f"host{n}", "ecosystem": ECO}).json()
        headers.append({"Authorization": f"Bearer {a['agent_key']}"})
        names = rnd.sample(range(UNIVERSE), PER_HOST)
        vuln = set(names[:VULN_PER_HOST])
        pkgs = [{"ecosystem": ECO, "name": f"pkg{p}", "version": "1.0-1" if p in vuln else "9.0-1", "source": f"pkg{p}"} for p in names]
        body = with_document({"ecosystem": ECO, "packages": pkgs})
        if RUNTIME or PATHS:
            body["runtime"] = runtime_read(n, names)
        if PATHS:
            body["access"] = access_read(n)
            body["facts"] = {**(body.get("facts") or {}), "os_id": "debian", "addresses": [f"10.{n // 65536}.{n // 256 % 256}.{n % 256}"], "peers": []}
            body["collection"]["sources"]["access"] = {"state": "ok", "count": 2}
        t = time.perf_counter()
        r = c.post("/api/agent/inventory", json=body, headers=headers[-1])
        ingest.append(time.perf_counter() - t)
        assert r.status_code == 200, r.text
        if n % 100 == 99:
            print(f"  {n + 1} hosts, last ingest {ingest[-1]:.3f}s", flush=True)
    ingest.sort()
    result["inventory_ingest"] = {"median_s": round(statistics.median(ingest), 3), "p95_s": round(ingest[int(len(ingest) * .95)], 3),
                                  "max_s": round(ingest[-1], 3)}
    print("inventory ingest", result["inventory_ingest"], flush=True)
    if MACS:
        mac_ingest.sort()
        result["mac_ingest"] = {"count": len(mac_ingest), "median_s": round(statistics.median(mac_ingest), 3), "max_s": round(mac_ingest[-1], 3)}
        print("mac ingest", result["mac_ingest"], flush=True)
    if CONTAINERS:
        result["containers_per_host"], result["images"], result["apps_per_image"] = CONTAINERS, IMAGES, APPS
        result["rematch_before_containers_s"] = rematch()
        images = []
        for i in range(IMAGES):
            names = rnd.sample(range(UNIVERSE), IMAGE_PKGS)
            vuln = set(names[:IMAGE_VULN])
            images.append({"image_id": f"sha256:{i:064x}", "ref": f"registry.example/app{i}:1", "os_name": "Debian GNU/Linux 12 (bookworm)", "ecosystem": ECO,
                           "facts": {"os_id": "debian", "os_version_id": "12"},
                           "collection": {"v": 1, "sources": {"os_release": {"state": "ok", "count": 1}, "package_db": {"state": "ok", "count": IMAGE_PKGS}}},
                           "packages": [{"name": f"pkg{p}", "version": "1.0-1" if p in vuln else "9.0-1", "source": f"pkg{p}"} for p in names]})
            if APPS:  # what the image's build added: npm packages with their locations, and a line for each ecosystem read
                picked = rnd.sample(range(APP_UNIVERSE), APPS)
                bad = set(picked[:APP_VULN])
                images[-1]["apps"] = [{"ecosystem": "npm", "name": f"npkg{p}", "version": "1.0.0" if p in bad else "3.0.0",
                                       "source": f"/usr/src/app/node_modules/npkg{p}"} for p in picked]
                images[-1]["collection"]["sources"] |= {"python_packages": {"state": "ok", "count": 0}, "npm_packages": {"state": "ok", "count": APPS},
                                                        "java_archives": {"state": "ok", "count": 0}, "go_modules": {"state": "ok", "count": 0}}
        reports = []
        for n, h in enumerate(headers):
            picked = rnd.sample(range(IMAGES), CONTAINERS)
            body = {"v": 1, "complete": True, "runtimes": {}, "error": None,
                    "images": [{**(older(images[i]) if APPS and n % 2 else images[i]), "containers": [{"id": f"{n:032x}{i:032x}", "name": f"c{i}", "runtime": "docker"}]}
                               for i in picked]}
            t = time.perf_counter()
            r = c.post("/api/agent/containers", json=body, headers=h)
            reports.append(time.perf_counter() - t)
            assert r.status_code == 200, r.text
            if n % 100 == 99:
                print(f"  {n + 1} container reports, last {reports[-1]:.3f}s", flush=True)
        first = reports[0]  # the first host's report creates (and judges) its images; most later ones only record where they run
        reports.sort()
        result["containers_report"] = {"median_s": round(statistics.median(reports), 3), "p95_s": round(reports[int(len(reports) * .95)], 3),
                                       "max_s": round(reports[-1], 3), "first_s": round(first, 3)}
        print("containers report", result["containers_report"], flush=True)

    if PATHS:
        out = timed("GET /api/attack-paths (key edges, chains, choke points)", lambda: c.get("/api/attack-paths").json(), 3)
        result["attack_paths"] = {"edges_listed": len(out["edges"]), "truncated": out["truncated"], "partial": out["partial"], "chains": len(out["chains"]),
                                  "largest_chain": max((len(ch["reach"]) for ch in out["chains"]), default=0), "choke_points": len(out["choke_points"]),
                                  "top_choke": out["choke_points"][0]["action"] if out["choke_points"] else None,
                                  "top_cuts": out["choke_points"][0]["cuts"] if out["choke_points"] else 0}
        print("attack paths", result["attack_paths"], flush=True)
    summ = timed("GET /api/summary (home page)", lambda: c.get("/api/summary").json(), 3)
    result["open_findings"] = sum(summ["open_by_priority"].values())
    print("open findings:", result["open_findings"], flush=True)
    timed("GET /api/findings (default 500)", lambda: c.get("/api/findings").json(), 3)
    timed("GET /api/findings?limit=5000", lambda: c.get("/api/findings", params={"limit": 5000}).json(), 3)
    timed("GET /api/findings?q=pkg42", lambda: c.get("/api/findings", params={"q": "pkg42"}).json(), 3)
    timed("GET /api/assets", lambda: c.get("/api/assets").json(), 3)
    timed("GET /api/progress?days=365 (ledger replay)", lambda: c.get("/api/progress", params={"days": 365}).json(), 3)
    timed("GET /api/evidence/pack", lambda: c.get("/api/evidence/pack").content, 1)
    chain_perf()

    result["rematch_all_s"] = rematch()
    if MACS:
        from nimstead.db import Finding
        with make_sessionmaker(DB)() as s:
            result["mac_open_findings"] = {eco: s.query(Finding).filter(Finding.ecosystem == eco, Finding.status == "open").count() for eco in ("Apple", "MacApp")}
        print("mac open findings", result["mac_open_findings"], flush=True)
    if TICKETS:
        tickets_perf()
    # Windows fleet view (W22): the same number of Windows hosts, three months of updates, most hosts behind. Last, so the numbers above stay comparable.
    product = "Windows Server 2025"
    with make_sessionmaker(DB)() as s:
        for m, build in enumerate(("10.0.26100.1000", "10.0.26100.2000", "10.0.26100.3000")):
            s.execute(insert(Advisory), [{"id": f"MSRC-CVE-2026-{m}{k:04d}", "ecosystem": "Windows", "package": product, "record": {
                "id": f"MSRC-CVE-2026-{m}{k:04d}", "aliases": [f"CVE-2026-{m}{k:04d}"], "modified": "2026-10-14", "summary": "s",
                "database_specific": {"kb": f"512700{m}", "hotpatch": False, "released": f"2026-{8 + m:02d}-14"},
                "affected": [{"package": {"ecosystem": "Windows", "name": product},
                              "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": build}]}]}]}} for k in range(100)])
        s.commit()
    for n in range(ASSETS):
        a = c.post("/api/agent/enroll", json={"token": token, "hostname": f"win{n}", "ecosystem": "Windows"}).json()
        build = "10.0.26100.3000" if n % 5 == 0 else "10.0.26100.500"
        r = c.post("/api/agent/inventory", json=with_document({"ecosystem": "Windows", "packages": [{"ecosystem": "Windows", "name": product, "version": build, "source": None}]}),
                   headers={"Authorization": f"Bearer {a['agent_key']}"})
        assert r.status_code == 200, r.text
    rows = timed("GET /api/windows-updates", lambda: c.get("/api/windows-updates").json(), 3)
    assert rows[0]["hosts"] == ASSETS and rows[0]["fixed"] == (ASSETS + 4) // 5
    hosts = timed("GET /api/windows-updates/{kb} (drill down)", lambda: c.get(f"/api/windows-updates/{rows[0]['kb']}", params={"product": product}), 3)
    result["windows_updates_drilldown_kib"] = round(len(hosts.content) / 1024)
    timed("GET /api/summary (with Windows hosts)", lambda: c.get("/api/summary").json(), 3)
    (ROOT / "sandbox" / f"last_run_perf_{result['db'].split('+')[0]}{'_containers' if CONTAINERS else ''}{'_apps' if APPS else ''}{'_tickets' if TICKETS else ''}{'_runtime' if RUNTIME else ''}{'_paths' if PATHS else ''}{('_macs_patched' if MACS_PATCHED else '_macs') if MACS else ''}{'_every' + str(ENTRY_EVERY) if PATHS and ENTRY_EVERY != 20 else ''}.json").write_text(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
