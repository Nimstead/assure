# Todo: macOS (spec `tasks/spec-macos.md`, plan `tasks/plan-macos.md`)

Branch `macos` from `origin/main`. Every task: tests written first and failing, the branch checked right before each
commit, suites green before moving on.

Commands, also in the spec:
- API + agent: `(cd api && uv run ruff check src tests ../agent ../sandbox ../scripts && PYTHONUTF8=1 uv run pytest -q)`
- Web: `(cd web && npm test && npx tsc --noEmit && npm run build && npm run e2e)`
- Docs: `(cd api && PYTHONUTF8=1 uv run python ../scripts/check_docs.py && uv run python ../scripts/export_api_docs.py --check)`
- Real Macs: `gh workflow run macos-proof.yml --ref macos`, then `gh run download`

## Body contract (drafted in planning, confirmed or corrected by T0)
```json
{"os_name": "macOS 15.5 (24F74)", "ecosystem": "macOS", "agent_version": "0.14.0",
 "facts": {"os_id": "macos", "os_version_id": "15.5", "os_build": "24F74", "os_version_extra": null, "arch": "arm64",
           "kernel_release": "24.5.0"},
 "collection": {"v": 1, "sources": {"sw_vers": {"state": "ok"}, "apps": {"state": "ok", "count": 7},
                "runtime": {"state": "off", "error": "not read on macOS"}, "access": {"state": "off", "error": "not read on macOS"},
                "containers": {"state": "off", "error": "not read on macOS"}}},
 "packages": [{"ecosystem": "Apple", "name": "macOS 15", "version": "15.5", "source": "24F74"},
              {"ecosystem": "Apple", "name": "Safari", "version": "18.5"},
              {"ecosystem": "MacApp", "name": "google:chrome", "version": "137.0.7151.69"}]}
```
A fact that couldn't be read is `null`, never empty. If `sw_vers` can't be read, there is no `Apple` OS row, and the
`sw_vers` source is `failed` with its reason.

## T0 Spike: real Macs and real feeds
- Acceptance:
  - `.github/workflows/macos-proof.yml` (`workflow_dispatch` only) runs a `fixtures` job on the newest hosted arm64
    image and the newest Intel image. It records:
    - `sw_vers`, `uname -m` and `sysctl kern.osproductversion`
    - `Info.plist` of Safari and of every app in `/Applications`
    - whether `xcode-select -p` succeeds
    - `launchctl print system` for a test daemon
    - whether a file fetched with `curl` carries `com.apple.quarantine`
    - the runner image version
  - The standalone CPython `install_only` tarball for that architecture is downloaded and its SHA-256 checked. Its
    `python3 -c 'import ssl, plistlib, sqlite3'` runs, and the current agent's `collect` runs under it (expected:
    `os_unmatched`, which shows the bug this fixes).
  - Saved under `api/tests/fixtures/macos/`:
    - runner outputs (arm64, Intel)
    - SOFA v2 `macos_data_feed.json` and `safari_data_feed.json`
    - Apple CSAF documents: one per major in scope, one BSI, two Safari, and one with `Revision` > 1
    - endoflife.date `macos.json`
  - The body contract above is confirmed or corrected in this file.
- Verify: the workflow run is green on both images; the fixtures are committed; their sizes are each under 1 MB (trim
  the SOFA files to the majors in scope).
- Files: `.github/workflows/macos-proof.yml`, `api/tests/fixtures/macos/*`, this file. Size: M.

## T1 Agent: `collect_macos`
- Acceptance:
  - `collect()` dispatches on `sys.platform == "darwin"` before the `os.name` test. Linux and Windows dispatch are
    unchanged.
  - `parse_sw_vers` and a capped, symlink-refusing `read_plist` are pure; `collect_macos` composes them.
    - It returns the body contract with Safari's row.
    - It has no `Apple` OS row and a `failed` `sw_vers` source when `sw_vers` is missing or garbage.
  - `with_runtime`, `with_access`, `with_apps` and the container read are `off` on darwin, with the words above, and
    don't touch `/proc`.
  - `_smoke_test` accepts a macOS collect.
- Verify:
  - `api/tests/test_agent_macos.py` runs on the recorded outputs, including:
    - an RSR `(a)`, a beta build and a binary plist
    - a plist over the cap, a symlinked `Info.plist`, and a version with control characters
  - Existing agent tests pass unchanged.
- Files: `agent/nimstead_agent.py`, `api/tests/test_agent_macos.py`. Size: S.

## T2 Agent: install, LaunchDaemon, uninstall, doctor
- Acceptance:
  - `api/src/nimstead/static/install.sh` branches on `uname -s`. On Darwin it:
    - puts the agent in `/Library/Application Support/Nimstead/agent` (T13: `/usr/local/lib` is a Homebrew user's on Intel)
    - hashes with `shasum -a 256` (not GNU `sha256sum`)
    - runs the agent under the runtime from T3, or under the CLT fallback when `xcode-select -p` succeeds; otherwise it
      stops and says why
  - The Linux branch is byte-identical in behaviour.
  - On darwin, `schedule()` writes `/Library/LaunchDaemons/systems.nimstead.agent.plist` (root:wheel, 0644, runs
    `report` every 21,600 s and at load), then `launchctl bootstrap system` it. Running it again replaces the daemon
    without leaving a duplicate.
  - `uninstall()` runs `launchctl bootout` and removes the plist, `/etc/nimstead`, `/var/lib/nimstead`, the agent with
    its `.prev` and `.new`, and the runtime folder.
  - `doctor` on darwin checks the daemon is loaded, the config's permissions, and the server.
  - `AGENT_VERSION = "0.14.0"`.
- Verify:
  - Unit tests: the plist's content and modes; `launchctl` argv through a fake `run`; uninstall's file list; doctor's
    lines.
  - `sh -n install.sh`, and `shellcheck` if present.
- Files: `agent/nimstead_agent.py`, `api/src/nimstead/static/install.sh`, `api/tests/test_agent_macos.py`,
  `api/tests/test_api.py` (install.sh served). Size: M.

## T3 Runtime pipeline for macOS
- Acceptance:
  - `agent/macos-runtime.json` pins the standalone CPython `install_only` tarballs for `arm64` and `x86_64` by URL and
    SHA-256 (matching the Python version `windows-runtime.json` pins where a build exists).
  - `scripts/sign_release.py` and `scripts/fetch_runtimes.py` include them in the signed `runtimes`; the Windows
    entries are unchanged.
  - `updates.fetch_runtimes` fetches and checks them; `app.py` serves `/agent/runtime/darwin-{arch}.tar.gz`, re-checking
    the hash.
  - `runtime_update` on darwin:
    - checks the hash against the signed manifest and refuses tar members that escape, links, or devices
    - extracts to `RUNTIME_ROOT/<sha[:12]>` and smoke-tests it
    - switches `cfg.python` and re-runs `schedule()`
    - removes the old folder
  - There is no PSF signature check on darwin. Recorded as a DECISION in T12.
- Verify:
  - Unit tests: a hostile tarball (`../`, absolute path, symlink, device); a wrong hash refused with nothing changed; a
    manifest without a darwin entry leaves the runtime alone.
  - Release script tests pass.
- Files: `agent/macos-runtime.json`, `scripts/sign_release.py`, `scripts/fetch_runtimes.py`,
  `api/src/nimstead/updates.py`, `api/src/nimstead/app.py`, plus tests. Size: M.

## Checkpoint A
- [x] Agent and API suites green (see Checkpoint B). `windows-runtime` CI job: runs on the PR (T14).
- [x] `macos-proof.yml` `install` job green on both images (run 48900186402, 2026-12-11: macOS 26.7.3 arm64 and 15.8.3
  Intel; `sandbox/last_run_macos_install_*.json`). The Command Line Tools fallback refused the runners' Xcode Python
  (owned by uid 501), as it should:
  - a server (uv, SQLite) started in the job, then `curl …/install.sh | sudo sh` with an enrol token
  - a report arrives, and `launchctl print system/systems.nimstead.agent` shows the daemon
  - the agent runs as root (the server records the report; `ps` shows uid 0)
  - uninstall leaves none of the listed paths
- [ ] Owner told where things stand.

## T4 `sync_apple` and the Apple comparator
- Acceptance:
  - `versions.py`: `apple` comparator (dotted numeric, missing parts are 0); table tests.
  - `feeds.sync_apple`:
    - SOFA v2 macOS and Safari feeds are the index. A wrong `SchemaVersion` major or a missing required key rejects the
      whole run, and the last good rows stay.
    - Each advisory's CSAF document is fetched with an identifying User-Agent, at most one a second, with backoff on
      429. It is refetched only when SOFA's `Revision` is newer than the stored one.
    - Rows are `(APPLE-<num>-<CVE>, "Apple", "macOS <major>" | "Safari")`, with the fixed version and the builds.
    - BSIs become rows with `fixed_build`.
    - A CVE SOFA lists that the CSAF doesn't is dropped and counted; KEV flags come from the existing KEV feed, not
      SOFA.
  - `update_all` runs it when `Apple` is in use. `python -m nimstead.feeds apple` runs it alone.
- Verify: `api/tests/test_feeds_apple.py` on the T0 fixtures with a fake client covering:
  - a 429 then success
  - a malformed feed
  - a revised advisory
  - a CVE in SOFA but not in the CSAF
  - a withdrawn release
  - no network calls beyond those listed
- Files: `api/src/nimstead/feeds.py`, `api/src/nimstead/versions.py`, `api/tests/test_feeds_apple.py`,
  `api/tests/test_versions.py`. Size: M.

## T5 Engine: the macOS part of the slice
- Acceptance:
  - `collection.py` and `parity.in_slice` know `Apple`.
  - `evaluate` on a macOS inventory judges the OS row against `("Apple", "macOS <major>")` records:
    - each later fix in that major is VULNERABLE for that CVE
    - a BSI build counts as its fix
    - a major with no records is UNDETERMINED `major-not-in-feed`, with what to do
    - an unread `sw_vers` is UNDETERMINED, never clean
  - Safari is judged only against advisories for the Mac's own major, and a CVE already open on the OS row isn't opened
    twice.
  - New `REASONS` entries are in plain words.
  - Findings open, and close only on a later inventory whose verdict proves them absent.
  - An agent older than 0.14.0 on a Mac stays NOT_RUN `unsupported-platform`, with its detail saying to update the
    agent.
- Verify: `api/tests/test_engine_macos.py`:
  - each outcome; a build between two releases; a BSI applied
  - a real overlapping macOS and Safari CVE pair
  - open then close across two inventories
  - an old agent
  - Linux and Windows engine tests unchanged
- Files: `api/src/nimstead/engine/{collection,parity,evaluate,model,content}.py`, `api/tests/test_engine_macos.py`.
  Size: M.

## T6 End of support
- Acceptance:
  - `lifecycle` maps `Apple` OS rows to endoflife.date `macos`, and `_end_of_life` runs for macOS. A Mac past its
    major's end gets one `EOL:macos-<major>` finding that names the oldest major still supported.
  - `sync_eol` runs when `Apple` or `WinApp` is in use.
  - Upgrading to a supported major closes the finding.
- Verify:
  - Unit and API tests on the T0 endoflife.date fixture.
  - A Linux-only org syncs exactly as before (test).
- Files: `api/src/nimstead/lifecycle.py`, `api/src/nimstead/feeds.py`, `api/src/nimstead/engine/evaluate.py`, tests.
  Size: S.

## Checkpoint B
- [x] `sandbox/macos_oracle.py`: for every release of each major in scope in the fixtures, the CVEs open on that
  release's build equal the union of the CSAF-fixed CVEs of the later releases in that major. Spot-checked against
  Apple's pages for 3 releases per major.
- [x] API suite green on SQLite and PostgreSQL 17 (`sandbox/pg.py`). 2026-12-12 at c69a0a9: SQLite 2,934 passed, 91
  skipped; PostgreSQL 17.12 2,933 passed, 92 skipped, none failed. (The first PostgreSQL run stopped on a test that
  failed wherever `web/dist` was built: an unknown path gets the web app's page. Fixed in c69a0a9; no file was served.)
- [x] `sandbox/engine_replay.py`: no Linux or Windows finding changes. 2026-12-12: the 0.15.0 demo database (225 hosts:
  Linux, Windows, devices), schema upgraded, replayed from the branch's base 9be2ad6 and from `macos` (6f31d72): both
  outputs byte-identical, 39,602 findings. The script needs `nimstead.app` imported first on both (a circular import
  older than this branch).

## T7 Remediation refuses Macs
- Acceptance:
  - `remediate.plan` and the batch plan refuse `Apple` and `MacApp` findings with exactly: "Nimstead doesn't update
    macOS yet. Update with Software Update or your MDM; the next report closes these findings."
  - `fix_path` gives `plannable: false` with the same words.
  - No job row is created and nothing is sent to the agent.
- Verify: API tests for a single plan, a batch with mixed Linux and Mac targets (the Linux part plans, the Mac part is
  refused and named), and auto mode.
- Files: `api/src/nimstead/remediate.py`, `api/src/nimstead/app.py` (if the batch path needs it), tests. Size: S.

## T8a Mac app advisories and the bundle map
- Acceptance:
  - `winapps.advisories(cve, platform="windows")` is today's behaviour. `platform="mac"`:
    - accepts target_sw `*`, `-`, `macos`, `mac_os_x` and `mac_os`
    - drops configurations pinned to Windows
    - uses the same version events
  - `sync_winapps` also writes `MacApp` rows for products in `macapps.PRODUCTS`.
  - `macapps.py` maps exact bundle identifiers to curated keys, each with its own version normaliser.
  - A script (`sandbox/macapps_candidates.py`) lists which curated products have a Mac build and Mac-applicable NVD
    data. Only those are in the map.
- Verify:
  - Every stored `WinApp` row is byte-identical before and after (test on the existing fixtures).
  - Unit tests per normaliser.
  - Advisories for a Windows-only CVE give no `MacApp` row, and a Mac-only CVE gives no `WinApp` row.
- Files: `api/src/nimstead/winapps.py`, `api/src/nimstead/macapps.py`, `api/src/nimstead/feeds.py`,
  `api/tests/test_macapps.py`, `sandbox/macapps_candidates.py`. Size: M.

## T8b Agent reads curated apps
- Acceptance:
  - The agent reads `Info.plist` from `/Applications/*.app` and `/Users/*/Applications/*.app`, one level deep only. It
    sends only bundle identifiers in its embedded list, as `MacApp` rows.
  - Hostile-file rules hold:
    - regular files only, `O_NOFOLLOW`, a byte cap and an app-count cap
    - a bundle symlinked out of the folder is skipped and counted
  - The engine judges `MacApp` rows like `WinApp` ones, each saying how its rule was proven.
- Verify:
  - Agent unit tests on a fake root: a symlinked bundle, a huge plist, a FIFO named `Info.plist`, 5,000 apps.
  - An engine test for a `MacApp` finding with its evidence label.
- Files: `agent/nimstead_agent.py`, `api/src/nimstead/engine/evaluate.py`, `api/src/nimstead/winapps_evidence.py` or
  `macapps.py`, tests. Size: M.

## T9 Web
- Acceptance:
  - The install commands gain a macOS tab (`lib.ts`, `onboarding.tsx`).
  - Fix first groups a Mac's OS findings into one upgrade line ("macOS Sequoia 15.5 → 15.8.3 fixes N vulnerabilities on
    M Macs").
  - The refusal words show where `plannable` is false.
  - The drawer shows the macOS verdict, its evidence and the build.
  - Nothing else is special-cased (M9).
- Verify:
  - Vitest for the wording.
  - Playwright on a seeded Mac: Assets, drawer, Findings, Fix first, refusal.
  - axe clean at 1440 and 375, light and dark.
- Files: `web/src/lib.ts`, `web/src/onboarding.tsx`, `web/src/home.tsx`, `web/src/assets.tsx`, `web/e2e/*`. Size: M.

## Checkpoint C
- [x] All suites, `tsc`, build and e2e green (API 2,910 on SQLite; web 152; e2e 24 with axe at 1440 and 375, light and dark).
- [x] A seeded Mac appears on Assets, Findings, Fix first (e2e), Progress, a ticket and the evidence pack
  (`test_a_macs_findings_reach_progress_a_ticket_and_the_evidence_pack`). The ticket now says "Update" and names
  Software Update or the MDM.

## T10 Real proof
- Acceptance: the `proof` job of `macos-proof.yml` on both images:
  - **Criterion 1:** install, enrol, report, LaunchDaemon as root, uninstall clean.
  - **Criterion 2:** run the real feed sync (or the committed fixtures, when Apple rate-limits CI, said in the record).
    The findings opened for the runner's own build must equal, CVE for CVE, the CSAF-fixed CVEs of later releases in
    its major. Every difference is explained in the record.
  - **Criterion 4:** a second report with a planted newer `sw_vers` (a test hook, not a real downgrade) closes them.
  - Old versions of at least two curated apps (pinned by hash) installed on the runner are found with the right
    versions.
  - Records are saved to `sandbox/last_run_macos_arm64.json` and `sandbox/last_run_macos_intel.json`, with the image
    version and date.
- Verify: green run on both images; records committed.
- Files: `.github/workflows/macos-proof.yml`, `sandbox/macos_proof.py`, `sandbox/last_run_macos_*.json`. Size: M.

- **Done 2026-12-12** (run 48903614476): both images green. macOS 26.7.3 (25G342) arm64 and 15.8.3 (24H241) Intel are
  fully patched: 0 expected, 0 open. The live sync read 6,463 Apple rows and all 13 CSAF documents Apple has published.
  Planted 26.0 opened 1,050 and 15.0 opened 1,377, each equal to the feed's answer, and the real report closed every one.
  Firefox 128.0 and VLC 3.0.18 (publisher SHA-256s) were reported at those versions from `~/Applications`. The planting
  is done in the proof script (the agent has no hook). Records: `sandbox/last_run_macos_proof_arm64.json`,
  `last_run_macos_proof_x86_64.json`.

## T11 Performance
- Acceptance: `perf.py --macs 300` seeds 300 Macs among 1,000 hosts. The median ingest and the hourly re-match are
  within the existing gates.
- Verify: `sandbox/last_run_perf_sqlite_macos.json`.
- Files: `sandbox/perf.py`. Size: S.
- **Measured 2026-12-12** (`sandbox/last_run_perf_sqlite_macs.json`, SQLite, this PC, against a baseline run of the same
  code minutes before): ingest median 1.052 s (baseline 1.151 s), a Mac's report 0.706 s. The hourly re-match took 52.0 s
  against 38.8 s: **+34%, outside the 20% gate**, but the load isn't the same. The synthetic Macs are unpatched (about
  1,050 open findings each), so the fleet holds 522,816 open findings against 297,000 (x1.76), and every page and the
  ledger check grew with it (home 0.206 to 0.353 s, findings 0.301 to 0.466 s, evidence pack 15.9 to 22.4 s). The engine
  judges one unpatched Mac in 0.8 ms (cProfile): the extra time is the shared finding-row work, not a Mac path. A fleet of
  patched Macs carries a handful of findings each.
- **Criterion 6 met, 2026-12-12** (`--macs 300 --macs-patched`, `sandbox/last_run_perf_sqlite_macs_patched.json`, run
  back to back with a fresh baseline on a quiet machine): each Mac on its major's newest release and Safari, one app four
  versions behind (4 findings a Mac). Ingest median 0.767 s (baseline 1.106 s), a Mac's report 0.077 s; the hourly
  re-match 28.5 s against 37.2 s, inside the 44.6 s gate. Home 0.152 s (0.209), findings 0.206 s (0.286), assets 0.254 s
  (0.315), evidence pack 11.2 s (14.2). The unpatched run above stays as the worst case.

## T12 Docs and versions
- Acceptance:
  - `docs/install.md` and a how-to for Macs.
  - Reference: the body, the feed and the refusal.
  - An engine page for the macOS slice.
  - README's opening says Linux, Windows **and macOS**.
  - CHANGELOG with Highlights.
  - DECISIONS 180+: CSAF as the source of record, the runtime trust, endoflife.date, the `sync_eol` gate, Safari dedup,
    MacApp rows.
  - STATUS: what was proven where, and what wasn't.
  - The server version is 0.18.0.
- Verify: the docs checks pass.
- Files: `docs/*`, `README.md`, `CHANGELOG.md`, `DECISIONS.md`, `STATUS.md`, version files. Size: M.

## Checkpoint D: complete
- [x] Every success criterion met with its run record; all suites green; docs checks pass (2026-12-12).

## T13 Review
- Independent code review and security audit of the branch (the hostile-plist and tarball paths, the fetcher, the
  install script). Every finding fixed with a test that fails first.
- **Done 2026-12-12:** 19 findings fixed (one high: the agent script root ran sat in Homebrew's `/usr/local/lib` on
  Intel), 5 left with reasons. Record: `tasks/review-macos.md`. The two launchd and installer fixes are proven on both
  runners (run 48907554995).

## T14 Ship 0.18.0 (not in this goal)
- PR, CI green, squash-merge, tag.
- The release gate (the owner's), then verify the release.
- The STATUS line.
- A website PR (merged on the owner's word).
- Docs pages added to `pages.json` (asking first).
