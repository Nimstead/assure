# Implementation plan: macOS — Macs found vulnerable the same way Linux and Windows are

Source spec: `tasks/spec-macos.md` (approved 2026-12-11, every open question's recommendation taken). Tasks:
`tasks/todo-macos.md`. DECISIONS from 180. Release 0.18.0, agent 0.14.0. Written on `/agent-skills:plan`. The project's
per-phase files are used as every phase since containers has; `tasks/plan.md` and `tasks/todo.md` are left alone.

**Branch.** Work starts on a new branch `macos` cut from `origin/main` (9be2ad6, agent 0.13.1). The main checkout was on
`audit-round`, 86 files behind main, when this was written: don't build on it. Check the branch before every commit
(shared checkout).

## Overview

The agent gains a third collector, `collect_macos`, chosen when `sys.platform == "darwin"`. Today a Mac falls through
`collect()` into `collect_linux` and reports `os_unmatched`. The new collector reads:
- `sw_vers`: ProductVersion, BuildVersion, ProductVersionExtra
- `uname -m`
- Safari's version from its `Info.plist`
- the curated apps' bundle identifiers and versions from `Info.plist` files in `/Applications` and each user's
  `~/Applications`

It sends them as package rows with the same keys Linux and Windows use. The runtime, access, container and
application-archive passes stay off on macOS, each stated as `off` in the collection document.

`install.sh` learns Darwin. It fetches a pinned, hash-checked standalone CPython into
`/Library/Application Support/Nimstead/runtime`, the way Windows gets its runtime. `schedule()` writes a LaunchDaemon,
`uninstall()` removes it, and self-update and runtime update work on macOS.

The server gains `sync_apple`. SOFA's v2 feeds (macOS and Safari) are the index of Apple's advisories, their builds and
Background Security Improvements. Each advisory's CSAF 2.1 document, published by Apple, is the source of record for which
CVEs a release fixed. Records land in the existing `advisory` table under ecosystem `Apple`.

The engine judges the OS, Safari and curated Mac apps in a new `macos` part of its slice. End of support comes from
endoflife.date's `macos` product through the existing lifecycle path. Remediation refuses Macs in words.

## Architecture decisions

- **Apple's CSAF is the source of record; SOFA is the index.** Found in planning (2026-12-11):
  - Each SOFA v2 release carries `Advisory.CSAF`, a link to Apple's own CSAF 2.1 JSON, with
    `product_status.fixed = ["APPLE-macos_tahoe-26_7_3"]` per CVE.
  - So no HTML scraping is needed, and "Apple wins" is cheap: CVEs come from the CSAF document. SOFA gives the list of
    advisories, builds (`AllBuilds`), BSIs and KEV flags.
  - A CVE SOFA lists that Apple's CSAF doesn't is dropped and counted in the run summary.
  - Apple's CDN answered 429 to a request without a browser-like User-Agent in planning. So fetches are polite: an
    identifying User-Agent, at most 1 a second, backoff on 429.
  - Each advisory is fetched once and stored with its `Revision`. It is refetched only when SOFA shows a newer revision.
    That is about 160 documents on the first sync and a handful a month after.
- **Advisory rows use the existing table.**
  - The key is `(APPLE-<number>-<CVE>, "Apple", <product>)`, where product is `macOS <major>` (for example `macOS 15`)
    or `Safari`.
  - The record is in OSV shape with one `fixed` event at the release's ProductVersion.
  - BSIs become rows with `fixed_build`, read beside the version, as MSRC's hotpatch track is.
  - No migration (spec assumption 5).
- **Package rows, not new body keys.**
  - OS row: `{"ecosystem":"Apple","name":"macOS 15","version":"15.5","source":"24F74"}`. The build goes in `source`,
    an existing `Pkg` field, so ingest validation doesn't change.
  - Safari: `{"ecosystem":"Apple","name":"Safari","version":"18.5"}`.
  - Curated apps: `{"ecosystem":"MacApp","name":"<vendor:product>","version":…}`.
  - `facts` gains `os_build`, `os_version_extra` and `arch`.
  - The asset's `ecosystem` is `macOS`, and `os_name` reads "macOS 15.5 (24F74)".
- **Safari is judged only against advisories for the Mac's own major version.**
  - On the newest major, Safari ships inside the OS update, so its WebKit CVEs are already in the macOS advisory.
    Separate Safari advisories exist for older majors ("Available for: macOS Sequoia and macOS Sonoma").
  - A Safari CVE already open on the same Mac's OS row isn't opened twice.
- **Apple versions get their own comparator** (`versions.py`): dotted numeric, with missing parts as 0 (`15.5` =
  `15.5.0`). BSIs compare by exact build.
- **Mac apps reuse the curated Windows map's CPEs, not its rules.**
  - `winapps.advisories` gains a platform argument. The existing Windows call is byte-identical, by test.
  - `platform="mac"` accepts target_sw `*`, `-`, `macos`, `mac_os_x` and `mac_os`, and drops configurations pinned to
    Windows.
  - Those advisories are written as `MacApp` rows, so Windows matching can't change.
  - `macapps.py` maps exact bundle identifiers to the curated key, with each product's own version normaliser.
  - Only products with a Mac build and Mac-applicable NVD data are listed. T8a decides which, by script, not by hand.
- **End of support uses endoflife.date `macos` through `lifecycle`.**
  - It is the same path `DISTRO_EOL` uses; the spec's "Apple no longer lists it" was the test, and endoflife.date is how
    it is read.
  - Planning found `sync_eol` runs only when `WinApp` is in use (feeds.py:603 on main). It must also run when `Apple`
    is in use.
- **Runtime trust on macOS.**
  - The standalone CPython build (python-build-standalone, `install_only` tarballs for aarch64 and x86_64) is not
    signed by the PSF, unlike Windows' embeddable zip.
  - Trust rests on its SHA-256 in the Ed25519-signed release manifest. That is the same root that protects the agent
    file itself.
  - The first install trusts the server, as it already does (DECISIONS 34–40 residual). Recorded as a DECISION.
  - Fallback when the download fails: `/usr/bin/python3`, but only when `xcode-select -p` succeeds, so the
    Command Line Tools' install dialog never appears.
- **Proof runs on GitHub's hosted macOS runners.** The repository is public, so they are free.
  - One workflow, `macos-proof.yml`, runs on an arm64 and an Intel image: the server (uv, SQLite) and the real agent in
    the same job.
  - Each run records the runner image version, since the images change monthly.
  - Run records are uploaded as artifacts and committed as `sandbox/last_run_macos_*.json`.

## Dependency graph
```
T0 spike: runner fixtures (sw_vers, plists, launchctl, runtime); feed fixtures (SOFA v2, CSAF docs); body contract
 ├─→ T1 agent collector ─→ T2 install / LaunchDaemon / uninstall / doctor ─→ T3 runtime pipeline ─→ [Checkpoint A: installs on real Macs]
 └─→ T4 sync_apple + comparator ─→ T5 engine macOS slice ─→ T6 end of support ─→ [Checkpoint B: oracle]
                                          ├─→ T7 remediation refusal
                                          ├─→ T8a Mac app advisories + map ─→ T8b agent app read
                                          └─→ T9 web
T10 real proof (needs T3, T5–T8b) ── T11 perf ── T12 docs, versions ── T13 review + fixes ── T14 ship
```
T1–T3 (agent) and T4–T6 (server) can run in parallel once T0 writes the body contract into the todo. T7 and T9 are
independent of each other.

## Task list

### Phase 1: the riskiest part first (real Macs, then the agent)
- [x] T0 Spike: runner and feed fixtures, body contract
- [x] T1 Agent: `collect_macos` and its parsers; other passes `off` on macOS
- [x] T2 Agent: install.sh for Darwin, LaunchDaemon schedule, uninstall, doctor; agent 0.14.0
- [x] T3 Runtime pipeline: `macos-runtime.json`, signing, fetch, serve, `runtime_update` on darwin

### Checkpoint A
- Agent suites green on Windows and on WSL Linux; the new macOS tests run on the runners.
- On both runners `install.sh` installs, enrols and reports. The LaunchDaemon runs as root, and uninstall leaves nothing
  (spec criterion 1, first pass).

### Phase 2: detection
- [x] T4 `sync_apple` (SOFA index, Apple CSAF, BSIs, Safari) and the Apple comparator
- [x] T5 Engine: the macOS part of the slice (OS, BSI, Safari), verdict reasons, findings open and close
- [x] T6 End of support for macOS through `lifecycle`; `sync_eol` runs when Apple is in use

### Checkpoint B
- `sandbox/macos_oracle.py` passes for every release of each major in scope (criterion 3).
- API suite green on SQLite and PostgreSQL 17.
- `sandbox/engine_replay.py` shows no Linux or Windows finding changed (criterion 7).

### Phase 3: the rest of the product
- [x] T7 Remediation refuses Macs with the M8 words
- [x] T8a Mac app advisories (`winapps.advisories(platform="mac")`, `MacApp` rows) and `macapps.py`
- [x] T8b Agent reads curated apps' `Info.plist` under the hostile-file rules
- [ ] T9 Web: macOS install tab, Mac upgrades on Fix first, the refusal shown; unit + e2e + axe

### Checkpoint C
- All suites, `tsc`, build and e2e green.
- A seeded Mac appears on Assets, Findings, Fix first, Progress, a ticket and the evidence pack (M9).

### Phase 4: proof, scale, docs
- [ ] T10 Real proof: `macos-proof.yml` full run, criteria 1, 2 and 4; run records committed
- [ ] T11 `perf.py --macs 300` at 1,000 hosts, criterion 6
- [ ] T12 Docs (install, how-to, reference, engine), README, CHANGELOG with Highlights, DECISIONS 180+, STATUS, versions

### Checkpoint D: complete
- Every success criterion met, each with its run record.
- Docs checks pass.

### Phase 5: review and ship
- [ ] T13 Independent code review and security audit; each finding fixed with a test that fails first
- [ ] T14 Ship 0.18.0 (not in this goal):
  - PR, CI green, squash-merge, tag
  - the release gate (the owner's), then verify the release
  - the STATUS line
  - a website PR (merged only on the owner's word)
  - new docs pages added to nimstead-docs' `pages.json` (asking first)

## Changes made during the build (2026-12-11)
What the code does where it differs from the decisions above:
- The OS build, a Background Security Improvement's letter ("(a)") and the architecture are facts (`os_build`,
  `os_version_extra`, `arch`), not package rows. The engine's family for a Mac is `macos`.
- Grading: where Apple published a CSAF document for a release, its fixed list wins and the verdict can be confirmed;
  otherwise SOFA's list stands and the verdict is at most reasonable (`source` SOFA). A CVE SOFA lists that the CSAF
  doesn't is dropped and counted.
- A Background Security Improvement fixes only its own base release: the range reopens at the next release, until the
  release that carries the fix for everyone.
- Safari is judged on its own line (`Safari <major>`). A CVE already open on the Mac's macOS row is undetermined
  (`on-os-row`) on Safari's, since the same update fixes both. Apple patches only the newest Safari line, so an older line
  is in effect past its end of support: not judged as such yet (a possible follow-up).
- The Mac runtimes are signed under their own manifest key, `mac_runtimes`: agents before 0.14.0 refuse a `runtimes`
  arch they don't know. Tarballs are checked member by member (no absolute paths, `..`, devices, or links out of the tree).
- An agent older than 0.14.0 can't be installed on a Mac at all (its installer needs systemd), so no old-agent case exists.
- Curated Mac apps: the agent sends the bundle identifier as the row's name, and the server maps it (`macapps.identify`),
  so the version normaliser and the evidence label live in one place. Firefox on the ESR channel (read from the bundle's
  `update-settings.ini`) is sent as `<version>esr`. `sandbox/macapps_candidates.py` kept 35 products and dropped Vivaldi
  (no NVD data). CVE List v5 isn't a second source for Mac apps yet.
- The install proof waits past the server's 30-second inventory limit before kickstarting the daemon: launchd's
  RunAtLoad run, seconds after install.sh's own report, is refused with 429 (harmless on a real Mac).

## Risks and mitigations
| Risk | Impact | Mitigation |
|---|---|---|
| Apple's CDN rate-limits or blocks CSAF fetches (a 429 was seen in planning) | High: no source of record | Polite fetcher (UA, 1/s, backoff), fetch only new or revised advisories, keep last good rows. On a failed fetch that advisory's releases stay out and Macs on them are *undetermined*, never clean. A test for each |
| SOFA changes shape or goes away (v1 is already deprecated) | Medium | Check `SchemaVersion`'s major and required keys; reject the whole document and keep last good data. SOFA is only the index: CSAF links can also be built from Apple's advisory numbers if SOFA goes |
| The standalone runtime doesn't run on a runner (dyld, quarantine, Rosetta on Intel images) | High: no agent | T0 runs it on both images before any agent code. Fallback: Command Line Tools' python3 |
| Runners always have Xcode, so "no Python on the Mac" can't be reproduced there | Medium | The installer test forces the bundled path by ignoring system Python; the CLT fallback is unit-tested on its `xcode-select` decision |
| Runners are VMs with few third-party apps | Medium: T8b's real proof is thin | T10 installs a few curated apps' old versions on the runner (brew casks or vendor dmgs pinned by hash); apps not proven are labelled "matched by bundle identifier only" (spec Q4) |
| A CVE appears in both a macOS and a Safari advisory | Medium: double counting | One finding per CVE per Mac; a test with a real overlapping pair from the fixtures |
| `/Users/*/Applications` touches TCC-protected folders | Low | Read only `Applications` folders, which TCC doesn't protect; T0 confirms on the runner as root under launchd |
| Changing `winapps.advisories` changes Windows findings | High | The platform argument defaults to today's behaviour; a test that every stored WinApp row is byte-identical; `engine_replay.py` |
| `sync_eol`'s gate fix changes when Linux EOL data syncs | Low | It only adds a trigger; a test that Linux-only orgs sync exactly as before |

## Open questions
None blocking. The spec's five were answered with its recommendations. The design changes found in planning (Apple's CSAF
as the source of record, package rows instead of new body keys, endoflife.date for end of support, the `sync_eol` gate)
are recorded here and go into DECISIONS in T12.
