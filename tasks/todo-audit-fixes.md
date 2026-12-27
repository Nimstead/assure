# Tasks: fixes from the whole-repo audit

Plan: `tasks/plan-audit-fixes.md` (read "What the owner should know" and "Check while building" first). Branch
`audit-fixes` from `origin/main`, in its own worktree. Each task: a test that fails first, the smallest fix, the checks
below, one commit with only that task's files. Don't push, tag or release without the owner. Sizes: S one or two files,
M three to five.

**Checks**
- API: `cd api && uv run pytest -q <files>` for the task, the full suite before the commit (the 3 shards from `ci.yml`, side
  by side), and `uv run ruff check src tests ../agent ../sandbox ../scripts`.
- Web tasks: `cd web && npm test && npm run build`, and `npm run e2e` at the checkpoint.
- PostgreSQL: `cd api && uv run python ../sandbox/pg.py <files>`, on T5, T13, T16 and T18, and the whole suite at
  checkpoints A and D.

## Phase 1: Linux findings that are missing or wrongly closed

- [x] **T1 Measure on real hosts** (S, no product code). Real package lists: AlmaLinux 9 and Rocky 9 from their official
  container images, SLES 15 SP7 and 16.0 from SUSE's public base images, and the recorded AlmaLinux 9 list. Today's OSV
  files for the three.
  - Acceptance: per host, under "T1 findings" in this file: `/etc/os-release` ID and VERSION_ID, and findings today.
  - Acceptance: how many notices name an installed binary and not its source, per distribution, SUSE included.
  - Acceptance: any notice giving two binaries of one source different fixes.
  - Verify: a script in `sandbox/` that reruns from nothing and removes the images it pulled.
  - Stop and ask if: a SLES image reports a name the plan doesn't fold.
  - Depends on: none.

- [x] **T2 SUSE Enterprise hosts match their advisories** (S; F1). `match.normalize_ecosystem`.
  - Acceptance: a SLES 15 SP7 and a SLES 16.0 host with old glibc, curl and openssl get findings; both get none today.
  - Acceptance: end of support still resolves for both, and the Ubuntu, openSUSE and unknown-name cases are unchanged.
  - Verify: `test_match.py`, `test_lifecycle.py`, `test_feeds.py`; T1's script again, counts written here.
  - Files: `api/src/nimstead/match.py`, `api/tests/test_match.py`, `api/tests/test_feeds.py`. Depends on: T1.

- [x] **T3 AlmaLinux and Rocky match by installed binary name too** (M; F2). `Install` carries the installed binaries;
  `content.load` reads their records; one helper gives a source's records for this host, used by judging, carry-forward
  and `scan._engine`.
  - Acceptance: `krb5-libs` and `python3-libs` below their fix open findings under `krb5` and `python3.9`, each CVE once,
    with the fixed version, notice id and vendor date. At the fix they close.
  - Acceptance: an installed binary is no longer reported "not installed"; two hosts with different binaries of one source
    don't share an answer; Debian, Ubuntu, Alpine and openSUSE results are byte-for-byte the same.
  - Acceptance: planning a fix still upgrades every binary of the source, and a canary still vouches for it.
  - Verify: `test_engine_linux.py`, `test_match.py`, `test_remediate.py`; new OSV fixtures for AlmaLinux `krb5` and
    `python3.9`; T1's script; `sandbox/perf.py --assets 1000` before and after.
  - Files: `engine/collection.py`, `engine/content.py`, `engine/evaluate.py`, `scan.py`, tests. Depends on: T1.
  - DECISIONS 204: amends 3 and 84.

- [x] **T4 A finding closes only when every copy was judged** (S; F5). `scan._closing_index`, `scan._held_open`.
  - Acceptance: with `requests` 2.20.0 in one place and 2.32.3 in another, the finding stays open when the scan stops early
    and when the old copy's version can't be read, with a "Still open" reason.
  - Acceptance: it closes when both are fixed or the old copy is removed and the scan was complete. "End of life" and
    "removed" still close.
  - Verify: `test_engine_linux.py`, `test_engine_apps.py`, `test_winapps.py`; the plan's check 3, counts written here.
  - Files: `api/src/nimstead/scan.py`, `api/tests/test_engine_linux.py`. Depends on: T3 (same file).

- [x] **T5 A package dropped from an advisory is withdrawn** (S; F15). `feeds.sync_osv`.
  - Acceptance: a record corrected from `flask` and `flask-evil` to `flask-evil` alone marks the `flask` row withdrawn, and
    its finding closes at the next re-match.
  - Acceptance: also when every name changes (Rocky, source to binary); an unchanged feed writes nothing on the next run;
    rows of an ecosystem outside this run's `only` are untouched.
  - Verify: `test_feeds.py`, SQLite and PostgreSQL; a full sync of today's Rocky file twice, second run zero writes.
  - Files: `api/src/nimstead/feeds.py`, `api/tests/test_feeds.py`. Depends on: T3.

### Checkpoint A
- [x] Full API suite on SQLite and PostgreSQL; the live OSV comparison (`oracle.yml`'s commands) passes
- [x] AlmaLinux 9 findings compared with `dnf updateinfo list` on a real host, every difference explained
  - AlmaLinux 9.2, 2026-12-22: `dnf` lists 211 notices naming 443 CVEs; every one is covered by a finding (a notice's CVEs
    are one finding). One of ours isn't in its list: CVE-2026-41411 in vim, from a notice OSV carries.
  - Rocky 9.2: of 200 notices, all 176 that OSV publishes are covered. 24 aren't in OSV at all (40 CVEs), such as
    RLSA-2023:6593: a gap in the source, not in the matching. Three of ours aren't in `dnf`'s list, all from RLSA notices in OSV.
- [x] Before and after counts per distribution shown to the owner
  - Known holes: SLES 15 SP7 0 to 115, SLES 16.0 0 to 81, AlmaLinux 9.2 147 to 194, Rocky 9.2 159 to 164

## Phase 2: the host agent
`AGENT_VERSION` goes to 0.17.0 in T6, once.

- [x] **T6 Reading an archive can't use up memory** (S; F4). One helper, used at `_jar_tree`, `_poms` and `scan_jars`.
  - Acceptance: a jar whose header lies about its size is skipped, with peak memory under 100 MB (about 1.9 GB today);
    the jars beside it are still read.
  - Acceptance: an entry compressed with anything but deflate is skipped; every existing jar test passes.
  - Verify: `test_agent_jars.py`, `test_agent_workloads.py`, run on Python 3.9 as well as 3.15.
  - Files: `agent/nimstead_agent.py`, `api/tests/test_agent_jars.py`. Depends on: none.

- [x] **T7 One jar walker** (S; F17). `scan_jars` calls `_jar_tree` with a `_Budget`; its inner loop goes.
  - Acceptance: a broken nested jar no longer hides a vulnerable one after it; the time limit stops work inside one
    archive, and the scan then says it is partial.
  - Verify: `test_agent_jars.py`. Depends on: T6.

- [x] **T8 Hosts that allow fixes report everything every 6 hours** (M; F3). The `report` body becomes a function.
  - Acceptance: the 6-hourly `remediate` run sends inventory, containers, network checks and the domain list, as `report`
    does; `--if-jobs` sends the inventory only, when a job ran; a failed job still exits 2.
  - Acceptance: the containers are read after the run lock is released.
  - Verify: `test_agent_schedule.py` (its last assertion changes on purpose), `test_agent_containers.py`; on a real host
    enrolled with `--allow-remediation`, a container started after install shows up after the timer's run
    (`sandbox/agent_schedule.py`).
  - Files: `agent/nimstead_agent.py`, `api/tests/test_agent_schedule.py`. Depends on: none. DECISIONS 205.

- [x] **T9 Windows jobs: no restart loop, no wrong outcome** (M; F13, F18, S5). Code and tests only: **the VM run is still
  to do** (no Windows image on this PC, 2026-12-22).
  - Acceptance: after a real restart with the restart flag still set, the job verifies and asks for no second restart; a
    restart that was put off is still asked for.
  - Acceptance: an error line after the installer's JSON no longer ends as "No changes made", and an error after the
    install is handled as one after the install.
  - Acceptance: a verified update isn't rolled back because reading the build for the final report failed.
  - Verify: `test_winjob.py`; one fix and one forced failure on a disposable Windows VM (`sandbox/wine2e.py`).
  - Files: `agent/nimstead_agent.py`, `api/tests/test_winjob.py`. Depends on: none.

- [x] **T10 A Python bundle that failed waits 24 hours** (S; F16). `runtime_update` and `runtime_update_mac` use
  `_remember_failed`.
  - Acceptance: a bundle failing its self-test is downloaded once in 24 hours, on Windows and Mac; a different bundle is
    tried at once; a network error isn't remembered.
  - Verify: `test_agent_runtime.py`, `test_agent_macos_runtime.py`. Depends on: none.

- [x] **T11 Two small agent faults** (S; S6, S7). `post` and `doctor` catch `http.client.HTTPException`; the new agent file
  is flushed to disk before it replaces the old one.
  - Acceptance: a garbled server reply gives the usual one-line error, not a traceback.
  - Verify: `test_agent.py`, `test_agent_update.py`, `test_agent_doctor.py`. Depends on: none.

### Checkpoint B
- [x] Full API suite; the agent parses and its tests pass on Python 3.9
  - 2026-12-22, AlmaLinux 9's own Python 3.9.25, as root: 499 passed. No failure is the agent's: the tests' own helpers and the
    server modules they borrow need a newer Python (`test_agent_update`, `_round4`, `_netchecks`, `_slhdsa` and `_macos_runtime`
    don't load there), and two tests fail as root on the old code too.
- [x] `sandbox/sbx.py --distro AlmaLinux-9` and `--distro Debian` pass
- [ ] The Windows VM run passes: **not possible on this PC** (no Windows image, no access to its VMs)
- [x] An independent security review of the agent diff: nothing critical or high; what it found in the change is fixed

## Phase 3: server upkeep

- [x] **T12 An interrupted update recovers by itself** (M; F6). `deploy/update.sh`: marker before the checkout, rollback as a
  function.
  - Acceptance: killed while building, or after the app was stopped: the next run goes back to the old version, starts it,
    records why, and then offers the update again.
  - Acceptance: killed after the new app started: healthy means the update is finished and recorded; not healthy means the
    existing rollback runs from the recorded backup.
  - Acceptance: a missing or damaged marker never restores a database; a dry run changes nothing.
  - Verify: `sandbox/platform_update.py` gains a kill at each of the three points and passes whole.
  - Files: `deploy/update.sh`, `.gitignore`, `sandbox/platform_update.py`, the update how-to. Depends on: none. DECISIONS 206.

- [x] **T13 One bad alert setting affects only its own organisation** (S; F7). `notify.retry_failed`.
  - Acceptance: with one organisation's webhook unreadable, the others' failed alerts are each re-sent once, and not again
    on the next run; the bad one is logged without its address.
  - Acceptance: rows are committed as retried before anything is sent.
  - Verify: `test_notify.py`, SQLite and PostgreSQL. Files: `notify.py`, `test_notify.py`. Depends on: none.

- [x] **T14 The CVE List feed reads the whole day** (S; F14, S8). `feeds.sync_cvelist`, `winapps._v5_events`.
  - Acceptance: the `end_of_day` file is read, after that day's hourly files and before the next day's; 100 releases are
    asked for instead of 10.
  - Acceptance: the three real CPython records (`versionType: "python"`) give rows; pre-release ranges are still refused.
  - Verify: `test_feeds.py`, `test_winapps.py`, with a release list recorded from the real page. Amends DECISIONS 54.
  - Files: `feeds.py`, `winapps.py`, tests. Depends on: none.

- [x] **T15 HTTPS works with only the public address set** (S; F12). `app.py` guard.
  - Acceptance: a write from the `NIMSTEAD_PUBLIC_URL` origin is accepted behind an untrusted proxy; any other origin is
    still refused. Only an `https://` address counts, so the localhost default opens nothing.
  - Acceptance: the HTTPS guide says how to find the proxy's address and what `FORWARDED_ALLOW_IPS` still changes.
  - Verify: `test_api.py`; `sandbox/compose.py` with a proxy in front, signing in without `FORWARDED_ALLOW_IPS`.
  - Files: `app.py`, `test_api.py`, `docs/how-to/configure-https.md`, `docs/configuration.md`. Depends on: none.

### Checkpoint C
- [x] Full API suite; `scripts/check_docs.py`; `sandbox/platform_update.py` passes whole

## Phase 4: the pages and the API behind them

- [x] **T16 Overdue works in the grouped list, and is fast** (M; F8). `overdue_sql` beside `ce_late_sql`; `with_due`'s loop
  goes.
  - Acceptance: list, count, groups and CSV agree on the overdue findings, including across changed deadlines and at the
    exact moment one falls due; a test compares the SQL with `due_of` on generated findings.
  - Acceptance: counting 100,000 findings on PostgreSQL takes under 0.2 s (1.07 s today).
  - Verify: `test_finding_contracts.py` (the test that pins the old behaviour changes), SQLite and PostgreSQL.
  - Files: `evidence.py`, `app.py`, `test_finding_contracts.py`, `home.tsx` (its `shortcut:` note goes). Depends on: none.

- [x] **T17 Opening a group shows only that group** (M; F10). Exact `package` and `vuln_id` filters, in the API and the URL.
  - Acceptance: opening `openssl` doesn't list `openssl-tool`, and `CVE-2026-1234` doesn't list `CVE-2026-12345`; the list's
    total equals the group's count.
  - Acceptance: the package links on Home and Remediation use it too; the filter shows as a chip that can be cleared; typing
    in the search box still finds part of a name.
  - Verify: `test_finding_contracts.py`, `ux.test.tsx`; the exported API docs are regenerated.
  - Files: `app.py`, `lib.ts`, `findings.tsx`, `home.tsx`, `remediation.tsx`, tests. Depends on: T16.

- [x] **T18 The Remediation page never hides a job that matters** (M; F9). `GET /api/remediation/jobs`.
  - Acceptance: with 700 planned jobs and an older failed canary for the same fix, all 700 and the failure come back, and the
    warning shows. Rule: every active job, the newest job per machine for those fixes, then the 500 newest others.
  - Acceptance: the page says when older finished jobs aren't shown; `?status=` works as before.
  - Verify: `test_remediation_contracts.py`, `ux.test.tsx`, SQLite and PostgreSQL. Files: `app.py`, `remediation.tsx`, tests.
  - Depends on: T17 (same files).

- [x] **T19 Bulk edits say what really happened** (S; F11). `assets.tsx` waits for every answer.
  - Acceptance: with one of two changes refused, the page says 1 of 2 and names the machine that failed; Undo covers only the
    ones that changed, and reports the same way.
  - Verify: `ux.test.tsx`. Files: `assets.tsx`, `ux.test.tsx`. Depends on: none.

- [x] **T20 Accepting more than 1,000 findings works** (S; F19). `BulkBar` sends them 1,000 at a time.
  - Acceptance: 1,500 selected gives two requests and "1,500 findings accepted"; if the second fails, the page says 1,000 were
    accepted and keeps the rest selected.
  - Verify: `ux.test.tsx`. Files: `findings.tsx`, `ux.test.tsx`. Depends on: T17 (same file).

- [x] **T21 Four small page fixes** (S; S1 to S4).
  - Acceptance: "Add a machine" names the machine that just connected; a refused plan's error goes when another finding opens;
    Settings no longer names a control that isn't there; a failed sign-out says so and stays on the page.
  - Verify: one test each in `ux.test.tsx`. Files: `onboarding.tsx`, `findings.tsx`, `settings.tsx`, `shell.tsx`, tests.
  - Depends on: T20 (same file).

### Checkpoint D
- [x] Full API suite on SQLite and PostgreSQL; web tests, build and e2e
  - 2026-12-22: 3,367 passed on SQLite and 3,342 on PostgreSQL 17 (before the last `update.sh` tests), 168 web tests, 25 e2e
- [x] In a real browser on the 44,000-finding demo: Overdue, opening a group, a bulk edit, the Remediation page
  - 2026-12-22, on a copy: Overdue 199 in the list and in the groups; a group opens exactly its findings; no accessibility
    or layout problem at 1440 and 375. A bulk edit of 204 machines failed on 31: all were sent at once, and SQLite doesn't queue
    ledger writers as PostgreSQL does. Now sent one at a time: 206 of 206, 18 s, undone whole.

## Phase 5: tidy, prove, release

- [x] **T22 One rule for the highest fix** (S; F20). `highest()` in `versions.py`, used in all five places; `KEY_EDGES_MAX`
  deleted.
  - Acceptance: the five copies are gone, results unchanged, fewer lines than before.
  - Verify: `test_versions.py` plus the full suite. Files: `versions.py`, `app.py`, `tickets.py`, `engine/fleet.py`, test.
  - Depends on: phase 4.

- [x] **T23 Docs and notes** (S). CHANGELOG with the upgrade notes from the plan first, DECISIONS 204 to 206, STATUS, the
  agent, matching and API reference pages, and the public docs.
  - Verify: `python scripts/check_docs.py`, `scripts/check_pins.py`, `scripts/export_api_docs.py --check`. Depends on: T1 to T22.

- [x] **T24 Release 0.22.0, agent 0.17.0** (owner; released 2026-12-27). `docs/how-to/release-assure.md`, preview channel.
  - Needs the owner's go-ahead for the push, the merge, the tag and the release gate.

### Checkpoint: complete
- [x] Every row of the plan's Coverage table is ticked or explained
  - All 28 are built. Only T9's proof on a real Windows machine is missing (Checkpoint B)
- [x] A code review and a security review of the whole change, by reviewers who haven't seen each other's findings
  - 2026-12-22: what they found in this change is fixed; what is older is in STATUS under "Known"
- [x] What wasn't proven on a real host is listed in STATUS

## T1 findings
2026-12-22, `sandbox/rpm_names.py`: official base images run as disposable hosts, their own `rpm` and `/etc/os-release`,
that day's OSV data. The images are older builds, so there is something to find; a server has several times the packages.

| Host | `ID`, `VERSION_ID` | Packages | Findings today | Notices missed (they name only a binary) |
|---|---|---|---|---|
| AlmaLinux 9.2 | almalinux, 9.2 | 149 | 147 | 62: krb5 10, python3.9 30, vim 18, python-setuptools 3, python-pip 1 |
| Rocky 9.2 | rocky, 9.2 | 141 | 159 | 5: krb5 1, python3.9 3, vim 1 |
| SLES 15 SP7 | sles, 15.7 | 137 | 0 | all: no notice is stored under the name the host sends |
| SLES 16.0 | sles, 16.0 | 99 | 0 | all, for the same reason |

- Both SLES hosts report the names the plan folds, so nothing to ask.
- **After T2:** SLES 15 SP7 0 -> 115 findings. SLES 16.0: the newest image is fully patched (0 of 1,243 notices), so the
  script now reads its oldest build, 16.0-6.20: 0 -> 81.
- **After T3:** AlmaLinux 9.2 147 -> 194 (the other 15 missed notices are for CVEs it already had, or fixes it has),
  Rocky 9.2 159 -> 164. No finding was lost, and both SLES hosts are identical. The hourly pass on a real AlmaLinux package
  list: 14 ms a host, 12 before.
- **T4, plan check 3:** on a copy of the 0.15.0 demo (206 assets cloned from real Linux hosts), 121,631 flaws have a fixed
  copy that would close a finding today; the new rule holds 0 of them. No Windows host was in it: there, only another
  install of the same product whose version can't be read holds a finding.
- **Speed, before and after (T1 to T11, T16 to T22):** `sandbox/perf.py --assets 200` on SQLite, 59,400 findings: the home page
  0.114 s -> 0.060, the findings list 0.126 -> 0.090, a year of progress 1.15 -> 0.88, a pack 11.2 -> 8.1 (the PC was quieter
  the second time). The hourly pass read 19.4 s -> 28.2; run again side by side on one database it costs the same: 19.5 s of
  processor time each, then 17.6 (old) and 16.9 (new). Not run on PostgreSQL or with 1,000 hosts.
- The live OSV comparison passed on 2026-12-22: 148 cases against answers fetched that day.
- T2 also folds "High Availability Extension 16.x": its 36 notices name packages (pacemaker) no other SLES 16 name covers.
- No notice gives two binaries of one source different fixes (plan check 2), on AlmaLinux or Rocky.
