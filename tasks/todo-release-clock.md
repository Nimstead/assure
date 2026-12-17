# Todo: evidence counted from the vendor's release (spec-release-clock.md, plan-release-clock.md)

Every product change starts with a test that fails first. Check the branch (`release-clock`) before each commit.
Commands run from `api/` unless they say otherwise.

## Phase 1: the clock

- [x] **T1 Read and measure** — answer the plan's five "Check while building" items. No product code.
  - Acceptance: each of the five has a written answer in this file under "T1 findings", with the file and line or the
    command that showed it. The demo database numbers are recorded: open findings by ecosystem with no CVSS, with no
    fixed version, and Windows findings with a release date. A same-session baseline of the 1,000-host evidence pack
    on `main` is recorded.
  - Stop and ask if: more than 20% of open advisory findings are unscored; `released` can move later on re-sync; or
    "ended" can't be read the same way for `scan.py`'s and the engine's end-of-support findings.
  - Verify: `uv run python ../sandbox/perf.py --assets 1000` (baseline); the queries used are pasted beside each number.
  - Files: `tasks/todo-release-clock.md` only. Depends on: none. Size: S.

- [x] **T2 Release date on each finding's row** — `build_pack` gives each row `released`.
  - Acceptance: a Windows finding fixed by a Microsoft update carries its MSRC date; a finding with two advisory
    records carries the earliest; a Linux finding, and one whose record has a malformed or missing date, carries null.
    No metric or control changes yet.
  - Verify: `uv run pytest -q tests/test_evidence.py`.
  - Files: `api/src/nimstead/evidence.py`, `api/tests/test_evidence.py`. Depends on: T1. Size: S.

- [x] **T3 Cyber Essentials counts from release** — the clock, the two "which clock" counts, `ce_clock` on rows.
  - Acceptance: release + 14 days exactly is within and the next UTC day is late; no date falls back to detection and
    is counted in `ce_from_detection`; a reopened finding is timed from its return; a first report of an update
    released 30 days ago is past 14 days at once while its due date on Findings is unchanged. Property test on
    generated histories: the new overdue count is never below the old one, apart from the same-day case.
  - Verify: `uv run pytest -q tests/test_evidence.py tests/test_progress.py`.
  - Files: `api/src/nimstead/evidence.py`, `api/tests/test_evidence.py`. Depends on: T2. Size: M.

### Checkpoint A
- [ ] `uv run pytest -q` green · `uv run ruff check src tests ../agent ../sandbox ../scripts` clean
- [ ] `tests/test_progress.py`'s agreement test still passes untouched (Progress and the pack's deadline numbers agree)
- [ ] T1's answers reviewed; anything marked "ask first" has the owner's answer before Phase 2

## Phase 2: the scope

- [x] **T4 Unscored findings are in scope** — and counted in `ce_unscored`.
  - Acceptance: an advisory finding with no score is in scope and in the count; a setting, an exposure and an
    end-of-support finding with no score are not; known-exploited findings stay in scope.
  - Verify: `uv run pytest -q tests/test_evidence.py`.
  - Files: `api/src/nimstead/evidence.py`, `api/tests/test_evidence.py`. Depends on: T3. Size: S.

- [x] **T5 Open findings with no fix known** — left out of "past 14 days", counted in `ce_open_no_fix`.
  - Acceptance: an open in-scope finding with no fixed version older than 14 days doesn't fail the control and is in
    the count; the same finding with a fixed version does fail it; a setting finding is unaffected.
  - Verify: `uv run pytest -q tests/test_evidence.py`.
  - Files: `api/src/nimstead/evidence.py`, `api/tests/test_evidence.py`. Depends on: T4. Size: S.

- [x] **T6 Unsupported software fails the control** — `ce_unsupported_open`.
  - Acceptance: one open ended end-of-support finding makes the control `not_met` with nothing else wrong; an
    approaching end of support doesn't; a machine enrolled in extended updates doesn't; `no_activity` never hides it.
  - Verify: `uv run pytest -q tests/test_evidence.py tests/test_lifecycle.py`.
  - Files: `api/src/nimstead/evidence.py`, `api/tests/test_evidence.py`. Depends on: T5, T1 (check 4). Size: S.
  - Cuttable without touching the rest (answered question 6).

- [ ] **T7 The control's text, and PCI DSS 6.3.3 on the same clock**
  - Acceptance: the Cyber Essentials `requirement` states the scheme's three tests and the unsupported-software rule
    and names "Requirements for IT Infrastructure v3.3" from one constant; its `evidence` sentence carries every new
    count; PCI 6.3.3 counts 30 days from release where held and says how many were; the pack's `basis` says which two
    controls use the release date. No text in the pack contains "Cyber Essentials Plus" or reads as a test result.
  - Verify: `uv run pytest -q tests/test_evidence.py` (incl. `test_control_evidence_is_plain_text`, the basis test and
    `test_evidence_reference_names_emitted_fixed_fields`).
  - Files: `api/src/nimstead/evidence.py`, `api/tests/test_evidence.py`, `docs/reference/evidence-format.md` (the
    reference test reads it). Depends on: T6. Size: M.

### Checkpoint B
- [ ] `uv run pytest -q` green on SQLite · ruff clean
- [ ] `uv run python ../sandbox/perf.py --assets 1000`: evidence pack within 10% of T1's baseline, both recorded
- [ ] A pack built on this branch verifies with v0.19.0's own verifier
  (`git show v0.19.0:api/src/nimstead/verify_pack.py`, run from the scratchpad), result recorded
- [ ] On the demo database: the control's status and sentence before and after, pasted here

## Phase 3: surfaces and release

- [ ] **T8 Evidence page and Settings say the same as the pack**
  - Acceptance: the Cyber Essentials card shows the new sentence; the line under the tiles no longer says "whatever
    the priority" and says the count runs from the vendor's release date where one is held; "How this is judged" says
    the numbers cover only what Assure reads, that vendors' severity words aren't read, and that this is not the
    assessor's scan; Settings' deadline sentence matches. Types carry the new metrics.
  - Verify: `cd web && npm test && npm run build && npm run e2e` (axe at 1440 and 375, light and dark, unchanged tests).
  - Files: `web/src/evidence.tsx`, `web/src/settings.tsx`, `web/src/lib.ts`, the page's unit test. Depends on: T7. Size: M.

- [ ] **T9 Fettle's 15 cases** — each tied to a named Assure test, given a new one, or marked not applicable with why.
  - Acceptance: the table below is filled in. New tests go in `api/tests/test_fettle_corpus.py` only for cases no
    existing test covers; if none are needed the file isn't created.
  - Verify: `uv run pytest -q` for any test added.
  - Files: this file, `api/tests/test_fettle_corpus.py` (maybe). Depends on: T3 (cases 7 to 10). Size: S.

  | # | Fettle's case | First guess | Assure test or reason |
  |---|---|---|---|
  | 1 | Exact identity below the fixed version is affected | covered | |
  | 2 | Similar name, different identity: unknown | covered (`test_winapps.py` near-misses) | |
  | 3 | An unapproved mapping can't confirm a finding | check: curated-app evidence labels | |
  | 4 | A version at the fixed boundary is not affected | covered (comparator tables) | |
  | 5 | Unsupported version syntax is unknown, not sorted as text | check | |
  | 6 | Partial or stale coverage: unknown now, history kept | covered (engine: closes only on evidence) | |
  | 7 | Release + 14 days exactly, and just after | new in T3 | |
  | 8 | No release date: no fresh 14-day clock passed off as the scheme's | new in T3 | |
  | 9 | A missing severity isn't a vendor's "no detail" | new in T4 (named count) | |
  | 10 | A shorter customer deadline keeps its own label | new in T3 (Findings unchanged) | |
  | 11 | A successful run with no new observation is pending | covered (`test_remediate.py`) | |
  | 12 | Fixed but restart pending isn't verified | covered (runtime holds, 0.14.0) | |
  | 13 | A revoked or expired exception can't hide an item | covered (acceptance expiry) | |
  | 14 | A replayed import makes no second interpretation | check: replayed agent inventory | |
  | 15 | A malformed or future-dated payload makes no trusted report | check: future-dated inventory | |

- [ ] **T10 Docs**
  - Acceptance: `evidence-format.md` lists every new metric and row field and the changed meaning of the three kept
    names; the evidence explanation pages say which clock each control uses; CHANGELOG has a Highlights summary and
    upgrade notes that lead with "your Cyber Essentials number can move, in four ways"; DECISIONS 188 onward; STATUS.
    No new page (nothing to add to nimstead-docs `pages.json`).
  - Verify: `uv run python ../scripts/check_docs.py && uv run python ../scripts/export_api_docs.py --check`.
  - Files: `docs/reference/evidence-format.md`, `docs/explanation/evidence-trust.md`,
    `docs/explanation/inventory-to-evidence.md`, `CHANGELOG.md`, `DECISIONS.md` (STATUS.md with T12). Depends on: T7, T8. Size: M.

- [ ] **T11 Review and mutation check**
  - Acceptance: an independent code review of the branch diff with every required finding fixed, each with a test that
    failed first; a mutation check of the changed lines in `evidence.py` (boundaries, clock choice, scope tests, the
    no-fix and unsupported counts) with every mutant caught or explained.
  - Verify: review report and mutant list recorded in STATUS.
  - Files: as the findings need. Depends on: T10. Size: M.

### Checkpoint C
- [ ] API suite, ruff, web unit, build, e2e, both docs checks pass locally
- [ ] Spec success criteria 1 to 7 each ticked against evidence
- [ ] CI green on SQLite and PostgreSQL 17 (needs the push: owner's word)

- [ ] **T12 Release 0.20.0 (preview)** — only on the owner's word: push, PR, merge, tag, gate approval.
  - Acceptance: versions and CHANGELOG set; PR merged on green CI; tag signed by the Release workflow; manifest
    signature and agent hash verified against the tag (agent unchanged, 0.15.0); STATUS says what was and wasn't run.
  - Verify: the release routine in memory (`windows-round-2-resume`).
  - Files: version files, `CHANGELOG.md`, `STATUS.md`. Depends on: Checkpoint C. Size: S.

## T1 findings (2026-12-16)

1. **What `Finding.advisory_ids` holds.** The ids of the advisory records that matched: `scan.py:328`
   (`f.advisory_ids = sorted(m.advisory_ids)`) from `match.py:155-159` (`rec["id"]`). For Windows and Microsoft products
   that is `MSRC-<cve>-<product id>[-hotpatch]` (`feeds.py:520`), for Microsoft 365 Apps `M365-<cve>-<line>`
   (`office.py`). The lookup by id works; no fallback needed.
2. **Can `released` move later? Yes, rarely. Open for the owner.** `sync_msrc` replaces a stored row when a different
   month's document carries the same CVE and product (`feeds.py:534`), and the row takes that document's date. Read from
   Microsoft's live feed, five months (2026-Aug to 2026-Dec): 9 of 110,476 CVE-and-product pairs with a fix sit in more
   than one month, all nine one Office CVE (CVE-2026-64918, September and December, same fixed build). For such a CVE
   the stored date depends on which month was read last. **Not fixed here** (the plan marks a stored first date as
   ask-first). What this branch does instead: a release date later than Assure's own first detection is never used
   (T3), so a date that moved can't give a finding more time than it has today.
3. **Out-of-band fixes.** The stored date is the month's first release (Patch Tuesday), not each fix's own. Same five
   months, CVEs with a Windows build fix: 3,596 of 3,601 were first published on the document's date; four were
   published 2, 2, 6 and 12 days later (counted from Patch Tuesday: strict by those days); one was published a day
   earlier (lenient by one day). The pack's basis says the date is the monthly release the fix was listed in.
4. **"Ended" on a stored finding.** `ecosystem == "Lifecycle"` and `priority == "fix-now"`. `scan.py:118-119` gives
   an ended Windows or app product `fix-now` (90) and an approaching one `planned` (40); the engine opens a Linux or
   macOS end-of-support finding only when support has ended and `scan.py:202` gives it the same fixed `fix-now`.
   Nothing else rewrites a Lifecycle finding's priority (`"_risk"` skips `risk.context`). A machine enrolled in
   Extended Security Updates gets no finding, or an "ending" one (`lifecycle.verdict`).
5. **How many findings are unscored: 9.1%, under the 20% line.** `api/demo/nimstead-demo-big.db` (206 assets,
   43,952 open advisory findings): 3,995 have no CVSS and aren't known exploited. By ecosystem: Ubuntu 24.04 1,516
   of 31,094; Debian 13 194 of 9,005; **AlmaLinux 9 2,285 of 2,285**; Alpine and Maven none. AlmaLinux's
   advisories carry the vendor's severity word and no CVSS, and Assure doesn't read the word, so on an AlmaLinux estate
   every finding comes into scope. Named in the control's sentence; flagged to the owner.
   No fixed version: Ubuntu 21,685 of 31,094; Debian 5,413 of 9,005; the others none.
   **No demo database holds a Windows machine**, so "Windows findings with a release date" could not be measured on
   real data; the tests use the recorded MSRC fixtures.
   Queries: `measure.py`, `msrc_live.py` and `msrc_live2.py` in the session scratchpad (sqlite read-only; MSRC's public
   CVRF API).
6. **Findings that aren't a missing update** (never in scope for want of a score, never "no fix known"): `Lifecycle`,
   `WinConfig`, `LinuxConfig`, `WinDriver`, `External`, `Network`. Network exposures carry a CVSS and no fixed version
   (`NIM-EXPOSED-TELNET` 9.0), so those with 7 or more stay in scope as they are today.
7. **Baseline.** `sandbox/perf.py --assets 1000` times the pack once, which is too noisy for a 10% gate. Checkpoint B
   times `build_pack` several times with `main`'s code and this branch's on the one database that run builds.
