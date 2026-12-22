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
- [x] `uv run pytest -q` green · `uv run ruff check src tests ../agent ../sandbox ../scripts` clean
- [x] `tests/test_progress.py`'s agreement test still passes untouched (Progress and the pack's deadline numbers agree)
- [ ] T1's answers reviewed; anything marked "ask first" has the owner's answer before Phase 2
  - Open, and not blocking: T1 finding 2 (the stored release date can move later). Nothing here changes the feed;
    the pack never uses a date later than its own first detection. The owner's call whether to store each CVE's
    first publication date.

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

- [x] **T7 The control's text, and PCI DSS 6.3.3 on the same clock**
  - Acceptance: the Cyber Essentials `requirement` states the scheme's three tests and the unsupported-software rule
    and names "Requirements for IT Infrastructure v3.3" from one constant; its `evidence` sentence carries every new
    count; PCI 6.3.3 counts 30 days from release where held and says how many were; the pack's `basis` says which two
    controls use the release date. No text in the pack contains "Cyber Essentials Plus" or reads as a test result.
  - Verify: `uv run pytest -q tests/test_evidence.py` (incl. `test_control_evidence_is_plain_text`, the basis test and
    `test_evidence_reference_names_emitted_fixed_fields`).
  - Files: `api/src/nimstead/evidence.py`, `api/tests/test_evidence.py`, `docs/reference/evidence-format.md` (the
    reference test reads it). Depends on: T6. Size: M.

### Checkpoint B
- [x] `uv run pytest -q` green on SQLite · ruff clean (3,022 passed, 96 skipped, 18m38s, 2026-12-17)
- [x] `uv run python ../sandbox/perf.py --assets 1000`: evidence pack within 10% of T1's baseline, both recorded
  (measured as main against branch on one database: see the Checkpoint B record)
- [x] A pack built on this branch verifies with v0.19.0's own verifier
  (`git show v0.19.0:api/src/nimstead/verify_pack.py`, run from the scratchpad), result recorded
- [x] On the demo database: the control's status and sentence before and after, pasted here (Checkpoint B record)

## Phase 3: surfaces and release

- [x] **T8 Evidence page and Settings say the same as the pack**
  - Acceptance: the Cyber Essentials card shows the new sentence; the line under the tiles no longer says "whatever
    the priority" and says the count runs from the vendor's release date where one is held; "How this is judged" says
    the numbers cover only what Assure reads, that vendors' severity words aren't read, and that this is not the
    assessor's scan; Settings' deadline sentence matches. Types carry the new metrics.
  - Done differently: the card shows the pack's own sentence, so the new counts need no page code and no new types.
    The "not an assessor's test" statement is in that sentence, so it shows on every card, not only when the
    "How this is judged" block does. e2e runs at Checkpoint C.
  - Verify: `cd web && npm test && npm run build && npm run e2e` (axe at 1440 and 375, light and dark, unchanged tests).
  - Files: `web/src/evidence.tsx`, `web/src/settings.tsx`, `web/src/lib.ts`, the page's unit test. Depends on: T7. Size: M.

- [x] **T9 Fettle's 15 cases** — each tied to a named Assure test, given a new one, or marked not applicable with why.
  - Acceptance: the table below is filled in. New tests go in `api/tests/test_fettle_corpus.py` only for cases no
    existing test covers; if none are needed the file isn't created.
  - Verify: `uv run pytest -q` for any test added.
  - Files: this file, `api/tests/test_fettle_corpus.py` (maybe). Depends on: T3 (cases 7 to 10). Size: S.

  | # | Fettle's case | Assure test, or why not |
  |---|---|---|
  | 1 | Exact identity below the fixed version is affected | `test_match.py::test_agrees_with_osv_oracle`, `::test_the_engine_agrees_with_osv_oracle` |
  | 2 | Similar name, different identity: unknown | `test_winapps.py::test_identify_batch_near_misses`; `test_match.py::test_wrong_ecosystem_release_ignored` |
  | 3 | An unapproved mapping can't confirm a finding | Not applicable: Assure has no customer-made product mappings. Apps are named only by its own shipped table, and a name it doesn't know opens nothing |
  | 4 | A version at the fixed boundary is not affected | `test_match.py::test_range_order_and_the_fix_it_names`, `::test_backport_not_flagged` |
  | 5 | Unsupported version syntax is unknown, not sorted as text | `test_match.py::test_an_incomparable_version_is_logged_not_silent`, `::test_last_affected_and_unsupported` |
  | 6 | Partial or stale coverage: unknown now, history kept | `test_engine_linux.py::test_a_partial_read_closes_nothing_and_says_why_then_a_full_read_closes`; `test_asset_contracts.py::test_partial_inventory_and_missing_facts_retain_prior_data` |
  | 7 | Release + 14 days exactly, and just after | New: `test_release_clock.py::test_a_fix_on_the_fourteenth_day_after_release_is_within_and_the_next_day_is_late`, `::test_an_open_finding_is_late_the_day_after_the_fourteenth` |
  | 8 | No release date: no fresh 14-day clock passed off as the scheme's | New: `::test_a_finding_with_no_release_date_is_counted_from_detection_and_says_so` (the row and two counts say which clock) |
  | 9 | A missing severity isn't a vendor's "no detail" | New: `::test_an_advisory_finding_with_no_score_is_in_scope_and_counted_as_unscored`. Differs from Fettle on purpose (answered question 5): in scope and named as "no score held", never called the vendor's silence |
  | 10 | A shorter customer deadline keeps its own label | New: `::test_an_old_missing_update_is_past_14_days_the_day_it_is_first_reported` (Overdue and the priority deadline don't move); `test_evidence.py::test_org_sla_and_new_framework_mappings_are_in_the_pack` |
  | 11 | A successful run with no new observation is pending | `test_remediate.py::test_full_lifecycle_verified_by_inventory`, `::test_an_applied_job_that_is_never_verified_times_out_and_frees_the_fix` |
  | 12 | Fixed but restart pending isn't verified | `test_runtime.py::test_a_fix_on_disk_stays_open_until_the_program_restarts`; `test_engine.py::test_t16_a_pending_restart_is_reported_as_pending_never_as_fixed` |
  | 13 | A revoked or expired exception can't hide an item | `test_evidence.py::test_risk_acceptance_is_recorded_and_expires`; `test_remediate.py::test_accepting_a_finding_mid_verification_is_not_a_fix` |
  | 14 | A replayed import makes no second interpretation | `test_evidence.py::test_an_unchanged_inventory_is_written_once_a_day`; `test_engine.py::test_t34_same_inventory_and_content_same_verdicts_whatever_the_order` |
  | 15 | A malformed or future-dated payload makes no trusted report | Malformed: `test_containers.py::test_malformed_bodies_change_nothing`, `test_engine.py::test_inventory_drops_a_bad_document_but_never_the_packages_and_forgets_the_last_one`. Future-dated: not applicable, every evidence time is the server's own clock at receipt (`engine/collection.py:159`, `scan.py`), never a time the payload claims |

  No new test file: cases 7 to 10 are the new tests in `api/tests/test_release_clock.py`; the rest were already held.

- [ ] **T10 Docs**
  - Acceptance: `evidence-format.md` lists every new metric and row field and the changed meaning of the three kept
    names; the evidence explanation pages say which clock each control uses; CHANGELOG has a Highlights summary and
    upgrade notes that lead with "your Cyber Essentials number can move, in four ways"; DECISIONS 188 onward; STATUS.
    No new page (nothing to add to nimstead-docs `pages.json`).
  - Verify: `uv run python ../scripts/check_docs.py && uv run python ../scripts/export_api_docs.py --check`.
  - Files: `docs/reference/evidence-format.md`, `docs/explanation/evidence-trust.md`,
    `docs/explanation/inventory-to-evidence.md`, `CHANGELOG.md`, `DECISIONS.md` (STATUS.md with T12). Depends on: T7, T8. Size: M.

- [x] **T11 Review and mutation check**
  - Acceptance: an independent code review of the branch diff with every required finding fixed, each with a test that
    failed first; a mutation check of the changed lines in `evidence.py` (boundaries, clock choice, scope tests, the
    no-fix and unsupported counts) with every mutant caught or explained.
  - Verify: review report and mutant list recorded in STATUS.
  - Recorded in this file (T11 record); STATUS is written at release, T12.
  - Files: as the findings need. Depends on: T10. Size: M.

### Checkpoint C
- [x] API suite, ruff, web unit, build, e2e, both docs checks pass locally
  (API 3,022 passed; web unit 154 passed; build clean; e2e 24 passed with axe at 1440 and 375; docs 0 problems)
- [x] Spec success criteria 1 to 7 each ticked against evidence
  - 1: `tests/test_release_clock.py`, 33 tests, each rule's test seen failing first; 35 of 35 mutants caught.
  - 2: `test_the_requirement_is_the_schemes...` and `test_nothing_in_the_pack_reads_as_a_cyber_essentials_plus_result`.
  - 3: the verifier is byte-identical to v0.19.0's and verifies this branch's packs in `tests/test_evidence.py`.
  - 4: the T9 table above.
  - 5: local checks above. **CI on SQLite and PostgreSQL 17 has not run**: it needs the push.
  - 6: Checkpoint B record.
  - 7: `evidence-format.md`, CHANGELOG `[Unreleased]`, DECISIONS 188 to 192 done. **STATUS not updated**: it is
    written at release.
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

## Checkpoint B record (2026-12-17)

**Time.** `sandbox/perf.py --assets 1000` on `main`'s code, this session: `GET /api/evidence/pack` 16.7 s (last recorded
17.6 s). The run times the pack once, before it adds its Windows hosts, so the comparison below times
`evidence.build_pack` (no ledger entries: what the Evidence page loads) three times a round, `main`'s source against
the branch's, on the database that run left. Medians, seconds:

| Database | `main` | branch | Change |
| --- | --- | --- | --- |
| 1,000 Debian hosts, 297,000 open findings (the shape the gate measures) | 3.2 to 3.4 | 3.6 | +0.3 s, about 2% of the 16.7 s pack |
| The same plus 1,000 Windows hosts, 537,000 open findings, 240,000 with a release date | 4.5 to 4.6 | 5.6 to 5.8 | +1.0 s |

The 10% gate on the pack is met. The Evidence page's report is about a fifth slower on the Windows-heavy database:
each finding costs a little more to judge and the query reads three more columns. The first version of the lookup made
that 6.5 s; reading each distinct advisory list once (41dc9da) brought it to 5.6 s. Timing the full pack with its
ledger entries on this machine swung between 8 and 16 s for the same code, so it could not show a 10% change either
way.

**Old verifier.** `git diff v0.19.0 -- api/src/nimstead/verify_pack.py` is empty: the verifier a customer already has
is the one `tests/test_evidence.py` verifies this branch's packs with.

**Demo database** (225 machines, 44,153 findings, no Windows machine; a copy at today's schema, 90 days to now):

| | Before (`main`) | After |
| --- | --- | --- |
| UK Cyber Essentials | not_met: 9/1920 in-scope fixes within 14 days; 14770 open past 14 days | not_met: 27/2455 in-scope fixes within 14 days; 7977 open past 14 days; 0 unsupported, 0 accepted; 0 from release, 20685 from detection; 3995 with no score; 10253 with no fix known |
| PCI DSS 6.3.3 | not_met: 1955 open longer than 30 days | not_met: 1955 open past 30 days (0 from release, 1955 from detection) |
| `overdue_open`, `resolved`, `resolved_within_sla` | 199, 4533, 4525 | 199, 4533, 4525 |

## T11 record (2026-12-17)

**Review.** An independent reviewer read the branch diff against the spec. Three required findings, fixed in 267a451:

1. The sentences said "no release date held" for every finding counted from detection; two other reasons exist (it
   came back after a fix; its date is later than detection). Both sentences now give all three. Test failed first.
2. `openapi.json` lacked the new row fields and metrics (and `network_devices`, missing before this branch). Added;
   a test now holds the schema to what the pack returns. Test failed first.
3. A finding with no fix is counted from detection the day a fix appears, so it can be late at once. **Not fixed:**
   putting it right needs a stored "fix first seen" date, a schema change the spec doesn't cover. Said in the
   reference, DECISIONS 190 and the release notes; left for the owner.

Optional findings taken: an accepted end-of-support finding passed the control unsaid (now counted in
`ce_unsupported_accepted` and said; test failed first); the docs said Microsoft's date only errs early (it can be a day
late, and a restated CVE carries the later month's date); "open longer than 30 days" and "open over 14 days" read as
time open, not time since release; the lookup's cost (above). Not taken: guarding against advisory rows that are not
objects (Assure's own feeds write them); the `CE_VERSION == "v3.3"` assertion (it is there so a new revision is a
deliberate edit).

**Mutation check.** 35 single-line changes to `evidence.py`, each run against `tests/test_release_clock.py` on a copy of
the source: the 14- and 30-day boundaries, same-day and later release dates, reopened findings, each scope term, the
no-fix and unsupported counts (open and accepted), which clock each row and count names, the earliest-date rule per id
and per finding, which ecosystems' dates are read, the printed `released` field and the scheme version. First run: 26
of 32 caught. The six that survived were six missing tests (a Microsoft 365 row, Apple's stored date staying unread,
one id under two products, an accepted finding, an out-of-scope finding with no fix, a fix-now finding that is not end
of support); one was a filter that changed nothing and was removed. Final run: 35 of 35 caught.

**Test round (2026-12-17, `/test`).** The cases the review listed as untested, written first:

| Test | First run | Outcome |
| --- | --- | --- |
| A fix with a release date is never excused as "no fix known" | Failed: counted as no fix | Fixed: one term in the no-fix rule. Not reachable from today's feeds (every Microsoft row carries a fixed build), lenient if a feed ever sent one without |
| More than 500 advisory ids in one lookup | Passed | Catches a broken batch |
| An advisory row with no details; a finding with no id list | Passed | Catches two unguarded reads |
| A late fix with no fixed version recorded | Passed | Catches excusing a resolved finding |
| Once a fix is known, the finding is counted from detection | Passed | Pins the known limit in DECISIONS 190 |

Six deliberate breaks of the lookup and the no-fix rule: six caught, each by the test written for it. 38 tests in
`tests/test_release_clock.py`.

