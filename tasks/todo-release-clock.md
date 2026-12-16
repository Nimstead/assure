# Todo: evidence counted from the vendor's release (spec-release-clock.md, plan-release-clock.md)

Every product change starts with a test that fails first. Check the branch (`release-clock`) before each commit.
Commands run from `api/` unless they say otherwise.

## Phase 1: the clock

- [ ] **T1 Read and measure** — answer the plan's five "Check while building" items. No product code.
  - Acceptance: each of the five has a written answer in this file under "T1 findings", with the file and line or the
    command that showed it. The demo database numbers are recorded: open findings by ecosystem with no CVSS, with no
    fixed version, and Windows findings with a release date. A same-session baseline of the 1,000-host evidence pack
    on `main` is recorded.
  - Stop and ask if: more than 20% of open advisory findings are unscored; `released` can move later on re-sync; or
    "ended" can't be read the same way for `scan.py`'s and the engine's end-of-support findings.
  - Verify: `uv run python ../sandbox/perf.py --assets 1000` (baseline); the queries used are pasted beside each number.
  - Files: `tasks/todo-release-clock.md` only. Depends on: none. Size: S.

- [ ] **T2 Release date on each finding's row** — `build_pack` gives each row `released`.
  - Acceptance: a Windows finding fixed by a Microsoft update carries its MSRC date; a finding with two advisory
    records carries the earliest; a Linux finding, and one whose record has a malformed or missing date, carries null.
    No metric or control changes yet.
  - Verify: `uv run pytest -q tests/test_evidence.py`.
  - Files: `api/src/nimstead/evidence.py`, `api/tests/test_evidence.py`. Depends on: T1. Size: S.

- [ ] **T3 Cyber Essentials counts from release** — the clock, the two "which clock" counts, `ce_clock` on rows.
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

- [ ] **T4 Unscored findings are in scope** — and counted in `ce_unscored`.
  - Acceptance: an advisory finding with no score is in scope and in the count; a setting, an exposure and an
    end-of-support finding with no score are not; known-exploited findings stay in scope.
  - Verify: `uv run pytest -q tests/test_evidence.py`.
  - Files: `api/src/nimstead/evidence.py`, `api/tests/test_evidence.py`. Depends on: T3. Size: S.

- [ ] **T5 Open findings with no fix known** — left out of "past 14 days", counted in `ce_open_no_fix`.
  - Acceptance: an open in-scope finding with no fixed version older than 14 days doesn't fail the control and is in
    the count; the same finding with a fixed version does fail it; a setting finding is unaffected.
  - Verify: `uv run pytest -q tests/test_evidence.py`.
  - Files: `api/src/nimstead/evidence.py`, `api/tests/test_evidence.py`. Depends on: T4. Size: S.

- [ ] **T6 Unsupported software fails the control** — `ce_unsupported_open`.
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

## T1 findings
(to be filled in by T1)
