# Tasks: evidence counted from the vendor's release, round 2

Spec: `tasks/spec-release-clock-2.md`. Plan: `tasks/plan-release-clock-2.md`. Each task: test first, the full API
suite before the commit, one commit, only that task's files staged, the branch checked first (shared checkout).
Commands are in V1's spec. Sizes: S one or two files, M three to five.

## Phase 0: ground truth

- [ ] **T1 A proof database from real feeds** (M, no product code). A scratch database, outside the repository, with
  OSV for Ubuntu 24.04, Debian 12 and 13, AlmaLinux 9, Rocky 9 and Alpine, NVD, Microsoft's last 12 months and Apple,
  all synced today, and the recorded real inventories in `api/tests/fixtures` and `sandbox` loaded as hosts.
  - Acceptance: per platform, written under "T1 findings": open findings; in scope by CVSS; with no score (the
    corrected figure for DECISIONS 189); with a fixed version; with a vendor notice among the package's records that
    names the CVE; every distinct vendor severity word seen. For Microsoft: how many Windows and Microsoft-product
    CVEs have a first publication date different from their document's, and by how many days.
  - Acceptance: the times of a full OSV rewrite and a 12-month Microsoft re-read on this machine.
  - Verify: the script that builds it is kept in `sandbox/` and reruns from nothing.
  - Stop and ask if: a platform's notices cover under half its fixable in-scope findings.

- [ ] **T2 Each date source checked against its vendor** (S, no product code). Rule 8.
  - Acceptance: for USN, DSA, DLA, ALSA, RLSA, SUSE-SU, Apple's stored date, and Microsoft's first revision date: 20
    records each, the stored date beside the date on the vendor's own page, in a table in this file. A source passes
    with no unexplained difference.
  - Acceptance: IASME's guidance on vendor severity words read, or recorded as unreadable with what was tried.
  - Verify: the table names each record, so anyone can repeat it.

### Checkpoint A (owner)
- [ ] T1's numbers and T2's table shown; the allowlist of sources agreed; open questions 1 to 3 answered.

## Phase 1: facts on the finding

- [ ] **T3 Three columns and their migration** (M). `finding.released`, `fix_seen`, `vendor_severity`, nullable.
  - Acceptance: migration up and down on SQLite and PostgreSQL 17; resolved findings get `released` from stored
    advisories (V1's lookup, moved here); OSV rows' `modified` blanked so the next sync rewrites them.
  - Acceptance: the backfill timed on a 537,000-finding database and the time written here.
  - Verify: `uv run pytest -q tests/test_migrations.py` (or the file the existing migration tests live in).
  - Files: `api/src/nimstead/db.py`, `api/migrations/versions/<new>.py`, its test.

- [ ] **T4 The re-match writes `released`; the pack reads it** (M). Microsoft's stored date only, as V1.
  - Acceptance: a test that fails first: after a re-match a Windows finding's row holds the date, and the pack prints
    it without reading the advisory table.
  - Acceptance: every V1 test passes unchanged; `release_dates` and the query's `CASE` are deleted.
  - Acceptance: `released` on an open finding never moves later on a re-match.
  - Verify: `tests/test_release_clock.py`; report time at 2,000 Windows hosts within 5% of `main` before V1.
  - Files: `scan.py`, `evidence.py`, `tests/test_release_clock.py`, `tests/test_scan.py`.

- [ ] **T5 A fix that arrives starts the clock** (S). `fix_seen`, and rule 10.
  - Acceptance: tests failing first: an open finding with no fix gains one, with a release date after detection: it is
    counted from release. The same with no date: from the day the fix was seen, `ce_clock` `fix_seen`. A release date
    after detection on a finding that always had a fix: from detection, as V1.
  - Acceptance: V1's test pinning the known limit is replaced by these; DECISIONS 190's limit is struck with a note.
  - Files: `scan.py`, `evidence.py`, tests.

### Checkpoint B
- [ ] Full API suite, lint; the demo database's pack byte-identical to V1's except the fields this phase adds.

## Phase 2: Microsoft exact

- [ ] **T6 The CVE's own first publication date** (M).
  - Acceptance: tests failing first, on a fixture cut from a real document: a CVE first published ten days after its
    document is dated by its own date; one with no revision history by the document's; a re-read never stores a later
    date than the row holds.
  - Acceptance: stored months are read once more after the upgrade and not again (the state marker).
  - Verify: `tests/test_feeds.py`, `tests/test_release_clock.py`; `sync_msrc` against the live API once, by hand.
  - Files: `feeds.py`, `tests/fixtures/msrc/`, tests.

- [ ] **T7 Microsoft's severity word stored** (S). Per product, from the document's threats.
  - Acceptance: the advisory row carries the word; the re-match writes it to `finding.vendor_severity`; a product with
    no word leaves it empty.
  - Files: `feeds.py`, `scan.py`, tests.

## Phase 3: scope by the vendor's rating

- [ ] **T8 Linux ratings read** (S). Ubuntu's priority (already in `severity`), Debian's urgency (in `affected`), the
  word that starts an AlmaLinux, Rocky or Red Hat summary.
  - Acceptance: one test per vendor from a real record; a word not on T1's list is "no rating read".
  - Files: `scan.py` or `match.py`, tests.

- [ ] **T9 The control's scope follows the scheme's three tests** (M). Rule 11.
  - Acceptance: tests failing first: Important with CVSS 6.5 is in; Moderate with no CVSS is out; Moderate with CVSS
    7.5 is in; no rating and no score is in and counted in `ce_unscored`; `ce_vendor_rated` counts the first test.
  - Acceptance: the sentence and "How this is judged" drop "not vendors' severity ratings" and say which vendors'
    ratings are read.
  - Acceptance: the Evidence page shows the same words (web unit test).
  - Files: `evidence.py`, `web/src/evidence.tsx`, `web/src/ux.test.tsx`, `tests/test_release_clock.py`.

### Checkpoint C (first release point)
- [ ] Full suites, e2e, docs checks, the mutation check on the new scope and clock rules, T1's database rerun.
- [ ] Owner: release 0.20.0 here, or carry on to Phase 5 first.

## Phase 4: Linux and Apple dates

- [ ] **T10 OSV keeps `published` and `related`** (S).
  - Acceptance: a synced record holds both; a second sync of unchanged data writes nothing.
  - Files: `feeds.py`, `tests/test_feeds.py`.

- [ ] **T11 A vendor notice dates the fixes it names** (M). Rule 9, for the sources T2 passed.
  - Acceptance: tests failing first, from real records: a USN naming three CVEs dates all three findings, not only the
    lowest; a `UBUNTU-CVE` record's own `published` is never used; two notices for one CVE give the earlier; a notice
    for another release of the distribution gives nothing.
  - Acceptance: Debian (DSA, DLA), AlmaLinux and Rocky each have one test from a real record.
  - Files: `match.py`, `scan.py`, `evidence.py` (the platform list goes), tests.

- [ ] **T12 Apple's release date** (S). Only if T2 passed it.
  - Acceptance: a Mac finding is counted from the release that first carried the fix; a fix that came as a Background
    Security Improvement uses that item's date; V1's "Apple's date stays unread" test is replaced.
  - Files: `scan.py`, tests.

- [ ] **T13 Counts per platform** (S). `ce_by_platform`: in scope, from release, from the fix being seen, from
  detection, for each platform present.
  - Acceptance: the numbers sum to the control's totals (a test); documented in `evidence-format.md` and
    `openapi.json`.
  - Files: `evidence.py`, `scripts/export_api_docs.py`, docs, tests.

### Checkpoint D
- [ ] Success criterion 2 measured on T1's database and written here, per platform, with what is left on detection.
- [ ] Performance: report at 1,000 hosts within 5% of `main` before V1; the hourly re-match no slower than 5%.

## Phase 5: decisions and surfaces

- [ ] **T14 Accepted unsupported software** (S). As open question 1 was answered.
  - Acceptance: a test failing first for the answer chosen; the sentence gives the scheme's one allowance.
  - Files: `evidence.py`, tests, `web/src/evidence.tsx` if the words change.

- [ ] **T15 Automatic updates turned off, named** (S). Windows policy only (`windows-update-off`).
  - Acceptance: `ce_auto_update_off` counts machines; the sentence names them; the status doesn't change.
  - Files: `evidence.py`, tests.

- [ ] **T16 The date on each finding** (M). The findings API, the drawer and the CSV.
  - Acceptance: a finding shows "Released by the vendor on" and "Cyber Essentials' 14 days end on", or says no date
    is held; out-of-scope findings show the date and no deadline.
  - Acceptance: the CSV has both columns, formula-safe as its other fields; the API reference is regenerated.
  - Verify: web unit tests, e2e with axe.
  - Files: `app.py`, `web/src/findings.tsx` (or the drawer's file), tests, `docs/reference/`.

- [ ] **T17 Filter: past Cyber Essentials' 14 days** (M). Rule 13.
  - Acceptance: a comparison test over generated findings: the filter's set equals the pack's late findings.
  - Acceptance: within the findings page's budget at 537,000 findings (measured, an index only if needed).
  - Stop and ask if: "came back" can't be exact in SQL with the three columns.
  - Files: `app.py`, `evidence.py`, `web/src/findings.tsx`, tests.

- [ ] **T18 The Evidence page shows where the fallback applies** (S). A small table from `ce_by_platform`.
  - Acceptance: same numbers as the pack; passes axe; follows DESIGN.md.
  - Files: `web/src/evidence.tsx`, tests.

## Phase 6: proof and release

- [ ] **T19 Docs** (M). `evidence-format.md`, the explanation page, DECISIONS 193 onward (189 to 191 corrected with a
  dated note each), CHANGELOG with Highlights and upgrade notes (each way a number can move; the one-off rewrite and
  its time), `pages.json` in the docs site if a page is added.
- [ ] **T20 Review and proof** (M). An independent review; the mutation check on every rule; performance; the old
  verifier on a new pack; T1's database rerun; one real Windows host and one real Linux host through an upgrade.
- [ ] **T21 Release** — only on the owner's word. The routine in memory (`windows-round-2-resume`).

## Phase 7: more date sources (each only on the owner's word, after T1)

- [ ] **T22 The archive's publish date** for a Debian or Ubuntu fix no notice covers (snapshot.debian.org,
  Launchpad). Lazy: only for fixed versions in-scope findings name; cached for good; capped per run.
- [ ] **T23 Registries** for application libraries (deps.dev's version publish date).
- [ ] **T24 winget's `ReleaseDate`** for the curated Windows apps. First: how many of the 104 carry one.
- [ ] **T25 Red Hat's own advisory dates** (its CSAF `initial_release_date`), replacing OSV's wrong one.
