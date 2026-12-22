# Tasks: evidence counted from the vendor's release, round 2

Spec: `tasks/spec-release-clock-2.md`. Plan: `tasks/plan-release-clock-2.md`. Each task: test first, the full API
suite before the commit, one commit, only that task's files staged, the branch checked first (shared checkout).
Commands are in V1's spec. Sizes: S one or two files, M three to five.

## Phase 0: ground truth

- [x] **T1 A proof database from real feeds** (M, no product code). A scratch database, outside the repository, with
  OSV for Ubuntu 24.04, Debian 12 and 13, AlmaLinux 9, Rocky 9 and Alpine, NVD, Microsoft's last 12 months and Apple,
  all synced today, and the recorded real inventories in `api/tests/fixtures` and `sandbox` loaded as hosts.
  - Acceptance: per platform, written under "T1 findings": open findings; in scope by CVSS; with no score (the
    corrected figure for DECISIONS 189); with a fixed version; with a vendor notice among the package's records that
    names the CVE; every distinct vendor severity word seen. For Microsoft: how many Windows and Microsoft-product
    CVEs have a first publication date different from their document's, and by how many days.
  - Acceptance: the times of a full OSV rewrite and a 12-month Microsoft re-read on this machine.
  - Verify: the script that builds it is kept in `sandbox/` and reruns from nothing.
  - Stop and ask if: a platform's notices cover under half its fixable in-scope findings.

- [x] **T2 Each date source checked against its vendor** (S, no product code). Rule 8.
  - Acceptance: for USN, DSA, DLA, ALSA, RLSA, SUSE-SU, Apple's stored date, and Microsoft's first revision date: 20
    records each, the stored date beside the date on the vendor's own page, in a table in this file. A source passes
    with no unexplained difference.
  - Acceptance: IASME's guidance on vendor severity words read, or recorded as unreadable with what was tried.
  - Verify: the table names each record, so anyone can repeat it.

#### T1 findings (2026-12-17, `sandbox/release_clock_proof.py`, feeds synced that day)
One real host per platform from the demo's real hosts (Ubuntu 24.04, Debian 13, AlmaLinux 9, Alpine 3.21), a Rocky 9
host derived from the AlmaLinux one's packages (not real), a Windows 11 24H2 PC three cumulative updates behind and a
Mac two releases behind (both built from the feed's own fixed versions). No Debian 12 or SUSE host: no real inventory
of either is kept. NVD: every year, 2002 to 2026. Open findings that are missing updates:

| Platform | Open | CVSS 7+ | No score held | In scope (V1's rule) | In scope with a fix | ...of those, a vendor date exists |
|---|---|---|---|---|---|---|
| Ubuntu 24.04 | 515 | 194 | 50 (10%) | 244 | 180 | 173 (96%), by a USN |
| Debian 13 | 341 | 122 | 37 (11%) | 159 | 84 | 66 (79%), by a DSA |
| AlmaLinux 9 | 63 | 44 | **0** | 44 | 44 | 44 by an ALSA, but its date fails T2: **0 read** |
| Rocky 9 (derived) | 73 | 48 | 0 | 48 | 48 | 48 (100%), by an RLSA |
| Alpine 3.21 | 62 | 35 | 0 | 35 | 35 | 0 (Alpine publishes none) |
| Windows 11 | 723 | 449 | 0 | 449 | 449 | 449 (100%) |
| macOS | 274 | 5 | **265 (97%)** | 270 | 270 | 270 (100%) |

- **The corrected figure for DECISIONS 189:** no AlmaLinux finding is unscored on a live install. V1's "every AlmaLinux
  finding" was the demo database's missing NVD table. The platform where nearly everything is unscored is **macOS**:
  Apple rates nothing and NVD has scored 5 of 274. Those are in scope by the scheme's third test, rightly.
- **A live install that followed the deploy guide holds NVD for 2023 to 2026 only**, so an older CVE has no score there
  and comes into scope as unscored. T19 changes the guide to every year.
- **Debian's fixes without a DSA** (18 of 84) arrive in point releases. They stay on detection (T22 would date them).
- **Vendor severity words seen.** Ubuntu priority: medium 454, low 41, high 4, negligible 4. Debian urgency: "not yet
  assigned" 287, "unimportant" 51 (so Debian in effect gives no rating). AlmaLinux and Rocky summaries: Important,
  Moderate, Critical, Low. Microsoft (12 months, product rows): Important 102,056, Critical 6,583, Moderate 971, Low 409,
  none 2,640. Apple, Alpine: none.
- **Microsoft's dates** (12 documents, January to December 2026): of 4,496 CVEs with a Windows fix, **7** were first
  published on another day than their document's (from 1 day earlier to 12 days later). Of 5,274 with a fix for an
  allowlisted Microsoft product, **4,114 (78%)** were, by up to 17 days either way. The earliest revision isn't always
  the first listed (306 records), so the minimum is taken. Only 5 CVEs appear in two documents; in none does the later
  document add a product, so "first publication" is the fix's date for every product row read.
- **Times on this machine:** OSV for the five distributions 129 s (Ubuntu 108 s, 670,446 rows), every NVD year 109 s,
  Microsoft's 12 months 42 s, Apple 35 s. A full rewrite of OSV rows is the same work as the first sync.
- Stop-and-ask check: only Alpine's notices cover under half (none exist, already deferred). AlmaLinux's cover all, but
  the date itself failed T2: reported at the end of the build, T26 proposed.

#### T2 result
In `tasks/release-clock-2-source-check.md`, with every record named. Read: USN, DSA, DLA, RLSA, SUSE-SU, Apple,
Microsoft's first revision. **Not read: ALSA** (3 of 20 the same; the feed gives Red Hat's date, not AlmaLinux's).
IASME's guidance on vendor words: not found, what was tried is recorded there.

### Checkpoint A (owner)
- [x] 2026-12-17: the owner approved the plan with the recommended answers ("make it as great as possible for everyone", build auto).
  Questions 1 and 2: as recommended. Question 3: nothing is pushed without the owner's word; asked again at the end.
  The allowlist is T2's: USN, DSA, DLA, RLSA, SUSE-SU, Apple, Microsoft. T1 and T2 are reported at the end of the build.

## Phase 1: facts on the finding

- [x] **T3 Three columns and their migration** (M). `finding.released`, `fix_seen`, `vendor_severity`, nullable.
  - Acceptance: migration up and down on SQLite and PostgreSQL 17; resolved findings get `released` from stored
    advisories (V1's lookup, moved here); OSV rows' `modified` blanked so the next sync rewrites them.
  - Acceptance: the backfill timed on a 537,000-finding database and the time written here.
  - Verify: `uv run pytest -q tests/test_migrations.py` (or the file the existing migration tests live in).
  - Files: `api/src/nimstead/db.py`, `api/migrations/versions/<new>.py`, its test.

- [x] **T4 The re-match writes `released`; the pack reads it** (M). Microsoft's stored date only, as V1.
  - Acceptance: a test that fails first: after a re-match a Windows finding's row holds the date, and the pack prints
    it without reading the advisory table.
  - Acceptance: every V1 test passes unchanged; `release_dates` and the query's `CASE` are deleted.
  - Acceptance: `released` on an open finding never moves later on a re-match.
  - Verify: `tests/test_release_clock.py`; report time at 2,000 Windows hosts within 5% of `main` before V1.
  - Files: `scan.py`, `evidence.py`, `tests/test_release_clock.py`, `tests/test_scan.py`.

- [x] **T5 A fix that arrives starts the clock** (S). `fix_seen`, and rule 10.
  - Acceptance: tests failing first: an open finding with no fix gains one, with a release date after detection: it is
    counted from release. The same with no date: from the day the fix was seen, `ce_clock` `fix_seen`. A release date
    after detection on a finding that always had a fix: from detection, as V1.
  - Acceptance: V1's test pinning the known limit is replaced by these; DECISIONS 190's limit is struck with a note.
  - Files: `scan.py`, `evidence.py`, tests.

### Checkpoint B
- [x] Full API suite, lint; the demo database's pack byte-identical to V1's except the fields this phase adds.
  Done on the real-feed proof database (2,052 findings, 723 dated): V1's code and this code give the same rows and
  counts, after a re-match and after the one-off fill; only the two new counts and two sentences differ.

## Phase 2: Microsoft exact

- [x] **T6 The CVE's own first publication date** (M).
  - Acceptance: tests failing first, on a fixture cut from a real document: a CVE first published ten days after its
    document is dated by its own date; one with no revision history by the document's; a re-read never stores a later
    date than the row holds.
  - Acceptance: stored months are read once more after the upgrade and not again (the state marker).
  - Verify: `tests/test_feeds.py`, `tests/test_release_clock.py`; `sync_msrc` against the live API once, by hand.
  - Files: `feeds.py`, `tests/fixtures/msrc/`, tests.

- [x] **T7 Microsoft's severity word stored** (S). Per product, from the document's threats.
  - Acceptance: the advisory row carries the word; the re-match writes it to `finding.vendor_severity`; a product with
    no word leaves it empty.
  - Files: `feeds.py`, `scan.py`, tests.

## Phase 3: scope by the vendor's rating

- [x] **T8 Linux ratings read** (S). Ubuntu's priority (already in `severity`), Debian's urgency (in `affected`), the
  word that starts an AlmaLinux, Rocky or Red Hat summary.
  - Acceptance: one test per vendor from a real record; a word not on T1's list is "no rating read".
  - Files: `scan.py` or `match.py`, tests.

- [x] **T9 The control's scope follows the scheme's three tests** (M). Rule 11.
  - Acceptance: tests failing first: Important with CVSS 6.5 is in; Moderate with no CVSS is out; Moderate with CVSS
    7.5 is in; no rating and no score is in and counted in `ce_unscored`; `ce_vendor_rated` counts the first test.
  - Acceptance: the sentence and "How this is judged" drop "not vendors' severity ratings" and say which vendors'
    ratings are read.
  - Acceptance: the Evidence page shows the same words (web unit test).
  - Files: `evidence.py`, `web/src/evidence.tsx`, `web/src/ux.test.tsx`, `tests/test_release_clock.py`.

### Checkpoint C (first release point)
- [x] Full suites, e2e, docs checks, the mutation check on the new scope and clock rules, T1's database rerun.
  2026-12-17: API 3,060 passed, web 154 passed, docs checks in the API suite. T1's database rerun is under Checkpoint D.
  The mutation check and e2e are run once more over everything in T20 and reported there.
- [ ] Owner: release 0.20.0 here, or carry on to Phase 5 first.

## Phase 4: Linux and Apple dates

- [x] **T10 OSV keeps `published` and `related`** (S). Done first, so the proof database holds both.
  - Acceptance: a synced record holds both; a second sync of unchanged data writes nothing.
  - Files: `feeds.py`, `tests/test_feeds.py`.

- [x] **T11 A vendor notice dates the fixes it names** (M). Rule 9, for the sources T2 passed.
  - Acceptance: tests failing first, from real records: a USN naming three CVEs dates all three findings, not only the
    lowest; a `UBUNTU-CVE` record's own `published` is never used; two notices for one CVE give the earlier; a notice
    for another release of the distribution gives nothing.
  - Acceptance: Debian (DSA, DLA), AlmaLinux and Rocky each have one test from a real record.
  - Files: `match.py`, `scan.py`, `evidence.py` (the platform list goes), tests.

- [x] **T12 Apple's release date** (S). Only if T2 passed it.
  - Acceptance: a Mac finding is counted from the release that first carried the fix; a fix that came as a Background
    Security Improvement uses that item's date; V1's "Apple's date stays unread" test is replaced.
  - Files: `scan.py`, tests.

- [x] **T13 Counts per platform** (S). `ce_by_platform`: in scope, from release, from the fix being seen, from
  detection, for each platform present.
  - Acceptance: the numbers sum to the control's totals (a test); documented in `evidence-format.md` and
    `openapi.json`.
  - Files: `evidence.py`, `scripts/export_api_docs.py`, docs, tests.

### Checkpoint D
- [x] Success criterion 2 measured on T1's database and written here, per platform, with what is left on detection.

  Measured 2026-12-17 on the proof database (real feeds of that day, one recorded machine per platform), after the
  upgrade's one-off re-read of Microsoft's twelve months (128,422 rows in 41 s; a second pass reads nothing):

  | Platform | Open | In scope | by vendor rating / CVSS / unrated | In scope with a fix | of those, dated |
  |---|---|---|---|---|---|
  | Windows 11 | 723 | 723 | 723 / 0 / 0 | 723 | 723 (100%) |
  | macOS | 274 | 270 | 0 / 5 / 265 | 270 | 270 (100%) |
  | Ubuntu 24.04 | 515 | 201 | 4 / 191 / 6 | 164 | 158 (96%) |
  | Debian 13 | 341 | 152 | 0 / 122 / 30 | 84 | 63 (75%) |
  | Rocky Linux 9 | 73 | 50 | 37 / 13 / 0 | 50 | 50 (100%) |
  | AlmaLinux 9 | 63 | 46 | 28 / 18 / 0 | 46 | 0 (ALSA's date failed its check) |
  | Alpine 3.21 | 62 | 35 | 0 / 35 / 0 | 35 | 0 (Alpine publishes no notices) |

  What moved against V1's rule on the same machines: Windows in scope 449 to 723, because Microsoft rates the other
  274 Important with a CVSS under 7. Ubuntu in scope 244 to 201: Ubuntu rates 44 of V1's "no score" findings medium or
  low, so they are no longer "no severity given". Debian 159 to 152 for the same reason (urgency "unimportant").
  Debian's 75% is under T1's 79%: three findings are named only by a notice whose fix the machine already has.
  Left on detection: AlmaLinux and Alpine wholly; Debian fixes that came in a point release with no DSA; Ubuntu fixes
  with no USN.
- [x] Performance: report at 1,000 hosts within 5% of `main` before V1; the hourly re-match no slower than 5%.

  Measured 2026-12-17 on the 2,000-host, 537,000-finding database (240,000 Windows findings with a release date: the
  heavier of V1's two shapes), `main`'s source against the branch's, interleaved. The machine was busy, so CPU seconds
  are given; wall-clock swung by a second or more either way for the same code.
  - Report (`build_pack`, no ledger entries), 16 builds each: `main` 4.65 s, branch 4.68 s (+0.6%). It was 6.1 s
    before the loop read each row once (commit 79d1f21); reading a dozen fields by name from 537,000 rows cost the rest.
  - Hourly re-match of all 2,000 assets, three pairs: `main` 76.6, 68.3, 51.3; branch 73.2, 57.6, 49.8. Not slower in
    any pair.
  - The one-off fill: 240,000 findings dated in 7.0 s. Microsoft's twelve months re-read: 128,422 rows in 41 s.
  - Not measured: PostgreSQL (CI runs the suite there; no timing), and a fleet with real Linux notices at this size
    (the 7-host real-feed database re-matches in 0.8 s; notices are read once per package per pass).

## Phase 5: decisions and surfaces

- [x] **T14 Accepted unsupported software** (S). As open question 1 was answered.
  - Acceptance: a test failing first for the answer chosen; the sentence gives the scheme's one allowance.
  - Files: `evidence.py`, tests, `web/src/evidence.tsx` if the words change.

- [x] **T15 Automatic updates turned off, named** (S). Windows policy only (`windows-update-off`).
  - Acceptance: `ce_auto_update_off` counts machines; the sentence names them; the status doesn't change.
  - Files: `evidence.py`, tests.

- [x] **T16 The date on each finding** (M). The findings API, the drawer and the CSV.
  - Acceptance: a finding shows "Released by the vendor on" and "Cyber Essentials' 14 days end on", or says no date
    is held; out-of-scope findings show the date and no deadline.
  - Acceptance: the CSV has both columns, formula-safe as its other fields; the API reference is regenerated.
  - Verify: web unit tests, e2e with axe.
  - Files: `app.py`, `web/src/findings.tsx` (or the drawer's file), tests, `docs/reference/`.

- [x] **T17 Filter: past Cyber Essentials' 14 days** (M). Rule 13.
  - Acceptance: a comparison test over generated findings: the filter's set equals the pack's late findings.
  - Acceptance: within the findings page's budget at 537,000 findings (measured, an index only if needed).
  - Stop and ask if: "came back" can't be exact in SQL with the three columns.
  - Measured 2026-12-17 on the 537,000-finding database (2,000 hosts, 240,000 findings past the 14 days), medians of
    three: the page's list 0.42 s unfiltered and 0.54 s with the filter; the count 0.16 s and 0.35 s; groups with the
    filter 0.93 s. The filter's total, 240,000, is the pack's `ce_in_scope_overdue`. No index was needed. "Came back"
    is exact: the ledger's `finding_reopened` record, through `ix_ledger_org_kind_subject`. For scale, the existing
    Overdue count on the same database takes 9 s, because it works each deadline out in Python.
  - Files: `app.py`, `evidence.py`, `web/src/findings.tsx`, tests.

- [x] **T18 The Evidence page shows where the fallback applies** (S). A small table from `ce_by_platform`.
  - Acceptance: same numbers as the pack; passes axe; follows DESIGN.md.
  - Files: `web/src/evidence.tsx`, tests.

## Phase 6: proof and release

- [x] **T19 Docs** (M). `evidence-format.md`, the explanation page, DECISIONS 193 onward (189 to 191 corrected with a
  dated note each), CHANGELOG with Highlights and upgrade notes (each way a number can move; the one-off rewrite and
  its time), `pages.json` in the docs site if a page is added.
- [x] **T20 Review and proof** (M). An independent review; the mutation check on every rule; performance; the old
  verifier on a new pack; T1's database rerun; one real Windows host and one real Linux host through an upgrade.
  Done 2026-12-17, except the two real hosts and PostgreSQL (below).
  - Independent review (a reviewer given the diff and the spec, not our conclusions): no disagreement found between
    the filter and the pack, nothing for PostgreSQL, tenant isolation, the CSV or the migration by reading. Six
    faults in how a date or rating is stored, all fixed with a test that failed first (DECISIONS 200): the fill read
    other packages' rows under a shared id; a Microsoft date written between the upgrade and the re-read stuck; a
    vendor date later than the day a fix was seen restarted the count; `fix_seen` moved when a fix left a feed and
    returned; a finding kept the date of a fix its host had since installed; Windows rows from months now read for
    apps only were never read again. Four smaller points are left with their reasons in DECISIONS 200.
  - Suites on the fixed code: API 3,090 passed, 96 skipped (964 s); web unit 157 passed; `tsc` clean; ruff clean; the
    API reference check clean. One older test pinned the CSV's last column and was updated: `runtime` keeps its place
    and the two new columns follow it.
  - Browser tests (Playwright with axe): 24 passed, with new steps for the Evidence page's table and the filter.
  - Mutation check (`sandbox/release_clock_mutants.py`, now 46 changes over scope, clocks, the SQL filter, notices,
    the re-match, the fill, Microsoft's and Apple's dates, the deadline, unsupported software, automatic updates and
    platforms): every one caught. One change first written could not alter any result (the own-package rule is held
    by the query and the lookup together) and was replaced.
  - The fill on a copy of T1's real-feed database: 1,816 of 2,052 findings filled before and after the fix, peak
    memory 43 MB before and 22 MB after. On the 537,000-finding database: 240,000 filled in 10.7 s with other runs
    competing (7.0 s on a quiet machine before the fix); a second run writes nothing.
  - The old verifier on a new pack: `verify_pack.py` is byte for byte 0.19.0's, and the suite runs it on packs built
    by this code.
  - Not done: a real Windows host and a real Linux host through an upgrade (none is at hand in this session), and
    PostgreSQL 17, which only CI runs. Both wait for the push.
  - Pre-ship review, 2026-12-17 (three reviewers in parallel: code, security, tests; DECISIONS 201). No critical
    finding. Fixed, test first: a Microsoft re-read cut short was never finished once Office had synced; a fix leaving
    a feed excused, then restarted, a finding first seen with it; a Windows build change re-read a restated date; the
    fill missed findings rated but undated in the upgrade window; a row two old months carry kept the older build; a
    revision date before the CVE existed was used; a malformed record could stop a package's re-match; the drawer's
    test passed only in a British locale. Tests added for rules that had none (notices that can't date a fix, the
    fill's gate for every feed, the migration on a database that holds findings, came-back on the finding's own page
    and the CSV). The mutation list is now 66 changes.
  - Round 3, 2026-12-21 (DECISIONS 202), after the owner asked what still held it back. Done, test first: the day
    this server first held each fix, used where no vendor date is read; the week-ahead filter and its Evidence link;
    `ce_late` on each row; the fill's guarded write; Office CVE rows keeping their earlier date and old months read
    once more. Checked and rejected: AlmaLinux's own errata feed (T26) and winget's `ReleaseDate` (T24). An independent
    review of the new rule found one real fault (an early start kept after the fix changed) and three smaller ones,
    all fixed; Debian and Ubuntu are left out of the rule. The mutation list is now 97 changes, all caught. Full API
    suite: 3,128 passed on SQLite, 3,126 passed on PostgreSQL 17.12 (`sandbox/pg.py`); web 157; e2e 24.
- [ ] **T21 Release** — only on the owner's word. The routine in memory (`windows-round-2-resume`).

## Phase 7: more date sources (each only on the owner's word, after T1)

- [ ] **T22 The archive's publish date** for a Debian or Ubuntu fix no notice covers (snapshot.debian.org,
  Launchpad). Lazy: only for fixed versions in-scope findings name; cached for good; capped per run.
- [ ] **T23 Registries** for application libraries (deps.dev's version publish date).
- [x] **T24 winget's `ReleaseDate`** for the curated Windows apps: checked 2026-12-21 and rejected. Later than the
  vendor's day by more than a day in 31 of 639 versions, present for 42 of 132 fixed versions NVD names, no bulk index.
  What would pass instead, each for a few apps: Mozilla's product-details files, Chrome's version history API, 7-Zip's
  history file, Go's release page. Owner's call.
- [ ] **T25 Red Hat's own advisory dates** (its CSAF `initial_release_date`), replacing OSV's wrong one.
- [x] **T26 AlmaLinux's own release dates** (`errata.almalinux.org/<major>/errata.full.json`): checked 2026-12-21 and
  rejected. `issued_date` is Red Hat's day (20 of 20); `updated_date` moves on re-publication (6 of 20). AlmaLinux is
  counted from the day this server first held the fix, or from detection (DECISIONS 202).
