# Implementation plan: evidence counted from the vendor's release

Spec: `tasks/spec-release-clock.md` (approved 2026-12-16). Tasks: `tasks/todo-release-clock.md`. Branch: `release-clock`,
cut from `origin/main` (966f221, 0.19.0). Release: 0.20.0 (preview). No agent change (agent stays 0.15.0), no migration,
no new feed, no new dependency. DECISIONS from 188.

## Overview
One control in one function. `evidence.build_pack` already walks every finding once to fill the metrics the controls
read; this plan changes what that walk counts for UK Cyber Essentials (and the clock for PCI DSS 6.3.3), and the words
around the numbers. The Evidence page renders the pack's own controls, so the page follows the pack. Everything that
reads detection-based deadlines (Findings' due dates, Overdue, Progress, tickets, the other seven controls) is untouched,
and a test holds that.

## Architecture decisions
- **Where the release date comes from.** The advisory rows MSRC sync already writes carry
  `record.database_specific.released` (`feeds.py`, Windows and Microsoft products; `office.py`, Microsoft 365 Apps).
  `build_pack` reads `id, advisory_ids` for the org's findings in the `Windows` and `Microsoft` ecosystems only (so the
  JSON list isn't decoded for every Linux finding), then the `released` of those advisory ids in batches of 500, the
  way `remediate.py` already batches advisory reads. A finding with several advisory records (cumulative and hotpatch
  tracks) takes the earliest date: the strictest. Anything that isn't a valid ISO date is no date.
- **No schema, no ledger change** (answered question 2). The date is printed on each finding's row in the signed pack.
- **Day counting** (answered question 3). From a release date, by UTC calendar date: within when the resolution date is
  on or before release + 14 days; past 14 days when the period's end date is after it. From detection, today's
  arithmetic stays exactly as it is.
- **Which clock.** `release` when a date is held and the finding was never reopened; otherwise `detection`. A reopened
  finding keeps DECISIONS 137 (timed from its return). Each in-scope row says which, and two metrics count them.
- **Scope** (answered question 5). In scope: known exploited (Assure's addition, said), CVSS 7 or more, or no score at
  all. "No score" applies to advisory findings only. Findings that aren't a missing update are never swept in by having
  no score: end of support (`Lifecycle`, handled on its own), settings (`WinConfig`, `LinuxConfig`), and exposures
  (`External`, `Network`). T1 confirms that list against the ecosystems actually present.
- **No fix known** (answered question 4). An open in-scope finding with `fixed_version` empty, outside the settings
  ecosystems, is left out of "past 14 days" and counted beside it.
- **Unsupported software** (answered question 6). An open end-of-support finding whose support has ended makes the
  control not met, whatever the dates. T1 settles how "ended" is read from a stored finding (see Check while building).
- **Metric names.** `ce_in_scope_resolved`, `ce_in_scope_resolved_in_14d` and `ce_in_scope_overdue` keep their names
  with the corrected meaning, documented in `evidence-format.md` and the upgrade notes. New: `ce_from_release`,
  `ce_from_detection`, `ce_unscored`, `ce_open_no_fix`, `ce_unsupported_open`, `critical_from_release`. New row fields:
  `released` (date or null) and `ce_clock` (`release`, `detection`, or null when out of scope). The format name stays
  `nimstead-evidence/1` (or the composite name); `verify_pack.py` is not touched.
- **Words.** The control's `requirement` is the scheme's three tests and its unsupported-software rule, with
  "Requirements for IT Infrastructure v3.3" named. Its `evidence` sentence gives every count that can move a reader's
  judgement: fixes within 14 days, how many counted from release and from detection, open past 14 days, how many of the
  in-scope findings are unscored, how many open ones have no fix, how many machines run unsupported software.
- **Scheme version as a constant.** One `CE_VERSION = "v3.3"` beside `SLA_DAYS`, so next April's revision is one line
  and a visible diff.

## Check while building (T1 answers these before any product code)
1. **What `Finding.advisory_ids` holds** for Windows, Microsoft-product and Microsoft 365 Apps findings. I read where
   the advisory rows are written, not where the finding's list is filled. If it doesn't hold the `MSRC-…` / `M365-…`
   ids, look the record up by (ecosystem, package, CVE alias) instead, and re-check the cost.
2. **Can a later MSRC document move `released` later** for the same advisory id (a CVE re-released in a later month)?
   Rows are upserted by `modified`. Check on the real fixtures (`api/tests/fixtures/msrc/`). If it can, that is lenient
   and needs the first date kept: a stored value, so **ask first**.
3. **Out-of-band updates:** is `InitialReleaseDate` the month's Patch Tuesday for a fix that shipped later in the month?
   That errs strict by days. Record what the fixtures show; say it in "How this is judged" if so.
4. **"Ended" on a stored finding.** `scan.host_checks` gives an ended product priority `fix-now` and score 90, an
   approaching one `planned`. The engine judges Linux releases and macOS majors (`engine/evaluate.py::_end_of_life`);
   confirm what priority its verdict becomes. Use the one reading that holds for both; if none does, ask.
5. **How many findings are unscored.** On the 206-machine demo database: open findings by ecosystem with no CVSS, with
   no fixed version, and Windows findings with a release date. **If more than 20% of open advisory findings are
   unscored, stop and ask** (the spec's fallback: name them without failing on them).

## Dependency graph
```
T1 read and measure ──► T2 release date on rows ──► T3 the Cyber Essentials clock ──► T7 control text + PCI ──► T8 web
                                                          │                                   ▲
                                                          ├──► T4 unscored ──► T5 no fix ──► T6 unsupported
                                                          └──► T9 Fettle corpus (tests only)
T7, T8, T9 ──► T10 docs ──► T11 review and mutation check ──► T12 release (owner's word)
```
T4, T5 and T6 all edit the same loop in `build_pack`, so they run in that order, not in parallel. T9 can run beside T4
to T8 (tests only, its own file). T8 can start once T7 fixes the metric names.

## Task list
The tasks, acceptance and verification are in `tasks/todo-release-clock.md`. In order:

**Phase 1, the clock:** T1 read and measure · T2 release date on each row · T3 Cyber Essentials counts from release ·
Checkpoint A (the numbers from T1 go to the owner if the 20% line is crossed or a check above needs "ask first").

**Phase 2, the scope:** T4 unscored findings · T5 open findings with no fix · T6 unsupported software · T7 the control's
text and PCI 6.3.3 · Checkpoint B (full API suite, lint, the 1,000-host pack time).

**Phase 3, surfaces and release:** T8 Evidence page and Settings · T9 Fettle's 15 cases · T10 docs · T11 review and
mutation check · Checkpoint C · T12 release (needs the owner's word).

## Risks and mitigations
| Risk | Impact | Mitigation |
|---|---|---|
| A control that reads "met" today reads "not met" after the upgrade (release clock, unscored findings, unsupported software) | High for the reader, intended | Upgrade notes lead with it; the sentence names each count; T10 writes the "why did my number move" paragraph |
| The no-fix rule turns "not met" into "met" where Assure simply doesn't know the fix | Medium | Counted and named beside the number, never dropped; "no fix known to Assure" is the wording, not "no fix exists" |
| `released` can move later on a feed re-sync (check 2) | Medium: lenient | T1 checks real fixtures first; a stored first date is an ask-first change |
| `advisory_ids` doesn't lead to the MSRC record (check 1) | Medium: more work in T2 | Fallback lookup named above; T2's size is re-judged after T1 |
| Unscored findings are a large share (check 5) | Medium: a noisy fail | The 20% stop line; fallback already agreed in the spec |
| The pack gets slower at 1,000 hosts | Low | One extra narrow query and batched advisory reads; Checkpoint B measures against a same-session baseline on `main`; gate 10% |
| "Ended" can't be read reliably from a stored finding (check 4) | Medium | T1 settles it before T6; T6 is cuttable (answered question 6) |
| This checkout is shared and sits on `audit-round`, far behind `main` | Medium: commits on the wrong branch | Cut `release-clock` from `origin/main`; check the branch before every commit and push |
| NCSC revises the scheme in April 2027 | Low | `CE_VERSION` constant; the pack names the version it was written against |
| Wording that reads as a Cyber Essentials Plus result | High if it happens | A test on the pack and page text (success criterion 2); "not the assessor's scan" in "How this is judged" |

## Not in this plan
Everything under the spec's "Out of scope (deferred)": Linux release dates, curated apps' dates, vendor severity
words, setting findings as fixes, the release date on the finding drawer and CSV, the MSP model, inventory import,
organisation export and deletion, trimming STATUS.md.

## Open questions
None blocking. Two may come back from T1 as "ask first": a stored first release date (check 2) and the 20% line (check 5).
