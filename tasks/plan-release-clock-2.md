# Implementation plan: evidence counted from the vendor's release, round 2

Source spec: tasks/spec-release-clock-2.md

Tasks: `tasks/todo-release-clock-2.md`. Branch: `release-clock` (V1 is its first 15 commits; round 2 continues on it
unless the owner merges V1 first, then a new branch from `main`). DECISIONS from 193. One migration. No agent change,
no new dependency, no new outbound feed before Phase 7.

## Overview
V1 worked the date out at report time, from the advisory table, for Microsoft only. Round 2 moves the facts onto the
finding, where the hourly re-match already has every advisory record for the package in hand: the release date, the
day a fix first appeared, and the vendor's own rating. The pack then reads three columns and drops its lookup, the
Findings page can show and filter on the same facts, and adding a platform means teaching the re-match one more record
type, not the report.

## Architecture decisions
- **Three nullable columns on `finding`:** `released` (date), `fix_seen` (datetime), `vendor_severity` (the vendor's
  word, lower case, 20 characters). One Alembic migration, up and down, following `b7d1e3f5a9c2_runtime.py`.
- **Written by `scan.rescan`.** Open findings fill within an hour of the upgrade (the feed update re-matches every
  asset). Findings resolved before the upgrade are never re-matched, so the migration fills `released` and
  `vendor_severity` for them once, from the stored advisories by `advisory_ids` (V1's `release_dates`, moved).
- **`released` only moves earlier** on a finding that stays open, so a feed's later restatement can't loosen it.
- **`fix_seen`** is set when an open finding that had no fixed version gains one. It is cleared when the finding
  resolves and comes back (it is then timed from its return anyway).
- **The date is found while matching.** `match.match_package` already walks every record for the package. It gains
  one small map, CVE to earliest notice date, filled from records that hit and whose id is on the checked allowlist
  (`USN-`, `DSA-`, `DLA-`, `ALSA-`, `RLSA-`, `SUSE-SU-`, each only once T2 passes it). Microsoft and Apple keep
  their `database_specific.released`.
- **Microsoft's date becomes the CVE's own:** the earliest date in the vulnerability's `RevisionHistory`, falling
  back to the document's date when a record has none. Microsoft's per-product severity word (threat type 3) is stored
  beside it. Stored months are re-read once (a marker in `MSRC-APPS-STATE`, as the apps window already uses).
- **OSV keeps `published` and `related`.** The migration blanks `advisory.modified` for OSV rows so the next sync
  rewrites each once; nothing else about the sync changes.
- **One scope-and-clock function** in `evidence.py`, used by `build_pack` and by the findings list. The list's filter
  is the same rule in SQL; a test runs both over generated findings and compares. A finding that came back is read
  from the ledger in the pack today: T3 settles how the list reads it (see Check while building 4).
- **Pack fields.** `released` and `ce_clock` stay; `ce_clock` gains `fix_seen`. New row field `vendor_severity`. New
  metrics: `ce_vendor_rated`, `ce_from_fix_seen`, `ce_by_platform`, `ce_auto_update_off`. `ce_unscored` keeps its name
  and now means neither a rating nor a score. The format name doesn't change; `verify_pack.py` isn't touched.

## Check while building
1. **T1's numbers decide the order.** If freshly synced feeds show a platform's notices cover under half of its
   fixable in-scope findings, say so at Checkpoint A before Phase 4 is built for it.
2. **Rule 8 is a gate, not a formality.** A source that fails its 20-record check is left out and named.
3. **Microsoft's revision history:** confirm the earliest entry is the first publication (not a later "information
   published" entry sorted first), and what a CVE listed in two months' documents carries in each.
4. **"Came back" in SQL.** The list needs it without reading the ledger per row at 537,000 findings. If the three
   columns can't express it, the smallest exact answer is clearing `released` to a sentinel on return; if that isn't
   clean, ask before adding a fourth column.
5. **Vendor words.** Record every distinct word seen per vendor in T1's data before mapping any. An unknown word is
   "no rating read", never a guess.
6. **The V1 tests.** Some pin behaviour this round changes on purpose (the known limit in DECISIONS 190, Apple's date
   staying unread, "Windows and Microsoft only"). Each is changed in the task that changes the behaviour, test first.

## Dependency graph
```
T1 real-data proof ─┬─► T2 check each date source ──► Checkpoint A (owner)
                    │
T3 columns + migration ─► T4 pack reads the column ─► T5 fix_seen and the clock rule ─► Checkpoint B
                                   │
                                   ├─► T6 Microsoft per-CVE date ─► T7 Microsoft rating ─┐
                                   │                                                      ├─► T9 scope by rating ─► Checkpoint C
                                   └─► T8 Linux ratings ─────────────────────────────────┘
T2, T5 ─► T10 OSV keeps published ─► T11 Linux notice dates ─► T12 Apple ─► T13 per-platform counts ─► Checkpoint D
T9 ─► T14 accepted unsupported · T15 automatic updates off
T13 ─► T16 findings API, drawer, CSV ─► T17 filter ─► T18 Evidence page table
all ─► T19 docs ─► T20 review, mutation, performance, proof rerun ─► T21 release (owner's word)
T1 ─► Phase 7 (owner's word): T22 archive dates · T23 registries · T24 winget · T25 Red Hat
```
T6 and T8 touch different files (`feeds.py`, `scan.py` + `match.py`) and can run side by side. T4, T5, T9 and T14
all edit the same loop in `build_pack` and run in that order.

## Phases
**Phase 0, ground truth:** T1 a proof database from real feeds · T2 each date source checked against its vendor ·
Checkpoint A.

**Phase 1, facts on the finding:** T3 columns and migration · T4 the pack reads the column · T5 `fix_seen` and the
clock rule · Checkpoint B (V1's numbers unchanged where the rule didn't change; report time back to `main`'s).

**Phase 2, Microsoft exact:** T6 the CVE's own date · T7 Microsoft's rating stored.

**Phase 3, scope by the vendor's rating:** T8 Linux ratings read · T9 the control's scope · Checkpoint C.
**First release point (0.20.0).**

**Phase 4, Linux and Apple dates:** T10 OSV keeps `published` and `related` · T11 notice dates while matching ·
T12 Apple · T13 counts per platform · Checkpoint D.

**Phase 5, decisions and surfaces:** T14 accepted unsupported software · T15 automatic updates off · T16 findings
API, drawer and CSV · T17 the filter · T18 the Evidence page's table.

**Phase 6, proof and release:** T19 docs · T20 review, mutation check, performance, proof rerun · T21 release.
**Second release point (0.21.0).**

**Phase 7, more date sources, each on the owner's word:** T22 to T25.

## Risks and mitigations
| Risk | Impact | Mitigation |
|---|---|---|
| Users' Cyber Essentials result moves again (ratings bring findings in and take them out; dates shift) | High for the reader | One release carries V1 and Phases 1 to 3 (open question 3); upgrade notes list each move; the sentence names each count |
| A date source is wrong in a way 20 samples miss | High: a lenient count | Rule 8 per source; the pack refuses a date later than detection unless Assure saw the finding without a fix; `released` only moves earlier |
| The migration's backfill is slow on a large install | Medium | It reads resolved findings only, in batches; timed on the 537,000-finding database before it ships; the upgrade notes give the time |
| The one-off OSV rewrite and Microsoft re-read make the first update long | Medium | Timed in T1's database; said in the upgrade notes; each is resumable (both syncs already commit as they go) |
| The Findings filter disagrees with the pack | High | One function; a comparison test over generated findings; rule 13 |
| Vendor wording changes (a new severity word) | Low | Unknown word is "no rating read", so the finding falls to the CVSS test or to unrated: never out of scope by accident |
| V1 sits unpushed while this grows | Medium: PostgreSQL has never run it | Open question 3: push and open the pull request now |
| Phase 7 leaks which packages a fleet runs to a third party | Medium | Owner's call per source; lazy, cached for good, capped per run as `APPLE_CSAF_PER_RUN` is |
| NCSC revises the scheme in April 2027 | Low | `CE_VERSION`, unchanged from V1 |

## Not in this plan
Alpine dates, Linux automatic-update settings, settings as fixes, phones and routers, the MSP model, inventory import,
organisation export, trimming STATUS.md. Reasons are in the spec.

## Open questions
The spec's four. None stops Phase 0 or Phase 1.
