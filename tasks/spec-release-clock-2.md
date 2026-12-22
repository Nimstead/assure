# Spec: evidence counted from the vendor's release, round 2 — every platform, every scope test

Status: **approved 2026-12-17 with the four recommended answers; Phases 0 to 6 built on branch `release-clock` the same day (not pushed, not released). Phase 7 waits for the owner.** Follows `tasks/spec-release-clock.md` (V1, approved 2026-12-16,
built on branch `release-clock`, not pushed). Plan: `tasks/plan-release-clock-2.md`. Tasks:
`tasks/todo-release-clock-2.md`. DECISIONS would start at 193. Everything V1's spec says still holds unless this file
changes it; only the differences are written here.

## Why a second round
V1 made one control exact for Windows and said, in numbers, where it couldn't be. The owner's reading on 2026-12-17:
what it "couldn't" is too much for a tool meant to lead. This round closes each gap V1 named, and one it got wrong.

**What V1 leaves open, checked in the code and against the vendors' own records on 2026-12-17:**

| Gap | Evidence |
|---|---|
| **Only Microsoft's dates are read.** A Linux or Mac fleet is counted wholly from detection | `RELEASE_DATED = ("Windows", "Microsoft")`. On the demo fleet: 0 findings from release, 20,685 from detection |
| **Microsoft's date is the month's, not the fix's.** Every CVE in a month's document gets the document's first date | Microsoft's November 2026 document is dated 10 November; its CVEs' own first publication dates run from 4 to 29 November (2,134 read from a download Microsoft cut short, all products). A fix first published on the 20th is counted ten days early; one on the 4th, six days late. How many of those are Windows fixes is measured in T1 |
| **A re-read can move a date later** | `sync_msrc` rewrites the row from the month last read (V1 T1 finding 2) |
| **A finding with no fix is counted from detection the day a fix appears**, so it is late at once | DECISIONS 190's known limit; pinned by a test |
| **Vendors' own severity ratings aren't read**, though they are the scheme's first test | Microsoft's records carry them (November 2026: 272 Critical, 6,714 Important, 1,374 Moderate, 174 Low, per product). Ubuntu's priority is already stored in each record's `severity`; Debian's urgency in `affected`; AlmaLinux's word starts each summary ("Important: openssh security update") |
| **Apple's stored release date isn't read** | `apple.py:155` stores it; V1 only checked Microsoft's against the vendor |
| **Accepted unsupported software passes the control** | DECISIONS 191; the scheme has no such allowance |
| **The date is nowhere but the pack**: not on a finding, not in the CSV, not a filter | V1 deferred it |
| **The Evidence report is about 1 s slower** on a Windows-heavy fleet at 2,000 hosts | The lookup reads advisory rows at report time |

**A correction to V1.** DECISIONS 189 and the release notes say every AlmaLinux finding is in scope as unscored. That
was measured on the demo database, which holds **no NVD scores at all** (`cvss` table: 0 rows) and advisory rows stored
before `upstream` was kept, so no AlmaLinux finding could find its CVE's score. A live install has both. The true
share is unknown until it is measured on freshly synced feeds (T1). The 9% figure has the same weakness.

**What the vendors' records hold** (one record of each read from osv.dev, 2026-12-17):

| Record | `published` is | Usable as the fix's release date |
|---|---|---|
| Ubuntu `USN-…` | the notice's date and time | Yes, after the sample check (T2) |
| Debian `DSA-…`, `DLA-…` | the advisory's date | Yes, after the sample check |
| AlmaLinux `ALSA-…`, Rocky `RLSA-…`, SUSE `SUSE-SU-…` | the advisory's date | Yes, after the sample check |
| `UBUNTU-CVE-…`, `DEBIAN-CVE-…`, `ALPINE-CVE-…` | the CVE's publication | **Never** (V1 rule 1) |
| Red Hat `RHSA-…` | wrong in OSV: 14 September 2024 for an advisory AlmaLinux rebuilt on 3 July 2024 | **No.** Not read until a correct source is added |
| GitHub `GHSA-…` (PyPI, npm, Maven…) | the advisory's publication, not the fixed version's release | No |

Two things follow. `sync_osv` trims `published` and `related` today, so they must be kept. And a notice is merged into
one finding only (the lowest CVE it names: `match.canonical_id`), so the other CVEs it fixes don't carry its id; the
date has to be found while matching, when every record for the package is in hand.

## Objective
The Cyber Essentials and PCI DSS 6.3.3 controls count from the vendor's release date on **every platform whose vendor
publishes one**, decide scope by **the scheme's three tests in the scheme's order**, and the same date and deadline
are on **each finding**, where people work. Where no vendor date exists, the pack says so per platform, with the count.

### Stories
- **R1.** A Microsoft fix is counted from its own first publication date, not its month's. The date never moves later.
- **R2.** A finding that had no fix is counted from the fix's release date (or, with no date held, from the day Assure
  first saw the fix), not from detection.
- **R3.** An Ubuntu, Debian, AlmaLinux, Rocky or SUSE finding fixed by a vendor notice is counted from the notice's date.
- **R4.** A Mac finding is counted from Apple's release date.
- **R5.** Scope follows the scheme: the vendor rates the fix critical or high; or CVSS is 7 or more; or neither a
  rating nor a score is held. The control says how many came in by each test.
- **R6.** Unsupported software fails the control whether or not it was accepted (open question 1).
- **R7.** A finding's drawer, the findings API and the CSV show the vendor's release date and the day Cyber
  Essentials' 14 days end. Findings can be filtered to those past it.
- **R8.** The Evidence page shows, per platform, how many in-scope findings were counted from release and how many
  from detection, so a reader sees where the fallback applies.
- **R9.** Machines with automatic updates turned off by policy are named in the control (Windows only; the scheme
  asks for them "where possible", so they are said, not failed).
- **R10.** The Evidence report is no slower than on `main` before V1.

### Rules (added to V1's seven)
8. **A date source is read only after it is checked.** For each source, 20 records are compared with the vendor's own
   page. One unexplained difference keeps the source unread. The check and its result are recorded.
9. **Which date.** Microsoft: the CVE's first publication in Microsoft's own revision history. Linux: the earliest
   vendor notice, for this release of the distribution, that names the finding's CVE and fixes this package. Apple:
   the release that first carried the fix. Never a CVE's publication date, a feed's sync time, or OSV's `modified`.
10. **Which clock**, in this order: a finding that came back is timed from its return (DECISIONS 137). A release date
    on or before detection: from release. A release date after detection, on a finding Assure saw without a fix: from
    release, unless the fix was seen before that date, then from the day it was seen (DECISIONS 200). No release date,
    and Assure saw the fix arrive: from that day (`fix_seen`), said as such. Otherwise from
    detection. Each row names its clock.
11. **Scope, in the scheme's order.** A vendor rating read: in scope when it is the vendor's critical or high
    (Microsoft: Critical and Important; open question 2). Else CVSS 7 or more. Else, with neither held, in scope as
    unrated. A rating below high with a CVSS of 7 or more is in scope: the scheme's tests are alternatives.
    Known-exploited findings stay in, as Assure's addition.
12. **Facts are stored on the finding** (`released`, `fix_seen`, `vendor_severity`), written at the re-match that
    already runs each hour. The pack reads them and prints them on each signed row.
13. **One rule, two readers.** The Findings filter and the pack call the same function. A test holds them equal.

## Assumptions
1. A schema change is now wanted (V1 put it under "ask first"): three nullable columns on `finding`, one migration.
2. Keeping `published` and `related` means every OSV row is rewritten once on the first update after upgrading
   (minutes on a large install), and Microsoft's stored months are read once more. Both go in the upgrade notes.
3. Microsoft's "Important" is the scheme's "high risk". Unverified: IASME's guidance could not be fetched on
   2026-12-16. T2 tries again; if it still can't be read, the stricter reading stands and the pack says so.
4. No agent change. If one turns out to be needed, stop and ask.

## Boundaries (changes from V1)
- **Now allowed:** the migration above; the OSV rewrite; the Microsoft re-read.
- **Ask first, still:** any new outbound feed (Phase 7); anything that would change the pack's format name; a fourth
  column; push, PR, merge, tag, release.
- **Never, added:** reading a date source that failed rule 8; a Findings filter that disagrees with the pack.

## Success criteria
1. R1 to R10 pass as tests, and rules 8 to 13 each have a test that failed first.
2. On a database of freshly synced real feeds and recorded real inventories (T1), per platform: the share of fixable
   in-scope findings counted from release is recorded before and after. **Windows, Microsoft products, macOS: 100% of
   findings whose fix the vendor dated.** Ubuntu, Debian, AlmaLinux, Rocky: every finding a vendor notice fixes.
   What is left on detection is named per platform with the reason.
3. Every date source read has its rule-8 record in the todo file.
4. A signed pack still verifies with the last release's published verifier, unchanged.
5. The Evidence report at 1,000 hosts is within 5% of `main` before V1; the findings list with the new filter is
   within its page budget at 537,000 findings.
6. V1's 38 tests still pass or are changed with the reason written; the mutation check is rerun on the new rule.
7. API suite, lint, web unit tests, build, e2e, both docs checks; CI green on SQLite and PostgreSQL 17; the migration
   up and down on both.
8. DECISIONS 189 to 191 are corrected where this round supersedes them, not silently rewritten.

## Out of scope (deferred), with the reason
- **Phase 7, planned here and built only on the owner's word:** the archive's own publish date for fixes no notice
  covers (Launchpad, snapshot.debian.org), package registries for application libraries (deps.dev), winget's
  `ReleaseDate` for the 104 curated Windows apps, Red Hat's own advisory dates. Each is a new outbound request from a
  self-hosted install to a third party, so each is the owner's call, after T1 shows how much it would cover.
- **Alpine.** It publishes no advisories and no dates. Counted from detection, said.
- **Linux automatic updates** (unattended-upgrades, dnf-automatic): needs an agent change.
- **Settings as Cyber Essentials fixes, phones, routers, cloud services, the MSP model, inventory import,
  organisation export, trimming STATUS.md:** as V1.

## Open questions (a recommendation each; none stops Phase 0)
1. **Accepted unsupported software.** Recommended: it fails the control. Since April 2026 any miss fails the
   assessment, and the scheme's only allowance is a sub-set with no internet access, which Assure can't see. The
   sentence says so. Cost: an organisation that has properly cut such a machine off never reads "met".
2. **Microsoft's "Important" counts as high.** Recommended: yes (the stricter reading), pending T2.
3. **When to release.** Recommended: push `release-clock` and open the pull request now, so V1 gets its PostgreSQL
   run; release 0.20.0 after Phase 3 (Microsoft exact, vendor ratings), 0.21.0 after Phase 5 (Linux, Apple, the
   findings surfaces). Releasing V1 alone first would move users' numbers twice in a month.
4. **Phase 7:** decide after T1's numbers.
