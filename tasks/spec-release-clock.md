# Spec: what Fettle leaves to Assure — evidence counted from the vendor's release — V1

Status: **approved by the owner 2026-12-16, with the recommended answer to each open question** (recorded under
"Answered questions"). Plan: `tasks/plan-release-clock.md`. Tasks: `tasks/todo-release-clock.md`.
Written from a review of the retired project at
`C:\Users\Ciaran\Documents\Coding\Fettle - Roadmap` (Fettle Business, 30 September to 23 October 2026). The owner asked
for restraint, so this takes one feature and one check from Fettle, adds the three corrections to the same control that
reading the scheme turned up, and names everything left behind. No plan or tasks
exist yet; they follow approval. DECISIONS would start at 188.

**Checked against the scheme's own documents on 2026-12-16** (both listed as current on
ncsc.gov.uk/cyberessentials/resources): *Cyber Essentials: Requirements for IT Infrastructure* v3.3, April 2026, in
force from 27 April 2026, section 3 on pages 17 to 18; and *Cyber Essentials Plus Test Specification* v3.2, April 2025,
test case 2 on pages 10 to 11. What they say is in "What the scheme says" below. Not read: IASME's question set
(its page refused the fetch); its summary of the April 2026 changes was read and is marked as secondary where used.

## Review of Fettle

**What it was.** Patch assurance and client evidence for UK MSPs with Windows estates: import an inventory, match it to
advisories only through reviewed mappings, keep unknown as unknown, hand off the fix, verify it from a fresh observation,
export a scoped evidence report. TypeScript (React, Fastify, a worker), PostgreSQL with row-level security.

**What happened.** The first slice (a synthetic two-client demo) was finished on 1 October. A mandate the same day
removed the scope limit, and three weeks of agent work followed with no customer and no external gate passed. At the end
the folder holds about 44,000 lines of application code and SQL, 47,000 lines of tests, 58,000 evidence files, 17 MB of
state logs, and a handover that calls the product "unlaunched, commercially unvalidated, unsigned for distribution,
native-unqualified and unqualified for production". Most of the late work was backup, recovery, quarantine and a native
MSI host that was compiled and never run. Nothing in it ran on a real endpoint or a customer's data.

**What Assure already does better, proven on real hosts** (STATUS.md): detection without fuzzy matching, verdicts with
"undetermined" and coverage, fixes verified by the next inventory, risk acceptance with expiry, EPSS and KEV, winget
fixes, the hash-chained ledger and signed evidence packs, tenant isolation, SSO, accessibility.

| Fettle part | Verdict | Why |
|---|---|---|
| `engineering/VULNERABILITY_INTELLIGENCE.md`, `tools/reference_rules.py` (207 lines of Python), the 15-case corpus | **Reuse: this spec** | The one place Fettle is more exact than Assure: Cyber Essentials' deadline runs from the vendor's release, and a missing date or severity is said, not assumed |
| `research/MARKET_RESEARCH.md`, `COMPETITORS.csv`, `strategy/CUSTOMER_DISCOVERY.md`, the pilot statement of work, the claims register | Keep as reference, outside the repo | Useful to the business (Assure also has no customers yet). Prices are dated 14 September 2026. Not code, and not for a public repository |
| The MSP model: one MSP, many client tenants, a client viewer who sees only their own evidence | Idea only, deferred | Assure has one organisation per user and no MSP guidance in its docs. Real, but large, and Fettle never tested the demand for it |
| Import-first inventory (CSV or JSON from another tool) | Deferred | No demand evidence; Assure's agent, SBOM upload and AD discovery cover the same machines with better grades |
| Vendor-release importers (`packages/intelligence`) | None | Hand-reviewed for one Chrome version, pinned to one page's hash, plus 7-Zip and Thunderbird. Assure curates 104 apps |
| The app: API, web, worker, domain, contracts | None | Another stack, and Assure has each capability already |
| Operations: backup, recovery, quarantine, erasure CLIs (about 10,000 lines, most of the tests) | None | Built for a hosted multi-tenant service that never existed. Assure has `deploy/update.sh` and a tested backup and restore |
| Native MSI host (.NET NativeAOT), brokers, billing dry run | None | Never executed, or not Assure's model (self-hosted) |
| `state/*.md`, `START_HERE.md` (3 MB), per-step evidence folders | None | The cautionary part: status files nobody can read are not evidence |

## Objective

**The gap, confirmed in Assure's code on `main`.** `evidence.py` counts every clock from first detection. For most
controls the pack says so. For two it matters:

- **UK Cyber Essentials, security update management.** The scheme asks for in-scope updates within 14 days *of release*.
  Assure counts 14 days from detection (`ce = f.kev or (f.cvss or 0) >= 7`, `days > 14` from `finding_opened`). A machine
  enrolled yesterday with a six-month-old missing update reads "within 14 days". The card says "a different measure from
  the priority deadlines" and doesn't say which clock it uses.
- **PCI DSS 6.3.3** asks for one month from release. The pack already admits it measures from detection.

Assure already stores the vendor's release date for every Windows cumulative update, Microsoft product and Office fix
(`database_specific.released` from MSRC, `feeds.py`). It isn't used in evidence.

### What the scheme says (read 2026-12-16)
- **In scope** (Requirements v3.3, p. 17-18; the test specification repeats it): an update that fixes vulnerabilities
  the vendor calls critical or high risk, or with a CVSS v3 base score of 7 or more, or for which the vendor gives no
  details of severity. One update covering several issues is in scope if any of them is.
- **The clock** is "within 14 days of release". Fixes include patches, updates, registry fixes, configuration changes
  and scripts the vendor prescribes.
- **Cyber Essentials Plus, test case 2** (p. 10-11) is a check at one moment on a sample of devices with an approved
  scanner: it fails when an in-scope vulnerability has a vendor fix that "has been available for more than 14 days".
  A vulnerability with no fix available doesn't fail it.
- **Unsupported software** must be removed, or moved to a sub-set with no internet traffic. No 14 days apply.
- **"Known exploited" appears in neither document.** Assure's requirement text says "CVSS ≥ 7 or known exploited".
- **Secondary** (IASME's article of 12 February 2026, not the question set): from April 2026 the two questions on
  installing high-risk or critical updates within 14 days of release (A6.4 operating systems and firmware, A6.5
  applications) fail the whole assessment on any non-compliance.

Four differences follow from that, all in `evidence.py`'s one control:
1. The clock: detection, where the scheme says release.
2. Scope: unscored findings are left out, where the scheme puts "no severity details" in.
3. Open findings with no fix count as past 14 days, where the scheme's test needs a fix to be available.
4. Unsupported software isn't counted at all. End-of-support findings carry a priority and no CVSS, so the control can
   read "met" with an out-of-support Windows in the fleet. (Read from the code, not yet shown by a test.)

**What this builds.** The Cyber Essentials and PCI 6.3.3 controls count from the vendor's release date wherever Assure
holds one, say per finding which clock was used, and name what they couldn't date or score. The Cyber Essentials
control also takes its scope from the scheme's own three tests and fails on unsupported software. Nothing else changes:
Findings' due dates, Overdue, Progress, tickets and the organisation's own deadlines stay on detection.

**Who.** A UK organisation or MSP preparing a Cyber Essentials assessment, and the assessor reading the pack.

### User stories and acceptance
- **S1.** In an evidence pack, each Windows finding fixed by a Microsoft update shows the vendor's release date, and the
  Cyber Essentials control counts its 14 days from that date.
- **S2.** The control's sentence says how many findings were counted from release and how many from detection because no
  release date is held, in numbers.
- **S3.** A machine that reports for the first time with an update released more than 14 days ago is past 14 days on the
  Cyber Essentials card at once. Its due date on Findings is unchanged.
- **S4.** Findings with no severity score are in scope, as the scheme puts an update with no severity details in scope,
  and the card says how many of its numbers rest on a missing score.
- **S5.** PCI DSS 6.3.3 uses the same release date where held, and its sentence says so in place of today's admission.
- **S6.** The Evidence page shows the same numbers and words as the pack.
- **S7.** The control is not met while a machine has an open finding for software past its end of support, and the
  sentence says how many.
- **S8.** The control's requirement text is the scheme's, with the document's version named. "How this is judged" says
  that the numbers cover only the machines and software Assure reads, that vendors' own severity words aren't read, and
  that this is not the assessor's scan.

### Rules (Fettle's `reference_rules.py::ce_deadline` and corpus cases 7 to 10, corrected against the scheme)
1. The clock starts at the vendor's release date when one is held. It is never the CVE's publication date, the feed's
   sync time or anything else standing in for it.
2. No release date held: the finding is counted from detection, as today, and counted in the "from detection" number.
3. A finding that was resolved and came back keeps DECISIONS 137: its clock starts at its return.
4. In scope: CVSS 7 or more, or no severity score held. A missing score is Assure's gap as often as the vendor's, so the
   unscored share is always a named count. Known-exploited findings stay in scope as Assure's own addition, said so.
5. The organisation's own deadlines keep their own label. A shorter one is never called Cyber Essentials' requirement.
6. Every way a number can move, up or down, is in the upgrade notes and in the control's own sentence. Three moves make
   the control stricter (the release clock, unscored findings, unsupported software). One can make it pass where it
   fails today (open question 4).
7. Counts are per finding, not per update. Under the release clock every finding one update fixes shares its date and
   its resolution, so the scheme's rule on bundled updates can't change the status, only the totals.

## Assumptions
1. Assure stays self-hosted; none of Fettle's hosted-service machinery is wanted.
2. UK Cyber Essentials matters enough to Assure's buyers to get exact wording (it's the first framework in the README).
3. v3.3 and test specification v3.2 stay current until the build ships. NCSC revises the scheme each April; the pack
   names the version it was written against, so a new one is a visible change, not a silent one.
4. MSRC's `InitialReleaseDate` is the date the update shipped. To check in the plan: an out-of-band update added to a
   month's document later.
5. Adding fields to `nimstead-evidence/1` is allowed, as `no_activity` was (DECISIONS 45); the verifier doesn't read them.

## Tech stack
Unchanged: Python 3.14, FastAPI, SQLAlchemy 2; React 19, Vitest, Playwright with axe. No new dependency, no migration,
no agent change, no new feed.

## Commands
```
API tests:     cd api && uv run pytest -q
One file:      cd api && uv run pytest -q tests/test_evidence.py
Lint:          cd api && uv run ruff check src tests ../agent ../sandbox ../scripts
Web unit:      cd web && npm test
Web build:     cd web && npm run build
Web e2e:       cd web && npm run e2e
Docs:          cd api && uv run python ../scripts/check_docs.py && uv run python ../scripts/export_api_docs.py --check
Performance:   cd api && uv run python ../sandbox/perf.py --assets 1000
```

## Project structure (what changes)
```
api/src/nimstead/evidence.py       release date per finding, the two controls' counts and sentences, row fields
api/tests/test_evidence.py         the rules above, boundary cases, the "never more lenient" property
api/tests/test_fettle_corpus.py    only the corpus cases no existing test covers (may end up empty and not be added)
web/src/evidence.tsx               the Cyber Essentials card's sentence; one line in "How this is judged"
web/src/settings.tsx               the sentence under deadlines that mentions Cyber Essentials
docs/reference/evidence-format.md  new metrics and row fields
CHANGELOG.md, DECISIONS.md, STATUS.md
```

## Code style
Match `evidence.py`: plain loops over rows, a comment only for the why.
```python
rel = released.get((f.ecosystem, f.package, f.vuln_id))  # the vendor's release date (MSRC), None where we hold none
came_back = f.id in reopened                             # a regression is timed from its return (DECISIONS 137)
ce_from = "release" if rel and not came_back else "detection"
```
Words follow DESIGN.md's glossary: "overdue", "resolved", "finding"; "the vendor's release date", never "patch date".

## Testing strategy
- **The rules as tests**, each failing first: release plus 14 days exactly is within, the next day is late; no release
  date falls back to detection and is counted there; a reopened finding is timed from its return; an unscored finding is
  in scope and in the named count; a first report of an old missing update is past 14 days at once; an open
  end-of-support finding makes the control not met, and a machine enrolled in extended updates doesn't.
- **Property:** on generated histories (reuse `test_progress.py`'s generator if it fits), with open question 4's
  no-fix findings set aside, the new Cyber Essentials overdue count is never below today's, apart from the documented
  same-day case.
- **Agreement:** the Evidence page's numbers equal the pack's; Findings' Overdue and Progress are byte-identical before
  and after on the demo database.
- **Fettle's 15 cases** (`VULNERABILITY_INTELLIGENCE.md`, "Minimum semantic test corpus"): each is tied to a named
  existing Assure test or gets a new one. Cases about Fettle's import contract that have no Assure equivalent are marked
  not applicable with the reason. The mapping goes in the todo file.
- **Measured, not assumed:** on the 206-machine demo database, how many open findings are unscored and how many Windows
  findings have a release date, recorded in STATUS before the card's wording is final.
- **Performance:** the evidence pack at 1,000 hosts within 10% of the last recorded run.

## Boundaries
- **Always:** tests before commits; the same numbers on the page and in the pack; every count that changes meaning says
  what it measures; check the branch before each commit (this checkout is shared).
- **Ask first:** any schema change (for example a release date column on `finding`); anything that would change the
  pack's format name; keeping OSV's `published` (a full OSV re-sync); push, PR, merge, tag, release. The release gate
  stays the owner's.
- **Never:** a guessed or substituted release date; a change that turns a failing control into a passing one unsaid;
  changing Findings' due dates or the organisation's own deadlines here; copying Fettle's code or its business
  documents into this repository; wording that suggests Assure certifies Cyber Essentials.

## Success criteria
1. Stories S1 to S8 pass as tests, and rules 1 to 7 each have a test that failed before the change.
2. The Cyber Essentials requirement text matches Requirements v3.3, with the version named in the pack; nothing in the
   pack or the page says or implies that Assure's numbers are a Cyber Essentials Plus test result.
3. A signed pack from the new code verifies with the published verifier of the last release, unchanged.
4. Fettle's 15 cases are each mapped to a test or marked not applicable with a reason.
5. API suite, lint, web unit tests, build, e2e and both docs checks pass; CI green on SQLite and PostgreSQL 17.
6. The 1,000-host evidence pack is within 10% of the last recorded time.
7. `evidence-format.md`, CHANGELOG (with Highlights), DECISIONS 188 onward and STATUS are updated.
8. Released on the preview channel once the owner approves the gate; no agent release.

## Out of scope (deferred)
- **Linux release dates.** Needs OSV's `published` kept (it's trimmed on sync today) and a rule for which record types
  are a vendor's release (USN, DSA, ALSA) and which are only a CVE's publication. Next candidate if V1 proves useful.
- **Curated Windows apps' release dates.** NVD carries none. Fettle's hand-reviewed importers don't scale to 104 apps.
- **Vendor severity labels** (Microsoft's "Important", Ubuntu's priority) as a Cyber Essentials scope test. It is the
  scheme's first test; V1 says it isn't read.
- **Setting findings as Cyber Essentials fixes.** The scheme counts registry and configuration fixes a vendor prescribes;
  Assure's Windows and Linux setting findings aren't in the control.
- **The scheme's other update rules:** automatic updates switched on, software licensed, and phones, routers, firewalls
  and cloud services, none of which Assure reads.
- **The release date on the finding drawer and in the CSV.** Wanted, but it's a second surface.
- **MSP multi-client:** one sign-in across client organisations, or an evidence pack for one owner. Its own spec, after
  someone asks for it.
- **Inventory import from other tools.**
- **Organisation export and deletion.** I found no endpoint for either by search; unverified beyond that. A self-hosted
  operator can drop the database, so it waits for a hosted or MSP deployment.
- **Trimming STATUS.md.** Its first page no longer fits in one read. Fettle's state files show where that leads.

## Answered questions (the owner approved each recommendation, 2026-12-16)
Question 7 had no recommendation and stays open: the MSP model is not specified until the owner asks for it.

1. **Windows only in V1?** Recommended: yes. The dates are already stored, Cyber Essentials estates are mostly Windows,
   and the pack says how many findings were counted from detection instead.
2. **Read the date from the advisory table, or record it in the ledger?** Recommended: the advisory table, printed on
   each finding's row in the signed pack. It's a public fact anyone can check against Microsoft, and scope (`cvss`,
   `kev`) is read from tables today. The ledger route needs new entry data and a backfill for every open finding.
3. **How are 14 days counted from a date with no time?** Recommended: by UTC date, so a fix on or before the 14th day
   after the release date is within. Counting from 00:00 UTC instead would call a fix late that landed 13.7 days after a
   Patch Tuesday evening release.
4. **Open findings with no fix.** They count as past 14 days today. The scheme's test fails only when a fix has been
   available for more than 14 days, so today's count can fail a control the scheme would pass. Recommended, changed after
   reading the documents: leave them out of "past 14 days" and name how many beside it. This is the one change that can
   turn "not met" into "met", and "no fix" means no fix Assure knows of, so it's your call.
5. **Unscored findings in scope** (story S4). Recommended: yes, as the scheme reads, once the demo database shows how
   many there are. If the number is large and mostly Assure's own missing scores, name them without failing on them.
6. **Unsupported software fails the control** (story S7). Recommended: yes. It wasn't in Fettle; it came from reading
   the scheme, it's a small count, and it can be cut from V1 without touching the rest.
7. **Do you want the MSP model specified next,** or left until a buyer asks?
