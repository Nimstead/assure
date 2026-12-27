# Implementation plan: fixes from the whole-repo audit

Source: the audit of 2026-12-22 (0.21.0, agent 0.16.0): 20 numbered findings and 8 smaller ones. There is no separate
spec; each task names the findings it closes (F1 to F20 numbered, S1 to S8 smaller, both listed under Coverage).

Tasks: `tasks/todo-audit-fixes.md`. Branch: `audit-fixes`, from `origin/main`, in its own worktree (other sessions switch
branches in the shared folder). DECISIONS from 204. One release (the owner's call, 2026-12-22): 0.22.0 with agent 0.17.0.
No migration, no new dependency, no new feed.

## Overview
Fix what the audit proved, smallest change first in each place, with a test that fails before the fix. Four groups of
work: Linux matching and closing (the serious one: SUSE Enterprise, AlmaLinux and newer Rocky hosts miss real
vulnerabilities), the host agent, server upkeep, and the web pages with the API behind them.

## Architecture decisions
- **SUSE names are folded where the feed is read** (`match.normalize_ecosystem`), into the name hosts already send:
  `Linux Enterprise <product> 15 SPn[-LTSS|-ESPOS]`, `Package Hub 15 SPn` and `Real Time Module 15 SPn` become
  `Linux Enterprise Server 15 SPn`; `Linux Enterprise Server [for SAP applications] 16.n` becomes `... 16 SPn`. Hosts,
  stored assets, `sbom.py` and `lifecycle.distro_cycle` keep their strings, so nothing stored changes. In today's feed no
  notice gives one package two different fixes across these products (0 of 10,974 for 15 SP4, 15 SP7 and 16.x).
  A name the rule doesn't know (Teradata, NVIDIA) stays as it is.
- **A finding stays keyed by source package.** On AlmaLinux and Rocky only, the records judged for a source package are
  its own plus those naming a binary of it that is installed on that host, each read as if it named the source, one per
  advisory id. rpm rows of one install already share one version, so no version is compared with another package's. One
  helper does this, for the engine's judging, its carry-forward, and `scan._engine`'s record lookup.
  The binaries come from the host itself, never from other hosts: a package name is agent input, and one tenant's must
  not change another's results. Memo keys therefore include the names.
- **Closing needs every copy judged.** `_held_open` closes on proof of absence only if no other verdict for the finding is
  undetermined, no install of the product has an unreadable version, and the source that lists it was read in full.
- **A dropped package is marked withdrawn**, as `sync_apple` already does, not deleted. It comes after the binary-name
  task: today a stale source-named Rocky row may be the only thing still matching a host.
- **One bounded archive read in the agent**, used in all three places. It allows only stored and deflated entries, since
  before Python 3.15 `zipfile` doesn't bound what bzip2 or LZMA expands to, and the agent supports 3.9.
- **`report`'s body becomes a function** that the 6-hourly `remediate` also runs. The 15-minute `--if-jobs` poll keeps
  sending the inventory only, and only when a job ran.
- **Update recovery is a marker file** beside `deploy/last-update.json`, written before the checkout. The existing rollback
  becomes a function that both paths call. The marker's format has to stay readable by later versions of the script.
- **"Overdue" becomes a SQL condition** next to `ce_late_sql`, held equal to `due_of` by a test, and `with_due`'s loop goes.
- **Exact filters** `package` and `vuln_id` join the existing ones. The free-text search keeps its substring meaning.

## Owner's calls (2026-12-22)
- One release. New named plan files. This plan is the spec for `/build auto`.
- T12 (update recovery) and T15 (HTTPS origin): build what is best for the product. **This is a public preview, so
  breaking changes are allowed there:** no compatibility layer for older update scripts, settings or behaviour is needed
  if a cleaner design breaks them; say so in the upgrade notes. That doesn't relax the safety rules: an update never loses
  the database, and no other site's origin is ever accepted.

## What the owner should know before this ships
Ships as one release, so these go in the upgrade notes, first:
1. **SUSE Enterprise, AlmaLinux and Rocky hosts will gain findings at the first feed run.** In the audit's five-package
   test, AlmaLinux showed 19 where Rocky showed 41. T1 measures it on real package lists.
2. **Some will be late the moment they appear.** The Cyber Essentials count runs from the vendor's release date, or from
   the day this server first held the fix (DECISIONS 194, 202), so old fixes are already past 14 days. That is true, and
   it will move the numbers in the next evidence pack.
3. **Organisations in auto mode may plan and approve fixes for them** on each host's next report (`auto_remediate`).
   Canary rings still apply.
4. **Alerts are one message per machine**, so a large fleet could get one each.
5. **Hosts that allow remediation will report containers again**, so old images' findings may close and new ones open.
6. **The update to 0.22.0 itself isn't protected** against an interruption: 0.21.0's script does that update.

## Dependency graph
```
T1 measure on real hosts ─► T2 SUSE names ─┐
          └───────────────► T3 binary names ┴─► T5 dropped packages ─► Checkpoint A
T4 closing rule (independent, same files as T3: after it) ─┘

T6 bounded read ─► T7 one jar walker
T8 report from remediate      T9 Windows jobs      T10 runtime retry      T11 agent odds ─► Checkpoint B

T12 update recovery    T13 alert retry    T14 CVE List files    T15 HTTPS origin ─► Checkpoint C

T16 overdue in SQL ─► T17 exact filters    T18 jobs list    T19 bulk edits    T20 accept in parts    T21 page fixes
                                                                                     ─► Checkpoint D
T22 one highest-fix rule ─► T23 docs, notes, proofs ─► T24 release (owner)
```
Phases 1, 2, 3 and 4 touch different files (matching; agent; upkeep; web and `app.py`), so they can run side by side in
separate worktrees. Inside a phase, one at a time. T22 touches `app.py`, so it waits for phase 4.

## Coverage
| Finding | Task | Finding | Task |
|---|---|---|---|
| F1 SUSE names | T2 | F15 dropped packages | T5 |
| F2 binary names | T3 | F16 runtime downloaded again | T10 |
| F3 containers not reported | T8 | F17 second jar walker | T7 |
| F4 archive bomb | T6 | F18 "No changes made" | T9 |
| F5 false close | T4 | F19 accept over 1,000 | T20 |
| F6 interrupted update | T12 | F20 repeated rule, dead constant | T22 |
| F7 alert retry | T13 | S1 wrong machine named | T21 |
| F8 overdue filter | T16 | S2 old error stays | T21 |
| F9 500-job cut | T18 | S3 control that doesn't exist | T21 |
| F10 group drill-down | T17 | S4 sign out looks done | T21 |
| F11 bulk edit | T19 | S5 good update undone | T9 |
| F12 HTTPS origin | T15 | S6 garbled reply, S7 flush to disk | T11 |
| F13 restart loop | T9 | S8 CPython version type | T14 |
| F14 end-of-day file | T14 | | |

## Check while building
1. **T1 decides T3's scope.** If SUSE notices also name binaries that differ from their source, add SUSE to the same rule.
2. **A split fix across binaries.** If two binaries of one source at one version ever get different fixes in one notice,
   take the highest: the source is only fixed when all its binaries are.
3. **T4 must not strand findings.** Count, on the recorded real inventories, how many findings that close today would stay
   open, and read each reason. More than a handful means the rule is too wide.
4. **Restart flag (T9).** Confirm that `_verify` on a machine that did restart, with the flag still set for something else,
   doesn't roll back a good update.
5. **The run lock (T8).** Reading containers can take 120 seconds. Do it after the lock is released.
6. **The ticket link** (`tickets.findings_link`) also uses the text search. Changing it rewrites every open ticket, so it
   stays as it is unless the owner wants it.

## Risks
| Risk | Impact | What we do |
|---|---|---|
| Binary-name matching opens false findings | High | T1's before and after lists; compare with `dnf updateinfo` on a real AlmaLinux host; the weekly OSV check gains fixtures |
| More records per host slow the hourly pass | Medium | `sandbox/perf.py --assets 1000` before and after T3, on SQLite and PostgreSQL |
| Closing rule keeps fixed findings open | Medium | Check 3; the reason is shown on each finding |
| Update recovery restores when it shouldn't | High | Only after the new app was started and isn't healthy; the current database is kept in a second dump first, as today |
| Agent change breaks a host | High | Real-host runs through `sandbox/` before release; preview channel first |

## Left out on purpose
- An index on `remediation_job (org_id, action_key)`. It helped SQLite (5.8 s to 0.8 s) but not PostgreSQL, which
  production runs (1.12 s and 1.16 s).
- Splitting `create_app` and merging the CSV writers: no failure behind either.
- SLES for SAP hosts whose `/etc/os-release` ID isn't `sles`: not checked, no host to test.
