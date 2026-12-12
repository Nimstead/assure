# macOS phase: code review and security audit (T13)

Two independent read-only reviews of `git diff 9be2ad6...macos`, 2026-12-12: a code review (at 92b7da9) and a security
audit. Each finding was checked against the code, then fixed with a test that failed first, unless marked otherwise.

## Fixed

| # | Finding | Who | Fix | Commit |
|---|---------|-----|-----|--------|
| 1 | **High.** The root LaunchDaemon ran `/usr/local/lib/nimstead/nimstead_agent.py`. On an Intel Mac Homebrew gives its user `/usr/local/lib`, so they could swap the script and get root. | both | The agent lives in `/Library/Application Support/Nimstead/agent` (root:wheel all the way up). `schedule()` refuses a script a user can change, as it did the interpreter. | 3acb769 |
| 2 | `_root_only` judged where a link pointed, but launchd ran the link, which a user could repoint. | audit | `schedule()` resolves both paths, checks them, and writes the resolved paths into the plist. | 3acb769 |
| 3 | Re-scheduling from inside the LaunchDaemon (a runtime update, a new `SCHEDULE_VERSION`) ran `launchctl bootout`, which stopped that same run before `bootstrap`: the Mac stopped reporting until it rebooted. | both | Inside the job, `schedule()` writes the plist and hands the reload to a helper in its own session, which waits for the job to end. Proven on both runners (run 48907554995): loaded, reporting, last exit 0. | 8cb0a66 |
| 4 | A user's link to `/net/<host>/x` in `~/Applications` made root's `realpath` mount that host, and hang if it never answered. | audit | A linked bundle is read with `readlink`, never followed. | 809f1e7 |
| 5 | A share a user mounted on their own `~/Applications` was read as root. | audit | A user's folder or bundle on another volume isn't read; the source says so. | 809f1e7 |
| 6 | `listdir` of millions of files exhausted memory before the 2,000-app cap applied. | audit | Folder entries are read one at a time, against a budget of 50,000. | 809f1e7 |
| 7 | An EIO from a hostile share inside the ESR read crashed the whole report. | audit | An unreadable `update-settings.ini` means not ESR. | 809f1e7 |
| 8 | Acrobat Pro (one folder down) was never found, yet reported as "read in full, not installed". | review | Apps in a vendor folder one level down are read. | 809f1e7 |
| 9 | A BSI on the newest release, with no `SupersededBy` yet, raised `AttributeError`: no Apple row refreshed until the next release. | review | Its own version is the fix there; the row id and summary say so. | 6c1ac60 |
| 10 | A failed re-fetch of a revised CSAF fell back to SOFA's list for a run: a CVE opened, then closed as withdrawn, with nothing changed on any Mac. | review | The list read before stands. | 6c1ac60 |
| 11 | A valid but emptied SOFA feed withdrew every Apple row, closing every Mac finding; SOFA dropping a major past support closed its CVE findings as withdrawn; a CSAF served cut short was cached and won. | audit | A line SOFA stops listing keeps its rows; a run that would withdraw over a quarter of them is refused; a CSAF lacking most of SOFA's CVEs, or not an object, is a failed read, never cached. | 6c1ac60 |
| 12 | An upgraded server had `MacApp` rows only for NVD's last few days. | both | Upgrade note in the CHANGELOG, deploy and enrol docs: load NVD history once more. | 6c1ac60 |
| 13 | macOS 10.13–10.15 never got the end-of-support finding: the cycle was "10". | review | 10.x majors use their own cycle (10.15). | 02e0ed9 |
| 14 | Two copies of an app: the finding's row was whichever sorted first as text, with no "Also affected" line. | review | Mac apps use the Windows apps' rule: the oldest copy, the others named. | 02e0ed9 |
| 15 | `install.sh` ran `/usr/bin/python3` as root (enrol, report) before `schedule()` refused it; the shim runs `xcode-select`'s choice, which can be a user's Xcode. | audit | Only `/Library/Developer/CommandLineTools/usr/bin/python3`, resolved and checked root-only in sh before it runs. | dd63488 |
| 16 | The tarball check missed chained links (`a -> .`, `a/b -> ..`, `a/b/x`), which land above the folder without tar's data filter; setuid bits survived. | audit | A member below a link is refused; nothing extracted stays setuid or setgid. | dd63488 |
| 17 | A Mac on a beta build was judged as the shipped release, closing its CVEs as confirmed. | review | A build ending in a lowercase letter with no BSI suffix is a beta: what would read not vulnerable is undetermined (`beta-build`). | 902cdcc |
| 18 | A hostile SOFA could make the server fetch many CSAF documents, one a second. | audit | At most 200 a run; the rest wait. | c42c2a8 |
| 19 | The "Windows unchanged" test compared the new code with itself. | review | Golden rows written by `winapps.py` at 9be2ad6. | eaba9d1 |

## Left as they are

- **`winapps._windows_possible(cfg, "mac")` reads oddly** (review nit). A rename touches Windows code for no behaviour change.
- **A Safari finding opened before its CVE reached the macOS row stays open beside it** until the update (review nit). Both close on the update; the overlap needs that exact order of feed publication.
- **`--allow-remediation` is accepted on a Mac** (audit info). Nothing acts on it: launchd runs only `report`, and the server refuses Mac jobs.
- **Swapping `Contents` for a link between the check and the open** (audit info). Only a curated bundle id and a checked version leave the Mac, and only to the server. *Closed by item 22: every folder and file is opened by descriptor.*
- **The admin group may write a folder on the interpreter's path** (review, uncertain). Admins can `sudo` anyway, and neither path now passes through `/Applications`.

## Second review (2026-12-12, at 35a645c)

Two more independent read-only reviews of `git diff 9be2ad6...35a645c`, one for the server and one for the Mac agent and installer, plus a read of the web changes. Each finding below was checked against the code, then fixed with a test that failed first (27 is docs only): 20 c8de256, 21 7bbcba3, 22 415291f, 23 f78d160 and 5090ece, 24 23ee42b, 25 4cc0fd7, 26 0ef7203, 27 06bcbe8, 28 9abd9d6. The docs one-liner keeps `sudo ... sh` (item 24): the same PATH already picks `sudo`. `tickets.py` keeps its own `("Apple", "MacApp")`, since importing `remediate` there closes an import cycle.

| # | Severity | Finding | Where | Fix |
|---|----------|---------|-------|-----|
| 20 | Required | A CVE fixed only by a BSI gets no row when a later release exists but SOFA has no `SupersededBy` yet: Macs read not vulnerable, and a row stored earlier is withdrawn, closing its findings. #9 only covered a BSI with no release after it. | `api/src/nimstead/apple.py:105` | When `fix` is None, return the events as built: the range stays open from the next release. |
| 21 | Required | A Safari version the comparator can't order is keyed `Safari`, not `Safari <major>`, so its open findings close as `removed`. The test only checks the fresh verdict. | `api/src/nimstead/engine/collection.py:403` | Key on the leading digits whenever there are any; keep `comparable=False`. Add a test with a prior finding. |
| 22 | Required | The Firefox ESR check opens `Contents/Resources/update-settings.ini` through a `Resources` link (O_NOFOLLOW guards only the last part), and `Contents` is never checked for another volume. A planted Firefox bundle with `Resources -> /net/host/x` makes root mount that host. This reopens #4 and #5 one level down. | `agent/nimstead_agent.py:406`, `:491` | Walk `Contents` and `Resources` with `O_DIRECTORY|O_NOFOLLOW` and `dir_fd`, checking `st_dev`. Then open with `dir_fd`. This also closes the accepted race. |
| 23 | Optional | `_unsafe_tar` checks names only: a link whose target passes through another link, followed by a file with the same name as a link, lands outside the folder. That matters only without the data filter (the Command Line Tools' 3.9.6), and only for a hash-checked archive from the signed release. #16 doesn't fully hold. | `agent/nimstead_agent.py:6830` | Refuse duplicate member names, and refuse a link whose joined target, before normalizing, passes through a link. |
| 24 | Optional | `sudo` on macOS keeps the caller's PATH, so `launchctl`, `sw_vers` and install.sh's tools resolve through `/usr/local/bin` when an admin runs them. That adds little: the same PATH already resolves `sudo` itself. | `agent/nimstead_agent.py:4415`, `install.sh` | Set `PATH=/usr/bin:/bin:/usr/sbin:/sbin` at the top of install.sh, and in `_main` on a Mac. |
| 25 | Optional | The finding drawer and Fix first tell a Mac app's finding (Chrome) to use Software Update. Tickets already say "the app's own updater or your MDM". | `remediate.py:45`, `web/src/home.tsx:129` | Give MacApp its own refusal; keep spec M8's text for Apple rows. |
| 26 | Optional | `_events` is quadratic: every CVE-BSI pair scans the line's releases, so a hostile 64 MB SOFA can stall a sync. | `apple.py:103` | Find each BSI's next release once per line, using `bisect`. |
| 27 | Nit | The remove guide says `sudo /usr/bin/python3` (the shim #15 stopped running as root); install.sh's header comment says the same. | `docs/how-to/remove-agent.md:27`, `install.sh:7` | Use `/Library/Developer/CommandLineTools/usr/bin/python3`. |
| 28 | Nit | `_linux_eol` now matches `EOL:macos-` too; a MacApp ticket title says "Upgrade" while its body says "Update"; `have` is reused in `feeds.py` (:152, :179). | `scan.py:128`, `tickets.py:191`, `feeds.py` | Rename and reword. |

## Ship check (2026-12-12, at a51fd3e)

Three more independent reviews (code, security, tests) for the go/no-go. No critical findings; the two blockers and three
smaller items below were fixed, each with a test that failed first.

| # | Severity | Finding | Fix | Commit |
|---|----------|---------|-----|--------|
| 29 | Blocker | A curated bundle whose `Info.plist` couldn't be read, or named no bundle identifier, was dropped uncounted: the source read in full, so an open finding for that app closed as removed. | Counted; the source is partial and findings hold. | 82ba8ce |
| 30 | Blocker (security, medium) | The checks before each open (`lstat`, `readlink` of whole paths) followed a user's folder swapped for a `/net` link after the listing: item 22 closed the race for opens only. | Every check runs from its parent folder's descriptor (`_mac_at`). | 82ba8ce |
| 31 | Low | `_unsafe_tar` compared names case-sensitively; APFS doesn't. | Names compared case-folded and NFD-normalised. | ee6d9c3 |
| 32 | Nit | Safari keyed on its first three digits. | Its whole major. | fca32b3 |
| 33 | Tests | The descriptor walk was tested on Linux only. | The proof runs the agent's tests on both real Macs, and its archive check on the real runtime under Python 3.9. | b910d54 |

Accepted: a share mounted over a user's whole home passes the volume check (reads stay by descriptor; measuring from
`/Users` depends on firmlink behaviour unproven here); jobs aren't re-checked for a Mac at approval or dispatch (needs one
agent key to start reporting as a Mac; a Mac's LaunchDaemon runs only `report`); `install.sh` prints the runtime hash
without comparing it (the server checks it against the signed release before serving it); each user's apps share one
entry budget (it fails safe, as partial).
