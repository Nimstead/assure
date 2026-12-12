# Spec: macOS — Macs in the fleet, found vulnerable the same way Linux and Windows are (V1)

Status: **approved 2026-12-11** (written on `/agent-skills:spec` "implement/improve the number one thing that is holding
this back from being an industry leading product"). Follows the post-quantum phase (0.17). Plan and tasks come after
approval: the owner took every open question's recommendation. Plan: `tasks/plan-macos.md`, tasks: `tasks/todo-macos.md`. DECISIONS from 180. Would ship as 0.18.0 with agent 0.14.0.

## Objective

**The gap, and why it is the number one.** Nimstead's primary users are IT leads on small teams and MSPs (PRODUCT.md).
Their fleets are Windows and Linux servers *and laptops*, and in small companies a large share of those laptops are Macs.
Nimstead today cannot see a Mac at all: the agent has `collect_linux` and `collect_windows`, `install.sh` and
`install.ps1`, and nothing for Darwin. Every product a buyer would compare it with covers macOS: Tenable, Qualys, Rapid7,
CrowdStrike Spotlight, and in the SMB/MSP tier Action1, Automox, NinjaOne and Fleet.

So a buyer who likes Nimstead still has to buy a second product for the Macs, and the promise "one self-hosted product
that finds what's vulnerable, says which few fixes matter, and proves it to an auditor" breaks. Fix first can't rank what
it can't see, Progress undercounts, and an evidence pack that silently leaves out a third of the endpoints fails
Product Principle 3 ("nothing is hidden to make a number look better").

The other gaps STATUS lists are narrower. Windows app breadth was closed by the owner's rule (DECISIONS 115).
Agentless scanning, full CIS/STIG and cloud KMS each deepen something that already exists. A pentest, a stable channel and
customers are the owner's to do, not code (see "Not this spec" below). macOS is the only gap that takes away a whole class
of machine the primary user owns.

**Who.** The IT lead or MSP technician with a mixed fleet who wants the Macs on the same Fix first, Findings, Progress,
tickets and evidence pack as everything else. The auditor who asks "are the laptops patched?" and must not be told
"we don't scan those".

**What sets ours apart** (the promises the rest of Nimstead keeps, carried to macOS):
1. **The vendor's own word decides.** A macOS finding exists because Apple's security content for a release says that
   release fixed the CVE, and the Mac's own `sw_vers` says it runs an older build in the same major version. No fuzzy
   matching, no CPE guessing for the OS.
2. **Undetermined is said, never "clean".** A Mac whose version can't be read, or a major version the feed doesn't
   cover, gets *undetermined* with the reason, and is never shown as clean.
3. **Fixed only when the next inventory proves it.** Same as everywhere: an update closes findings only when the Mac
   reports the new build.
4. **Out of support is a finding.** A Mac on a macOS major version Apple has stopped patching gets an end-of-support
   finding, as Linux releases do.

### User stories and acceptance
- **M1.** As an IT lead, I install the agent on a Mac with one command from the Assets page (`curl … | sudo sh`, as on
  Linux). It enrols, reports within a minute, and reports again every 6 hours from a LaunchDaemon, as root, with nobody
  signed in.
- **M2.** The Mac shows on Assets as "macOS 15.5 (24F74), arm64" with its owner and criticality. Its drawer and scan
  report show the macOS check's verdict, confidence and evidence ("sw_vers: ProductVersion 15.5, BuildVersion 24F74;
  Apple's security content for macOS Sequoia 15.6 lists 87 CVEs").
- **M3.** Each CVE Apple fixed in a later release of the Mac's major version is a finding, ranked like any other
  (KEV, EPSS, CVSS, criticality). Fix first groups them into one upgrade: "macOS Sequoia 15.5 → 15.7.3 fixes 212
  vulnerabilities on 14 Macs, 3 known exploited".
- **M4.** Rapid Security Responses / Background Security Improvements are read (`ProductVersionExtra`, e.g. `(a)`) and
  count as the fix they ship.
- **M5.** Safari is checked against Apple's own security content, as a second Apple product, read from
  `/Applications/Safari.app`.
- **M6.** A Mac on an unsupported major version (Apple's security content no longer lists it) gets one end-of-support
  finding that says which version it runs and the oldest one Apple still patches.
- **M7.** Third-party apps already in the curated Windows map that also ship for Mac (Chrome, Firefox, Zoom, Slack, VS
  Code and the like) are matched by exact bundle identifier and `CFBundleShortVersionString` from each app's
  `Info.plist`, using the same advisories, only where NVD's configuration doesn't restrict the CVE to another platform.
  Each app finding says how its rule was proven, as Windows app findings do (W13).
- **M8.** A remediation plan that includes a Mac is refused for that Mac with words: "Nimstead doesn't update macOS yet.
  Update with Software Update or your MDM; the next report closes these findings." Nothing runs on the Mac. (Review item 25: a
  Mac app's finding names the app's own updater instead of Software Update.)
- **M9.** The Macs appear everywhere findings do: Findings, Fix first, Progress, owners, tickets and the evidence pack,
  with no screen special-cased beyond the OS name and icon.

## Scope

**In V1:** agent collection on every macOS major version the feed lists, at least the three Apple patched in 2026 (Intel and Apple Silicon), install, enrol, LaunchDaemon
schedule, self-update and uninstall; an Apple advisory feed; an engine slice `macos` with verdicts for the OS and
Safari; end of support; curated apps by bundle identifier (M7); the refusal in M8; docs and the real-Mac proof.

**Not this spec** (the owner's, not code): promoting a release to stable, an independent pentest, finding the first real
customers. They may matter as much as macOS commercially. They are listed so this spec doesn't pretend to cover them.

## Out of scope (deferred to V2)
- **Fixing Macs.** `softwareupdate` can't install OS updates unattended on Apple Silicon without a volume owner's
  credentials; Apple's supported path is MDM. An MDM connector (Jamf, Kandji, Intune, Apple's declarative device
  management) is its own spec. No rollback exists for a macOS update, so the trust ladder would need its own rules.
- **Homebrew and MacPorts packages.** OSV has no Homebrew ecosystem; matching by formula name would be guessing.
- **Microsoft apps for Mac** (Office, Edge, Teams via MSRC's Mac products). Next after V1, reusing `msproducts.py`.
- **Settings and hardening facts** (FileVault, Gatekeeper, SIP, firewall, auto-update settings) and CIS macOS benchmark.
- **Attack paths on macOS.**
- **iOS and iPadOS.** Needs MDM.
- **Major versions Apple no longer patches** get end of support only, no CVE matching.

## Assumptions (correct any now)
1. Macs are reached by an agent, like Linux and Windows. No agentless macOS scan.
2. The agent stays one stdlib-only Python file. macOS ships no Python without Xcode's Command Line Tools, so the installer
   fetches a pinned, hash-checked Python runtime, as `agent/windows-runtime.json` does for Windows (open question 1).
3. The primary source is Apple's security content pages. SOFA (MacAdmins Open Source, Apache-2.0,
   `sofafeed.macadmins.io/v1/macos_data_feed.json`) is the machine-readable index of those pages: release, build,
   CVEs, KEV flag, and the link to Apple's page (open question 2).
4. Real-Mac proof runs on GitHub Actions' hosted macOS runners (real Apple hardware, both architectures) since this
   Windows machine can't legally run a macOS VM; an owner's Mac is optional extra proof (open question 3).
5. One migration at most (if the feed needs a table of its own); findings, assets and the engine's verdicts reuse
   existing tables.

## Tech stack
Unchanged: agent is one Python file, stdlib only; API is Python 3.14, FastAPI, SQLAlchemy, Alembic; web is React 19,
TanStack, Tailwind, Vitest, Playwright with axe. No new dependency. On the Mac the agent calls only Apple's own tools:
`sw_vers`, `uname -m`, `sysctl`, `plistlib` (stdlib) on `Info.plist` files, `launchctl`.

## Commands
```
API + agent tests:  (cd api && uv run ruff check src tests ../agent ../sandbox ../scripts && PYTHONUTF8=1 uv run pytest -q)
Web:                (cd web && npm test && npx tsc --noEmit && npm run build && npm run e2e)
Docs checks:        (cd api && PYTHONUTF8=1 uv run python ../scripts/check_docs.py && uv run python ../scripts/export_api_docs.py --check)
Feed, real data:    (cd api && uv run nimstead feeds update --only apple)
Real-Mac proof:     gh workflow run macos-proof.yml --ref <branch>     # macos-15 (arm64) and macos-15-intel runners
Performance:        (cd api && uv run python ../sandbox/perf.py --assets 1000 --macs 300)
```

## Project structure (what this phase touches)
```
agent/nimstead_agent.py               → collect_macos, macOS install/schedule (LaunchDaemon)/uninstall, AGENT_VERSION 0.14.0
agent/macos-runtime.json (new)        → pinned Python runtime URLs and SHA-256 per architecture
api/src/nimstead/feeds.py             → sync_apple (SOFA index, Apple pages as the source of record)
api/src/nimstead/macapps.py (new)     → bundle identifier → curated product, reusing winapps' CPEs and advisories
api/src/nimstead/engine/              → `macos` slice: OS, Safari, end of support, curated apps
api/src/nimstead/app.py               → install.sh for Darwin, inventory body, M8 refusal
api/src/nimstead/remediate.py         → refuse macOS targets with the M8 words
api/src/nimstead/lifecycle.py         → macOS end of support
api/tests/test_agent_macos.py, test_feeds_apple.py, test_engine_macos.py, test_macapps.py (new)
web/src/ (OS name, icon, install command tab), e2e
.github/workflows/macos-proof.yml (new), sandbox/macos_proof.py (new)
docs/install.md, docs/how-to, docs/reference, docs/engine, README.md, CHANGELOG.md, STATUS.md, DECISIONS.md
```

## Code style
Follow the file you are in. Agent parsers do no I/O and are tested on recorded output; a fact that couldn't be read is
`None`, never empty, and carries its reason:
```python
def parse_sw_vers(text: str) -> dict | None:
    """ProductVersion, BuildVersion and ProductVersionExtra from `sw_vers` output, or None when the output has no
    ProductVersion: a Mac whose version we couldn't read is undetermined, never clean."""
```

## Testing strategy
- **Agent unit tests** on recorded `sw_vers`, `uname -m` and `Info.plist` files from every major version in scope on both
  architectures: RSR suffixes, beta builds (`24A5264n`), missing keys, a binary plist, a hostile `Info.plist` (huge,
  symlinked, a version with control characters), an app bundle symlinked out of `/Applications`, per-user apps in
  `~/Applications`.
- **Feed tests** on recorded SOFA JSON and Apple pages: a release listing CVEs, an RSR, a release with no CVEs, a
  withdrawn entry, a malformed feed rejected whole (last good data kept, the run marked failed), a CVE SOFA lists that
  Apple's page doesn't (Apple wins).
- **Engine tests:** each verdict (vulnerable, not vulnerable, not applicable, undetermined, not run) with its reason;
  a build between two releases; RSR applied; a major version the feed lacks → undetermined; end of support; agents
  older than 0.14.0 never sent as Macs.
- **Matching oracle:** for every release in the feed of each major version in scope, the CVEs open on build N equal the union of CVEs Apple
  lists for releases after N in that major version. Checked against Apple's own pages for at least 3 releases per major
  version, by script.
- **API tests:** install.sh on Darwin, enrol, inventory, findings open and close only on the next inventory, remediation
  refused for Macs with the M8 words, tenant isolation unchanged.
- **Web unit and e2e:** a Mac on Assets, its drawer, a macOS upgrade on Fix first; axe clean at 1440 and 375, both themes.
- **Real proof** (`macos-proof.yml`): see success criteria.
- **Review:** an independent code review and a security audit of the branch; every finding fixed with a test that fails
  first.

## Boundaries
- **Always:** treat every `Info.plist` and bundle on the Mac as hostile (regular files only, no symlinks followed out of
  the app folders, bytes capped, parsed with `plistlib` and never executed); verify the runtime download's SHA-256 before
  running it; keep the Linux and Windows paths byte-identical in behaviour (their tests must not change); check the
  branch right before each commit (shared checkout); run the docs checks before pushing.
- **Ask first:** approving the `release` environment gate; any paid runner, Apple Developer account or notarisation;
  using the owner's own Mac; adding a table beyond the one in assumption 5.
- **Never:** run `softwareupdate --install` or change anything on a Mac (V1 is read-only on macOS); match the OS or apps
  by fuzzy name; call a Mac clean when its version or the feed was missing; ship a runtime that isn't hash-pinned.

## Success criteria
1. On GitHub's `macos-15` (arm64) and `macos-15-intel` runners, the real agent installs with the documented command
   against a real server in the job, enrols, reports, and its LaunchDaemon is loaded and runs as root. Uninstall leaves
   nothing behind (`launchctl print`, file list). Results in `sandbox/last_run_macos_*.json`.
2. On those runners the findings Nimstead opens for the runner's own build equal, CVE for CVE, the CVEs Apple's
   security content lists for later releases of that major version. Any difference is explained in the run file, none
   unexplained.
3. The matching oracle passes for every release in the feed of each major version in scope.
4. A Mac reporting an older build has its findings open; the same Mac reporting the newer build has them closed by
   that inventory, and only by it (unit + API test; no real downgrade).
5. A plan touching a Mac is refused with the M8 words and nothing is sent to the agent.
6. `perf.py` at 1,000 hosts with 300 Macs: ingest median and hourly re-match within the existing gates.
7. Linux and Windows suites, the real-host replay (`sandbox/engine_replay.py`) and e2e pass unchanged.
8. Docs: install, how-to, reference and engine pages for macOS; README's opening line says Linux, Windows **and macOS**;
   STATUS lists what was proven where and what wasn't.

## Open questions (each with a recommendation; the owner decides)
1. **Python on the Mac.** (a) Pinned, hash-checked standalone CPython build downloaded by the installer into
   `/Library/Application Support/Nimstead/runtime` (mirrors Windows; no system change; files fetched by `curl` carry no
   quarantine flag, so Gatekeeper doesn't block them). (b) Require Xcode Command Line Tools' `/usr/bin/python3` (3.9,
   ships with many IT-managed Macs, but not all, and prompts a GUI install when missing). (c) python.org's signed
   installer (system-wide framework, heavier). **Recommend (a)**, falling back to (b) when the download is blocked.
2. **Advisory source.** (a) SOFA as the index, each release cross-checked against the Apple page it links to, Apple
   winning on any difference. (b) Parse Apple's pages directly (no third-party dependency, but scraping HTML that Apple
   reshapes). (c) NVD's `apple:macos` CPE ranges (lags, and ranges are often wrong). **Recommend (a).**
3. **Real-Mac proof.** GitHub's hosted macOS runners are free for public repositories and real Apple hardware.
   **Recommend** them as the proof, plus the owner's Mac if one exists (say so).
4. **Curated apps in V1 (M7).** They are most of what an MSP patches on a Mac, but each needs proof on a real Mac.
   **Recommend** V1 ships the apps already in the Windows map that resolve by bundle identifier, labelled by evidence
   like W13; apps not proven say "matched by bundle identifier only".
5. **macOS minimum.** **Recommend** CVE matching for every major version Apple's security content still lists (read from the feed, not hard-coded), end of support for anything older. Which versions those are today is checked against Apple's pages in the plan, not assumed here.
