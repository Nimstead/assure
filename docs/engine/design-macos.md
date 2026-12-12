# The macOS slice

How the engine judges a Mac. Code: `api/src/nimstead/engine/evaluate.py` (`_evaluate_macos`), `collection.py` (`mac_installs`),
`api/src/nimstead/apple.py` and `macapps.py`. Why: DECISIONS 180–185. Plan: `tasks/plan-macos.md`.

## What a Mac sends

The agent's `collect_macos` sends `ecosystem` `macOS`, facts (`os_id` `macos`, `os_version_id`, `os_build`,
`os_version_extra`, `arch`) and three sources:

| Source | Row | Judged as |
|---|---|---|
| `sw_vers` | `Apple` `macOS <major>` at the version `sw_vers` gives | Family `macos`, against that line's Apple rows |
| `safari` | `Apple` `Safari` at Safari's `CFBundleShortVersionString` | Its own line, `Safari <major>` |
| `mac_apps` | `MacApp` per curated bundle: identifier and version | Family `app`, against `MacApp` rows for its key |

## Verdicts

| Check | Vulnerable | Not vulnerable | Undetermined |
|---|---|---|---|
| A macOS CVE | The version is in the CVE's range | Outside it | `sw_vers` failed or wasn't read; the major is past end of support (`end-of-life`); a beta build would read outside it (`beta-build`) |
| A Safari CVE | In range on Safari's line | Outside it | `safari` failed; the CVE is already open on the macOS row (`on-os-row`: one update fixes both) |
| End of support (`EOL:macos-<major>`) | endoflife.date says the major ended | It hasn't | No cycle data (`eol-unknown`) |
| A curated app's CVE | Its normalised version is in range | Outside it, or the app isn't installed and `mac_apps` was read in full | Version unreadable (`comparable=false`); `mac_apps` partial or failed |

Grading: a range from Apple's CSAF document can give a confirmed verdict. One from SOFA's list alone is at most
*reasonable*, since SOFA is a third party's index of Apple's pages.

A Background Security Improvement (`os_version_extra` "(a)") orders after its base release and before the next
(`apple_cmp`). It fixes its own base release only: the next release reopens the range, until the release that carries
the fix for everyone. Until SOFA names that release, the range stays open from the next release: never clean.

## Closing

A Mac finding closes the way any other in the slice does: on a verdict that proves the CVE absent from a report read in
full. An upgrade within a major closes the CVEs it fixed. An upgrade to another major closes the old line's findings as
`removed` (product-level not applicable), its end-of-support finding included. An app that was uninstalled closes its
findings the same way, but only if `mac_apps` was read in full. A Mac that stops reporting closes nothing.

## What isn't judged

- Settings (FileVault, the firewall, Gatekeeper, SIP).
- Apps outside the curated list: inventory only, never a guessed match.
- An older Safari line: Apple patches only the newest, so an older line is in effect unsupported. It isn't reported as
  such yet.
- Remediation: every Mac is refused with the words in `remediate.MAC_REFUSAL`, and findings carry them as `refusal`.

## Proof

- `sandbox/macos_oracle.py`: for each of 101 recorded releases of macOS 14, 15, 26, 27 and Safari 18, 26, 27, the open
  CVEs equal what later releases of that line fixed (Apple's CSAF list, else SOFA's). 22 releases checked against
  Apple's own pages.
- `sandbox/macos_proof.py` on GitHub's hosted Macs (arm64 and Intel): install and LaunchDaemon (`install`); the live
  feed, the runner's own build, a planted older release and the update that closes it, and two old apps (`proof`).
