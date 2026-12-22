# Evidence responses and pack format

Evidence APIs return either JSON lookup/report data or a signed ZIP. These fields describe the current source contract. They do not certify compliance with a named framework.

## Endpoint responses

| Endpoint | Result |
| --- | --- |
| `GET /api/evidence/public-key` | Public JSON with `pem`, `slh_pem` (when packs are co-signed with SLH-DSA), `fingerprint_sha256` (of both keys then), `fingerprint_ed25519_sha256` (the Ed25519 key's alone, for `nimstead-evidence/1` packs), and `verifier_sha256` strings, `quantum_safe` (true when packs are co-signed), and `quantum_safe_reason` (why not, or null). No session required |
| `GET /api/evidence/verify.py` | Python verifier source, media type `text/x-python` |
| `GET /api/evidence/ledger` | JSON with `problems` (string array), `entries` (ledger-record array), and `total` (matching count before the limit) |
| `GET /api/evidence/report` | Report JSON; `ledger.entries` is an integer count in both summary modes |
| `GET /api/evidence/pack` | `application/zip` attachment. Returns HTTP 409 if integrity checks refuse signing |

The report text describes stored observations and recorded resolutions. Advisory changes can resolve a finding without a package update. The signed basis states this limit.

The report and pack accept `days` from 1 through 730, default 90. The report also accepts `summary`, default false. With `summary=true`, it omits `assets` and `findings`; it retains metrics and controls.

The ledger accepts `limit` from 1 through 1,000, default 100. Its optional `group` is `decisions`, `fixes`, `detections`, or `access`. Entries are newest first. Organisation session/read-token requirements are in [HTTP API reference](http-api.md).

## ZIP members

| File | Contents |
| --- | --- |
| `pack.json` | Exact UTF-8 JSON bytes covered by the signature |
| `pack.sig` | Base64 Ed25519 signature over `pack.json` |
| `public_key.pem` | Signing public key in PEM SubjectPublicKeyInfo form |
| `pack.slh-dsa.sig` | Format 2 only. Base64 SLH-DSA-SHA2-192s signature over `pack.json` (pure mode, empty context) |
| `public_key_slh-dsa.pem` | Format 2 only. SLH-DSA-SHA2-192s public key in PEM SubjectPublicKeyInfo form |
| `README.txt` | Verification instructions and the signing-key fingerprint |

The fingerprint is the SHA-256 of the raw 32-byte Ed25519 public key followed, for format 2, by the raw 48-byte SLH-DSA public key. One value pins both keys.

The ZIP does not contain a trusted verifier. Obtain the verifier and expected fingerprint through a separate trusted source. A key inside the ZIP is not its own trust anchor.

## Pack and report root fields

| Field | Type and meaning |
| --- | --- |
| `format` | `nimstead-evidence/2` (signed with Ed25519 and SLH-DSA-SHA2-192s) or `nimstead-evidence/1` (Ed25519 only) |
| `organisation`, `organisation_id` | Organisation name and stable identifier strings |
| `organisation_created` | UTC timestamp string identifying organisation creation |
| `verified_domains` | Sorted strings from verified SSO domains and verified external-target hostnames |
| `generated_at` | UTC timestamp string for report generation |
| `period` | Object with inclusive `from` and `to` UTC timestamp strings |
| `basis` | Text describing the inventory, matching, timing, and signing basis |
| `sla_days` | Current priority-to-deadline mapping, in days |
| `sla_changes` | Period policy-change records: `ts`, `by`, and `sla_days` |
| `metrics` | Counts and timing values defined below |
| `controls` | Framework/control assessment records defined below |
| `forward_only_changes` | Winget job records updated in the period, excluding planned/cancelled jobs |
| `assets` | Current organisation asset records, not a historical inventory snapshot; devices with no agent are left out. Omitted by `summary=true` |
| `findings` | Finding review records defined below. Omitted by `summary=true` |
| `ledger` | Period entries/count and head information, with endpoint-specific differences below |
| `earlier_keys` | Signed pack only. PEM public keys of older Vault signing-key versions, oldest first; empty without a rotation. Versions below the transit key's `min_decryption_version` are left out, so raising it retires a leaked key |

Asset records contain `hostname`, `os`, and `last_seen` strings. Forward-only job records contain `job`, `host`, `summary`, `approved_by`, `status`, and `updated`. The approver can be absent.

A finding resolved before the review period is excluded. Findings without a lifecycle ledger record are excluded from review rows and counted separately. The report uses recorded lifecycle times; it does not use an invented resolution time.

## Finding review fields

| Field | Type and meaning |
| --- | --- |
| `vuln_id`, `package`, `host`, `priority` | Vulnerability, package, host, and priority strings. `host` is `device` for a device with no agent, whose address can be personal data |
| `cvss` | Numeric score or `null` |
| `kev` | Boolean known-exploitation flag |
| `status` | Current stored finding status. Use `resolved_at` for resolution within the selected period |
| `first_seen` | Naive UTC timestamp string from the lifecycle ledger: the first `finding_opened`, or the latest `finding_reopened` after a regression (DECISIONS 137) |
| `resolved_at` | Naive UTC timestamp string, or `null` if not resolved by the period end |
| `released` | Date string (`YYYY-MM-DD`), or `null` where none is read: the day the vendor released the fix the machine lacks. Stored on the finding by the hourly re-match. Windows and Microsoft products: the day Microsoft first published the CVE, from its own revision history (Microsoft 365 Apps and Office LTSC: the date of the monthly release that listed the fix). macOS and Safari: the release that first carried the fix, or the Background Security Improvement posted before it. Ubuntu, Debian and Rocky Linux: the earliest security notice (USN, DSA, DLA, RLSA) for that release of the distribution that names the CVE and fixes a version of the package newer than the one installed. `null` for AlmaLinux and Alpine, which publish no date Assure has been able to check, and for application packages |
| `fix_seen` | Timestamp, or `null`: the moment Assure first held a fix for the finding, where that is not its detection. Later than `first_seen`: a fix arrived for a finding watched with no fixed version. On an earlier day than `first_seen`: no vendor release date is read, and this server had held the fix since then, before the machine was first seen (not used for Debian or Ubuntu; dropped if the vendor later names another fixed version). Written once: a fix that leaves a feed and returns doesn't move it, though it is cleared when the host installs another version and nothing fixes that. `null` for a finding first held together with its fix on the day it was seen |
| `vendor_severity` | The vendor's own rating of the fix, lower case, or `null` where none is read: Microsoft's (`critical`, `important`, `moderate`, `low`), AlmaLinux's and Rocky Linux's (the same words), Ubuntu's priority (`critical`, `high`, `medium`, `low`, `negligible`) or Debian's urgency (`high`, `medium`, `low`, `unimportant`). A word outside these, such as Debian's "not yet assigned", is `null`. Apple and Alpine publish none |
| `ce_scope` | `vendor`, `cvss`, `kev`, `unrated`, or `null`: why the finding is in Cyber Essentials' scope, the first of the scheme's tests that holds. `vendor`: its vendor rates it `critical`, `important` or `high`. `cvss`: a CVSS base score of 7 or more. `kev`: known exploited, Assure's addition. `unrated`: an update with neither a vendor rating nor a score held. `null` for a finding the 14-day count leaves out |
| `days_open` | Number rounded to one decimal; first detection to resolution or period end |
| `ce_clock` | `release`, `fix_seen`, `detection`, or `null`: which date started Cyber Essentials' 14 days for this finding. `release` is the `released` date. `fix_seen` is the moment Assure first held a fix: one that arrived for a finding it had watched with none, used where the vendor gives no release date or gives one later than that moment's day; or one this server had held since a day before the machine was first seen, used only where no vendor release date is read. `detection` is `first_seen`, used where neither is held, where the finding came back after a fix, or where the held date is later than the first detection of a finding that always had a fix. `null` for a finding the 14-day count leaves out: out of scope, accepted, or an end-of-support finding, which the control counts separately |
| `sla_days` | Deadline in force at first detection, in days |
| `within_sla` | Boolean comparison of elapsed time with that deadline |

Current deadline keys are `fix-now`, `next`, `planned`, and `low`. Defaults are 14, 30, 90, and 180 days respectively. Organisation policy can override them. The finding row uses the policy recorded at first detection, not the current mapping.

A currently resolved finding can have `resolved_at: null` when its resolution is later than the selected period end. Do not use `status` alone to reconstruct historical state.

## Metrics

All metrics are integer counts except `mttr_days`.

| Field | Meaning |
| --- | --- |
| `resolved` | Included findings resolved by the period end |
| `resolved_within_sla` | Those resolutions within their original policy deadline |
| `overdue_open` | Included open findings beyond their original deadline |
| `ce_in_scope_resolved` | Resolved findings in Cyber Essentials' scope: the vendor rates the fix critical or high (`ce_vendor_rated`), CVSS at least 7, KEV membership, or an update with neither a rating nor a score held (`ce_unscored`) |
| `ce_in_scope_resolved_in_14d` | Those findings resolved within 14 days of the date their `ce_clock` names: by whole UTC days from a release date (a fix on the 14th day after it is within), by elapsed time from a detection |
| `ce_in_scope_overdue` | In-scope open findings more than 14 days past that date at the period end, with a fix known (`ce_open_no_fix` counts the rest) |
| `ce_open_no_fix` | In-scope open findings more than 14 days past that date for which neither a fixed version nor a release date is held, so they are not counted in `ce_in_scope_overdue`. It means no fix known to Nimstead, not that none exists. A finding that has held a fix for what the host still has installed is not counted here either: a fix that drops out of a vendor's feed is no excuse. A setting, exposure, driver or end-of-support finding is never counted here. Once a fix appears, the finding is counted from that fix's release date, or from the day Assure first saw the fix where the vendor gives no date (`ce_from_fix_seen`) |
| `ce_unsupported_open` | Open end-of-support findings whose support has ended: unsupported software on a machine. Any makes the Cyber Essentials control not met. Support that is only ending and a Windows machine enrolled in Extended Security Updates are not counted; an accepted finding is counted in `ce_unsupported_accepted` |
| `ce_unsupported_accepted` | End-of-support findings whose support has ended and whose risk has been accepted. Any makes the control not met, as an open one does: the scheme has no allowance for accepting unsupported software, only for moving it to a sub-set with no internet access, which Assure cannot see |
| `ce_auto_update_off` | Machines with automatic updates off: the findings `CFG:windows-update-off` (a Windows policy) and `CFG:automatic-updates-off` (Linux and macOS, agent 0.16.0), open or accepted at the period's end. The control's sentence names them. The scheme asks for automatic updates "where possible", so the count does not change the control's status. A machine that is not counted is not proved to have them on: see [automatic updates](findings.md#automatic-updates) |
| `ce_from_release` | In-scope findings, resolved in the period or open, counted from the vendor's release date |
| `ce_from_fix_seen` | In-scope findings, resolved in the period or open, counted from the moment Assure first held a fix (`ce_clock` `fix_seen`): one arriving for a finding it had watched with none, or one this server held before the machine was first seen where no vendor release date is read |
| `ce_from_detection` | In-scope findings, resolved in the period or open, counted from first detection |
| `ce_vendor_rated` | In-scope findings, resolved in the period or open, that are in scope by the scheme's first test: their vendor rates the fix `critical`, `important` or `high` |
| `ce_unscored` | In-scope findings, resolved in the period or open, that are in scope only because neither a vendor rating nor a CVSS score is held and they aren't known exploited. A finding its vendor rates below high is not counted here: it is in scope only by a score of 7 or more. End-of-support, setting, driver and exposure findings are never in scope for this reason |
| `ce_by_platform` | An object: for each platform with a finding in Cyber Essentials' scope, `in_scope`, `from_release`, `from_fix_seen` and `from_detection`. The platforms are Windows, Microsoft products, macOS, Windows apps, Mac apps, each Linux distribution by name, Application packages (PyPI, npm, Maven and the like) and Settings and exposures. Each platform's three counts sum to its `in_scope`, and each count summed over the platforms equals the metric of the same name |
| `critical_overdue_30d` | Open findings with KEV membership or CVSS at least 9, more than 30 days past the vendor's release date where one is held (whole UTC days) or past first detection where none is |
| `critical_from_release` | Open findings with KEV membership or CVSS at least 9 counted from the vendor's release date |
| `critical_from_fix_seen` | Open findings with KEV membership or CVSS at least 9 counted from the moment a fix was first held, as `ce_from_fix_seen` |
| `critical_from_detection` | Open findings with KEV membership or CVSS at least 9 counted from first detection |
| `findings_without_ledger_record` | Candidate findings with no recorded opening event |
| `assets` | Current organisation asset count: machines, applications and external targets, as on the Assets page |
| `network_devices` | Devices with no agent that a network check has looked at, counted apart from `assets` |
| `assets_reporting` | Assets whose latest report is within the period or later than its end |
| `assets_silent_now` | Host assets whose latest report precedes the period end by more than 14 hours |
| `mttr_days` | Mean days to resolution, rounded to one decimal; `null` when no included findings were resolved |
| `changes` | Jobs updated within the period whose current status is neither planned nor cancelled |
| `changes_authorised` | Those jobs with an approver recorded |
| `changes_self_approved` | Those jobs whose approver is also their creator |
| `forward_only_changes` | Number of included winget job records |
| `sla_changes` | Number of deadline-policy changes in the period |

Metric names alone do not establish an independent approval or a historical asset snapshot. For example, `assets_silent_now` uses the requested period end as its cutoff.

## Control records

Each record has `framework`, `control`, `requirement`, `status`, and `evidence` strings. Some also have an integer `exceptions` count.

`status` is `met`, `not_met`, or `no_activity`. A passing timeliness check with no qualifying activity is `no_activity`. A failing condition remains `not_met`. Other controls have their own conditions. The accompanying evidence text and exception count remain part of the result.

These are Assure's computed indicators. Read the declared basis and time window before using them in a wider review.

Inventory indicators use current asset report timestamps in or after the selected period. They do not establish complete collection or an actual scan within that period. Change authorization counts jobs with a recorded approver. It does not establish execution, health checks, rollback, or independent approval.

### UK Cyber Essentials and PCI DSS 6.3.3: which date the count starts from

Priority deadlines, `overdue_open`, `mttr_days` and every other control count from first detection. Two controls count from the vendor's release date where one is held.

| Rule | How the pack applies it |
| --- | --- |
| Start date | The finding's `released` date, where one is read. A release date later than the first detection is used only where Assure watched the finding with no fix until that fix arrived; where a fix arrived and the vendor gives no date, the moment Assure first saw it. Detection (`first_seen`, the finding's first detection or its return) otherwise: where no date is read, where the finding came back after a fix, or where the date is later than the first detection of a finding that always had a fix. `ce_clock` on each row says which |
| Counting from a release | Whole UTC days. A fix on the 14th day after the release date is within 14 days; the next day is late. PCI DSS 6.3.3 counts 30 days the same way |
| Where a release date comes from | Only from a source checked against the vendor's own record. Windows and Microsoft products: the day Microsoft first published the CVE, from its revision history (Microsoft 365 Apps and Office LTSC: the monthly release that listed the fix, which can be a few days from the build's own day). macOS and Safari: the release that first carried the fix, or the Background Security Improvement posted before it. Ubuntu, Debian, Rocky Linux and SUSE: the earliest security notice (USN, DSA, DLA, RLSA, SUSE-SU) for that release that names the CVE and fixes a version newer than the one installed. Not read: AlmaLinux (the public feed gives its notices Red Hat's day, which failed the check), Alpine (it publishes no notices), fixes a distribution shipped with no notice, application packages and third-party apps. Those findings count from the day this server first held the fix, where that is before the machine was first seen (the fix can't be newer than that day, so the count is never early); otherwise from detection. Debian's and Ubuntu's undated fixes always count from detection: their trackers name a fix before a stable machine can install it. `ce_by_platform` says how many |
| Cyber Essentials scope | The scheme's three tests, in its order: the vendor rates the fix critical or high (Microsoft's Critical and Important, Ubuntu's, Debian's, AlmaLinux's and Rocky Linux's ratings are read); CVSS 7 or more, whatever a lower vendor rating says; or an update with neither a rating nor a score held (`ce_unscored`). Known exploited findings are in as well, which is Assure's addition to the scheme. `ce_scope` on each row says which |
| No fix known | An open in-scope update with no fixed version held is not counted as past 14 days. `ce_open_no_fix` counts those. When a fix later appears, the 14 days start at that fix's release date, or at the moment Assure first saw the fix where the vendor gives no date: the finding is not late for the time nothing could be installed |
| Unsupported software | Any end-of-support finding whose support has ended makes the Cyber Essentials control `not_met`, open (`ce_unsupported_open`) or with its risk accepted (`ce_unsupported_accepted`). The scheme's one allowance is a sub-set with no internet access, which Assure cannot see, so an organisation that has cut such a machine off will still read `not_met` |

The Cyber Essentials requirement text names the version of NCSC's *Requirements for IT Infrastructure* it was written against. The control is Assure's count of what it reads. It is not the result of a Cyber Essentials or Cyber Essentials Plus assessment, and an assessor's own scan can find things Assure does not read.

## Ledger variants

Ledger entry records contain `seq` (integer), `ts`, `kind`, `subject`, `prev_hash`, `hash` (strings), and `data` (event-specific JSON). Entries in a pack are oldest first.

| Context | `ledger` fields |
| --- | --- |
| Signed pack | `entries` array, `head_hash`, `chain_head`, `checkpoints`, `quantum_safe_from` |
| Report, either summary mode | `entries` integer count and `head_hash` only |

`quantum_safe_from` is the `seq` of the earliest checkpoint that also carries an SLH-DSA-SHA2-192s signature (`slh_sig`, added to each UTC day's first checkpoint), or `null`: from there back to the start, the chain is pinned by a signature a quantum computer can't forge.

`head_hash` identifies the last entry in the selected period, or 64 zeroes for an empty period. `chain_head` identifies the latest whole-chain `seq` and `hash` at generation, which can be outside the period.

When `ledger.chain_head.seq` is present, the offline verifier rejects a valid signed checkpoint whose sequence exceeds it. This detects removal of newer entries, even when the exported period contains an intact older slice. Checkpoints outside that period can still be valid if they do not exceed the whole-chain head.

S3 checkpoint loading lists every page on each call. Each checkpoint object is fetched once per process and then cached by bucket/key. The full chain check retains entry hashes only at checkpoint positions.

Each checkpoint contains `org_id`, `seq`, `hash`, `ts`, and `sig`. Its base64 signature covers canonical JSON of the first four fields. Each UTC day's first checkpoint, when the server has an SLH-DSA key, also has `slh_sig`, an SLH-DSA-SHA2-192s signature over the same bytes (or the day's next checkpoint, if an older server wrote the first). Where `slh_sig` is present it must verify. The full chain check and the offline verifier also report days after the first composite checkpoint with no checkpoint carrying `slh_sig`, which shows them stripped out. A checkpoint co-signed by an SLH-DSA key rotated out of Vault verifies under one of `earlier_slh_keys`, which the verifier trusts only when the pack's own SLH-DSA signature verifies. Checkpoints can cover history outside the pack's selected period. A checkpoint signed before a Vault key rotation verifies under one of `earlier_keys`; the pack's own signature, checked against the pinned fingerprint, vouches for that list.

See [verify an evidence pack](../how-to/verify-evidence.md) for the procedure and [evidence trust](../explanation/evidence-trust.md) for the limits.

The public-key endpoint can create a missing local signing key or call the configured key backend. Retrieval can therefore have side effects or fail. The ZIP route can write a checkpoint before a later refusal.
