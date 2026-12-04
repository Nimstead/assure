# Release key reference

Assure release manifests carry two signatures over the same bytes: Ed25519, and SLH-DSA-SHA2-192s, which a quantum computer can't forge. The pinned verification keys are raw public-key bytes encoded as hexadecimal text, not SHA-256 fingerprints.

## Ed25519 keys

| Role | Pinned public key | Private-key custody |
| --- | --- | --- |
| Primary | `a91fa6539c6c2593009fc71b1c1fba341b5685ba7bc97c127c068b1d732b21d2` | `NIMSTEAD_RELEASE_KEY` in the GitHub `release` environment |
| Backup | `2438f2ccebab5bf26edf9e21a8aa8f09abd1861f52fbe0d6641b28b90f8b0e5a` | Offline in the owner's password manager |

## SLH-DSA keys

Agent 0.13.0 (Assure 0.17.0) checks SLH-DSA-SHA2-192s signatures and pins these keys in `RELEASE_KEYS_SLH`. They were generated outside the repository on 2026-12-04.

| Role | Pinned public key | Private-key custody |
| --- | --- | --- |
| Primary | `1b0b118c0a4c311b02ae8e9f3e84e088b33be27d205fda89da423ce6e4fa10fe8324c3c02c671f702520864355aad3e3` | `NIMSTEAD_RELEASE_SLH_KEY` in the GitHub `release` environment |
| Backup | `0182e47e7d558a8615332111d75f0c7046d291aedf47ee7b1e5fc19ed3551fbce08a5f2265f1b15abd92674b8fd20552` | Offline in the owner's password manager |

## The rule

The authoritative key lists are `RELEASE_KEYS` and `RELEASE_KEYS_SLH` in [the agent](../agent/nimstead_agent.py). A test fails unless they equal the tables above. A manifest is accepted only when one pinned Ed25519 key verifies `release.json.sig` and, once any SLH-DSA key is pinned, one pinned SLH-DSA key verifies `release.json.slh-dsa.sig`. A missing, malformed or unpinned SLH-DSA signature is refused; there's no fallback to Ed25519 alone. Agents, the server's relay, `deploy/update.sh` and `verify-release` follow the same rule (DECISIONS 174). Agents older than 0.13.0 check the Ed25519 signature only.

## Signed fields

`release.json` binds the version, agent version, agent SHA-256, commit, release channel, and supplied runtime hashes. `release.json.sig` contains the base64 Ed25519 signature over the exact manifest bytes. `release.json.slh-dsa.sig` contains the base64 SLH-DSA-SHA2-192s signature (pure mode, empty context) over the same bytes.

| Field | Agent verifier contract |
| --- | --- |
| `version` | Required three-component decimal version string |
| `agent_version` | Required three-component decimal agent version string |
| `agent_sha256` | Required 64-character lowercase hexadecimal hash |
| `commit` | Required 40-character lowercase hexadecimal commit |
| `channel` | Optional. Eligibility uses `preview`, `beta`, or `stable`. Missing or unrecognized values act as preview |
| `runtimes` | Optional, absent or `null` for older releases. When present and nonnull, a nonempty architecture map |

Runtime keys can be `amd64`, `arm64`, or `win32`. Each entry requires a three-component decimal `version` and 64-character lowercase hexadecimal `sha256`. The agent accepts a subset of architectures. Unknown manifest and runtime-entry fields remain available after verification.

Hash and commit values must be JSON strings: a number of the right digits is refused as malformed (agent 0.6.9 and later).

The signing tool validates its pinned runtime source separately. It requires all three architectures and their exact Python.org download URLs. The signed manifest contains runtime versions and hashes, without those URLs.

The signer emits sorted-key JSON without separator spaces. Verification covers the exact bytes, so whitespace changes invalidate the signature. The agent verifier then validates the required fields. Channel eligibility and anti-rollback checks occur during update selection, rather than signature verification alone.

The server's `verify_manifest()` checks only signature validity (both signatures, under the rule above) and a JSON object root. Its `signed_release()` additionally compares the served agent's hash. These helpers do not perform the agent's full field validation or compare the platform commit/version.

The signing CLI parses `RELEASE_KEYS` and `RELEASE_KEYS_SLH` from the agent source and refuses to sign with a key that isn't in them. It also refuses when the agent pins an SLH-DSA key and `NIMSTEAD_RELEASE_SLH_KEY` isn't set, since agents would reject the release.

See [platform update reference](reference/platform-updates.md) for cache files, fetch limits, status fields, and relay behavior.

A signature does not force a server to relay a release. An already compromised host also remains outside the signature's protection. Read [signed updates](explanation/signed-updates.md) for the trust boundaries.

## A release is bad (bug or vulnerability, key still safe)

Use [recover from a bad release](how-to/recover-release.md#replace-a-bad-release).

## The primary key leaked or might have

Use [rotate the primary key](how-to/recover-release.md#rotate-a-primary-key).

## The backup key leaked

Use [rotate the backup key](how-to/recover-release.md#rotate-a-backup-key).
