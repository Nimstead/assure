# Post-quantum: independent review and security audit (T13)

Two agents were given the code (`bd13892..ce287d2`), not our conclusions: a code reviewer and a security auditor.
Below is each finding and what was done with it. Findings fixed in this branch got a test that failed first.

## Security audit

No critical or high findings. Clean, with scripts run for each claim:
- `slhdsa.py` against FIPS 205, line by line: ADRS, the hash functions, the digest split, base_2b, WOTS+, XMSS, FORS,
  the hypertree, sizes, the pure-mode encoding and the SPKI prefix.
- The verifier copies, which the drift test enforces.
- The release composite rule in the agent, relay, signer and `update.sh`. None of None, `""`, whitespace, non-strings,
  trailing newlines or an unpinned key got through.
- Relabel and key-substitution attacks on packs.
- Vault mode.
- TLS group reporting (validated server side, rendered as React text).

| Finding | Severity | Done |
| --- | --- | --- |
| A pack carries only the newest SLH-DSA key, so checkpoints co-signed before a Vault SLH-DSA key rotation fail offline | Medium | Fixed. `earlier_slh_keys` in the pack, trusted only when the pack's own SLH-DSA signature verifies. Test: `test_keys.py::test_checkpoints_co_signed_before_an_slh_dsa_key_rotation_still_verify_offline` |
| `release_keys()`, `release_keys_slh()` and `sign_release.pinned()` read a list wrapped over lines as empty | Low | Fixed with `re.S`. Tests: `test_a_pinned_list_wrapped_over_lines_is_read_whole`, plus the shipped lists read three ways |
| Removing every `slh_sig` from the server's own checkpoint store isn't caught by the day check | Low | Left, recorded in DECISIONS 177. It needs write access to the store and an Ed25519 forgery. Object-locked S3 stops it, and a pack's own SLH-DSA signature covers its checkpoints |
| An existing key file is read through links, with no owner or mode check, at a path relative to the working directory | Low | Left. This is the same as the Ed25519 key file today (Docker uses `/data`). Worth a separate hardening change for both files |
| `RELEASE_KEYS_SLH = []`: nothing is enforced until the owner pins keys | Info | Intended (T14) |
| A compromised agent can claim any link state | Info | Accepted. The value is the agent's own report |

## Code review

| Finding | Severity | Done |
| --- | --- | --- |
| A day whose first checkpoint is Ed25519-only (a rollback across midnight, an old replica, a missing Vault SLH-DSA key) made every later pack fail for ever | High | Fixed. A day needs at least one co-signed checkpoint, not necessarily its first. `checkpoint()` co-signs when today has none yet, and raises when there's no SLH-DSA signer once checkpoints are co-signed. Tests: `test_a_day_whose_first_checkpoint_missed_slh_dsa_is_co_signed_later_that_day`, `test_once_checkpoints_are_co_signed_a_missing_slh_dsa_signer_is_an_error`, `test_the_offline_verifier_flags_a_day_whose_slh_dsa_signatures_were_removed`. A whole day on an older server is still reported (DECISIONS 177) |
| Offline verification fails after a Vault SLH-DSA key rotation | Medium | Same as the audit's medium finding, fixed |
| Wrapped key lists are read as empty | Low | Same as the audit's low finding, fixed |
| The SLH-DSA secret added before any key is pinned blocks every release | Low | Fixed. With nothing pinned, the signer signs anyway. Test: `test_the_slh_secret_set_before_any_key_is_pinned_doesnt_block_releases` |
| Signing is slow: up to about 6 s in a pack request, plus about 3 s per organisation for each day's first checkpoint | Low | Left. Within the spec's budget (a pack is 8.8 s slower on 1,000 machines; up to 30 s allowed). Moving to OpenSSL or `cryptography` SLH-DSA when one is available is the upgrade |

## Mutation check

22 hand-written mutants of the acceptance code: the agent's `verify_release`, `verify_pack.verify`,
`checkpoint_signed`, `unsigned_days` and `fingerprint`, the server's `checkpoint_valid`, `verify_chain` and
`checkpoint`, and `slhdsa`'s verify and PEM reader. They ran on an archived copy (`mutate.py` in the session
scratchpad). The results are in STATUS.

## Ship review (2026-12-04, PR #107 at 79733b8)

Three reviewers ran in parallel: code quality, security and test coverage. None found anything Critical or High.

- **Fixed.** Packs made before the upgrade (`nimstead-evidence/1`) only verify against the Ed25519 key's own
  fingerprint, but the server published only the pair's. `/api/evidence/public-key` now also returns
  `fingerprint_ed25519_sha256`, the Evidence page shows it, and the CHANGELOG and verify-evidence how-to say which to use.
  Test: a pack made with SLH-DSA off verifies after the upgrade with the published Ed25519 fingerprint, never the pair's.
- **Fixed.** `update.sh` handed the server only `release.json` and its Ed25519 signature, so agents waited for the next
  feed run. It now hands over the SLH-DSA signature too (or removes a stale one) and never keeps another tag's.
  Test: a whole update with Docker faked, then the server's own `signed_release()` relays it. Only from 0.17.0's
  script on: the 0.16 script runs the 0.16 → 0.17 update, and the feed run repairs it as before.
- **Fixed.** Tests depended on run order: `agent.TLS_LINK` leaked between files. conftest gives each test a fresh one.
- **Added.** `newest_for_channel` with the real SLH-DSA verifier (a mutant dropping the argument now fails), and the
  Vault SLH-DSA `min_decryption_version` (a mutant ignoring the floor now fails).
- **Left on purpose:**
  - remote-scanned hosts show "can't tell" for the link;
  - repeated Vault key reads per pack;
  - verification cost grows by about 2.4 ms per day of ledger;
  - the `_CHECKPOINTS` memory note;
  - DECISIONS 177 understates that a whole day on an older server stops packs, not just reports;
  - sigGen uses one ACVP case per group;
  - two nits (brackets in `evidence.py`, `verify.py` flag errors).

## Leftovers closed (2026-12-05, after 0.17.0)

The owner asked for the remaining items. This is pre-release, so nothing below has to stay compatible with an install
in use.

- **Key files.** `keys.read_key_file` reads the two evidence signing keys and the at-rest encryption key. It refuses
  a link, anything but a regular file, another user's file, and one that group or others can read or write. The error
  names the `chown` or `chmod 600` fix. The restore guide adds `chmod -R go-rwx /data`. Tests: `test_key_files.py`. The
  owner and mode cases are POSIX-only, so they run in Linux CI. Relative default paths stay: without Docker the
  working directory is the data folder, like the database and checkpoints.
- **Vault reads.** A pack request reads each transit key once (`keys.one_read_per_key`). The cache lasts one request,
  not a timed window: a cache across requests would make the SLH-DSA self-check refuse every pack for a while after a
  rotation. Test: `test_one_pack_reads_each_vault_key_once`.
- **Remote-scanned hosts** report the scanning machine's link, which their agent key travels over, instead of "can't
  tell". Test: `test_a_remote_scan_reports_the_scanning_machines_link`.
- **ACVP:** every SHA2-192s pure and internal case (keyGen 10, sigGen 28, sigVer 28), not one sigGen case per group.
- **`_CHECKPOINTS`** comment: about 11 MB per org a year.
- **DECISIONS 177:** corrected in #109, with the rollback deadline in the docs.
- **Nits:** brackets around the `and` clause in `checkpoint()`. `verify.py` exits 2 with "--flag needs a value"
  before it reads any file.
- **Caddy and nginx:** proven by `sandbox/pq_proxies.py` (`last_run_pq_proxies.json`). It ran Caddy 2.11.9 and
  nginx 1.31.10 (OpenSSL 3.5.9) in front of a real server. The guide's settings pass the guide's `openssl s_client`
  check with X25519MLKEM768, the 3.15 agent shows "quantum-safe", and `/api/health` answers through each proxy.
  nginx with no `ssl_ecdh_curve` is quantum-safe too, so the guide now says the line matters only when a
  configuration sets one. nginx offering X25519 alone fails the check, and the agent shows "not quantum-safe".
- **CI OpenSSL gate:** fails in CI on a Debian 12 base (OpenSSL 3.0). Throwaway draft PR #110, closed unmerged.
- **Still left:** a real Vault Enterprise `slh-dsa` key, which needs an Enterprise licence. Verification cost still
  grows by about 2.4 ms per day of ledger, about 0.9 s a year, within the spec's budget.
