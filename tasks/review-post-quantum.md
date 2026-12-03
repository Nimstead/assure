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
