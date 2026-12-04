# Implementation plan: post-quantum — composite signatures and visible quantum-safe links

Source spec: `tasks/spec-post-quantum.md` (approved 2026-12-03, each open question's recommendation taken).
Tasks: `tasks/todo-post-quantum.md`. DECISIONS from 174. Proposed release: 0.17.0 with agent 0.13.0.
`tasks/plan.md` and `tasks/todo.md` still hold another phase's unchecked tasks, so this plan follows the project's
per-phase files, as every phase since containers has.

## Overview

One new stdlib-only module, `slhdsa.py`, implements FIPS 205 SLH-DSA-SHA2-192s. Every signature Nimstead makes then
becomes a composite of Ed25519 and SLH-DSA, and both halves must verify:
- release manifests
- evidence packs
- the first ledger checkpoint of each UTC day

The verify half of `slhdsa.py` is embedded byte-for-byte in the agent and in `verify_pack.py`, which must stay single
files. Agents learn which TLS group their link negotiated and report it, and each machine's page shows it.

Nothing old stops working:
- `release.json.sig` and `nimstead-evidence/1` are unchanged.
- An agent from before 0.13.0 updates to 0.13.0 over Ed25519 alone (the one-time bootstrap). From then on it refuses
  anything that isn't composite.

## Dependency graph

```
T0 slhdsa.py (sign/verify, vectors, timings, PEM, Python group() check)
 ├── Releases:  T1 agent composite verify ── T2 signer + CI ── T3 relay + update.sh ── T4 testrelease proof
 ├── Evidence:  T5 composite packs + verify.py ── T6 daily composite checkpoints ── T7 Vault mode ── T8 Evidence UI
 └── (needs no SLH)  Links: T9 agent TLS group + storage ── T10 machine page + Settings ── T11 proxy docs + OpenSSL gate
All ── T12 docs ── T13 review, mutation, performance ── T14 owner keys + release (ask first)
```

After T0, the three branches touch different files and can be built in parallel:
- **Releases:** the agent's update path, `sign_release.py`, `app.py` release helpers, `updates.py`, `update.sh`.
- **Evidence:** `evidence.py`, `verify_pack.py`, `keys.py`, `evidence.tsx`.
- **Links:** the agent's `post()`, `db.py`, a migration, `assets.tsx`.

Two places need a merge but don't conflict:
- `agent/nimstead_agent.py`: T1 and T9 touch different functions, and `AGENT_VERSION` is bumped once, in T1.
- `app.py`: T3 touches the release helpers, while T8 and T9 touch the evidence and report endpoints.

## Architecture decisions

- **One SLH-DSA implementation, three copies, one test.**
  - The canonical module is `api/src/nimstead/slhdsa.py`. Its verify half sits between
    `# --- slh-dsa verify (copied from api/src/nimstead/slhdsa.py) ---` markers in the agent and in `verify_pack.py`.
  - `test_slhdsa.py` fails if any copy differs from the canonical text.
  - The signer imports the module by path, as `sign_release.py` already does with its helpers, so CI needs no package.
- **Pure, empty context, deterministic signing.**
  - FIPS 205 "pure" mode with an empty context string: the same mode OpenSSL's default `pkeyutl -rawin` uses, so the
    documented `openssl` command checks our signatures.
  - Signing is deterministic (`opt_rand = PK.seed`), so tests are reproducible. FIPS 205 allows this, and randomness adds
    nothing for a stateless scheme used offline.
- **Keys are tagged.**
  - `RELEASE_KEYS` becomes `[("ed25519", hex), ..., ("slh-dsa-sha2-192s", hex), ...]`.
  - The rule lives in one agent function, `composite_ok(keys, manifest, ed_sig, slh_sig)`:
    - at least one Ed25519 key must verify the Ed25519 signature, **and**
    - if any SLH key is pinned, at least one SLH key must verify the SLH signature.
  - An agent with no SLH key pinned (in tests only) behaves as today.
  - The server's `release_keys()` stops using the `[0-9a-f]{64}` regex. It parses the tagged list with `ast.literal_eval`
    on the assignment, so a key of a new length can never be dropped silently.
- **Release files.**
  - `release.json.sig` is unchanged.
  - The new `release.json.slh-dsa.sig` holds the base64 SLH signature over the same exact bytes.
  - The relay body becomes `{release, sig, slh_sig}`. Older agents ignore `slh_sig`.
  - `verify-release` gains `--slh-sig FILE`. `update.sh` passes it only when the agent it is running from has that option:
    `grep -q -- --slh-sig agent/nimstead_agent.py`. This keeps the bootstrap from 0.16 to 0.17 working.
- **Evidence format 2.**
  - The zip holds:
    - `pack.json`
    - `pack.sig` (Ed25519)
    - `pack.slh-dsa.sig`
    - `public_key.pem` (Ed25519)
    - `public_key_slh-dsa.pem` (SubjectPublicKeyInfo with the FIPS 205 OID for SLH-DSA-SHA2-192s, so `openssl` reads it)
  - The pack is told apart by `"format": "nimstead-evidence/2"`.
  - The fingerprint is `sha256(ed25519_raw || slh_raw)`, still one value to compare out of band. Format 1 keeps its
    old fingerprint.
  - `verify.py` takes `public_key.pem` alone for format 1, and both key files for format 2.
- **Checkpoints.**
  - Hourly checkpoints stay Ed25519.
  - The first checkpoint written on each UTC day also carries `slh_sig` over the same canonical body.
  - `checkpoint_valid` requires the SLH half wherever it is present.
  - The pack carries `ledger.quantum_safe_from`: the seq of the earliest composite checkpoint, or `null`.
  - The composite checkpoint signs a chain hash, so it covers every entry before it.
- **Local key.** The SLH key lives at `NIMSTEAD_SLH_KEY_FILE` (Docker: `/data/nimstead-signing-slh.key`). It holds the
  raw `SK.seed || SK.prf || PK.seed || PK.root` in base64. It is created as the Ed25519 key is: `O_EXCL`, 0600, a
  concurrent creator's file loaded, never overwritten.
- **Vault.**
  - `keys.Vault.slh()` uses transit key `nimstead-evidence-slh` of type `slh-dsa`, parameter set `sha2-192s`, when that
    key exists.
  - If the key doesn't exist, packs stay format 1. The Evidence page says "Ed25519 only: this Vault has no SLH-DSA key".
  - There is no local fallback (DECISIONS 23).
- **Link group.**
  - The agent's opener gains an `HTTPSHandler` whose connection class records `self.sock.group()` after connecting. It is
    `None` where `ssl` lacks `group()`, with the reason "Python X.Y can't report it".
  - The report body carries `tls_group` (a string of at most 64 characters, or null) and `tls_group_problem`.
  - The server stores both on `Asset`. The state is derived, not stored:
    - `mlkem` in the name means quantum-safe;
    - any other name means classical;
    - null means can't tell.

## Task list

### Phase 0: Foundation and the risky unknowns
- [ ] T0 Spike: `slhdsa.py`, ACVP vectors, OpenSSL cross-check, timings, PEM, Python `group()`

### Checkpoint A (owner sees the numbers)
- [ ] Vectors and cross-check pass. Timings are recorded against the budgets.
- [ ] Spec open question 4 is decided on the numbers: pure Python, or OpenSSL in the server image, for evidence signing.
- [ ] Which Python versions have `SSLSocket.group()` is recorded.

### Phase 1: Releases (highest impact: root on every machine)
- [ ] T1 Agent: tagged keys, composite verify, no downgrade, `verify-release --slh-sig`
- [ ] T2 Signer and CI: `keygen --alg slh-dsa`, second signature, CI verifies both
- [ ] T3 Server relay and `update.sh` carry and require both signatures
- [ ] T4 Proof: `sandbox/testrelease.py` bootstrap and refusal cases

### Checkpoint B
- [ ] Full API and agent suite green. The proof run is recorded in `sandbox/last_run_testrelease_pq.json`.

### Phase 2: Evidence
- [ ] T5 Composite packs (local keys) and `verify.py` format 2
- [ ] T6 Daily composite checkpoints and `quantum_safe_from`
- [ ] T7 Vault mode: transit `slh-dsa` or a plain "Ed25519 only"
- [ ] T8 Evidence page and `/api/evidence/public-key` show both keys and the label

### Checkpoint C
- [ ] A 0.17 pack verifies with `verify.py` and with both `openssl` commands. A 0.16 pack still verifies, labelled.

### Phase 3: Links
- [ ] T9 Agent records the TLS group, the server stores it
- [ ] T10 Machine page and Settings show the link state
- [ ] T11 Proxy docs, a local Caddy and nginx proof, and the CI gate on the image's OpenSSL

### Checkpoint D
- [ ] Spec success criterion 5 is met and recorded. Web unit tests, e2e and axe are green.

### Phase 4: Docs, review, release
- [ ] T12 Docs, DECISIONS, CHANGELOG, STATUS, docs-site page list
- [ ] T13 Independent review and security audit, mutation check, performance budgets
- [ ] T14 Owner generates and pins the real keys and adds the secret; release 0.17.0 (ask first)

### Checkpoint: Complete
- [ ] Every spec success criterion is checked with evidence. Released and verified by the release routine.

## Risks and mitigations
| Risk | Impact | Mitigation |
|------|--------|------------|
| Our SLH-DSA has a bug that accepts a bad signature | High: forged releases on every fleet | ACVP vectors; OpenSSL cross-check both ways; every-bit-flip tests; mutation check of `slh_verify`; an independent audit against FIPS 205 (T13). Ed25519 still has to pass as well, so one bug alone isn't a forgery. |
| Pure-Python signing is too slow (estimated 10 s, could be 60 s) | Medium: slow pack downloads | Measured in T0 first. The fallback is `openssl pkeyutl` in the server image, which is Debian trixie with OpenSSL 3.5. Releases and daily checkpoints are fine even at 60 s. |
| Test keys ship pinned in a real release | High | A test in T1 fails unless `RELEASE_KEYS` equals the table in `docs/release-keys.md`. T14 is the owner's step. |
| A bootstrap gap leaves agents unable to update | High | `release.json.sig` is unchanged. T4 proves an old-to-new-to-newer path on a real agent. `update.sh` checks the running agent for the option. |
| The server drops releases once it pins SLH keys (older cached files have no SLH signature) | Medium | T3 test: a cached 0.16 manifest isn't relayed by a 0.17 server, and the running version's files are fetched with both signatures. |
| `SSLSocket.group()` doesn't exist in the Python versions we hoped for | Low: more "can't tell" | T0 records the facts. The spec's own wording already allows "can't tell, with the reason". |
| The OID or PEM encoding for SLH-DSA in OpenSSL differs from what we write | Low | T0 checks with `openssl pkey -pubin -text` in WSL Debian 13. |
| Vault transit `slh-dsa` is experimental and Enterprise-only | Low | It is used only when present. Otherwise the pack stays plain format 1 and says so (T7). |

## Open questions
None block the start. T0 settles spec question 4 at Checkpoint A, and the owner sees the numbers there.
