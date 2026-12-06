# Todo: post-quantum (spec `tasks/spec-post-quantum.md`, plan `tasks/plan-post-quantum.md`)

Commands are in the spec's Commands section. "Suite" below means
`(cd api && uv run ruff check src tests ../agent ../sandbox ../scripts && PYTHONUTF8=1 uv run pytest -q)`.

## Phase 0

### T0 Spike: SLH-DSA-SHA2-192s in pure Python, and the unknowns
- Acceptance:
  - **The module.** `api/src/nimstead/slhdsa.py` implements FIPS 205 for SLH-DSA-SHA2-192s, stdlib only, Python 3.9+:
    - `keygen(seed=None)`, `sign(sk, msg)` (pure, empty context, deterministic) and `verify(pk, msg, sig) -> bool`.
    - Algorithm numbers in the docstrings.
    - Lengths are checked first.
  - **Known answers.** It passes NIST's ACVP SLH-DSA-SHA2-192s keyGen, sigGen and sigVer vectors, saved to
    `api/tests/fixtures/slhdsa/` (only the 192s pure cases, trimmed to keep the repo small).
  - **OpenSSL cross-check** in WSL Debian 13 (OpenSSL 3.5): 100 random messages both ways (ours to `openssl pkeyutl
    -verify -rawin`, OpenSSL's `-sign` to ours). `public_pem(pk)` makes a SubjectPublicKeyInfo that
    `openssl pkey -pubin -text` names as SLH-DSA-SHA2-192s.
  - **Timings recorded** in this file: keygen, sign and verify on CPython 3.14 (server) and on the oldest agent Python
    available in WSL. Budgets are in the spec, criterion 4. If one sign takes over 30 s, write how the OpenSSL fallback
    would work.
  - **Python `group()` facts recorded.** Which version first has `ssl.SSLSocket.group()`; whether the bundled Windows
    runtime (3.15.2) has it; and what it returns against `https://pq.cloudflareresearch.com` (expected
    `X25519MLKEM768`).
  - DECISIONS 174: a composite signature, Ed25519 and SLH-DSA-SHA2-192s, both required, and why not ML-DSA.
- Verify: `(cd api && PYTHONUTF8=1 uv run pytest -q tests/test_slhdsa.py)`; the cross-check script's output is pasted here.
- Files: `api/src/nimstead/slhdsa.py`, `api/tests/test_slhdsa.py`, `api/tests/fixtures/slhdsa/`, `DECISIONS.md`
- Scope: M

**T0 results (2026-12-03, done):**
- **NIST vectors.** 42 tests pass: ACVP keyGen (3), sigGen (one per pure and internal group, deterministic and
  randomised: 4) and sigVer (28, including NIST's "modified R / SIGFORS / SIGHT / message / too large / too small").
- **OpenSSL cross-check** (`sandbox/slhdsa_openssl.py`, `sandbox/last_run_slhdsa_openssl.json`): 100/100 both ways
  with OpenSSL 3.5.9 (Git for Windows). Our SubjectPublicKeyInfo prefix is byte-identical to OpenSSL's
  (OID 2.16.840.1.101.3.4.3.22). `openssl pkeyutl` can't read an empty file, so the messages are 1 to 1,249 bytes.
- **Timings:**

  | Python | Keygen | Sign | Verify |
  |---|---|---|---|
  | CPython 3.14.10 (Windows) | 0.3 s | mean 3.1 s, worst 11 s | mean 5.7 ms |
  | CPython 3.12.3 (WSL Ubuntu 24.04) | 0.23 s | 2.0 s | 1.7 ms |

  All are well inside the budgets, so **spec question 4 is decided: pure Python everywhere, no OpenSSL fallback.**
- **`SSLSocket.group()`:**
  - CPython 3.14.10 (OpenSSL 3.5.9) **doesn't have it**.
  - The agent's pinned Windows runtime, 3.15.2 (python.org embed, hash matches `windows-runtime.json`), has `group()`
    and `set_groups()`, and negotiated **X25519MLKEM768** with pq.cloudflareresearch.com.
  - So Windows agents can report the group. Linux agents on a system Python of 3.14 or older can't.
  - **Plan change for T9:** where `group()` is missing but `ssl.OPENSSL_VERSION_INFO < (3, 5)` (for example Ubuntu
    24.04's OpenSSL 3.0.13), the link is certainly not quantum-safe: that OpenSSL has no ML-KEM. Report "not
    quantum-safe", with that as the reason, rather than "can't tell".
- **Plan change for T1, smaller than the tagged list:** `RELEASE_KEYS` stays the Ed25519 hex list and a separate
  `RELEASE_KEYS_SLH` holds the SLH-DSA keys. Each list has one key length, so the server's per-list regex can't drop a
  key of the other kind, and every existing test and tool that reads `RELEASE_KEYS` is unchanged.

**Checkpoint A:** passed on the numbers (see above). Question 4: pure Python.

## Phase 1: Releases

### T1 Agent: tagged keys, composite verify, no downgrade
- Acceptance:
  - The verify half of `slhdsa.py` is copied between markers into `agent/nimstead_agent.py`. A test fails on any drift.
  - `RELEASE_KEYS` holds `(alg, hex)` tuples. `verify_release(manifest, sig_b64, slh_sig_b64=None, keys=None)` uses
    `composite_ok`:
    - any Ed25519 key, **and** any SLH key when one is pinned;
    - a missing or non-base64 SLH signature is refused with stable words.
  - `run_update` passes the relay's `slh_sig`. The CLI accepts `verify-release MANIFEST SIG [--slh-sig FILE]`.
  - The machine page's existing update error shows refusals: "release isn't signed with the pinned quantum-safe key".
  - `AGENT_VERSION = "0.13.0"`.
  - A test fails unless the pinned keys equal the table in `docs/release-keys.md`. Until T14, the table and the agent
    carry the Ed25519 keys only; test keys live in tests only.
- Verify:
  - New `api/tests/test_agent_slhdsa.py`, covering:
    - both signatures good;
    - each missing;
    - each wrong;
    - each backup key alone;
    - an SLH signature made with an unpinned key;
    - a flipped bit anywhere;
    - an agent with no SLH key pinned behaving as today.
  - `test_agent_update.py` and `test_agent_ed25519.py` stay green.
  - The suite passes. In WSL: `python3 -m pytest api/tests/test_agent_slhdsa.py`.
- Files: `agent/nimstead_agent.py`, `api/tests/test_agent_slhdsa.py`, `api/tests/test_agent_update.py`
- Scope: M
- **Done.** A separate `RELEASE_KEYS_SLH` list instead of tagged tuples (plan change above). T1 to T3 share one
  commit: `test_agent_slhdsa.py` covers all three.

### T2 Signer and CI: a second signature on every release
- Acceptance:
  - `scripts/sign_release.py keygen --alg slh-dsa OUT` writes a private key outside the repo (the existing refusal) and
    prints the public hex to pin.
  - `sign` signs with `NIMSTEAD_RELEASE_KEY` (Ed25519) and `NIMSTEAD_RELEASE_SLH_KEY`, and writes
    `release.json.slh-dsa.sig`.
  - It refuses when either key isn't in the parsed `RELEASE_KEYS`. This replaces the substring check.
  - It refuses when `NIMSTEAD_RELEASE_SLH_KEY` is unset and the agent pins an SLH key.
  - `release.yml`:
    - passes the second secret;
    - its "Verify with the agent's own verifier" step passes `--slh-sig`;
    - Publish uploads the new file, and `attest-build-provenance` covers it.
- Verify: tests in `api/tests/test_updates.py` (or the existing signer tests) for keygen, sign, the refusals and
  round-trip with `verify_release`; `actionlint`, if the repo uses it; the suite.
- Files: `scripts/sign_release.py`, `.github/workflows/release.yml`, signer tests
- Scope: S/M
- **Done.**

### T3 Server relay and `update.sh`
- Acceptance:
  - `app.release_keys()` returns the tagged list, parsed with `ast.literal_eval` on the assignment.
  - `verify_manifest(manifest, sig, slh_sig)` applies the same composite rule.
  - `signed_release()` returns `{release, sig, slh_sig}`.
  - `updates.fetch_release_files`, `newest_for_channel` and `_verified_cache` fetch and store the second file.
  - `deploy/update.sh` downloads it and passes `--slh-sig` only when the running agent supports it.
  - A cached manifest without an SLH signature is not relayed once the served agent pins an SLH key.
- Verify: `api/tests/test_updates.py` and `test_workflows.py` cases for each path, including the 0.16 to 0.17 bootstrap
  through `update.sh` on recorded files; `shellcheck deploy/update.sh`; the suite.
- Files: `api/src/nimstead/app.py`, `api/src/nimstead/updates.py`, `deploy/update.sh`, `api/tests/test_updates.py`
- Scope: M
- **Done.** `update.sh` is checked with and without the SLH-DSA file in `test_agent_slhdsa.py` (fake curl).

### T4 Proof: a real agent's update path
- Acceptance: `sandbox/testrelease.py` (with test keys, in its disposable setup) shows the following.
  - **Updates:**
    - An agent at 0.12.0 updates to a 0.13.0 release signed with Ed25519 only.
    - That agent then accepts a composite 0.13.1.
    - It accepts a 0.13.1 signed by each backup pair.
  - **Refusals:** it refuses a 0.13.1 that has:
    - no SLH signature;
    - a wrong SLH signature;
    - an SLH signature from an unpinned key.
  - **Reporting:** each refusal shows on the machine's page in words.
  - **Agreement:** `deploy/update.sh` and `verify-release` agree on every case.
  - The run is saved to `sandbox/last_run_testrelease_pq.json`.
- Verify: `(cd api && uv run python ../sandbox/testrelease.py --pq)`
- Files: `sandbox/testrelease.py`, `sandbox/last_run_testrelease_pq.json`
- Scope: M
- **Done** as its own harness, `sandbox/pq_release.py` → `sandbox/last_run_pq_release.json` (a real uvicorn server,
  the real 0.12.0 agent from origin/main). Every case passed. Two corrections to the acceptance above:
  - The 0.13.0 bootstrap release carries both signatures, because the signer and the server both require the SLH-DSA
    half once the served agent pins a key. 0.12.0 checks only the Ed25519 half and updates.
  - `update.sh` agreement is proven by its own tests, not in this run. `verify-release` agreed on every case here.

**Checkpoint B:** the suite is green and the T4 run is recorded.

## Phase 2: Evidence

### T5 Composite packs and `verify.py` format 2
- Acceptance:
  - `evidence.slh_key()` creates and loads `NIMSTEAD_SLH_KEY_FILE` as `signing_key()` does (O_EXCL, 0600, a concurrent
    creator's file loaded).
  - `build_pack` writes `nimstead-evidence/2` when an SLH key is available. Its `basis` text says
    "signed with Ed25519 and SLH-DSA-SHA2-192s".
  - The zip and the fingerprint are as the plan describes. The README gives both `openssl pkeyutl` commands
    (OpenSSL 3.5+).
  - `verify_pack.py` embeds the SLH verify half (drift test) and checks both signatures for format 2. A format 1 pack
    verifies and prints "signed with Ed25519 only (not quantum-safe)".
  - The CLI takes `--slh-key FILE`.
- Verify:
  - `test_evidence.py` covers:
    - format 2 verifies;
    - format 1 verifies, with its label;
    - tampering with each signature, each key, the fingerprint or any entry fails;
    - two concurrent first uses create one key.
  - One real pack is checked with both `openssl` commands in WSL Debian 13. The suite passes.
- Files: `api/src/nimstead/evidence.py`, `api/src/nimstead/verify_pack.py`, `api/tests/test_evidence.py`
- Scope: M
- **Done.**
  - The public-key endpoint moved here from T8: it now returns `slh_pem` and the pair fingerprint, because the
    README and the endpoint must name the same fingerprint. T8 adds the label and the UI.
  - `public_from_pem` moved into the shared verify block, so `verify_pack.py` reuses it. Once SLH-DSA files are given,
    `verify()` checks them whatever the format says. A forged pack relabelled as format 1 can't borrow the pair
    fingerprint.
  - The key file is written whole to a private temp file, then hard-linked into place. Concurrent first uses get one
    complete key, never a half-written one.
  - The `openssl` check ran with OpenSSL 3.5.9 on this Windows machine (the T0 setup), not WSL. Both commands
    verified a real pack, and an edited pack failed.
  - The sandbox harnesses that verify packs now pass the SLH-DSA files too.

### T6 Daily composite checkpoints
- Acceptance:
  - `checkpoint()` adds `slh_sig` when no checkpoint for this org has one dated today (UTC).
  - `checkpoint_valid` and `verify_pack.checkpoint_signed` require it to verify wherever it is present.
  - `build_pack` sets `ledger.quantum_safe_from`.
  - `verify_chain(full=True)` checks SLH halves. With object-lock S3 the checkpoint is unchanged apart from the new field.
- Verify:
  - Tests:
    - the first checkpoint of a day is composite and the next is not;
    - the day boundary in UTC;
    - a stripped or corrupted `slh_sig` is reported;
    - `quantum_safe_from` with none, one and many composite checkpoints.
  - `sandbox/perf.py --assets 1000` `verify_chain` time is recorded against the 10% budget. The suite passes.
- Files: `api/src/nimstead/evidence.py`, `api/src/nimstead/verify_pack.py`, `api/tests/test_evidence.py`
- Scope: S/M
- **Done** (one commit with T7 and T8).
  - `verify_chain` also reports `unsigned_days`: a UTC day whose checkpoints all lack `slh_sig` after the first
    composite one, so stripping the field is caught, not only corrupting it.
  - The `verify_chain` timing is under the perf step below.

### T7 Vault mode
- Acceptance:
  - `keys.Vault` signs with transit `nimstead-evidence-slh` when it exists (type `slh-dsa`, `sha2-192s`).
  - Without it, packs and checkpoints stay format 1. The reason is available to the Evidence page.
  - Vault errors other than "no such key" fail loud, as today.
- Verify: `test_keys.py` cases with a fake transit for: key present, key absent, and an error. The suite passes.
- Files: `api/src/nimstead/keys.py`, `api/src/nimstead/evidence.py`, `api/tests/test_keys.py`
- Scope: S
- **Done.**
  - The operator creates the transit key; Nimstead never creates it. A 404 means "no key": format 1, with the reason.
  - Each Vault signature is verified locally as pure SLH-DSA before use, and the public key is accepted as raw, DER or
    PEM. Vault's docs don't say which sign mode or public-key encoding it uses, and this wasn't tried on a real Vault
    Enterprise.

### T8 Evidence page and public-key endpoint
- Acceptance:
  - `/api/evidence/public-key` returns both PEMs, the pair fingerprint and `quantum_safe` with its reason. The OpenAPI
    export is updated.
  - The Evidence page shows the fingerprint and either "Quantum-safe signing (Ed25519 + SLH-DSA)" or "Ed25519 only:"
    with the reason.
- Verify: `test_evidence.py` endpoint cases; a web unit test for both states;
  `(cd web && npm test && npx tsc --noEmit && npm run build)`;
  `uv run python ../scripts/export_api_docs.py --check`.
- Files: `api/src/nimstead/app.py`, `web/src/evidence.tsx`, `web/src/evidence.test.tsx`, `docs/reference/openapi.json`
- Scope: S/M
- **Done.** The web test is in `web/src/ux.test.tsx` with the others.

**Checkpoint C:** a 0.17 pack verifies three ways, and a 0.16 pack still verifies with its label.

## Phase 3: Links

### T9 Agent records the TLS group; the server stores it
- Acceptance:
  - The agent's openers use an `HTTPSHandler` that records the negotiated group after each connect. With a proxy, the
    group recorded is the one inside the CONNECT tunnel to the server.
  - Without `group()`, it records `None` with the reason "Python X.Y can't report it".
  - The report body gains `tls_group` (at most 64 characters, `[A-Za-z0-9_-]`, or null) and `tls_group_problem`
    (at most 200 characters). The server validates both, stores them on `Asset` (migration), and returns them in the
    asset API.
- Verify: an agent test against a local `ssl` server with each `set_groups` where the Python has it; the old-Python path
  via monkeypatch; API validation tests (too long, bad characters); `alembic upgrade head` on a copy; the suite.
- Files: `agent/nimstead_agent.py`, `api/src/nimstead/app.py`, `api/src/nimstead/db.py`, `api/migrations/versions/<new>.py`,
  `api/tests/test_agent_tls_group.py`
- Scope: M
- **Done.**
  - Without `group()`, an OpenSSL older than 3.5 is reported as the pseudo-group `classical` (it can't do ML-KEM), not
    "can't tell".
  - The real-server test runs on this machine's 3.14, so it covers the "can't tell" path; the 3.15 path is in T11.

### T10 Machine page and Settings
- Acceptance:
  - The machine drawer and report show one of:
    - "Quantum-safe link (X25519MLKEM768)";
    - "Not quantum-safe (x25519): update the reverse proxy or this machine's OpenSSL";
    - "Can't tell:" with the reason.
  - Settings shows counts for each state.
  - Colour never carries the meaning alone. Wording follows DESIGN.md's glossary.
- Verify: web unit tests for the three states and the counts; e2e with axe at 1440 and 375, light and dark.
- Files: `web/src/assets.tsx`, `web/src/settings.tsx` (or the Settings section file), their tests, `web/e2e/…`
- Scope: M
- **Done.** The states are plain text, so colour carries nothing. The e2e axe run at 1440 and 375, light and dark,
  covers the machine drawer, Evidence and Settings, and since 2026-12-06 e2e checks the three lines are on screen.

### T11 Proxy docs, local proof, OpenSSL gate
- Acceptance:
  - `docs/how-to/configure-https.md` gains a "Quantum-safe key exchange" section:
    - Caddy: on by default from v2.10 (Go 1.24+). State the version and the check.
    - nginx: with OpenSSL 3.5+, `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;`.
    - The check: `openssl s_client -connect HOST:443 -groups X25519MLKEM768`.
  - The local proof in WSL shows:
    - a Caddy and an nginx in front of a dev server;
    - an agent on a Python with `group()` showing the right state for each;
    - an agent on Python 3.9 showing "can't tell".
  - The results are saved to `sandbox/last_run_pq_links.json`.
  - A CI step fails if `ssl.OPENSSL_VERSION_INFO < (3, 5)` inside the built server image.
- Verify: `(cd api && uv run python ../sandbox/pq_links.py)`; the CI step is seen failing on a deliberately old base, once.
- Files: `docs/how-to/configure-https.md`, `sandbox/pq_links.py`, `.github/workflows/ci.yml`
- Scope: M
- **Done**, with these gaps:
  - Caddy and nginx weren't installed, so they aren't in the run. The servers are Python `ssl` servers on the agent's
    pinned 3.15.2 runtime (OpenSSL 3.5.9), each offering one group. The doc gives the proxy settings and the `openssl`
    check, and `openssl s_client -groups X25519MLKEM768` against the hybrid server printed the group; an X25519-only
    client failed the handshake.
  - No Python 3.9 was at hand. 3.14 shows the same "can't tell".
  - WSL Ubuntu 24.04 (Python 3.12, OpenSSL 3.0.13) showed "classical", with its OpenSSL named.
  - The CI step was checked locally (exit 0 on OpenSSL 3.5.9, exit 1 on 3.0.13), not seen failing in CI.

**Checkpoint D:** spec criterion 5 is met and recorded, and web and e2e are green.

## Phase 4

### T12 Docs
- Acceptance:
  - New `docs/explanation/post-quantum.md` says:
    - what is protected and how;
    - what isn't yet (the spec's Deferred list, in plain words);
    - why it uses a composite and a hash-based signature, with the December 2026 sources.
  - Updated:
    - `release-keys.md` (tagged keys, the composite rule, the new file);
    - `verify-agent-release.md` (`--slh-sig`);
    - `recover-release.md` (both key types);
    - `verify-evidence.md` and `evidence-format.md` (format 2, the openssl commands);
    - README, CHANGELOG (with a Highlights summary), STATUS, DECISIONS 175 onward.
  - The new page is added to the docs site's `pages.json`.
- Verify: `(cd api && PYTHONUTF8=1 uv run python ../scripts/check_docs.py && uv run python ../scripts/export_api_docs.py --check)`
- Files: `docs/…`, `README.md`, `CHANGELOG.md`, `STATUS.md`, `DECISIONS.md`
- Scope: M
- **Done**, except the docs site: `pages.json` lives in nimstead-docs and publishing it is the owner's call, so it
  goes with the release (T14). Also updated: `configuration.md` (`NIMSTEAD_SLH_KEY_FILE`, `NIMSTEAD_VAULT_SLH_KEY`),
  `signed-updates.md`, `evidence-trust.md`. DECISIONS 175 to 179.

### T13 Review, audit, mutation, performance
- Acceptance:
  - An independent code review and a security audit, given the code, not our conclusions. They cover:
    - `slhdsa.py` against FIPS 205, line by line;
    - every verifier copy;
    - the composite rule in the agent, server, signer and `update.sh`;
    - the no-downgrade path;
    - key file handling.
  - Every finding is fixed with a test that fails first.
  - A mutation check of `verify`, `composite_ok` and `checkpoint_valid` leaves no surviving mutant that changes
    acceptance.
  - The spec's criterion 4 budgets are measured and recorded.
- Verify: the review reports are saved under `tasks/`; the suite, web and e2e are green.
- Files: whatever the findings touch
- Scope: M
- **Done.** Reports and each finding's outcome: `tasks/review-post-quantum.md`.
  - The review's high finding (a day whose first checkpoint was Ed25519-only blocked packs for ever), the audit's medium
    (earlier SLH-DSA keys missing from packs) and three lows are fixed, each with a test that failed first. Three
    findings are left on purpose, with the reason recorded.
  - Mutation: round 1, 20 of 23 killed; the survivors (V5, C3, S3) got tests. Round 2, on the fixed code with the
    new rules, 12 of 12 killed.
  - Budgets (criterion 4): agent composite verify about 3 ms (under 1 s); a pack is 8.8 s slower on 1,000 machines
    (under 30 s); a year of daily composite checkpoints adds 0.73 s to verification (under 2 minutes).
  - The full suite also showed the agent's link probe (`/api/health` before the first report of a run) and the asset
    contract missing `tls_group`; both fixed.
  - Suites: API 2,677 passed, 82 skipped, 1 failed (`test_lifecycle`, a stale review date that also fails on main);
    web 149 passed, `tsc` clean. The e2e suite and its axe pass weren't run.

### T14 Owner keys and release (ask first)
- Acceptance:
  - The owner runs `sign_release.py keygen --alg slh-dsa` twice, outside the repo:
    - primary to the `NIMSTEAD_RELEASE_SLH_KEY` secret in the `release` environment;
    - backup to their password manager.
  - Both public keys are pinned in `RELEASE_KEYS` and `docs/release-keys.md`, and the T1 key-table test passes.
  - Release 0.17.0 with agent 0.13.0 goes out through the release routine. The release page has both signature files.
  - A real agent on the demo fleet updates to it and reports a link state.
- Verify: the release routine's own verification; `verify-release --slh-sig` against the published files.
- Files: `agent/nimstead_agent.py`, `docs/release-keys.md`
- Scope: S (the owner's step plus the routine)
