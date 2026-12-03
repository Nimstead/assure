# Spec: post-quantum — Nimstead's own signatures and links survive a quantum computer and AI-speed cryptanalysis (V1)

Status: **approved 2026-12-03** (the owner moved it on with `/agent-skills:plan`, taking each open question's
recommendation). Written on `/agent-skills:spec` "Implement post-quantum / post-ai encryption / protections
onto this product. Use the best advice, and recent news/advice (December 2026)". The owner chose **protect Nimstead
itself**; finding quantum-weak crypto on customer fleets is deferred. For "post-AI" they asked for "whatever is absolute
best and most concrete". Plan: `tasks/plan-post-quantum.md`, tasks: `tasks/todo-post-quantum.md`.
DECISIONS from 174. Proposed to ship as 0.17.0 with agent 0.13.0.

## Objective

**Why now (December 2026).**
- **Signature deadlines.** NIST IR 8547 (final, 27 Oct 2026) deprecates quantum-vulnerable signatures and key exchange
  (RSA, ECDSA, EdDSA, ECDH) after 2030 and disallows them after 2035.
- **NCSC.** The NCSC wants migration plans by 2028 and the highest-priority work done by 2031. Its TLS guidance
  (Oct 2026) recommends hybrid ML-KEM key exchange during migration.
- **AI-found cryptanalysis.** On 30 Nov 2026 Anthropic published theoretical papers. They describe a quantum attack on the
  structured lattices under ML-KEM and ML-DSA, found by an internal Claude model. The attack is not practical: it needs far
  beyond 2^1000 operations against real keys. Anthropic says it lowers long-term confidence in structured lattices.
- **NSA.** On 2 Dec 2026 the NSA told national-security-system operators and vendors to speed up migration.
- **Hardware estimates.** Published estimates of the qubits needed to break RSA-2048 fell again in 2026 (Iceberg Quantum,
  Alice & Bob, Oct 2026). No one has broken a real key.

**What that means for Nimstead.** Three of its promises rest on Ed25519 alone.

1. **Agent updates.** Every agent runs as root and installs any release signed by a pinned Ed25519 key
   (`RELEASE_KEYS`, `agent/nimstead_agent.py:45`). Whoever can forge that signature runs code as root on every machine
   in every fleet. After a quantum computer exists, anyone can forge it from the public key. Agents must trust a
   quantum-safe key **before** that day, so the key has to ship now.
2. **Evidence packs.** Auditors verify packs offline for years (`verify_pack.py`). An Ed25519-only pack becomes
   deniable once Ed25519 falls: anyone could then make a pack that verifies.
3. **Links.** The agent's inventory and its bearer key (`nma_`) cross TLS today. Traffic recorded now can be decrypted
   later ("harvest now, decrypt later"). The key exchange is decided by the customer's reverse proxy and the host's
   OpenSSL, not by Nimstead's code. Today nobody can see which links are quantum-safe.

**What "post-AI" means here, concretely.** No single maths family is trusted alone. Every signature Nimstead makes
becomes a **composite**: Ed25519 **and** SLH-DSA (FIPS 205), and both must verify.
- **Different assumptions.** SLH-DSA's security rests only on SHA-2, which is a different assumption from lattices
  (the target of the 30 Nov result) and from elliptic curves (the target of Shor's algorithm). Breaking a composite needs
  two unrelated breakthroughs.
- **Conservative choice.** Hash-based signatures are what CNSA 2.0 asks for when signing software and firmware.
- **No new dependency.** Verifying SLH-DSA needs only `hashlib`, so the stdlib-only agent and the auditor's single-file
  verifier stay dependency-free.
- **No ML-DSA.** It would add a lattice dependency without adding a second independent assumption.
- **No application-level KEM.** Nimstead encrypts nothing to a remote party itself. Key exchange belongs to TLS, where
  OpenSSL 3.5+ already offers hybrid X25519MLKEM768 by default.

**Who.**
- The owner, who signs releases.
- The customer, whose fleet trusts those releases.
- The auditor, who must still be able to trust a 2026 evidence pack in 2036.

### User stories and acceptance
- **S1 — Updates.** As a customer, an agent from 0.13.0 onward installs a release only when its Ed25519 signature
  **and** its SLH-DSA signature both verify against pinned keys. A release with either signature missing or wrong is
  refused, and the refusal is shown in words on the machine's page, as other update refusals are.
- **S2 — Evidence.** As an auditor, a pack from 0.17.0 onward says `nimstead-evidence/2`, carries both signatures, and
  `verify.py` checks both offline with no new dependency. Older `nimstead-evidence/1` packs still verify. They are labelled
  "signed with Ed25519 only (not quantum-safe)".
- **S3 — History.** As an auditor, every ledger entry made before the upgrade is covered by the first composite-signed
  checkpoint. That checkpoint signs the chain hash, and the chain hash commits to every earlier entry. The pack says from
  which entry quantum-safe signing starts.
- **S4 — Links.** As a security lead, each machine's page shows how its last report travelled. It is one of three
  states:
  - "Quantum-safe link (X25519MLKEM768)".
  - "Not quantum-safe (x25519): update the reverse proxy or this machine's OpenSSL".
  - "Can't tell", with the reason (for example, this machine's Python can't report it).

  Settings counts the machines in each state.
- **S5 — Setup.** As the person installing Nimstead, `docs/how-to/configure-https.md` shows how to turn on hybrid key
  exchange in Caddy and nginx, and how to check it with one `openssl s_client` command.

## Scope

**In:**
1. **SLH-DSA, one implementation.** One stdlib-only module, `api/src/nimstead/slhdsa.py`, does keygen, sign and verify for
   the parameter set **SLH-DSA-SHA2-192s**:
   - NIST category 3, the level NCSC recommends for most uses.
   - Public key 48 bytes, signature 16,224 bytes.

   The verify half is embedded unchanged in the agent and in `verify_pack.py`, both of which must stay single files. A test
   fails if any copy differs.
2. **Release signing.**
   - `sign_release.py` writes `release.json.sig` (Ed25519, unchanged, so older agents can still update) and a new
     `release.json.slh-dsa.sig`.
   - `RELEASE_KEYS` becomes algorithm-tagged: `("ed25519", hex)` and `("slh-dsa-sha2-192s", hex)` entries, each with a
     primary and an offline backup.
   - The rule: at least one Ed25519 key **and** at least one SLH-DSA key must verify.
   - Once an agent pins an SLH-DSA key it never accepts an Ed25519-only release (no downgrade).
   - The server relay, `app.py` `release_keys()`, `deploy/update.sh` and `verify-release` follow the same rule. The
     regex at `app.py:134` today silently drops any key that isn't 64 hex characters; it goes.
3. **Evidence signing.**
   - Packs get format `nimstead-evidence/2`, with a `signatures` map holding both signatures and both public keys.
   - The key fingerprint is SHA-256 over the labelled pair, so one value is still compared out of band.
   - The local SLH-DSA key is created on first use beside the Ed25519 key (`NIMSTEAD_SLH_KEY_FILE`, mode 0600).
   - Checkpoints: see open question 1.
4. **Vault mode.** When Vault transit has an `slh-dsa` key, it signs, and the key never leaves Vault (DECISIONS 23).
   Otherwise packs stay Ed25519-only and say so on the Evidence page and in the pack. There is no silent local fallback.
5. **Link visibility.**
   - The agent records the TLS group its link negotiated, using `SSLSocket.group()` where its Python has it. The API was
     proposed in cpython#136306, and the first Python release that has it is not yet confirmed: plan task 1 checks this.
   - The report carries the result.
   - The server stores it per machine and shows S4.
   - The server image is checked in CI to use OpenSSL 3.5 or later, so its own outbound links (feeds, GitHub, the IdP,
     Anthropic) offer hybrid key exchange.
6. **Docs.**
   - `configure-https.md` (S5).
   - `release-keys.md` and `verify-agent-release.md` (new keys, new rule).
   - `verify-evidence.md` and `evidence-format.md` (format 2, plus an `openssl pkeyutl` command for each signature, with
     OpenSSL 3.5+).
   - A new `docs/explanation/post-quantum.md`: what is protected, what isn't, and why it uses a composite and hash-based
     signatures.
   - DECISIONS, CHANGELOG, STATUS.

**Out:** see Out of Scope (Deferred).

## Tech stack
- **Unchanged:** the agent is one stdlib-only file, Python 3.9+. The API is Python 3.14, FastAPI and PostgreSQL.
  `cryptography` 50.x stays for Ed25519.
- **No new dependency.** SLH-DSA is in no released `cryptography` version (51.0.0, 1 Dec 2026, has none), so
  `slhdsa.py` is written against FIPS 205.
- **Correctness proof:**
  - It must pass NIST's ACVP known-answer vectors for SLH-DSA-SHA2-192s.
  - It must cross-verify both ways with OpenSSL 3.5+ (`openssl pkeyutl`): our signatures verify in OpenSSL, and OpenSSL's
    verify in ours.
- **Migration:** one migration adds a column for the agent link's TLS group, for each machine.

## Commands
```
API + agent tests:  (cd api && uv run ruff check src tests ../agent ../sandbox ../scripts && PYTHONUTF8=1 uv run pytest -q)
SLH-DSA vectors:    (cd api && PYTHONUTF8=1 uv run pytest -q tests/test_slhdsa.py)
Agent on Linux:     wsl -d Ubuntu -- python3 -m pytest api/tests/test_agent_ed25519.py api/tests/test_agent_slhdsa.py
Web:                (cd web && npm test && npx tsc --noEmit && npm run build && npm run e2e)
Docs checks:        (cd api && PYTHONUTF8=1 uv run python ../scripts/check_docs.py && uv run python ../scripts/export_api_docs.py --check)
Release proof:      (cd api && uv run python ../sandbox/testrelease.py)      # signs, relays and installs a test release
OpenSSL cross-check: openssl pkeyutl -verify -rawin -pubin -inkey slh.pub.pem -in release.json -sigfile release.json.slh-dsa.sig
```

## Project structure (what this phase touches)
```
api/src/nimstead/slhdsa.py            → FIPS 205 SLH-DSA-SHA2-192s keygen/sign/verify, stdlib only (new)
agent/nimstead_agent.py               → tagged RELEASE_KEYS, composite verify, no-downgrade, TLS group; AGENT_VERSION 0.13.0
scripts/sign_release.py, .github/workflows/release.yml → second signature, second secret NIMSTEAD_RELEASE_SLH_KEY
api/src/nimstead/evidence.py, verify_pack.py, keys.py → format 2, composite pack signing and checkpoints, Vault slh-dsa
api/src/nimstead/app.py, updates.py, db.py, migrations/ → relay both signatures, key parsing, link group per machine
deploy/update.sh                      → fetch and require both signatures
web/src/assets.tsx, evidence.tsx, settings → link state, "Ed25519 only" label
api/tests/test_slhdsa.py, test_agent_slhdsa.py, fixtures/slhdsa/ (ACVP vectors) (new); test_updates.py, test_evidence.py
docs/explanation/post-quantum.md (new), docs/how-to/configure-https.md, verify-evidence.md, verify-agent-release.md,
docs/release-keys.md, docs/reference/evidence-format.md, README.md, CHANGELOG.md, STATUS.md, DECISIONS.md
```

## Code style
Follow the file you are in. Crypto code reads like the standard it implements: FIPS 205 algorithm numbers and names in
the docstrings, one function per algorithm, and no cleverness the standard doesn't have. Lengths are checked before any
maths, as the agent's Ed25519 verifier already does:
```python
def slh_verify(pk: bytes, msg: bytes, sig: bytes) -> bool:
    """FIPS 205 Algorithm 24 (slh_verify, pure, empty context) for SLH-DSA-SHA2-192s. False on any malformed input."""
    if len(pk) != 2 * N or len(sig) != SIG_BYTES:
        return False
```

## Testing strategy
- **Known answers:** the ACVP keygen, sign and verify vectors for SLH-DSA-SHA2-192s pass in `slhdsa.py` and in each
  embedded copy.
- **Cross-implementation:** signatures from `slhdsa.py` verify in OpenSSL 3.5+, and OpenSSL's verify in ours. This runs in
  WSL Debian 13, whose OpenSSL is 3.5.
- **Hostile input**, in the style of `test_agent_ed25519.py`:
  - Every flipped bit in a signature, key and message fails.
  - Truncated, extended or empty signatures fail.
  - The wrong parameter set's key fails.
  - A copy-drift test covers the embedded copies.
- **Composite rule** (agent, server relay, `update.sh`, `verify-release`):
  - Both signatures good: accepted.
  - Either missing: refused.
  - Either wrong: refused.
  - An Ed25519-only release offered to an agent that pins an SLH-DSA key: refused. An older agent still accepts it.
  - The backup key of each algorithm works alone.
- **Evidence:**
  - A format 2 pack verifies.
  - Format 1 packs verify, with their label.
  - Tampering with either signature, either key or any entry fails.
  - The first composite checkpoint covers the earlier chain hash.
  - Vault without `slh-dsa` gives an Ed25519-only pack that says so.
- **Link state:** the agent's group read from a real handshake to a local hybrid-enabled server and to a classical-only
  one. Older Python versions report "can't tell". The server stores the state and shows it.
- **e2e:** the machine page's link state and the Evidence label; axe clean at 1440 and 375, light and dark.
- **Review:** an independent code review and a security audit of `slhdsa.py` and every verifier against FIPS 205. Every
  finding is fixed with a test that fails first. A mutation check of `slh_verify` and the composite rule.

## Boundaries
- **Always:**
  - Both signatures must verify, and failure is loud.
  - Never accept a signature because a key or field is missing, and never fall back to one algorithm once both are pinned.
  - Keep Ed25519 alongside SLH-DSA (hybrid, as NCSC and BSI ask during migration).
  - Keep `release.json.sig` byte-compatible so old agents can still reach 0.13.0.
  - Tests are written before commits, and each fix comes with a test that fails without it.
  - Check the branch right before each commit (shared checkout).
- **Ask first:**
  - Generating the real SLH-DSA release keys and adding the `NIMSTEAD_RELEASE_SLH_KEY` secret. These are the owner's: the
    backup key goes to their password manager.
  - Approving the `release` environment gate.
  - Any change to checkpoint cadence or retention.
  - Adding any dependency (none is planned).
- **Never:**
  - Commit a private key, or write one inside the repo.
  - Drop or weaken the Ed25519 signature.
  - Change `nimstead-evidence/1` verification so that existing packs stop verifying.
  - Use ML-DSA or an experimental Vault key type in place of SLH-DSA without a new decision.
  - Roll our own anything beyond FIPS 205 as written.

## Success criteria
1. **Correct.**
   - `slhdsa.py` passes every ACVP SLH-DSA-SHA2-192s vector.
   - 100 random messages cross-verify with OpenSSL 3.5+ in both directions.
   - Every embedded copy is byte-identical to `slhdsa.py`.
2. **Updates are composite.**
   - In `sandbox/testrelease.py`, a 0.12.x agent updates to 0.13.0 over Ed25519 alone.
   - From then on, that agent refuses an otherwise valid release that lacks the SLH-DSA signature, has a wrong one, or is
     signed by an unpinned SLH-DSA key, and the machine page says why.
   - It accepts a release signed by each backup pair.
   - `deploy/update.sh` and `verify-release` agree on every case.
3. **Evidence is composite.**
   - A 0.17.0 pack verifies with `verify.py` on a machine with only Python and `cryptography`, and each signature also
     verifies with the documented `openssl pkeyutl` command.
   - A 0.16.0 pack still verifies, labelled Ed25519-only.
   - The pack states the first quantum-safe checkpoint, and that checkpoint's chain hash covers all earlier entries.
4. **Fast enough.** Measured on the dev machine and recorded:
   - Agent composite verify is under 1 s.
   - Signing a pack adds under 30 s.
   - `verify.py` on a year-long pack takes under 2 minutes.
   - `verify_chain` on the 1,000-machine perf fleet slows by under 10%.
5. **Links are visible.**
   - Against a local Caddy with hybrid key exchange, an agent on Python 3.15 shows "Quantum-safe link (X25519MLKEM768)".
   - Against an nginx with `ssl_ecdh_curve x25519`, it shows "Not quantum-safe".
   - An agent on Python 3.9 shows "Can't tell" with the reason.
   - CI fails if the server image's OpenSSL is older than 3.5.
6. **Honest.** `docs/explanation/post-quantum.md` lists what is not yet quantum-safe (see Deferred) in plain words, and
   nothing in the UI or docs claims more.

## Out of Scope (Deferred)
- **Finding quantum-weak crypto on customer fleets.** Examples: sshd without `mlkem768x25519-sha256`, TLS services
  without a hybrid group, old OpenSSH or OpenSSL. The owner chose to protect Nimstead first. The data is mostly already
  read and then thrown away: `sshd -T` KexAlgorithms are in the fixtures but dropped. This is the obvious V2.
- **Agent key rotation.** A harvested `nma_` key from a classical link stays valid until re-enrolment. Rotation limits
  its life. This is the next most valuable item after V1.
- **AES-256 for secrets at rest** (Fernet is AES-128). NIST IR 8547 keeps AES-128, and Grover's algorithm is not a
  practical threat to it. The case for AES-256 is CNSA 2.0 compliance only.
- **Rotation of the local evidence and Fernet keys.** This gap exists today and is not quantum-specific.
- **ML-DSA in SSO tokens.** That waits on identity providers offering it.
- **Post-quantum Sigstore attestations.** These are in GitHub's hands.
- **Authenticode on Windows** (DECISIONS 119 stands).
- **AI-speed attackers** (shorter session lifetimes, passkeys) and **hardening `ai.py`**, both offered and not chosen.
  Found in passing: `ai.py` puts scanned `package` and `installed_version` text in the block labelled "trusted", not the
  fenced one.
- **Found in passing:** `keys.py` doesn't require `https` for `NIMSTEAD_VAULT_ADDR`, so the Vault token can travel in
  plain text.

## Open questions (each with a recommendation; the owner decides)
1. **Checkpoint cadence.** At 16 KB per SLH-DSA signature, hourly composite checkpoints add about 140 MB per organisation
   per year, and a year of pure-Python verification takes minutes.
   - *Recommend:* hourly checkpoints stay Ed25519. The first checkpoint of each UTC day, and every pack, are composite.
   - Quantum-safe anchoring is then never more than 24 hours stale.
2. **Parameter set.** *Recommend:* SLH-DSA-SHA2-192s, NIST category 3, matching NCSC's ML-KEM-768 and ML-DSA-65 level.
   - 128s halves the size (category 1).
   - 256s gives category 5 (CNSA 2.0 level) at 29.8 KB per signature and is slower.
3. **Vault mode.** HashiCorp marks transit `slh-dsa` as experimental and Enterprise-only.
   - *Recommend:* use it when present. Otherwise say "Ed25519 only" plainly, as in Scope 4.
   - The alternative is to allow a local SLH-DSA key file in Vault mode. That would break DECISIONS 23's "key never leaves
     Vault" rule.
4. **Signing speed.** Pure-Python 192s signing is estimated at about 10 s. That is fine for releases and daily
   checkpoints and borderline for an on-demand pack.
   - *Recommend:* measure first (plan task 1).
   - If it is over budget, the server signs through the OpenSSL 3.5 in its image (`openssl pkeyutl`) and keeps
     `slhdsa.py` for verifying.

## Sources (read 2026-12-03)
- NSA advisory, 2 Dec 2026: [The Register](https://www.theregister.com/security/2026/12/02/nsa-pushes-post-quantum-cryptography-but-quantum-computers-not-the-cause/5314095)
- Anthropic lattice papers, 30 Nov 2026: [Anthropic on X](https://x.com/AnthropicAI/status/2127538548119339339), [Tenable FAQ](https://www.tenable.com/blog/anthropics-lattice-cryptography-papers-what-they-mean-for-post-quantum-security)
- NIST IR 8547 final: [CSA research note](https://labs.cloudsecurityalliance.org/research/csa-research-note-nist-ir8547-pqc-transition-20261030-csa-st/)
- NCSC: [Using TLS to protect data](https://www.ncsc.gov.uk/guidance/using-tls-to-protect-data), [PQC migration timelines](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines)
- OpenSSH: [Post-quantum cryptography](https://www.openssh.org/pq.html)
- pyca/cryptography: [changelog](https://cryptography.io/en/latest/changelog/)
- OpenSSL SLH-DSA: [EVP_SIGNATURE-SLH-DSA](https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-SLH-DSA/)
- Vault transit: [API docs](https://developer.hashicorp.com/vault/api-docs/secret/transit)
- Python `ssl` groups: [cpython#136306](https://github.com/python/cpython/issues/136306)
- RSA-2048 resource estimates: [The Quantum Insider](https://thequantuminsider.com/2026/10/29/alice-bob-22593-qubits-break-rsa-2048/)
