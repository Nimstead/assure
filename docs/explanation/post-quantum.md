# Quantum-safe signatures and links

A large enough quantum computer would forge Ed25519 signatures from their public keys and decrypt recorded TLS traffic whose key exchange was classical. Nobody has built one, but agents and evidence packs last for years, so Assure protects itself now. This page says what is protected, how, and what isn't yet.

## What is protected

From Assure 0.17.0 and agent 0.13.0:

- **Agent updates.** Each release carries two signatures over the same `release.json`: Ed25519 (`release.json.sig`) and SLH-DSA-SHA2-192s (`release.json.slh-dsa.sig`). Once an agent pins an SLH-DSA release key, it installs a release only when both verify. A release with either one missing or wrong is refused, and the machine's page says so. There's no fallback to Ed25519 alone. The server relay, `deploy/update.sh`, `verify-release` and the release signer follow the same rule. See [release keys](../release-keys.md).
- **Evidence packs.** A pack says `nimstead-evidence/2` and carries both signatures and both public keys. One fingerprint, SHA-256 over the two raw keys, pins the pair. `verify.py` checks both offline with no new dependency, and `openssl pkeyutl` (3.5 or later) can check each one. See [verify an evidence pack](../how-to/verify-evidence.md).
- **Ledger history.** Each UTC day's first checkpoint also carries an SLH-DSA signature. It signs the chain hash, and the chain hash commits to every earlier entry, so the first such checkpoint protects all history before the upgrade too. A pack's `ledger.quantum_safe_from` names it.
- **Links.** Each machine's page says whether its agent's last link to the server used hybrid key exchange (X25519MLKEM768), didn't, or can't tell, and Settings counts each. [Configure HTTPS](../how-to/configure-https.md#quantum-safe-key-exchange) shows how to turn it on in the reverse proxy. CI checks that the server image has OpenSSL 3.5 or later, so its own outbound links (advisory feeds, GitHub, the identity provider) offer it too.

Packs made before 0.17.0 still verify. `verify.py` labels them "signed with Ed25519 only (not quantum-safe)".

## Why both signatures, and why SLH-DSA

Breaking a composite signature takes two unrelated breakthroughs. Shor's algorithm on a quantum computer breaks Ed25519. SLH-DSA (FIPS 205) rests only on SHA-2, so breaking it needs SHA-2 broken. Keeping Ed25519 also means a flaw in the newer scheme alone can't let a forgery through.

ML-DSA, the lattice signature, wasn't chosen. In November 2026 Anthropic published an AI-found quantum attack on the structured lattices under ML-KEM and ML-DSA. It is far from practical, but it lowers long-term confidence in them. Adding ML-DSA would add that dependency without a second independent assumption. Hash-based signatures are also what CNSA 2.0 asks for when signing software.

The 192s parameter set is NIST category 3, the level NCSC recommends for most uses. Its signatures are 16,224 bytes and its public keys 48 bytes. Signing takes a few seconds in pure Python. Assure signs a release once, a pack on request, and one checkpoint a day this way. Verifying takes a few milliseconds.

No released `cryptography` version has SLH-DSA, and the agent and `verify.py` must stay single files, so Assure has its own standard-library implementation. It passes NIST's ACVP test vectors, and its signatures verify in OpenSSL 3.5 and OpenSSL's verify in it, both ways.

## Vault

With Vault, the SLH-DSA key lives in transit like the Ed25519 one and never leaves it. Vault Enterprise has SLH-DSA keys. The operator creates one; Assure never does:

```bash
vault write transit/keys/nimstead-evidence-slh type=slh-dsa parameter_set=slh-dsa-sha2-192s
```

Set `NIMSTEAD_VAULT_SLH_KEY` for another name. Assure checks each Vault signature locally before using it. Without that key, packs stay Ed25519-only, and the Evidence page and the pack say why. There's no local fallback.

## Going back to an older server

Once a day has a co-signed checkpoint, every later UTC day that has checkpoints must have a co-signed one too. A day without one looks the same as a day whose SLH-DSA signatures were removed, so the server refuses to sign evidence packs until that day is out of the chain, which is never. Checkpoints live outside the database (or in object-locked S3), so a rollback of the database doesn't remove them. If you go back to 0.16 or earlier after 0.17.0 has run, return to 0.17.0 or later before 00:00 UTC.

## Not yet quantum-safe

- **Agent keys sent over a classical link.** If a machine's link isn't quantum-safe, someone who records its traffic could later learn its agent key. That key stays valid until the machine is enrolled again. Turn on hybrid key exchange in the proxy, and re-enrol a machine whose link wasn't quantum-safe if you need to rule this out.
- **Your fleet's own crypto.** Outside-in scans flag a website whose HTTPS doesn't pick hybrid key exchange (`NIM-TLS-NOT-QUANTUM-SAFE`, see [external scans](../reference/external-scans.md); [configure HTTPS](../how-to/configure-https.md#quantum-safe-key-exchange) shows the fix for common proxies). Assure doesn't yet flag machines inside your network whose SSH or TLS services lack it, or whose OpenSSH or OpenSSL is too old for it.
- **Secrets stored by the server** use AES-128 (Fernet). NIST still approves AES-128, and quantum computers aren't a practical threat to it. AES-256 would matter only for CNSA 2.0 compliance.
- **Sign-in tokens from your identity provider** use the provider's algorithms. Moving those waits on providers.
- **Build provenance** attestations on GitHub releases are signed by GitHub's Sigstore keys, which are classical.
- **Linux agents that can't tell.** An agent can name its link's key exchange only on Python 3.15 or later. Windows agents bring their own 3.15. A Linux agent on an older Python says "can't tell", unless its OpenSSL is older than 3.5, which means classical.

## Sources

- NIST, [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) (SLH-DSA), and IR 8547: quantum-vulnerable signatures and key exchange are deprecated after 2030 and disallowed after 2035 ([summary](https://labs.cloudsecurityalliance.org/research/csa-research-note-nist-ir8547-pqc-transition-20261030-csa-st/)).
- NCSC, [migration timelines](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines) and [using TLS](https://www.ncsc.gov.uk/guidance/using-tls-to-protect-data).
- Anthropic's lattice papers, 30 November 2026, [explained by Tenable](https://www.tenable.com/blog/anthropics-lattice-cryptography-papers-what-they-mean-for-post-quantum-security).
- NSA's call to speed up migration, 2 December 2026, [reported by The Register](https://www.theregister.com/security/2026/12/02/nsa-pushes-post-quantum-cryptography-but-quantum-computers-not-the-cause/5314095).
- OpenSSL 3.5, [SLH-DSA signatures](https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-SLH-DSA/).
- Decisions: `DECISIONS.md` 174 onward.
