# Verify an evidence pack

Use this procedure to check a downloaded pack without contacting the Assure server. You need the API development environment and an evidence key fingerprint received through a trusted channel outside the pack. The standalone verifier also supports Python 3.9 or later with the `cryptography` package installed.

1. Obtain the verifier from a trusted Assure checkout at `api/src/nimstead/verify_pack.py`. Do not execute a verifier supplied inside an untrusted pack.
2. Extract `pack.json`, `pack.sig`, and `public_key.pem` from the downloaded evidence ZIP into a working directory. A pack from Assure 0.17.0 or later also has `pack.slh-dsa.sig` and `public_key_slh-dsa.pem`: extract those too.
3. Set `EXPECTED_FINGERPRINT` to the SHA-256 fingerprint your operator supplied independently. For a pack from 0.17.0 or later (`nimstead-evidence/2`) it covers both keys. A pack made before 0.17.0 (`nimstead-evidence/1`) verifies against the Ed25519 key's own fingerprint, which the Evidence page shows as the fingerprint for packs made before 0.17.0; the pair's fingerprint never fits it.
4. From an API development environment with dependencies installed, run:

   ```bash
   uv run python -m nimstead.verify_pack /path/to/pack.json /path/to/pack.sig \
     /path/to/public_key.pem --expect-fingerprint "$EXPECTED_FINGERPRINT" \
     --slh-sig /path/to/pack.slh-dsa.sig --slh-key /path/to/public_key_slh-dsa.pem
   ```

   Leave out the last line for a pack without the SLH-DSA files.

5. Confirm exit status 0 and the message `OK: signature valid, ledger chain intact`. It's followed by `Signed with Ed25519 and SLH-DSA-SHA2-192s (quantum-safe)`, or by `Signed with Ed25519 only (not quantum-safe)` for an older pack. Check the printed organisation and verified domains against the organisation you intended to review.

A `nimstead-evidence/2` pack fails without its SLH-DSA files. Once you give them, both signatures are checked whatever format the pack claims, so relabelling a pack as format 1 doesn't get past a bad SLH-DSA signature.

To check the signatures with standard tools instead, use OpenSSL 3.5 or later and public keys obtained out of band:

```bash
base64 -d pack.sig > pack.sig.bin
openssl pkeyutl -verify -pubin -inkey trusted_key.pem -rawin -in pack.json -sigfile pack.sig.bin
base64 -d pack.slh-dsa.sig > pack.slh-dsa.sig.bin
openssl pkeyutl -verify -pubin -inkey trusted_key_slh-dsa.pem -rawin -in pack.json -sigfile pack.slh-dsa.sig.bin
```

That checks the signatures only, not the ledger chain or checkpoints.

A reported problem returns status 1. Malformed files can also raise a Python exception; that is a failed verification, not a verified pack. Obtain a fresh export and check the trusted fingerprint before trying again. Do not remove the fingerprint argument to bypass a mismatch.

After a Vault signing-key rotation, a pack lists the earlier public keys under its own signature, and checkpoints signed by them still verify. Use the `verify.py` from Assure 0.9.1 or later; an older verifier reports those checkpoints as failures. You still pin only the current fingerprint.

Verification checks the signatures over the exact pack bytes, entry hashes, entry order and links, the ledger head, and included signed checkpoints, including the SLH-DSA signature on each day's first checkpoint. It does not prove that a machine was scanned completely or that every claimed control was met. Review the pack's period, coverage, and findings separately.

If a checkpoint is past the ledger head, newer ledger entries are missing. Obtain the newest recoverable database or investigate the restore history before exporting again. Keep the original failed pack for the investigation.

Related: [inventory to evidence](../explanation/inventory-to-evidence.md), [key configuration](../configuration.md#keys-and-evidence-storage).
