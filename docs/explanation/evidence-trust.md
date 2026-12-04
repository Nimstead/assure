# What an evidence signature proves

An evidence pack lets a reviewer check exported records without contacting the Assure server. Its signature protects the exact pack bytes. Ledger hashes and signed checkpoints expose inconsistent or shortened history.

## The key must be trusted separately

Packs from 0.17.0 carry two signatures, Ed25519 and SLH-DSA, and both must verify, so a future quantum computer can't make a pack that verifies ([why](post-quantum.md)). A public key inside a pack is not, by itself, a trust anchor. Someone who can replace both the pack and its key can create a different valid signature. The reviewer needs the expected fingerprint through a separate trusted channel.

## Integrity and completeness are different

A valid signature establishes integrity under the accepted key. It does not establish that every host reported, every check ran, or every control was satisfied. Coverage and time period remain part of the review.

Restoring an old database can remove later ledger entries. Checkpoints outside that database can reveal the shortening. With checkpoints in object-locked S3, the Evidence page can show a shortened ledger after an older backup is restored. The warning may describe a legitimate recovery. Use the newest recoverable backup and record the restore for the auditor. The missing period must still be explained.

See [export evidence](../how-to/export-evidence.md), [verify a pack](../how-to/verify-evidence.md), and [restore a backup](../how-to/restore.md).
