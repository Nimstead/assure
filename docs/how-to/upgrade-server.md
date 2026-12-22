# Upgrade the server

Update a Docker Compose installation to an eligible signed release. You need root access to the Docker host and a recoverable [backup](back-up.md).

## Check the target and checkout

1. Open **Settings → This server** to check the installed version and available update.
2. Check `NIMSTEAD_UPDATE_CHANNEL` in `.env`. Its default is `stable`. Select `preview` only if you intend to receive early releases.
3. Check that the checkout has no local changes or untracked files. Ignored files such as `.env` and `backups/` are allowed.
4. If you run the updater as root, check that root owns every checkout file and that other users cannot write them.

The updater does not use `compose.override.yaml`. Do not rely on that file for this deployment.

## Preview and apply the update

1. From the checkout on the Docker host, inspect the proposed update:

```bash
sudo deploy/update.sh --dry-run
```

2. Review the target release and planned effects.
3. Apply the update:

```bash
sudo deploy/update.sh
```

The updater requires a signed release whose tag matches the signed commit. It builds from a copy in `deploy/.update-build` while the old server runs. It then stops the server briefly, saves a quiet database backup in `backups/`, and only then checks the new release out.

The new server applies migrations at startup. The updater waits up to five minutes for `/api/health`, then restarts feed updates. If health fails, it saves what the new version's database holds in `backups/`, then restores the previous version and database backup. It restores beside the current database and swaps the two at the end, so the disk needs room for a second copy. A failure sends an alert.

## Verify the result

1. Confirm the version in **Settings → This server**.
2. Confirm that the feed updater runs.
3. Check the update outcome in **Settings**.

Eligible agents check for updates at their next run, subject to local consent and the organisation's pause setting.

## If an update is interrupted

If the updater is killed or the host loses power, run it again:

```bash
sudo deploy/update.sh
```

It first finishes or undoes the interrupted update, from the progress it keeps in `deploy/.update-state`:

- **The new version hadn't started.** The old one starts again on its unchanged database, and the update is offered again.
- **The new version had started.** If it answers `/api/health` within five minutes, the update is finished. If not, it is rolled back.
- **A rollback was under way.** The rollback is finished. If the old version already answers, its database is left as it is.

The nightly timer does the same at its next run. Until then the server can be down, so don't wait for it, and don't start the containers by hand first: the new version's feed updater signs checkpoints that a later rollback can't take back. `--dry-run` only says that an update was interrupted.

If the progress file is damaged, or someone has since checked out another version, the updater refuses and changes nothing. Check that Assure runs and has its data, then delete `deploy/.update-state`.

## Recover from a failed update

1. If automatic rollback failed, restore the backup the message names. This replaces the current database, so keep the `-after-failed-update-` file beside it if there is one:

```bash
docker compose stop app feeds
docker compose exec -T db sh -c 'dropdb -U nimstead --force nimstead && createdb -U nimstead nimstead'
docker compose exec -T db pg_restore -U nimstead -d nimstead --no-owner < backups/<the backup>.dump
docker compose up -d
```

2. Confirm that the restored server and database are healthy.
3. Only then delete `deploy/last-update.json` to clear the updater's refusal.

The updater refuses further updates while that file records `rollback_failed`. This prevents an update over a database that isn't the old version's.

After a successful rollback, the updater remembers the rolled-back release and skips it automatically. Later refusals preserve that record. Once the problem is corrected, use `deploy/update.sh --to vX.Y.Z` to request that release explicitly.

The automatic rollback happens before the feed service starts writing checkpoints, so it is safe. Going back by hand from 0.17.0 or later to 0.16 or earlier, after it has run, has a deadline. That includes restoring an older version. Return to 0.17.0 or later before 00:00 UTC. A whole UTC day of checkpoints without an SLH-DSA signature stops evidence packs for good. See [Going back to an older server](../explanation/post-quantum.md#going-back-to-an-older-server).

## Enable nightly updates

After you verify a manual update, install the timer if you want automatic updates between 03:00 and 04:00:

```bash
sudo deploy/update.sh --install-timer
```

For channel eligibility and signature boundaries, see [signed updates](../explanation/signed-updates.md) and [configuration](../configuration.md).
