#!/bin/sh
# Updates this Nimstead Assure install (Docker Compose + PostgreSQL, as in docs/install.md) to the newest signed release.
#
#   deploy/update.sh [--dry-run] [--to vX.Y.Z]   # as root (or a docker-group user) in the checkout, on the Docker host
#   NIMSTEAD_UPDATE_CHANNEL=preview|beta|stable (env or .env; default stable) picks which releases it takes
#   deploy/update.sh --install-timer             # opt-in: run it daily from a systemd timer
#
# Nothing changes unless the release is signed by a key pinned in the agent you're running now (DECISIONS 31-32), the
# tag points at exactly the signed commit, and this checkout has no local changes. Then: build (while the old version
# serves; a failed build changes nothing) -> stop app and feeds -> back up the quiet database -> check the release out and
# start the new app (migrations run on start) -> wait for /api/health on the new version -> start feeds. If it isn't
# healthy within 5 minutes, the previous version and the backed-up database are put back. A run that is cut short (kill,
# power cut) or can't go on (Docker is down) is finished or undone by the next one, from deploy/.update-state. Every outcome
# is written to the data volume (Settings shows it, and the next feed run alerts on failures) and to deploy/last-update.json.
set -eu
cd "$(dirname "$0")/.."
ROOT=$(pwd)
REPO_URL=${NIMSTEAD_REPO_URL:-https://github.com/Nimstead/assure}
HEALTH_TRIES=${NIMSTEAD_HEALTH_TRIES:-60}  # x 5 s
DRY=0
TO=""
while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY=1; shift ;;
    --to) TO="$2"; shift 2 ;;
    --install-timer) INSTALL_TIMER=1; shift ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

# As root, everything here runs with root's power (the timer runs this very file): nobody else may be able to change it
root_only() {
  bad=$(find "$ROOT" \( ! -user 0 -o -perm /022 \) ! -type l -print -quit 2>/dev/null)
  [ -z "$bad" ] || { echo "error: $bad is not owned by root or is writable by others; as root, update.sh only runs from a checkout only root can change (chown -R root:root $ROOT; chmod -R go-w $ROOT)" >&2; exit 1; }
}
[ "$(id -u)" != 0 ] || root_only

if [ "${INSTALL_TIMER:-0}" = 1 ]; then
  [ "$(id -u)" = 0 ] || { echo "error: run as root to install the timer" >&2; exit 1; }
  cat > /etc/systemd/system/nimstead-update.service <<UNIT
[Unit]
Description=Update Nimstead Assure to the newest signed release
After=docker.service network-online.target
[Service]
Type=oneshot
ExecStart=/bin/sh "$ROOT/deploy/update.sh"
UNIT
  cat > /etc/systemd/system/nimstead-update.timer <<UNIT
[Unit]
Description=Daily Nimstead Assure update check
[Timer]
OnCalendar=*-*-* 03:00:00
RandomizedDelaySec=1h
Persistent=true
[Install]
WantedBy=timers.target
UNIT
  systemctl daemon-reload
  systemctl enable --now nimstead-update.timer
  echo "Nimstead Assure will update itself daily (03:00-04:00). Turn off with: systemctl disable --now nimstead-update.timer"
  exit 0
fi

for c in git curl python3 sha256sum tar flock; do
  command -v "$c" >/dev/null || { echo "error: $c is required" >&2; exit 1; }
done
# -f: only the released compose.yaml, never a compose.override.yaml that Compose would otherwise merge in silently
if docker compose version >/dev/null 2>&1; then DC="docker compose -f compose.yaml"; else DC="docker-compose -f compose.yaml"; fi
# Docker commands this script started hold the lock too, so after a kill the next run waits for them to end
exec 9>"$ROOT/deploy/.update.lock"
flock -n 9 || { echo "another update is running" >&2; exit 1; }
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
trap 'exit 130' INT  # bash as /bin/sh would carry on with the next command

die() { echo "error: $1. Run deploy/update.sh again once that's fixed: it goes on from here." >&2; exit 1; }
version() { sed -n 's/^version = "\(.*\)"$/\1/p'; }
CUR=$(version < api/pyproject.toml)

# status OUTCOME TO ERROR: recorded on the host and in the data volume, whether or not the app is running
status() {
  python3 -I -c 'import json, sys, datetime
print(json.dumps({"outcome": sys.argv[1], "from": sys.argv[2], "to": sys.argv[3], "error": sys.argv[4] or None,
                  "at": datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None).isoformat(timespec="seconds")}))' \
    "$1" "$CUR" "$2" "${3:-}" > "$WORK/status.json"
  cp "$WORK/status.json" deploy/last-update.json
  $DC run --rm --no-deps -T --entrypoint sh app -c 'mkdir -p /data/release && cat > /data/release/update-status.json' \
    < "$WORK/status.json" >/dev/null 2>&1 || echo "warning: couldn't record the outcome in the data volume" >&2
}
# a refusal doesn't replace a rollback's record: that's what keeps the rolled-back release from being retried
refuse() {
  echo "update refused: $2" >&2
  [ "$DRY" = 1 ] || case "$(last outcome)" in rolled_back|rollback_failed) ;; *) status refused "$1" "$2" ;; esac
  exit 1
}
# last FIELD: the previous run's outcome. After a failed rollback the database may still be the new version's, so nothing goes on top of
# it (and the record stays as it is); a release that was rolled back is only retried when asked for with --to.
last() { python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1])).get(sys.argv[2]) or "")' deploy/last-update.json "$1" 2>/dev/null || true; }
STATE=deploy/.update-state
if [ "$(last outcome)" = rollback_failed ] && [ ! -e "$STATE" ]; then  # with it, the rollback is tried again below
  echo "update refused: the last update's rollback failed ($(last error)). Restore the backup by hand (docs/how-to/upgrade-server.md), then delete deploy/last-update.json." >&2
  exit 1
fi

# --- start, health gate, rollback: used by an update and by the recovery of one that was cut short --------------------
# mark PHASE: how far this update got, for the next run if this one is cut short. Later releases' scripts read this line
# too, so new fields only go at its end. stopping: the new version hasn't run. started: it may have changed the database,
# and $DUMP is whole. healthy: it stays. rollback: the backup is being put back, in place of database $DBID. restored: it is back.
DBID=""
FROM=""  # what a rollback says about the database, when it isn't the backup
mark() {
  ( umask 077; echo "$1 $PREV $COMMIT $DUMP $DBID" > "$STATE.new" ) && sync && mv "$STATE.new" "$STATE" && sync && PHASE=$1
}
unmark() { sync; rm -f "$STATE"; }  # the outcome is on disk first
dump() {  # dump FILE: the whole database, or no FILE
  ( umask 077; $DC exec -T db pg_dump -U nimstead -Fc nimstead > "$1.part" ) && [ -s "$1.part" ] && mv "$1.part" "$1" && return
  rm -f "$1.part"
  return 1
}
# --force: exactly the commit, also over the mix of files and the lock that a checkout cut short leaves behind
# On disk before anything is started from it: a file git just wrote can be empty after a power cut, this script too
checkout() {
  rm -f "$(git rev-parse --git-path index.lock)"
  git -c advice.detachedHead=false checkout --quiet --force "$1" 2>"$WORK/git.log" && sync && return
  GITERR=$(tail -c 300 "$WORK/git.log")
  return 1
}
# The old version's files, without those a cut-short checkout added. What rm can't remove is for the checkout to judge: a file
# of the new version can be a folder in the old one
back() {
  git diff --no-renames --diff-filter=A --name-only -z "$PREV" "$COMMIT" | xargs -0 rm -f 2>/dev/null || true
  checkout "$PREV"
}
clean() {
  CHANGES=$(git status --porcelain) || { WHY="git can't read this checkout (as root, it must be owned by root: see git's safe.directory)"; return 1; }
  [ -z "$CHANGES" ] || { WHY="this checkout has local changes or untracked files (they'd be built into the image); update.sh only updates unmodified release checkouts"; return 1; }
}

# The database's own id: a restore, ours or one by hand, makes another one. Nothing while the server doesn't answer
dbid() { $DC exec -T db psql -U nimstead -d postgres -tAc "select oid from pg_database where datname = 'nimstead'" 2>/dev/null </dev/null; }
ready() {  # Docker and the database answer; the database may still be starting after a reboot
  [ -z "$(dbid)" ] || return 0
  $DC up -d db >/dev/null 2>&1 || return 1
  i=0
  until [ -n "$(dbid)" ]; do
    i=$((i + 1))
    [ "$i" -lt "$HEALTH_TRIES" ] || return 1
    sleep 5
  done
}
# The stopped containers as they are, so it needs no build; if they're gone, new ones
old_again() { $DC start app feeds >/dev/null 2>&1 || $DC up -d >/dev/null 2>&1; }
unchanged() {  # unchanged WHY: the new version never ran. The old one goes on with its own database, whatever its files are like
  if back; then whole=1; else whole=""; fi
  # not on the new version's checkout: the next run would take what the database holds for the new version's
  { [ "$(git rev-parse HEAD)" = "$PREV" ] && old_again; } || die "$1; couldn't start $CUR again either"
  [ -n "$whole" ] || die "$1; $CUR is running again, but its files couldn't be put back ($GITERR)"
  unmark
  refuse "$TARGET" "$1; $CUR is running again, unchanged"
}

runs() {  # the app's container runs; for a minute, as Docker waits that long before it restarts one that stopped (no database yet)
  i=0
  until $DC exec -T app true >/dev/null 2>&1; do
    i=$((i + 1))
    [ "$i" -lt 12 ] || return 1
    sleep 5
  done
}
healthy() {  # healthy VERSION [TRIES]: /api/health answers ok for exactly that version
  i=0
  while [ "$i" -lt "${2:-$HEALTH_TRIES}" ]; do
    if $DC exec -T app python -c "import json, urllib.request, sys
r = json.load(urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=5))
sys.exit(0 if r['status'] == 'ok' and r['version'] == '$1' else 1)" >/dev/null 2>&1; then return 0; fi
    i=$((i + 1))
    sleep 5
  done
  return 1
}

# judge: the new version was started; it stays, or is rolled back. An update that's being recovered may have served for weeks,
# so there the database must answer before "unhealthy" is a verdict on the new version
judge() {
  if healthy "$NEW" || { [ -n "$RECOVER" ] && { ready || die "the database isn't answering"; } && healthy "$NEW"; }; then
    mark healthy || die "$NEW is healthy, but couldn't write $STATE"
    finish
  fi
  ERR="version $NEW didn't become healthy within $((HEALTH_TRIES * 5)) s: $($DC logs --no-color --tail 5 app 2>&1 | sed "s/$(printf '\033')\[[0-9;]*[A-Za-z]//g" | tr '\n' ' ' | tail -c 300)"
  rollback
}

finish() {
  $DC up -d feeds >"$WORK/up.log" 2>&1 || die "$NEW is running, but its feed updater couldn't be started: $(tail -c 300 "$WORK/up.log")"
  # hand agents this release now rather than at the next feed run (the app checks the signatures again before relaying);
  # its SLH-DSA signature too, or no stale one from an older release: an agent that pins SLH-DSA keys needs both
  if [ -s "$WORK/release.json" ]; then  # not when recovering: the next feed run fetches it
    {
      if [ -s "$WORK/release.json.slh-dsa.sig" ]; then
        $DC exec -T app sh -c 'mkdir -p /data/release && cat > /data/release/release.json.slh-dsa.sig' < "$WORK/release.json.slh-dsa.sig"
      else
        $DC exec -T app sh -c 'rm -f /data/release/release.json.slh-dsa.sig'
      fi &&
      $DC exec -T app sh -c 'mkdir -p /data/release && cat > /data/release/release.json.sig' < "$WORK/release.json.sig" &&
      $DC exec -T app sh -c 'cat > /data/release/release.json' < "$WORK/release.json"
    } || echo "warning: couldn't hand agents this release yet; the next feed run does" >&2
  fi
  status updated "$NEW"
  unmark
  echo "Nimstead Assure updated to $NEW."
  exit 0
}

# Restores beside the current database, then swaps the two in one transaction, so a whole one is always there. Never into the
# current one: the new version's migrations may have added tables a plain restore would leave behind.
restore() {
  $DC exec -T db sh -c 'dropdb -U nimstead --if-exists --force nimstead_restored && createdb -U nimstead nimstead_restored' \
    && $DC exec -T db pg_restore -U nimstead -d nimstead_restored --no-owner < "$DUMP"
}
swap() {
  $DC exec -T db sh -c 'dropdb -U nimstead --if-exists --force nimstead_failed \
      && psql -qU nimstead -d postgres -v ON_ERROR_STOP=1 -c "select pg_terminate_backend(pid) from pg_stat_activity where datname = '"'nimstead'"'" \
        -c "alter database nimstead rename to nimstead_failed; alter database nimstead_restored rename to nimstead" >/dev/null'
}
tidy() {
  $DC exec -T db sh -c 'dropdb -U nimstead --if-exists --force nimstead_restored; dropdb -U nimstead --if-exists --force nimstead_failed' >/dev/null 2>&1 || true
}

undone() {  # undone WHY: the rollback can't go on now. The marker stays, so the next run does
  ERR="$ERR; $1; rollback to $CUR failed (backup: $ROOT/$DUMP). Fix that and run deploy/update.sh again: it finishes the rollback"
  echo "ROLLBACK FAILED: $ERR (docs/how-to/upgrade-server.md)." >&2  # first: recording it can fail too, on a full disk
  status rollback_failed "$NEW" "$ERR"
  exit 1
}

rollback() {  # $ERR says why. Can run again from wherever it was cut short, or failed.
  docker version >/dev/null 2>&1 || die "Docker isn't answering, so nothing says whether $NEW works"
  echo "$ERR; rolling back to $CUR" >&2
  if [ "$PHASE" != restored ]; then
    [ -n "$DBID" ] || DBID=$(dbid) || true
    mark rollback || undone "couldn't write $STATE"
    back || undone "couldn't check out $CUR: $GITERR"
    $DC stop app feeds >/dev/null 2>&1 || undone "couldn't stop $NEW"  # feeds too: someone may have started it
    ready || undone "the database isn't answering"
    NOW=$(dbid)
    if [ -n "$DBID" ] && [ "$DBID" != "$NOW" ]; then  # replaced already, by us or by hand, and maybe added to since
      FROM="the database it already had"
    else
      DBID=$NOW
      mark rollback || undone "couldn't write $STATE"
      # Agents kept reporting to the new version during the health check, and drop a job outcome once it's accepted: keep what
      # reached it, so those rows can be recovered by hand after the restore replaces them. No copy, no restore.
      AFTER="${DUMP%.dump}-after-failed-update-$(date -u +%Y%m%dT%H%M%SZ).dump"
      restore >"$WORK/restore.log" 2>&1 || { tidy; undone "restoring the backup failed: $(tail -c 300 "$WORK/restore.log")"; }
      dump "$AFTER" || { tidy; undone "couldn't save the current database, so the backup wasn't put in its place"; }
      ERR="$ERR; what agents sent $NEW is kept in $ROOT/$AFTER"
      swap >"$WORK/restore.log" 2>&1 || { tidy; undone "putting the backup in place failed: $(tail -c 300 "$WORK/restore.log")"; }
    fi
    mark restored || undone "couldn't write $STATE"
  fi
  tidy
  $DC up -d --build >"$WORK/up.log" 2>&1 || undone "couldn't start $CUR: $(tail -c 300 "$WORK/up.log")"
  healthy "$CUR" || undone "$CUR didn't become healthy"
  status rolled_back "$NEW" "$ERR"
  echo "Rolled back to $CUR with ${FROM:-the database from $DUMP}." >&2
  unmark
  exit 1
}

# --- an update that was cut short -----------------------------------------------------------------------------------
if [ -e "$STATE" ]; then
  HEAD=$(git rev-parse HEAD)
  read -r PHASE PREV COMMIT DUMP DBID _ < "$STATE" || true
  # Whole, and about this checkout; otherwise someone has moved on by hand, and nothing may be put back over that
  case "$PHASE $HEAD" in
    "stopping $PREV"|"started $PREV"|"started $COMMIT"|"healthy $COMMIT"|"rollback $COMMIT"|"rollback $PREV"|"restored $PREV") fits=1 ;;
    *) fits=0 ;;
  esac
  if [ "$fits" = 0 ] || ! echo "$PREV $COMMIT $DUMP" | grep -qxE '([0-9a-f]{40,64} ){2}backups/nimstead-[^ /]+\.dump'; then
    refuse "?" "an earlier update was cut short, but $STATE is damaged or isn't about this checkout. Check that Nimstead runs and has its data (backups/ has the backup if not), then delete $STATE"
  fi
  CUR=$(git show "$PREV:api/pyproject.toml" | version)
  NEW=$(git show "$COMMIT:api/pyproject.toml" | version)
  if [ "$DRY" = 1 ]; then
    echo "The update $CUR -> $NEW was cut short ($PHASE). The next run without --dry-run finishes or undoes it first."
    exit 0
  fi
  echo "The update $CUR -> $NEW was cut short ($PHASE); recovering."
  # The files first, as the version whose turn it is has them, since they say what to build and start. Then Docker and the
  # database: while they don't answer, nothing here says anything about either version
  new_files() {
    checkout "$COMMIT" || die "couldn't check out $NEW: $GITERR"
    clean || die "$WHY"
  }
  case "$PHASE $HEAD" in
    "started $PREV") back || die "couldn't check out $CUR: $GITERR"; PHASE=stopping ;;  # cut short in the checkout: the new version never ran
    started*|healthy*) new_files ;;
    rollback*|restored*) back || die "couldn't check out $CUR: $GITERR" ;;
  esac
  ready || die "Docker or the database isn't answering, so nothing was changed"
  RECOVER=1
  ERR="the rollback from $NEW hadn't finished"
  # A version that runs and answers keeps its database, as it may have added to it for weeks. After a reboot that takes a while
  if [ "$PHASE" = rollback ] && runs; then
    n=0  # not i: healthy counts with that one
    while [ "$PHASE" = rollback ] && [ "$n" -lt "$HEALTH_TRIES" ]; do
      n=$((n + 1))
      if healthy "$NEW" 1; then
        new_files
        PHASE=healthy
      elif healthy "$CUR" 1; then
        PHASE=restored
        FROM="the database it already had"
        ERR="$ERR; $CUR was already running, and its database was left as it is"
      fi
    done
  fi
  case "$PHASE" in
    stopping)
      old_again || die "couldn't start $CUR again"
      # its containers are the new version's if that one did run and someone has checked this one out by hand since
      healthy "$CUR" || die "$CUR was started, but doesn't answer as $CUR. If $NEW runs, check that out (git checkout --force $COMMIT); to go back to $CUR and the backup, see docs/how-to/upgrade-server.md"
      [ "$(last outcome)" = rolled_back ] || status refused "$NEW" "the update was cut short before $NEW started; $CUR is running again, unchanged"
      unmark
      echo "$CUR is running again, unchanged." ;;
    started)
      healthy "$NEW" 1 || $DC up -d app >"$WORK/up.log" 2>&1 || die "couldn't start $NEW: $(tail -c 300 "$WORK/up.log")"
      judge ;;
    healthy)
      mark healthy || die "couldn't write $STATE"
      $DC up -d >"$WORK/up.log" 2>&1 || die "couldn't start $NEW: $(tail -c 300 "$WORK/up.log")"
      finish ;;
    *) rollback ;;
  esac
fi
RECOVER=""

# --- choose and verify the target release --------------------------------------------------------------------------
# The channel this install follows (DECISIONS 33): preview, beta or stable; it takes its channel and anything more stable.
CHANNEL=${NIMSTEAD_UPDATE_CHANNEL:-$(sed -n 's/^NIMSTEAD_UPDATE_CHANNEL=//p' .env 2>/dev/null | tr -d "\"' \r" | tail -n1)}
CHANNEL=${CHANNEL:-stable}
rank() { case "$1" in preview) echo 0 ;; beta) echo 1 ;; stable) echo 2 ;; *) echo -1 ;; esac; }
[ "$(rank "$CHANNEL")" -ge 0 ] || refuse "${TO:-?}" "NIMSTEAD_UPDATE_CHANNEL must be preview, beta or stable, not '$CHANNEL'"
clean || refuse "${TO:-?}" "$WHY"
git fetch --quiet --tags origin || refuse "${TO:-?}" "git fetch failed (a release tag that moved is refused too)"

# verified TAG: 0 with $WORK/verified.json when TAG's manifest is signed by a pinned key and matches the tag's commit and
# agent; otherwise 1 with the reason in $WHY. The agent from the version running NOW checks the signature: its pinned
# keys are the ones already trusted.
field() { python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1])).get(sys.argv[2], ""))' "$WORK/verified.json" "$1"; }
verified() {
  WHY=""
  # shellcheck disable=SC2015  # intended: either download failing is the same refusal
  curl -fsSL "$REPO_URL/releases/download/$1/release.json" -o "$WORK/release.json" 2>/dev/null \
    && curl -fsSL "$REPO_URL/releases/download/$1/release.json.sig" -o "$WORK/release.json.sig" 2>/dev/null \
    || { WHY="couldn't download the signed release manifest for $1 (not signed yet?)"; return 1; }
  # An agent that can check SLH-DSA (0.13.0 on) gets the release's SLH-DSA signature too; once it pins an SLH-DSA key it
  # refuses a release without one (DECISIONS 174). An older running agent checks Ed25519 alone, so it can still update.
  slh=""
  rm -f "$WORK/release.json.slh-dsa.sig"  # never another tag's, from an earlier check in this run
  grep -q -- '--slh-sig' agent/nimstead_agent.py \
    && curl -fsSL "$REPO_URL/releases/download/$1/release.json.slh-dsa.sig" -o "$WORK/release.json.slh-dsa.sig" 2>/dev/null \
    && slh=1 || true
  if [ -n "$slh" ]; then set -- "$1" --slh-sig "$WORK/release.json.slh-dsa.sig"; else set -- "$1"; fi
  python3 -I agent/nimstead_agent.py verify-release "$WORK/release.json" "$WORK/release.json.sig" ${2+"$2"} ${3+"$3"} \
    > "$WORK/verified.json" 2> "$WORK/verify.err" \
    || { WHY="release signature check failed: $(tail -c 300 "$WORK/verify.err")"; return 1; }
  [ "$(field version)" = "${1#v}" ] || { WHY="signed manifest is for version $(field version), not ${1#v}"; return 1; }
  commit=$(git rev-parse "$1^{commit}")
  [ "$(field commit)" = "$commit" ] || { WHY="tag $1 points at $commit, but the release was signed for $(field commit)"; return 1; }
  [ "$(git show "$commit:agent/nimstead_agent.py" | sha256sum | cut -d' ' -f1)" = "$(field agent_sha256)" ] \
    || { WHY="the agent at $1 doesn't match the signed release"; return 1; }
}
channel_of() { c=$(field channel); echo "${c:-preview}"; }  # signed before channels existed (0.3.0): preview

TARGET=""
if [ -n "$TO" ]; then  # an explicit version must still be signed; the operator chose it, so any channel
  printf '%s\n' "$TO" | grep -qE '^v[0-9]+\.[0-9]+\.[0-9]+$' || refuse "$TO" "releases look like v1.2.3"
  verified "$TO" || refuse "$TO" "$WHY"
  TARGET=$TO
else
  # Releases are exactly vX.Y.Z (a stray tag like v1.0.0-rc1 is never picked); newest first, above the running version
  for t in $(git tag -l 'v*' | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sed 's/^v//' | sort -rV | sed 's/^/v/'); do
    [ "$(printf '%s\n%s\n' "$CUR" "${t#v}" | sort -V | tail -n1)" = "$CUR" ] && break  # reached our own version
    if [ "$(last outcome)" = rolled_back ] && [ "$(last to)" = "${t#v}" ]; then
      echo "skipping $t: it was rolled back at $(last at) (deploy/last-update.json); install it with --to $t once that's fixed"
      continue
    fi
    if verified "$t"; then
      if [ "$(rank "$(channel_of)")" -ge "$(rank "$CHANNEL")" ]; then TARGET=$t; break; fi
      echo "skipping $t: a $(channel_of) release (this install follows the $CHANNEL channel)"
    else
      echo "skipping $t: $WHY" >&2
    fi
  done
  if [ -z "$TARGET" ]; then
    echo "Nimstead Assure $CUR is up to date for the $CHANNEL channel."
    exit 0
  fi
fi
NEW=${TARGET#v}
[ "$(printf '%s\n%s\n' "$CUR" "$NEW" | sort -V | tail -n1)" != "$CUR" ] || refuse "$TARGET" "$TARGET isn't newer than the running $CUR"
COMMIT=$(git rev-parse "$TARGET^{commit}")

echo "Update $CUR -> $NEW ($(channel_of) release, $CHANNEL channel): signature, commit $COMMIT and agent verified."
if [ "$DRY" = 1 ]; then
  echo "Dry run: would back up the database, check out $TARGET, rebuild, and roll back to $CUR if it isn't healthy."
  exit 0
fi

# --- build, backup, update ------------------------------------------------------------------------------------------
# Build from a copy of the verified commit while the running version keeps serving: until the backup is whole, this
# checkout stays the running version's, so a failed build or a kill changes nothing and nobody can start the new one early
BUILD=deploy/.update-build
trap 'rm -rf "$WORK" "$BUILD"' EXIT
{ rm -rf "$BUILD" && mkdir "$BUILD" && git -c tar.umask=0022 archive -o "$WORK/src.tar" "$COMMIT" && tar -xf "$WORK/src.tar" -C "$BUILD" \
    && ( cd "$BUILD" && $DC build ); } >"$WORK/build.log" 2>&1 || refuse "$TARGET" "build failed: $(tail -c 300 "$WORK/build.log")"
rm -rf "$BUILD" "$WORK/src.tar"

# Back up a quiet database: nothing (no inventories, no ledger entries or checkpoints) is written after the backup
{ mkdir -p backups && chmod 700 backups; } || refuse "$TARGET" "couldn't prepare backups/"
PREV=$(git rev-parse HEAD)
DUMP="backups/nimstead-$CUR-$(date -u +%Y%m%dT%H%M%SZ).dump"
mark stopping || refuse "$TARGET" "couldn't write $STATE"
$DC stop app feeds >/dev/null 2>&1 || unchanged "couldn't stop $CUR"
{ dump "$DUMP" && mark started; } || unchanged "database backup failed"
echo "Database backed up to $DUMP"
checkout "$COMMIT" || unchanged "couldn't check out $TARGET: $GITERR"  # the verified commit: a branch named like the tag can't stand in
# The app alone first (it migrates on start); feeds writes signed, undeletable ledger checkpoints, so it only starts
# once the new version is healthy and no rollback can follow
if ! $DC up -d app >"$WORK/up.log" 2>&1; then
  ERR="couldn't start $NEW: $(tail -c 300 "$WORK/up.log")"
  rollback
fi
judge
