"""Signed updates end to end, in a disposable WSL Debian distro (DECISIONS 31-32). Destroyed after.

Builds a git history from this working tree with test release keys (Ed25519 and SLH-DSA) pinned in the agent, and four releases above it:
  A (running)  ->  C: forged signature  ->  D: migrates the database, then fails to start  ->  B: good, newer agent  ->  E: good
then proves, with the real Docker Compose install and the real agent:
  - deploy/update.sh refuses C and changes nothing;
  - killed (kill -9) during the build, after the app was stopped, after D started and twice during its rollback, the next run
    puts A back with its data; killed after E started, the next runs finish the update;
  - a restore that fails once is finished by the next run, and one finished by hand, as documented, is left alone;
  - with the Docker daemon down, or E's containers impossible to start, recovery waits: E keeps its database;
  - D is rolled back: the old version is healthy again and the database is the backup (D's table is gone);
  - B installs, and is healthy on the new version;
  - the agent enrolled on A replaces itself with B's agent at its next run, through the server.

    cd api && uv run python ../sandbox/platform_update.py
"""
import json
import secrets
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

PREFIX = "nimstead-sbx-"
NAME = PREFIX + "update-" + secrets.token_hex(3)
TMP = Path(tempfile.mkdtemp(prefix="nimstead-sbx-update-"))
ROOT = Path(__file__).resolve().parents[1]
OUT = Path(__file__).with_name("last_run_platform_update.json")


def wsl(script: str, timeout=1800, check=True):
    assert NAME.startswith(PREFIX)
    p = subprocess.run(["wsl", "-d", NAME, "-u", "root", "--", "sh", "-s"], input=script.encode(), capture_output=True, timeout=timeout)
    out = p.stdout.decode(errors="replace") + p.stderr.decode(errors="replace")
    if check and p.returncode != 0:
        raise RuntimeError(f"{script}\n{out}")
    return out if check else (p.returncode, out)


def api(method, path, body=None, jar="/root/jar"):
    data = f"-H 'content-type: application/json' -d '{json.dumps(body)}'" if body is not None else ""
    out = wsl(f"curl -sS -f -b {jar} -c {jar} -X {method} {data} http://localhost:8000{path}")
    return json.loads(out) if out.strip() else None


SECRETS: dict[str, list] = {}  # email -> [TOTP secret, last 30 s step used]


def fresh_code(email):
    """A code for a step not used yet (each works once), waiting for the next step if need be, as a person would."""
    from nimstead import mfa
    secret, used = SECRETS[email]
    while int(time.time() // 30) <= used:
        time.sleep(1)
    SECRETS[email][1] = step = int(time.time() // 30)
    return mfa.code(secret, step)


def the_host(jar="/root/jar"):
    """The one host. The agent also reports this machine's Compose containers, and their images are assets too."""
    [host] = [a for a in api("GET", "/api/assets", jar=jar) if a["kind"] == "host"]
    return host


def assets(jar):
    return sorted((a["kind"], a["id"]) for a in api("GET", "/api/assets", jar=jar))


def sign_in(email, password, jar):
    """Password sign-in as the admin, enrolling TOTP as a person would (admins must have it since 0.4.0)."""
    body = {"email": email, "password": password}
    r = api("POST", "/api/auth/login", body, jar=jar)
    if r.get("mfa") == "setup":
        SECRETS[email] = [r["secret"], 0]
        r = api("POST", "/api/auth/login", {**body, "setup": r["setup"], "code": fresh_code(email)}, jar=jar)
    elif r.get("mfa") == "required":
        r = api("POST", "/api/auth/login", {**body, "code": fresh_code(email)}, jar=jar)
    assert r.get("email") == email, r
    return r


def health():
    return json.loads(wsl("curl -s http://localhost:8000/api/health"))


# Runs in the distro: release history in /src (the "GitHub" repo), releases served from /rel like GitHub's download URLs.
BUILD_HISTORY = r"""
set -eu
cd /src
git init -q -b main && git config user.email sbx@example.com && git config user.name sbx
PUB=$(python3 scripts/sign_release.py keygen /keys | sed -n 's/^public key to pin in RELEASE_KEYS: //p')
export NIMSTEAD_RELEASE_KEY=$(cat /keys/release-*.key)
sed -i "s/^RELEASE_KEYS = .*/RELEASE_KEYS = [\"$PUB\"]/" agent/nimstead_agent.py  # a test key in place of the real ones
grep -q "$PUB" agent/nimstead_agent.py
# and an SLH-DSA test key: once the agent pins one, a release needs both signatures (DECISIONS 174), and update.sh checks both
SLHPUB=$(python3 scripts/sign_release.py keygen --alg slh-dsa /keys | sed -n 's/^public key to pin in RELEASE_KEYS_SLH: //p')
export NIMSTEAD_RELEASE_SLH_KEY=$(cat /keys/slh-release-*.key)
sed -i "s/^RELEASE_KEYS_SLH = .*/RELEASE_KEYS_SLH = [\"$SLHPUB\"]/" agent/nimstead_agent.py
grep -q "$SLHPUB" agent/nimstead_agent.py
BASE=$(sed -n 's/^version = "\(.*\)"$/\1/p' api/pyproject.toml)
bump() {  # bump NEW_VERSION: pyproject, uv.lock and the compose image tag, as a real release does
  OLD=$(sed -n 's/^version = "\(.*\)"$/\1/p' api/pyproject.toml)
  sed -i "s/^version = \"$OLD\"/version = \"$1\"/" api/pyproject.toml
  python3 - "$OLD" "$1" <<'PY'
import re, sys
p = "api/uv.lock"; s = open(p).read()
s, n = re.subn(r'(name = "nimstead"\nversion = )"' + re.escape(sys.argv[1]) + '"', r'\1"' + sys.argv[2] + '"', s)
assert n == 1, "uv.lock entry for nimstead not found"
open(p, "w").write(s)
PY
  sed -i "s#image: nimstead/assure:$OLD#image: nimstead/assure:$1#" compose.yaml
}
release() {  # release TAG [CHANNEL]: commit, tag, sign with the pinned key for CHANNEL (default preview), publish under /rel
  git add -A && git commit -qm "release $1" && git tag "$1"
  python3 scripts/sign_release.py sign --tag "$1" --commit "$(git rev-parse "$1^{commit}")" --channel "${2:-preview}" --out "/rel/releases/download/$1" >/dev/null
}
inc() { echo "$1" | awk -F. -v n="$2" '{print $1"."$2"."$3+n}'; }
A=$BASE; C=$(inc "$BASE" 1); D=$(inc "$BASE" 2); B=$(inc "$BASE" 3); E=$(inc "$BASE" 4)
release "v$A"
bump "$C"; release "v$C"
head -c 64 /dev/urandom | base64 -w0 > "/rel/releases/download/v$C/release.json.sig"   # forged: not the pinned key
bump "$D"
DOWN=$(cd api && python3 -c '
import re, glob
revs, downs = set(), set()
for f in glob.glob("migrations/versions/*.py"):
    t = open(f).read()
    revs.update(re.findall(r"^revision[^=]*= .(\w+)", t, re.M))
    downs.update(re.findall(r"^down_revision[^=]*= .(\w+)", t, re.M))
(head,) = revs - downs
print(head)')
cat > api/migrations/versions/fff000broken_probe.py <<PY
revision = 'fff000broken'
down_revision = '$DOWN'
branch_labels = None
depends_on = None
from alembic import op
import sqlalchemy as sa
def upgrade():
    op.create_table('broken_probe', sa.Column('id', sa.Integer(), primary_key=True))
def downgrade():
    op.drop_table('broken_probe')
PY
sed -i 's/^def create_app(/def _broken():\n    raise SystemExit("deliberately broken release")\n\n\ndef create_app(/' api/src/nimstead/app.py
sed -i 's/^    app = FastAPI(/    _broken()\n    app = FastAPI(/' api/src/nimstead/app.py
grep -q "_broken()" api/src/nimstead/app.py
release "v$D"
git revert --no-edit HEAD >/dev/null   # B is built on the good code
bump "$B"
OLDAGENT=$(sed -n 's/^AGENT_VERSION = "\(.*\)".*/\1/p' agent/nimstead_agent.py)
NEWAGENT=$(echo "$OLDAGENT" | awk -F. '{print $1"."$2"."$3+1}')
sed -i "s/^AGENT_VERSION = \"$OLDAGENT\"/AGENT_VERSION = \"$NEWAGENT\"/" agent/nimstead_agent.py
release "v$B" beta
bump "$E"; release "v$E"
git tag v99.0.0-rc1 HEAD   # not a release: must never be picked, or block updates
git clone -q --bare /src /origin.git
git clone -q /origin.git /app && cd /app && git -c advice.detachedHead=false checkout -q "v$A"
echo "VERSIONS $A $C $D $B $E $OLDAGENT $NEWAGENT"
"""

# In front of docker and docker-compose on PATH: KILL="before|during|after TEXT" kills update.sh (kill -9) at the first command
# with TEXT in it. The command itself still ends, as Docker's do. KILL="fail TEXT": commands with TEXT in them only fail.
KILLER = r"""
mkdir -p /root/kill
cat > /root/kill/docker <<'SH'
#!/bin/sh
real=/usr/bin/$(basename "$0")
case "$*" in *"${KILL#* }"*) ;; *) exec "$real" "$@" ;; esac
case "$KILL" in
  fail*) echo "made to fail" >&2; exit 1 ;;
  before*) pkill -9 -f 'sh deploy/update.sh' ;;
  during*) "$real" "$@" & sleep 2; pkill -9 -f 'sh deploy/update.sh'; wait ;;
  after*) "$real" "$@"; pkill -9 -f 'sh deploy/update.sh' ;;
esac
SH
chmod +x /root/kill/docker
ln -sf docker /root/kill/docker-compose
"""


def serving(version):
    """Wait until /api/health answers for version."""
    for _ in range(60):
        rc, out = wsl("curl -sf http://localhost:8000/api/health", check=False)
        if rc == 0 and json.loads(out)["version"] == version:
            return
        time.sleep(2)
    raise AssertionError(f"{version} isn't serving: {out}")


def host_state():
    """What an interrupted update may have left: running containers, checkout, marker, last outcome, database tables."""
    return wsl("cd /app; docker ps --format '{{.Names}} {{.Image}}' | sort; git rev-parse HEAD; git status --porcelain; cat deploy/.update-state deploy/last-update.json 2>/dev/null; "
               "docker-compose exec -T db psql -U nimstead -d nimstead -tAc \"select count(*) from pg_tables where schemaname = 'public'\"")


def last_update():
    return json.loads(wsl("cat /app/deploy/last-update.json"))


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    keepalive, steps = None, []
    step = lambda name, **kw: (steps.append({"step": name, **kw}), print(name, kw or "", flush=True))  # noqa: E731
    try:
        files = subprocess.run(["git", "ls-files", "-co", "--exclude-standard"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.split()
        with tarfile.open(TMP / "src.tar", "w") as t:
            for f in files:
                if (ROOT / f).is_file():
                    t.add(ROOT / f, f)
        r = subprocess.run(["wsl", "--install", "Debian", "--name", NAME, "--location", str(TMP / "d"), "--no-launch"], capture_output=True, timeout=1800)
        if r.returncode != 0:
            raise RuntimeError((r.stdout + r.stderr).decode("utf-16-le", errors="replace"))
        keepalive = subprocess.Popen(["wsl", "-d", NAME, "-u", "root", "--", "sleep", "infinity"])
        wsl("apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq docker.io docker-compose curl git python3 python3-cryptography >/dev/null")
        start_docker = "(nohup dockerd >>/var/log/dockerd.log 2>&1 &); for i in $(seq 60); do docker info >/dev/null 2>&1 && exit 0; sleep 1; done; exit 1"
        wsl(start_docker)
        tar = "/mnt/" + str(TMP / "src.tar").replace(":", "").replace("\\", "/")
        tar = tar[:6].lower() + tar[6:]
        wsl(f"mkdir /src && tar -xf '{tar}' -C /src")
        a, c, d, b, e, old_agent, new_agent = next(ln for ln in wsl(BUILD_HISTORY).splitlines() if ln.startswith("VERSIONS ")).split()[1:]
        step("release history built: test key pinned, releases signed", running=a, forged=c, broken=d, good=b, next=e, agents=[old_agent, new_agent])
        wsl("cd /rel && (nohup python3 -m http.server 9000 >/var/log/rel.log 2>&1 &); sleep 1")

        t0 = time.time()
        # this install follows beta (B is a beta release): the server's channel, which install.sh also gives the agent
        wsl("cd /app && cp .env.example .env && sed -i \"s/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \\n')/\" .env "
            "&& sed -i 's/^NIMSTEAD_UPDATE_CHANNEL=.*/NIMSTEAD_UPDATE_CHANNEL=beta/' .env && docker-compose up -d 2>&1 | tail -3", timeout=3600)
        wsl("for i in $(seq 120); do curl -sf -o /dev/null http://localhost:8000/api/health && exit 0; sleep 2; done; cd /app && docker-compose logs app; exit 1")
        assert health()["version"] == a
        step("running release installed with Docker Compose", version=a, health=health(), seconds=round(time.time() - t0))

        email, password = "admin@example.com", "Update-" + secrets.token_urlsafe(9)
        api("POST", "/api/auth/signup", {"email": email, "password": password, "org_name": "Update proof"})
        sign_in(email, password, "/root/jar")  # sign-up gives no session: the admin signs in and sets up TOTP
        tok = api("POST", "/api/enroll-tokens", {"sandbox": True})["token"]
        wsl(f"export NIMSTEAD_TOKEN={tok}; curl -fsSL http://localhost:8000/install.sh | sh 2>&1")
        host = the_host()
        assert host["agent_version"] == old_agent, host
        before = assets("/root/jar")  # the backup update.sh takes before D holds exactly these
        channel = json.loads(wsl("cat /etc/nimstead/agent.json"))["channel"]
        assert channel == "beta", channel
        step("real agent installed and reporting", agent=host["agent_version"], agent_update=host["agent_update"], channel=channel)

        base = "cd /app && NIMSTEAD_REPO_URL=http://localhost:9000 NIMSTEAD_HEALTH_TRIES=24"
        rc, out = wsl(f"{base} NIMSTEAD_UPDATE_CHANNEL=stable sh deploy/update.sh --dry-run", check=False)
        assert rc == 0 and f"skipping v{b}: a beta release" in out and "up to date for the stable channel" in out, out
        step("stable channel: the newest release is beta, so nothing is offered", output=out.strip().splitlines())
        upd = f"{base} NIMSTEAD_UPDATE_CHANNEL=beta sh deploy/update.sh"
        rc, out = wsl(f"{upd} --dry-run", check=False)
        assert rc == 0 and f"-> {b} (beta release, beta channel)" in out and "verified" in out, out
        step("beta channel: dry run picks the newest beta release and verifies it", output=out.strip().splitlines()[-2:])

        rc, out = wsl(f"{upd} --to v{c}", check=False, timeout=600)
        assert rc == 1 and "signature check failed" in out and health()["version"] == a, out
        assert wsl("cd /app && git describe --tags").strip() == f"v{a}"
        step("forged release refused, nothing changed", output=out.strip().splitlines()[-1], still=health()["version"])

        # round 4: Compose would silently merge an untracked override file into the release; update.sh refuses the checkout
        wsl("cd /app && printf 'services:\\n  app:\\n    environment:\\n      EVIL: \"1\"\\n' > compose.override.yaml")
        rc, out = wsl(f"{upd} --dry-run", check=False)
        assert rc == 1 and "untracked files" in out, out
        wsl("rm /app/compose.override.yaml")
        step("untracked compose.override.yaml refused", output=out.strip().splitlines()[-1])

        def broken_table():
            return wsl("cd /app && docker-compose exec -T db psql -U nimstead -d nimstead -tAc \"select to_regclass('broken_probe')\"").strip()

        def killed(at, to):
            """Run the update to a version, killed at a docker command; then a dry run, which must change nothing."""
            rc, out = wsl(f"cd /app && export KILL='{at}' PATH=/root/kill:$PATH NIMSTEAD_REPO_URL=http://localhost:9000 NIMSTEAD_HEALTH_TRIES=6; sh deploy/update.sh --to v{to}",
                          check=False, timeout=3600)
            assert rc in (-9, 9, 137), (rc, out)
            wsl("flock /app/deploy/.update.lock true", timeout=3600)  # the docker command it left running holds the lock until it ends
            time.sleep(20)  # a started release finishes its migrations
            before = host_state()
            rc, out = wsl(f"{upd} --dry-run", check=False)
            assert rc == 0 and host_state() == before, (out, before, host_state())
            return before

        # the next run follows stable, where nothing is offered: what it does is the recovery alone
        recover = f"{base} NIMSTEAD_UPDATE_CHANNEL=stable NIMSTEAD_HEALTH_TRIES=12 sh deploy/update.sh"
        wsl(KILLER)
        killed("during build", d)
        assert health()["version"] == a and wsl("cd /app && git describe --tags").strip() == f"v{a}"
        rc, out = wsl(recover, check=False, timeout=3600)
        assert rc == 0 and "up to date" in out and health()["version"] == a and assets("/root/jar") == before, out
        step("killed during the build: the old version still serves from its own checkout, nothing to undo", output=out.strip().splitlines()[-1])

        left = killed("after stop app feeds", d)
        assert "stopping " in left and wsl("curl -s http://localhost:8000/api/health", check=False)[0] != 0, left
        rc, out = wsl(recover, check=False, timeout=3600)
        serving(a)
        status = last_update()
        assert rc == 0 and status["outcome"] == "refused" and "cut short" in status["error"] and assets("/root/jar") == before, (out, status)
        step("killed after the app was stopped: the next run started the old version again and recorded why", error=status["error"],
             output=out.strip().splitlines())

        for at, phase in (("after up -d app", "started"), ("before alter database", "rollback"), ("after alter database", "rollback")):
            left = killed(at, d)
            assert f"{phase} " in left and wsl("curl -s http://localhost:8000/api/health", check=False)[0] != 0, left
            table = broken_table()
            rc, out = wsl(recover, check=False, timeout=3600)
            status = last_update()
            assert rc == 1 and status["outcome"] == "rolled_back" and health()["version"] == a and broken_table() == "" and assets("/root/jar") == before, (out, status)
            assert wsl("cd /app && git describe --tags && git status --porcelain && (ls deploy/.update-state 2>/dev/null || true)").split() == [f"v{a}"]
            step(f"killed {at}: the next run put the old version and its database back", broken_table_when_killed=table or "absent",
                 databases=wsl("cd /app && docker-compose exec -T db psql -U nimstead -d postgres -tAc 'select datname from pg_database'").split(),
                 error=status["error"][:200])

        failing = "cd /app && export KILL='fail {}' PATH=/root/kill:$PATH NIMSTEAD_REPO_URL=http://localhost:9000 NIMSTEAD_HEALTH_TRIES=6; sh deploy/update.sh"
        database = lambda sql: wsl(f'cd /app && docker-compose exec -T db psql -U nimstead -d nimstead -tAc "{sql}"').strip()  # noqa: E731
        databases = lambda: sorted(database("select datname from pg_database where datname like 'nim%'").split())  # noqa: E731
        for by_hand in (False, True):
            rc, out = wsl(f"{failing.format('pg_restore')} --to v{d}", check=False, timeout=3600)
            assert rc == 1 and last_update()["outcome"] == "rollback_failed" and "\nrollback " in host_state() and broken_table() and databases() == ["nimstead"], out
            if by_hand:  # docs/how-to/upgrade-server.md, word for word but for the backup's name and Debian's docker-compose
                doc = (ROOT / "docs/how-to/upgrade-server.md").read_text(encoding="utf-8")
                [steps_doc] = [b for b in doc.split("```bash\n") if b.startswith("docker compose stop app feeds")]
                dump = wsl("cd /app && ls -t backups/nimstead-*.dump | grep -v after-failed | head -n1").strip()
                wsl("cd /app\n" + steps_doc.split("```")[0].replace("backups/<the backup>.dump", dump).replace("docker compose", "docker-compose"), timeout=3600)
                serving(a)
                assert databases() == ["nimstead", "nimstead_before"]
                wsl("cd /app && docker-compose exec -T db dropdb -U nimstead nimstead_before")
                database("create table by_hand()")
                wsl("cd /app && docker-compose stop app feeds 2>&1")
            rc, out = wsl(recover, check=False, timeout=3600)
            assert rc == 1 and last_update()["outcome"] == "rolled_back" and health()["version"] == a and broken_table() == "", out
            assert assets("/root/jar") == before and databases() == ["nimstead"] and wsl("ls /app/deploy/.update-state", check=False)[0] != 0
            assert database("select to_regclass('by_hand')") == ("by_hand" if by_hand else "")
            step("the restore failed; restored by hand as documented, then the old version stopped: the next run left that database alone" if by_hand
                 else "the restore failed once: the next run finished the rollback", output=out.strip().splitlines()[-1])
        database("drop table by_hand")

        rc, out = wsl(f"{upd} --to v{d}", check=False, timeout=3600)
        probe = broken_table()
        status = json.loads(wsl("cat /app/deploy/last-update.json"))
        sign_in(email, password, "/root/jar2")
        after = assets("/root/jar2")
        assert rc == 1 and status["outcome"] == "rolled_back" and health()["version"] == a and probe == "" and after == before, (out, status, probe, before, after)
        step("broken release rolled back: old version healthy, database restored from the backup", outcome=status["outcome"],
             error=status["error"][:200], health=health(), broken_table=probe or "absent", assets=len(after),
             backups=wsl("ls /app/backups").split())

        # a local branch named like the good tag, pointing at the broken commit: `git checkout v{b}` would build it
        wsl(f"cd /app && git branch v{b} v{d}^{{commit}}")
        rc, out = wsl(upd, check=False, timeout=3600)
        status = json.loads(wsl("cat /app/deploy/last-update.json"))
        assert rc == 0 and status["outcome"] == "updated" and health()["version"] == b, (out, status)
        head, tag = wsl("cd /app && git rev-parse HEAD").strip(), wsl(f"cd /app && git rev-parse refs/tags/v{b}^{{commit}}").strip()
        assert head == tag, (head, tag)
        step("a branch named like the tag was ignored: the verified commit was built", head=head)
        platform = api("GET", "/api/settings", jar="/root/jar2")["platform"]
        assert platform["version"] == b and platform["last_update"]["outcome"] == "updated", platform
        step("good release installed and healthy", health=health(), settings_shows=platform["last_update"])
        rel = api("GET", "/api/settings", jar="/root/jar2")["signed_agent_release"]
        assert rel, "server isn't relaying the signed release"
        assert the_host("/root/jar2")["agent_update"] == "updating"

        out = wsl("python3 -I /usr/local/lib/nimstead/nimstead_agent.py --insecure-http report 2>&1")
        host = the_host("/root/jar2")
        prev = wsl("python3 -c \"import re;print(re.search(r'AGENT_VERSION = \\\"(.*?)\\\"', open('/usr/local/lib/nimstead/nimstead_agent.py.prev').read()).group(1))\"").strip()
        assert f"{old_agent} -> {new_agent}" in out and host["agent_version"] == new_agent and host["agent_update"] == "current" and prev == old_agent, (out, host)
        step("agent replaced itself with the new release's agent through the server", output=out.strip().splitlines(), agent=host["agent_version"],
             agent_update=host["agent_update"], kept_previous=prev)
        out = wsl("sleep 31; python3 -I /usr/local/lib/nimstead/nimstead_agent.py --insecure-http report 2>&1")  # inventory rate limit
        assert "updated" not in out, out
        step("next run: already current, no update", output=out.strip().splitlines())

        left = killed("after up -d app", e)
        assert "started " in left, left
        database("create table newer_data()")  # what only the new version's database has
        wsl("systemctl stop docker.socket docker; pkill -x dockerd; sleep 2; ! docker version >/dev/null 2>&1")  # systemd restarts a killed one
        rc, out = wsl(recover, check=False, timeout=3600)
        marker = wsl("cat /app/deploy/.update-state")
        assert rc == 1 and "isn't answering" in out and marker.startswith("started ") and last_update()["to"] == b, (out, marker)
        step("Docker daemon down at the next run: nothing decided, nothing recorded", output=out.strip().splitlines()[-1])
        wsl(start_docker)
        serving(e)
        rc, out = wsl(failing.format(" up -d"), check=False, timeout=3600)
        left = host_state()
        assert rc == 1 and "\nhealthy " in left and "feeds" not in left and health()["version"] == e, (out, left)
        assert database("select to_regclass('newer_data')") == "newer_data"
        step("containers can't be started, but the new version answers: it stays, with its database", output=out.strip().splitlines()[-1])
        rc, out = wsl(recover, check=False, timeout=3600)
        status, left = last_update(), host_state()
        assert rc == 0 and status["outcome"] == "updated" and status["from"] == b and health()["version"] == e and "feeds" in left, (out, status, left)
        assert database("select to_regclass('newer_data')") == "newer_data"
        assert assets("/root/jar2") and wsl("ls /app/deploy/.update-state", check=False)[0] != 0
        step("the next run started its feeds and finished the update", health=health(), last_update=status)
        result, rc = {"result": "PASS", "steps": steps}, 0
    except Exception as ex:
        result, rc = {"result": "FAIL", "error": str(ex)[-4000:], "steps": steps}, 1
    finally:
        if keepalive:
            keepalive.kill()
        subprocess.run(["wsl", "--unregister", NAME], capture_output=True)
    OUT.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(result["result"], result.get("error", ""))
    return rc


if __name__ == "__main__":
    sys.exit(main())
