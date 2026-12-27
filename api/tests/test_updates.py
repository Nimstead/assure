"""Platform updates: /api/health, the daily release check, fetching signed release files, alerts (DECISIONS 32)."""

import hashlib
import json
from datetime import timedelta

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker
from test_api import user

from nimstead import notify, updates
from nimstead.app import create_app
from nimstead.db import make_engine, now


def test_an_agent_newer_than_the_one_served_is_current_not_updating(monkeypatch):
    """Agents only move to a strictly newer release, so a host ahead of this server (a newer build) stays as it is."""
    import nimstead.app as appmod
    from nimstead.db import Asset

    monkeypatch.setattr(appmod, "latest_agent_version", lambda: "0.6.7")
    asset = Asset(agent_version="0.10.0", auto_update=True)  # numerically newer, not just a different string
    assert appmod.agent_update_status(asset, paused=False, release=True) == "current"
    asset.agent_version = "0.6.6"
    assert appmod.agent_update_status(asset, paused=False, release=True) == "updating"


@pytest.fixture
def gh(env, tmp_path, monkeypatch):
    """Release dir in tmp, the check switched on, running 0.3.0 on the preview channel, a fake GitHub with signed
    (sig "ok") release manifests per tag, and captured alerts. Real signature checking is tested in test_agent_update."""
    import nimstead.app as appmod
    monkeypatch.setattr(appmod, "RELEASE_DIR", tmp_path / "release")
    monkeypatch.setattr(appmod, "verify_manifest", lambda m, sig, slh=None: json.loads(m) if sig.strip() == "ok" else None)
    monkeypatch.setenv("NIMSTEAD_UPDATE_CHECK", "1")
    monkeypatch.setenv("NIMSTEAD_UPDATE_CHANNEL", "preview")
    monkeypatch.setattr(updates, "current_version", lambda: "0.3.0")
    sent = []
    monkeypatch.setattr(notify, "notify", lambda s, org_id, kind, text, urgent=False: sent.append((kind, text, urgent)))
    # tag -> (channel or None, signature); v0.3.0 is the running release
    state = {"releases": {"v0.3.0": ("preview", "ok"), "v0.3.1": ("preview", "ok")}, "down": False, "calls": []}

    def handler(req: httpx.Request):
        state["calls"].append(str(req.url))
        if req.url.path == "/repos/Nimstead/assure/releases":
            if state["down"]:
                return httpx.Response(503)
            return httpx.Response(200, json=[{"tag_name": t, "draft": False, "prerelease": ch != "stable"}
                                             for t, (ch, _) in state["releases"].items()] + [{"tag_name": "v9.0.0-rc1"}])
        parts = req.url.path.split("/")  # /Nimstead/assure/releases/download/<tag>/<file>
        tag, name = parts[-2], parts[-1]
        if tag not in state["releases"]:
            return httpx.Response(404)
        ch, sig = state["releases"][tag]
        manifest = json.dumps({"version": tag[1:], **({"channel": ch} if ch else {})}).encode()
        return httpx.Response(200, content=manifest if name == "release.json" else sig.encode())
    client = httpx.Client(transport=httpx.MockTransport(handler))
    s = sessionmaker(make_engine(env))()
    yield s, client, state, sent, tmp_path / "release"
    s.close()


def test_health_reports_version_and_schema(env):
    c = TestClient(create_app(env))
    r = c.get("/api/health")
    assert r.status_code == 200 and r.json()["db"] == "ok" and r.json()["migrations"] in ("unmanaged", "head")  # SQLite create_all, or Alembic on PostgreSQL
    assert "org" not in r.text.lower()  # no tenant data


def test_health_is_503_when_migrations_are_behind(env, monkeypatch):
    import nimstead.app as appmod
    monkeypatch.setattr(appmod, "migration_state", lambda s: "behind")
    r = TestClient(create_app(env)).get("/api/health")
    assert r.status_code == 503 and r.json()["migrations"] == "behind"


def test_new_release_is_found_shown_and_alerted_once(gh):
    s, client, state, sent, d = gh
    user_c = user(s.get_bind().url.render_as_string(hide_password=False))
    out = updates.check(s, client)
    assert out["latest"] == "0.3.1" and out["release_files_fetched"] and out["alerted"] == ["update_available"]
    assert json.loads((d / "release.json").read_text())["version"] == "0.3.0"  # for agents; checked again before relaying
    p = user_c.get("/api/settings").json()["platform"]
    assert p["version"] == "0.3.0" and p["latest"] == "0.3.1" and p["update_available"] and p["channel"] == "preview"
    assert p["running_channel"] == "preview" and p["latest_channel"] == "preview"
    assert sent[0][0] == "update_available" and "0.3.1 (preview) is available" in sent[0][1]
    n = len(state["calls"])
    assert updates.check(s, client)["alerted"] == [] and len(state["calls"]) == n  # checked today, files present, already alerted


@pytest.mark.parametrize("server,releases,expect", [
    ("stable", {"v0.3.1": ("stable", "ok"), "v0.3.2": ("beta", "ok"), "v0.3.3": ("preview", "ok")}, "0.3.1"),
    ("beta", {"v0.3.1": ("stable", "ok"), "v0.3.2": ("beta", "ok"), "v0.3.3": ("preview", "ok")}, "0.3.2"),
    ("preview", {"v0.3.1": ("stable", "ok"), "v0.3.2": ("beta", "ok"), "v0.3.3": ("preview", "ok")}, "0.3.3"),
    ("stable", {"v0.3.1": ("preview", "ok"), "v0.3.2": ("beta", "ok")}, None),  # nothing stable yet: no update offered
    ("stable", {"v0.3.1": (None, "ok")}, None),  # signed before channels existed: preview
    ("preview", {"v0.3.1": ("preview", "ok"), "v0.3.2": ("preview", "forged")}, "0.3.1"),  # unsigned/forged skipped
])
def test_a_server_takes_its_channel_and_anything_more_stable(gh, monkeypatch, server, releases, expect):
    s, client, state, sent, d = gh
    monkeypatch.setenv("NIMSTEAD_UPDATE_CHANNEL", server)
    state["releases"] = {"v0.3.0": ("preview", "ok"), **releases}
    updates.check(s, client)
    st = updates.status()
    assert st["latest"] == expect and st["update_available"] is bool(expect)


def test_changing_channel_rechecks_at_once(gh, monkeypatch):
    s, client, state, sent, d = gh
    state["releases"]["v0.3.1"] = ("beta", "ok")
    monkeypatch.setenv("NIMSTEAD_UPDATE_CHANNEL", "stable")
    updates.check(s, client)
    assert updates.status()["latest"] is None
    monkeypatch.setenv("NIMSTEAD_UPDATE_CHANNEL", "beta")
    assert updates.status()["latest"] is None  # the stable answer doesn't apply to beta
    updates.check(s, client)  # within the day, but for another channel: checks again
    assert updates.status()["latest"] == "0.3.1"
    monkeypatch.setenv("NIMSTEAD_UPDATE_CHANNEL", "nightly")
    assert updates.channel() == "stable"  # unknown values fall back to the safest channel


def test_daily_check_runs_again_after_24h_and_survives_github_being_down(gh):
    s, client, state, sent, d = gh
    updates.check(s, client)
    latest = json.loads((d / "latest.json").read_text())
    (d / "latest.json").write_text(json.dumps({**latest, "checked": (now() - timedelta(hours=25)).isoformat()}))
    state["down"] = True
    out = updates.check(s, client)
    assert "error" in out and updates.status()["latest"] == "0.3.1"  # last good answer kept


def test_same_or_older_release_is_not_an_update(gh):
    s, client, state, sent, d = gh
    del state["releases"]["v0.3.1"]
    updates.check(s, client)
    assert not updates.status()["update_available"] and sent == []


def test_missing_release_files_are_retried_not_invented(gh):
    s, client, state, sent, d = gh
    state["releases"] = {}
    assert updates.check(s, client)["release_files_fetched"] is False and not (d / "release.json").exists()


def test_check_off_makes_no_requests(gh, monkeypatch):
    s, client, state, sent, d = gh
    monkeypatch.setenv("NIMSTEAD_UPDATE_CHECK", "0")
    assert "skipped" in updates.check(s, client) and state["calls"] == []


def test_runtime_fetch_uses_the_cached_manifest_version(gh):
    _, _, _, _, d = gh
    d.mkdir(parents=True)
    body = b"hash-matching runtime fixture"
    (d / "release.json").write_text(json.dumps({"version": "0.2.9", "runtimes": {
        "amd64": {"version": "3.15.2", "sha256": hashlib.sha256(body).hexdigest()}}}))
    (d / "release.json.sig").write_text("ok")
    calls = []

    def handler(request):
        calls.append(request.url.path)
        return httpx.Response(200, content=body)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        assert updates.fetch_runtimes(client) == ["amd64"]
    assert calls == ["/Nimstead/assure/releases/download/v0.2.9/python-embed-amd64.zip"]


def test_failed_update_is_alerted_once_and_rollback_failure_is_urgent(gh):
    s, client, state, sent, d = gh
    user(s.get_bind().url.render_as_string(hide_password=False))  # an org to alert
    d.mkdir(parents=True)
    (d / "update-status.json").write_text(json.dumps({"outcome": "rolled_back", "from": "0.3.0", "to": "0.3.1",
                                                     "error": "health check failed: migrations behind"}))
    updates.check(s, client)
    failed = [x for x in sent if x[0] == "update_failed"]
    assert len(failed) == 1 and "0.3.1 failed" in failed[0][1] and not failed[0][2]
    updates.check(s, client)
    assert len([x for x in sent if x[0] == "update_failed"]) == 1
    (d / "update-status.json").write_text(json.dumps({"outcome": "rollback_failed", "to": "0.3.2", "error": "restore failed"}))
    updates.check(s, client)
    assert sent[-1][0] == "update_failed" and sent[-1][2] is True


def test_release_files_left_from_the_previous_version_are_replaced(gh):
    s, client, state, sent, d = gh
    d.mkdir(parents=True)
    (d / "release.json").write_text('{"version":"0.2.9","channel":"preview"}')
    assert updates.check(s, client)["release_files_fetched"] and json.loads((d / "release.json").read_text())["version"] == "0.3.0"


def test_runtimes_are_fetched_only_when_they_match_the_signed_hash_and_served_only_then(gh, env):
    import hashlib

    import nimstead.app as appmod
    s, _, _, _, d = gh
    good, bad = b"PK good runtime", b"PK tampered"
    rel = {"version": "0.3.0", "agent_sha256": hashlib.sha256(appmod.AGENT_FILE.read_bytes()).hexdigest(),
           "runtimes": {"amd64": {"version": "3.15.2", "sha256": hashlib.sha256(good).hexdigest()},
                        "arm64": {"version": "3.15.2", "sha256": hashlib.sha256(good).hexdigest()}}}
    d.mkdir(parents=True)
    (d / "release.json").write_text(json.dumps(rel))
    (d / "release.json.sig").write_text("ok")
    calls = []

    def handler(req):
        calls.append(req.url.path)
        return httpx.Response(200, content=good if req.url.path.endswith("amd64.zip") else bad)
    client = httpx.Client(transport=httpx.MockTransport(handler))
    assert updates.fetch_runtimes(client) == ["amd64"]  # arm64's bytes don't match the signed hash: not stored
    assert (d / "python-embed-amd64.zip").read_bytes() == good and not (d / "python-embed-arm64.zip").exists()
    assert updates.fetch_runtimes(client) == [] and calls.count("/Nimstead/assure/releases/download/v0.3.0/python-embed-amd64.zip") == 1

    c = TestClient(create_app(env))
    r = c.get("/agent/runtime/amd64.zip")
    assert r.status_code == 200 and r.content == good
    assert c.get("/agent/runtime/arm64.zip").status_code == 404  # signed but not fetched
    assert c.get("/agent/runtime/win32.zip").status_code == 404  # not in the signed release
    assert c.get("/agent/runtime/x86.zip").status_code == 404
    assert b"agent_sha256" not in c.get("/agent/runtime/..%2Frelease.json.zip").content  # never reaches the release dir
    (d / "python-embed-amd64.zip").write_bytes(bad)  # changed on disk after the check
    assert c.get("/agent/runtime/amd64.zip").status_code == 404


def test_mac_runtimes_are_fetched_and_served_like_windows_ones(gh, env):
    """tasks/todo-macos.md T3: the signed mac_runtimes entries, fetched from the release only on a hash match and served at
    /agent/runtime/darwin-<arch>.tar.gz only while the stored bytes still match."""
    import hashlib

    import nimstead.app as appmod
    s, _, _, _, d = gh
    good, bad = b"\x1f\x8b good runtime", b"\x1f\x8b tampered"
    rel = {"version": "0.18.0", "agent_sha256": hashlib.sha256(appmod.AGENT_FILE.read_bytes()).hexdigest(),
           "runtimes": {"amd64": {"version": "3.15.2", "sha256": hashlib.sha256(b"PK").hexdigest()}},
           "mac_runtimes": {"arm64": {"version": "3.15.3", "sha256": hashlib.sha256(good).hexdigest()},
                            "x86_64": {"version": "3.15.3", "sha256": hashlib.sha256(good).hexdigest()}}}
    d.mkdir(parents=True)
    (d / "release.json").write_text(json.dumps(rel))
    (d / "release.json.sig").write_text("ok")
    calls = []

    def handler(req):
        calls.append(req.url.path)
        return httpx.Response(200, content={"/Nimstead/assure/releases/download/v0.18.0/python-darwin-arm64.tar.gz": good,
                                            "/Nimstead/assure/releases/download/v0.18.0/python-embed-amd64.zip": b"PK"}.get(req.url.path, bad))
    client = httpx.Client(transport=httpx.MockTransport(handler))
    assert sorted(updates.fetch_runtimes(client)) == ["amd64", "darwin-arm64"]  # x86_64's bytes don't match: not stored
    assert (d / "python-darwin-arm64.tar.gz").read_bytes() == good and not (d / "python-darwin-x86_64.tar.gz").exists()

    c = TestClient(create_app(env))
    r = c.get("/agent/runtime/darwin-arm64.tar.gz")
    assert r.status_code == 200 and r.content == good and r.headers["content-type"] == "application/gzip"
    assert c.get("/agent/runtime/darwin-x86_64.tar.gz").status_code == 404  # signed but not fetched
    assert c.get("/agent/runtime/darwin-amd64.tar.gz").status_code == 404  # a Windows arch is never a Mac runtime
    r = c.get("/agent/runtime/darwin-..%2Frelease.json.tar.gz")  # no route: 404, or the web app's page once web/dist is built
    assert r.status_code in (200, 404) and r.headers["content-type"] != "application/gzip" and b'"mac_runtimes"' not in r.content
    (d / "python-darwin-arm64.tar.gz").write_bytes(bad)
    assert c.get("/agent/runtime/darwin-arm64.tar.gz").status_code == 404


def test_a_promoted_release_reaches_a_server_that_cached_its_preview_signature(gh, monkeypatch):
    """Promotion re-signs the same tag for stable. Agents installed from a stable server refuse the preview signature,
    so a stable server keeps looking until the promoted files are there, then stops."""
    s, client, state, sent, d = gh
    monkeypatch.setenv("NIMSTEAD_UPDATE_CHANNEL", "stable")
    d.mkdir(parents=True)
    (d / "release.json").write_text(json.dumps({"version": "0.3.0", "channel": "preview"}))  # as GitHub serves it
    (d / "release.json.sig").write_text("ok")
    assert updates.check(s, client)["release_files_fetched"] is False  # not promoted yet: same bytes, nothing stored
    state["releases"]["v0.3.0"] = ("stable", "ok")
    assert updates.check(s, client)["release_files_fetched"]
    assert json.loads((d / "release.json").read_text())["channel"] == "stable"
    n = len(state["calls"])
    updates.check(s, client)
    assert not [c for c in state["calls"][n:] if c.endswith("release.json")]  # stable cached: no more fetching


def test_a_stable_release_behind_five_previews_is_still_found(gh, monkeypatch):
    s, client, state, sent, d = gh
    monkeypatch.setenv("NIMSTEAD_UPDATE_CHANNEL", "stable")
    state["releases"] = {"v0.3.0": ("preview", "ok"), "v0.4.0": ("stable", "ok"), **{f"v0.5.{i}": ("preview", "ok") for i in range(6)}}
    updates.check(s, client)
    assert updates.status()["latest"] == "0.4.0"


def test_a_cached_manifest_without_its_signature_is_fetched_again(gh):
    _, client, _, _, d = gh
    d.mkdir(parents=True)
    (d / "release.json").write_text('{"version": "0.3.0", "channel": "preview"}')  # GitHub's exact bytes, but no .sig
    assert updates.fetch_release_files(client)
    assert (d / "release.json.sig").read_text() == "ok"


def test_release_files_whose_signature_fails_are_not_stored(gh):
    _, client, state, _, d = gh
    state["releases"]["v0.3.0"] = ("preview", "forged")
    assert updates.fetch_release_files(client) is False
    assert not (d / "release.json").exists() and not (d / "release.json.sig").exists()


def test_running_channel_shows_only_from_a_verified_cache(gh):
    _, _, _, _, d = gh
    d.mkdir(parents=True)
    (d / "release.json").write_text('{"version":"0.3.0","channel":"stable"}')
    assert updates.status()["running_channel"] is None  # no signature
    (d / "release.json.sig").write_text("forged")
    assert updates.status()["running_channel"] is None
    (d / "release.json.sig").write_text("ok")
    assert updates.status()["running_channel"] == "stable"


def run_update_sh(tmp_path, last: dict, origin: str | None = None):
    """deploy/update.sh in a release checkout at 0.9.1 with tag v0.9.2, after a run that ended in last. curl always fails,
    so nothing is downloaded."""
    import os
    import shutil
    import subprocess
    from pathlib import Path
    repo, fake = tmp_path / "repo", tmp_path / "bin"
    for d in (repo / "deploy", repo / "api", fake):
        d.mkdir(parents=True)
    shutil.copy(Path(__file__).parents[2] / "deploy" / "update.sh", repo / "deploy" / "update.sh")
    (repo / "api" / "pyproject.toml").write_text('[project]\nversion = "0.9.1"\n', newline="\n")
    shutil.copy(Path(__file__).parents[2] / ".gitignore", repo / ".gitignore")  # the real one: update.sh writes files it lists
    for args in (["init", "-q"], ["add", "."], ["commit", "-qm", "release"], ["tag", "v0.9.2"], ["remote", "add", "origin", origin or str(repo)]):
        subprocess.run(["git", "-c", "user.email=t@example.com", "-c", "user.name=t", *args], cwd=repo, check=True, capture_output=True)
    (repo / "deploy" / "last-update.json").write_text(json.dumps(last), newline="\n")
    (fake / "curl").write_text("#!/bin/sh\nexit 22\n", newline="\n")
    (fake / "flock").write_text("#!/bin/sh\nexit 0\n", newline="\n")  # so it takes its lock file everywhere, as on Linux
    for tool in ("curl", "flock"):
        (fake / tool).chmod(0o755)
    env = {**os.environ, "PATH": f"{fake}{os.pathsep}{os.environ['PATH']}", "NIMSTEAD_UPDATE_CHANNEL": "preview"}
    r = subprocess.run(["sh", "deploy/update.sh"], cwd=repo, env=env, capture_output=True, text=True, timeout=120)
    return r, json.loads((repo / "deploy" / "last-update.json").read_text())


needs_sh = pytest.mark.skipif(not __import__("shutil").which("sh"), reason="needs a POSIX shell")


@needs_sh
def test_update_sh_stops_after_a_rollback_that_failed(tmp_path):
    """The database is half-restored: backing it up and upgrading on top of it would make that the new normal."""
    last = {"outcome": "rollback_failed", "from": "0.9.1", "to": "0.9.2", "error": "restore stopped: disk full", "at": "2026-11-16T03:10:00"}
    r, after = run_update_sh(tmp_path, last)
    assert r.returncode == 1 and "by hand" in r.stderr, r.stdout + r.stderr
    assert after == last  # still says so tomorrow


@needs_sh
def test_update_sh_doesnt_retry_a_release_it_rolled_back(tmp_path):
    """Retrying nightly meant an outage and two full database dumps every night until someone noticed."""
    r, _ = run_update_sh(tmp_path, {"outcome": "rolled_back", "from": "0.9.1", "to": "0.9.2", "error": "not healthy", "at": "2026-11-16T03:10:00"})
    assert r.returncode == 0 and "skipping v0.9.2: it was rolled back" in r.stdout and "--to v0.9.2" in r.stdout, r.stdout + r.stderr



@needs_sh
def test_update_sh_remembers_a_rolled_back_release_through_a_later_refusal(tmp_path):
    """A failed fetch the next night must not overwrite the record, or the night after retries the broken release."""
    last = {"outcome": "rolled_back", "from": "0.9.1", "to": "0.9.2", "error": "not healthy", "at": "2026-11-16T03:10:00"}
    r, after = run_update_sh(tmp_path, last, origin=str(tmp_path / "gone"))
    assert r.returncode == 1 and "git fetch failed" in r.stderr, r.stdout + r.stderr
    assert after == last


# Docker, faked: $SIM/app and $SIM/feeds name the version each container runs, $SIM/db is the database. 0.9.2 migrates it, which
# 0.9.1 can't start on, and $SIM/oid its id. KILL="before|after TEXT": kill update.sh with $SIG at the first command with TEXT in it.
# DOWN=1: no Docker daemon ("compose version" works without one). FAIL=TEXT: commands with TEXT in them fail and do nothing.
# $SIM/slow: how many more health checks go unanswered while the app starts. $SIM/restarting: how many "exec app true" fail first.
FAKE_DOCKER = r"""#!/bin/sh
[ "$*" != "compose version" ] || exit 0
[ -z "$DOWN" ] || { echo "Cannot connect to the Docker daemon" >&2; exit 1; }
[ -z "$FAIL" ] || case "$*" in *"$FAIL"*) echo "fake failure" >&2; exit 1 ;; esac
V=$(sed -n 's/^version = "\(.*\)"$/\1/p' api/pyproject.toml)
act() {
  case "$*" in
    *" stop app feeds") for c in app feeds; do [ ! -f "$SIM/$c" ] || mv "$SIM/$c" "$SIM/$c.stopped"; done ;;
    *" start app feeds") for c in app feeds; do [ -f "$SIM/$c" ] || mv "$SIM/$c.stopped" "$SIM/$c" || exit 1; done ;;
    *" up -d db") ;;
    *" up -d"*)
      case "$*" in *" feeds") ;; *) echo "$V" > "$SIM/app"; [ "$V" = 0.9.1 ] || grep -q migrated "$SIM/db" || echo migrated >> "$SIM/db" ;; esac
      case "$*" in *" app") ;; *) echo "$V" > "$SIM/feeds"; echo "$V" >> "$SIM/feeds.log" ;; esac ;;
    *" pg_dump "*) cat "$SIM/db" ;;
    *" pg_restore "*) cat > "$SIM/restored" ;;
    *"alter database"*) mv "$SIM/restored" "$SIM/db" && echo $(($(cat "$SIM/oid") + 1)) > "$SIM/oid" ;;
    *createdb*) : > "$SIM/restored" ;;
    *dropdb*) rm -f "$SIM/restored" ;;
    *"from pg_database"*) cat "$SIM/oid" ;;
    *api/health*)
      N=$(cat "$SIM/slow" 2>/dev/null || echo 0)
      [ "$N" = 0 ] || { echo $((N - 1)) > "$SIM/slow"; exit 1; }
      [ -f "$SIM/app" ] && [ "$(cat "$SIM/app")" != "$BROKEN" ] || exit 1
      case "$(cat "$SIM/app")" in 0.9.1) ! grep -q migrated "$SIM/db" || exit 1 ;; esac
      case "$*" in *"'$(cat "$SIM/app")'"*) ;; *) exit 1 ;; esac ;;
    *" exec -T app true")
      N=$(cat "$SIM/restarting" 2>/dev/null || echo 0)
      [ "$N" = 0 ] || { echo $((N - 1)) > "$SIM/restarting"; exit 1; }
      [ -f "$SIM/app" ] ;;
    *" exec -T app "*) [ -f "$SIM/app" ] ;;
  esac
}
case "$*" in
  *"${KILL#* }"*)
    [ "${KILL%% *}" = before ] || act "$@"
    kill "-$SIG" "$(cat "$SIM/pid")"
    exit 1 ;;
esac
act "$@"
"""


@pytest.fixture
def host(tmp_path):
    """An install running 0.9.1 with 0.9.2 signed and released. host.run(*args, kill=..., broken=...) runs update.sh."""
    import hashlib
    import os
    import shutil
    import signal
    import subprocess
    from pathlib import Path
    from types import SimpleNamespace
    repo, fake, sim = tmp_path / "repo", tmp_path / "bin", tmp_path / "sim"
    for d in (repo / "deploy", repo / "api", repo / "agent", fake, sim):
        d.mkdir(parents=True)
    root = Path(__file__).parents[2]
    shutil.copy(root / "deploy" / "update.sh", repo / "deploy" / "update.sh")
    shutil.copy(root / ".gitignore", repo / ".gitignore")
    agent = "import sys\nprint(open(sys.argv[2]).read())\n"  # stands in for verify-release: test_agent_slhdsa has the real one
    (repo / "agent" / "nimstead_agent.py").write_text(agent, newline="\n")
    git = lambda *a: subprocess.run(["git", "-c", "user.email=t@example.com", "-c", "user.name=t", *a], cwd=repo, check=True,  # noqa: E731
                                    capture_output=True, text=True).stdout.strip()
    git("init", "-q")
    (repo / "asset").mkdir()
    (repo / "asset" / "old").touch()
    for v in ("0.9.1", "0.9.2"):
        (repo / "api" / "pyproject.toml").write_text(f'[project]\nversion = "{v}"\n', newline="\n")
        git("add", ".")
        git("commit", "-qm", v)
        git("tag", "v" + v)
    (repo / "new-in-0.9.2").touch()
    shutil.rmtree(repo / "asset")
    (repo / "asset").touch()  # a folder that became a file: rm can't clear its way back
    git("add", ".")
    git("commit", "-q", "--amend", "-m", "0.9.2")
    git("tag", "-f", "v0.9.2")
    git("remote", "add", "origin", str(repo))
    git("checkout", "-q", "v0.9.1")
    (sim / "release.json").write_text(json.dumps({"version": "0.9.2", "channel": "stable", "commit": git("rev-parse", "v0.9.2^{commit}"),
                                                  "agent_sha256": hashlib.sha256(agent.encode()).hexdigest()}))
    fake_git = ('#!/bin/sh\n[ -z "$GITFAIL" ] || case "$*" in *checkout*"$GITFAIL"*) echo "fatal: No space left on device" >&2; exit 128 ;; esac\n'
                f'exec "{Path(shutil.which("git")).as_posix()}" "$@"\n')
    for name, text in {"docker": FAKE_DOCKER, "git": fake_git, "flock": "#!/bin/sh\nexit 0\n", "sleep": "#!/bin/sh\nexit 0\n",
                       "curl": '#!/bin/sh\ncase "$2" in *.json) cp "$SIM/release.json" "$4" ;; *.json.sig) echo sig > "$4" ;; *) exit 22 ;; esac\n'}.items():
        (fake / name).write_text(text, newline="\n")
        (fake / name).chmod(0o755)
    for f, text in {"app": "0.9.1", "feeds": "0.9.1", "db": "data", "oid": "16384", "feeds.log": ""}.items():
        (sim / f).write_text(text + "\n", newline="\n")

    # a shell's background job (CI's shards) ignores Ctrl+C, and sh can't trap a signal that was ignored when it started
    ctrl_c = None if os.name == "nt" else lambda: signal.signal(signal.SIGINT, signal.SIG_DFL)

    def run(*args, kill="never never", broken="", sig="9", down="", fail="", gitfail=""):
        env = {**os.environ, "PATH": f"{fake}{os.pathsep}{os.environ['PATH']}", "SIM": sim.as_posix(), "KILL": kill, "BROKEN": broken,
               "SIG": sig, "DOWN": down, "FAIL": fail, "GITFAIL": gitfail,
               "NIMSTEAD_HEALTH_TRIES": "2"}
        return subprocess.run(["sh", "-c", 'echo $$ > "$SIM/pid"; exec sh deploy/update.sh "$@"', "sh", *args], cwd=repo, env=env,
                              capture_output=True, text=True, timeout=120, preexec_fn=ctrl_c)

    def state():
        return {f: (sim / f).read_text().split() if (sim / f).exists() else None for f in ("app", "feeds", "db")}

    def gathers(row):
        with (sim / "db").open("a", newline="\n") as f:
            f.write(row + "\n")

    return SimpleNamespace(run=run, state=state, gathers=gathers, sim=sim, repo=repo, git=git, marker=repo / "deploy" / ".update-state",
                           last=lambda: json.loads(f.read_text()) if (f := repo / "deploy" / "last-update.json").exists() else {"outcome": None})


@needs_sh
@pytest.mark.parametrize("kill, app, recorded", [
    ("before build", "0.9.1", None),  # the old version still serves, from its own checkout: nothing to put back
    ("after stop app feeds", None, "refused"),
    ("before pg_dump", None, "refused"),
    ("after pg_dump", None, "refused"),
    ("after up -d app", "0.9.2", "updated"),
    ("before up -d feeds", "0.9.2", "updated"),
    ("after up -d feeds", "0.9.2", "updated"),
])
def test_update_sh_recovers_from_being_killed(host, kill, app, recorded):
    """Killed anywhere, the next run leaves a whole install: before the new version started, the old one runs again and the
    update is offered again; after it, a healthy one is finished. No data is lost either way."""
    assert host.run(kill=kill).returncode != 0
    assert (host.state()["app"] or [None])[0] == app
    before = host.state(), host.git("rev-parse", "HEAD"), host.git("status", "--porcelain", "--ignored")
    assert host.run("--dry-run").returncode == 0
    assert (host.state(), host.git("rev-parse", "HEAD"), host.git("status", "--porcelain", "--ignored")) == before  # a dry run changes nothing

    r = host.run("--to", "v0.9.9")  # no such release: only the recovery happens
    if recorded == "refused":
        assert host.state() == {"app": ["0.9.1"], "feeds": ["0.9.1"], "db": ["data"]}, r.stdout + r.stderr
        assert "cut short" in r.stdout and "0.9.1 is running again" in r.stdout
    r = host.run()
    assert r.returncode == 0, r.stdout + r.stderr
    assert host.state() == {"app": ["0.9.2"], "feeds": ["0.9.2"], "db": ["data", "migrated"]}, r.stdout + r.stderr
    assert host.last()["outcome"] == "updated" and host.last()["from"] == "0.9.1" and not host.marker.exists()
    assert host.git("rev-parse", "HEAD") == host.git("rev-parse", "v0.9.2^{commit}") and not host.git("status", "--porcelain")


@needs_sh
@pytest.mark.parametrize("kill", ["after up -d app", "before pg_restore", "after pg_restore", "before alter database", "after alter database",
                                  "after up -d --build"])
def test_update_sh_finishes_a_rollback_that_was_killed(host, kill):
    """The new version never gets healthy. Wherever the run is killed, the next one ends on the old version with its backup,
    and doesn't restore it again over what agents have sent the old version since."""
    assert host.run(kill=kill, broken="0.9.2").returncode != 0
    expected = ["data"]
    if kill == "after up -d --build":  # the old version was already serving again
        assert host.state()["app"] == ["0.9.1"]
        host.gathers("inventory")
        expected.append("inventory")
    r = host.run(broken="0.9.2")
    assert r.returncode == 1 and host.last()["outcome"] == "rolled_back" and host.last()["to"] == "0.9.2", r.stdout + r.stderr
    assert host.state() == {"app": ["0.9.1"], "feeds": ["0.9.1"], "db": expected}, r.stdout + r.stderr
    assert "0.9.2" not in (host.sim / "feeds.log").read_text().split()  # it signs ledger checkpoints: never before a rollback
    assert host.git("rev-parse", "HEAD") == host.git("rev-parse", "v0.9.1^{commit}") and not host.git("status", "--porcelain")
    assert not host.marker.exists()
    assert "skipping v0.9.2: it was rolled back" in host.run().stdout


@needs_sh
def test_update_sh_never_restores_on_a_marker_it_cant_trust(host):
    """A damaged marker, or one from a checkout someone has since moved on by hand, is refused: nothing is restored."""
    assert host.run(kill="before pg_restore", broken="0.9.2").returncode != 0
    whole, was = host.marker.read_text(), host.state()
    other = host.git("commit-tree", "HEAD^{tree}", "-m", "elsewhere")
    for marker, head in (("", None), (whole[:30], None), (whole[:-12], None), (whole.replace("rollback", "healthy"), None), ("started $(id) ; x\n", None), (whole, other)):
        host.marker.write_text(marker, newline="\n")
        if head:
            host.git("checkout", "-q", head)
        r = host.run()
        assert r.returncode == 1 and "deploy/.update-state" in r.stderr and host.state() == was, (marker, r.stdout + r.stderr)


@needs_sh
def test_update_sh_leaves_a_database_restored_by_hand_alone(host):
    """Someone finished the rollback by hand and the old version has run since: the old marker must not undo that."""
    assert host.run(kill="before pg_restore", broken="0.9.2").returncode != 0
    host.git("checkout", "-qf", "v0.9.1")
    for f, text in {"app": "0.9.1", "feeds": "0.9.1", "db": "data\nweeks-of-inventories"}.items():
        (host.sim / f).write_text(text + "\n", newline="\n")
    r = host.run(broken="0.9.2")
    assert host.state()["db"] == ["data", "weeks-of-inventories"] and host.last()["outcome"] == "rolled_back", r.stdout + r.stderr


@needs_sh
def test_update_sh_recovers_from_a_checkout_cut_short(host):
    """Power lost while git was replacing files: some are the new release's, git's lock is still there, HEAD hasn't moved."""
    assert host.run(kill="before up -d app").returncode != 0
    host.git("reset", "-q", "--soft", "v0.9.1")  # HEAD back, files and index as the new release has them
    host.git("read-tree", "HEAD")
    (host.repo / ".git" / "index.lock").touch()
    r = host.run()
    assert r.returncode == 0 and "0.9.1 is running again" in r.stdout, r.stdout + r.stderr
    assert host.state() == {"app": ["0.9.2"], "feeds": ["0.9.2"], "db": ["data", "migrated"]} and not host.git("status", "--porcelain")


UPDATED = {"app": ["0.9.2"], "feeds": ["0.9.2"], "db": ["data", "migrated"]}
OLD_AGAIN = {"app": ["0.9.1"], "feeds": ["0.9.1"], "db": ["data"]}


@needs_sh
@pytest.mark.parametrize("phase, kill, broken", [
    ("stopping", "after stop app feeds", ""), ("started", "after up -d app", ""), ("healthy", "before up -d feeds", ""),
    ("rollback", "before pg_restore", "0.9.2"), ("restored", "before up -d --build", "0.9.2")])
def test_update_sh_waits_for_docker_before_it_recovers(host, phase, kill, broken):
    """No Docker daemon is no verdict on either version: nothing is recorded or given up, and a later run goes on from there."""
    assert host.run(kill=kill, broken=broken).returncode != 0
    marker, was, head = host.marker.read_text(), host.state(), host.git("rev-parse", "HEAD")
    assert marker.startswith(phase + " ")
    r = host.run(broken=broken, down="1")
    assert r.returncode == 1 and host.marker.exists() and host.marker.read_text() == marker, r.stdout + r.stderr
    assert "isn't answering" in r.stderr and "by hand" not in r.stderr, r.stderr
    assert (host.state(), host.git("rev-parse", "HEAD")) == (was, head) and not (host.repo / "deploy" / "last-update.json").exists()
    r = host.run(broken=broken)
    assert not host.marker.exists() and host.state() == (OLD_AGAIN if broken else UPDATED), r.stdout + r.stderr


@needs_sh
def test_update_sh_never_rolls_back_a_new_version_that_answers(host):
    """`up` can fail while the new version serves (it rebuilds, and the registry is away). That must not cost its newer rows."""
    assert host.run(kill="after up -d app").returncode != 0
    host.gathers("weeks-of-inventories")
    r = host.run(fail=" up -d")
    assert r.returncode == 1 and host.marker.exists() and host.marker.read_text().startswith("healthy "), r.stdout + r.stderr
    assert "feed updater" in r.stderr
    r = host.run()
    assert r.returncode == 0 and host.state() == UPDATED | {"db": ["data", "migrated", "weeks-of-inventories"]}, r.stdout + r.stderr


@needs_sh
def test_update_sh_keeps_a_new_version_someone_started_after_a_failed_rollback(host):
    """The rollback failed, and the new version has been made to work by hand since: the old marker must not undo that."""
    assert host.run(broken="0.9.2", fail="pg_restore").returncode == 1
    (host.sim / "app").write_text("0.9.2\n", newline="\n")
    host.gathers("weeks-of-inventories")
    r = host.run()
    assert r.returncode == 0 and host.state() == UPDATED | {"db": ["data", "migrated", "weeks-of-inventories"]}, r.stdout + r.stderr


@needs_sh
@pytest.mark.parametrize("phase, slow, restarting", [("rollback", 1, 0), ("rollback", 0, 3), ("started", 4, 0)])
def test_update_sh_gives_a_new_version_time_to_start_before_it_rolls_back(host, phase, slow, restarting):
    """After a reboot the database answers before the app does, which stops and is restarted until then: one unanswered check
    is no verdict on weeks of data."""
    r = host.run(broken="0.9.2", fail="pg_restore") if phase == "rollback" else host.run(kill="after up -d app")
    assert r.returncode != 0 and host.marker.read_text().startswith(phase + " ")
    (host.sim / "app").write_text("0.9.2\n", newline="\n")
    host.gathers("weeks-of-inventories")
    (host.sim / "slow").write_text(f"{slow}\n", newline="\n")
    (host.sim / "restarting").write_text(f"{restarting}\n", newline="\n")
    r = host.run()
    assert r.returncode == 0 and host.state() == UPDATED | {"db": ["data", "migrated", "weeks-of-inventories"]}, r.stdout + r.stderr


@needs_sh
def test_update_sh_never_says_the_old_version_runs_when_the_new_one_does(host):
    """The new version ran, and someone checked the old tag out before the next run: its containers are still the new one's."""
    assert host.run(kill="after up -d app").returncode != 0
    host.git("checkout", "-qf", "v0.9.1")
    r = host.run()
    assert r.returncode == 1 and "is running again" not in r.stdout and host.marker.exists(), r.stdout + r.stderr
    assert host.state()["db"] == ["data", "migrated"]
    host.git("checkout", "-qf", "v0.9.2")  # as the message says
    assert host.run().returncode == 0 and host.state() == UPDATED


@needs_sh
def test_update_sh_keeps_its_place_when_the_new_version_cant_be_started_yet(host):
    assert host.run(kill="before up -d app").returncode != 0
    r = host.run(fail=" up -d app")
    assert r.returncode == 1 and host.marker.exists() and host.marker.read_text().startswith("started "), r.stdout + r.stderr
    assert host.run().returncode == 0 and host.last()["outcome"] == "updated"


@needs_sh
def test_update_sh_puts_the_old_version_back_when_the_checkout_fails(host):
    """A full disk after the app was stopped. Neither going back nor the next run may need the new release's files."""
    new = host.git("rev-parse", "v0.9.2^{commit}")
    r = host.run(gitfail=new)
    assert r.returncode == 1 and "couldn't check out v0.9.2" in r.stderr and "No space left" in r.stderr, r.stdout + r.stderr
    assert host.state() == OLD_AGAIN and host.last()["outcome"] == "refused" and not host.marker.exists()
    assert host.git("rev-parse", "HEAD") != new and not host.git("status", "--porcelain")
    assert host.run().returncode == 0


@needs_sh
def test_update_sh_starts_the_old_version_even_when_its_files_cant_be_put_back(host):
    r = host.run(gitfail="--force")  # every checkout fails
    assert r.returncode == 1 and host.state() == OLD_AGAIN and host.marker.exists(), r.stdout + r.stderr
    host.gathers("inventory")
    assert host.run().returncode == 0 and host.state()["db"] == ["data", "inventory", "migrated"]


@needs_sh
def test_update_sh_resumes_only_from_the_release_as_signed(host):
    """What's in the checkout is built: a changed file is put back, and one that isn't the release's stops the run."""
    assert host.run(kill="before up -d app").returncode != 0
    agent, stray = host.repo / "agent" / "nimstead_agent.py", host.repo / "api" / "stray.py"
    signed = agent.read_text()
    agent.write_text("changed = 1\n")
    stray.write_text("")
    r = host.run()
    assert r.returncode == 1 and "untracked files" in r.stderr and host.state()["app"] is None and host.marker.exists(), r.stdout + r.stderr
    stray.unlink()
    r = host.run()
    assert r.returncode == 0 and agent.read_text() == signed and host.last()["outcome"] == "updated", r.stdout + r.stderr


@needs_sh
@pytest.mark.parametrize("fail, copies", [("pg_restore", 0), ("alter database", 1), (" up -d --build", 1)])
def test_update_sh_resumes_a_rollback_that_failed(host, fail, copies):
    """One passing failure isn't the end: it's recorded, and the next run finishes the rollback."""
    r = host.run(broken="0.9.2", fail=fail)
    assert r.returncode == 1 and host.last()["outcome"] == "rollback_failed" and "update.sh again" in r.stderr, r.stdout + r.stderr
    assert host.marker.exists() and not (host.sim / "restored").exists()  # no half-restored copy left in the database server
    assert len(list((host.repo / "backups").glob("*-after-failed-update-*"))) == copies  # none each night the restore can't even begin
    r = host.run(broken="0.9.2")
    assert host.last()["outcome"] == "rolled_back" and host.state() == OLD_AGAIN and not host.marker.exists(), r.stdout + r.stderr


@needs_sh
@pytest.mark.parametrize("how", [{"fail": "pg_restore"}, {"gitfail": "v0.9.1"}])
def test_update_sh_never_restores_over_a_database_that_was_already_replaced(host, how):
    """The rollback failed, someone restored by hand and the old version ran for weeks; it happens to be down at the next run."""
    how = {k: host.git("rev-parse", v) if k == "gitfail" else v for k, v in how.items()}
    assert host.run(broken="0.9.2", **how).returncode == 1 and host.last()["outcome"] == "rollback_failed"
    host.git("checkout", "-qf", "v0.9.1")
    (host.sim / "db").write_text("data\nweeks-of-inventories\n", newline="\n")
    (host.sim / "oid").write_text("20000\n", newline="\n")  # dropdb, createdb
    r = host.run(broken="0.9.2")
    assert host.state() == OLD_AGAIN | {"db": ["data", "weeks-of-inventories"]} and host.last()["outcome"] == "rolled_back", r.stdout + r.stderr
    assert "with the database from" not in r.stderr and not host.marker.exists()


@needs_sh
@pytest.mark.parametrize("fail, says", [(" stop app feeds", "couldn't stop 0.9.1"), ("pg_dump", "database backup failed")])
def test_update_sh_says_why_it_stopped_and_leaves_the_old_version_running(host, fail, says):
    r = host.run(fail=fail)
    assert r.returncode == 1 and says in r.stderr and host.last()["outcome"] == "refused", r.stdout + r.stderr
    assert host.state() == OLD_AGAIN and not host.marker.exists()


@needs_sh
def test_update_sh_starts_everything_when_it_finishes_a_healthy_update(host):
    assert host.run(kill="before up -d feeds").returncode != 0
    (host.sim / "app").unlink()  # `docker compose down` since
    assert host.run().returncode == 0 and host.state() == UPDATED


@needs_sh
def test_update_sh_stops_at_ctrl_c(host):
    """Where /bin/sh is bash, it would carry on when the command it waits for ends by itself."""
    assert host.run(kill="before pg_dump", sig="INT").returncode == 130
    assert host.marker.exists() and host.state()["app"] is None
    assert host.run().returncode == 0 and host.state() == UPDATED
