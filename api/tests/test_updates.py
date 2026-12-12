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
