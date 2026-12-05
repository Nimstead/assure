import json
import os
import subprocess
import sys
import uuid
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from nimstead.db import Advisory, Kev, make_engine
from nimstead.match import normalize_ecosystem

FIX = Path(__file__).parent / "fixtures" / "osv"
PG = os.environ.get("NIMSTEAD_TEST_PG_URL")  # e.g. postgresql+psycopg://nimstead:pw@localhost:55432/postgres


def fresh_db_url(tmp_path) -> str:
    """SQLite file by default; with NIMSTEAD_TEST_PG_URL, a brand-new Postgres database migrated by Alembic."""
    if not PG:
        return f"sqlite:///{tmp_path}/t.db"
    name = "t_" + uuid.uuid4().hex[:12]
    with create_engine(PG, isolation_level="AUTOCOMMIT").connect() as c:
        c.execute(text(f"CREATE DATABASE {name}"))
    url = PG.rsplit("/", 1)[0] + "/" + name
    subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], cwd=Path(__file__).parents[1],
                   env={**os.environ, "NIMSTEAD_DB": url}, check=True, capture_output=True)
    return url


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("NIMSTEAD_SECURE_COOKIES", "0")
    monkeypatch.setenv("NIMSTEAD_OPEN_SIGNUP", "1")
    monkeypatch.setenv("NIMSTEAD_UPDATE_CHECK", "0")  # no calls to GitHub from tests; test_updates turns it on with a fake client  # most tests create several orgs; the default sign-up is tested in test_api
    from nimstead import evidence
    monkeypatch.setattr(evidence, "CHECKPOINT_DIR", tmp_path / "checkpoints")
    monkeypatch.setattr(evidence, "KEY_FILE", tmp_path / "signing.pem")
    monkeypatch.setattr(evidence, "SLH_KEY_FILE", tmp_path / "signing-slh.key")
    from nimstead import sso
    monkeypatch.setattr(sso, "SECRET_KEY_FILE", tmp_path / "secret.key")
    url = fresh_db_url(tmp_path)
    s = sessionmaker(make_engine(url))()
    for f in ("Debian_12__openssl.json", "PyPI__requests.json"):
        d = json.loads((FIX / f).read_text())
        for r in d["records"]:
            s.merge(Advisory(id=r["id"], ecosystem=normalize_ecosystem(d["ecosystem"]), package=d["name"], record=r))
    s.add(Kev(cve="CVE-2024-35195", date_added="2024-06-01"))  # pretend-KEV to test the override
    s.commit()
    import nimstead.app as appmod
    monkeypatch.setattr(appmod, "SECURE_COOKIES", False)
    monkeypatch.setattr(appmod, "INVENTORY_MIN_SECONDS", 0)
    monkeypatch.setattr(appmod, "RELEASE_DIR", tmp_path / "release")  # release files and monitor state, never the repo's
    yield url
    if PG:  # drop it (closing its connections) so a long suite stays within Postgres limits
        with create_engine(PG, isolation_level="AUTOCOMMIT").connect() as c:
            c.execute(text(f"DROP DATABASE IF EXISTS {url.rsplit('/', 1)[1]} WITH (FORCE)"))


sys.path.insert(0, str(Path(__file__).parents[2] / "sandbox"))
import agentdoc  # noqa: E402


@pytest.fixture(autouse=True)
def _inventories_from_current_agents(monkeypatch):
    """A hand-written inventory posted without `collection` gets the document a current agent sends (sandbox/agentdoc.py):
    since engine phase 5 one without it opens nothing. A test of an old agent sends `"collection": None` on purpose."""
    from fastapi.testclient import TestClient
    post = TestClient.post

    def posting(self, url, *a, json=None, **kw):
        if str(url).endswith("/api/agent/inventory") and isinstance(json, dict):
            json = agentdoc.with_document(json)
        return post(self, url, *a, json=json, **kw)
    monkeypatch.setattr(TestClient, "post", posting)


@pytest.fixture(autouse=True)
def _agent_never_touches_this_host(monkeypatch, request, tmp_path):
    """agent.main() locks down the agent's ProgramData folder on Windows: never on the developer's machine. Tests of the
    lockdown itself opt in with @pytest.mark.real_lockdown and pass a fake command runner."""
    mod = getattr(request.module, "agent", None)
    if mod is not None and hasattr(mod, "LOG_PATH"):  # and its log stays out of the real state folder
        monkeypatch.setattr(mod, "LOG_PATH", str(tmp_path / "nimstead-test-log" / "agent.log"))
    if mod is not None and hasattr(mod, "TLS_LINK"):  # each test starts a fresh run: no link measured yet
        monkeypatch.setattr(mod, "TLS_LINK", {})
    if mod is not None and hasattr(mod, "secure_windows_dir") and not request.node.get_closest_marker("real_lockdown"):
        monkeypatch.setattr(mod, "secure_windows_dir", lambda *a, **k: [])
    elif mod is not None and hasattr(mod, "dir_owner"):  # the folder as the agent left it: Administrators own it
        monkeypatch.setattr(mod, "dir_owner", lambda p: (mod.is_link(p), "S-1-5-32-544"))


def pytest_configure(config):
    config.addinivalue_line("markers", "real_lockdown: run the real secure_windows_dir (with a fake command runner)")


def shard(items, spec):
    """Every n-th test from the k-th, for spec "k/n" (empty: all). Round robin spreads slow neighbours (SLH-DSA
    signing, ~3 s each) across shards."""
    if not spec:
        return list(items), []
    k, n = map(int, spec.split("/"))
    if not 1 <= k <= n:
        raise ValueError(f"NIMSTEAD_TEST_SHARD={spec}: want k/n with 1 <= k <= n")
    return [it for i, it in enumerate(items) if i % n == k - 1], [it for i, it in enumerate(items) if i % n != k - 1]


def pytest_collection_modifyitems(config, items):
    keep, drop = shard(items, os.environ.get("NIMSTEAD_TEST_SHARD", ""))  # CI runs the suite as parallel jobs
    if drop:
        config.hook.pytest_deselected(items=drop)
        items[:] = keep
