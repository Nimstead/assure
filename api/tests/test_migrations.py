"""Alembic migrations must produce exactly the schema the models describe (SQLite, or Postgres when configured)."""

import os
import subprocess
import sys
from pathlib import Path

import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from conftest import PG, fresh_db_url
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import Session

from nimstead.db import Base, InstalledPackage


def test_migrations_match_models(tmp_path):
    if PG:
        url = fresh_db_url(tmp_path)  # already migrated
    else:
        url = f"sqlite:///{(tmp_path / 'm.db').as_posix()}"
        subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], cwd=Path(__file__).parents[1],
                       env={**os.environ, "NIMSTEAD_DB": url}, check=True, capture_output=True)
    with create_engine(url).connect() as conn:
        assert compare_metadata(MigrationContext.configure(conn), Base.metadata) == []


@pytest.mark.skipif(bool(PG), reason="SQLite: the upgrade an existing install runs")
def test_a_package_stored_before_source_versions_keeps_its_row_and_reads_none(tmp_path):
    url = f"sqlite:///{(tmp_path / 'm.db').as_posix()}"

    def upgrade(to):
        subprocess.run([sys.executable, "-m", "alembic", "upgrade", to], cwd=Path(__file__).parents[1],
                       env={**os.environ, "NIMSTEAD_DB": url}, check=True, capture_output=True)
    upgrade("a7d3e5b1c920")
    eng = create_engine(url)
    with eng.begin() as conn:
        conn.execute(text("INSERT INTO installed_package (asset_id, ecosystem, name, version, source, origin) "
                          "VALUES ('a1', 'Debian:13', 'bsdutils', '1:2.41-5', 'util-linux', 'agent')"))
    upgrade("head")
    with Session(eng) as s:
        p = s.scalars(select(InstalledPackage)).one()
    assert (p.name, p.version, p.source, p.source_version) == ("bsdutils", "1:2.41-5", "util-linux", None)  # compared by version, as before


@pytest.mark.skipif(bool(PG), reason="SQLite: dropping a column there needs batch mode, the case most likely to break")
def test_the_neighbours_migration_goes_down_and_up_again(tmp_path):
    url = f"sqlite:///{(tmp_path / 'm.db').as_posix()}"
    for to in ("head", "-1", "head"):
        subprocess.run([sys.executable, "-m", "alembic", "downgrade" if to == "-1" else "upgrade", to], cwd=Path(__file__).parents[1],
                       env={**os.environ, "NIMSTEAD_DB": url}, check=True, capture_output=True)
    with create_engine(url).connect() as conn:
        assert compare_metadata(MigrationContext.configure(conn), Base.metadata) == []


def test_the_access_migration_goes_down_and_up_again(tmp_path):
    """Pinned to its own revision (test review: the neighbours test covered it only while it was head)."""
    url = f"sqlite:///{(tmp_path / 'm.db').as_posix()}"
    for cmd, to in (("upgrade", "a3c5e7f9b1d2"), ("downgrade", "d4f6a8c0e2b1"), ("upgrade", "a3c5e7f9b1d2")):
        subprocess.run([sys.executable, "-m", "alembic", cmd, to], cwd=Path(__file__).parents[1],
                       env={**os.environ, "NIMSTEAD_DB": url}, check=True, capture_output=True)
        with create_engine(url).connect() as conn:
            assert ("asset_access" in {r[0] for r in conn.execute(text("select name from sqlite_master where type='table'"))}) is (cmd == "upgrade")


@pytest.mark.skipif(bool(PG), reason="SQLite: the upgrade an existing install runs")
def test_the_release_clock_migration_adds_the_facts_and_has_every_dated_feed_read_again(tmp_path):
    """tasks/spec-release-clock-2.md: three facts on each finding, and the stored OSV and Microsoft rows are read once more so
    they gain what the release date needs (a blank `modified` never equals a feed's). Other feeds' rows aren't touched."""
    url = f"sqlite:///{(tmp_path / 'm.db').as_posix()}"

    def alembic(cmd, to):
        subprocess.run([sys.executable, "-m", "alembic", cmd, to], cwd=Path(__file__).parents[1],
                       env={**os.environ, "NIMSTEAD_DB": url}, check=True, capture_output=True)
    alembic("upgrade", "c7e9a1b3d5f7")
    eng = create_engine(url)
    rows = [("USN-1", "Ubuntu:24.04", "openssl"), ("GHSA-1", "PyPI", "requests"), ("MSRC-CVE-1-1", "Windows", "Windows 11"),
            ("OFFICE-CVE-1", "Microsoft", "Office CVE"), ("MSRC-APPS-STATE", "State", "msrc-apps"), ("APPLE-CSAF-STATE", "State", "apple-csaf"),
            ("EOL-ubuntu", "EOL", "ubuntu"), ("APPLE-1-CVE-1", "Apple", "macOS 26"), ("OUI", "OUI", "manuf"),
            ("CVE-1", "WinApp", "google:chrome"), ("CVE-1", "MacApp", "google:chrome")]
    with eng.begin() as conn:
        for i, eco, pkg in rows:
            conn.execute(text("INSERT INTO advisory (id, ecosystem, package, modified, record) VALUES (:i, :e, :p, '2026-12-01', '{}')"),
                         {"i": i, "e": eco, "p": pkg})
        conn.execute(text("INSERT INTO org (id, name, created, remediation_mode, canary_soak_hours) SELECT 'o1', 'o', '2026-01-01', 'approve', 24"))
        for i, fixed in (("f1", "1.2"), ("f2", None), ("f3", "")):  # findings an existing install holds: with a fix, and without one
            conn.execute(text("INSERT INTO finding (id, org_id, asset_id, ecosystem, package, installed_version, vuln_id, advisory_ids, fixed_version, summary,"
                              " kev, score, priority, reasons, status, first_seen, last_seen) VALUES (:i, 'o1', 'a1', 'PyPI', 'requests', '1.0', :i, '[]', :f, '',"
                              " 0, 0, 'low', '[]', 'open', '2026-11-01 09:00:00.000000', '2026-12-01 09:00:00.000000')"), {"i": i, "f": fixed})
    alembic("upgrade", "head")
    with eng.connect() as conn:
        # a finding that holds a fix has held it since it was seen, as far as anyone knows: recorded, so a fix that leaves
        # a feed and returns can't pass for one arriving (DECISIONS 201)
        assert dict(conn.execute(text("SELECT id, fix_seen = first_seen FROM finding")).all()) == {"f1": 1, "f2": None, "f3": None}
        from nimstead.scan import RELEASE_BACKFILL
        assert conn.execute(text("SELECT count(*) FROM advisory WHERE id = :i AND ecosystem = :e AND package = :p"),
                            dict(zip("iep", RELEASE_BACKFILL, strict=True))).scalar() == 1  # the row the feed update looks for
    with eng.connect() as conn:
        modified = {i: m for i, m in conn.execute(text("SELECT id, modified FROM advisory"))}
        cols = {r[1] for r in conn.execute(text("PRAGMA table_info(finding)"))}
    assert {"released", "fix_seen", "vendor_severity"} <= cols
    # the day this server first held each fix (DECISIONS 202): the apps' rows, which no feed reads again until NVD changes
    # the CVE, take the upgrade's moment; every other row takes its own when its feed reads it again
    with eng.connect() as conn:
        held = {(i, e): at for i, e, at in conn.execute(text("SELECT id, ecosystem, fix_seen FROM advisory"))}
    assert held["CVE-1", "WinApp"] and held["CVE-1", "MacApp"] and not any(at for (i, _), at in held.items() if i != "CVE-1")
    assert [modified[i] for i in ("USN-1", "GHSA-1", "MSRC-CVE-1-1", "OFFICE-CVE-1")] == [""] * 4
    assert [modified[i] for i in ("APPLE-CSAF-STATE", "EOL-ubuntu", "APPLE-1-CVE-1", "OUI")] == ["2026-12-01"] * 4
    assert "MSRC-APPS-STATE" not in modified  # or the older months, read for apps only, would be skipped as already read
    assert "RELEASE-BACKFILL" in modified  # findings resolved before the upgrade get their facts at the next feed update
    alembic("downgrade", "c7e9a1b3d5f7")
    with eng.connect() as conn:
        assert not {"released", "fix_seen", "vendor_severity"} & {r[1] for r in conn.execute(text("PRAGMA table_info(finding)"))}
        assert conn.execute(text("SELECT count(*) FROM finding")).scalar() == 3  # the table is rebuilt on SQLite: its rows survive
        assert "fix_seen" not in {r[1] for r in conn.execute(text("PRAGMA table_info(advisory)"))}
        assert conn.execute(text("SELECT count(*) FROM advisory")).scalar() == len(rows) - 1  # MSRC-APPS-STATE went with the upgrade; every other row is kept
    alembic("upgrade", "head")
    with eng.connect() as conn:
        assert compare_metadata(MigrationContext.configure(conn), Base.metadata) == []
