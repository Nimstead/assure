"""Opt-in Java library scan (plan T35): jar files on disk -> Maven packages for the existing OSV matcher."""

import io
import tracemalloc
import zipfile

import pytest
from test_agent_remediate import agent
from test_sbom import maven_env  # noqa: F401 - fixture: the real log4j-core OSV records

POM = "META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties"


def jar(entries: dict, method=zipfile.ZIP_STORED) -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", method) as z:
        for n, data in entries.items():
            z.writestr(n, data)
    return b.getvalue()


def test_finds_log4j_inside_a_fat_jar_and_names_the_file(tmp_path):
    inner = jar({POM: "#generated\ngroupId=org.apache.logging.log4j\nartifactId=log4j-core\nversion=2.14.1\n"})
    app = tmp_path / "srv" / "billing.jar"
    app.parent.mkdir()
    app.write_bytes(jar({"BOOT-INF/lib/log4j-core-2.14.1.jar": inner, "META-INF/MANIFEST.MF": "x"}))
    (tmp_path / "srv" / "broken.jar").write_bytes(b"not a zip")
    pkgs, summary = agent.scan_jars([str(tmp_path)], mounts=[])
    [pkg] = pkgs  # one row per file it's in, named in its source (T19)
    assert {k: pkg[k] for k in ("ecosystem", "name", "version")} == {"ecosystem": "Maven", "name": "org.apache.logging.log4j:log4j-core", "version": "2.14.1"}
    assert pkg["source"].endswith("billing.jar!/BOOT-INF/lib/log4j-core-2.14.1.jar")
    [[name, ver, where]] = summary["locations"]
    assert summary["complete"] and (name, ver) == ("org.apache.logging.log4j:log4j-core", "2.14.1")
    assert where.endswith("billing.jar!/BOOT-INF/lib/log4j-core-2.14.1.jar")


def test_budget_reports_a_partial_scan(tmp_path):
    for i in range(5):
        (tmp_path / f"f{i}.txt").write_text("x")
    _, summary = agent.scan_jars([str(tmp_path)], max_files=2, mounts=[])
    assert not summary["complete"] and "budget" in summary["partial"]


def test_unsafe_coordinates_are_ignored(tmp_path):
    (tmp_path / "a.jar").write_bytes(jar({POM: "groupId=org.evil;rm -rf\nartifactId=x\nversion=1.0\n"}))
    assert agent.scan_jars([str(tmp_path)], mounts=[])[0] == []


def test_only_when_the_host_opted_in(monkeypatch):
    monkeypatch.setattr(agent, "collect", lambda: {"packages": [], "facts": {}})
    monkeypatch.setattr(agent, "neighbours", lambda: [])
    monkeypatch.setattr(agent, "own_addresses", lambda: {"ips": [], "macs": []})
    monkeypatch.setattr(agent, "scan_jars", lambda roots, owned: ([{"ecosystem": "Maven", "name": "g:a", "version": "1", "source": None}], {"complete": True}))
    assert agent.inventory({})["packages"] == []
    inv = agent.inventory({"scan_jars": True})
    assert inv["packages"][0]["name"] == "g:a" and inv["facts"]["jar_scan"] == {"complete": True}


def test_jar_finding_names_the_file(maven_env):  # noqa: F811
    from test_api import user
    c = user(maven_env)
    token = c.post("/api/enroll-tokens").json()["token"]
    a = c.post("/api/agent/enroll", json={"token": token, "hostname": "app-1", "ecosystem": "Windows"}).json()
    h = {"Authorization": f"Bearer {a['agent_key']}"}
    where = r"D:\apps\billing.jar!/BOOT-INF/lib/log4j-core-2.14.1.jar"
    r = c.post("/api/agent/inventory", headers=h, json={"ecosystem": "Windows", "packages": [
        {"ecosystem": "Maven", "name": "org.apache.logging.log4j:log4j-core", "version": "2.14.1", "source": None}],
        "facts": {"jar_scan": {"complete": True, "files": 9, "locations": [["org.apache.logging.log4j:log4j-core", "2.14.1", where]]}}})
    assert r.status_code == 200, r.text
    f = {x["vuln_id"]: x for x in c.get("/api/findings").json()}
    assert where in f["CVE-2021-44228"]["summary"]


def test_a_planted_jar_cant_break_the_report(tmp_path):
    """Security review: an over-long groupId made the server refuse the whole inventory; a huge properties entry
    could exhaust memory. Both are skipped."""
    (tmp_path / "long.jar").write_bytes(jar({f"META-INF/maven/{'A' * 200}/b/pom.properties": "version=1"}))
    (tmp_path / "bomb.jar").write_bytes(jar({POM: "version=2.14.1\n" + "x" * 70_000}))
    assert agent.scan_jars([str(tmp_path)], mounts=[])[0] == []


def test_facts_that_dont_fit_are_dropped_not_the_report(env):
    from test_api import user
    c = user(env)
    token = c.post("/api/enroll-tokens").json()["token"]
    a = c.post("/api/agent/enroll", json={"token": token, "hostname": "h", "ecosystem": "Windows"}).json()
    h = {"Authorization": f"Bearer {a['agent_key']}"}
    r = c.post("/api/agent/inventory", headers=h, json={"ecosystem": "Windows", "packages": [], "facts": {"x" * 200: 1}})
    assert r.status_code == 200 and c.get("/api/assets").json()[0]["facts"] == {}


def test_too_many_jar_packages_are_capped_and_the_scan_says_partial(tmp_path):
    for i in range(3):
        (tmp_path / f"a{i}.jar").write_bytes(jar({POM: f"groupId=org.apache.logging.log4j\nartifactId=log4j-core\nversion=2.{i}.0\n"}))
    pkgs, summary = agent.scan_jars([str(tmp_path)], mounts=[], max_packages=2)
    assert len(pkgs) == 2 and not summary["complete"] and "2 jar packages" in summary["partial"]
    pkgs, summary = agent.scan_jars([str(tmp_path)], mounts=[], max_packages=3)
    assert len(pkgs) == 3 and summary["complete"]  # exactly at the cap is the whole inventory


def test_a_corrupt_jar_is_skipped_not_the_whole_scan(tmp_path):
    """Audit: bad deflate data raised zlib.error, which nothing caught, so the host stopped reporting on every run."""
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(POM, "groupId=org.apache.logging.log4j\nartifactId=log4j-core\nversion=2.14.1\n" * 20)
    data = bytearray(b.getvalue())
    info = zipfile.ZipFile(io.BytesIO(bytes(data))).getinfo(POM)
    start = info.header_offset + 30 + len(info.filename)
    data[start:start + info.compress_size] = b"\xff" * info.compress_size  # an invalid deflate block type
    (tmp_path / "rotten.jar").write_bytes(bytes(data))
    (tmp_path / "good.jar").write_bytes(jar({POM: "groupId=org.apache.logging.log4j\nartifactId=log4j-core\nversion=2.17.1\n"}))
    pkgs, summary = agent.scan_jars([str(tmp_path)], mounts=[])
    assert [p["version"] for p in pkgs] == ["2.17.1"] and summary["complete"]


def bomb(name: str, mb: int = 300) -> bytes:
    """A jar with one entry of mb megabytes of zeros whose header says 10 bytes."""
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z, z.open(name, "w") as f:
        for _ in range(mb):
            f.write(bytes(1 << 20))
    data = bytearray(b.getvalue())
    size = data.rindex(b"PK\x01\x02") + 24  # the uncompressed size in its central directory record
    data[size:size + 4] = (10).to_bytes(4, "little")
    return bytes(data)


@pytest.mark.parametrize("entry", [POM, "BOOT-INF/lib/inner.jar"])
def test_a_jar_that_lies_about_its_size_costs_no_memory(tmp_path, entry):
    """Audit: only the declared size was checked, so a tiny jar made the agent hold gigabytes."""
    good = "groupId=org.apache.logging.log4j\nartifactId=log4j-core\nversion=2.17.1\n"
    evil = bomb(entry)
    (tmp_path / "a.jar").write_bytes(evil)
    (tmp_path / "b.jar").write_bytes(jar({POM: good}))
    out = {}
    tracemalloc.start()
    try:
        pkgs, _ = agent.scan_jars([str(tmp_path)], mounts=[])
        with zipfile.ZipFile(io.BytesIO(evil)) as z:  # as a container's jar is read
            agent._jar_tree(z, "/a.jar", out, agent._Budget(60, 1000))
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert [p["version"] for p in pkgs] == ["2.17.1"] and out == {}
    assert peak < 100 * 1024 * 1024


@pytest.mark.parametrize("method", [zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA])
def test_only_stored_and_deflated_entries_are_read(tmp_path, method):
    """zipfile before Python 3.15 doesn't bound what bzip2 and LZMA expand to; no build tool writes a jar with them."""
    props = "groupId=g\nartifactId=a\nversion={}\n"
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr(POM, props.format("1.0"), compress_type=method)
        z.writestr("lib/inner.jar", jar({POM: props.format("2.0")}), compress_type=method)
        z.writestr("lib/other.jar", jar({POM: props.format("3.0")}), compress_type=zipfile.ZIP_DEFLATED)
    (tmp_path / "a.jar").write_bytes(b.getvalue())
    assert [p["version"] for p in agent.scan_jars([str(tmp_path)], mounts=[])[0]] == ["3.0"]


def test_a_broken_nested_jar_doesnt_hide_the_next_one(tmp_path):
    good = jar({POM: "groupId=org.apache.logging.log4j\nartifactId=log4j-core\nversion=2.14.1\n"})
    (tmp_path / "app.jar").write_bytes(jar({"lib/a.jar": b"not a zip", "lib/b.jar": good}))
    pkgs, summary = agent.scan_jars([str(tmp_path)], mounts=[])
    assert [p["source"].rsplit("!/", 1)[-1] for p in pkgs] == ["lib/b.jar"] and summary["complete"]


def test_the_time_limit_stops_work_inside_one_jar_and_the_scan_says_partial(tmp_path, monkeypatch):
    (tmp_path / "app.jar").write_bytes(jar({f"lib/{i}.jar": jar({POM: f"groupId=g\nartifactId=a\nversion={i}\n"}) for i in range(50)}))
    clock, real = [0.0], agent._poms

    def slow(*a, **k):  # each archive takes a second
        clock[0] += 1
        return real(*a, **k)
    monkeypatch.setattr(agent, "_poms", slow)
    monkeypatch.setattr(agent.time, "time", lambda: clock[0])
    pkgs, summary = agent.scan_jars([str(tmp_path)], max_seconds=10, mounts=[])
    assert 0 < len(pkgs) <= 10 and not summary["complete"] and "budget" in summary["partial"]
    assert summary["files"] == 1  # what's inside a jar isn't a file on disk


def test_a_non_utf8_name_in_the_apk_database_doesnt_stop_the_report(tmp_path):
    db = tmp_path / "installed"
    db.write_bytes(b"P:musl\nV:1.2.5-r0\nF:usr/share\nR:caf\xe9.txt\n\n")
    pkgs, line = agent.package_db(apk_db=str(db))
    assert [(p["name"], p["version"]) for p in pkgs] == [("musl", "1.2.5-r0")] and line["state"] == "ok"


def test_an_inventory_too_big_for_the_server_drops_application_rows_and_says_so():
    """Audit: jars and apps are capped one by one, not together: a build server passed the server's 10 MB body cap
    and every report was refused. Application rows go first (Maven, then npm), and their lines turn partial."""
    def row(eco, i):
        return {"ecosystem": eco, "name": f"org.example:lib-{i}", "version": "1.0", "source": "/srv/" + "x" * 200}
    inv = {"packages": [{"ecosystem": "Debian:12", "name": "openssl", "version": "3.0"},
                        *(row("Maven", i) for i in range(2000)), *(row("npm", i) for i in range(10))],
           "collection": {"sources": {"java_archives": {"state": "ok", "count": 2000}, "npm_packages": {"state": "ok", "count": 10}}}}
    out = agent.fit_inventory(inv, limit=100_000)
    assert {p["ecosystem"] for p in out["packages"]} == {"Debian:12", "npm"}  # npm still fits once Maven is gone
    src = out["collection"]["sources"]
    assert src["java_archives"]["state"] == "partial" and "10 MB" in src["java_archives"]["error"] and src["npm_packages"]["state"] == "ok"
    assert agent.fit_inventory({"packages": [row("Maven", 1)]}, limit=100_000)["packages"]  # one that fits is untouched


def test_one_jar_full_of_packages_stops_the_scan_at_the_package_limit(tmp_path, monkeypatch):
    """Security review: the limit was checked after each whole file, so one small jar of jars could name millions."""
    monkeypatch.setattr(agent, "APP_MAX_PACKAGES", 50)
    inner = jar({f"META-INF/maven/g/a{i}/pom.properties": f"groupId=g\nartifactId=a{i}\nversion=1\n" for i in range(40)})
    (tmp_path / "app.jar").write_bytes(jar({f"lib/{i}.jar": inner for i in range(10)}))
    pkgs, summary = agent.scan_jars([str(tmp_path)], mounts=[])
    assert len(pkgs) == 51 and not summary["complete"] and "stopped at 50 jar packages" in summary["partial"]


def test_a_corrupt_or_encrypted_entry_hides_nothing_after_it(tmp_path):
    """Security review: zlib.error and RuntimeError ended the archive's reading, and the scan still said complete."""
    props = "groupId=g\nartifactId=a\nversion={}\n"
    for kind in ("corrupt", "encrypted"):
        data = bytearray(jar({POM: props.format("1") * 50, POM.replace("log4j-core", "other"): props.format("2"), "lib/b.jar": jar({POM: props.format("3")})}, zipfile.ZIP_DEFLATED))
        if kind == "corrupt":
            start = data.index(POM.encode()) + len(POM)
            data[start:start + 8] = b"\xff" * 8
        else:
            data[6] |= 1
            data[int.from_bytes(data[-6:-2], "little") + 8] |= 1  # the same flag in the central directory's first record
        (tmp_path / "app.jar").write_bytes(data)
        assert [p["version"] for p in agent.scan_jars([str(tmp_path)], mounts=[])[0]] == ["2", "3"], kind


def test_very_long_names_inside_a_jar_are_cut_not_kept_per_package(tmp_path):
    """Security review: a name of 65,000 characters shrinks to nothing in a zip, and was kept whole for every package under it."""
    long, found = "n" * 60_000 + ".jar", {}
    with zipfile.ZipFile(io.BytesIO(jar({long: jar({POM: "groupId=g\nartifactId=a\nversion=1\n"})}))) as z:
        agent._jar_tree(z, "/opt/app.jar", found, agent._Budget(60, 100))
    (name, _, where), = found
    assert name == "g:a" and where.endswith("n.jar") and len(where) <= 1000


def test_nested_archives_are_held_once(tmp_path):
    blob = bytes(range(256)) * 4096 * 20  # 20 MB
    (tmp_path / "app.jar").write_bytes(jar({"lib/a.jar": jar({"x.bin": blob}, zipfile.ZIP_STORED)}))
    tracemalloc.start()
    try:
        agent.scan_jars([str(tmp_path)], mounts=[])
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 1.5 * len(blob)
