"""The Mac agent's own Python from signed releases (tasks/todo-macos.md T3): pinned, signed under `mac_runtimes`, fetched and
served by the server, installed by the agent only after its hash and every archive member check out."""

import base64
import hashlib
import importlib.util
import io
import json
import stat
import tarfile
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from test_agent_remediate import agent

ROOT = Path(__file__).parents[2]
spec = importlib.util.spec_from_file_location("sign_release", ROOT / "scripts" / "sign_release.py")
sign_release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sign_release)
COMMIT = "a" * 40
OLD_AGENT_ARCHES = {"amd64", "arm64", "win32"}  # every agent up to 0.13.1 refuses a manifest whose runtimes name anything else


def signed(m):
    k = Ed25519PrivateKey.generate()
    return base64.b64encode(k.sign(m)).decode(), [k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()]


def manifest():
    win = sign_release.load_runtimes((ROOT / "agent" / "windows-runtime.json").read_text())
    mac = sign_release.load_mac_runtimes((ROOT / "agent" / "macos-runtime.json").read_text())
    return sign_release.release_manifest("v0.18.0", COMMIT, b'AGENT_VERSION = "0.14.0"\n', "0.18.0", "preview", win, mac), win, mac


def test_mac_runtimes_are_signed_beside_windows_not_inside_it():
    m, win, mac = manifest()
    body = json.loads(m)
    assert set(body["runtimes"]) == OLD_AGENT_ARCHES and body["runtimes"] == win  # older agents still verify this manifest
    assert set(body["mac_runtimes"]) == {"arm64", "x86_64"} and body["mac_runtimes"] == mac
    assert all(len(r["sha256"]) == 64 and r["version"] == "3.15.3" for r in mac.values())
    sig, keys = signed(m)
    assert agent.verify_release(m, sig, keys, None, [])["mac_runtimes"] == mac


@pytest.mark.parametrize("edit", [
    lambda d: d["runtimes"].pop("x86_64"),
    lambda d: d["runtimes"]["arm64"].update(url="https://example.com/cpython-3.15.3+20261211-aarch64-apple-darwin-install_only.tar.gz"),
    lambda d: d["runtimes"]["arm64"].update(url=d["runtimes"]["x86_64"]["url"]),
    lambda d: d["runtimes"]["x86_64"].update(sha256="nope"),
    lambda d: d.update(version="3.15"),
])
def test_signing_refuses_a_malformed_mac_runtime_pin(edit):
    d = json.loads((ROOT / "agent" / "macos-runtime.json").read_text())
    edit(d)
    with pytest.raises(SystemExit):
        sign_release.load_mac_runtimes(json.dumps(d))


@pytest.mark.parametrize("bad", [{"arm64": {"version": "3.15.3", "sha256": "x" * 64}}, {"amd64": {"version": "3.15.3", "sha256": "a" * 64}},
                                 {}, ["arm64"]])
def test_agent_refuses_a_malformed_mac_runtimes_entry(bad):
    body = json.loads(sign_release.release_manifest("v0.18.0", COMMIT, b'AGENT_VERSION = "0.14.0"\n', "0.18.0"))
    m = json.dumps({**body, "mac_runtimes": bad}).encode()
    sig, keys = signed(m)
    with pytest.raises(agent.AgentError, match="mac_runtimes"):
        agent.verify_release(m, sig, keys, None, [])


def tarball(members):
    """A gzipped tar of (name, kind, data-or-link-target) members, as python-build-standalone's install_only builds are."""
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w:gz") as t:
        for name, kind, data in members:
            info = tarfile.TarInfo(name)
            if kind == "file":
                info.size, info.mode = len(data), 0o755
                t.addfile(info, io.BytesIO(data))
            elif kind == "dir":
                info.type, info.mode = tarfile.DIRTYPE, 0o755
                t.addfile(info)
            elif kind == "symlink":
                info.type, info.linkname = tarfile.SYMTYPE, data
                t.addfile(info)
            elif kind == "hardlink":
                info.type, info.linkname = tarfile.LNKTYPE, data
                t.addfile(info)
            elif kind == "fifo":
                info.type = tarfile.FIFOTYPE
                t.addfile(info)
    return b.getvalue()


GOOD = [("python", "dir", None), ("python/bin", "dir", None), ("python/bin/python3.15", "file", b"#!python"),
        ("python/bin/python3", "symlink", "python3.15"), ("python/lib", "dir", None), ("python/lib/libpython3.15.dylib", "file", b"\xcf\xfa")]


@pytest.fixture
def mac(tmp_path, monkeypatch):
    body = tarball(GOOD)
    state = {"body": body, "smoke": None, "scheduled": [], "fetched": []}
    root = tmp_path / "runtime"
    old = root / "aaaaaaaaaaaa"
    (old / "python" / "bin").mkdir(parents=True)

    def post(server, path, body_, insecure, key=None, raw=False, limit=None):
        assert raw and limit == agent.MAX_RUNTIME_BYTES
        state["fetched"].append(path)
        return state["body"]
    monkeypatch.setattr(agent, "post", post)
    monkeypatch.setattr(agent, "schedule", lambda cfg, run=None: state["scheduled"].append(cfg["python"]))
    monkeypatch.setattr(agent.platform, "python_version", lambda: "3.15.2")
    rel = {"mac_runtimes": {"arm64": {"version": "3.15.3", "sha256": hashlib.sha256(body).hexdigest()}}}

    def go(exe=None, rel_=None, machine="arm64"):
        return agent.runtime_update_mac({"server": "https://s"}, rel_ or rel, False, str(tmp_path / "failed-updates.json"), root=str(root),
                                        executable=exe or str(old / "python" / "bin" / "python3"),
                                        smoke=lambda path, py: state["smoke"], machine=machine)
    return go, state, root, old, rel


def test_mac_switches_to_the_signed_runtime_and_reschedules(mac):
    go, state, root, old, rel = mac
    assert go() is None
    new = root / rel["mac_runtimes"]["arm64"]["sha256"][:12]
    assert (new / "python" / "bin" / "python3.15").read_bytes() == b"#!python"
    assert state["scheduled"] == [str(new / "python" / "bin" / "python3")] and state["fetched"] == ["/agent/runtime/darwin-arm64.tar.gz"]
    assert old.exists()  # never the one running
    assert go(exe=str(new / "python" / "bin" / "python3")) is None and not old.exists()  # next run: the old one goes
    assert len(state["fetched"]) == 1


def test_mac_without_a_signed_runtime_for_its_architecture_does_nothing(mac):
    go, state, root, old, rel = mac
    assert go(machine="x86_64") is None and go(rel_={"runtimes": {}}) is None
    assert not state["fetched"] and not state["scheduled"]


@pytest.mark.parametrize("members, why", [
    ([*GOOD, ("../evil", "file", b"x")], "unsafe"),
    ([*GOOD, ("/etc/evil", "file", b"x")], "unsafe"),
    ([*GOOD, ("python/bin/escape", "symlink", "../../../../etc/sudoers")], "unsafe"),
    ([*GOOD, ("python/bin/abs", "symlink", "/etc/sudoers")], "unsafe"),
    ([*GOOD, ("python/bin/hard", "hardlink", "/etc/sudoers")], "unsafe"),
    ([*GOOD, ("python/bin/pipe", "fifo", None)], "unsafe"),
    # audit: links that each stay inside, chained: a -> ., a/b -> .., then a/b/x lands above the folder (without the data filter)
    ([*GOOD, ("a", "symlink", "."), ("a/b", "symlink", ".."), ("a/b/x", "file", b"x")], "through a link"),
    # second review: a link whose target passes through a link (d/L -> ., then ../.. from there is above the folder), and a
    # file with a link's name, which tarfile writes through the link
    ([*GOOD, ("d", "dir", None), ("d/L", "symlink", "."), ("z", "symlink", "d/L/../../etc")], "links through a link"),
    ([*GOOD, ("z", "symlink", "d/L/../../etc"), ("d", "dir", None), ("d/L", "symlink", ".")], "links through a link"),
    ([*GOOD, ("z", "symlink", "python"), ("z", "file", b"x")], "named twice"),
    # ship check: a Mac's disk ignores case (and Unicode normalisation), so A is a and Z is z there
    ([*GOOD, ("a", "symlink", "."), ("A/b", "symlink", ".."), ("B/x", "file", b"x")], "through a link"),
    ([*GOOD, ("z", "symlink", "python"), ("Z", "file", b"x")], "named twice"),
    (GOOD[:3], "no python/bin/python3"),
])
def test_mac_refuses_an_unsafe_archive_with_nothing_changed(mac, members, why):
    go, state, root, old, rel = mac
    state["body"] = body = tarball(members)
    rel["mac_runtimes"]["arm64"]["sha256"] = hashlib.sha256(body).hexdigest()  # signed, and still refused
    problem = go()
    assert problem and why in problem
    assert not state["scheduled"] and [p.name for p in root.iterdir()] == [old.name]


@pytest.mark.parametrize("breakage, why", [
    (lambda s: s.update(body=b"tampered"), "doesn't match the signed release"),
    (lambda s: s.update(smoke="collect returned no packages"), "agent failed on runtime 3.15.3"),
])
def test_mac_any_failure_keeps_the_runtime_and_daemon_as_they_were(mac, breakage, why):
    go, state, root, old, rel = mac
    breakage(state)
    problem = go()
    assert problem and why in problem
    assert not state["scheduled"] and [p.name for p in root.iterdir()] == [old.name]


def test_mac_runtime_that_fails_its_self_test_waits_a_day(mac, monkeypatch):
    go, state, root, old, rel = mac
    state["smoke"] = "collect returned no packages"
    assert "agent failed on runtime 3.15.3" in go()
    assert "failed its self-test" in go() and len(state["fetched"]) == 1
    other = tarball([*GOOD, ("python/new", "file", b"x")])
    state.update(body=other, smoke=None)
    assert go(rel_={"mac_runtimes": {"arm64": {"version": "3.15.3", "sha256": hashlib.sha256(other).hexdigest()}}}) is None  # at once


def test_mac_runtime_files_lose_setuid_and_group_write(mac, monkeypatch):
    # audit: extracted without the data filter (the Command Line Tools' 3.9), setuid bits survived
    go, state, root, old, rel = mac
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w:gz") as tf:
        for name, kind, data in GOOD:
            info = tarfile.TarInfo(name)
            if kind == "dir":
                info.type, info.mode = tarfile.DIRTYPE, 0o755
                tf.addfile(info)
            elif kind == "symlink":
                info.type, info.linkname = tarfile.SYMTYPE, data
                tf.addfile(info)
            else:
                info.size, info.mode = len(data), 0o6775 if name.endswith("python3.15") else 0o644
                tf.addfile(info, io.BytesIO(data))
    state["body"] = body = b.getvalue()
    rel["mac_runtimes"]["arm64"]["sha256"] = hashlib.sha256(body).hexdigest()
    real = tarfile.TarFile.extractall
    monkeypatch.setattr(tarfile.TarFile, "extractall", lambda self, path, **kw: real(self, path))  # no data filter
    calls = []
    real_chmod = agent.os.chmod
    monkeypatch.setattr(agent.os, "chmod", lambda p, mode, **kw: calls.append((str(p), mode)) or real_chmod(p, mode, **kw))
    assert go() is None
    mode = [m for p, m in calls if p.endswith("python3.15")][-1]  # tarfile's own chmod first, then the agent's
    assert not mode & (stat.S_ISUID | stat.S_ISGID | 0o022)


def test_mac_never_moves_to_an_older_python_than_it_runs(mac, monkeypatch):
    go, state, root, old, rel = mac
    monkeypatch.setattr(agent.platform, "python_version", lambda: "3.16.0")
    assert "older than" in go()
    assert not state["fetched"]
