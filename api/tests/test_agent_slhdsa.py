"""Composite release signatures in the agent (DECISIONS 174): Ed25519 and, once an SLH-DSA key is pinned, SLH-DSA too."""

import base64
import json
import re
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_agent_remediate import agent
from test_agent_update import CFG, COMMIT, pub, sign_release

from nimstead import slhdsa

ROOT = Path(__file__).parents[2]
B64 = lambda b: base64.b64encode(b).decode()  # noqa: E731


@pytest.fixture(scope="module")
def rel():
    """A manifest for a newer agent, its Ed25519 signature, and SLH-DSA signatures by two keys (signing takes seconds)."""
    ed = Ed25519PrivateKey.generate()
    body = (ROOT / "agent" / "nimstead_agent.py").read_bytes().replace(
        f'AGENT_VERSION = "{agent.AGENT_VERSION}"'.encode(), b'AGENT_VERSION = "99.0.0"')
    manifest = sign_release.release_manifest("v99.0.0", COMMIT, body, "99.0.0")
    (sk1, pk1), (sk2, pk2) = slhdsa.slh_keygen(bytes(72)), slhdsa.slh_keygen(bytes([1]) * 72)
    return {"ed": ed, "body": body, "manifest": manifest, "sig": B64(ed.sign(manifest)),
            "pk1": pk1.hex(), "pk2": pk2.hex(), "s1": B64(slhdsa.slh_sign(sk1, manifest)), "s2": B64(slhdsa.slh_sign(sk2, manifest))}


def check(r, slh_sig, slh_keys, sig=None):
    return agent.verify_release(r["manifest"], sig or r["sig"], [pub(r["ed"])], slh_sig, slh_keys)


def test_both_signatures_good_is_accepted(rel):
    assert check(rel, rel["s1"], [rel["pk1"]])["agent_version"] == "99.0.0"
    assert check(rel, rel["s1"], [rel["pk2"], rel["pk1"]])["agent_version"] == "99.0.0"  # the backup key, either order
    assert check(rel, rel["s2"], [rel["pk2"], rel["pk1"]])["agent_version"] == "99.0.0"


@pytest.mark.parametrize("slh_sig, words", [
    (None, "isn't signed with the pinned quantum-safe"),
    ("", "isn't signed with the pinned quantum-safe"),
    ("not base64!", "quantum-safe signature is not base64"),
    (B64(b"\x00" * slhdsa.SLH_SIG_BYTES), "doesn't match any pinned quantum-safe"),
])
def test_missing_or_malformed_slh_signature_is_refused(rel, slh_sig, words):
    with pytest.raises(agent.AgentError, match=words):
        check(rel, slh_sig, [rel["pk1"]])


def test_slh_signature_by_an_unpinned_key_or_altered_is_refused(rel):
    with pytest.raises(agent.AgentError, match="doesn't match any pinned quantum-safe"):
        check(rel, rel["s2"], [rel["pk1"]])
    bad = bytearray(base64.b64decode(rel["s1"]))
    bad[len(bad) // 2] ^= 1
    with pytest.raises(agent.AgentError, match="doesn't match any pinned quantum-safe"):
        check(rel, B64(bytes(bad)), [rel["pk1"]])
    with pytest.raises(agent.AgentError, match="doesn't match any pinned"):  # an altered manifest fails both checks
        agent.verify_release(rel["manifest"] + b" ", rel["sig"], [pub(rel["ed"])], rel["s1"], [rel["pk1"]])
    assert not agent.slh_verify(bytes.fromhex(rel["pk1"]), rel["manifest"] + b" ", base64.b64decode(rel["s1"]))


def test_a_good_slh_signature_never_stands_in_for_ed25519(rel):
    other = Ed25519PrivateKey.generate()
    with pytest.raises(agent.AgentError, match="doesn't match any pinned release key"):
        check(rel, rel["s1"], [rel["pk1"]], sig=B64(other.sign(rel["manifest"])))


def test_no_slh_key_pinned_behaves_as_before(rel):
    assert check(rel, None, [])["agent_version"] == "99.0.0"


def test_pinned_keys_default_to_the_shipped_lists(rel, monkeypatch):
    monkeypatch.setattr(agent, "RELEASE_KEYS", [pub(rel["ed"])])
    monkeypatch.setattr(agent, "RELEASE_KEYS_SLH", [rel["pk1"]])
    assert agent.verify_release(rel["manifest"], rel["sig"], slh_sig_b64=rel["s1"])["agent_version"] == "99.0.0"
    with pytest.raises(agent.AgentError, match="quantum-safe"):
        agent.verify_release(rel["manifest"], rel["sig"])  # an Ed25519-only release once an SLH key is pinned: no downgrade


def test_self_update_needs_the_relayed_slh_signature(rel, tmp_path, monkeypatch):
    path = tmp_path / "nimstead_agent.py"
    path.write_bytes((ROOT / "agent" / "nimstead_agent.py").read_bytes())

    def server(slh):
        def post(server, p, body, insecure, key=None, raw=False, limit=None):
            if p == "/api/agent/manifest":
                return {"release": rel["manifest"].decode(), "sig": rel["sig"], **({"slh_sig": slh} if slh else {})}
            return rel["body"]
        return post

    def update(slh):
        monkeypatch.setattr(agent, "post", server(slh))
        return agent.self_update(CFG, False, path=str(path), keys=[pub(rel["ed"])], slh_keys=[rel["pk1"]],
                                 smoke=lambda p: None, memo=str(tmp_path / "failed.json"))

    version, error = update(None)
    assert version is None and "isn't signed with the pinned quantum-safe" in error
    assert path.read_bytes() == (ROOT / "agent" / "nimstead_agent.py").read_bytes()
    assert update(rel["s1"]) == ("99.0.0", None)


def test_verify_release_command_takes_the_slh_signature(rel, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(agent, "RELEASE_KEYS", [pub(rel["ed"])])
    monkeypatch.setattr(agent, "RELEASE_KEYS_SLH", [rel["pk1"]])
    (tmp_path / "r.json").write_bytes(rel["manifest"])
    (tmp_path / "r.sig").write_text(rel["sig"] + "\n")
    (tmp_path / "r.slh").write_text(rel["s1"] + "\n")
    assert agent.main(["verify-release", str(tmp_path / "r.json"), str(tmp_path / "r.sig"), "--slh-sig", str(tmp_path / "r.slh")]) in (0, None)
    assert json.loads(capsys.readouterr().out)["agent_version"] == "99.0.0"
    assert agent.main(["verify-release", str(tmp_path / "r.json"), str(tmp_path / "r.sig")]) not in (0, None)
    assert "quantum-safe" in capsys.readouterr().err


def test_pinned_keys_are_the_documented_release_keys():
    """Test keys never ship: the agent pins exactly the keys docs/release-keys.md lists, Ed25519 and SLH-DSA."""
    doc = (ROOT / "docs" / "release-keys.md").read_text(encoding="utf-8")
    assert sorted(agent.RELEASE_KEYS) == sorted(re.findall(r"`([0-9a-f]{64})`", doc))
    assert sorted(agent.RELEASE_KEYS_SLH) == sorted(re.findall(r"`([0-9a-f]{96})`", doc))
    assert all(len(bytes.fromhex(k)) == slhdsa.SLH_PK_BYTES for k in agent.RELEASE_KEYS_SLH)
    import nimstead.app as appmod  # the server and the signer read the shipped lists as the agent does
    assert appmod.release_keys() == agent.RELEASE_KEYS and appmod.release_keys_slh() == agent.RELEASE_KEYS_SLH
    assert sign_release.pinned("RELEASE_KEYS") == agent.RELEASE_KEYS
    assert sign_release.pinned("RELEASE_KEYS_SLH") == agent.RELEASE_KEYS_SLH


# --- the release signer (scripts/sign_release.py) ------------------------------------------------------------------

def test_keygen_writes_a_usable_slh_key_outside_the_repository(tmp_path, capsys):
    with pytest.raises(SystemExit):
        sign_release.main(["keygen", "--alg", "slh-dsa", str(ROOT / "keys")])
    sign_release.main(["keygen", "--alg", "slh-dsa", str(tmp_path)])
    public = capsys.readouterr().out.rsplit(": ", 1)[1].strip()
    sk = base64.b64decode(next(tmp_path.glob("slh-release-*.key")).read_text())
    assert len(sk) == slhdsa.SLH_SK_BYTES and sk[2 * slhdsa.SLH_N:].hex() == public


@pytest.fixture
def signer(tmp_path, monkeypatch):
    """A copy of the agent pinning one Ed25519 and one SLH-DSA test key, and both private keys in the environment."""
    ed = Ed25519PrivateKey.generate()
    sk, pk = slhdsa.slh_keygen(bytes([7]) * 72)
    src = (ROOT / "agent" / "nimstead_agent.py").read_text(encoding="utf-8")
    src = re.sub(r"^RELEASE_KEYS = .*$", f'RELEASE_KEYS = ["{pub(ed)}"]', src, count=1, flags=re.M)
    src = re.sub(r"^RELEASE_KEYS_SLH = .*$", f'RELEASE_KEYS_SLH = ["{pk.hex()}"]', src, count=1, flags=re.M)
    (tmp_path / "agent.py").write_text(src, encoding="utf-8")
    monkeypatch.setattr(sign_release, "AGENT", tmp_path / "agent.py")
    monkeypatch.setenv("NIMSTEAD_RELEASE_KEY", base64.b64encode(ed.private_bytes_raw()).decode())
    monkeypatch.setenv("NIMSTEAD_RELEASE_SLH_KEY", base64.b64encode(sk).decode())
    version = sign_release.tomllib.loads((ROOT / "api" / "pyproject.toml").read_text())["project"]["version"]
    return {"ed": ed, "pk": pk.hex(), "args": ["sign", "--tag", f"v{version}", "--commit", COMMIT, "--out", str(tmp_path / "out")],
            "out": tmp_path / "out"}


def test_sign_writes_both_signatures_and_the_agent_accepts_them(signer):
    sign_release.main(signer["args"])
    out = signer["out"]
    rel = agent.verify_release((out / "release.json").read_bytes(), (out / "release.json.sig").read_text().strip(),
                               [pub(signer["ed"])], (out / "release.json.slh-dsa.sig").read_text().strip(), [signer["pk"]])
    assert rel["commit"] == COMMIT


def test_sign_refuses_a_missing_or_unpinned_slh_key(signer, monkeypatch):
    monkeypatch.delenv("NIMSTEAD_RELEASE_SLH_KEY")
    with pytest.raises(SystemExit, match="NIMSTEAD_RELEASE_SLH_KEY"):
        sign_release.main(signer["args"])
    monkeypatch.setenv("NIMSTEAD_RELEASE_SLH_KEY", base64.b64encode(slhdsa.slh_keygen(bytes(72))[0]).decode())
    with pytest.raises(SystemExit, match="RELEASE_KEYS_SLH"):
        sign_release.main(signer["args"])
    assert not (signer["out"] / "release.json.sig").exists()


def test_the_slh_secret_set_before_any_key_is_pinned_doesnt_block_releases(signer):
    """The owner may add NIMSTEAD_RELEASE_SLH_KEY before the release that pins its key: sign, as nothing checks it yet."""
    src = sign_release.AGENT.read_text(encoding="utf-8")
    sign_release.AGENT.write_text(src.replace(f'RELEASE_KEYS_SLH = ["{signer["pk"]}"]', "RELEASE_KEYS_SLH = []"), encoding="utf-8")
    sign_release.main(signer["args"])
    assert (signer["out"] / "release.json.sig").exists() and (signer["out"] / "release.json.slh-dsa.sig").exists()


def test_sign_parses_the_pinned_list_not_any_mention(signer, monkeypatch):
    """An Ed25519 key that only appears in a comment is not pinned (the old check was a substring test)."""
    src = sign_release.AGENT.read_text(encoding="utf-8")
    k = pub(signer["ed"])
    sign_release.AGENT.write_text(src.replace(f'RELEASE_KEYS = ["{k}"]', f'RELEASE_KEYS = []  # was {k}'), encoding="utf-8")
    with pytest.raises(SystemExit, match="RELEASE_KEYS"):
        sign_release.main(signer["args"])


# --- what the server relays (app.signed_release, updates) and deploy/update.sh -------------------------------------

@pytest.fixture
def served(rel, tmp_path, monkeypatch):
    """A server shipping an agent that pins rel's Ed25519 key and SLH-DSA key 1, with the composite release in RELEASE_DIR."""
    import nimstead.app as appmod
    src = rel["body"].decode()
    src = re.sub(r"^RELEASE_KEYS = .*$", f'RELEASE_KEYS = ["{pub(rel["ed"])}"]', src, count=1, flags=re.M)
    src = re.sub(r"^RELEASE_KEYS_SLH = .*$", f'RELEASE_KEYS_SLH = ["{rel["pk1"]}"]', src, count=1, flags=re.M)
    body = src.encode()
    manifest = sign_release.release_manifest("v99.0.0", COMMIT, body, "99.0.0")
    sk1 = slhdsa.slh_keygen(bytes(72))[0]
    (tmp_path / "agent.py").write_bytes(body)
    d = tmp_path / "release"
    d.mkdir()
    (d / "release.json").write_bytes(manifest)
    (d / "release.json.sig").write_text(B64(rel["ed"].sign(manifest)) + "\n")
    (d / "release.json.slh-dsa.sig").write_text(B64(slhdsa.slh_sign(sk1, manifest)) + "\n")
    monkeypatch.setattr(appmod, "AGENT_FILE", tmp_path / "agent.py")
    monkeypatch.setattr(appmod, "RELEASE_DIR", d)
    return appmod, d


def test_the_server_reads_both_pinned_key_lists(served, rel):
    appmod, _ = served
    assert appmod.release_keys() == [pub(rel["ed"])] and appmod.release_keys_slh() == [rel["pk1"]]


def test_a_pinned_list_wrapped_over_lines_is_read_whole(served, rel, monkeypatch):
    """A formatter may wrap two 96-digit keys: the server and the signer must not read that as "none pinned"."""
    appmod, _ = served
    ed, other_ed, other_slh = pub(rel["ed"]), "cd" * 32, "ab" * 48
    src = appmod.AGENT_FILE.read_text(encoding="utf-8")
    src = src.replace(f'RELEASE_KEYS = ["{ed}"]', f'RELEASE_KEYS = [\n    "{ed}",\n    "{other_ed}",\n]')
    src = src.replace(f'RELEASE_KEYS_SLH = ["{rel["pk1"]}"]', f'RELEASE_KEYS_SLH = [\n    "{rel["pk1"]}",\n    "{other_slh}",\n]')
    appmod.AGENT_FILE.write_text(src, encoding="utf-8")
    assert appmod.release_keys() == [ed, other_ed] and appmod.release_keys_slh() == [rel["pk1"], other_slh]
    monkeypatch.setattr(sign_release, "AGENT", appmod.AGENT_FILE)
    assert sign_release.pinned("RELEASE_KEYS") == [ed, other_ed]
    assert sign_release.pinned("RELEASE_KEYS_SLH") == [rel["pk1"], other_slh]


def test_the_server_relays_the_slh_signature_and_withholds_a_release_without_a_good_one(served):
    appmod, d = served
    out = appmod.signed_release()
    assert out and out["slh_sig"] == (d / "release.json.slh-dsa.sig").read_text().strip()
    good = (d / "release.json.slh-dsa.sig").read_text()
    (d / "release.json.slh-dsa.sig").write_text(B64(b"\x00" * slhdsa.SLH_SIG_BYTES))
    assert appmod.signed_release() is None
    (d / "release.json.slh-dsa.sig").unlink()
    assert appmod.signed_release() is None  # a cached Ed25519-only manifest is not relayed once the agent pins SLH-DSA
    (d / "release.json.slh-dsa.sig").write_text(good)
    assert appmod.signed_release()


def test_the_daily_fetch_stores_the_slh_signature_and_drops_a_stale_one(served, monkeypatch):
    import httpx

    from nimstead import updates
    appmod, d = served
    files = {n: (d / n).read_bytes() for n in ("release.json", "release.json.sig", "release.json.slh-dsa.sig")}
    store = d.parent / "store"
    monkeypatch.setattr(updates, "release_dir", lambda: store)
    monkeypatch.setattr(updates, "current_version", lambda: "99.0.0")
    client = httpx.Client(transport=httpx.MockTransport(
        lambda r: httpx.Response(200, content=files[r.url.path.rsplit("/", 1)[1]]) if r.url.path.rsplit("/", 1)[1] in files
        else httpx.Response(404)))
    assert updates.fetch_release_files(client) and (store / "release.json.slh-dsa.sig").read_bytes() == files["release.json.slh-dsa.sig"]
    assert updates._verified_cache()["version"] == "99.0.0"
    del files["release.json.slh-dsa.sig"]
    (store / "release.json").unlink()
    assert not updates.fetch_release_files(client)  # an Ed25519-only release no longer verifies: nothing is stored
    assert not (store / "release.json").exists()


def test_the_update_check_finds_a_composite_release_with_real_verification(served):
    """newest_for_channel through the real verify_manifest: a release signed with both keys is found; without its SLH-DSA
    signature it isn't (so dropping that argument would make the server think itself up to date for good)."""
    import httpx

    from nimstead import updates
    _, d = served
    files = {n: (d / n).read_bytes() for n in ("release.json", "release.json.sig", "release.json.slh-dsa.sig")}

    def handler(r):
        if r.url.path.endswith("/releases"):
            return httpx.Response(200, json=[{"tag_name": "v99.0.0", "draft": False}])
        name = r.url.path.rsplit("/", 1)[1]
        return httpx.Response(200, content=files[name]) if name in files else httpx.Response(404)
    client = httpx.Client(transport=httpx.MockTransport(handler))
    assert updates.newest_for_channel(client, "0.1.0", "preview")["version"] == "99.0.0"
    del files["release.json.slh-dsa.sig"]
    assert updates.newest_for_channel(client, "0.1.0", "preview") == {}


def update_sh_checkout(served, rel, tmp_path, slh_file):
    """A release checkout at 0.9.1 whose running agent is the served one (it pins an SLH-DSA key), tag v0.9.2 signed for
    it, and a fake curl serving the release files (the SLH-DSA signature only with slh_file). Returns (repo, env, serve)."""
    import hashlib
    import os
    import shutil
    import subprocess
    appmod, _ = served
    repo, fake, serve = tmp_path / "repo", tmp_path / "bin", tmp_path / "serve"
    for d in (repo / "deploy", repo / "api", repo / "agent", fake, serve):
        d.mkdir(parents=True)
    shutil.copy(ROOT / "deploy" / "update.sh", repo / "deploy" / "update.sh")
    shutil.copy(ROOT / ".gitignore", repo / ".gitignore")
    (repo / "api" / "pyproject.toml").write_text('[project]\nversion = "0.9.1"\n', newline="\n")
    (repo / "agent" / "nimstead_agent.py").write_bytes(appmod.AGENT_FILE.read_bytes())
    git = lambda *a: subprocess.run(["git", "-c", "user.email=t@example.com", "-c", "user.name=t", *a], cwd=repo, check=True,  # noqa: E731
                                    capture_output=True, text=True).stdout.strip()
    git("init", "-q")
    git("add", ".")
    git("commit", "-qm", "release")
    git("tag", "v0.9.2")
    git("remote", "add", "origin", str(repo))
    body = (repo / "agent" / "nimstead_agent.py").read_bytes()
    manifest = json.dumps({"version": "0.9.2", "agent_version": "99.0.0", "agent_sha256": hashlib.sha256(body).hexdigest(),
                           "commit": git("rev-parse", "HEAD"), "channel": "stable"}, sort_keys=True, separators=(",", ":")).encode()
    (serve / "release.json").write_bytes(manifest)
    (serve / "release.json.sig").write_text(B64(rel["ed"].sign(manifest)))
    if slh_file:
        (serve / "release.json.slh-dsa.sig").write_text(B64(slhdsa.slh_sign(slhdsa.slh_keygen(bytes(72))[0], manifest)))
    (fake / "curl").write_text('#!/bin/sh\nurl=""; out=""\nwhile [ $# -gt 0 ]; do case "$1" in -o) out="$2"; shift 2 ;; -*) shift ;; '
                               '*) url="$1"; shift ;; esac; done\nf="$SERVE/${url##*/}"\n[ -f "$f" ] || exit 22\ncp "$f" "$out"\n', newline="\n")
    (fake / "flock").write_text("#!/bin/sh\nexit 0\n", newline="\n")
    for tool in ("curl", "flock"):
        (fake / tool).chmod(0o755)
    env = {**os.environ, "PATH": f"{fake}{os.pathsep}{os.environ['PATH']}", "SERVE": str(serve), "NIMSTEAD_UPDATE_CHANNEL": "stable"}
    return repo, env, serve


needs_sh = pytest.mark.skipif(not __import__("shutil").which("sh"), reason="needs a POSIX shell")


@needs_sh
@pytest.mark.parametrize("slh_file, ok", [(True, True), (False, False)])
def test_update_sh_passes_the_slh_signature_to_an_agent_that_checks_it(served, rel, tmp_path, slh_file, ok):
    """update.sh --dry-run --to v0.9.2 in a checkout whose running agent pins an SLH-DSA key: the release's SLH-DSA
    signature is downloaded and checked; without it the update is refused."""
    import subprocess
    repo, env, _ = update_sh_checkout(served, rel, tmp_path, slh_file)
    r = subprocess.run(["sh", "deploy/update.sh", "--dry-run", "--to", "v0.9.2"], cwd=repo, env=env, capture_output=True, text=True, timeout=180)
    if ok:
        assert r.returncode == 0 and "signature, commit" in r.stdout and "Dry run" in r.stdout, r.stdout + r.stderr
    else:
        assert r.returncode == 1 and "quantum-safe" in r.stderr, r.stdout + r.stderr


@needs_sh
def test_update_sh_hands_the_server_the_slh_signature_with_the_release(served, rel, tmp_path, monkeypatch):
    """A whole update (Docker faked, /data in tmp_path): the server gets the release's SLH-DSA signature beside its
    manifest, replacing a stale one, so it relays the release to agents now rather than at the next feed run."""
    import subprocess
    appmod, _ = served
    repo, env, serve = update_sh_checkout(served, rel, tmp_path, True)
    data = tmp_path / "data"
    (data / "release").mkdir(parents=True)
    (data / "release" / "release.json.slh-dsa.sig").write_text("stale\n")  # an older release's
    docker = tmp_path / "bin" / "docker"  # docker compose -f compose.yaml exec -T SERVICE CMD...: only pg_dump and sh -c do anything
    docker.write_text('#!/bin/sh\n[ "$1" = compose ] && shift\n[ "$1" = version ] && exit 0\n[ "$1" = -f ] && shift 2\n'
                      '[ "$1" = exec ] || exit 0\nshift; [ "$1" = -T ] && shift; shift\n'
                      'case "$1" in pg_dump) echo dump ;; sh) sh -c "$(printf %s "$3" | sed "s#/data#$DATA#g")" ;; esac\n', newline="\n")
    docker.chmod(0o755)
    env = {**env, "DATA": data.as_posix(), "NIMSTEAD_HEALTH_TRIES": "1"}  # as_posix: sed would eat Windows backslashes
    r = subprocess.run(["sh", "deploy/update.sh", "--to", "v0.9.2"], cwd=repo, env=env, capture_output=True, text=True, timeout=180)
    assert r.returncode == 0 and "updated to 0.9.2" in r.stdout, r.stdout + r.stderr
    monkeypatch.setattr(appmod, "RELEASE_DIR", data / "release")
    got = appmod.signed_release()
    assert got and got["slh_sig"] == (serve / "release.json.slh-dsa.sig").read_text().strip()
