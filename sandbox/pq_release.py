"""Composite release signatures on a real update path (spec-post-quantum success criterion 2, T4).

A real server (uvicorn, its own SQLite and temp folders) relays releases signed with test keys; the agent's real
self_update fetches them over HTTP, checks them, self-tests the new file (a real `collect`) and swaps it in. Only temp
files change: the agent file it replaces lives in a temp folder and its config is in memory, so nothing on this
machine's own install (ProgramData, Program Files, scheduled tasks) is touched.

1. The 0.12.0 agent from origin/main (Ed25519 only) updates to 0.13.0, which pins an SLH-DSA key, checking Ed25519
   alone (the release carries both signatures, as the signer requires once the agent pins an SLH-DSA key).
2. That 0.13.0 agent refuses a 0.13.1 relayed without an SLH-DSA signature, with a wrong one, and with one from an
   unpinned key (a server whose own agent pins no SLH-DSA key relays these, as a compromised server would), and
   the refusal reaches the machine's page. `verify-release` agrees on every case.
3. It accepts a composite 0.13.1 signed by the primary pair, then a 0.13.2 signed by the backup pair alone.

Run from api/:  uv run python ../sandbox/pq_release.py     Writes sandbox/last_run_pq_release.json.
"""

import base64
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

sys.path.insert(0, str(Path(__file__).parent))
from signin import signup  # noqa: E402

from nimstead import slhdsa  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
TMP = Path(tempfile.mkdtemp(prefix="nimstead-pq-release-"))
PORT = 8771
OUT = Path(__file__).with_name("last_run_pq_release.json")
sign_spec = importlib.util.spec_from_file_location("sign_release", ROOT / "scripts" / "sign_release.py")
sign_release = importlib.util.module_from_spec(sign_spec)
sign_spec.loader.exec_module(sign_release)
log: list[dict] = []


def note(step, **kw):
    log.append({"step": step, **kw})
    print(f"[{time.strftime('%H:%M:%S')}] {step}", json.dumps(kw, default=str)[:300] if kw else "", flush=True)


def pub(k):
    return k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


def b64(b):
    return base64.b64encode(b).decode()


def agent_source(src: str, version: str, ed: list, slh: list) -> bytes:
    src = re.sub(r'^AGENT_VERSION = "[^"]*"', f'AGENT_VERSION = "{version}"', src, count=1, flags=re.M)
    src = re.sub(r"^RELEASE_KEYS = .*$", "RELEASE_KEYS = " + json.dumps([pub(k) for k in ed]), src, count=1, flags=re.M)
    if slh:
        src = re.sub(r"^RELEASE_KEYS_SLH = .*$", "RELEASE_KEYS_SLH = " + json.dumps([pk.hex() for _, pk in slh]), src, count=1, flags=re.M)
    return src.encode()


def load(path: Path):
    spec = importlib.util.spec_from_file_location(f"agent_{time.time_ns()}", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main() -> int:
    ed_primary, ed_backup = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    slh_primary, slh_backup, slh_stranger = (slhdsa.slh_keygen() for _ in range(3))
    old_src = subprocess.run(["git", "show", "origin/main:agent/nimstead_agent.py"], cwd=ROOT, capture_output=True, text=True,
                             encoding="utf-8", check=True).stdout
    new_src = (ROOT / "agent" / "nimstead_agent.py").read_text(encoding="utf-8")
    old_version = re.search(r'^AGENT_VERSION = "([^"]*)"', old_src, re.M).group(1)
    assert "RELEASE_KEYS_SLH" not in old_src and old_version == "0.12.0", old_version
    served, rel_dir, installed = TMP / "served_agent.py", TMP / "release", TMP / "installed" / "nimstead_agent.py"
    rel_dir.mkdir()
    installed.parent.mkdir()
    installed.write_bytes(agent_source(old_src, old_version, [ed_primary, ed_backup], []))

    def publish(body: bytes, version: str, ed_key, slh_sig: bytes | None = None, slh_sk: bytes | None = None):
        served.write_bytes(body)
        manifest = sign_release.release_manifest(f"v{version}", "f" * 40, body, version)
        if slh_sk:
            slh_sig = slhdsa.slh_sign(slh_sk, manifest)
        (rel_dir / "release.json").write_bytes(manifest)
        (rel_dir / "release.json.sig").write_text(b64(ed_key.sign(manifest)))
        slh_file = rel_dir / "release.json.slh-dsa.sig"
        slh_file.unlink(missing_ok=True)
        if slh_sig is not None:
            slh_file.write_text(b64(slh_sig))
        return manifest

    env = {**os.environ, "NIMSTEAD_DB": f"sqlite:///{(TMP / 'n.db').as_posix()}", "NIMSTEAD_SECURE_COOKIES": "0",
           "NIMSTEAD_SIGNING_KEY_FILE": str(TMP / "sign.pem"), "NIMSTEAD_CHECKPOINT_DIR": str(TMP / "cp"),
           "NIMSTEAD_SECRET_KEY_FILE": str(TMP / "secret.key"), "NIMSTEAD_OPEN_SIGNUP": "1",
           "NIMSTEAD_AGENT_FILE": str(served), "NIMSTEAD_RELEASE_DIR": str(rel_dir), "NIMSTEAD_UPDATE_CHECK": "0"}
    publish(agent_source(new_src, "0.13.0", [ed_primary, ed_backup], [slh_primary, slh_backup]), "0.13.0", ed_primary,
            slh_sk=slh_primary[0])  # signed as the real workflow signs it; 0.12.0 ignores the SLH-DSA half
    server = subprocess.Popen([sys.executable, "-m", "uvicorn", "--factory", "nimstead.app:create_app", "--host", "127.0.0.1",
                               "--port", str(PORT)], env=env, cwd=ROOT / "api", stdout=open(TMP / "api.log", "wb"), stderr=subprocess.STDOUT)
    url = f"http://127.0.0.1:{PORT}"
    api = httpx.Client(base_url=url, timeout=60)
    result = {"ok": False}
    try:
        for _ in range(60):
            try:
                if api.get("/api/health").status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(1)
        signup(api, {"email": "pq@example.com", "password": "pq-release-password-1", "org_name": "PQ"})
        token = api.post("/api/enroll-tokens", json={"sandbox": True}).json()["token"]
        agent = load(installed)
        res = agent.post(url, "/api/agent/enroll", {"token": token, "hostname": "pq-host", "os_name": "Debian 12",
                                                     "ecosystem": "Debian:12"}, True)
        cfg = {"server": url, "agent_key": res["agent_key"]}
        memo = str(TMP / "failed-updates.json")

        def update(mod):
            return mod.self_update(cfg, True, path=str(installed), memo=memo)

        reported = [0.0]

        def shown(error):
            """Report the outcome as the agent's inventory does; return what the Assets page says for this machine."""
            time.sleep(max(0.0, reported[0] + 31 - time.monotonic()))  # the server takes one inventory per 30 s
            reported[0] = time.monotonic()
            agent.post(url, "/api/agent/inventory", {"ecosystem": "Debian:12", "packages": [], "agent_version": mod.AGENT_VERSION,
                                                       "auto_update": True, "update_error": error}, True, cfg["agent_key"])
            a = api.get("/api/assets").json()[0]
            return {"agent_update": a["agent_update"], "agent_update_error": a["agent_update_error"]}

        def cli(manifest: bytes):
            """The installed agent's own verify-release on the files the server holds now."""
            (TMP / "m.json").write_bytes(manifest)
            args = [sys.executable, "-I", str(installed), "verify-release", str(TMP / "m.json"), str(rel_dir / "release.json.sig")]
            if (rel_dir / "release.json.slh-dsa.sig").exists():
                args += ["--slh-sig", str(rel_dir / "release.json.slh-dsa.sig")]
            return subprocess.run(args, capture_output=True, text=True).returncode

        # 1. the bootstrap: 0.12.0 checks Ed25519 only and moves to 0.13.0
        mod = agent
        got = update(mod)
        mod = load(installed)
        note("0.12.0 -> 0.13.0 over Ed25519 alone", result=got, installed=mod.AGENT_VERSION, pins_slh=len(getattr(mod, "RELEASE_KEYS_SLH", [])))
        assert got == ("0.13.0", None) and mod.AGENT_VERSION == "0.13.0" and len(mod.RELEASE_KEYS_SLH) == 2, got

        # 2. a server whose own agent pins no SLH-DSA key relays whatever it is given: the installed agent must refuse
        forged = agent_source(new_src, "0.13.1", [ed_primary, ed_backup], [])
        manifest = sign_release.release_manifest("v0.13.1", "f" * 40, forged, "0.13.1")
        cases = {"no SLH-DSA signature": None, "a wrong SLH-DSA signature": bytes(slhdsa.SLH_SIG_BYTES),
                 "an SLH-DSA signature by an unpinned key": slhdsa.slh_sign(slh_stranger[0], manifest)}
        refusals = {}
        for name, sig in cases.items():
            publish(forged, "0.13.1", ed_primary, sig)
            got = update(mod)
            page = shown(got[1])
            refusals[name] = {"result": got, "verify_release_exit": cli(manifest), "page": page}
            note(f"refused 0.13.1 with {name}", **refusals[name])
            assert got[0] is None and "quantum-safe" in (got[1] or "") and load(installed).AGENT_VERSION == "0.13.0", got
            assert refusals[name]["verify_release_exit"] == 1 and "quantum-safe" in (page["agent_update_error"] or ""), refusals[name]

        # 3. composite releases from each pair are accepted
        for version, ed_key, slh_key, who in (("0.13.1", ed_primary, slh_primary, "primary"), ("0.13.2", ed_backup, slh_backup, "backup")):
            body = agent_source(new_src, version, [ed_primary, ed_backup], [slh_primary, slh_backup])
            manifest = sign_release.release_manifest(f"v{version}", "f" * 40, body, version)
            publish(body, version, ed_key, slhdsa.slh_sign(slh_key[0], manifest))
            relayed = "slh_sig" in httpx.get(f"{url}/api/agent/manifest", headers={"Authorization": f"Bearer {cfg['agent_key']}"}).json()
            exit_code = cli(manifest)
            got = update(mod)
            mod = load(installed)
            page = shown(got[1])
            note(f"{version} signed by the {who} pair accepted", result=got, relayed_slh_sig=relayed, verify_release_exit=exit_code,
                 installed=mod.AGENT_VERSION, page=page)
            assert got == (version, None) and mod.AGENT_VERSION == version and relayed and exit_code == 0, got
        result = {"ok": True, "refusals": refusals}
    finally:
        server.terminate()
        server.wait(30)
        result["log"] = log
        result["when"] = time.strftime("%Y-%m-%d %H:%M:%S")
        OUT.write_text(json.dumps(result, indent=1, default=str) + "\n", encoding="utf-8")
        print(f"written {OUT}")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
