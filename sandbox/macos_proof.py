"""The agent on a real Mac (tasks/spec-macos.md success criteria 1, 2 and 4; tasks/todo-macos.md Checkpoint A and T10).

Runs on GitHub's hosted macOS runners (`.github/workflows/macos-proof.yml`), which are real Apple hardware and disposable:
this script installs and removes a root LaunchDaemon, so never run it on a Mac you care about.

A real server (uvicorn, its own SQLite and temp folders) relays a release signed with a test key: the agent it serves is
this checkout's with that key pinned, as `sandbox/pq_release.py` does, and the release carries this Mac's pinned runtime.

  install   1. With the signed release: `curl …/install.sh | sudo sh` installs the bundled Python under /Library/Application
               Support/Nimstead, enrols, reports and loads the LaunchDaemon; a kickstart makes launchd run it as root and a
               second report arrives; `doctor` says the daemon is loaded; uninstall leaves none of the paths behind.
            2. Without one: the same command falls back to the Command Line Tools' Python, and schedule() takes it only if
               only root can change it (otherwise it refuses, which is what it must do).

Run from api/:  uv run python ../sandbox/macos_proof.py install     Writes sandbox/last_run_macos_install_<arch>.json.
"""

import base64
import importlib.util
import json
import os
import platform
import re
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

sys.path.insert(0, str(Path(__file__).parent))
from signin import signup  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
TMP = Path(tempfile.mkdtemp(prefix="nimstead-macos-"))
PORT = 8772
URL = f"http://127.0.0.1:{PORT}"
ARCH = platform.machine()
sign_spec = importlib.util.spec_from_file_location("sign_release", ROOT / "scripts" / "sign_release.py")
sign_release = importlib.util.module_from_spec(sign_spec)
sign_spec.loader.exec_module(sign_release)
LABEL = "systems.nimstead.agent"
LEFT_BEHIND = ("/Library/LaunchDaemons/systems.nimstead.agent.plist", "/etc/nimstead", "/var/lib/nimstead", "/usr/local/lib/nimstead",
               "/Library/Application Support/Nimstead")
log: list[dict] = []


def note(step, **kw):
    log.append({"step": step, **kw})
    print(f"[{time.strftime('%H:%M:%S')}] {step}", json.dumps(kw, default=str)[:400] if kw else "", flush=True)


def sh(*cmd, input=None, check=False, env=None):
    p = subprocess.run(cmd, capture_output=True, text=True, input=input, env=env)
    if check and p.returncode:
        raise RuntimeError(f"{cmd[:3]} exit {p.returncode}: {(p.stdout + p.stderr)[-1500:]}")
    return p.returncode, p.stdout + p.stderr


def served_agent(key) -> bytes:
    src = (ROOT / "agent" / "nimstead_agent.py").read_text(encoding="utf-8")
    pub = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    src = re.sub(r"^RELEASE_KEYS = \[.*?\]", f"RELEASE_KEYS = [{json.dumps(pub)}]", src, count=1, flags=re.M | re.S)
    src = re.sub(r"^RELEASE_KEYS_SLH = \[.*?\]", "RELEASE_KEYS_SLH = []", src, count=1, flags=re.M | re.S)  # Ed25519 alone: a test key
    return src.encode()


def publish(rel_dir: Path, agent: bytes, key, with_runtime: bool) -> None:
    for f in rel_dir.glob("*"):
        f.unlink()
    if not with_runtime:
        return  # no signed release at all: the server serves no runtime
    version = sign_release.tomllib.loads((ROOT / "api" / "pyproject.toml").read_text())["project"]["version"]
    mac = sign_release.load_mac_runtimes((ROOT / "agent" / "macos-runtime.json").read_text())
    pin = json.loads((ROOT / "agent" / "macos-runtime.json").read_text())["runtimes"][ARCH]
    with urllib.request.urlopen(pin["url"], timeout=300) as r:  # noqa: S310 - pinned URL, hash checked by the server and agent
        (rel_dir / f"python-darwin-{ARCH}.tar.gz").write_bytes(r.read())
    manifest = sign_release.release_manifest(f"v{version}", "f" * 40, agent, version, "preview", None, mac)
    (rel_dir / "release.json").write_bytes(manifest)
    (rel_dir / "release.json.sig").write_text(base64.b64encode(key.sign(manifest)).decode())


def asset(api):
    hosts = [a for a in api.get("/api/assets").json() if a.get("kind") == "host"]
    return hosts[-1] if hosts else None


def install(api, token) -> tuple[int, str]:
    script = api.get("/install.sh").text
    return sh("sudo", f"NIMSTEAD_TOKEN={token}", "sh", input=script)


def uninstall() -> dict:
    cfg = json.loads(sh("sudo", "cat", "/etc/nimstead/agent.json")[1] or "{}")
    py = cfg.get("python") or "/usr/bin/python3"
    rc, out = sh("sudo", py, "-I", "/usr/local/lib/nimstead/nimstead_agent.py", "uninstall", "--yes")
    left = [p for p in LEFT_BEHIND if os.path.exists(p)]
    loaded = sh("sudo", "launchctl", "print", f"system/{LABEL}")[0] == 0
    return {"rc": rc, "out": out[-600:], "left_behind": left, "still_loaded": loaded}


def scenario_bundled(api, rel_dir, agent, key) -> dict:
    publish(rel_dir, agent, key, with_runtime=True)
    token = api.post("/api/enroll-tokens", json={"sandbox": True}).json()["token"]
    rc, out = install(api, token)
    note("install.sh (signed runtime)", rc=rc, tail=out[-800:])
    assert rc == 0, out[-2000:]
    plist = sh("sudo", "plutil", "-convert", "json", "-o", "-", f"/Library/LaunchDaemons/{LABEL}.plist")[1]
    args = json.loads(plist)["ProgramArguments"]
    assert args[0].startswith("/Library/Application Support/Nimstead/runtime/") and args[0].endswith("/python/bin/python3"), args
    a = asset(api)
    first = a["last_seen"]
    note("enrolled and reported", os_name=a["os_name"], last_seen=first, program=args[0])
    # the server takes one inventory every 30s per host (INVENTORY_MIN_SECONDS): RunAtLoad's run, seconds after install.sh's
    # own report, is refused with 429, so the kickstart waits past that
    time.sleep(32)
    sh("sudo", "launchctl", "kickstart", "-k", f"system/{LABEL}", check=True)  # launchd itself runs the agent now, as root
    for _ in range(90):
        time.sleep(2)
        if asset(api)["last_seen"] != first:
            break
    second = asset(api)["last_seen"]
    printed = sh("sudo", "launchctl", "print", f"system/{LABEL}")[1]
    note("launchd ran it", second_report=second, last_exit=re.findall(r"last exit code = (.*)", printed)[:1])
    assert second != first, "no second report from the LaunchDaemon"
    cfg = json.loads(sh("sudo", "cat", "/etc/nimstead/agent.json")[1])
    rc, doctor = sh("sudo", args[0], "-I", "/usr/local/lib/nimstead/nimstead_agent.py", "--insecure-http", "doctor")
    note("doctor", rc=rc, lines=[ln for ln in doctor.splitlines() if "nimstead.agent" in ln or "FAIL" in ln][:6])
    assert f"{LABEL} loaded" in doctor, doctor[-1500:]
    owner = sh("stat", "-f", "%Su:%Sg %Lp", "/etc/nimstead/agent.json")[1].strip()
    removed = uninstall()
    note("uninstall", **removed)
    assert removed["rc"] == 0 and not removed["left_behind"] and not removed["still_loaded"], removed
    return {"ok": True, "os_name": a["os_name"], "program": args[0], "first_report": first, "second_report": second,
            "config_owner": owner, "python_in_config": cfg.get("python"), "uninstall": removed}


def scenario_clt(api, rel_dir, agent, key) -> dict:
    publish(rel_dir, agent, key, with_runtime=False)
    clt = sh("xcode-select", "-p")
    real = os.path.realpath(sh("/usr/bin/python3", "-c", "import sys; print(sys.executable)")[1].strip())
    token = api.post("/api/enroll-tokens", json={"sandbox": True}).json()["token"]
    rc, out = install(api, token)
    note("install.sh (no signed runtime)", rc=rc, tail=out[-800:], python=real)
    agent_mod = importlib.util.module_from_spec(spec := importlib.util.spec_from_file_location("a", ROOT / "agent" / "nimstead_agent.py"))
    spec.loader.exec_module(agent_mod)
    why = agent_mod._root_only(real)
    result = {"xcode_select": clt[1].strip(), "python": real, "root_only": why, "install_rc": rc, "tail": out[-600:]}
    if why:  # the CLT Python here is one a user can change: schedule() must have refused it, loudly
        assert rc != 0 and "won't run" in out, out[-1500:]
        result["ok"] = True
        result["outcome"] = "refused, as it must be"
    else:
        assert rc == 0, out[-1500:]
        result["ok"] = sh("sudo", "launchctl", "print", f"system/{LABEL}")[0] == 0
        result["outcome"] = "installed on the Command Line Tools' Python"
    result["uninstall"] = uninstall() if os.path.exists("/usr/local/lib/nimstead/nimstead_agent.py") else None
    for p in LEFT_BEHIND:  # a refused install leaves its config and runtime folder: clean the runner for the next step
        sh("sudo", "rm", "-rf", p)
    note("command line tools fallback", **{k: v for k, v in result.items() if k != "tail"})
    return result


def main(mode: str) -> int:
    key = Ed25519PrivateKey.generate()
    agent = served_agent(key)
    served, rel_dir = TMP / "served_agent.py", TMP / "release"
    served.write_bytes(agent)
    rel_dir.mkdir()
    env = {**os.environ, "NIMSTEAD_DB": f"sqlite:///{(TMP / 'n.db').as_posix()}", "NIMSTEAD_SECURE_COOKIES": "0",
           "NIMSTEAD_SIGNING_KEY_FILE": str(TMP / "sign.pem"), "NIMSTEAD_CHECKPOINT_DIR": str(TMP / "cp"),
           "NIMSTEAD_SECRET_KEY_FILE": str(TMP / "secret.key"), "NIMSTEAD_OPEN_SIGNUP": "1",
           "NIMSTEAD_AGENT_FILE": str(served), "NIMSTEAD_RELEASE_DIR": str(rel_dir), "NIMSTEAD_UPDATE_CHECK": "0"}
    server = subprocess.Popen([sys.executable, "-m", "uvicorn", "--factory", "nimstead.app:create_app", "--host", "127.0.0.1",
                               "--port", str(PORT)], env=env, cwd=ROOT / "api", stdout=open(TMP / "api.log", "wb"), stderr=subprocess.STDOUT)
    api = httpx.Client(base_url=URL, timeout=120)
    result = {"ok": False, "arch": ARCH, "image": f"{os.environ.get('ImageOS', '?')} {os.environ.get('ImageVersion', '?')}",
              "sw_vers": sh("sw_vers")[1], "date": time.strftime("%Y-%m-%d")}
    try:
        for _ in range(60):
            try:
                if api.get("/api/health").status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(1)
        signup(api, {"email": "mac@example.com", "password": "macos-proof-password-1", "org_name": "Mac proof"})
        if mode == "install":
            result["bundled"] = scenario_bundled(api, rel_dir, agent, key)
            result["clt"] = scenario_clt(api, rel_dir, agent, key)
            result["ok"] = bool(result["bundled"]["ok"] and result["clt"]["ok"])
        else:
            raise SystemExit(f"unknown mode {mode}")
    except Exception as e:  # noqa: BLE001 - recorded in the run file, then re-raised as a failed run
        result["error"] = repr(e)[:3000]
        api_text = (TMP / "api.log").read_text(errors="replace")
        note("FAILED", error=repr(e)[:1500], agent_requests=[ln for ln in api_text.splitlines() if "/api/agent/" in ln][-20:], api_log=api_text[-1500:])
    finally:
        server.terminate()
        result["log"] = log
        out = Path(__file__).with_name(f"last_run_macos_{mode}_{ARCH}.json")
        out.write_text(json.dumps(result, indent=2, default=str) + "\n")
        print(f"wrote {out}", flush=True)
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "install"))
