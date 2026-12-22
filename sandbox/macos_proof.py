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

  proof     T10, criteria 2 and 4: the real Apple feed sync (SOFA and every CSAF document) and end of support; old Firefox and
            VLC (pinned by their publishers' SHA-256) copied to ~/Applications; install.sh and a report. The Apple findings open
            on this Mac's own build must equal, CVE for CVE, what later releases of its line fixed (Apple's CSAF lists, else
            SOFA's, read from the feed itself, as macos_oracle.py does); both apps must be reported at their versions. Then a
            planted report (the agent's own, its macOS version set to its line's first release: a test hook in this script,
            never in the agent) opens that release's set, and the next real report closes what the real build doesn't have.

Run from api/:  uv run python ../sandbox/macos_proof.py install|proof     Writes sandbox/last_run_macos_<mode>_<arch>.json.
"""

import base64
import hashlib
import importlib.util
import json
import os
import platform
import plistlib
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

from nimstead import autoupdate  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
TMP = Path(tempfile.mkdtemp(prefix="nimstead-macos-"))
PORT = 8772
URL = f"http://127.0.0.1:{PORT}"
ARCH = platform.machine()
sign_spec = importlib.util.spec_from_file_location("sign_release", ROOT / "scripts" / "sign_release.py")
sign_release = importlib.util.module_from_spec(sign_spec)
sign_spec.loader.exec_module(sign_release)
LABEL = "systems.nimstead.agent"
AGENT = "/Library/Application Support/Nimstead/agent/nimstead_agent.py"
LEFT_BEHIND = ("/Library/LaunchDaemons/systems.nimstead.agent.plist", "/etc/nimstead", "/var/lib/nimstead",
               "/Library/Application Support/Nimstead")
log: list[dict] = []
# old curated apps for T10, pinned by the SHA-256 their publishers list (Mozilla's SHA256SUMS, VideoLAN's .sha256)
OLD_APPS = [("https://ftp.mozilla.org/pub/firefox/releases/128.0/mac/en-US/Firefox%20128.0.dmg",
             "d0341bae660b826fdf6a352355f462495b9a64a3a7b0f953ab85025d6ddbda05", "Firefox.app", "org.mozilla.firefox", "128.0"),
            ("https://download.videolan.org/pub/videolan/vlc/3.0.18/macosx/vlc-3.0.18-universal.dmg",
             "0e66accce5381f3e671e19fe102631c006b5f0b2cc7909fabc511d597b76c0c0", "VLC.app", "org.videolan.vlc", "3.0.18")]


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
    rc, out = sh("sudo", py, "-I", AGENT, "uninstall", "--yes")
    left = [p for p in LEFT_BEHIND if os.path.exists(p)]
    loaded = sh("sudo", "launchctl", "print", f"system/{LABEL}")[0] == 0
    return {"rc": rc, "out": out[-600:], "left_behind": left, "still_loaded": loaded}


def reschedule_from_inside(api, args, last_seen) -> dict:
    """T13: a runtime update re-schedules from inside the LaunchDaemon's own run, where bootout would stop that run before
    bootstrap. Load a daemon whose run is `schedule`, and check launchd ends up with the report daemon loaded and running."""
    path = f"/Library/LaunchDaemons/{LABEL}.plist"
    sched = {"Label": LABEL, "ProgramArguments": [*args[:-1], "schedule"], "RunAtLoad": True}
    sh("sudo", "tee", path, input=plistlib.dumps(sched).decode(), check=True)
    sh("sudo", "launchctl", "bootout", f"system/{LABEL}")
    sh("sudo", "launchctl", "bootstrap", "system", path, check=True)  # RunAtLoad: launchd runs `schedule` now
    for _ in range(75):
        time.sleep(2)
        if asset(api)["last_seen"] != last_seen:  # the helper reloaded the report daemon and its RunAtLoad reported
            break
    rc, printed = sh("sudo", "launchctl", "print", f"system/{LABEL}")
    now = json.loads(sh("sudo", "plutil", "-convert", "json", "-o", "-", path)[1])["ProgramArguments"]
    out = {"loaded": rc == 0, "program": now, "reported": asset(api)["last_seen"] != last_seen,
           "last_exit": re.findall(r"last exit code = (.*)", printed)[:1]}
    note("rescheduled from inside the daemon", **out)
    assert out["loaded"] and now[-1] == "report" and out["reported"], out
    return out


def scenario_bundled(api, rel_dir, agent, key) -> dict:
    publish(rel_dir, agent, key, with_runtime=True)
    token = api.post("/api/enroll-tokens", json={"sandbox": True}).json()["token"]
    rc, out = install(api, token)
    note("install.sh (signed runtime)", rc=rc, tail=out[-800:])
    assert rc == 0, out[-2000:]
    plist = sh("sudo", "plutil", "-convert", "json", "-o", "-", f"/Library/LaunchDaemons/{LABEL}.plist")[1]
    args = json.loads(plist)["ProgramArguments"]
    # resolved (T13): launchd runs the file schedule() checked, python3.15, not the python3 link to it
    assert args[0].startswith("/Library/Application Support/Nimstead/runtime/") and re.search(r"/python/bin/python3(\.\d+)?$", args[0]), args
    assert args[2] == AGENT, args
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
    rc, doctor = sh("sudo", args[0], "-I", AGENT, "--insecure-http", "doctor")
    note("doctor", rc=rc, lines=[ln for ln in doctor.splitlines() if "nimstead.agent" in ln or "FAIL" in ln][:6])
    assert f"{LABEL} loaded" in doctor, doctor[-1500:]
    reloaded = reschedule_from_inside(api, args, second)
    owner = sh("stat", "-f", "%Su:%Sg %Lp", "/etc/nimstead/agent.json")[1].strip()
    removed = uninstall()
    note("uninstall", **removed)
    assert removed["rc"] == 0 and not removed["left_behind"] and not removed["still_loaded"], removed
    return {"ok": True, "os_name": a["os_name"], "program": args[0], "first_report": first, "second_report": second,
            "config_owner": owner, "python_in_config": cfg.get("python"), "reschedule_from_inside": reloaded, "uninstall": removed}


def scenario_clt(api, rel_dir, agent, key) -> dict:
    publish(rel_dir, agent, key, with_runtime=False)
    clt = sh("xcode-select", "-p")
    # T13: the installer takes only the Command Line Tools' own python3, checked before it runs (never the /usr/bin shim,
    # which runs xcode-select's choice: the runner's user-owned Xcode.app)
    real = os.path.realpath("/Library/Developer/CommandLineTools/usr/bin/python3")
    token = api.post("/api/enroll-tokens", json={"sandbox": True}).json()["token"]
    rc, out = install(api, token)
    note("install.sh (no signed runtime)", rc=rc, tail=out[-800:], python=real)
    agent_mod = importlib.util.module_from_spec(spec := importlib.util.spec_from_file_location("a", ROOT / "agent" / "nimstead_agent.py"))
    spec.loader.exec_module(agent_mod)
    why = agent_mod._root_only(real) if os.path.exists(real) else f"{real}: not installed"
    result = {"xcode_select": clt[1].strip(), "python": real, "root_only": why, "install_rc": rc, "tail": out[-600:]}
    if why:  # no Command Line Tools Python only root can change: the installer stops before running any Python as root
        assert rc != 0 and "only root can change" in out and "enrolled" not in out.lower(), out[-1500:]
        result["ok"] = True
        result["outcome"] = "refused before running it, as it must be"
    else:
        assert rc == 0, out[-1500:]
        result["ok"] = sh("sudo", "launchctl", "print", f"system/{LABEL}")[0] == 0
        result["outcome"] = "installed on the Command Line Tools' Python"
    result["uninstall"] = uninstall() if os.path.exists(AGENT) else None
    for p in LEFT_BEHIND:  # a refused install leaves its config and runtime folder: clean the runner for the next step
        sh("sudo", "rm", "-rf", p)
    note("command line tools fallback", **{k: v for k, v in result.items() if k != "tail"})
    return result


def install_old_apps() -> list[dict]:
    dest = Path.home() / "Applications"
    dest.mkdir(exist_ok=True)
    out = []
    for url, sha, app, bundle, version in OLD_APPS:
        dmg, mnt = TMP / f"{bundle}.dmg", TMP / f"mnt-{bundle}"
        sh("curl", "-fsSL", "--retry", "3", "-o", str(dmg), url, check=True)
        got = hashlib.sha256(dmg.read_bytes()).hexdigest()
        assert got == sha, f"{url}: sha256 {got}, pinned {sha}"
        sh("hdiutil", "attach", "-nobrowse", "-readonly", "-mountpoint", str(mnt), str(dmg), input="Y\n", check=True)  # Y: a licence prompt
        sh("ditto", str(mnt / app), str(dest / app), check=True)
        sh("hdiutil", "detach", str(mnt), check=True)
        out.append({"bundle": bundle, "version": version, "at": str(dest / app), "sha256": sha})
    return out


def collected(py) -> dict:
    rc, out = sh("sudo", py, "-I", AGENT, "collect")
    assert rc == 0, out[-1500:]
    return json.loads(out[out.index("{"):])


def open_apple(api, asset_id) -> dict[str, set[str]]:
    by: dict[str, set[str]] = {}
    for f in api.get("/api/findings", params={"asset_id": asset_id, "limit": 5000}).json():
        if f["ecosystem"] == "Apple" and f["status"] == "open":
            by.setdefault(f["package"], set()).add(f["vuln_id"])
    return by


def expected(lines: dict, csaf_seen: dict, package: str, version: str) -> set[str]:
    """What later releases of the line fixed and none up to `version` did: Apple's CSAF list where the sync read one, else SOFA's."""
    from nimstead.versions import apple_cmp
    upto, after = set(), set()
    for r in lines[package]["releases"]:
        have = csaf_seen.get(r["advisory"] or "") or {}
        fixed = set(have["cves"]) if have.get("cves") is not None and have.get("version") == r["version"] else set(r["cves"])
        (upto if apple_cmp(r["version"], version) <= 0 else after).update(fixed)
    return after - upto


def compare(api, asset_id, lines, csaf_seen, inv) -> dict:
    """The asset's open Apple findings against the feed's own answer for the release each row reports. Safari's line leaves
    out what the macOS row already has open (judged once, on the OS row: DECISIONS, Safari dedup)."""
    got = open_apple(api, asset_id)
    rows = {p["name"]: p["version"] for p in inv["packages"] if p.get("ecosystem") == "Apple"}
    out = {}
    os_pkg = next(n for n in rows if n.startswith("macOS "))
    for name, version in rows.items():
        line = name if name.startswith("macOS ") else f"Safari {version.split('.')[0]}"
        if line not in lines:
            out[name] = {"version": version, "line": line, "note": "no such line in the feed"}
            continue
        want = expected(lines, csaf_seen, line, version)
        if name == "Safari":
            want -= got.get(os_pkg, set())
        have = got.get(line, set())  # findings carry the line ("Safari 27"), the inventory row only "Safari"
        out[name] = {"version": version, "open": len(have), "expected": len(want), "missing": sorted(want - have), "extra": sorted(have - want)}
    return out


def auto_updates(inv) -> dict:
    """What this Mac's switches were read as, and the server's answer (DECISIONS 203)."""
    return {"read": inv["facts"].get("os_updates"), "judged": autoupdate.judge(inv["facts"])}


def scenario_proof(api, rel_dir, agent, key, db_url) -> dict:
    from sqlalchemy import select

    from nimstead import apple, feeds
    from nimstead.db import Advisory, make_sessionmaker
    s = make_sessionmaker(db_url)()
    try:
        counts = feeds.sync_apple(s)
        source = "live: SOFA and Apple's CSAF documents"
    except Exception as e:  # noqa: BLE001 - recorded: Apple or SOFA refusing CI is said in the record, never hidden
        note("live Apple sync failed", error=repr(e)[:600])
        raise
    eol = feeds.sync_eol(s)
    note("feeds synced", source=source, apple=counts, eol={k: v for k, v in eol.items() if "macos" in k.lower()})
    seen = (s.get(Advisory, feeds.APPLE_CSAF_STATE) or Advisory(record={})).record
    sofa = {k: httpx.get(u, timeout=120, headers={"User-Agent": "nimstead-macos-proof"}).json() for k, u in (("macOS", apple.SOFA_MACOS), ("Safari", apple.SOFA_SAFARI))}
    lines = {ln["package"]: ln for k, feed in sofa.items() for ln in apple.lines(feed, k)}
    apple_rows = s.scalar(select(__import__("sqlalchemy").func.count()).select_from(Advisory).where(Advisory.ecosystem == "Apple"))
    s.close()
    apps = install_old_apps()
    note("old apps installed", apps=apps)
    publish(rel_dir, agent, key, with_runtime=True)
    token = api.post("/api/enroll-tokens", json={"sandbox": True}).json()["token"]
    rc, out = install(api, token)
    assert rc == 0, out[-2000:]
    a = asset(api)
    # the bundled runtime is the LaunchDaemon's program (the config names a python only for the Command Line Tools' one)
    py = json.loads(sh("sudo", "plutil", "-convert", "json", "-o", "-", f"/Library/LaunchDaemons/{LABEL}.plist")[1])["ProgramArguments"][0]
    cfg = json.loads(sh("sudo", "cat", "/etc/nimstead/agent.json")[1])
    inv = collected(py)
    reported = {p["name"]: p["version"] for p in inv["packages"] if p.get("ecosystem") == "MacApp"}
    found = {x["bundle"]: reported.get(x["bundle"]) for x in apps}
    updates = {"as found": auto_updates(inv)}
    for value, change in (("true", "switched on"), ("false", "switched off")):
        for k in ("AutomaticDownload", "AutomaticallyInstallMacOSUpdates", "CriticalUpdateInstall"):
            sh("sudo", "defaults", "write", "/Library/Preferences/com.apple.SoftwareUpdate", k, "-bool", value, check=True)
        time.sleep(3)  # cfprefsd writes the file shortly after
        updates[change] = auto_updates(collected(py))
    note("automatic updates", **updates)
    note("apps reported", found=found, mac_app_source=inv["collection"]["sources"].get("mac_apps"))
    real = compare(api, a["id"], lines, seen, inv)
    note("real build", **real)
    # planted: the agent's own report with its macOS row set to its line's first release
    os_pkg = next(p for p in inv["packages"] if p.get("ecosystem") == "Apple" and p["name"].startswith("macOS "))
    first = lines[os_pkg["name"]]["releases"][0]["version"]
    planted = json.loads(json.dumps(inv))
    for p in planted["packages"]:
        if p is not None and p.get("ecosystem") == "Apple" and p["name"] == os_pkg["name"]:
            p["version"] = first
    planted["facts"]["os_version_id"] = first
    planted["os_name"] = f"macOS {first}"
    hdr = {"Authorization": f"Bearer {cfg['agent_key']}"}
    r = api.post("/api/agent/inventory", json=planted, headers=hdr)
    assert r.status_code == 200, r.text
    old = compare(api, a["id"], lines, seen, planted)
    note("planted older release", release=first, **{k: {kk: vv for kk, vv in v.items() if kk != "extra" or vv} for k, v in old.items()})
    opened = open_apple(api, a["id"]).get(os_pkg["name"], set())
    r = api.post("/api/agent/inventory", json=inv, headers=hdr)  # the real build again, as an update would report it
    assert r.status_code == 200, r.text
    after = open_apple(api, a["id"]).get(os_pkg["name"], set())
    closed = sorted(opened - after)
    real_again = compare(api, a["id"], lines, seen, inv)
    note("real build again", closed=len(closed), still_open=len(after), **real_again)
    removed = uninstall()
    ok = (all(found[x["bundle"]] == x["version"] for x in apps)
          and all(not (v.get("missing") or v.get("extra")) for v in (*real.values(), *old.values(), *real_again.values()) if "open" in v)
          and updates["switched on"]["judged"][0] == "on" and updates["switched off"]["judged"][0] == "off"
          and len(opened) > len(after) and removed["rc"] == 0 and not removed["left_behind"])
    return {"ok": ok, "feeds": source, "apple_rows": apple_rows, "apple_sync": counts, "os_row": os_pkg, "apps": found,
            "auto_updates": updates, "real": real, "planted_release": first, "planted": old, "opened_by_planted": len(opened), "closed_by_real": len(closed),
            "real_again": real_again, "uninstall": removed}


def main(mode: str) -> int:
    key = Ed25519PrivateKey.generate()
    agent = served_agent(key)
    served, rel_dir = TMP / "served_agent.py", TMP / "release"
    served.write_bytes(agent)
    rel_dir.mkdir()
    env = {**os.environ, "NIMSTEAD_DB": f"sqlite:///{(TMP / 'n.db').as_posix()}", "NIMSTEAD_SECURE_COOKIES": "0",
           "NIMSTEAD_SIGNING_KEY_FILE": str(TMP / "sign.pem"), "NIMSTEAD_CHECKPOINT_DIR": str(TMP / "cp"),
           "NIMSTEAD_SECRET_KEY_FILE": str(TMP / "secret.key"), "NIMSTEAD_OPEN_SIGNUP": "1",
           "NIMSTEAD_AGENT_FILE": str(served), "NIMSTEAD_RELEASE_DIR": str(rel_dir), "NIMSTEAD_UPDATE_CHECK": "0",
           # the proof posts its planted report right after the agent's own: the 30 s limit has its own proof (install)
           **({"NIMSTEAD_INVENTORY_MIN_SECONDS": "0"} if mode == "proof" else {})}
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
        elif mode == "proof":
            result["proof"] = scenario_proof(api, rel_dir, agent, key, env["NIMSTEAD_DB"])
            result["ok"] = result["proof"]["ok"]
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
