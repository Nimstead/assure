"""End-to-end test in a DISPOSABLE WSL distro: detect -> remediate -> verify -> rollback -> evidence.

Run from api/:  uv run python ../sandbox/sbx.py [--distro Debian|Ubuntu-24.04|AlmaLinux-9|alpine-3.21.0] [--keep]
- Creates a fresh distro named nimstead-sbx-<random> (downloads the Debian WSL image the first time),
  and always unregisters it at the end (unless --keep). It refuses to touch any other distro.
- The API runs in-process on a throwaway SQLite DB with real OSV/KEV/EPSS data. HTTP between agent and
  server is relayed by this script (avoids host-firewall issues); the agent's collector and remediation
  executor run for real, as root, inside the sandbox.
Writes a summary to sandbox/last_run.json.
"""

import io
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PREFIX = "nimstead-sbx-"
NAME = PREFIX + secrets.token_hex(4)
DISTRO = sys.argv[sys.argv.index("--distro") + 1] if "--distro" in sys.argv else "Debian"
TMP = Path(tempfile.mkdtemp(prefix="nimstead-sbx-"))
os.environ.update(NIMSTEAD_SECURE_COOKIES="0", NIMSTEAD_INVENTORY_MIN_SECONDS="0", NIMSTEAD_SIGNING_KEY_FILE=str(TMP / "signing.pem"))

from fastapi.testclient import TestClient  # noqa: E402
from signin import signup  # noqa: E402  first account + its admin's TOTP sign-in

from nimstead import feeds  # noqa: E402
from nimstead.app import create_app  # noqa: E402
from nimstead.db import make_sessionmaker  # noqa: E402
from nimstead.verify_pack import verify  # noqa: E402

log: list[dict] = []
# run inside the sandbox as root: one "upgraded" sshd labelled sshd_exec_t with cap_setuid, rolled back by the agent's
# _restore_member; and a folder a service account (nobody) swapped for a link to /etc, which the rollback mustn't follow
LABEL_CHECK = r"""
import importlib.util, json, os, struct, sys, tarfile
spec = importlib.util.spec_from_file_location("agent", "/opt/nimstead/agent.py")
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)
d = "/root/nimstead-labelcheck"
for sub in ("old/usr/sbin", "root/usr/sbin"):
    os.makedirs(os.path.join(d, sub), exist_ok=True)
with open(d + "/old/usr/sbin/sshd", "w") as f:
    f.write("old sshd")
with tarfile.open(d + "/rb.tar", "w") as t:
    t.add(d + "/old/usr/sbin/sshd", arcname="usr/sbin/sshd")
dst = d + "/root/usr/sbin/sshd"
with open(dst, "w") as f:
    f.write("new sshd")
want = b"system_u:object_r:sshd_exec_t:s0\x00"
os.setxattr(dst, "security.selinux", want)
cap = struct.pack("<5I", 0x02000001, 1 << 7, 0, 0, 0)  # v2, effective, permitted cap_setuid
os.setxattr(dst, "security.capability", cap)
ino = os.stat(dst).st_ino
with tarfile.open(d + "/rb.tar") as t:
    for m in t.getmembers():
        a._restore_member(t, m, d + "/root")
os.makedirs(d + "/old/var/lib/data", exist_ok=True)
os.makedirs(d + "/root/var/lib", exist_ok=True)
os.makedirs(d + "/etc", mode=0o755, exist_ok=True)
os.chmod(d + "/etc", 0o755)
os.chown(d + "/root/var/lib", 65534, 65534)  # the service account's folder
if not os.path.lexists(d + "/root/var/lib/data"):
    os.symlink(d + "/etc", d + "/root/var/lib/data")
os.chmod(d + "/old/var/lib/data", 0o700)
with tarfile.open(d + "/rb2.tar", "w") as t:
    t.add(d + "/old/var/lib/data", arcname="var/lib/data", recursive=False)
with tarfile.open(d + "/rb2.tar") as t:
    a._restore_member(t, t.getmembers()[0], d + "/root")
print(json.dumps({"label": os.getxattr(dst, "security.selinux") == want, "content": open(dst).read(),
                  "capability": os.getxattr(dst, "security.capability") == cap,
                  "link_followed": oct(os.stat(d + "/etc").st_mode & 0o777) != "0o755",
                  "new_inode": os.stat(dst).st_ino != ino, "left": sorted(os.listdir(d + "/root/usr/sbin")),
                  "python": "%d.%d" % sys.version_info[:2]}))
"""


def note(step, **kw):
    log.append({"step": step, **kw})
    print(f"[{time.strftime('%H:%M:%S')}] {step}", json.dumps(kw)[:300] if kw else "", flush=True)


def wsl(*args, input=None, check=True, timeout=1800):
    assert NAME.startswith(PREFIX)  # never run commands in a non-sandbox distro
    p = subprocess.run(["wsl", "-d", NAME, "-u", "root", "--", *args], input=input, capture_output=True, timeout=timeout)
    out = p.stdout.decode(errors="replace")
    wsl.last_stderr = p.stderr.decode(errors="replace")
    if check and p.returncode != 0:
        raise RuntimeError(f"sandbox command failed ({p.returncode}): {' '.join(args)}\n{out}\n{p.stderr.decode(errors='replace')}")
    return p.returncode, out


def import_alpine(version):
    """Official Alpine minirootfs (an older point release, so its packages have known fixes), sha256-checked."""
    import hashlib
    import urllib.request
    branch = "v" + ".".join(version.split(".")[:2])
    url = f"https://dl-cdn.alpinelinux.org/alpine/{branch}/releases/x86_64/alpine-minirootfs-{version}-x86_64.tar.gz"
    tarball = TMP / "rootfs.tar.gz"
    urllib.request.urlretrieve(url, tarball)
    want = urllib.request.urlopen(url + ".sha256").read().decode().split()[0]
    if hashlib.sha256(tarball.read_bytes()).hexdigest() != want:
        raise RuntimeError("Alpine rootfs checksum mismatch")
    p = subprocess.run(["wsl", "--import", NAME, str(TMP / "distro"), str(tarball)], capture_output=True, timeout=600)
    if p.returncode != 0:
        raise RuntimeError("wsl --import failed: " + (p.stdout + p.stderr).decode("utf-16-le", errors="replace"))


def create_sandbox():
    note("creating sandbox distro", name=NAME, distro=DISTRO)
    if DISTRO.startswith("alpine-"):
        import_alpine(DISTRO.removeprefix("alpine-"))
    else:
        p = subprocess.run(["wsl", "--install", DISTRO, "--name", NAME, "--location", str(TMP / "distro"), "--no-launch"],
                           capture_output=True, timeout=1800)
        if p.returncode != 0:
            raise RuntimeError("wsl --install failed: " + (p.stdout + p.stderr).decode("utf-16-le", errors="replace"))
    wsl("true")
    if not DISTRO.startswith("alpine-"):  # systemd lets the rollback scenario use a real health-checked service
        wsl("sh", "-c", "grep -q '^systemd=true' /etc/wsl.conf 2>/dev/null || printf '[boot]\nsystemd=true\n' >> /etc/wsl.conf")
        subprocess.run(["wsl", "--terminate", NAME], capture_output=True)
        wsl("true")
    _, osr = wsl("cat", "/etc/os-release")
    note("sandbox ready", os=next((ln for ln in osr.splitlines() if ln.startswith("PRETTY_NAME")), "?"))
    if wsl("sh", "-c", "command -v python3", check=False)[0] != 0:
        wsl("sh", "-c", "if command -v apk; then apk add -q python3; elif command -v dnf; then dnf -q -y install python3; "
            "else apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3-minimal; fi")
    wsl("sh", "-c", "mkdir -p /opt/nimstead && cat > /opt/nimstead/agent.py", input=(ROOT / "agent" / "nimstead_agent.py").read_bytes())


def destroy_sandbox():
    assert NAME.startswith(PREFIX)
    names = subprocess.run(["wsl", "-l", "-q"], capture_output=True).stdout.decode("utf-16-le", errors="replace").split()
    if NAME in names:
        subprocess.run(["wsl", "--unregister", NAME], capture_output=True)
        note("sandbox destroyed", name=NAME)
    shutil.rmtree(TMP, ignore_errors=True)


def agent(*args, input=None, check=True):
    return wsl("python3", "/opt/nimstead/agent.py", *args, input=input, check=check)


def main(keep=False):
    db = f"sqlite:///{(TMP / 'nimstead.db').as_posix()}"
    c = TestClient(create_app(db))
    signup(c, {"email": "sbx@example.com", "password": "sandbox-only-password", "org_name": "Sandbox"})
    try:
        create_sandbox()
        inv = json.loads(agent("collect")[1])
        eco = inv["ecosystem"]
        note("collected inventory", ecosystem=eco, packages=len(inv["packages"]))

        with make_sessionmaker(db)() as s:
            t = time.time()
            note("feeds synced", kev=feeds.sync_kev(s), epss=feeds.sync_epss(s), osv=feeds.sync_osv(s, [eco.split(":")[0]], only={eco}),
                 seconds=round(time.time() - t))

        token = c.post("/api/enroll-tokens", json={"sandbox": True}).json()["token"]
        a = c.post("/api/agent/enroll", json={"token": token, "hostname": NAME, "os_name": inv["os_name"], "ecosystem": eco}).json()
        h = {"Authorization": f"Bearer {a['agent_key']}"}

        def report():
            r = c.post("/api/agent/inventory", json=json.loads(agent("collect")[1]), headers=h)
            assert r.status_code == 200, r.text
            return r.json()

        note("first inventory", **report())
        summ = c.get("/api/summary").json()
        note("findings", open_by_priority=summ["open_by_priority"], top_actions=[x["package"] for x in summ["top_actions"]])
        actions = [x for x in summ["top_actions"]]
        assert actions, "no fixable findings in this image; cannot exercise remediation"

        def attempt(pkg, health_units=None, inject=False, include=()):
            if health_units is not None:
                c.patch(f"/api/assets/{a['asset_id']}", json={"health_units": health_units})
            r = c.post("/api/remediation/jobs", json={"asset_id": a["asset_id"], "ecosystem": eco, "package": pkg, "include": list(include)})
            if r.status_code != 201:
                return {"package": pkg, "planned": False, "detail": r.json().get("detail")}
            jid = r.json()["id"]
            assert c.post(f"/api/remediation/jobs/{jid}/approve").status_code == 200
            [job] = c.get("/api/agent/jobs", headers=h).json()
            rc, out = agent("run-job", "--yes", *(["--fail-after-apply"] if inject else []), input=json.dumps(job).encode(), check=False)
            lines = [ln for ln in out.splitlines() if ln.startswith("{")]
            if not lines:
                raise RuntimeError(f"agent run-job printed no result (rc {rc}): {wsl.last_stderr[-2000:]}")
            res = json.loads(lines[-1])
            c.post(f"/api/agent/jobs/{jid}/report", json=res, headers=h)
            report()
            j = next(x for x in c.get("/api/remediation/jobs").json() if x["id"] == jid)
            return {"package": pkg, "outcome": res["outcome"], "status": j["status"], "error": j["error"],
                    "steps": [f"{'ok ' if s['ok'] else 'FAIL'} {s['step']}" for s in res["steps"]], "job": j}

        # 1) a real upgrade that the next inventory must prove fixed
        success = None
        for act in actions:
            r = attempt(act["package"])
            note("remediation attempt", **{k: v for k, v in r.items() if k != "job"})
            if r.get("status") == "aborted" and "would also change: " in (r.get("error") or ""):
                # what the UI's "Plan again including …" does: add the dependencies the dry run named
                deps = [d.strip() for d in r["error"].split("would also change: ", 1)[1].split(";")[0].split(",") if d.strip()]
                r = attempt(act["package"], include=deps)
                note("remediation attempt with dependencies", include=deps, **{k: v for k, v in r.items() if k != "job"})
            if r.get("status") == "succeeded":
                success = r
                break
        assert success, "no remediation succeeded"

        # 2) failure after the change -> automatic rollback, versions restored. With systemd: a real service that
        #    breaks on the new version. Without (Alpine/OpenRC): the agent's local --fail-after-apply test hook.
        inject = wsl("sh", "-c", "[ -d /run/systemd/system ]", check=False)[0] != 0
        rollback = None
        if True:
            remaining = [x for x in c.get("/api/summary").json()["top_actions"] if x["package"] != success["package"]]
            for act in remaining:
                pkgs = [p for p in json.loads(agent("collect")[1])["packages"] if p["source"] == act["package"]]
                if not pkgs:
                    continue
                name, ver = pkgs[0]["name"], pkgs[0]["version"]
                before = {p["name"]: p["version"] for p in pkgs}
                if not inject:
                    # a service that dies once the package version changes: stands in for "upgrade broke the app"
                    rpm_family = eco.split(":")[0] in ("AlmaLinux", "Rocky Linux")
                    query = ("rpm -q --qf '%{EPOCHNUM}:%{VERSION}-%{RELEASE}' " if rpm_family else "dpkg-query -W -f='${Version}' ") + name
                    script = "while [ \"$(" + query + ")\" = \"" + ver + "\" ]; do sleep 1; done; exit 1\n"
                    wsl("sh", "-c", "cat > /opt/nimstead/canary.sh", input=script.encode())
                    unit = ("[Unit]\nStartLimitIntervalSec=0\n[Service]\nExecStart=/bin/sh /opt/nimstead/canary.sh\n"
                            "Restart=on-failure\nRestartSec=1\n")
                    wsl("sh", "-c", "cat > /etc/systemd/system/nimstead-canary.service && systemctl daemon-reload && "
                        "systemctl start nimstead-canary.service", input=unit.encode())
                r = attempt(act["package"], health_units=None if inject else ["nimstead-canary.service"], inject=inject)
                after = {p["name"]: p["version"] for p in json.loads(agent("collect")[1])["packages"] if p["name"] in before}
                note("rollback attempt", **{k: v for k, v in r.items() if k != "job"}, restored=after == before)
                if r.get("outcome") == "rolled_back":
                    rollback = {**r, "restored": after == before}
                    break
            assert rollback and rollback["restored"], "rollback scenario did not roll back cleanly"

        # 2b) round 4: rollback copies don't pile up, and a forged job (as a compromised server could send) asking for an
        #     older version is refused by the host's own package manager before anything changes
        left = wsl("sh", "-c", "ls -A /var/lib/nimstead/rollback 2>/dev/null | wc -l")[1].strip()
        note("rollback copies left after success and rollback", count=left)
        assert left == "0", "rollback copies were left behind"
        # the new-file restore keeps each file's SELinux label (a new file gets its folder's default: sshd_exec_t would
        # become bin_t). WSL doesn't enforce SELinux, but root on ext4 stores the attribute: the agent's own code copies it
        rc, out = wsl("python3", "-", input=LABEL_CHECK.encode(), check=False)
        label = json.loads(out.strip().splitlines()[-1]) if rc == 0 and out.strip() else {"error": wsl.last_stderr[-300:]}
        note("rollback keeps the SELinux label and capabilities, and follows no planted link", **label)
        assert label.get("label") and label.get("capability") and label.get("content") == "old sshd" and label.get("new_inode") \
            and label.get("left") == ["sshd"] and label.get("link_followed") is False, \
            "a restored file lost its label, capability or content, left a copy beside it, or the rollback followed a planted link"
        pkg = next(p for p in json.loads(agent("collect")[1])["packages"] if p["name"] == success["job"]["packages"][0]["name"])
        manager = success["job"]["manager"]
        forged = {"id": "forged1", "manager": manager, "settle_seconds": 0, "health_units": [],
                  "packages": [{"name": pkg["name"], "from": pkg["version"], "to": "0.0.1-r0" if manager == "apk" else "0.0.1-1"}]}
        rc, out = agent("run-job", "--yes", input=json.dumps(forged).encode(), check=False)
        res = json.loads([ln for ln in out.splitlines() if ln.startswith("{")][-1])
        same = next(p for p in json.loads(agent("collect")[1])["packages"] if p["name"] == pkg["name"])["version"] == pkg["version"]
        note("forged downgrade job", outcome=res["outcome"], error=res["error"], unchanged=same)
        # apt and apk compare versions first ("not newer"); for rpm managers the dry run is the downgrade check (Job.newer)
        said = "not newer" in (res["error"] or "") or (manager in ("dnf", "zypper") and "simulate upgrade failed" in (res["error"] or ""))
        assert res["outcome"] == "aborted" and said and same, "a downgrade was not refused"

        # 3) evidence pack verifies offline against the pinned key
        z = zipfile.ZipFile(io.BytesIO(c.get("/api/evidence/pack", params={"days": 1}).content))
        fp = c.get("/api/evidence/public-key").json()["fingerprint_sha256"]
        problems = verify(z.read("pack.json"), z.read("pack.sig").decode(), z.read("public_key.pem"), fp,
                          z.read("pack.slh-dsa.sig").decode(), z.read("public_key_slh-dsa.pem"))
        pack = json.loads(z.read("pack.json"))
        note("evidence pack", problems=problems, resolved=pack["metrics"]["resolved"],
             controls={f"{x['framework']} {x['control']}": x["status"] for x in pack["controls"]})
        assert not problems
        note("RESULT: PASS", rollback_tested=bool(rollback), rollback_trigger="injected" if inject else "service health check")
        return 0
    except Exception as e:
        note("RESULT: FAIL", error=str(e)[:2000])
        return 1
    finally:
        if not keep:
            destroy_sandbox()
        (ROOT / "sandbox" / f"last_run_{DISTRO.lower()}.json").write_text(json.dumps(log, indent=2, default=str))


if __name__ == "__main__":
    sys.exit(main(keep="--keep" in sys.argv))
