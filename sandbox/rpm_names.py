"""How rpm distributions name packages in their advisories, against real hosts' package lists (tasks/todo-audit-fixes.md T1).

Run from api/:  uv run python ../sandbox/rpm_names.py [--reuse]
- Pulls one older official image each of AlmaLinux 9, Rocky Linux 9, SLES 15 SP7 and SLES 16.0 (layers checked against the
  registry's own digests), runs each as a disposable WSL distro named nimstead-sbx-rpm-*, and asks its own rpm and
  /etc/os-release, with the agent's query. The distros and the downloads are removed at the end.
- --reuse takes the package lists from last_run_rpm_names.json instead, so a change to the matching can be measured alone.
- Syncs today's OSV data for the four and rescans each host. Counts, per host: findings; notices that name an installed
  binary and not its source package; notices giving two binaries of one source different fixes.
Writes sandbox/last_run_rpm_names.json.
"""

import hashlib
import json
import os
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = Path(__file__).with_name("last_run_rpm_names.json")
PREFIX = "nimstead-sbx-rpm-"
TMP = Path(tempfile.mkdtemp(prefix=PREFIX))
os.environ["NIMSTEAD_DB"] = f"sqlite:///{(TMP / 'rpm.db').as_posix()}"
sys.path.insert(0, str(ROOT / "agent"))

import httpx  # noqa: E402
import nimstead_agent as agent  # noqa: E402
from sqlalchemy import select  # noqa: E402

from nimstead import feeds  # noqa: E402
from nimstead.db import Advisory, Asset, Finding, InstalledPackage, Org, make_sessionmaker, now  # noqa: E402
from nimstead.match import normalize_ecosystem  # noqa: E402
from nimstead.scan import rescan  # noqa: E402

# registry, repository, tag and the one layer's digest: the files run as root, so a replaced tag is refused
IMAGES = {"almalinux-9": ("registry-1.docker.io", "library/almalinux", "9.2", "sha256:92cbf8f6375271a4008121ff3ad96dbd0c10df3c4bc4a8951ba206dd0ffa17e2"),
          "rocky-9": ("registry-1.docker.io", "library/rockylinux", "9.2", "sha256:1a5eb4db170197a9e7a55f381fc96161adb457b9147b368ea5e8064b786165b8"),
          "sles-15.7": ("registry.suse.com", "bci/bci-base", "15.7-5.11.1", "sha256:a290aee9641c36bd05866a429b271d67d8ab5781476de2574aee82978087a473"),
          "sles-16.0": ("registry.suse.com", "bci/bci-base", "16.0-6.20", "sha256:b87830edd47b30eeb14ff8d1d066934a90432b2709bd966aaca995a6de89c95c")}
MANIFESTS = ", ".join(f"application/vnd.{t}+json" for t in ("oci.image.index.v1", "oci.image.manifest.v1", "docker.distribution.manifest.list.v2",
                                                            "docker.distribution.manifest.v2"))


def pull(http, host, repo, tag, digest) -> Path:
    """The image's one layer as a root filesystem archive, checked against its digest."""
    r = http.get(f"https://{host}/v2/{repo}/manifests/{tag}")
    ask = dict(re.findall(r'(\w+)="([^"]*)"', r.headers.get("www-authenticate", "")))
    token = http.get(ask["realm"], params={"service": ask["service"], "scope": f"repository:{repo}:pull"}).raise_for_status().json()["token"]
    get = lambda path, **h: http.get(f"https://{host}/v2/{repo}/{path}", headers={"Authorization": f"Bearer {token}", **h}).raise_for_status()  # noqa: E731
    m = get(f"manifests/{tag}", Accept=MANIFESTS).json()
    if "manifests" in m:
        m = get("manifests/" + next(x["digest"] for x in m["manifests"] if x["platform"]["architecture"] == "amd64"), Accept=MANIFESTS).json()
    assert [x["digest"] for x in m["layers"]] == [digest], f"{repo}:{tag} isn't the image this script was written for"
    blob = get(f"blobs/{digest}").content
    assert "sha256:" + hashlib.sha256(blob).hexdigest() == digest
    out = TMP / f"{digest[7:19]}.tar.gz"
    out.write_bytes(blob)
    return out


def read_host(rootfs: Path) -> dict:
    """os-release and the agent's own rpm query, from the image running as a disposable distro."""
    name = PREFIX + secrets.token_hex(3)
    subprocess.run(["wsl", "--import", name, str(TMP / name), str(rootfs)], check=True, capture_output=True, timeout=600)
    try:
        # by standard input: WSL's own command line drops the format's backslashes
        run = lambda script: subprocess.run(["wsl", "-d", name, "-u", "root", "--", "sh", "-s"], input=script.encode(), check=True,  # noqa: E731
                                            capture_output=True, timeout=120).stdout.decode()
        out = {"os_release": run("cat /etc/os-release"), "rpm": run(shlex.join(agent.RPM_QUERY))}
        assert agent.parse_rpm(out["rpm"]), "rpm listed no packages"
        return out
    finally:
        subprocess.run(["wsl", "--unregister", name], capture_output=True, timeout=120)


def naming(s, eco, pkgs) -> dict:
    """What the stored notices of this distribution call the host's packages."""
    named = defaultdict(dict)  # notice -> {package name: its fixes}
    for aid, name, rec in s.execute(select(Advisory.id, Advisory.package, Advisory.record).where(Advisory.ecosystem == normalize_ecosystem(eco))):
        named[aid][name] = feeds._fixes(rec)
    by_source = defaultdict(set)
    for p in pkgs:
        by_source[p["source"], p["version"]].add(p["name"])
    only, split = defaultdict(set), []
    for aid, names in named.items():
        for (src, _), bins in by_source.items():
            hit = {b: names[b] for b in bins if b in names}
            if hit and src not in names:
                only[src].add(aid)
            if len({tuple(f) for f in hit.values()}) > 1:
                split.append([aid, src, hit])
    return {"notices": len(named), "notices_naming_only_a_binary": len(set().union(*only.values())) if only else 0,
            "sources_named_only_by_a_binary": {k: len(v) for k, v in sorted(only.items())}, "different_fixes_within_a_source": split}


def main() -> int:
    before = json.loads(OUT.read_text(encoding="utf-8")) if OUT.exists() else {"hosts": {}}
    out = {"hosts": {}}
    try:
        with httpx.Client(timeout=300, follow_redirects=True) as http:
            hosts = {h: before["hosts"][h]["read"] for h in IMAGES} if "--reuse" in sys.argv else {h: read_host(pull(http, *i)) for h, i in IMAGES.items()}
        s = make_sessionmaker(os.environ["NIMSTEAD_DB"])()
        s.add(org := Org(name="rpm names"))
        s.flush()
        ecos = {h: agent.ecosystem_from_os_release(r["os_release"]) for h, r in hosts.items()}
        for top in sorted({e.split(":")[0] for e in ecos.values()}):
            print(top, feeds.sync_osv(s, [top], only={normalize_ecosystem(e) for e in ecos.values() if e.startswith(top + ":")}), flush=True)
        for h, read in hosts.items():
            pkgs = agent.parse_rpm(read["rpm"])
            a = Asset(org_id=org.id, hostname=h, kind="host", ecosystem=ecos[h], facts={}, agent_key_hash=h, last_inventory_at=now(),
                      collection={"v": 1, "sources": {"os_release": {"state": "ok", "count": 1}, "package_db": {"state": "ok", "count": len(pkgs), "exit": 0}}})
            s.add(a)
            s.flush()
            s.add_all(InstalledPackage(asset_id=a.id, origin="agent", ecosystem=ecos[h], **p) for p in pkgs)
            s.flush()
            rescan(s, a)
            found = s.execute(select(Finding.package, Finding.vuln_id, Finding.fixed_version).where(Finding.asset_id == a.id, Finding.status == "open")).all()
            out["hosts"][h] = {"image": ":".join(IMAGES[h][1:3]), "id": re.findall(r'^(?:ID|VERSION_ID)=.*$', read["os_release"], re.M), "ecosystem": ecos[h],
                               "packages": len(pkgs), "findings": len(found), "by_package": dict(sorted(Counter(f[0] for f in found).items())),
                               **naming(s, ecos[h], pkgs), "open": sorted(map(list, found), key=str), "read": read}
            print(h, {k: v for k, v in out["hosts"][h].items() if k not in ("open", "read")}, "| findings before:", before["hosts"].get(h, {}).get("findings"), flush=True)
        s.close()
        s.get_bind().dispose()
        OUT.write_text(json.dumps(out, indent=1), encoding="utf-8", newline="\n")
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
