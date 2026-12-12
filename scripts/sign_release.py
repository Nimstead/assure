"""Release signing (DECISIONS 31). Runs in the GitHub Actions `release` environment; the private key never reaches a server.

  sign_release.py keygen [--alg ed25519|slh-dsa] OUT_DIR   # once per key: writes a private key file (keep offline), prints
                                                          # the public key to pin in RELEASE_KEYS or RELEASE_KEYS_SLH
  sign_release.py sign --tag vX.Y.Z --commit SHA --channel preview|beta|stable --out DIR
      # keys from $NIMSTEAD_RELEASE_KEY (Ed25519) and $NIMSTEAD_RELEASE_SLH_KEY (SLH-DSA-SHA2-192s)

`sign` writes DIR/release.json {version, agent_version, agent_sha256, commit, channel, runtimes, mac_runtimes}, DIR/release.json.sig (base64
Ed25519 over the exact bytes of release.json) and, once the agent pins an SLH-DSA key, DIR/release.json.slh-dsa.sig (base64
SLH-DSA-SHA2-192s over the same bytes; DECISIONS 174). Agents and deploy/update.sh verify them with the keys pinned in the agent.
The channel is signed so nobody can relabel a preview build as stable; promoting a release re-signs it (DECISIONS 33).
"""

import argparse
import ast
import base64
import hashlib
import importlib.util
import json
import os
import re
import sys
import tomllib
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

ROOT = Path(__file__).resolve().parents[1]
AGENT = ROOT / "agent" / "nimstead_agent.py"
RUNTIME = ROOT / "agent" / "windows-runtime.json"  # the Windows agent's bundled Python (plan decision 9)
ARCHES = ("amd64", "arm64", "win32")
MAC_RUNTIME = ROOT / "agent" / "macos-runtime.json"  # the Mac agent's (tasks/plan-macos.md), signed as mac_runtimes
MAC_TRIPLES = {"arm64": "aarch64-apple-darwin", "x86_64": "x86_64-apple-darwin"}
PBS = "https://github.com/astral-sh/python-build-standalone/releases/download/"
_spec = importlib.util.spec_from_file_location("slhdsa", ROOT / "api" / "src" / "nimstead" / "slhdsa.py")
slhdsa = importlib.util.module_from_spec(_spec)  # by path: the signing venv holds cryptography only, not the nimstead package
_spec.loader.exec_module(slhdsa)


def pinned(name: str) -> list:
    """The list assigned to name (RELEASE_KEYS or RELEASE_KEYS_SLH) in the agent's source, or [] if it has none."""
    m = re.search(rf"^{name} = (\[.*?\])", AGENT.read_text(encoding="utf-8"), re.M | re.S)  # a wrapped list too
    return ast.literal_eval(m.group(1)) if m else []


def load_runtimes(text: str) -> dict:
    """Return architecture-to-version/hash metadata parsed from pinned runtime JSON text.

    text must define a three-component decimal version and exactly amd64, arm64, and win32 archives.
    Each URL must match the official Python embeddable-runtime URL for that version.
    Invalid JSON raises JSONDecodeError. Invalid metadata raises SystemExit.
    """
    d = json.loads(text)
    v = d.get("version") if isinstance(d, dict) else None
    rt = d.get("runtimes") if isinstance(d, dict) else None
    if not (isinstance(v, str) and re.fullmatch(r"\d+\.\d+\.\d+", v) and isinstance(rt, dict) and set(rt) == set(ARCHES)):
        raise SystemExit("agent/windows-runtime.json: needs a version x.y.z and exactly the arches " + ", ".join(ARCHES))
    out = {}
    for arch, r in rt.items():
        if not (isinstance(r, dict) and re.fullmatch(r"[0-9a-f]{64}", str(r.get("sha256")))
                and r.get("url") == f"https://www.python.org/ftp/python/{v}/python-{v}-embed-{arch}.zip"):
            raise SystemExit(f"agent/windows-runtime.json: bad entry for {arch}")
        out[arch] = {"version": v, "sha256": r["sha256"]}
    return out


def load_mac_runtimes(text: str) -> dict:
    """Architecture-to-{version, sha256} for the Mac agent's Python, from agent/macos-runtime.json text: a version x.y.z, an
    8-digit python-build-standalone build, exactly arm64 and x86_64, each URL that build's install_only tarball for its own
    architecture and a SHA-256. Anything else raises SystemExit: the release would ship a runtime nobody pinned."""
    d = json.loads(text)
    v, b = (d.get("version"), d.get("build")) if isinstance(d, dict) else (None, None)
    rt = d.get("runtimes") if isinstance(d, dict) else None
    if not (isinstance(v, str) and re.fullmatch(r"\d+\.\d+\.\d+", v) and isinstance(b, str) and re.fullmatch(r"\d{8}", b)
            and isinstance(rt, dict) and set(rt) == set(MAC_TRIPLES)):
        raise SystemExit("agent/macos-runtime.json: needs a version x.y.z, an 8-digit build and exactly the arches " + ", ".join(MAC_TRIPLES))
    out = {}
    for arch, r in rt.items():
        url = f"{PBS}{b}/cpython-{v}+{b}-{MAC_TRIPLES[arch]}-install_only.tar.gz"
        if not (isinstance(r, dict) and re.fullmatch(r"[0-9a-f]{64}", str(r.get("sha256"))) and r.get("url") == url):
            raise SystemExit(f"agent/macos-runtime.json: bad entry for {arch}")
        out[arch] = {"version": v, "sha256": r["sha256"]}
    return out


def public_hex(k: Ed25519PrivateKey) -> str:
    """Return the raw Ed25519 public key of private key k as hexadecimal text."""
    return k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


CHANNELS = ("preview", "beta", "stable")  # least to most proven; a server takes its channel and anything more stable


def release_manifest(tag: str, commit: str, agent_bytes: bytes, platform_version: str, channel: str = "preview",
                     runtimes: dict | None = None, mac_runtimes: dict | None = None) -> bytes:
    """Return canonical JSON manifest bytes binding a release to its commit, agent, channel, and runtimes.

    tag must be vX.Y.Z and match platform_version; commit is a full lowercase 40-character SHA.
    agent_bytes must contain AGENT_VERSION. channel defaults to preview; runtimes is an optional
    already-validated architecture dictionary. Empty runtimes is omitted. This function
    does not validate runtime entries. Invalid release metadata raises SystemExit.
    Incompatible argument types or nonserializable runtime values can raise TypeError."""
    if channel not in CHANNELS:
        raise SystemExit(f"channel must be one of {', '.join(CHANNELS)}, not {channel!r}")
    if not re.fullmatch(r"v\d+\.\d+\.\d+", tag):
        raise SystemExit(f"release tags look like v1.2.3, not {tag!r}")
    if tag[1:] != platform_version:
        raise SystemExit(f"tag {tag} doesn't match api/pyproject.toml version {platform_version}")
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise SystemExit("commit must be a full 40-character SHA")
    m = re.search(rb'^AGENT_VERSION = "(\d+\.\d+\.\d+)"', agent_bytes, re.M)
    if not m:
        raise SystemExit("AGENT_VERSION not found in the agent")
    body = {"version": platform_version, "agent_version": m.group(1).decode(),
            "agent_sha256": hashlib.sha256(agent_bytes).hexdigest(), "commit": commit, "channel": channel}
    if runtimes:
        body["runtimes"] = runtimes
    if mac_runtimes:  # its own key: agents before 0.14.0 refuse a manifest whose runtimes name an arch they don't know
        body["mac_runtimes"] = mac_runtimes
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def main(argv=None) -> int:
    """Run keygen or sign with optional argument list argv; return 0 on success.

    argv is a list of argument strings, or None to use sys.argv[1:].
    keygen writes a private key outside the repository. sign reads NIMSTEAD_RELEASE_KEY and, once
    the agent pins an SLH-DSA key, NIMSTEAD_RELEASE_SLH_KEY; each public key must be in the parsed list.
    Invalid arguments or refused metadata
    raise SystemExit; file, key-decoding, and cryptography errors propagate."""
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    kg = sub.add_parser("keygen")
    kg.add_argument("--alg", choices=("ed25519", "slh-dsa"), default="ed25519")
    kg.add_argument("out_dir")
    sg = sub.add_parser("sign")
    sg.add_argument("--tag", required=True)
    sg.add_argument("--commit", required=True)
    sg.add_argument("--channel", default="preview", choices=CHANNELS)
    sg.add_argument("--out", required=True)
    a = ap.parse_args(argv)

    if a.cmd == "keygen":
        out = Path(a.out_dir).resolve()
        if out == ROOT or ROOT in out.parents:
            raise SystemExit("refusing to write a private key inside the repository")
        if a.alg == "slh-dsa":
            sk, pk = slhdsa.slh_keygen()
            raw, public, name, env, listed = sk, pk.hex(), "slh-release", "NIMSTEAD_RELEASE_SLH_KEY", "RELEASE_KEYS_SLH"
        else:
            k = Ed25519PrivateKey.generate()
            raw, public = k.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()), public_hex(k)
            name, env, listed = "release", "NIMSTEAD_RELEASE_KEY", "RELEASE_KEYS"
        out.mkdir(parents=True, exist_ok=True)
        path = out / f"{name}-{public[:8]}.key"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(base64.b64encode(raw).decode() + "\n")
        print(f"private key: {path}  (store it as the {env} secret or offline, then delete this file)")
        print(f"public key to pin in {listed}: {public}")
        return 0

    key_b64 = os.environ.get("NIMSTEAD_RELEASE_KEY", "").strip()
    if not key_b64:
        raise SystemExit("NIMSTEAD_RELEASE_KEY is not set")
    k = Ed25519PrivateKey.from_private_bytes(base64.b64decode(key_b64, validate=True))
    version = tomllib.loads((ROOT / "api" / "pyproject.toml").read_text())["project"]["version"]
    manifest = release_manifest(a.tag, a.commit, AGENT.read_bytes(), version, a.channel, load_runtimes(RUNTIME.read_text()),
                                load_mac_runtimes(MAC_RUNTIME.read_text()))
    if public_hex(k) not in pinned("RELEASE_KEYS"):
        raise SystemExit("this key isn't pinned in the agent's RELEASE_KEYS: agents would reject the release")
    slh_b64, slh_pinned = os.environ.get("NIMSTEAD_RELEASE_SLH_KEY", "").strip(), pinned("RELEASE_KEYS_SLH")
    slh_sk = base64.b64decode(slh_b64, validate=True) if slh_b64 else None
    if slh_pinned and not slh_sk:
        raise SystemExit("NIMSTEAD_RELEASE_SLH_KEY is not set, and the agent pins an SLH-DSA key: agents would reject the release")
    # with nothing pinned yet no agent checks it, so a secret added before the pinning release still signs
    if slh_sk and (len(slh_sk) != slhdsa.SLH_SK_BYTES or slh_pinned and slh_sk[2 * slhdsa.SLH_N:].hex() not in slh_pinned):
        raise SystemExit("NIMSTEAD_RELEASE_SLH_KEY isn't pinned in the agent's RELEASE_KEYS_SLH: agents would reject the release")
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "release.json").write_bytes(manifest)
    (out / "release.json.sig").write_text(base64.b64encode(k.sign(manifest)).decode() + "\n")
    if slh_sk:
        (out / "release.json.slh-dsa.sig").write_text(base64.b64encode(slhdsa.slh_sign(slh_sk, manifest)).decode() + "\n")
    print(manifest.decode())
    return 0


if __name__ == "__main__":
    sys.exit(main())
