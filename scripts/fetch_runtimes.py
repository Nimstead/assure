"""Download the agent's pinned runtimes and check each SHA-256 (release workflow, plan decision 9; tasks/plan-macos.md).

  fetch_runtimes.py OUT_DIR    # writes OUT_DIR/python-embed-<arch>.zip (Windows) and OUT_DIR/python-darwin-<arch>.tar.gz
                               # (Mac), exits non-zero on any mismatch

Stdlib only: it runs on the runner's own Python in a job that never sees the signing key.
"""

import hashlib
import json
import sys
import urllib.request
from pathlib import Path

PINNED = Path(__file__).resolve().parents[1] / "agent" / "windows-runtime.json"
MAC_PINNED = Path(__file__).resolve().parents[1] / "agent" / "macos-runtime.json"
SOURCES = ((PINNED, "https://www.python.org/ftp/python/", "python-embed-{}.zip"),
           (MAC_PINNED, "https://github.com/astral-sh/python-build-standalone/releases/download/", "python-darwin-{}.tar.gz"))


def main(out: str) -> int:
    """Download every pinned runtime (Windows zips from python.org, Mac tarballs from python-build-standalone) into
    directory string out; return 0 after all hashes match.

    Each initial URL must start with its source's prefix; urllib follows redirects without re-checking the final origin.
    Bodies are read whole (timeout 120 s), hashed, then written as python-embed-ARCH.zip or python-darwin-ARCH.tar.gz,
    overwriting, not atomically. A prefix or hash mismatch raises SystemExit and leaves that file untouched; earlier
    writes remain. JSON, network and filesystem errors propagate. The CLI needs its first positional argument."""
    Path(out).mkdir(parents=True, exist_ok=True)
    for pinned, prefix, name in SOURCES:
        for arch, r in sorted(json.loads(pinned.read_text())["runtimes"].items()):
            if not r["url"].startswith(prefix):
                raise SystemExit(f"{arch}: runtime must come from {prefix}")
            with urllib.request.urlopen(r["url"], timeout=120) as resp:  # noqa: S310 - initial URL prefix checked above
                body = resp.read()
            got = hashlib.sha256(body).hexdigest()
            if got != r["sha256"]:
                raise SystemExit(f"{arch}: {r['url']} has SHA-256 {got}, pinned {r['sha256']}")
            (Path(out) / name.format(arch)).write_bytes(body)
            print(f"{name.format(arch)}: {got} ok")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
