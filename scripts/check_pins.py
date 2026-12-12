"""Check that the Dockerfile's Python and Node match the one file CI reads each from (tasks/spec-dependencies.md).

Dependabot bumps the Dockerfile's base images, while CI takes Python from api/.python-version and Node from web/.nvmrc.
A bump that reaches only one side fails here, naming the file to change. Run from any directory:
python scripts/check_pins.py. Uses only the Python standard library.
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PINS = (  # (image in the Dockerfile, its version file, how many leading version parts must agree)
    ("python", "api/.python-version", 2),
    ("node", "web/.nvmrc", 1),
)


def problems(root: Path) -> list[str]:
    """Return one plain-English line per mismatch between the Dockerfile and the version files under root.

    root is a repository checkout holding a Dockerfile and the files in PINS. For each image, the first
    `FROM <image>:<version>` line is compared with the file's first line, on the leading parts PINS names (3.15 for
    Python, 26 for Node). An image line that's missing counts as a problem. Reads files only; a missing version
    file raises FileNotFoundError."""
    dockerfile = (root / "Dockerfile").read_text(encoding="utf-8")
    out = []
    for image, path, parts in PINS:
        want = (root / path).read_text(encoding="utf-8").strip()
        m = re.search(rf"^FROM {image}:([0-9][0-9.]*)", dockerfile, re.M)
        if not m:
            out.append(f"Dockerfile has no FROM {image}:<version> line to compare with {path} ({want})")
            continue
        have = m.group(1)
        if have.split(".")[:parts] != want.split(".")[:parts]:
            out.append(f"Dockerfile runs {image}:{have} but {path} says {want}: change {path} (CI reads it) "
                       f"or the Dockerfile, so both match")
    return out


def main() -> int:
    """Print each problem in this checkout and return 1 if there were any, else print a one-line summary and 0."""
    found = problems(ROOT)
    for line in found:
        print(line)
    if not found:
        print("Dockerfile Python and Node match api/.python-version and web/.nvmrc")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
