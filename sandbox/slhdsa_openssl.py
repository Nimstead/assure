"""Cross-check api/src/nimstead/slhdsa.py against OpenSSL 3.5+ in both directions, and time it.

Usage: python sandbox/slhdsa_openssl.py [COUNT]   (needs `openssl` 3.5 or later on PATH)
Ours signs, OpenSSL verifies with our PEM; OpenSSL signs with its own key, ours verifies with the key from its PEM.
"""

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "api" / "src"))
from nimstead import slhdsa  # noqa: E402


def openssl(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["openssl", *args], capture_output=True, check=False)


def main(count: int) -> dict:
    v = openssl("version").stdout.decode().strip()
    out = {"openssl": v, "count": count, "ours_to_openssl": 0, "openssl_to_ours": 0, "failures": []}
    with tempfile.TemporaryDirectory() as d:
        p = Path(d)
        t = time.perf_counter()
        sk, pk = slhdsa.slh_keygen()
        out["keygen_s"] = round(time.perf_counter() - t, 2)
        (p / "ours.pem").write_bytes(slhdsa.public_pem(pk))
        if openssl("genpkey", "-algorithm", "SLH-DSA-SHA2-192s", "-out", str(p / "k.pem")).returncode:
            raise SystemExit(f"{v} can't make SLH-DSA-SHA2-192s keys (3.5 or later is needed)")
        openssl("pkey", "-in", str(p / "k.pem"), "-pubout", "-out", str(p / "theirs.pem"))
        theirs = slhdsa.public_from_pem((p / "theirs.pem").read_bytes())
        signs, verifies = [], []
        for i in range(count):
            msg = os.urandom(1 + i % 97 * 13)  # 1 to 1,249 bytes: `openssl pkeyutl` can't read an empty file
            (p / "m").write_bytes(msg)
            t = time.perf_counter()
            sig = slhdsa.slh_sign(sk, msg)
            signs.append(time.perf_counter() - t)
            (p / "s").write_bytes(sig)
            r = openssl("pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", str(p / "ours.pem"), "-in", str(p / "m"),
                        "-sigfile", str(p / "s"))
            out["ours_to_openssl"] += r.returncode == 0
            if r.returncode:
                out["failures"].append(f"openssl refused our signature {i}: {r.stdout.decode()} {r.stderr.decode()}")
            openssl("pkeyutl", "-sign", "-rawin", "-inkey", str(p / "k.pem"), "-in", str(p / "m"), "-out", str(p / "s2"))
            t = time.perf_counter()
            ok = slhdsa.slh_verify(theirs, msg, (p / "s2").read_bytes())
            verifies.append(time.perf_counter() - t)
            out["openssl_to_ours"] += ok
            if not ok:
                out["failures"].append(f"we refused OpenSSL's signature {i}")
        out["sign_s"] = {"min": round(min(signs), 2), "max": round(max(signs), 2), "mean": round(sum(signs) / count, 2)}
        out["verify_ms"] = {"min": round(min(verifies) * 1000, 1), "max": round(max(verifies) * 1000, 1),
                            "mean": round(sum(verifies) / count * 1000, 1)}
        out["python"] = sys.version.split()[0]
    return out


if __name__ == "__main__":
    res = main(int(sys.argv[1]) if len(sys.argv) > 1 else 100)
    print(json.dumps(res, indent=2))
    sys.exit(1 if res["failures"] or res["ours_to_openssl"] != res["count"] or res["openssl_to_ours"] != res["count"] else 0)
