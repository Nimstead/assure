"""FIPS 205 SLH-DSA-SHA2-192s (nimstead.slhdsa) against NIST's ACVP vectors, hostile input and its embedded copies."""

import base64
import json
import re
from pathlib import Path

import pytest

from nimstead import slhdsa

ROOT = Path(__file__).resolve().parents[2]
ACVP = json.loads((Path(__file__).parent / "fixtures" / "slhdsa" / "acvp-sha2-192s.json").read_text())
H = bytes.fromhex
BLOCK = re.compile(r"# --- slh-dsa verify \(copied from api/src/nimstead/slhdsa\.py.*?# --- end slh-dsa verify ---", re.S)
COPIES = ["agent/nimstead_agent.py", "api/src/nimstead/verify_pack.py"]  # files that embed the verify block; each must match slhdsa.py byte for byte


@pytest.fixture(scope="module")
def keypair():
    return slhdsa.slh_keygen(bytes(range(72)))


@pytest.fixture(scope="module")
def signed(keypair):
    msg = b"release.json bytes"
    return msg, slhdsa.slh_sign(keypair[0], msg)


def test_sizes():
    assert (slhdsa.SLH_PK_BYTES, slhdsa.SLH_SK_BYTES, slhdsa.SLH_SIG_BYTES) == (48, 96, 16224)  # FIPS 205 Table 2


@pytest.mark.parametrize("t", ACVP["keyGen"], ids=lambda t: f"tc{t['tcId']}")
def test_acvp_keygen(t):
    sk, pk = slhdsa.slh_keygen(H(t["skSeed"]) + H(t["skPrf"]) + H(t["pkSeed"]))
    assert (sk.hex().upper(), pk.hex().upper()) == (t["sk"].upper(), t["pk"].upper())


@pytest.mark.parametrize("t", ACVP["sigGen"], ids=lambda t: f"tg{t['tgId']}-tc{t['tcId']}")
def test_acvp_siggen(t):
    rnd = H(t["additionalRandomness"]) if t["additionalRandomness"] else None
    if t["interface"] == "internal":
        sig = slhdsa.slh_sign_internal(H(t["sk"]), H(t["message"]), rnd)
    else:
        sig = slhdsa.slh_sign(H(t["sk"]), H(t["message"]), H(t["context"]), rnd)
    assert sig.hex().upper() == t["signature"].upper()


@pytest.mark.parametrize("t", ACVP["sigVer"], ids=lambda t: f"tg{t['tgId']}-tc{t['tcId']}")
def test_acvp_sigver(t):
    if t["interface"] == "internal":
        got = slhdsa.slh_verify_internal(H(t["pk"]), H(t["message"]), H(t["signature"]))
    else:
        got = slhdsa.slh_verify(H(t["pk"]), H(t["message"]), H(t["signature"]), H(t["context"]))
    assert got is t["testPassed"], t["reason"]


def test_round_trip_and_determinism(keypair, signed):
    msg, sig = signed
    assert slhdsa.slh_verify(keypair[1], msg, sig)
    assert slhdsa.slh_sign(keypair[0], msg) == sig  # deterministic: opt_rand = PK.seed


def test_every_part_of_the_signature_matters(keypair, signed):
    """A flipped bit in R, every FORS tree and every hypertree layer, and in the key and message, is refused."""
    msg, sig = signed
    pk = keypair[1]
    n = slhdsa.SLH_N
    fors_end = n + slhdsa.SLH_K * (slhdsa.SLH_A + 1) * n
    xl = (slhdsa.SLH_LEN + slhdsa.SLH_HP) * n
    spots = list(range(n)) + list(range(n, fors_end, (slhdsa.SLH_A + 1) * n // 3))  # all of R, three per FORS tree
    spots += [fors_end + j * xl + off for j in range(slhdsa.SLH_D) for off in (0, xl // 2, xl - 1)]  # three per layer
    spots.append(len(sig) - 1)
    for i in spots:
        for bit in (0, 7):
            bad = bytearray(sig)
            bad[i] ^= 1 << bit
            assert not slhdsa.slh_verify(pk, msg, bytes(bad)), (i, bit)
    for i in range(len(pk)):
        bad = bytearray(pk)
        bad[i] ^= 1
        assert not slhdsa.slh_verify(bytes(bad), msg, sig), i
    assert not slhdsa.slh_verify(pk, msg + b"\x00", sig)
    assert not slhdsa.slh_verify(pk, msg[:-1], sig)
    assert not slhdsa.slh_verify(pk, msg, sig, b"a context")


def test_malformed_input_is_refused_not_raised(keypair, signed):
    msg, sig = signed
    pk = keypair[1]
    for bad_pk, bad_msg, bad_sig, ctx in [
        (pk, msg, sig[:-1], b""), (pk, msg, sig + b"\x00", b""), (pk, msg, b"", b""), (pk[:-1], msg, sig, b""),
        (pk + b"\x00", msg, sig, b""), (pk.hex(), msg, sig, b""), (pk, msg.decode(), sig, b""), (pk, msg, bytearray(sig), b""),
        (None, msg, sig, b""), (pk, msg, sig, b"x" * 256), (pk, msg, sig, "ctx"),
    ]:
        assert slhdsa.slh_verify(bad_pk, bad_msg, bad_sig, ctx) is False


def test_signing_refuses_malformed_keys_and_contexts(keypair):
    with pytest.raises(ValueError):
        slhdsa.slh_sign(keypair[0][:-1], b"m")
    with pytest.raises(ValueError):
        slhdsa.slh_sign(keypair[0], b"m", b"x" * 256)
    with pytest.raises(ValueError):
        slhdsa.slh_sign(keypair[0], b"m", addrnd=b"short")
    with pytest.raises(ValueError):
        slhdsa.slh_keygen(b"too short")


def test_pem_round_trip_and_refusals(keypair):
    pem = slhdsa.public_pem(keypair[1])
    assert pem.startswith(b"-----BEGIN PUBLIC KEY-----\n") and slhdsa.public_from_pem(pem) == keypair[1]
    ed25519 = b"-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=\n-----END PUBLIC KEY-----\n"
    with pytest.raises(ValueError):
        slhdsa.public_from_pem(ed25519)
    # the same length but another algorithm's identifier (id-slh-dsa-sha2-192f, ...3.4.3.23): never read as 192s
    der = base64.b64decode(b"".join(pem.splitlines()[1:-1]))
    fast = b"-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(der[:14] + b"\x17" + der[15:]) + b"\n-----END PUBLIC KEY-----\n"
    with pytest.raises(ValueError):
        slhdsa.public_from_pem(fast)
    with pytest.raises(ValueError):
        slhdsa.public_pem(keypair[1][:-1])


def test_embedded_copies_match():
    canonical = BLOCK.search((ROOT / "api/src/nimstead/slhdsa.py").read_text(encoding="utf-8")).group(0)
    for rel in COPIES:
        m = BLOCK.search((ROOT / rel).read_text(encoding="utf-8"))
        assert m and m.group(0) == canonical, f"{rel}: the slh-dsa verify block differs from api/src/nimstead/slhdsa.py"
