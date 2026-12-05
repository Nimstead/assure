"""Verify a Nimstead evidence pack offline.

Served by the Nimstead server at /api/evidence/verify.py, with its SHA-256 published next to the key fingerprint;
never run a copy that came inside a pack. Needs Python 3.9+ and `cryptography`.
Usage: python verify.py pack.json pack.sig public_key.pem --expect-fingerprint SHA256HEX
       [--slh-sig pack.slh-dsa.sig --slh-key public_key_slh-dsa.pem]   (format 2 packs: both are required)
The fingerprint must come from Nimstead out of band; without it, a forger could re-sign with their own key.
Checks: (1) the Ed25519 signature over pack.json and, for a format 2 pack, the SLH-DSA-SHA2-192s one too (DECISIONS
174: a hash-based signature a quantum computer can't forge), (2) every ledger entry's hash,
(3) entries link to each other by prev_hash with no gaps, (4) signed off-database checkpoints agree, and none is past
the chain head (entries removed from the end).
"""

import base64
import hashlib
import json
import sys

from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_public_key

COMPOSITE = "nimstead-evidence/2"  # signed with Ed25519 and SLH-DSA-SHA2-192s; nimstead-evidence/1 is Ed25519 only

# --- slh-dsa verify (copied from api/src/nimstead/slhdsa.py: change it there, a test keeps the copies identical) ---
SLH_N, SLH_H, SLH_D, SLH_HP, SLH_A, SLH_K, SLH_W, SLH_M = 24, 63, 7, 9, 14, 17, 16, 39  # FIPS 205 Table 2, SHA2-192s
SLH_LEN1, SLH_LEN2, SLH_LEN = 48, 3, 51  # WOTS+ chains: 8n/lg_w message digits and 3 checksum digits
SLH_PK_BYTES = 2 * SLH_N
SLH_SIG_BYTES = (1 + SLH_K * (1 + SLH_A) + SLH_H + SLH_D * SLH_LEN) * SLH_N  # 16,224


class _SlhHash:
    """F, H, T_l and PRF of FIPS 205 section 11.2.2 (security categories 3 and 5), keyed by PK.seed.

    The padded PK.seed is exactly one SHA-256 or SHA-512 block, so its state is computed once and copied."""

    def __init__(self, pk_seed):
        self.s256 = hashlib.sha256(pk_seed + bytes(64 - SLH_N))
        self.s512 = hashlib.sha512(pk_seed + bytes(128 - SLH_N))

    def f(self, adrs, m):
        """F, and PRF when m is SK.seed: SHA-256."""
        h = self.s256.copy()
        h.update(adrs + m)
        return h.digest()[:SLH_N]

    def h(self, adrs, m):
        """H and T_l: SHA-512."""
        h = self.s512.copy()
        h.update(adrs + m)
        return h.digest()[:SLH_N]


def _slh_adrs(layer, tree, typ, kp=0, c=0, i=0):
    """Compressed address ADRSc: layer, tree, type, key pair, chain or tree height, hash or tree index."""
    return (bytes((layer,)) + tree.to_bytes(8, "big") + bytes((typ,))
            + kp.to_bytes(4, "big") + c.to_bytes(4, "big") + i.to_bytes(4, "big"))


def _slh_base_2b(x, b, out_len):
    """Algorithm 4 (base_2b): the first out_len b-bit digits of x, most significant first."""
    out, i, bits, total = [], 0, 0, 0
    for _ in range(out_len):
        while bits < b:
            total, i, bits = (total << 8) | x[i], i + 1, bits + 8
        bits -= b
        out.append((total >> bits) & ((1 << b) - 1))
    return out


def _slh_wots_digits(m):
    """Algorithm 7 lines 1-9: the message digits followed by the checksum digits."""
    msg = _slh_base_2b(m, 4, SLH_LEN1)
    csum = sum(SLH_W - 1 - v for v in msg) << 4  # (8 - (len2 * lg_w) % 8) % 8 = 4
    return msg + _slh_base_2b(csum.to_bytes(2, "big"), 4, SLH_LEN2)


def _slh_chain(hs, x, start, steps, layer, tree, kp, c):
    """Algorithm 5 (chain)."""
    for j in range(start, start + steps):
        x = hs.f(_slh_adrs(layer, tree, 0, kp, c, j), x)
    return x


def _slh_wots_pk_from_sig(hs, sig, m, layer, tree, kp):
    """Algorithm 8 (wots_pkFromSig)."""
    d = _slh_wots_digits(m)
    tmp = b"".join(_slh_chain(hs, sig[i * SLH_N:(i + 1) * SLH_N], d[i], SLH_W - 1 - d[i], layer, tree, kp, i)
                   for i in range(SLH_LEN))
    return hs.h(_slh_adrs(layer, tree, 1, kp), tmp)


def _slh_xmss_pk_from_sig(hs, idx, sig, m, layer, tree):
    """Algorithm 11 (xmss_pkFromSig)."""
    node = _slh_wots_pk_from_sig(hs, sig[:SLH_LEN * SLH_N], m, layer, tree, idx)
    auth = sig[SLH_LEN * SLH_N:]
    for k in range(SLH_HP):
        a = auth[k * SLH_N:(k + 1) * SLH_N]
        node = hs.h(_slh_adrs(layer, tree, 2, 0, k + 1, idx >> (k + 1)), node + a if (idx >> k) & 1 == 0 else a + node)
    return node


def _slh_ht_verify(hs, m, sig, idx_tree, idx_leaf, pk_root):
    """Algorithm 13 (ht_verify)."""
    xl = (SLH_LEN + SLH_HP) * SLH_N
    node = _slh_xmss_pk_from_sig(hs, idx_leaf, sig[:xl], m, 0, idx_tree)
    for j in range(1, SLH_D):
        idx_leaf, idx_tree = idx_tree & ((1 << SLH_HP) - 1), idx_tree >> SLH_HP
        node = _slh_xmss_pk_from_sig(hs, idx_leaf, sig[j * xl:(j + 1) * xl], node, j, idx_tree)
    return node == pk_root


def _slh_fors_pk_from_sig(hs, sig, md, tree, kp):
    """Algorithm 17 (fors_pkFromSig)."""
    idx, roots, part = _slh_base_2b(md, SLH_A, SLH_K), [], (SLH_A + 1) * SLH_N
    for i in range(SLH_K):
        s = sig[i * part:(i + 1) * part]
        t = (i << SLH_A) + idx[i]
        node = hs.f(_slh_adrs(0, tree, 3, kp, 0, t), s[:SLH_N])
        for j in range(SLH_A):
            a = s[(j + 1) * SLH_N:(j + 2) * SLH_N]
            node = hs.h(_slh_adrs(0, tree, 3, kp, j + 1, t >> 1), node + a if t & 1 == 0 else a + node)
            t >>= 1
        roots.append(node)
    return hs.h(_slh_adrs(0, tree, 4, kp), b"".join(roots))


def _slh_digest(r, pk_seed, pk_root, m):
    """H_msg (section 11.2.2, MGF1-SHA-512) split as Algorithm 19 lines 7-12: (md, idx_tree, idx_leaf)."""
    seed = r + pk_seed + hashlib.sha512(r + pk_seed + pk_root + m).digest()
    d = hashlib.sha512(seed + bytes(4)).digest()[:SLH_M]  # one MGF1 block covers m = 39 bytes
    md_len, tree_len = (SLH_K * SLH_A + 7) // 8, (SLH_H - SLH_HP + 7) // 8
    idx_tree = int.from_bytes(d[md_len:md_len + tree_len], "big") & ((1 << (SLH_H - SLH_HP)) - 1)
    idx_leaf = int.from_bytes(d[md_len + tree_len:], "big") & ((1 << SLH_HP) - 1)
    return d[:md_len], idx_tree, idx_leaf


def slh_verify_internal(pk, m, sig):
    """Algorithm 20 (slh_verify_internal); False on any malformed input."""
    if not (isinstance(pk, bytes) and isinstance(m, bytes) and isinstance(sig, bytes)
            and len(pk) == SLH_PK_BYTES and len(sig) == SLH_SIG_BYTES):
        return False
    pk_seed, pk_root = pk[:SLH_N], pk[SLH_N:]
    hs, fl = _SlhHash(pk_seed), SLH_K * (SLH_A + 1) * SLH_N
    md, idx_tree, idx_leaf = _slh_digest(sig[:SLH_N], pk_seed, pk_root, m)
    pk_fors = _slh_fors_pk_from_sig(hs, sig[SLH_N:SLH_N + fl], md, idx_tree, idx_leaf)
    return _slh_ht_verify(hs, pk_fors, sig[SLH_N + fl:], idx_tree, idx_leaf, pk_root)


def slh_verify(pk, msg, sig, ctx=b""):
    """Algorithm 24 (slh_verify, pure); False on any malformed input, a context over 255 bytes included."""
    if not (isinstance(msg, bytes) and isinstance(ctx, bytes) and len(ctx) <= 255):
        return False
    return slh_verify_internal(pk, bytes((0, len(ctx))) + ctx + msg, sig)


# SubjectPublicKeyInfo for id-slh-dsa-sha2-192s (2.16.840.1.101.3.4.3.22, no parameters), so `openssl` reads the key
_SPKI_PREFIX = bytes.fromhex("3040300b0609608648016503040316033100")


def public_from_pem(pem):
    """The 48-byte key inside an SLH-DSA-SHA2-192s PEM SubjectPublicKeyInfo; ValueError for anything else."""
    import base64
    body = b"".join(ln.strip() for ln in pem.strip().splitlines()[1:-1])
    der = base64.b64decode(body, validate=True)
    if len(der) != len(_SPKI_PREFIX) + SLH_PK_BYTES or not der.startswith(_SPKI_PREFIX):
        raise ValueError("not an SLH-DSA-SHA2-192s public key")
    return der[len(_SPKI_PREFIX):]


# --- end slh-dsa verify ---


def canonical(obj) -> bytes:
    """Return deterministic UTF-8 JSON bytes for a JSON-serializable obj.

    Keys are sorted, separators are compact, and non-ASCII characters remain literal.
    Unsupported objects raise TypeError."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def entry_hash(e: dict) -> str:
    """Return the SHA-256 hex hash of the canonical signed fields in ledger dictionary e.

    Requires seq, ts, kind, subject, data, and prev_hash; missing fields raise KeyError."""
    body = {k: e[k] for k in ("seq", "ts", "kind", "subject", "data", "prev_hash")}
    return hashlib.sha256(canonical(body)).hexdigest()


def fingerprint(pubkey_pem: bytes, slh_pem=None) -> str:
    """Return the SHA-256 hex digest of the raw Ed25519 public key in pubkey_pem, followed by the raw SLH-DSA key in
    slh_pem when given: one value pins both keys of a composite signature.

    Invalid PEM raises a cryptography error or ValueError."""
    raw = load_pem_public_key(pubkey_pem).public_bytes(Encoding.Raw, PublicFormat.Raw)
    return hashlib.sha256(raw + (public_from_pem(slh_pem) if slh_pem else b"")).hexdigest()


def checkpoint_signed(key, cp: dict, slh_pks=()) -> bool:
    """Return whether public key key signed checkpoint cp and, when cp carries an slh_sig, whether one of slh_pks (raw
    48-byte SLH-DSA keys) signed it too; a bad signature or malformed cp returns False."""
    try:
        body = canonical({k: cp[k] for k in ("org_id", "seq", "hash", "ts")})
        key.verify(base64.b64decode(cp["sig"]), body)
        if "slh_sig" in cp:
            slh_sig = base64.b64decode(cp["slh_sig"], validate=True)
            return any(slh_verify(pk, body, slh_sig) for pk in slh_pks)
        return True
    except Exception:
        return False


def unsigned_days(checkpoints: list) -> list:
    """Return problems for UTC days that lost their SLH-DSA signatures: once one checkpoint carries one, every later
    day with checkpoints must have one that does (the server co-signs the first it writes each day, and a later one
    if an older server wrote that day's first)."""
    days, on = {}, False
    for cp in checkpoints:
        on = on or "slh_sig" in cp
        if on:
            d = str(cp.get("ts", ""))[:10]
            days[d] = days.get(d, False) or "slh_sig" in cp
    return [f"checkpoints of {d}: none has an SLH-DSA signature (removed)" for d, signed in days.items() if not signed]


def chain_problems(entries: list) -> list:
    """Return hash and link problems for ordered ledger entry dictionaries; [] means each hashes right and follows the last.

    Checks links between the given entries only, not what came before them. Missing fields raise KeyError."""
    problems, prev = [], None
    for e in entries:
        if entry_hash(e) != e["hash"]:
            problems.append(f"ledger entry {e['seq']}: hash mismatch (entry altered)")
        if prev is not None and (e["seq"] != prev["seq"] + 1 or e["prev_hash"] != prev["hash"]):
            problems.append(f"ledger entry {e['seq']}: chain broken (entry missing or reordered)")
        prev = e
    return problems


def verify(pack_bytes: bytes, sig_b64: str, pubkey_pem: bytes, expect_fingerprint=None, slh_sig_b64=None, slh_pem=None) -> list:
    """Return a list of signature, fingerprint, ledger, and checkpoint problems; [] means verification passed.

    pack_bytes is the exact signed JSON; sig_b64 is its base64 signature string; pubkey_pem is
    the PEM public key. expect_fingerprint is the independently trusted SHA-256 hex string.
    slh_sig_b64 and slh_pem are pack.slh-dsa.sig and public_key_slh-dsa.pem: a format 2 pack needs both, and once
    either is given the SLH-DSA signature must verify whatever the pack's format says (the fingerprint then pins both
    keys, so a forged format 1 pack can't borrow the pair's fingerprint).
    An absent fingerprint is a problem. Malformed JSON, missing fields, or an invalid key can
    raise decoding, KeyError, or cryptography exceptions instead of returning a problem list."""
    problems = []
    pack = json.loads(pack_bytes)
    slh_pks, slh_ok = [], False
    if pack.get("format") == COMPOSITE or slh_sig_b64 or slh_pem:
        try:
            slh_pks = [public_from_pem(slh_pem)] if slh_pem else []
        except ValueError:
            slh_pem = None
        if not (slh_sig_b64 and slh_pem):
            problems.append("this pack is signed with SLH-DSA too: give --slh-sig pack.slh-dsa.sig --slh-key public_key_slh-dsa.pem")
            slh_pem = None
        else:
            try:
                ok = slh_verify(slh_pks[0], pack_bytes, base64.b64decode(slh_sig_b64.strip(), validate=True))
            except ValueError:
                ok = False
            if not ok:
                problems.append("SLH-DSA signature does not match pack contents or key")
            slh_ok = ok
    if expect_fingerprint is None:
        problems.append("no trusted key fingerprint given (--expect-fingerprint); a signature proves nothing on its own")
    elif fingerprint(pubkey_pem, slh_pem) != expect_fingerprint.strip().lower():
        problems.append("public key is not the trusted Nimstead key (fingerprint mismatch)")
    try:
        load_pem_public_key(pubkey_pem).verify(base64.b64decode(sig_b64), pack_bytes)
    except Exception:
        problems.append("signature does not match pack contents or key")
    entries = pack["ledger"]["entries"]
    problems += chain_problems(entries)
    if entries and entries[-1]["hash"] != pack["ledger"]["head_hash"]:
        problems.append("ledger head hash mismatch")
    # signed off-database checkpoints must agree with any entry they cover
    in_pack = {e["seq"]: e["hash"] for e in pack["ledger"]["entries"]}
    # older checkpoints may be signed by keys rotated out since; the pack lists them under its own signature
    cp_keys = [load_pem_public_key(pubkey_pem)] + [load_pem_public_key(p.encode()) for p in pack.get("earlier_keys", [])]
    # SLH-DSA keys rotated out likewise, but only under a pack SLH-DSA signature that verified (else a forger lists them)
    cp_slh = slh_pks + [public_from_pem(p.encode()) for p in pack.get("earlier_slh_keys", [])] if slh_ok else slh_pks
    head_seq = (pack["ledger"].get("chain_head") or {}).get("seq")
    problems += unsigned_days(pack["ledger"].get("checkpoints", []))
    for cp in pack["ledger"].get("checkpoints", []):
        if not any(checkpoint_signed(k, cp, cp_slh) for k in cp_keys):
            problems.append(f"checkpoint at seq {cp.get('seq')}: bad signature")
            continue
        if head_seq is not None and cp["seq"] > head_seq:  # the server signed the checkpoint, so that entry existed
            problems.append(f"checkpoint at seq {cp['seq']} is past the ledger's head (seq {head_seq}): newer entries were removed")
        if cp["seq"] in in_pack and in_pack[cp["seq"]] != cp["hash"]:
            problems.append(f"checkpoint at seq {cp['seq']}: ledger entry differs (history rewritten)")
    return problems


if __name__ == "__main__":
    def opt(name):
        if name not in sys.argv:
            return None
        if sys.argv.index(name) + 1 >= len(sys.argv):
            print(f"{name} needs a value", file=sys.stderr)
            sys.exit(2)  # a usage error, as argparse exits
        return sys.argv[sys.argv.index(name) + 1]

    def read(path, mode="rb"):
        if path is None:
            return None
        with open(path, mode) as f:
            return f.read()

    pack_path, sig_path, key_path = sys.argv[1:4]
    slh_sig_path, slh_key_path, expect = opt("--slh-sig"), opt("--slh-key"), opt("--expect-fingerprint")  # usage first
    pack_bytes, key = read(pack_path), read(key_path)
    sig, slh_sig = read(sig_path, "r").strip(), read(slh_sig_path, "r")
    issues = verify(pack_bytes, sig, key, expect, slh_sig, read(slh_key_path))
    for i in issues:
        print("FAIL:", i)
    if not issues:
        p = json.loads(pack_bytes)
        print(f"Organisation: {p.get('organisation')} (id {p.get('organisation_id')}, created {p.get('organisation_created')})")
        print("Verified domains:", ", ".join(p.get("verified_domains") or []) or "none: the name above is self-declared")
        print("Signed with Ed25519 and SLH-DSA-SHA2-192s (quantum-safe)" if p.get("format") == COMPOSITE
              else "Signed with Ed25519 only (not quantum-safe)")
    print("OK: signature valid, ledger chain intact" if not issues else f"{len(issues)} problem(s) found")
    sys.exit(1 if issues else 0)
