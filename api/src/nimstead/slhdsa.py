"""FIPS 205 SLH-DSA-SHA2-192s, standard library only (Python 3.9+).

The hash-based half of Nimstead's composite signatures (DECISIONS 174): its security rests on SHA-2 alone, so it
stands whatever happens to elliptic curves or lattices. Pure mode with an empty context by default, the mode
OpenSSL's `pkeyutl -rawin` uses, so `openssl` checks these signatures too. Function names and docstrings follow
FIPS 205's algorithm numbers; addresses are built in their compressed 22-byte form (section 11.2) directly.

The block between the "slh-dsa verify" markers is copied unchanged into agent/nimstead_agent.py and verify_pack.py,
which must stay single files: change it here and copy it there (tests/test_slhdsa.py fails on any difference).
"""

import hashlib
import hmac
import os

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
# --- end slh-dsa verify ---


SLH_SK_BYTES = 4 * SLH_N


def _slh_wots_pkgen(hs, sk_seed, layer, tree, kp):
    """Algorithm 6 (wots_pkGen)."""
    tmp = b"".join(_slh_chain(hs, hs.f(_slh_adrs(layer, tree, 5, kp, i), sk_seed), 0, SLH_W - 1, layer, tree, kp, i)
                   for i in range(SLH_LEN))
    return hs.h(_slh_adrs(layer, tree, 1, kp), tmp)


def _slh_wots_sign(hs, m, sk_seed, layer, tree, kp):
    """Algorithm 7 (wots_sign)."""
    d = _slh_wots_digits(m)
    return b"".join(_slh_chain(hs, hs.f(_slh_adrs(layer, tree, 5, kp, i), sk_seed), 0, d[i], layer, tree, kp, i)
                    for i in range(SLH_LEN))


def _slh_xmss_node(hs, sk_seed, i, z, layer, tree):
    """Algorithm 9 (xmss_node)."""
    if z == 0:
        return _slh_wots_pkgen(hs, sk_seed, layer, tree, i)
    return hs.h(_slh_adrs(layer, tree, 2, 0, z, i), _slh_xmss_node(hs, sk_seed, 2 * i, z - 1, layer, tree)
                + _slh_xmss_node(hs, sk_seed, 2 * i + 1, z - 1, layer, tree))


def _slh_xmss_sign(hs, m, sk_seed, idx, layer, tree):
    """Algorithm 10 (xmss_sign)."""
    auth = b"".join(_slh_xmss_node(hs, sk_seed, (idx >> j) ^ 1, j, layer, tree) for j in range(SLH_HP))
    return _slh_wots_sign(hs, m, sk_seed, layer, tree, idx) + auth


def _slh_ht_sign(hs, m, sk_seed, idx_tree, idx_leaf):
    """Algorithm 12 (ht_sign)."""
    out = []
    for j in range(SLH_D):
        if j:
            idx_leaf, idx_tree = idx_tree & ((1 << SLH_HP) - 1), idx_tree >> SLH_HP
        s = _slh_xmss_sign(hs, m, sk_seed, idx_leaf, j, idx_tree)
        out.append(s)
        if j < SLH_D - 1:
            m = _slh_xmss_pk_from_sig(hs, idx_leaf, s, m, j, idx_tree)
    return b"".join(out)


def _slh_fors_node(hs, sk_seed, i, z, tree, kp):
    """Algorithm 15 (fors_node), with Algorithm 14 (fors_skGen) inline at the leaves."""
    if z == 0:
        return hs.f(_slh_adrs(0, tree, 3, kp, 0, i), hs.f(_slh_adrs(0, tree, 6, kp, 0, i), sk_seed))
    return hs.h(_slh_adrs(0, tree, 3, kp, z, i), _slh_fors_node(hs, sk_seed, 2 * i, z - 1, tree, kp)
                + _slh_fors_node(hs, sk_seed, 2 * i + 1, z - 1, tree, kp))


def _slh_fors_sign(hs, md, sk_seed, tree, kp):
    """Algorithm 16 (fors_sign)."""
    idx, out = _slh_base_2b(md, SLH_A, SLH_K), []
    for i in range(SLH_K):
        out.append(hs.f(_slh_adrs(0, tree, 6, kp, 0, (i << SLH_A) + idx[i]), sk_seed))
        out += [_slh_fors_node(hs, sk_seed, (i << (SLH_A - j)) + ((idx[i] >> j) ^ 1), j, tree, kp) for j in range(SLH_A)]
    return b"".join(out)


def slh_keygen(seed=None):
    """Algorithms 18 and 21 (slh_keygen): (sk, pk). seed is SK.seed || SK.prf || PK.seed (72 bytes) for known-answer
    tests; by default it comes from os.urandom."""
    seed = os.urandom(3 * SLH_N) if seed is None else seed
    if len(seed) != 3 * SLH_N:
        raise ValueError(f"an SLH-DSA-SHA2-192s seed is {3 * SLH_N} bytes")
    sk_seed, pk_seed = seed[:SLH_N], seed[2 * SLH_N:]
    root = _slh_xmss_node(_SlhHash(pk_seed), sk_seed, 0, SLH_HP, SLH_D - 1, 0)
    return seed + root, pk_seed + root


def slh_sign_internal(sk, m, addrnd=None):
    """Algorithm 19 (slh_sign_internal). Deterministic (opt_rand = PK.seed) unless addrnd, n bytes, is given."""
    if len(sk) != SLH_SK_BYTES or (addrnd is not None and len(addrnd) != SLH_N):
        raise ValueError("malformed SLH-DSA-SHA2-192s private key or randomness")
    sk_seed, sk_prf, pk_seed, pk_root = (sk[i * SLH_N:(i + 1) * SLH_N] for i in range(4))
    hs = _SlhHash(pk_seed)
    r = hmac.new(sk_prf, (pk_seed if addrnd is None else addrnd) + m, hashlib.sha512).digest()[:SLH_N]  # PRF_msg
    md, idx_tree, idx_leaf = _slh_digest(r, pk_seed, pk_root, m)
    fors = _slh_fors_sign(hs, md, sk_seed, idx_tree, idx_leaf)
    pk_fors = _slh_fors_pk_from_sig(hs, fors, md, idx_tree, idx_leaf)
    return r + fors + _slh_ht_sign(hs, pk_fors, sk_seed, idx_tree, idx_leaf)


def slh_sign(sk, msg, ctx=b"", addrnd=None):
    """Algorithm 22 (slh_sign, pure). Deterministic unless addrnd is given; ValueError on a malformed key or a
    context over 255 bytes."""
    if len(ctx) > 255:
        raise ValueError("an SLH-DSA context is at most 255 bytes")
    return slh_sign_internal(sk, bytes((0, len(ctx))) + ctx + msg, addrnd)


# SubjectPublicKeyInfo for id-slh-dsa-sha2-192s (2.16.840.1.101.3.4.3.22, no parameters), so `openssl` reads the key
_SPKI_PREFIX = bytes.fromhex("3040300b0609608648016503040316033100")


def public_pem(pk: bytes) -> bytes:
    """PEM SubjectPublicKeyInfo for a 48-byte SLH-DSA-SHA2-192s public key."""
    import base64
    if len(pk) != SLH_PK_BYTES:
        raise ValueError("an SLH-DSA-SHA2-192s public key is 48 bytes")
    b64 = base64.b64encode(_SPKI_PREFIX + pk).decode()
    return ("-----BEGIN PUBLIC KEY-----\n" + "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64))
            + "\n-----END PUBLIC KEY-----\n").encode()


def public_from_pem(pem: bytes) -> bytes:
    """The 48-byte key inside a PEM from public_pem (or OpenSSL's); ValueError for anything else."""
    import base64
    body = b"".join(ln.strip() for ln in pem.strip().splitlines()[1:-1])
    der = base64.b64decode(body, validate=True)
    if len(der) != len(_SPKI_PREFIX) + SLH_PK_BYTES or not der.startswith(_SPKI_PREFIX):
        raise ValueError("not an SLH-DSA-SHA2-192s public key")
    return der[len(_SPKI_PREFIX):]
