"""Vault transit key storage against a fake transit engine (real Vault + MinIO: sandbox/keystore.py)."""

import base64
import io
import json
import zipfile

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from nimstead import evidence, keys, slhdsa, sso
from nimstead.verify_pack import fingerprint, verify


class FakeTransit:
    def __init__(self):
        self.keys, self.eds, self.floor = {}, [Ed25519PrivateKey.generate()], 1
        self.calls = []
        # an Enterprise transit slh-dsa key, when set: (private key, public_key encoding, signing context)
        self.slh, self.slh_encoding, self.slh_ctx, self.slh_status = None, "raw", b"", 200
        self.slh_old, self.slh_floor = [], 1  # versions rotated out, oldest first; self.slh signs. Its min_decryption_version

    def __call__(self, req: httpx.Request) -> httpx.Response:
        path = req.url.path.removeprefix("/v1/transit/")
        self.calls.append((req.method, path))
        body = json.loads(req.content) if req.content else {}
        if path == "keys/nimstead-evidence-slh":
            if self.slh_status != 200:
                return httpx.Response(self.slh_status, json={"errors": ["permission denied"]})
            if not self.slh:
                return httpx.Response(404, json={"errors": []})
            def shown(sk):
                pk = sk[2 * slhdsa.SLH_N:]
                return {"raw": base64.b64encode(pk).decode(), "pem": slhdsa.public_pem(pk).decode(),
                        "der": base64.b64encode(slhdsa._SPKI_PREFIX + pk).decode()}[self.slh_encoding]
            versions = {str(i): {"public_key": shown(sk)} for i, sk in enumerate([*self.slh_old, self.slh], 1)}
            return httpx.Response(200, json={"data": {"type": "slh-dsa", "parameter_set": "slh-dsa-sha2-192s",
                                                      "keys": versions, "min_decryption_version": self.slh_floor}})
        if path == "sign/nimstead-evidence-slh":
            sig = slhdsa.slh_sign(self.slh, base64.b64decode(body["input"]), self.slh_ctx)
            return httpx.Response(200, json={"data": {"signature": "vault:v1:" + base64.b64encode(sig).decode()}})
        if path.startswith("keys/"):
            name = path.split("/", 1)[1]
            if req.method == "POST":
                self.keys[name] = body["type"]
                return httpx.Response(204)
            if name not in self.keys:
                return httpx.Response(404, json={"errors": []})
            versions = {str(i): {"public_key": base64.b64encode(k.public_key().public_bytes_raw()).decode()} for i, k in enumerate(self.eds, 1)}
            return httpx.Response(200, json={"data": {"keys": versions, "min_decryption_version": self.floor}})
        if path.startswith("sign/"):
            sig = self.eds[-1].sign(base64.b64decode(body["input"]))
            return httpx.Response(200, json={"data": {"signature": "vault:v1:" + base64.b64encode(sig).decode()}})
        if path.startswith("encrypt/"):
            return httpx.Response(200, json={"data": {"ciphertext": "vault:v1:" + body["plaintext"][::-1]}})
        if path.startswith("decrypt/"):
            return httpx.Response(200, json={"data": {"plaintext": body["ciphertext"].removeprefix("vault:v1:")[::-1]}})
        if path.startswith("hmac/"):
            return httpx.Response(200, json={"data": {"hmac": "vault:v1:" + body["input"]}})
        return httpx.Response(404)


@pytest.fixture
def transit(monkeypatch):
    monkeypatch.setenv("NIMSTEAD_VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("NIMSTEAD_VAULT_TOKEN", "t")
    fake = FakeTransit()
    keys.vault.cache_clear()
    monkeypatch.setattr(keys, "Vault", lambda: keys.__dict__["_RealVault"](httpx.Client(transport=httpx.MockTransport(fake))))
    yield fake
    keys.vault.cache_clear()


keys._RealVault = keys.Vault  # the fixture swaps the constructor, keeping the real class


def test_vault_creates_keys_and_signs_packs_that_verify_offline(env, transit):
    from test_evidence import setup_flow
    c, _ = setup_flow(env)
    z = zipfile.ZipFile(io.BytesIO(c.get("/api/evidence/pack").content))
    assert transit.keys == {"nimstead-evidence": "ed25519", "nimstead-secrets": "aes256-gcm96"}
    pem = z.read("public_key.pem")
    fp = c.get("/api/evidence/public-key").json()["fingerprint_sha256"]
    assert fp == fingerprint(pem)
    assert verify(z.read("pack.json"), z.read("pack.sig").decode(), pem, fp) == []
    assert ("POST", "sign/nimstead-evidence") in transit.calls  # signed in Vault, no local key file
    assert not evidence.KEY_FILE.exists()


def test_vault_seals_sso_secret_and_hmacs_domain_tokens(env, transit):
    stored = sso.seal("client-secret")
    assert stored.startswith("vault:") and "client-secret" not in stored
    assert sso.unseal(stored) == "client-secret"
    assert sso.domain_token("org1", "corp.example.com") == sso.domain_token("org1", "corp.example.com")
    assert sso.domain_token("org1", "corp.example.com") != sso.domain_token("org2", "corp.example.com")
    assert not sso.SECRET_KEY_FILE.exists()


def test_vault_errors_are_loud_not_a_silent_fallback(env, monkeypatch):
    monkeypatch.setenv("NIMSTEAD_VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("NIMSTEAD_VAULT_TOKEN", "t")
    keys.vault.cache_clear()
    monkeypatch.setattr(keys, "Vault", lambda: keys._RealVault(httpx.Client(transport=httpx.MockTransport(
        lambda r: httpx.Response(403, json={"errors": ["permission denied"]})))))
    with pytest.raises(keys.KeyError_):
        evidence.signing_key().sign(b"x")
    keys.vault.cache_clear()


def test_checkpoints_signed_before_a_vault_key_rotation_still_verify(env, transit):
    from sqlalchemy import select
    from sqlalchemy.orm import sessionmaker
    from test_evidence import setup_flow

    from nimstead.db import Finding, make_engine
    c, _ = setup_flow(env)
    s = sessionmaker(make_engine(env))()
    org_id = s.scalar(select(Finding.org_id))
    old = evidence.checkpoint(s, org_id)
    transit.eds.append(Ed25519PrivateKey.generate())  # "vault write -f transit/keys/nimstead-evidence/rotate"
    c.post("/api/enroll-tokens")
    assert evidence.checkpoint(s, org_id)["sig"] != old["sig"]
    assert evidence.verify_chain(s, org_id) == []  # the old checkpoint is not reported as tampering
    z = zipfile.ZipFile(io.BytesIO(c.get("/api/evidence/pack").content))
    fp = c.get("/api/evidence/public-key").json()["fingerprint_sha256"]
    pack, sig, pem = z.read("pack.json"), z.read("pack.sig").decode(), z.read("public_key.pem")
    assert len(json.loads(pack)["ledger"]["checkpoints"]) == 2 and fp == fingerprint(pem)
    assert verify(pack, sig, pem, fp) == []  # offline, still pinned to the one current fingerprint
    bare = json.loads(pack)
    bare["earlier_keys"] = []
    unsigned = evidence.canonical(bare)
    resigned = base64.b64encode(transit.eds[-1].sign(unsigned)).decode()
    assert any("seq" in p and "bad signature" in p for p in verify(unsigned, resigned, pem, fp))  # without the older key it fails
    stranger = {**old, "sig": base64.b64encode(Ed25519PrivateKey.generate().sign(b"x")).decode()}
    assert not evidence.checkpoint_valid(stranger)
    transit.floor = 2  # the old key leaked: "vault write transit/keys/nimstead-evidence/config min_decryption_version=2"
    assert not evidence.checkpoint_valid(old)
    assert any("bad signature" in p for p in evidence.verify_chain(s, org_id))


def test_without_an_slh_dsa_key_vault_packs_stay_ed25519_only(env, transit):
    from test_evidence import setup_flow
    c, _ = setup_flow(env)
    z = zipfile.ZipFile(io.BytesIO(c.get("/api/evidence/pack").content))
    assert json.loads(z.read("pack.json"))["format"] == "nimstead-evidence/1" and "pack.slh-dsa.sig" not in z.namelist()
    assert "nimstead-evidence-slh" not in transit.keys  # never created: Enterprise-only and experimental
    pk = c.get("/api/evidence/public-key").json()
    assert pk["quantum_safe"] is False and "no SLH-DSA key" in pk["quantum_safe_reason"] and "slh_pem" not in pk
    assert not evidence.SLH_KEY_FILE.exists()  # and no local key stands in (DECISIONS 23)


@pytest.mark.parametrize("encoding", ["raw", "pem", "der"])
def test_vault_slh_dsa_key_co_signs_packs_and_checkpoints(env, transit, encoding):
    from test_evidence import setup_flow, slh
    transit.slh, transit.slh_encoding = slhdsa.slh_keygen()[0], encoding
    c, _ = setup_flow(env)
    z = zipfile.ZipFile(io.BytesIO(c.get("/api/evidence/pack").content))
    pack = json.loads(z.read("pack.json"))
    fp = c.get("/api/evidence/public-key").json()["fingerprint_sha256"]
    assert pack["format"] == "nimstead-evidence/2" and "slh_sig" in pack["ledger"]["checkpoints"][-1]
    assert c.get("/api/evidence/public-key").json()["quantum_safe"] is True
    assert verify(z.read("pack.json"), z.read("pack.sig").decode(), z.read("public_key.pem"), fp, **slh(z)) == []
    assert ("POST", "sign/nimstead-evidence-slh") in transit.calls and not evidence.SLH_KEY_FILE.exists()


def test_one_pack_reads_each_vault_key_once(env, transit):
    from test_evidence import setup_flow
    transit.slh = slhdsa.slh_keygen()[0]
    c, _ = setup_flow(env)
    c.get("/api/evidence/pack")  # today's checkpoints
    transit.calls.clear()
    assert c.get("/api/evidence/pack").status_code == 200
    reads = [p for m, p in transit.calls if m == "GET" and p.startswith("keys/")]
    assert sorted(reads) == ["keys/nimstead-evidence", "keys/nimstead-evidence-slh"]
    # the next request reads them afresh, so a rotation shows at once
    transit.calls.clear()
    c.get("/api/evidence/public-key")
    assert ("GET", "keys/nimstead-evidence-slh") in transit.calls


def test_checkpoints_co_signed_before_an_slh_dsa_key_rotation_still_verify_offline(env, transit):
    from test_evidence import setup_flow, slh
    transit.slh = slhdsa.slh_keygen()[0]
    c, _ = setup_flow(env)
    c.get("/api/evidence/pack")  # today's first checkpoint, co-signed by SLH-DSA version 1
    transit.slh_old, transit.slh = [transit.slh], slhdsa.slh_keygen()[0]  # "vault write -f transit/keys/nimstead-evidence-slh/rotate"
    z = zipfile.ZipFile(io.BytesIO(c.get("/api/evidence/pack").content))
    pack = json.loads(z.read("pack.json"))
    fp = c.get("/api/evidence/public-key").json()["fingerprint_sha256"]
    assert any("slh_sig" in cp for cp in pack["ledger"]["checkpoints"]) and len(pack["earlier_slh_keys"]) == 1
    assert verify(z.read("pack.json"), z.read("pack.sig").decode(), z.read("public_key.pem"), fp, **slh(z)) == []
    # the earlier keys count only under a pack whose own SLH-DSA signature verifies: a format 1 relabel gets none
    bare = {**pack, "format": "nimstead-evidence/1"}
    unsigned = evidence.canonical(bare)
    resigned = base64.b64encode(transit.eds[-1].sign(unsigned)).decode()
    assert verify(unsigned, resigned, z.read("public_key.pem"), fingerprint(z.read("public_key.pem")))  # problems


def test_an_slh_dsa_version_below_the_vault_floor_is_no_longer_trusted(env, transit):
    from sqlalchemy import select
    from sqlalchemy.orm import sessionmaker
    from test_evidence import setup_flow

    from nimstead.db import Finding, make_engine
    transit.slh = slhdsa.slh_keygen()[0]
    c, _ = setup_flow(env)
    s = sessionmaker(make_engine(env))()
    org_id = s.scalar(select(Finding.org_id))
    old = evidence.checkpoint(s, org_id)  # today's first: co-signed by SLH-DSA version 1
    assert "slh_sig" in old
    # rotate, then revoke version 1 ("vault write transit/keys/nimstead-evidence-slh/config min_decryption_version=2")
    transit.slh_old, transit.slh, transit.slh_floor = [transit.slh], slhdsa.slh_keygen()[0], 2
    assert evidence.slh_signer().public_keys() == [transit.slh[2 * slhdsa.SLH_N:]]
    assert f"checkpoint at seq {old['seq']}: bad signature" in evidence.verify_chain(s, org_id)
    assert c.get("/api/evidence/pack").status_code == 409  # so no pack can carry the revoked key in earlier_slh_keys
    s.close()


def test_vault_slh_dsa_failures_are_loud(env, transit):
    from test_evidence import setup_flow
    transit.slh = slhdsa.slh_keygen()[0]
    c, _ = setup_flow(env)
    transit.slh_ctx = b"nimstead"  # signed with a context: verify.py and openssl would reject every pack
    with pytest.raises(keys.KeyError_, match="offline verifiers reject"):
        evidence.slh_signer().sign(b"pack")
    transit.slh_ctx, transit.slh_status = b"", 403  # anything but "no such key" is an error, not Ed25519-only
    with pytest.raises(keys.KeyError_, match="HTTP 403"):
        evidence.slh_signer()
