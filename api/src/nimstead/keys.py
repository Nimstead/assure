"""Production key storage: HashiCorp Vault transit for signing/encryption/HMAC, S3 object lock for checkpoints.

Both are optional. Without configuration Nimstead uses its on-disk key files (fine for dev, not for production).

  NIMSTEAD_VAULT_ADDR, NIMSTEAD_VAULT_TOKEN      Vault (transit engine mounted at NIMSTEAD_VAULT_MOUNT, default "transit")
  NIMSTEAD_VAULT_SIGNING_KEY (nimstead-evidence) ed25519 key: evidence packs and ledger checkpoints
  NIMSTEAD_VAULT_SECRET_KEY  (nimstead-secrets)  aes256-gcm96 key: SSO client secrets, domain-verification HMAC
  NIMSTEAD_VAULT_SLH_KEY (nimstead-evidence-slh) slh-dsa key (parameter_set slh-dsa-sha2-192s; Vault Enterprise,
                                                 created by the operator): co-signs packs and daily checkpoints
  NIMSTEAD_CHECKPOINT_S3     s3://bucket/prefix  bucket created with object lock; NIMSTEAD_S3_ENDPOINT for MinIO etc.
  NIMSTEAD_CHECKPOINT_RETAIN_DAYS (3650)         COMPLIANCE-mode retention: nobody, not even the bucket owner, can delete

Signatures from Vault are plain Ed25519 (and pure SLH-DSA-SHA2-192s, checked here before use), so evidence packs
verify offline exactly as before.
"""

import base64
import contextvars
import json
import os
import stat
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from functools import lru_cache

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from nimstead import slhdsa

SLH_PARAMETER_SET = "slh-dsa-sha2-192s"  # Vault's name for FIPS 205 SLH-DSA-SHA2-192s (DECISIONS 174)


class KeyError_(Exception):
    """A Vault request failed, or a local key file is not safe to use; no fallback is attempted."""
    pass


def read_key_file(path) -> bytes:
    """Return a local private key file's bytes. Refuse (KeyError_) a link, anything but a regular file, a file another
    user owns, and one that group or others can read or write: the server makes its keys 0600 and its own, so anything
    else was changed by someone, or copied without its mode. Owners and modes are checked on POSIX only."""
    if os.path.islink(path):  # also on Windows, which has no O_NOFOLLOW
        raise KeyError_(f"{path} is a link; put the key file itself there")
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
    except OSError as e:
        if os.path.isdir(path):
            raise KeyError_(f"{path} is not a regular file") from e
        if os.path.islink(path):  # replaced by a link since the check above
            raise KeyError_(f"{path} is a link; put the key file itself there") from e
        raise
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):  # before fdopen, which refuses a folder Linux opened read-only
        os.close(fd)
        raise KeyError_(f"{path} is not a regular file")
    with os.fdopen(fd, "rb") as f:
        if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
            raise KeyError_(f"{path} belongs to uid {st.st_uid}, not this server's {os.geteuid()}; chown it")
        if os.name != "nt" and st.st_mode & 0o077:
            raise KeyError_(f"{path} can be read or written by others (mode {stat.S_IMODE(st.st_mode):o}); chmod 600 it")
        return f.read()


def vault_enabled() -> bool:
    """Return whether both the Vault address and token environment variables are set."""
    return bool(os.environ.get("NIMSTEAD_VAULT_ADDR") and os.environ.get("NIMSTEAD_VAULT_TOKEN"))


class Vault:
    """Vault transit adapter for Ed25519 signatures, encrypted strings, and HMAC.

    http optionally supplies an httpx.Client. Configuration comes from NIMSTEAD_VAULT_* variables;
    missing required variables raise KeyError. Public operations raise KeyError_ on HTTP error responses;
    transport, malformed-response, and decoding errors propagate."""
    def __init__(self, http: httpx.Client | None = None):
        self.addr = os.environ["NIMSTEAD_VAULT_ADDR"].rstrip("/")
        self.mount = os.environ.get("NIMSTEAD_VAULT_MOUNT", "transit")
        self.http = http or httpx.Client(timeout=10, headers={"X-Vault-Token": os.environ["NIMSTEAD_VAULT_TOKEN"]})
        self.signing = os.environ.get("NIMSTEAD_VAULT_SIGNING_KEY", "nimstead-evidence")
        self.secret = os.environ.get("NIMSTEAD_VAULT_SECRET_KEY", "nimstead-secrets")
        self.slh_name = os.environ.get("NIMSTEAD_VAULT_SLH_KEY", "nimstead-evidence-slh")

    def _call(self, method: str, path: str, body: dict | None = None) -> dict:
        r = self.http.request(method, f"{self.addr}/v1/{self.mount}/{path}", json=body)
        if r.status_code >= 400:  # never fall back silently to local keys
            raise KeyError_(f"Vault {method} {path}: HTTP {r.status_code} {r.text[:200]}")
        return r.json().get("data", {}) if r.content else {}

    def _key(self, name: str) -> tuple[int, dict]:
        """GET a transit key: (HTTP status, its data). Read once per one_read_per_key block, else every time."""
        memo = _READS.get()
        if memo is not None and name in memo:
            return memo[name]
        r = self.http.get(f"{self.addr}/v1/{self.mount}/keys/{name}")
        got = (r.status_code, r.json().get("data", {}) if r.status_code < 400 and r.content else {})
        if memo is not None:
            memo[name] = got
        return got

    def ensure_keys(self) -> None:
        """Create the two transit keys if missing (needs create rights; production can pre-create them instead)."""
        for name, kind in ((self.signing, "ed25519"), (self.secret, "aes256-gcm96")):
            r = self.http.get(f"{self.addr}/v1/{self.mount}/keys/{name}")
            if r.status_code == 404:
                self._call("POST", f"keys/{name}", {"type": kind})
            elif r.status_code >= 400:
                raise KeyError_(f"Vault key {name}: HTTP {r.status_code}")

    # -- signing (duck-types cryptography's Ed25519PrivateKey: .sign() and .public_key())
    def sign(self, data: bytes) -> bytes:
        """Return the raw Ed25519 signature over data bytes using the configured signing key."""
        sig = self._call("POST", f"sign/{self.signing}", {"input": base64.b64encode(data).decode()})["signature"]
        return base64.b64decode(sig.split(":", 2)[2])  # "vault:v1:<base64>"

    def public_keys(self) -> list[Ed25519PublicKey]:
        """Return the signing key's live versions, oldest first; older ones signed earlier checkpoints.

        Versions below Vault's min_decryption_version are retired, as Vault's own verify treats them: raise it after a leak."""
        status, d = self._key(self.signing)
        if status >= 400:  # never fall back silently to local keys
            raise KeyError_(f"Vault GET keys/{self.signing}: HTTP {status}")
        floor = int(d.get("min_decryption_version") or 1)
        return [Ed25519PublicKey.from_public_bytes(base64.b64decode(d["keys"][v]["public_key"]))
                for v in sorted(d["keys"], key=int) if int(v) >= floor]

    def public_key(self) -> Ed25519PublicKey:
        """Return the latest version of the configured signing key as an Ed25519PublicKey."""
        return self.public_keys()[-1]

    def slh(self) -> VaultSlh | None:
        """Return the transit SLH-DSA key that co-signs evidence, or None when this Vault has none (404).

        Never created here: transit slh-dsa is Enterprise-only and experimental, so the operator creates it
        (vault write transit/keys/nimstead-evidence-slh type=slh-dsa parameter_set=slh-dsa-sha2-192s). Other HTTP
        errors, and a key of another type or parameter set, raise KeyError_: no local key stands in (DECISIONS 23)."""
        status, d = self._key(self.slh_name)
        if status == 404:
            return None
        if status >= 400:
            raise KeyError_(f"Vault key {self.slh_name}: HTTP {status}")
        if d.get("type") != "slh-dsa" or d.get("parameter_set") != SLH_PARAMETER_SET:
            raise KeyError_(f"Vault key {self.slh_name} is {d.get('type')} {d.get('parameter_set')}, not slh-dsa {SLH_PARAMETER_SET}")
        return VaultSlh(self, d)

    # -- encryption / HMAC for secrets
    def encrypt(self, plaintext: str) -> str:
        """Return Vault-tagged ciphertext for the plaintext string using the configured secret key."""
        return self._call("POST", f"encrypt/{self.secret}", {"plaintext": base64.b64encode(plaintext.encode()).decode()})["ciphertext"]

    def decrypt(self, ciphertext: str) -> str:
        """Return plaintext text for a Vault-tagged ciphertext string using the configured secret key."""
        return base64.b64decode(self._call("POST", f"decrypt/{self.secret}", {"ciphertext": ciphertext})["plaintext"]).decode()

    def hmac(self, data: bytes) -> str:
        """Return Vault's version-tagged SHA-256 HMAC string for data bytes."""
        return self._call("POST", f"hmac/{self.secret}/sha2-256", {"input": base64.b64encode(data).decode()})["hmac"]


def _slh_public(text: str) -> bytes:
    """The raw 48-byte SLH-DSA-SHA2-192s key in a Vault public_key: PEM, or base64 of raw bytes or of DER."""
    if text.lstrip().startswith("-----BEGIN"):
        return slhdsa.public_from_pem(text.encode())
    raw = base64.b64decode(text, validate=True)
    if len(raw) == slhdsa.SLH_PK_BYTES:
        return raw
    return slhdsa.public_from_pem(b"-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(raw) + b"\n-----END PUBLIC KEY-----\n")


class VaultSlh:
    """A Vault transit slh-dsa key: .sign(data) and .public_keys(), as evidence's local SLH-DSA key has.

    Vault's documentation doesn't say whether it signs pure or pre-hashed, or with a context, so every signature is
    checked here as pure FIPS 205 with an empty context, the form verify.py and `openssl pkeyutl -rawin` check."""

    def __init__(self, vault: Vault, key: dict):
        try:
            floor = int(key.get("min_decryption_version") or 1)
            self.pks = [_slh_public(key["keys"][v]["public_key"]) for v in sorted(key["keys"], key=int) if int(v) >= floor]
        except (KeyError, TypeError, ValueError) as e:
            raise KeyError_(f"Vault key {vault.slh_name}: no SLH-DSA-SHA2-192s public key ({e})") from None
        if not self.pks:
            raise KeyError_(f"Vault key {vault.slh_name} has no live version")
        self.vault = vault

    def public_keys(self) -> list[bytes]:
        """Return the key's live versions as raw 48-byte public keys, oldest first."""
        return self.pks

    def sign(self, data: bytes) -> bytes:
        """Return Vault's SLH-DSA signature over data, after checking it verifies under the newest public key."""
        sig = self.vault._call("POST", f"sign/{self.vault.slh_name}", {"input": base64.b64encode(data).decode()})["signature"]
        sig = base64.b64decode(sig.split(":", 2)[2])
        if not slhdsa.slh_verify(self.pks[-1], data, sig):
            raise KeyError_(f"Vault key {self.vault.slh_name} signed in a form offline verifiers reject (not pure SLH-DSA)")
        return sig


_READS: contextvars.ContextVar[dict | None] = contextvars.ContextVar("nimstead_vault_reads", default=None)


@contextmanager
def one_read_per_key():
    """Within this block each Vault transit key is read once (an evidence pack otherwise reads each several times).
    A rotation during the block fails closed: VaultSlh.sign refuses a signature from a version it hasn't read."""
    token = _READS.set({})
    try:
        yield
    finally:
        _READS.reset(token)


@lru_cache(maxsize=1)
def vault() -> Vault:
    """Return the process-cached Vault adapter after ensuring both transit keys exist.

    Configuration, permission, network, and response errors propagate; keys are never replaced with local ones."""
    v = Vault()
    v.ensure_keys()
    return v


# --- WORM checkpoint storage -------------------------------------------------------

def s3_enabled() -> bool:
    """Return whether NIMSTEAD_CHECKPOINT_S3 names checkpoint storage."""
    return bool(os.environ.get("NIMSTEAD_CHECKPOINT_S3"))


@lru_cache(maxsize=1)
def _s3():
    import boto3
    return boto3.client("s3", endpoint_url=os.environ.get("NIMSTEAD_S3_ENDPOINT") or None)


def _bucket_prefix() -> tuple[str, str]:
    rest = os.environ["NIMSTEAD_CHECKPOINT_S3"].removeprefix("s3://")
    bucket, _, prefix = rest.partition("/")
    return bucket, prefix.strip("/")


def s3_put_checkpoint(org_id: str, cp: dict) -> None:
    """Store checkpoint dictionary cp under org_id with S3 COMPLIANCE retention.

    cp must include integer seq. Retention days and bucket/prefix come from environment configuration.
    Returns None; configuration, JSON serialization, and S3 service errors propagate."""
    bucket, prefix = _bucket_prefix()
    days = int(os.environ.get("NIMSTEAD_CHECKPOINT_RETAIN_DAYS", "3650"))
    _s3().put_object(Bucket=bucket, Key=f"{prefix}/{org_id}/{cp['seq']:012d}.json", Body=json.dumps(cp).encode(),
                     ContentType="application/json", ObjectLockMode="COMPLIANCE",
                     ObjectLockRetainUntilDate=datetime.now(UTC) + timedelta(days=days))


def s3_latest_checkpoint(org_id: str) -> dict | None:
    """Return org_id's highest-seq checkpoint, or None: lists the keys (zero-padded seq, so they sort) and reads one object.

    Configuration, S3 service, and malformed JSON errors propagate."""
    bucket, prefix = _bucket_prefix()
    last, token = None, None
    while True:
        kw = {"Bucket": bucket, "Prefix": f"{prefix}/{org_id}/"} | ({"ContinuationToken": token} if token else {})
        page = _s3().list_objects_v2(**kw)
        last = max([last, *(o["Key"] for o in page.get("Contents", []))], key=lambda k: k or "")
        if not page.get("IsTruncated"):
            return json.loads(_s3().get_object(Bucket=bucket, Key=last)["Body"].read()) if last else None
        token = page["NextContinuationToken"]


# shortcut: one entry per org per hour, kept for the process's life: about 11 MB per org a year (2.6 MB of hourly Ed25519
# checkpoints, 8 MB of each day's 21.6 KB SLH-DSA signature); move to local files past a few hundred orgs
_CHECKPOINTS: dict[str, dict] = {}  # "bucket/key" -> checkpoint: object lock means one never changes, so it's fetched once


def s3_load_checkpoints(org_id: str) -> list[dict]:
    """Return all checkpoint dictionaries for org_id, sorted by seq, following S3 pagination.

    Every page is listed, but each object is fetched once per process and then served from
    memory. Configuration, S3 service, and malformed JSON errors propagate."""
    bucket, prefix = _bucket_prefix()
    out, token = [], None
    while True:
        kw = {"Bucket": bucket, "Prefix": f"{prefix}/{org_id}/"} | ({"ContinuationToken": token} if token else {})
        page = _s3().list_objects_v2(**kw)
        for o in page.get("Contents", []):
            if (k := f"{bucket}/{o['Key']}") not in _CHECKPOINTS:
                _CHECKPOINTS[k] = json.loads(_s3().get_object(Bucket=bucket, Key=o["Key"])["Body"].read())
            out.append(_CHECKPOINTS[k])
        if not page.get("IsTruncated"):
            return sorted(out, key=lambda c: c["seq"])
        token = page["NextContinuationToken"]
