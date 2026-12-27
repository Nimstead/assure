"""Evidence ledger and signed evidence packs for auditors."""

import base64
import hashlib
import io
import json
import os
import re
import zipfile
from collections import defaultdict
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import and_, case, exists, func, or_, select
from sqlalchemy.orm import Session

from nimstead import keys, risk, slhdsa, verify_pack
from nimstead.db import Asset, Finding, LedgerEntry, Org, RemediationJob
from nimstead.verify_pack import canonical, entry_hash

GENESIS = "0" * 64
# Remediation deadlines by priority (days from detection). fix-now = Cyber Essentials 14 days.
SLA_DAYS = {"fix-now": 14, "next": 30, "planned": 90, "low": 180}  # defaults; each org can set its own (Org.sla_days)
# the version of NCSC's "Requirements for IT Infrastructure" the Cyber Essentials control below was written against (in force
# from 27 April 2026). The scheme is revised each April: read the new section on security update management before changing it.
CE_VERSION = "v3.3"
# the vendors whose own rating of a fix is read (scan.vendor_facts), as the control's sentence names them. Apple and Alpine
# publish none; a vendor not named here is judged by score alone
RATINGS_READ = "Microsoft's, Ubuntu's, Debian's, AlmaLinux's and Rocky Linux's"
SLA_LABEL = {"fix-now": "fix now", "next": "next", "planned": "routine", "low": "low"}  # as the UI names them (DECISIONS 50)


def sla_days(org: Org) -> dict:
    """Return priority-to-day deadlines by overlaying org.sla_days on defaults.

    Unknown priorities are ignored; values must convert to int or conversion errors propagate."""
    return {**SLA_DAYS, **{k: int(v) for k, v in (org.sla_days or {}).items() if k in SLA_DAYS}}


def _sla_changes(s: Session, org_id: str) -> list[tuple[datetime, dict]]:
    """Each change of the organisation's deadlines, oldest first: (when, the days for every priority from then on)."""
    out: list[tuple[datetime, dict]] = []
    for ts, d in s.execute(select(LedgerEntry.ts, LedgerEntry.data).where(LedgerEntry.org_id == org_id, LedgerEntry.kind == "policy_changed")
                           .order_by(LedgerEntry.seq)):
        if "sla_days" in d and (days := {**SLA_DAYS, **d["sla_days"]}) != (out[-1][1] if out else SLA_DAYS):
            out.append((datetime.fromisoformat(ts).replace(tzinfo=None), days))
    return out


def sla_history(s: Session, org_id: str):
    """Return a deadline lookup callable for policy history in Session s for org_id.

    The callable accepts a naive UTC datetime and returns the priority/day mapping in force
    at that time. It uses defaults before the first policy event. History is read once and
    ordered by ledger sequence; later policy changes require a new callable. No commit occurs.
    Database errors and malformed stored timestamps or policy dictionaries propagate.
    """
    history = _sla_changes(s, org_id)

    def sla_at(t: datetime) -> dict:
        return next((d for ts, d in reversed(history) if ts <= t), SLA_DAYS)
    # most organisations never change their deadlines: no history to search, once per finding of a large report
    return sla_at if history else lambda t: SLA_DAYS


def overdue_sql(s: Session, org_id: str, t: datetime):
    """The Findings filter "overdue" at moment t, as a SQL condition on Finding: open, and first seen longer ago than the
    days in force then for its priority (180 for an unknown one). sla_history said again in SQL; a test holds the two equal.

    shortcut: about 10 bound values a change, so thousands of real changes pass a database's limit; a table of them past that."""
    def late(days: dict):
        return Finding.first_seen < case(*((Finding.priority == p, t - timedelta(days=n)) for p, n in days.items()), else_=t - timedelta(days=180))
    changes = [(Finding.first_seen >= ts, late(days)) for ts, days in reversed(_sla_changes(s, org_id))]
    return and_(Finding.status == "open", case(*changes, else_=late(SLA_DAYS)) if changes else late(SLA_DAYS))


def append(s: Session, org_id: str, kind: str, subject: str, data: dict) -> LedgerEntry:
    """Append and flush a ledger entry for organisation identifier org_id in Session s.

    kind names the event, subject identifies its object, and data contains JSON-serializable
    event details. Return the new LedgerEntry with its sequence and canonical hash.
    The caller commits or rolls back. A PostgreSQL organisation-row lock lasts until then.
    Serialization and database errors propagate; this function does not sign a checkpoint.
    """
    s.get(Org, org_id, with_for_update=True)  # PostgreSQL: concurrent appends (API workers, the feeds process) queue for seq
    last = s.scalar(select(LedgerEntry).where(LedgerEntry.org_id == org_id).order_by(LedgerEntry.seq.desc()).limit(1))
    e = {
        "seq": (last.seq + 1) if last else 1,
        "ts": datetime.now(UTC).isoformat(timespec="microseconds"),
        "kind": kind,
        "subject": subject,
        "data": data,
        "prev_hash": last.hash if last else GENESIS,
    }
    row = LedgerEntry(org_id=org_id, hash=entry_hash(e), **e)
    s.add(row)
    s.flush()
    return row


# plain rows, not ORM objects: a pack reads every ledger entry, and object construction dominated the time
LEDGER_COLS = (LedgerEntry.seq, LedgerEntry.ts, LedgerEntry.kind, LedgerEntry.subject, LedgerEntry.data, LedgerEntry.prev_hash,
               LedgerEntry.hash)


def entry_dict(e) -> dict:
    """Return seq, ts, kind, subject, data, prev_hash and hash from ledger row e.

    e can be an ORM LedgerEntry or a result row with those named attributes. Missing
    attributes raise AttributeError. The returned dictionary omits organisation ownership.
    """
    return {"seq": e.seq, "ts": e.ts, "kind": e.kind, "subject": e.subject, "data": e.data, "prev_hash": e.prev_hash, "hash": e.hash}


# org -> (seq, hash) of the newest entry a check passed, and when the last full check was. Per process; bounded by orgs.
_VERIFIED: dict[str, tuple[int, str, datetime]] = {}
FULL_CHECK_EVERY = timedelta(hours=1)


def verify_chain(s: Session, org_id: str, full: bool = True) -> list[str]:
    """Return integrity-problem strings for the ledger of org_id read through Session s.

    full=True checks all entries and off-database checkpoints. full=False may reuse the
    process-cached verified prefix if its anchor hash is unchanged and its full check is
    less than an hour old. A changed anchor forces a full check. Successful checks update
    the cache; failed full checks clear it. The database is not changed or committed.
    Database, checkpoint storage, malformed-record and serialization errors can propagate.
    Pack routes also recheck the exact period entries they serialize before signing.
    """
    done = None if full else _VERIFIED.get(org_id)
    if done and datetime.now(UTC) - done[2] > FULL_CHECK_EVERY:
        done = None
    if done and s.scalar(select(LedgerEntry.hash).where(LedgerEntry.org_id == org_id, LedgerEntry.seq == done[0])) != done[1]:
        done = None  # the anchor changed: check everything
    start, prev_hash = (done[0], done[1]) if done else (0, GENESIS)
    # loaded first, so only the hashes at checkpoint positions are kept: every hash costs ~180 MB per million entries
    cps = [] if done else load_checkpoints(org_id)
    pinned = {cp.get("seq") for cp in cps}
    # streamed in batches: a ledger grows with the fleet, and holding every row at once costs gigabytes after a year
    rows = s.execute(select(*LEDGER_COLS).where(LedgerEntry.org_id == org_id, LedgerEntry.seq > start).order_by(LedgerEntry.seq)
                     .execution_options(yield_per=5000))
    problems, by_seq, last = [], {}, None
    for i, e in enumerate(rows, start + 1):
        d = entry_dict(e)
        if e.seq != i or e.prev_hash != prev_hash:
            problems.append(f"entry {e.seq}: chain broken")
        if entry_hash(d) != e.hash:
            problems.append(f"entry {e.seq}: hash mismatch")
        prev_hash, last = e.hash, (e.seq, e.hash)
        if e.seq in pinned:
            by_seq[e.seq] = e.hash  # for the checkpoint comparison below
    if done:  # checkpoints pin history up to the anchor, which the last full check compared them with
        if not problems and last:
            _VERIFIED[org_id] = (last[0], last[1], done[2])
        return problems
    pubs = verification_keys()  # once: with Vault each load is an HTTP call, and checkpoints grow by one an hour
    slh_pks = slh_public_keys()
    problems += verify_pack.unsigned_days(cps)
    for cp in cps:
        if not checkpoint_valid(cp, pubs, slh_pks):
            problems.append(f"checkpoint at seq {cp.get('seq')}: bad signature")
        elif cp["seq"] not in by_seq and cp["seq"] > 0:
            problems.append(f"checkpoint at seq {cp['seq']}: entry missing (ledger truncated)")
        elif cp["seq"] > 0 and by_seq[cp["seq"]] != cp["hash"]:
            problems.append(f"checkpoint at seq {cp['seq']}: hash differs (ledger rewritten)")
    if problems or not last:
        _VERIFIED.pop(org_id, None)
    else:
        _VERIFIED[org_id] = (last[0], last[1], datetime.now(UTC))
    return problems


def entry_problems(org_id: str, entries: list[dict]) -> list[str]:
    """Return hash/link problems for the ordered ledger dictionaries in entries.

    org_id identifies the cached verification prefix to discard if any problem is found.
    This checks links between supplied entries, not the complete organisation history.
    Missing fields and non-serializable data raise errors instead of returning problem text.
    No database query, checkpoint validation, signing or commit occurs here.
    """
    problems = verify_pack.chain_problems(entries)  # the auditor's own check, so the two can't drift apart
    if problems:
        _VERIFIED.pop(org_id, None)
    return problems


# --- off-database checkpoints ------------------------------------------------
# A DB-level attacker can rewrite the whole chain consistently. Signed (seq, hash) checkpoints written
# outside the database (append-only file; point NIMSTEAD_CHECKPOINT_DIR at WORM/object-lock storage
# in production) pin history: rewriting or truncating anything before a checkpoint is then detected.

CHECKPOINT_DIR = Path(os.environ.get("NIMSTEAD_CHECKPOINT_DIR", "./checkpoints"))


def _cp_file(org_id: str) -> Path:
    return CHECKPOINT_DIR / (re.sub(r"[^A-Za-z0-9]", "", org_id) + ".jsonl")


def load_checkpoints(org_id: str) -> list[dict]:
    """Return checkpoint dictionaries for org_id from S3 or the local JSONL file.

    A missing local file returns []; malformed JSON, file I/O, and S3 errors propagate."""
    if keys.s3_enabled():
        return keys.s3_load_checkpoints(org_id)
    f = _cp_file(org_id)
    return [json.loads(ln) for ln in f.read_text().splitlines() if ln.strip()] if f.exists() else []


def latest_checkpoint(org_id: str) -> dict | None:
    """Return org_id's newest checkpoint, or None, without reading every older one from S3.

    Malformed JSON, file I/O, and S3 errors propagate."""
    if keys.s3_enabled():
        return keys.s3_latest_checkpoint(org_id)
    f = _cp_file(org_id)
    lines = [ln for ln in f.read_text().splitlines() if ln.strip()] if f.exists() else []
    return json.loads(lines[-1]) if lines else None


def verification_keys() -> list:
    """Return the public keys checkpoints may be signed with, oldest first, the current signing key last.

    With Vault that is every version of the transit key, so checkpoints signed before a rotation still verify."""
    key = signing_key()
    return key.public_keys() if hasattr(key, "public_keys") else [key.public_key()]


def checkpoint_valid(cp: dict, pubs=None, slh_pks=None) -> bool:
    """Return whether checkpoint cp verifies under any key in pubs, by default verification_keys(), and its slh_sig,
    where it has one, under any key in slh_pks, by default slh_public_keys().

    A malformed cp, a bad signature and key-access failures return False."""
    try:
        pubs = pubs or verification_keys()
        slh_pks = slh_public_keys() if slh_pks is None else slh_pks
    except Exception:
        return False
    return any(verify_pack.checkpoint_signed(pub, cp, slh_pks) for pub in pubs)


def checkpoint(s: Session, org_id: str) -> dict | None:
    """Return or create the signed head checkpoint for org_id using Session s.

    Return None for an empty ledger. If the latest stored checkpoint has the same sequence,
    return it unchanged. Otherwise sign org_id, seq, hash and ts, then append to local JSONL
    or configured S3 storage. The returned dictionary also contains a base64 sig, and the first
    one of each UTC day an slh_sig too, when there is an SLH-DSA key (DECISIONS 174): pure-Python
    SLH-DSA takes seconds, and the chain hash it signs covers every entry before it.
    Database, signing, malformed stored checkpoint and storage errors propagate. The caller
    owns the database transaction; checkpoint storage is an external side effect.
    """
    head = s.scalar(select(LedgerEntry).where(LedgerEntry.org_id == org_id).order_by(LedgerEntry.seq.desc()).limit(1))
    if not head:
        return None
    last = latest_checkpoint(org_id)
    if last and last["seq"] == head.seq:
        return last
    body = {"org_id": org_id, "seq": head.seq, "hash": head.hash, "ts": datetime.now(UTC).isoformat()}
    cp = {**body, "sig": base64.b64encode(signing_key().sign(canonical(body))).decode()}
    today = body["ts"][:10]
    if not last or str(last.get("ts", ""))[:10] != today or ("slh_sig" not in last and not any(
            "slh_sig" in c and str(c.get("ts", ""))[:10] == today for c in load_checkpoints(org_id))):
        # today has no co-signed checkpoint yet (an older server may have written today's first)
        if slh := slh_signer():
            cp["slh_sig"] = base64.b64encode(slh.sign(canonical(body))).decode()
        elif any("slh_sig" in c for c in load_checkpoints(org_id)):  # never quietly back to Ed25519 alone
            raise keys.KeyError_("checkpoints are co-signed with SLH-DSA, but there is no SLH-DSA key now "
                                 "(check NIMSTEAD_VAULT_SLH_KEY, or the local key file)")
    if keys.s3_enabled():  # write-once: COMPLIANCE object lock, nobody can delete or overwrite it
        keys.s3_put_checkpoint(org_id, cp)
        return cp
    CHECKPOINT_DIR.mkdir(parents=True, exist_ok=True)
    with open(_cp_file(org_id), "a") as f:
        f.write(json.dumps(cp) + "\n")
    return cp


# --- signing ---------------------------------------------------------------

KEY_FILE = Path(os.environ.get("NIMSTEAD_SIGNING_KEY_FILE", "./nimstead-signing.pem"))


def signing_key() -> Ed25519PrivateKey | keys.Vault:
    """Return the configured Vault signing adapter or local Ed25519 private key.

    Without Vault, read KEY_FILE or create it with exclusive creation and mode 0600.
    A concurrent creator's file is loaded instead of overwritten. Missing parent directories,
    file/PEM errors and Vault configuration/service errors propagate; no fallback follows
    a Vault failure. The function can create key material on disk.
    """
    if keys.vault_enabled():
        return keys.vault()  # same .sign() / .public_key() interface
    if KEY_FILE.exists():
        return serialization.load_pem_private_key(keys.read_key_file(KEY_FILE), None)
    key = Ed25519PrivateKey.generate()
    try:  # O_EXCL: never overwrite a key another process just created; 0600 from the first byte
        fd = os.open(KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return serialization.load_pem_private_key(keys.read_key_file(KEY_FILE), None)
    with os.fdopen(fd, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return key


SLH_KEY_FILE = Path(os.environ.get("NIMSTEAD_SLH_KEY_FILE", "./nimstead-signing-slh.key"))


def slh_key() -> bytes | None:
    """Return the local SLH-DSA-SHA2-192s private key (96 raw bytes) that co-signs packs (DECISIONS 174), or None with
    Vault, whose own transit key does that instead (slh_signer).

    Without Vault, read SLH_KEY_FILE (base64) or create it, 0600 from the first byte: the key is written whole to a
    private temporary file, then hard-linked into place, which never replaces a file, so concurrent first uses all end
    up with one complete key. File errors, and a file that holds no such key, raise."""
    if keys.vault_enabled():
        return None
    if not SLH_KEY_FILE.exists():
        sk, _ = slhdsa.slh_keygen()
        tmp = SLH_KEY_FILE.with_name(f".{SLH_KEY_FILE.name}.{os.getpid()}.{os.urandom(4).hex()}")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "w") as f:
                f.write(base64.b64encode(sk).decode() + "\n")
            os.link(tmp, SLH_KEY_FILE)
        except FileExistsError:
            pass  # another process's key won
        finally:
            tmp.unlink()
    sk = base64.b64decode(keys.read_key_file(SLH_KEY_FILE).decode().strip(), validate=True)
    if len(sk) != slhdsa.SLH_SK_BYTES:
        raise ValueError(f"{SLH_KEY_FILE} does not hold an SLH-DSA-SHA2-192s private key")
    return sk


class _FileSlh:
    """The local SLH-DSA key, shaped as keys.VaultSlh: .sign(data) and .public_keys()."""

    def __init__(self, sk: bytes):
        self.sk = sk

    def sign(self, data: bytes) -> bytes:
        return slhdsa.slh_sign(self.sk, data)

    def public_keys(self) -> list[bytes]:
        return [self.sk[2 * slhdsa.SLH_N:]]


def slh_signer() -> _FileSlh | keys.VaultSlh | None:
    """Return what co-signs packs and daily checkpoints with SLH-DSA: Vault's transit key in Vault mode, else the local
    key file. None when Vault has no SLH-DSA key: packs and checkpoints are then Ed25519 only. Vault errors raise."""
    if keys.vault_enabled():
        return keys.vault().slh()
    sk = slh_key()
    return _FileSlh(sk) if sk else None


def slh_public_keys() -> list[bytes]:
    """Return the raw SLH-DSA public keys checkpoints may be co-signed with, oldest first, or none."""
    slh = slh_signer()
    return slh.public_keys() if slh else []


def slh_public_pem() -> bytes | None:
    """Return the PEM of the SLH-DSA public key that signs new packs, or None when there is none."""
    pks = slh_public_keys()
    return slhdsa.public_pem(pks[-1]) if pks else None


def public_pem(key: Ed25519PrivateKey | keys.Vault) -> bytes:
    """Return PEM SubjectPublicKeyInfo bytes from an Ed25519 private key or compatible Vault adapter."""
    return _pem(key.public_key())


def _pem(pub) -> bytes:
    return pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


# --- evidence pack ---------------------------------------------------------

# automatic updates off: by Windows policy (winconfig.py, NoAutoUpdate), and on Linux and Macs (autoupdate.py)
AUTO_UPDATE_OFF = ("CFG:windows-update-off", "CFG:automatic-updates-off")


def _controls(m: dict, sla: dict, auto_off: list[str] = ()) -> list[dict]:
    # the scheme wants unsupported software gone, whatever the dates of anything else
    # unsupported software fails the control whether or not its risk was accepted: the scheme has no such allowance (DECISIONS 198)
    ce_ok = (m["ce_in_scope_resolved"] == m["ce_in_scope_resolved_in_14d"] and m["ce_in_scope_overdue"] == 0
             and m["ce_unsupported_open"] == 0 and m["ce_unsupported_accepted"] == 0)
    sla_ok = m["overdue_open"] == 0
    scanned = m["assets_reporting"] == m["assets"] and m["assets"] > 0
    st = lambda ok: "met" if ok else "not_met"  # noqa: E731

    # Timeliness controls with nothing to assess say so rather than "met" (DECISIONS 45). A failure always wins.
    def timely(ok: bool, activity: int) -> str:
        return "no_activity" if ok and not activity else st(ok)

    return [
        {"framework": "UK Cyber Essentials", "control": "Security update management",
         "requirement": "Updates applied within 14 days of release where the vendor rates the vulnerability critical or high risk, "
                        "it has a CVSS v3 base score of 7 or more, or the vendor gives no severity; no unsupported software "
                        f"(NCSC Requirements for IT Infrastructure {CE_VERSION})",
         "status": timely(ce_ok, m["ce_in_scope_resolved"]),
         # every count that can move a reader's judgement of the number is in the sentence, and what the number is not
         "evidence": f"{m['ce_in_scope_resolved_in_14d']}/{m['ce_in_scope_resolved']} in-scope fixes within 14 days; {m['ce_in_scope_overdue']} open past 14 days; "
                     f"{m['ce_unsupported_open']} open findings for software past its end of support (unsupported software), {m['ce_unsupported_accepted']} more with the risk accepted. "
                     "The scheme has no allowance for accepting it, only for a sub-set with no internet access, which Nimstead can't see. "
                     # the scheme asks for automatic updates "where possible": the machines are said, and the status is not changed
                     + (f"Automatic updates are off on {len(auto_off)} machine{'' if len(auto_off) == 1 else 's'} "
                        f"({', '.join(auto_off[:5])}{f' and {len(auto_off) - 5} more' if len(auto_off) > 5 else ''}), "
                        "which the scheme asks for where possible. " if auto_off else "") +
                     f"{m['ce_from_release']} counted from the vendor's release date, {m['ce_from_fix_seen']} from the day Nimstead first held a fix where no vendor date could be used (one arriving for a finding that had none, or one held before the machine was first seen), "
                     f"{m['ce_from_detection']} from detection (no release date read, a date later than detection on a finding that always had a fix, or a finding that came back after a fix). "
                     f"In scope: an update its vendor rates critical or high ({m['ce_vendor_rated']}; {RATINGS_READ} ratings are read), "
                     f"CVSS 7 or more, known exploited (Nimstead's addition), or an update with neither a rating nor a score held ({m['ce_unscored']}). "
                     f"{m['ce_open_no_fix']} more, past 14 days with no fix known to Nimstead, are not counted as late. "
                     "Nimstead's count of what it reads: not an assessor's test, "
                     "and a different measure from the priority deadlines"},
        {"framework": "ISO/IEC 27001:2022", "control": "A.8.8", "requirement": "Management of technical vulnerabilities",
         "status": st(scanned and sla_ok),
         "evidence": f"{m['assets_reporting']}/{m['assets']} assets with a report timestamp in or after the period; {m['overdue_open']} findings past SLA"},
        {"framework": "NIST SP 800-53 Rev. 5", "control": "RA-5", "requirement": "Vulnerability monitoring and scanning",
         "status": st(scanned), "exceptions": m.get("assets_silent_now", 0),
         "evidence": f"{m['assets_reporting']}/{m['assets']} assets with a report timestamp in or after the period"
                     + (f"; {m['assets_silent_now']} not reporting at the period end" if m.get("assets_silent_now") else "")},
        {"framework": "NIST SP 800-53 Rev. 5", "control": "SI-2", "requirement": "Flaw remediation within organisation-defined time periods",
         "status": timely(sla_ok, m["resolved"]), "evidence": f"{m['overdue_open']} open findings past SLA; {m['resolved_within_sla']}/{m['resolved']} fixes within the organisation's SLA in force when each was detected (now: {', '.join(f'{SLA_LABEL.get(p, p)} {d} days' for p, d in sla.items())})"
                     + (f"; deadlines changed {m['sla_changes']} times in the period (sla_changes)" if m.get("sla_changes") else "")},
        {"framework": "PCI DSS v4.0.1", "control": "6.3.3", "requirement": "Critical security patches installed within one month of release",
         "status": st(m["critical_overdue_30d"] == 0),
         "evidence": f"{m['critical_overdue_30d']} critical findings open past 30 days ({m['critical_from_release']} open critical findings "
                     f"counted from the vendor's release date, {m['critical_from_fix_seen']} from the day Nimstead first held a fix, {m['critical_from_detection']} from detection: "
                     "no release date read, a date later than detection on a finding that always had a fix, or a finding that came back after a fix)"},
        {"framework": "SOC 2 (TSC 2017)", "control": "CC7.1", "requirement": "Detection and monitoring procedures identify susceptibilities to newly discovered vulnerabilities",
         "status": st(scanned and sla_ok), "evidence": f"{m['assets_reporting']}/{m['assets']} assets with a report timestamp in or after the period, assessed against stored advisories; {m['overdue_open']} findings past SLA"},
        {"framework": "SOC 2 (TSC 2017)", "control": "CC8.1", "requirement": "Changes are authorised, tested and approved before implementation",
         "status": timely(m["changes"] == m["changes_authorised"], m["changes"]), "exceptions": m.get("changes_self_approved", 0),
         "evidence": f"{m['changes_authorised']}/{m['changes']} remediation jobs updated in period have an approver recorded. This count does not prove execution, health checks or rollback"
                     + (f". {m['changes_self_approved']} of them approved by the person who planned them, with no second approver" if m.get("changes_self_approved") else "")},
        {"framework": "NIS2 Directive", "control": "Art. 21(2)(e)", "requirement": "Vulnerability handling in network and information systems maintenance",
         "status": st(scanned and sla_ok), "evidence": f"{m['assets_reporting']}/{m['assets']} assets with a report timestamp in or after the period; {m['resolved_within_sla']}/{m['resolved']} fixes within SLA; {m['overdue_open']} open findings past SLA"},
        # the status turns on open findings past their deadline, so the evidence names that count, not only the fixes made
        {"framework": "CIS Controls v8.1", "control": "7.3 / 7.4", "requirement": "Automated OS and application patch management",
         "status": timely(sla_ok, m["resolved"]), "evidence": f"{m['overdue_open']} open findings past SLA; "
            + ((f"mean time to remediate: {m['mttr_days']} days" if m["mttr_days"] >= 1 else "mean time to remediate: under a day") if m["mttr_days"] is not None else "no fixes in period")},
    ]


# Findings that aren't a missing update: an end of support, a setting, a listed driver file, an exposure. Cyber Essentials'
# "no severity given" and "a fix has been available" readings are about updates, so none of these comes into its scope
# for want of a score, and none is excused for having no fixed version: a setting is put right by changing it. Literal names:
# external.py and neighbours.py import this module (tests/test_release_clock.py holds them to the modules' own).
NOT_UPDATES = frozenset({"Lifecycle", "WinConfig", "LinuxConfig", "UpdateConfig", "WinDriver", "External", "Network"})


PLATFORMS = {"Windows": "Windows", "Microsoft": "Microsoft products", "Apple": "macOS", "WinApp": "Windows apps", "MacApp": "Mac apps"}


def platform(ecosystem: str) -> str:
    """Return the platform a finding's ecosystem is counted under in the pack (ce_by_platform).

    Windows, Microsoft products, macOS and the two curated app lists by name; a distribution by its own name, whatever
    the release ("Ubuntu:24.04" is "Ubuntu"); findings that aren't a missing update together; every other ecosystem
    (PyPI, npm, Maven, ...) as application packages."""
    head, _, release = ecosystem.partition(":")
    if head in PLATFORMS:
        return PLATFORMS[head]
    return head if release else "Settings and exposures" if ecosystem in NOT_UPDATES else "Application packages"


VENDOR_HIGH = frozenset(risk.VENDOR_WORDS[:3])  # a vendor's "critical or high risk": critical, important (Microsoft, Red Hat), high


def ce_scope(vendor_severity: str | None, cvss: float | None, kev: bool, ecosystem: str) -> str | None:
    """Return why a finding is in Cyber Essentials' scope, or None where it is not. The scheme's three tests, in its order.

    "vendor": the vendor rates the fix critical or high. "cvss": a CVSS base score of 7 or more; a vendor rating below
    high does not take it out, the tests being alternatives. "kev": known exploited, Nimstead's addition. "unrated": an
    update with neither a vendor rating nor a score held, the nearest Nimstead can come to the scheme's "no severity
    given"; never a setting, exposure, driver or end-of-support finding (NOT_UPDATES). The first that holds is returned.
    The pack and each finding's own page ask this function; the Findings filter says the same in SQL (ce_late_sql), and
    a test holds the two equal (DECISIONS 196, 199)."""
    if vendor_severity in VENDOR_HIGH:
        return "vendor"
    if (cvss or 0) >= 7:
        return "cvss"
    if kev:
        return "kev"
    return "unrated" if vendor_severity is None and cvss is None and ecosystem not in NOT_UPDATES else None


def ce_clock(first_seen: datetime, released: date | None, fix_seen: datetime | None, came_back: bool) -> tuple[str, date | datetime]:
    """Return the name and start of the count Cyber Essentials' 14 days and PCI DSS's month run from, for one finding.

    first_seen is the detection, or the return of a finding that came back (came_back). released is the vendor's release
    date of the fix and fix_seen the moment Nimstead first held a fix: for a finding watched without one, when it
    appeared; for a machine first seen missing an older fix, when this server first held that fix. Either may be None.
    In order: a release date on or before detection starts the count, unless the finding came back (it is then timed from
    its return, DECISIONS 137). A release date after detection is used only when Nimstead saw the finding without a fix
    and the date is no later than the day that fix was seen: otherwise a feed's later date could buy time. With no such
    date, a fix seen arriving starts it at that moment. With no vendor date at all, a fix this server held on a day
    before the machine was seen starts it then: the fix was out by that day, whenever the machine was enrolled
    (DECISIONS 202). Otherwise detection. Returns ("release", date), ("fix_seen", datetime) or ("detection", datetime)."""
    day = first_seen.date()
    if released is not None and ((released <= day and not came_back) or (released > day and fix_seen is not None and released <= fix_seen.date())):
        return "release", released
    if fix_seen is not None and fix_seen > first_seen and (released is None or released > day):
        return "fix_seen", fix_seen
    if fix_seen is not None and released is None and fix_seen.date() < day and not came_back:
        return "fix_seen", fix_seen
    return "detection", first_seen


def days_since(since: date | datetime, stop: datetime) -> float:
    """Days from a count's start (ce_clock) to stop. From a release date, whole UTC days: a fix on the 14th day after it
    is within, whatever the hour. From a moment, the elapsed time."""
    return (stop - since).total_seconds() / 86400 if isinstance(since, datetime) else (stop.date() - since).days


def ce_no_fix(fixed_version: str | None, released: date | None, fix_seen: datetime | None, ecosystem: str) -> bool:
    """Whether a missing update has no fix known to Nimstead: nothing to be late with, so it is counted beside the late
    findings (ce_open_no_fix), never among them. A release date is the date of a fix, so a finding with one is never
    fixless; nor is one that has held a fix for what the host still has installed (fix_seen): a fix that drops out of a
    feed is no excuse. A setting, exposure or end-of-support finding has no fixed version by nature and is never called
    fixless."""
    return not fixed_version and released is None and fix_seen is None and ecosystem not in NOT_UPDATES


def ce_deadline(f: Finding, came_back: bool, t: datetime) -> tuple[str | None, str | None, date | None, bool | None]:
    """What a finding's own page says of Cyber Essentials at moment t, by the pack's rules: (why it is in scope, which
    date its 14 days run from, their last day, whether they have passed). All None out of scope. The last day and
    "passed" are None unless the finding is open with a fix to install: a resolved or accepted finding has no deadline
    left, and one with no fix has nothing to be late with. "Passed" is the filter's own test (ce_late_sql): counted from
    a moment, the 14 days end partway through their last day, and the page must not say "end today" of a finding the
    filter already lists. came_back is whether the ledger records its return after a fix (came_back())."""
    why = ce_scope(f.vendor_severity, f.cvss, f.kev, f.ecosystem)
    if why is None:
        return None, None, None, None
    clock, since = ce_clock(f.first_seen, f.released, f.fix_seen, came_back)
    if f.status != "open" or ce_no_fix(f.fixed_version, f.released, f.fix_seen, f.ecosystem):
        return why, clock, None, None
    last, cut = since + timedelta(days=14), t - timedelta(days=14)
    return (why, clock, last.date(), since < cut) if isinstance(since, datetime) else (why, clock, last, since < cut.date())


def came_back(s: Session, org_id: str, ids: list[str] | None = None) -> set[str]:
    """Ids of the organisation's findings that came back after a fix: the ledger's finding_reopened records, read from
    ix_ledger_org_kind_subject alone. ids narrows it to those findings (a page of a list, one finding)."""
    q = select(LedgerEntry.subject).where(LedgerEntry.org_id == org_id, LedgerEntry.kind == "finding_reopened").distinct()
    return set(s.scalars(q if ids is None else q.where(LedgerEntry.subject.in_(ids))))


def ce_late_sql(t: datetime):
    """The Findings filter "past Cyber Essentials' 14 days" at moment t, as a SQL condition on Finding: the open findings
    the pack counts in ce_in_scope_overdue when its period ends at t.

    ce_scope, ce_clock, days_since and ce_no_fix said again in SQL, so the list is filtered, counted and paged by the
    database. A test holds it equal to them on generated findings and at the boundaries (DECISIONS 199). One difference
    is left: the pack reads a finding's opening from the ledger and this reads the finding's own first_seen, which the
    re-match writes at the same moment."""
    cut = t - timedelta(days=14)
    seen_day = func.date(Finding.first_seen)  # the UTC day, on SQLite and PostgreSQL alike
    back = exists().where(LedgerEntry.org_id == Finding.org_id, LedgerEntry.kind == "finding_reopened", LedgerEntry.subject == Finding.id)
    from_release = and_(Finding.released.is_not(None), or_(and_(Finding.released <= seen_day, ~back),
                                                          and_(Finding.released > seen_day, Finding.fix_seen.is_not(None), Finding.released <= func.date(Finding.fix_seen))))
    from_fix_seen = and_(Finding.fix_seen.is_not(None), or_(
        and_(Finding.fix_seen > Finding.first_seen, or_(Finding.released.is_(None), Finding.released > seen_day)),
        and_(Finding.released.is_(None), func.date(Finding.fix_seen) < seen_day, ~back)))  # held before the machine was seen
    late = case((from_release, Finding.released < cut.date()), (from_fix_seen, Finding.fix_seen < cut), else_=Finding.first_seen < cut)
    in_scope = or_(Finding.vendor_severity.in_(VENDOR_HIGH), Finding.cvss >= 7, Finding.kev,
                   and_(Finding.vendor_severity.is_(None), Finding.cvss.is_(None), Finding.ecosystem.not_in(NOT_UPDATES)))
    no_fix = and_(or_(Finding.fixed_version.is_(None), Finding.fixed_version == ""), Finding.released.is_(None), Finding.fix_seen.is_(None), Finding.ecosystem.not_in(NOT_UPDATES))
    return and_(Finding.status == "open", in_scope, late, ~no_fix)


CE_SOON = timedelta(days=7)


def ce_soon_sql(t: datetime):
    """The Findings filter "Cyber Essentials' 14 days end within a week" at moment t: not past them yet, and past them
    a week on if nothing changes. The list to work from before a deadline is missed."""
    return and_(ce_late_sql(t + CE_SOON), ~ce_late_sql(t))


def build_pack(s: Session, org_id: str, start: datetime, end: datetime, with_entries: bool = True) -> dict:
    """Build the evidence dictionary for org_id and inclusive period start through end.

    s is the caller-owned Session. start and end are naive UTC datetimes; the function does
    not validate their order. with_entries=True embeds period ledger dictionaries. False
    puts an integer count in ledger.entries. Both modes include the period head hash.
    Return organisation identity, source basis, current assets, findings, metrics, controls,
    deadline changes, forward-only changes and ledger/checkpoint data. See the evidence
    format reference for field definitions. No signature, commit or independent chain
    verification occurs here. Database, checkpoint storage and malformed-record errors propagate.
    """
    org = s.get(Org, org_id)
    every = s.scalars(select(Asset).where(Asset.org_id == org_id)).all()
    # a device with no agent is named by its address, which can be personal data: "device", as in the ledger, and it is
    # counted on its own, so "assets" matches the Assets page (DECISIONS 133)
    assets = [a for a in every if a.kind != "device"]
    findings = s.execute(select(Finding.id, Finding.asset_id, Finding.vuln_id, Finding.package, Finding.status, Finding.priority,
                                Finding.cvss, Finding.kev, Finding.ecosystem, Finding.fixed_version, Finding.released, Finding.fix_seen, Finding.vendor_severity,
                                Finding.first_seen).where(Finding.org_id == org_id, Finding.first_seen <= end)).all()
    host = {a.id: "device" if a.kind == "device" else a.hostname for a in every}
    sla_by_priority = sla_days(org)

    # Lifecycle times (opened, resolved, came back) come from the hash-chained ledger, not the mutable findings table:
    # editing those in the database can't make a control pass without breaking the chain. The vendor's facts (release
    # date, rating, the moment a fix was first held) are read from the finding, as its score and status always were.
    opened, closed_at, reopened = {}, {}, set()
    for e in s.execute(select(LedgerEntry.ts, LedgerEntry.kind, LedgerEntry.subject).where(LedgerEntry.org_id == org_id,
                                                 LedgerEntry.kind.in_(("finding_opened", "finding_reopened", "finding_resolved")))
                       .order_by(LedgerEntry.seq)):
        ts = datetime.fromisoformat(e.ts).replace(tzinfo=None)
        if e.kind == "finding_resolved":
            closed_at[e.subject] = ts
        elif e.kind == "finding_reopened":
            # a regression starts a new exposure: timed from its return, not from a first detection that was fixed
            opened[e.subject] = ts
            closed_at.pop(e.subject, None)
            reopened.add(e.subject)
        else:
            opened.setdefault(e.subject, ts)
    # Each finding is held to the deadline in force when it was detected.
    sla_at = sla_history(s, org_id)
    rows, ttr = [], []
    m = dict.fromkeys(["resolved", "resolved_within_sla", "overdue_open", "ce_in_scope_resolved",
                       "ce_in_scope_resolved_in_14d", "ce_in_scope_overdue", "ce_from_release", "ce_from_fix_seen", "ce_from_detection",
                       "ce_vendor_rated", "ce_unscored", "ce_open_no_fix", "ce_unsupported_open", "ce_unsupported_accepted",
                       "critical_overdue_30d", "critical_from_release", "critical_from_fix_seen", "critical_from_detection"], 0)
    by_platform: dict[str, dict[str, int]] = defaultdict(lambda: dict.fromkeys(("in_scope", "from_release", "from_fix_seen", "from_detection"), 0))
    auto_off = set()  # machines whose policy turns automatic updates off (Windows; the agent reads no other)
    # each row is unpacked once: reading a dozen fields by name from half a million rows costs a second (sandbox/perf.py scale)
    for fid, asset_id, vuln_id, package, status, priority, cvss, kev, eco, fixed_version, rel, fix_seen, vendor, own_seen in findings:
        if fid not in opened:
            continue  # no ledger record: not evidence (counted in metrics below)
        first_seen = opened[fid]
        if fix_seen == own_seen:
            # held from the moment the finding was seen. The ledger's record of that moment is written an instant later,
            # which across midnight would read as a fix held on an earlier day
            fix_seen = first_seen
        resolved_at = closed_at.get(fid) if status == "resolved" else None
        closed = resolved_at if resolved_at and resolved_at <= end else None
        if closed and closed < start:
            continue  # closed before the period: out of scope
        days = ((closed or end) - first_seen).total_seconds() / 86400
        sla = sla_at(first_seen).get(priority, 180)
        if vuln_id in AUTO_UPDATE_OFF and status != "resolved":  # automatic updates off, as things stand
            auto_off.add(host.get(asset_id, "?"))
        why = ce_scope(vendor, cvss, kev, eco)
        ce = why is not None
        within = days <= sla
        # Cyber Essentials allows 14 days from the vendor's release and PCI DSS 6.3.3 a month, so that date starts their
        # counts where one is held and may be used (ce_clock)
        # rel: stored by the re-match from the vendor's records (scan.vendor_facts)
        clock, since = ce_clock(first_seen, rel, fix_seen, fid in reopened)
        age = days if clock == "detection" else days_since(since, closed or end)  # from detection the two counts are one
        ce_late = age > 14
        if closed:
            m["resolved"] += 1
            m["resolved_within_sla"] += within
            ttr.append(days)
            if ce:
                m["ce_in_scope_resolved"] += 1
                m["ce_in_scope_resolved_in_14d"] += not ce_late
        elif status == "open":
            m["overdue_open"] += not within
            # the scheme's 14 days run from a fix being available: with none known there is nothing to be late with, so
            # the finding is counted beside the late ones (ce_open_no_fix), never dropped
            no_fix = ce_no_fix(fixed_version, rel, fix_seen, eco)
            m["ce_in_scope_overdue"] += ce and ce_late and not no_fix
            m["ce_open_no_fix"] += ce and ce_late and no_fix
            # software past its vendor's end of support: scan.py ranks an ended product fix-now and one that is only
            # ending planned, and nothing else sets an end-of-support finding's priority
            m["ce_unsupported_open"] += eco == "Lifecycle" and priority == "fix-now"
            if (cvss or 0) >= 9 or kev:
                m["critical_overdue_30d"] += age > 30
                m["critical_from_" + clock] += 1
        elif status == "accepted":  # a recorded decision, counted apart; the scheme has no such allowance, so it fails the control all the same
            m["ce_unsupported_accepted"] += eco == "Lifecycle" and priority == "fix-now"
        counted = ce and (closed or status == "open")  # an accepted finding is judged by neither clock
        if counted:
            m["ce_from_" + clock] += 1
            by = by_platform[eco]  # by ecosystem here, folded into platforms after the loop
            by["in_scope"] += 1
            by["from_" + clock] += 1
            m["ce_vendor_rated"] += why == "vendor"
            m["ce_unscored"] += why == "unrated"
        rows.append({
            "vuln_id": vuln_id, "package": package, "host": host.get(asset_id, "?"), "priority": priority,
            "cvss": cvss, "kev": kev, "status": "resolved" if closed else status,
            "first_seen": first_seen.isoformat(), "resolved_at": closed.isoformat() if closed else None,
            # the facts the finding was judged by, on the signed row: the vendor's release date and rating, when a fix first
            # appeared, why it is in Cyber Essentials' scope and which date its 14 days ran from
            "released": rel.isoformat() if rel else None,
            # held from the day the finding was seen: no arrival to tell
            "fix_seen": fix_seen.isoformat() if fix_seen and (fix_seen > first_seen or fix_seen.date() < first_seen.date()) else None,
            "vendor_severity": vendor,
            "ce_scope": why if counted else None,
            "ce_clock": clock if counted else None,
            "days_open": round(days, 1), "sla_days": sla, "within_sla": within,
        })
    auto_off = sorted(auto_off)
    m["ce_auto_update_off"] = len(auto_off)
    # where a vendor's date is used and where it isn't, for each platform with a finding in scope
    folded: dict[str, dict[str, int]] = {}
    for eco, n in by_platform.items():
        into = folded.setdefault(platform(eco), dict.fromkeys(n, 0))
        for k, v in n.items():
            into[k] += v
    m["ce_by_platform"] = {k: folded[k] for k in sorted(folded)}
    m["findings_without_ledger_record"] = sum(1 for f in findings if f.id not in opened)
    m["assets"] = len(assets)
    m["network_devices"] = len(every) - len(assets)
    m["assets_reporting"] = sum(1 for a in assets if start <= a.last_seen <= end or a.last_seen > end)
    m["assets_silent_now"] = sum(1 for a in assets if a.kind == "host" and a.last_seen < end - timedelta(hours=14))  # as Assets' "not reporting"
    m["mttr_days"] = round(sum(ttr) / len(ttr), 1) if ttr else None
    ran = s.execute(select(RemediationJob.approved_by, RemediationJob.created_by).where(RemediationJob.org_id == org_id, RemediationJob.updated >= start,
                                                             RemediationJob.updated <= end,
                                                             RemediationJob.status.not_in(("planned", "cancelled")))).all()
    m["changes"], m["changes_authorised"] = len(ran), sum(1 for by, _ in ran if by)
    m["changes_self_approved"] = sum(1 for by, made in ran if by and by == made)  # no second person checked it (CC8.1)
    # fixes approved as forward-only (no automatic rollback, plan T22), listed apart so an auditor sees each one
    forward_only = [{"job": j.id, "host": host.get(j.asset_id, "?"), "summary": j.summary, "approved_by": j.approved_by,
                     "status": j.status, "updated": j.updated.isoformat()} for j in s.scalars(select(RemediationJob).where(
        RemediationJob.org_id == org_id, RemediationJob.manager == "winget", RemediationJob.updated >= start,
        RemediationJob.updated <= end, RemediationJob.status.not_in(("planned", "cancelled"))))]
    m["forward_only_changes"] = len(forward_only)

    s_iso, e_iso = start.replace(tzinfo=UTC).isoformat(), end.replace(tzinfo=UTC).isoformat()
    # deadline changes made in the period, listed (and counted in SI-2) so an auditor sees them
    sla_changes = [{"ts": ts, "by": d.get("by"), "sla_days": d["sla_days"]} for ts, d in s.execute(
        select(LedgerEntry.ts, LedgerEntry.data).where(LedgerEntry.org_id == org_id, LedgerEntry.kind == "policy_changed",
                                                       LedgerEntry.ts >= s_iso, LedgerEntry.ts <= e_iso)) if "sla_days" in d]
    m["sla_changes"] = len(sla_changes)
    # checkpoints before the head: one the hourly run writes in between would otherwise sit past it, and the verifier
    # reads a checkpoint past the head as removed entries
    checkpoints = load_checkpoints(org_id) if with_entries else []  # the Evidence page shows none of them
    head = s.scalar(select(LedgerEntry).where(LedgerEntry.org_id == org_id).order_by(LedgerEntry.seq.desc()).limit(1))
    in_period = (LedgerEntry.org_id == org_id, LedgerEntry.ts >= s_iso, LedgerEntry.ts <= e_iso)
    if with_entries:
        entries = [entry_dict(e) for e in s.execute(select(*LEDGER_COLS).where(*in_period).order_by(LedgerEntry.seq))]
        period_head = entries[-1]["hash"] if entries else GENESIS
    else:
        entries = s.scalar(select(func.count()).select_from(LedgerEntry).where(*in_period))
        period_head = s.scalar(select(LedgerEntry.hash).where(*in_period).order_by(LedgerEntry.seq.desc()).limit(1)) or GENESIS
    # One server key signs every tenant's packs and anyone can name an org anything, so the signed body also says who
    # the tenant provably is: its id, when it was created, and the domains it proved by DNS (which no other org can hold).
    domains = {*org.sso_verified_domains, *(a.hostname for a in assets if a.kind == "external" and a.verified_at is not None)}
    composite = slh_signer() is not None
    return {
        "format": verify_pack.COMPOSITE if composite else "nimstead-evidence/1",
        "organisation": org.name,
        "organisation_id": org.id,
        "organisation_created": org.created.replace(tzinfo=UTC).isoformat(),
        "verified_domains": sorted(domains),
        "generated_at": datetime.now(UTC).isoformat(),
        "period": {"from": s_iso, "to": e_iso},
        "basis": ("Findings reflect stored agent, SBOM and external-scan observations evaluated against current detection data. "
                  "Time to remediate and the priority deadlines measure first recorded detection to recorded resolution. "
                  "UK Cyber Essentials and PCI DSS 6.3.3 count from the vendor's release date where one is held; failing that, from "
                  "the day Nimstead first held a fix, where one arrived for a finding that had none or was held before the "
                  "machine was first seen; and from detection otherwise. Each finding's row says which. "
                  "Release dates read: Microsoft's first publication of each CVE (for Microsoft 365 Apps and Office LTSC, the "
                  "monthly release that listed the fix), the Apple release that first carried the fix, and Ubuntu's, Debian's, "
                  "Rocky Linux's and SUSE's security notices. None is read for AlmaLinux, Alpine, application packages or "
                  "third-party apps. "
                  "Resolution can reflect changes in observations or advisory data. "
                  "The ledger records detections, resolutions and received inventory events under its logging policy. "
                  + ("This pack is signed with Ed25519 and SLH-DSA-SHA2-192s (quantum-safe): both signatures must verify."
                     if composite else "This pack is signed with Ed25519.")),
        "sla_days": sla_by_priority,
        "sla_changes": sla_changes,
        "metrics": m,
        "controls": _controls(m, sla_by_priority, auto_off),
        "forward_only_changes": forward_only,
        "assets": [{"hostname": a.hostname, "os": a.os_name, "last_seen": a.last_seen.isoformat()} for a in assets],
        "findings": rows,
        # chain_head pins the whole chain at signing time; compare across successive packs to detect rewritten history
        "ledger": {"entries": entries, "head_hash": period_head,
                   "chain_head": {"seq": head.seq, "hash": head.hash} if head else {"seq": 0, "hash": GENESIS},
                   "checkpoints": checkpoints,
                   # every entry up to here is pinned by a hash-based signature too: forging it needs SHA-2 broken
                   "quantum_safe_from": next((cp["seq"] for cp in checkpoints if "slh_sig" in cp), None)},
        # keys rotated out of Vault that signed older checkpoints; this pack's signature vouches for them
        **({"earlier_keys": [_pem(k).decode() for k in verification_keys()[:-1]]} if with_entries else {}),
        # likewise the SLH-DSA versions rotated out of Vault; they count only under this pack's own SLH-DSA signature
        **({"earlier_slh_keys": [slhdsa.public_pem(k).decode() for k in slh_public_keys()[:-1]]} if with_entries else {}),
    }


README = """Verify offline. Use nothing from this zip except pack.json and pack.sig: whoever handed you the
zip could have changed anything else in it.

1. Get these from Nimstead out of band (its website, contract or an email from them, not from this zip):
   the public key fingerprint and the SHA-256 of verify.py. The server publishes both at /api/evidence/public-key.
2. Get verify.py the same way (the server serves it at /api/evidence/verify.py), check its SHA-256, then run:
     pip install cryptography
     python verify.py pack.json pack.sig public_key.pem{slh_args} --expect-fingerprint <FINGERPRINT>
   Or check the {signature} alone with standard tools and {keys} you obtained out of band:
     base64 -d pack.sig > pack.sig.bin
     openssl pkeyutl -verify -pubin -inkey trusted_key.pem -rawin -in pack.json -sigfile pack.sig.bin
{openssl_slh}3. Check the pack is from the organisation you are auditing: verified_domains must include a domain it owns
   (each is proven by DNS and can't be held by another organisation), and organisation_id should match its earlier packs.

Fingerprint of the {signed_by} (compare, don't trust): {fp}
"""
README_SLH = {
    "slh_args": " \\\n       --slh-sig pack.slh-dsa.sig --slh-key public_key_slh-dsa.pem",
    "signature": "two signatures (both must verify)", "keys": "public keys",
    "openssl_slh": ("     base64 -d pack.slh-dsa.sig > pack.slh-dsa.sig.bin   # SLH-DSA needs OpenSSL 3.5 or later\n"
                    "     openssl pkeyutl -verify -pubin -inkey trusted_key_slh-dsa.pem -rawin -in pack.json \\\n"
                    "       -sigfile pack.slh-dsa.sig.bin\n"),
    "signed_by": "two keys that signed this pack, Ed25519 and SLH-DSA-SHA2-192s together",
}
README_ED = {"slh_args": "", "signature": "signature", "keys": "a public key", "openssl_slh": "", "signed_by": "key that signed this pack"}


def verifier_source() -> str:
    """Return the installed offline verifier source as UTF-8 text; file I/O errors propagate."""
    return Path(verify_pack.__file__).read_text(encoding="utf-8")


def verifier_sha256() -> str:
    """Return the SHA-256 hex digest of verifier_source() encoded as UTF-8."""
    return hashlib.sha256(verifier_source().encode()).hexdigest()


def pack_zip(pack: dict) -> bytes:
    """Sign pack and return ZIP bytes containing JSON, signatures, public keys, and instructions.

    pack is the dictionary from build_pack(). A format 2 pack also gets pack.slh-dsa.sig and public_key_slh-dsa.pem,
    and its README's fingerprint pins both keys. This function does not independently validate the
    ledger. JSON encoding and signing/storage backend errors propagate."""
    key = signing_key()
    body = canonical(pack)
    files = {"pack.json": body, "pack.sig": base64.b64encode(key.sign(body)).decode(), "public_key.pem": public_pem(key)}
    slh_pem, words = None, README_ED
    if pack["format"] == verify_pack.COMPOSITE:
        if not (slh := slh_signer()):
            raise ValueError("a format 2 pack needs the SLH-DSA key")
        files["pack.slh-dsa.sig"] = base64.b64encode(slh.sign(body)).decode()
        files["public_key_slh-dsa.pem"] = slh_pem = slhdsa.public_pem(slh.public_keys()[-1])
        words = README_SLH
    # verify.py is not shipped here: the checker can't come with what it checks
    files["README.txt"] = README.format(fp=verify_pack.fingerprint(files["public_key.pem"], slh_pem), **words)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(name, data)
    return buf.getvalue()


def default_period(days: int = 90) -> tuple[datetime, datetime]:
    """Return naive UTC (start, end) datetimes spanning days before the current time.

    days defaults to 90 and is passed to timedelta without range validation."""
    end = datetime.now(UTC).replace(tzinfo=None)
    return end - timedelta(days=days), end
