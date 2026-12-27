"""HTTP API. Web users authenticate with a session cookie; agents with a per-asset bearer key."""

import base64
import csv
import functools
import hashlib
import html
import io
import ipaddress
import json
import logging
import os
import re
import secrets
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import parse_qs, urlencode, urlsplit

import dns.exception
import httpx
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import Integer, and_, case, delete, func, or_, select
from sqlalchemy.orm import Session, load_only

from nimstead import (
    access,
    ai,
    autoupdate,
    containers,
    engine,
    evidence,
    external,
    keys,
    lifecycle,
    macapps,
    mfa,
    neighbours,
    notify,
    progress,
    remediate,
    runtime,
    sbom,
    sso,
    tickets,
    updates,
    verify_pack,
    winbaseline,
    windrivers,
)
from nimstead.db import (
    ApiToken,
    Asset,
    AssetAccess,
    AssetRuntime,
    AuthFailure,
    Container,
    DirectoryComputer,
    EnrollToken,
    Epss,
    Finding,
    InstalledPackage,
    LedgerEntry,
    Neighbour,
    Notification,
    Org,
    PendingLogin,
    PendingSignup,
    RemediationJob,
    ScanRecord,
    Ticket,
    TicketSettings,
    User,
    WebSession,
    make_sessionmaker,
    now,
)
from nimstead.engine import fleet as engine_fleet
from nimstead.engine import model as engine_model
from nimstead.engine.collection import valid_document
from nimstead.netguard import check_public_url
from nimstead.scan import app_coverage, rescan
from nimstead.slhdsa import slh_verify
from nimstead.versions import highest
from nimstead.winapps_evidence import EVIDENCE as WINAPP_EVIDENCE


def session_cookie() -> str:
    """The session cookie's name: __Host- whenever cookies are Secure, so a sibling subdomain can't plant one (audit)."""
    return ("__Host-" if SECURE_COOKIES else "") + "nimstead_session"


def sso_cookie() -> str:
    """The SSO flow cookie's name; with __Host- its path must be /, so it is / always."""
    return ("__Host-" if SECURE_COOKIES else "") + "nimstead_sso"


log = logging.getLogger(__name__)
INSTALL_SH = Path(__file__).parent / "static" / "install.sh"
INSTALL_PS1 = Path(__file__).parent / "static" / "install.ps1"
WEB_DIST = Path(os.environ.get("NIMSTEAD_WEB_DIST", Path(__file__).parents[3] / "web" / "dist"))
# ponytail: agent served from the repo checkout; ship it as package data (and signed) when packaging releases
AGENT_FILE = Path(os.environ.get("NIMSTEAD_AGENT_FILE", Path(__file__).parents[3] / "agent" / "nimstead_agent.py"))


@functools.cache
def latest_agent_version() -> str:
    """Return the first quoted AGENT_VERSION assignment found in served source.

    Read AGENT_FILE as UTF-8. Missing/unreadable files or no match return empty text.
    The result is process-cached, including an empty result. Decode errors propagate.
    A version mismatch alone does not establish that a host is older."""
    try:
        m = re.search(r'^AGENT_VERSION = "([^"]+)"', AGENT_FILE.read_text(encoding="utf-8"), re.M)
    except OSError:
        return ""
    return m.group(1) if m else ""


# Signed release manifest for the agent this server ships (DECISIONS 31). Written by deploy/update.sh or the daily
# release check (feeds.check_release); a dev checkout has none, so agents never update from it.
RELEASE_DIR = Path(os.environ.get("NIMSTEAD_RELEASE_DIR", Path(__file__).parents[3] / "release"))


def release_keys() -> list[str]:
    """Return public-key hex strings pinned in the served agent source, or [] if its assignment is absent.

    Reading AGENT_FILE can raise OSError."""
    m = re.search(r"^RELEASE_KEYS = \[(.*?)\]", AGENT_FILE.read_text(encoding="utf-8"), re.M | re.S)  # wrapped or not
    return re.findall(r'"([0-9a-f]{64})"', m.group(1)) if m else []


def release_keys_slh() -> list[str]:
    """Return the SLH-DSA-SHA2-192s public-key hex strings pinned in the served agent (RELEASE_KEYS_SLH), or [].

    Each list holds one key length (Ed25519 64 hex digits, SLH-DSA 96), so neither pattern can drop the other's keys.
    Reading AGENT_FILE can raise OSError."""
    m = re.search(r"^RELEASE_KEYS_SLH = \[(.*?)\]", AGENT_FILE.read_text(encoding="utf-8"), re.M | re.S)
    return re.findall(r'"([0-9a-f]{96})"', m.group(1)) if m else []


@functools.cache
def migration_head() -> str:
    """Return the current Alembic migration-head revision from the packaged configuration.

    The result is process-cached. Missing configuration or an invalid revision graph raises an Alembic error."""
    from alembic.config import Config
    from alembic.script import ScriptDirectory
    return ScriptDirectory.from_config(Config(str(Path(__file__).parents[2] / "alembic.ini"))).get_current_head()


def migration_state(s: Session) -> str:
    """Return head, behind or unmanaged from Session s's schema state.

    Missing alembic_version means unmanaged on any backend. Otherwise compare the
    first selected version with process-cached migration_head. No migration runs.
    Database/configuration errors propagate. This is not a full schema inspection."""
    from sqlalchemy import inspect, text
    if not inspect(s.get_bind()).has_table("alembic_version"):
        return "unmanaged"
    return "head" if s.execute(text("SELECT version_num FROM alembic_version")).scalar() == migration_head() else "behind"


def agent_update_status(a: Asset, paused: bool, release: bool) -> str:
    """Return a UI classification from stored asset a, paused flag and release availability.

    A reported version equal to or newer than the served one is current before other
    checks (agents only ever move to a strictly newer release). False auto_update
    is off; missing capability or signed release is reinstall. Otherwise paused wins,
    then a recorded error means failed, else updating. This does not prove a newer
    channel-eligible release or predict the next run. Source/file errors can propagate."""
    served = latest_agent_version()
    mine, theirs = updates.vtuple(a.agent_version or ""), updates.vtuple(served)
    if a.agent_version == served or (mine and theirs and mine > theirs):
        return "current"
    if not a.auto_update:
        return "off" if a.auto_update is False else "reinstall"  # None: agent too old to update itself
    if not release:
        return "reinstall"  # this server has no signed release for the agent it serves
    if paused:
        return "paused"
    return "failed" if a.agent_update_error else "updating"


def verify_manifest(manifest: bytes, sig: str, slh_sig: str | None = None) -> dict | None:
    """Return a JSON dictionary signed over exact manifest bytes by a served-agent key.

    sig is strict base64 text. Once the served agent pins an SLH-DSA key, slh_sig (the
    release.json.slh-dsa.sig text) must verify too, as the agent itself requires (DECISIONS 174).
    Invalid base64/JSON, nonobject JSON or unmatched
    signatures return None. Does not validate required fields, versions, hashes,
    channels or runtimes. AGENT_FILE read/decoding and incompatible argument errors propagate."""
    try:
        raw_sig, rel = base64.b64decode(sig.strip(), validate=True), json.loads(manifest)
    except ValueError:
        return None
    if not isinstance(rel, dict):
        return None
    for k in release_keys():
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(k)).verify(raw_sig, manifest)
            break
        except InvalidSignature:
            continue
    else:
        return None
    if slh := release_keys_slh():
        try:
            raw_slh = base64.b64decode((slh_sig or "").strip(), validate=True)
        except ValueError:
            return None
        if not any(slh_verify(bytes.fromhex(k), manifest, raw_slh) for k in slh):
            return None
    return rel


def signed_release() -> dict | None:
    """{release, sig[, slh_sig]} when RELEASE_DIR holds a manifest signed by the pinned keys for exactly the agent served
    here, else None. slh_sig is the release.json.slh-dsa.sig text, when that file is there.
    Agents verify it themselves. This helper only checks relay eligibility.
    release is the exact manifest decoded as text and sig is stripped base64 text.
    Missing/unreadable files return None. This does not compare the platform version,
    commit or channel. Decoding, key-backend and unexpected cryptography errors propagate."""
    try:
        manifest, sig = (RELEASE_DIR / "release.json").read_bytes(), (RELEASE_DIR / "release.json.sig").read_text().strip()
        agent_sha = hashlib.sha256(AGENT_FILE.read_bytes()).hexdigest()
    except OSError:
        return None
    try:
        slh = (RELEASE_DIR / "release.json.slh-dsa.sig").read_text().strip()
    except OSError:
        slh = None
    rel = verify_manifest(manifest, sig, slh)
    if not (rel and rel.get("agent_sha256") == agent_sha):
        return None
    return {"release": manifest.decode(), "sig": sig, **({"slh_sig": slh} if slh else {})}


SECURE_COOKIES = os.environ.get("NIMSTEAD_SECURE_COOKIES", "1") != "0"
ph = PasswordHasher()
NO_PASSWORD = "!"  # noqa: S105  never a valid argon2 hash
DUMMY_HASH = ph.hash("nimstead-dummy-password")
MAX_BODY = 10 * 1024 * 1024
ENROLL_TOKEN_DAYS = 30
LOGIN_MAX_FAILURES, LOGIN_WINDOW = 10, 15 * 60
LOGIN_MAX_PER_EMAIL = 100  # across all addresses, but only stops addresses that already failed: no one can lock out the owner
SIGNUP_MAX_PER_HOUR = 10  # per client address: signup necessarily says whether an email is taken, so keep probing slow
EXTSCAN_MAX_PER_HOUR = 10  # manual outside-in scans per org (the hourly feed run scans every verified target anyway)
EXTVERIFY_MAX_PER_HOUR = 30  # ownership checks per org: each one fetches from a server the org names
CONFIRM_MAIL_MAX_PER_HOUR = 20  # alert-recipient confirmation emails per org
TEST_ALERT_MAX_PER_HOUR = 5
RATE_WINDOW = 3600
SIGNUP_LINK_HOURS = 24
RESET_LINK_HOURS = 1
SESSION_DAYS, SESSION_IDLE = 14, timedelta(hours=12)
MFA_SETUP_SECONDS = 600
INVITE_MAX_PER_HOUR = 20  # per org
RESET_MAX_PER_HOUR = 10  # per client address
MFA_MAX_FAILURES = 10  # wrong codes per account in LOGIN_WINDOW, from any address
EXPORT_MAX_PER_HOUR = 30  # CSV exports per org
PROGRESS_MAX_PER_HOUR = 120  # whole-ledger replays per org (a page load is one; CSVs count as exports)
EVIDENCE_PACKS_PER_HOUR = 20  # signed packs per person: each holds the period's whole ledger in memory and stores a checkpoint
# an owner name (DECISIONS 145): no control characters, and none that hide text or reverse it, so one team can't pass
# for another in a list, a CSV or a chat message
OWNER_PATTERN = r"^[^\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]*$"
# Per-tenant quotas: anyone can sign up, so one org mustn't be able to load the shared server
MAX_ASSETS_PER_ORG = int(os.environ.get("NIMSTEAD_MAX_ASSETS_PER_ORG", "5000"))
ENROLL_MAX_PER_TOKEN_HOUR = int(os.environ.get("NIMSTEAD_ENROLL_MAX_PER_TOKEN_HOUR", "2000"))  # a fleet rollout enrols fast
ORG_INVENTORY_MAX_PER_HOUR = int(os.environ.get("NIMSTEAD_ORG_INVENTORY_MAX_PER_HOUR", "20000"))
ORG_NETCHECKS_MAX_PER_HOUR = 2000  # network-check reports per org: hosts send one per report (6-hourly), so many fake hosts can't flood the ledger
UNMANAGED_MAX_PER_HOUR = 120  # per person or read token: the unmanaged list reads the whole org's neighbour rows, as attack paths read every report
UNMANAGED_ORG_MAX_PER_HOUR = 1000  # and for the whole org, so many tokens can't add up to more
AI_MAX_PER_USER_HOUR, AI_MAX_PER_ORG_HOUR = 30, 200  # each call costs the operator's Anthropic credits


def open_signup() -> bool:
    """Dev/test/demo only: NIMSTEAD_OPEN_SIGNUP=1 creates accounts instantly, which says whether an email is taken."""
    if os.environ.get("NIMSTEAD_OPEN_SIGNUP") == "1":
        log.warning("NIMSTEAD_OPEN_SIGNUP=1: sign-up reveals which emails have accounts (never in production)")
        return True
    return False
INVENTORY_MIN_SECONDS = int(os.environ.get("NIMSTEAD_INVENTORY_MIN_SECONDS", "30"))
SBOM_MAX_PER_HOUR = 60  # uploads per asset: a large SBOM takes seconds to ingest, on the shared worker threads


def sha(token: str) -> str:
    """Return the SHA-256 hex digest of UTF-8 token text for credential lookup."""
    return hashlib.sha256(token.encode()).hexdigest()


def client_key(request: Request) -> str:
    """Return request client text for rate keys, grouping parsed IPv6 addresses by /64.

    Missing client yields ?. Invalid address text is retained. Proxy-header trust
    belongs to server configuration. No independent network identity check occurs."""
    ip = request.client.host if request.client else "?"  # behind a proxy: uvicorn --proxy-headers --forwarded-allow-ips
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    return str(ipaddress.ip_network(f"{a}/64", strict=False)) if a.version == 6 else ip


def csp(index: Path) -> str:
    """Return the response CSP with hashes of exact attribute-free inline scripts.

    index is a UTF-8 HTML Path. OSError uses no hashes. Decode errors propagate.
    Regex recognizes only literal <script> blocks, not scripts with attributes.
    The policy allows inline styles and data images. It does not set form-action.
    create_app captures this result, so later index changes do not refresh it."""
    try:
        inline = re.findall(r"<script>(.*?)</script>", index.read_text(encoding="utf-8"), re.S)
    except OSError:
        inline = []
    hashes = "".join(f" 'sha256-{base64.b64encode(hashlib.sha256(js.encode()).digest()).decode()}'" for js in inline)
    # style 'unsafe-inline': the confirmation pages and React style props; no form-action: SSO's form redirects to the IdP
    return (f"default-src 'self'; script-src 'self'{hashes}; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "object-src 'none'; base-uri 'none'; frame-ancestors 'none'")


class HashedAssets(StaticFiles):
    """StaticFiles subclass assigning immutable caching to every successful response.

    Caller must supply a directory whose successful paths are safe to cache for a
    year. The subclass does not itself require hashed filenames.
    """
    async def get_response(self, path, scope):
        """Return the static-file response for path and ASGI scope, adding one-year immutable caching on success.

        Missing-file and other errors follow StaticFiles.get_response()."""
        res = await super().get_response(path, scope)
        if res.status_code == 200:
            res.headers["Cache-Control"] = "public, max-age=31536000, immutable"
        return res


def create_app(db_url: str | None = None, oidc_http: httpx.Client | None = None, dns_lookup=None) -> FastAPI:
    """Construct FastAPI routes, middleware and captured database/OIDC context.

    db_url is a truthy database URL override, otherwise normal configuration applies.
    SQLite setup creates tables. PostgreSQL needs migrations separately. oidc_http
    is an optional caller-owned client. dns_lookup supplies TXT name-to-string-list
    observations. No app shutdown hook closes a supplied client here.

    Capture docs enablement, allowed origins, CSP and static-directory availability
    at creation. Other module constants were read at import. Database, configuration,
    decoding and static-mount failures can propagate. Swagger UI is opt-in, while
    /api/openapi.json remains public. Constructing the app does not deploy it."""
    oidc = sso.Oidc(oidc_http)
    Sessions = make_sessionmaker(db_url) if db_url else make_sessionmaker()
    # Swagger UI runs scripts from a CDN on this origin, so it's opt-in; /api/openapi.json is always there for tools
    docs = os.environ.get("NIMSTEAD_API_DOCS") == "1"
    app = FastAPI(title="Nimstead", docs_url="/api/docs" if docs else None, redoc_url=None, openapi_url="/api/openapi.json", max_body_size=MAX_BODY)
    allowed_origins = {o for o in os.environ.get("NIMSTEAD_ALLOWED_ORIGINS", "").split(",") if o}
    # The public https address, as a browser writes an origin: behind a proxy uvicorn doesn't trust, the request itself says http
    public = os.environ.get("NIMSTEAD_PUBLIC_URL", "")
    if m := re.fullmatch(r"(?ai)https://([a-z0-9.\-]+)(?::(\d{1,5}))?(?:/.*)?", public):
        allowed_origins.add(f"https://{m[1].lower()}" + (f":{int(m[2])}" if m[2] and int(m[2]) != 443 else ""))
    elif public and not public.startswith("http://"):
        log.warning("NIMSTEAD_PUBLIC_URL isn't a plain https://host[:port] address: behind a proxy, changes made from it may be refused")
    policy = csp(WEB_DIST / "index.html")
    # findings lists and the JS bundle shrink 5-10x; event streams are skipped by Starlette. BREACH needs a private value
    # reflected next to attacker-chosen text in one response, which these JSON bodies don't carry (no CSRF tokens in bodies)
    app.add_middleware(GZipMiddleware, minimum_size=1024)

    @app.middleware("http")
    async def guard(request: Request, call_next):
        """Apply optional write-Origin checks, then add response security headers.

        request/call_next are the middleware inputs. An Origin-bearing unsafe method
        needs an exact match with the request origin, the https NIMSTEAD_PUBLIC_URL's
        origin or the configured allowlist; the http twin of an allowed https
        origin never matches. Refusal returns
        JSON 403 before downstream/header decoration. Otherwise use setdefault for
        headers, with CSP omitted on opted-in docs paths. Handler errors propagate.
        This is not authentication or independent proxy-origin verification."""
        origin = request.headers.get("origin")
        if request.method not in ("GET", "HEAD", "OPTIONS") and origin:
            # behind a proxy the request says http, so the http twin of an https address looks like its own: it's another site
            twin = origin.startswith("http://") and f"https://{origin[7:]}" in allowed_origins
            same = origin == f"{request.url.scheme}://{request.headers.get('host', '')}" and not twin
            if not same and origin not in allowed_origins:  # CSRF defence beyond SameSite (e.g. sibling subdomains)
                return JSONResponse({"detail": "Cross-origin request refused"}, status_code=403)
        resp = await call_next(request)
        h = resp.headers
        h.setdefault("X-Content-Type-Options", "nosniff")
        h.setdefault("Referrer-Policy", "same-origin")  # not no-referrer: a plain form (SSO, invitations) would send Origin: null, refused above
        h.setdefault("X-Frame-Options", "DENY")
        if not (docs and request.url.path.startswith("/api/docs")):  # opted-in Swagger UI loads from a CDN
            h.setdefault("Content-Security-Policy", policy)
        if SECURE_COOKIES:
            h.setdefault("Strict-Transport-Security", "max-age=31536000")
        return resp

    def db():
        with Sessions() as s:
            yield s

    DB = Annotated[Session, Depends(db)]

    def current_user(request: Request, s: DB) -> User:
        """Return the user authenticated by an eligible nmt_ bearer or session cookie.

        request supplies credentials/method and s is the Session. An exact Bearer
        nmt_ prefix takes precedence over cookies. Require a nonexpired token whose
        creator remains an admin in its organisation, and GET/HEAD method. Other
        headers fall through to cookie lookup. Invalid credentials return 401 and
        token writes 403. Session absolute/idle expiry also returns 401.

        Refresh last-use state after five minutes and commit all pending changes.
        This GET dependency can therefore write. Missing related users and database
        errors can propagate. No live identity-provider validation occurs."""
        auth = request.headers.get("authorization", "")
        if auth.startswith("Bearer nmt_"):  # an org API token: read-only, acts as the admin who made it
            t = s.get(ApiToken, sha(auth.removeprefix("Bearer ")))
            user = s.get(User, t.user_id) if t and not (t.expires and t.expires < now()) else None
            if not user or not user.admin or user.org_id != t.org_id:
                raise HTTPException(401, "Invalid or expired API token")
            if request.method not in ("GET", "HEAD"):
                raise HTTPException(403, "API tokens are read-only")
            if not t.last_used or now() - t.last_used > timedelta(minutes=5):
                t.last_used = now()
                s.commit()
            request.state.api_token = t.token_hash[:12]  # truthy: which token, for per-caller limits
            return user
        token = request.cookies.get(session_cookie())
        ws = s.get(WebSession, sha(token)) if token else None
        if not ws or ws.expires < now() or ws.last_used < now() - SESSION_IDLE:
            raise HTTPException(401, "Not signed in")
        if now() - ws.last_used > timedelta(minutes=5):  # bounded writes: idle time is only checked to the minute
            ws.last_used = now()
            s.commit()
        return s.get(User, ws.user_id)

    CurrentUser = Annotated[User, Depends(current_user)]

    def admin_user(request: Request, user: CurrentUser) -> User:
        """Require an admin browser user and configured local MFA when applicable.

        request carries the API-token marker and user comes from current_user.
        Refuse nonadmins/tokens with 403. Password-origin admins without a stored
        authenticator are refused unless open-signup mode is enabled. This checks
        configuration, not a fresh code or provider MFA assertion."""
        if not user.admin or getattr(request.state, "api_token", False):  # tokens read; admin pages and changes need a person
            raise HTTPException(403, "Only organisation admins can change this")
        if user.origin == "password" and not user.totp_secret and not open_signup():  # whatever path made the session
            raise HTTPException(403, "Set up two-step sign-in first: sign out and sign in again")
        return user

    Admin = Annotated[User, Depends(admin_user)]

    def start_session(s: Session, user: User, resp: Response) -> None:
        """Create a hashed user session, commit s, then set its raw cookie on resp.

        user supplies the identity. Use the configured absolute lifetime and
        HttpOnly/Strict/optional Secure attributes. No previous session is revoked.
        Commit includes caller changes. Cookie/response failure does not undo it."""
        token = secrets.token_urlsafe(32)
        s.add(WebSession(token_hash=sha(token), user_id=user.id, expires=now() + timedelta(days=SESSION_DAYS)))
        s.commit()
        resp.set_cookie(session_cookie(), token, httponly=True, samesite="strict", secure=SECURE_COOKIES, max_age=SESSION_DAYS * 86400)

    # --- agent distribution -----------------------------------------------

    def server_origin(request: Request) -> str:
        """Return NIMSTEAD_PUBLIC_URL, else the request's own base URL, without trailing slashes. Not validated here."""
        return (os.environ.get("NIMSTEAD_PUBLIC_URL") or str(request.base_url)).rstrip("/")

    def installer(request: Request, template: Path, media_type: str) -> Response:
        """Return template's text with the server origin and current channel substituted.

        Require a strict HTTP(S) hostname/port origin, since it's substituted into a script, or
        return 400. Paths and IPv6 literals are outside that pattern. File/channel errors propagate."""
        server = server_origin(request)
        if not re.fullmatch(r"https?://[A-Za-z0-9.\-]+(:\d{1,5})?", server):
            raise HTTPException(400, "Server URL is not safe to embed; set NIMSTEAD_PUBLIC_URL")
        return Response(template.read_text().replace("__SERVER__", server).replace("__CHANNEL__", updates.channel()), media_type=media_type)

    @app.get("/install.sh")
    def install_sh(request: Request):
        """Return the Linux installer with this server's origin and channel (installer()). No authentication is required."""
        return installer(request, INSTALL_SH, "text/x-shellscript")

    @app.get("/install.ps1")
    def install_ps1(request: Request):
        """Return the PowerShell installer with this server's origin and channel (installer()). No authentication is required."""
        return installer(request, INSTALL_PS1, "text/plain")

    @app.get("/agent/nimstead_agent.py")
    def agent_file():
        """Return AGENT_FILE bytes as text/x-python without user authentication.

        This endpoint does not independently verify a manifest or source signature.
        File errors propagate. Callers verify distribution bytes through the signed
        manifest workflow rather than treating a successful download as trust."""
        return Response(AGENT_FILE.read_bytes(), media_type="text/x-python")

    @app.get("/agent/runtime/{arch}.zip")
    def agent_runtime(arch: str):
        """Return application/zip runtime bytes for arch: amd64, arm64 or win32.

        No authentication is required. Require signed_release(), a matching runtime
        entry and the stored file's signed SHA-256. Missing/unsupported/mismatched
        runtimes return 404. Malformed signed runtime data can raise server errors."""
        rt = (json.loads(rel["release"]).get("runtimes") or {}) if (rel := signed_release()) else {}
        if arch not in rt or arch not in ("amd64", "arm64", "win32"):
            raise HTTPException(404, "No signed runtime for this architecture on this server")
        try:
            body = updates.runtime_file(arch).read_bytes()
        except OSError:
            raise HTTPException(404, "Runtime not fetched yet; the hourly feed update fetches it") from None
        if hashlib.sha256(body).hexdigest() != rt[arch]["sha256"]:
            raise HTTPException(404, "Stored runtime doesn't match the signed release")
        return Response(body, media_type="application/zip")

    @app.get("/agent/runtime/darwin-{arch}.tar.gz", responses={200: {"content": {"application/gzip": {}}}})
    def agent_runtime_mac(arch: str):
        """Return the Mac agent's Python for arch (arm64 or x86_64), as signed in the release's mac_runtimes.

        No authentication is required, as for the Windows runtime. Missing, unsigned, unfetched or mismatched runtimes
        return 404: the agent checks the same signed SHA-256 itself before installing anything."""
        rt = (json.loads(rel["release"]).get("mac_runtimes") or {}) if (rel := signed_release()) else {}
        if arch not in ("arm64", "x86_64") or arch not in rt:
            raise HTTPException(404, "No signed Mac runtime for this architecture on this server")
        try:
            body = updates.mac_runtime_file(arch).read_bytes()
        except OSError:
            raise HTTPException(404, "Runtime not fetched yet; the hourly feed update fetches it") from None
        if hashlib.sha256(body).hexdigest() != rt[arch]["sha256"]:
            raise HTTPException(404, "Stored runtime doesn't match the signed release")
        return Response(body, media_type="application/gzip")

    # --- auth --------------------------------------------------------------

    class Signup(BaseModel):
        email: EmailStr
        password: str | None = Field(None, min_length=12, max_length=200)  # first account only: emailed sign-ups choose it from the link
        org_name: str = Field(min_length=1, max_length=200)

    class Login(BaseModel):
        email: EmailStr
        password: str = Field(max_length=200)
        code: str | None = Field(None, max_length=40)  # TOTP or recovery code
        setup: str | None = Field(None, max_length=1000)  # from a {"mfa": "setup"} answer: confirms enrolment with code

    def over_limit(s: Session, key: str, limit: int, seconds: int = RATE_WINDOW) -> bool:
        """Record an attempt and return whether prior count is at least limit.

        s is the Session. key selects the quota and seconds its counting window.
        Housekeeping always removes attempts older than RATE_WINDOW. Add a row and
        commit all pending changes even when refusing. Not an atomic reservation.
        Database failures propagate. Callers choose HTTP errors and retry behavior."""
        s.execute(delete(AuthFailure).where(AuthFailure.ts < now() - timedelta(seconds=RATE_WINDOW)))  # housekeeping
        n = s.scalar(select(func.count()).select_from(AuthFailure).where(AuthFailure.key == key,
                                                                         AuthFailure.ts > now() - timedelta(seconds=seconds)))
        s.add(AuthFailure(key=key))
        s.commit()
        return n >= limit

    def create_account(s: Session, email: str, org_name: str, password_hash: str) -> User:
        """Create/flush an organisation and password-admin User, returning that user.

        s owns the transaction. email/org_name/password_hash are trusted prepared
        values. Append org_created evidence without an explicit commit. Uniqueness,
        database and evidence errors propagate. No session or email is created."""
        org = Org(name=org_name)
        s.add(org)
        s.flush()
        user = User(org_id=org.id, email=email, password_hash=password_hash, admin=True)
        s.add(user)
        s.flush()
        evidence.append(s, org.id, "org_created", org.id, {"by": email, "name": org_name})
        return user

    def public_base() -> str | None:
        """Return NIMSTEAD_PUBLIC_URL without trailing slashes, or None when it isn't set.

        Never the request's own address: anyone sets the Host header, and a reset link built
        from it would carry its token to their site. The value is not URL-validated here."""
        return (os.environ.get("NIMSTEAD_PUBLIC_URL") or "").rstrip("/") or None

    def own_address(request: Request) -> bool:
        """Return whether the browser reached this server by an address no other site can hold.

        That is an allowed Origin (the https NIMSTEAD_PUBLIC_URL, NIMSTEAD_ALLOWED_ORIGINS), or a Host that is
        NIMSTEAD_PUBLIC_URL's, localhost or an IP address. Any other name may be an attacker's, pointed here by
        DNS rebinding: its Origin and Host then agree, so the guard's comparison lets it through. Unreadable is False."""
        if request.headers.get("origin") in allowed_origins:  # a proxy may send its own name for the server as Host
            return True
        try:
            host = request.url.hostname or ""
            return host == "localhost" or host == urlsplit(public_base() or "").hostname or bool(ipaddress.ip_address(host))
        except ValueError:
            return False

    def links_by_mail() -> bool:
        """Return whether account and confirmation links can be emailed: SMTP and NIMSTEAD_PUBLIC_URL are both set."""
        return notify.smtp_configured() and public_base() is not None

    def email_link(s: Session, email: str, purpose: str, org_name: str = "", org_id: str | None = None) -> None:
        """Commit a pending account link, then request best-effort account mail.

        s provides storage, NIMSTEAD_PUBLIC_URL the base URL. email/purpose/org_name/org_id select
        the operation. Replace same-email/purpose/organisation links. Reset expires
        after RESET_LINK_HOURS, others after SIGNUP_LINK_HOURS. Store only a token
        hash. Commit caller changes before mail. Failure does not restore older
        links or prove delivery. Storage/URL preparation errors can propagate."""
        token = secrets.token_urlsafe(32)
        same_org = PendingSignup.org_id == org_id if org_id else PendingSignup.org_id.is_(None)  # one org can't cancel another's invite
        s.execute(delete(PendingSignup).where(PendingSignup.email == email, PendingSignup.purpose == purpose, same_org))
        s.add(PendingSignup(token_hash=sha(token), email=email, purpose=purpose, org_name=org_name, org_id=org_id,
                            expires=now() + timedelta(hours=RESET_LINK_HOURS if purpose == "reset" else SIGNUP_LINK_HOURS)))
        s.commit()
        notify.send_account_email(email, purpose, f"{public_base()}/api/auth/signup/confirm?{urlencode({'token': token})}")

    NEEDS_SMTP = ("this server needs email to be set up (NIMSTEAD_SMTP_URL and NIMSTEAD_PUBLIC_URL). Ask your Nimstead administrator, "
                  "or sign in with single sign-on.")

    @app.post("/api/auth/signup", status_code=201)
    def signup(body: Signup, request: Request, resp: Response, s: DB):
        """Create a first/development admin or acknowledge an email signup request.

        body supplies email, organisation name and optional password. Enforce the
        client signup quota before branch selection. First-user bootstrap requires
        one of the server's own addresses (own_address, else 403 without using the
        quota) and a password, and returns email/org/next=signin with 201, without a session.
        Open-signup mode returns email/org with 201 and a new session.

        Later production signup requires SMTP configuration. Return 202 with
        status=check_email/email for existing or new addresses. Address quota can
        suppress mail. New pending links replace earlier matching links. Quota and
        link writes commit before delivery. HTTP 403/409/422/429 refusals and storage,
        hashing or evidence failures can occur. Acknowledgement is not delivery."""
        first = not s.scalar(select(func.count()).select_from(User))
        if first and not open_signup() and not own_address(request):  # before the quota: the page in the owner's browser shares it
            raise HTTPException(403, "This server has no account yet, and doesn't know the address in your browser. Set NIMSTEAD_PUBLIC_URL "
                                     "to that address and restart the server, or open it as localhost on the machine it runs on.")
        if over_limit(s, "signup:" + client_key(request), SIGNUP_MAX_PER_HOUR):
            raise HTTPException(429, "Too many sign-ups from this address; try again in an hour")
        email = body.email.lower()
        if open_signup() or first:  # the first account sets the server up
            if not body.password:
                raise HTTPException(422, "Choose a password of at least 12 characters")
            if s.scalar(select(User).where(User.email == email)):
                raise HTTPException(409, "An account with that email already exists")
            user = create_account(s, email, body.org_name, ph.hash(body.password))
            if not open_signup():  # an admin's first session comes from signing in, which sets up the second factor
                s.commit()
                return {"email": user.email, "org": body.org_name, "next": "signin"}
            start_session(s, user, resp)
            return {"email": user.email, "org": body.org_name}
        # From here the answer is the same whether or not the email has an account: the address owner gets the next step,
        # and chooses the password from the link, so nobody can pre-set one for an address they don't own.
        if not links_by_mail():
            raise HTTPException(403, "Sign-up on " + NEEDS_SMTP)
        s.execute(delete(PendingSignup).where(PendingSignup.expires < now()))
        if not over_limit(s, "signup-mail:" + email, 3):  # nobody can flood an inbox with sign-up emails
            if s.scalar(select(User.id).where(User.email == email)):
                notify.send_account_email(email, "exists", public_base() + "/signin")
            else:
                email_link(s, email, "signup", org_name=body.org_name)
        resp.status_code = 202
        return {"status": "check_email", "email": email}

    class ResetReq(BaseModel):
        email: EmailStr

    @app.post("/api/auth/password/reset", status_code=202)
    def request_reset(body: ResetReq, request: Request, s: DB):
        """Return 202 status=check_email/email for a reset request.

        body.email is normalized to lowercase. Enforce client quota, then require
        SMTP configuration. Only existing password users below the address quota
        receive a pending-link attempt. Unknown/SSO accounts keep the same success
        shape. Quota checks commit. HTTP 403/429 and storage/backend errors can
        occur. No password or session changes here. Mail receipt is not guaranteed."""
        if over_limit(s, "reset:" + client_key(request), RESET_MAX_PER_HOUR):
            raise HTTPException(429, "Too many reset requests from this address; try again in an hour")
        if not links_by_mail():
            raise HTTPException(403, "Password reset on " + NEEDS_SMTP)
        email = body.email.lower()
        user = s.scalar(select(User).where(User.email == email))
        if user and user.origin == "password" and not over_limit(s, "reset-mail:" + email, 3):
            email_link(s, email, "reset")
        return {"status": "check_email", "email": email}

    def failures(s: Session, key: str) -> int:
        """Count matching AuthFailure rows in the current LOGIN_WINDOW using Session s.

        key is exact text. No row deletion or explicit commit occurs. Query errors
        propagate and autoflush can expose pending changes."""
        since = now() - timedelta(seconds=LOGIN_WINDOW)
        return s.scalar(select(func.count()).select_from(AuthFailure).where(AuthFailure.key == key, AuthFailure.ts > since))

    def second_factor(s: Session, user: User, given: str | None) -> bool:
        """Validate and stage consumption of a TOTP step or recovery code for user.

        Refresh/lock the row through s. given is optional code text. Return True
        and mutate last-step/recovery hashes on success, otherwise False. Recovery
        use appends evidence. Caller commits consumption. PostgreSQL row locking
        differs from SQLite. Secret/backend, evidence and data errors can propagate."""
        s.refresh(user, with_for_update=True)  # PostgreSQL: two requests with the same code can't both pass
        step = mfa.verify(sso.unseal(user.totp_secret), given or "", user.totp_last_step)
        if step:
            user.totp_last_step = step
            return True
        h = mfa.code_hash(given or "")
        if given and h in user.recovery_codes:
            user.recovery_codes = [c for c in user.recovery_codes if c != h]
            evidence.append(s, user.org_id, "mfa_recovery_code_used", user.id, {"email": user.email, "left": len(user.recovery_codes)})
            return True
        return False

    def code_failed(s: Session, user: User, kind: str = "mfa") -> None:
        """Stage one wrong code against user's account-wide cap of this kind; at the cap, alert once a window. Caller commits."""
        s.add(AuthFailure(key=f"{kind}:{user.id}"))
        s.flush()
        if failures(s, f"{kind}:{user.id}") >= MFA_MAX_FAILURES and not failures(s, f"{kind}-alerted:{user.id}"):
            s.add(AuthFailure(key=f"{kind}-alerted:{user.id}"))
            evidence.append(s, user.org_id, "mfa_guessing_stopped", user.id, {"email": user.email})
            notify.notify(s, user.org_id, "mfa_guessing_stopped",
                          f"Sign-in codes for {user.email} were guessed {MFA_MAX_FAILURES} times: "
                          "code entry is paused for 15 minutes. Change that password.", urgent=True)

    def capped_factor(s: Session, user: User, given: str | None) -> bool:
        """second_factor for signed-in routes, under a per-account cap like sign-in's but its own ("mfa-in"):
        a stolen session's guesses must not lock the owner out of signing in to end it.

        The row lock is taken before counting and held until the failure (or the caller's
        success) commits, so simultaneous guesses queue instead of all passing one count.
        Return 429 at the cap; a wrong code is committed here before returning False."""
        s.refresh(user, with_for_update=True)
        if failures(s, "mfa-in:" + user.id) >= MFA_MAX_FAILURES:
            raise HTTPException(429, "Too many wrong codes for this account; try again in 15 minutes")
        if second_factor(s, user, given):
            return True
        code_failed(s, user, "mfa-in")
        s.commit()
        return False

    def mfa_setup(user: User) -> dict:
        """Return setup, secret and uri for a new temporary authenticator proposal.

        user supplies ID/email. Seal the secret/expiry into setup. No user mutation
        or commit occurs. Backend/encoding errors propagate. The secret is sensitive."""
        secret = mfa.new_secret()
        blob = sso.seal(json.dumps({"uid": user.id, "secret": secret, "exp": (now() + timedelta(seconds=MFA_SETUP_SECONDS)).isoformat()}))
        return {"setup": blob, "secret": secret, "uri": mfa.uri(secret, user.email)}

    def finish_mfa_setup(s: Session, user: User, blob: str, given: str | None) -> list[str] | None:
        """Stage a setup secret and return new plaintext recovery codes, otherwise None.

        s/user own persistence. blob supplies sealed setup and given its TOTP code.
        Catch unseal/JSON failures as None. Check user/expiry/code, then replace
        stored secret, last step and recovery hashes and append evidence. Caller
        commits. Invalid decoded shapes/dates and backend/evidence errors can raise.
        This helper does not independently verify an existing authenticator."""
        try:
            d = json.loads(sso.unseal(blob))
        except Exception:  # tampered, foreign or undecryptable
            return None
        if d.get("uid") != user.id or datetime.fromisoformat(d["exp"]) < now():
            return None
        step = mfa.verify(d["secret"], given or "", 0)
        if not step:
            return None
        codes = mfa.recovery_codes()
        user.totp_secret, user.totp_last_step, user.recovery_codes = sso.seal(d["secret"]), step, [mfa.code_hash(c) for c in codes]
        evidence.append(s, user.org_id, "mfa_enrolled", user.id, {"email": user.email})
        return codes

    @app.post("/api/auth/login")
    def login(body: Login, request: Request, resp: Response, s: DB):
        """Return a password-login branch, creating a session only after required MFA.

        body supplies email/password and optional code/setup. request selects rate
        keys. resp receives the session cookie and s commits state/evidence.
        Missing MFA returns required or setup without a session. Setup completion
        adds one-time recovery_codes to email. A normal success returns email.

        Wrong passwords/codes commit failure counters and can request an alert.
        Required SSO refuses nonadmin password login, while admin break-glass
        records evidence and an alert attempt. MFA consumption commits with session
        creation. Return 401/403/429 for refusals. Malformed stored credentials,
        backend, evidence and database errors can propagate after earlier commits."""
        ip = client_key(request)
        keys = ["email:" + body.email.lower(), "email+ip:" + body.email.lower() + "|" + ip, "ip:" + ip]
        per_ip = failures(s, keys[2])
        # The email-wide cap only stops addresses that have failed recently, so an attacker spreading guesses over many
        # addresses still gets slowed but can't lock the real user (or a break-glass admin) out from a clean address.
        if (failures(s, keys[1]) >= LOGIN_MAX_FAILURES or per_ip >= LOGIN_MAX_FAILURES
                or (per_ip and failures(s, keys[0]) >= LOGIN_MAX_PER_EMAIL)):
            raise HTTPException(429, "Too many failed sign-in attempts; try again in 15 minutes")

        def fail(msg: str, code_for: User | None = None):
            # a wrong code changed nothing, so no rollback: that keeps the account row locked until this failure is counted
            if not code_for:
                s.rollback()
            s.execute(delete(AuthFailure).where(AuthFailure.ts < now() - timedelta(seconds=RATE_WINDOW)))  # housekeeping
            s.add_all(AuthFailure(key=k) for k in keys)
            if code_for:
                code_failed(s, code_for)
            s.commit()
            raise HTTPException(401, msg) from None

        user = s.scalar(select(User).where(User.email == body.email.lower()))
        try:
            pw_user = user if user and user.origin == "password" else None  # SSO users have no password
            ph.verify(pw_user.password_hash if pw_user else DUMMY_HASH, body.password)  # same cost whether or not the user exists
            if not pw_user:
                raise VerifyMismatchError
        except VerifyMismatchError:
            fail("Email or password is incorrect")
        if s.get(Org, user.org_id).sso_required and not user.admin:  # after the password: doesn't reveal which emails exist
            raise HTTPException(403, "Your organisation requires single sign-on. Use Continue with SSO.")
        answer: dict = {"email": user.email}
        # Per account, from every address: with the password in hand, spreading code guesses over many IPv6 /64s
        # must not add up to a 6-digit brute force. Only someone who has the password can trip this. The account row is
        # locked (PostgreSQL) from this count until the attempt's failure is committed, so simultaneous guesses queue.
        if (user.totp_secret or user.admin) and body.code:
            s.refresh(user, with_for_update=True)
            if failures(s, "mfa:" + user.id) >= MFA_MAX_FAILURES:
                raise HTTPException(429, "Too many wrong codes for this account; try again in 15 minutes")
        if user.totp_secret:
            if not body.code:
                return {"mfa": "required"}  # no session yet
            if not second_factor(s, user, body.code):
                fail("That code is incorrect or already used", code_for=user)
        elif user.admin:  # admins can drive root/SYSTEM remediation: a password alone is never enough
            if not (body.setup and body.code):
                return {"mfa": "setup", **mfa_setup(user)}
            if not (codes := finish_mfa_setup(s, user, body.setup, body.code)):
                fail("That code doesn't match; check the authenticator app's clock and try again", code_for=user)
            answer["recovery_codes"] = codes  # shown once
        if s.get(Org, user.org_id).sso_required:
            # break-glass: a password admin can still get in if the IdP is broken; loud and on the record
            evidence.append(s, user.org_id, "break_glass_login", user.id, {"email": user.email})
            notify.notify(s, user.org_id, "break_glass_login",
                          f"Break-glass password sign-in by {user.email} while SSO is required", urgent=True)
        else:
            evidence.append(s, user.org_id, "password_login", user.id, {"email": user.email})
        start_session(s, user, resp)
        return answer

    @app.post("/api/auth/logout", status_code=204)
    def logout(request: Request, resp: Response, s: DB):
        """Return 204 after deleting the cookie-selected session when present.

        request supplies the cookie, s commits deletion and resp clears the cookie.
        No current-user dependency or global revocation is required. Storage errors
        can prevent cookie clearing. Other sessions and bearer tokens remain."""
        if token := request.cookies.get(session_cookie()):
            s.execute(delete(WebSession).where(WebSession.token_hash == sha(token)))
            s.commit()
        resp.delete_cookie(session_cookie(), secure=SECURE_COOKIES)

    @app.get("/api/me")
    def me(user: CurrentUser, s: DB):
        """Return email/org/admin/origin/mfa/recovery_codes_left for current_user.

        A session or eligible read token is accepted. MFA describes a stored local
        secret, not provider MFA or a fresh challenge. s reads organisation state.
        Authentication/database errors can occur, including dependency commits."""
        return {"email": user.email, "org": s.get(Org, user.org_id).name, "admin": user.admin, "origin": user.origin,
                "mfa": bool(user.totp_secret), "recovery_codes_left": len(user.recovery_codes)}

    @app.post("/api/me/sessions/revoke", status_code=204)
    def sign_out_everywhere(user: CurrentUser, resp: Response, s: DB):
        """Delete this user's WebSession and ApiToken rows, commit, then clear cookie.

        user requires a browser session, not a fresh code. Append revocation
        evidence through s. Return 204. Agent/upload/enrolment credentials remain.
        Evidence/storage/response errors can occur after partial effects."""
        for model in (WebSession, ApiToken):  # recovering from a stolen session: tokens it could have made go too
            s.execute(delete(model).where(model.user_id == user.id))
        evidence.append(s, user.org_id, "sessions_revoked", user.id, {"by": user.email})
        s.commit()
        resp.delete_cookie(session_cookie(), secure=SECURE_COOKIES)

    class PasswordChange(BaseModel):
        current: str = Field(max_length=200)
        new: str = Field(min_length=12, max_length=200)
        code: str | None = Field(None, max_length=40)

    @app.post("/api/me/password", status_code=204)
    def change_password(body: PasswordChange, request: Request, user: CurrentUser, s: DB):
        """Return 204 after a password-origin user's credential update.

        body supplies current/new passwords and optional second factor. user needs
        a browser session. Commit quota before verification. Preserve only the
        current cookie's session and delete all creator API tokens. Append evidence
        and commit the new hash/code consumption. SSO users return 409, wrong
        credentials 403, rate refusal 429. Backend/storage errors can propagate."""
        if user.origin != "password":
            raise HTTPException(409, "You sign in with single sign-on; change your password with your identity provider")
        if over_limit(s, "pwchange:" + user.id, LOGIN_MAX_FAILURES, LOGIN_WINDOW):
            raise HTTPException(429, "Too many attempts; try again in 15 minutes")
        try:
            ph.verify(user.password_hash, body.current)
        except VerifyMismatchError:
            raise HTTPException(403, "Current password is incorrect") from None
        if user.totp_secret and not capped_factor(s, user, body.code):
            raise HTTPException(403, "Enter a current authenticator code")
        user.password_hash = ph.hash(body.new)
        keep = sha(request.cookies.get(session_cookie(), ""))
        s.execute(delete(WebSession).where(WebSession.user_id == user.id, WebSession.token_hash != keep))  # other devices out
        s.execute(delete(ApiToken).where(ApiToken.user_id == user.id))  # a password change is also how people recover
        evidence.append(s, user.org_id, "password_changed", user.id, {"by": user.email})
        s.commit()

    @app.post("/api/me/mfa/setup")
    def start_mfa(user: CurrentUser):
        """Return setup/secret/uri for a browser-authenticated password user.

        SSO-origin users return HTTP 409. This creates a proposal without changing
        stored MFA or requiring the current password/code. Backend errors propagate."""
        if user.origin != "password":
            raise HTTPException(409, "You sign in with single sign-on; your identity provider handles MFA")
        return mfa_setup(user)

    class MfaConfirm(BaseModel):
        setup: str = Field(max_length=1000)
        code: str = Field(max_length=40)
        current_code: str | None = Field(None, max_length=40)  # replacing an authenticator needs the old one (or a recovery code)
        current_password: str | None = Field(None, max_length=1000)  # the first one needs the password

    @app.post("/api/me/mfa")
    def confirm_mfa(body: MfaConfirm, user: CurrentUser, s: DB):
        """Return recovery_codes after staging and committing an authenticator setup.

        body supplies setup/new code and optional current_code/current_password. user needs a
        browser session. Commit quota first. Existing MFA requires a valid current factor; a
        first authenticator requires the current password.
        Setup success replaces secret/recovery hashes and appends evidence. Existing
        sessions/API tokens remain. SSO-origin users return 409; 403/422/429 for refusal.
        Backend/shape, evidence and storage errors can propagate."""
        if user.origin != "password":  # as start_mfa: no password to check, and the identity provider owns MFA
            raise HTTPException(409, "You sign in with single sign-on; your identity provider handles MFA")
        if over_limit(s, "mfa-setup:" + user.id, LOGIN_MAX_FAILURES, LOGIN_WINDOW):  # not "mfa:": that's sign-in guessing
            raise HTTPException(429, "Too many attempts; try again in 15 minutes")
        if user.totp_secret and not second_factor(s, user, body.current_code):
            raise HTTPException(403, "Enter a code from your current authenticator, or a recovery code")
        if not user.totp_secret:  # a stolen session alone mustn't enrol its own authenticator and lock the owner out (audit)
            try:
                ph.verify(user.password_hash, body.current_password or "")
            except VerifyMismatchError:
                raise HTTPException(403, "Enter your current password") from None
        if not (codes := finish_mfa_setup(s, user, body.setup, body.code)):
            raise HTTPException(422, "That code doesn't match; check the authenticator app's clock and try again")
        s.commit()
        return {"recovery_codes": codes}

    # --- enrolment & agent -------------------------------------------------

    class TokenReq(BaseModel):
        sandbox: bool = False
        owner: str | None = Field(None, max_length=100, pattern=OWNER_PATTERN)  # every asset enrolled with it starts with this owner (DECISIONS 145)

    def tidy_owner(v: str | None) -> str | None:
        return " ".join((v or "").split()) or None

    def owner_name(s: Session, org_id: str, v: str | None) -> str | None:
        """An owner as typed, tidied: spaces collapsed, empty = no owner, and the spelling the org already uses for the
        same name in any case ("payments" saves as "Payments"), so one team never splits in two (DECISIONS 145). Assets'
        spellings first, then tokens that can still enrol. Compared with casefold in Python, not SQL lower(), which
        folds only ASCII on SQLite; an org has few distinct owners."""
        if not (v := tidy_owner(v)):
            return None
        live = EnrollToken.revoked.is_(False) & (EnrollToken.expires.is_(None) | (EnrollToken.expires > now()))
        known = [*s.scalars(select(Asset.owner).where(Asset.org_id == org_id, Asset.owner.is_not(None)).distinct()),
                 *s.scalars(select(EnrollToken.owner).where(EnrollToken.org_id == org_id, EnrollToken.owner.is_not(None), live).distinct())]
        return next((o for o in known if o.casefold() == v.casefold()), v)

    def respell_owner(s: Session, org_id: str, old: str, new: str) -> int:
        """Give every asset and enrolment token of the team `old` the spelling `new` (the same name in another case).
        Return the number of assets respelt. No commit."""
        rows = [*s.scalars(select(Asset).where(Asset.org_id == org_id, Asset.owner.is_not(None))),
                *s.scalars(select(EnrollToken).where(EnrollToken.org_id == org_id, EnrollToken.owner.is_not(None)))]
        hit = [r for r in rows if r.owner.casefold() == old.casefold()]
        for r in hit:
            r.owner = new
        return sum(isinstance(r, Asset) for r in hit)

    @app.post("/api/enroll-tokens", status_code=201)
    def create_enroll_token(user: Admin, s: DB, body: TokenReq | None = None):
        """Return token/id/expires once for a new enrolment credential, with HTTP 201.

        user needs an admin browser session. Optional body.sandbox defaults False.
        Store a hash and configured expiry, append evidence and commit. No extra
        code challenge occurs here. Later response loss does not undo creation."""
        token = "nme_" + secrets.token_urlsafe(24)
        et = EnrollToken(token_hash=sha(token), org_id=user.org_id, sandbox=bool(body and body.sandbox),
                         expires=now() + timedelta(days=ENROLL_TOKEN_DAYS), owner=owner_name(s, user.org_id, body and body.owner))
        s.add(et)
        evidence.append(s, user.org_id, "enroll_token_created", et.token_hash[:12], {"by": user.email, "sandbox": et.sandbox,
                                                                                     **({"owner": et.owner} if et.owner else {})})
        s.commit()
        return {"token": token, "id": et.token_hash[:12], "expires": et.expires, "owner": et.owner}  # token shown once

    @app.get("/api/enroll-tokens")
    def list_enroll_tokens(user: CurrentUser, s: DB):
        """Return id/created/expires/revoked/sandbox rows, newest created first.

        user requires a session or eligible read token. s selects this organisation.
        Secrets are omitted. No pagination/filter excludes expired or revoked rows.
        Display IDs are twelve-character hash prefixes, not collision-free identities."""
        rows = s.scalars(select(EnrollToken).where(EnrollToken.org_id == user.org_id).order_by(EnrollToken.created.desc()))
        return [{"id": e.token_hash[:12], "created": e.created, "expires": e.expires, "revoked": e.revoked, "sandbox": e.sandbox,
                 "owner": e.owner} for e in rows]

    @app.delete("/api/enroll-tokens/{token_id}", status_code=204)
    def revoke_enroll_token(token_id: str, user: Admin, s: DB):
        """Mark one matching organisation enrolment token revoked and return 204.

        token_id must have length twelve and match a stored hash prefix. user needs
        an admin browser session. Append evidence/commit even if already revoked.
        Missing match returns 404. Issued agent keys remain valid independently."""
        et = s.scalar(select(EnrollToken).where(EnrollToken.org_id == user.org_id, EnrollToken.token_hash.startswith(token_id[:12], autoescape=True),
                                                func.length(token_id) == 12))
        if not et:
            raise HTTPException(404, "Token not found")
        et.revoked = True
        evidence.append(s, user.org_id, "enroll_token_revoked", token_id, {"by": user.email})
        s.commit()

    # --- people: users, invitations, API tokens -------------------------------

    def user_json(u: User) -> dict:
        """Return id/email/admin/origin/mfa/created from User u, without secrets.

        mfa reflects a stored local authenticator, not identity-provider state."""
        return {"id": u.id, "email": u.email, "admin": u.admin, "origin": u.origin, "mfa": bool(u.totp_secret), "created": u.created}

    def org_user(s: Session, admin: User, user_id: str) -> User:
        """Look up user_id's first 32 characters and return the User in admin's org.

        s supplies storage. Missing or differently owned users raise HTTP 404.
        This lookup does not itself require admin.admin or validate suffix text."""
        u = s.get(User, user_id[:32])
        if not u or u.org_id != admin.org_id:
            raise HTTPException(404, "User not found")
        return u

    def last_admin(s: Session, u: User) -> bool:
        """Return whether u is an admin and its organisation has at most one admin.

        s counts current stored rows. This query alone is not a concurrency lock."""
        return u.admin and s.scalar(select(func.count()).select_from(User).where(User.org_id == u.org_id, User.admin)) <= 1

    @app.get("/api/users")
    def list_users(user: Admin, s: DB):
        """Return organisation user_json records sorted by email, without pagination.

        user requires an admin browser session. s queries storage. Authentication,
        database and malformed stored-data errors can propagate."""
        return [user_json(u) for u in s.scalars(select(User).where(User.org_id == user.org_id).order_by(User.email))]

    class UserPatch(BaseModel):
        admin: bool

    @app.patch("/api/users/{user_id}")
    def update_user(user_id: str, body: UserPatch, user: Admin, s: DB):
        """Set a member's admin flag and return user_json, preserving one admin.

        user needs an admin browser session. Lock the organisation where supported.
        user_id lookup truncates to 32 characters. Promotion deletes old browser
        sessions. Demotion deletes API tokens but retains browser sessions. Unchanged
        roles do not append evidence/commit here. Missing user returns 404, last-admin
        demotion 409. Database/evidence errors can propagate."""
        s.get(Org, user.org_id, with_for_update=True)  # PostgreSQL: two admins demoting each other can't leave none
        u = org_user(s, user, user_id)
        if not body.admin and last_admin(s, u):
            raise HTTPException(409, "An organisation needs at least one admin; make someone else admin first")
        if u.admin != body.admin:
            u.admin = body.admin
            # demoted: tokens act as their admin, so they go. Promoted: sessions from before had no second factor.
            s.execute(delete(WebSession if body.admin else ApiToken).where((WebSession if body.admin else ApiToken).user_id == u.id))
            evidence.append(s, user.org_id, "user_role_changed", u.id, {"by": user.email, "email": u.email, "admin": u.admin})
            s.commit()
        return user_json(u)

    @app.delete("/api/users/{user_id}", status_code=204)
    def remove_user(user_id: str, user: Admin, s: DB):
        """Delete a member and their sessions/API tokens, append evidence and return 204.

        user needs an admin browser session. Lock organisation where supported and
        truncate user_id lookup to 32 characters. Missing user returns 404 and the
        last admin returns 409. Commit deletes/evidence. Other asset credentials are
        not selected here. Database/evidence errors can propagate."""
        s.get(Org, user.org_id, with_for_update=True)
        u = org_user(s, user, user_id)
        if last_admin(s, u):
            raise HTTPException(409, "An organisation needs at least one admin; make someone else admin first")
        for model in (WebSession, ApiToken):  # signed out everywhere, tokens revoked
            s.execute(delete(model).where(model.user_id == u.id))
        evidence.append(s, user.org_id, "user_removed", u.id, {"by": user.email, "email": u.email})
        s.delete(u)
        s.commit()

    class Invite(BaseModel):
        email: EmailStr

    @app.post("/api/users/invite", status_code=202)
    def invite_user(body: Invite, request: Request, user: Admin, s: DB):
        """Return 202 status=invited/email after an invitation request.

        body.email is lowercased. user needs an admin browser session. Require SMTP,
        enforce organisation quota, append evidence and commit. Address quota can
        suppress mail. Existing accounts receive a sign-in message rather than
        membership transfer. New addresses receive a scoped invitation link. Return
        403/429 on configuration/quota refusal, 409 while the organisation requires SSO.
        Mail acknowledgement is not delivery."""
        if s.get(Org, user.org_id).sso_required:  # a password member would be locked out at their next sign-in
            raise HTTPException(409, "This organisation requires single sign-on: people join by signing in with SSO, not by invitation")
        if not links_by_mail():
            raise HTTPException(403, "Inviting by email needs SMTP (NIMSTEAD_SMTP_URL) and NIMSTEAD_PUBLIC_URL. With single sign-on, "
                                     "people join by signing in.")
        if over_limit(s, "invite:" + user.org_id, INVITE_MAX_PER_HOUR):
            raise HTTPException(429, f"At most {INVITE_MAX_PER_HOUR} invitations an hour")
        email = body.email.lower()
        evidence.append(s, user.org_id, "user_invited", user.org_id, {"by": user.email, "email": email})
        s.commit()
        if not over_limit(s, "signup-mail:" + email, 3):
            if s.scalar(select(User.id).where(User.email == email)):
                notify.send_account_email(email, "exists", public_base() + "/signin")
            else:
                email_link(s, email, "invite", org_name=s.get(Org, user.org_id).name, org_id=user.org_id)
        return {"status": "invited", "email": email}

    class TokenNew(BaseModel):
        name: str = Field(min_length=1, max_length=100)
        days: int = Field(90, ge=1, le=365)  # always expires
        code: str | None = Field(None, max_length=40)  # a current authenticator code: a stolen session alone can't mint one

    @app.post("/api/tokens", status_code=201)
    def create_api_token(body: TokenNew, user: Admin, s: DB):
        """Return token/id/name/expires once for a read-only credential, with HTTP 201.

        body supplies name/days and optional code. user needs an admin browser
        session. If a local authenticator exists, commit quota then require a valid
        current factor. Store a hash, creator, expiry and evidence, then commit.
        The token acts as its still-admin creator on eligible GET/HEAD routes.
        Return 403/429 on code/quota refusal. Backend/storage errors can propagate."""
        if user.totp_secret:
            if over_limit(s, "mfa-token:" + user.id, LOGIN_MAX_FAILURES, LOGIN_WINDOW):
                raise HTTPException(429, "Too many attempts; try again in 15 minutes")
            if not capped_factor(s, user, body.code):
                raise HTTPException(403, "Enter a current authenticator code to create a token")
        token = "nmt_" + secrets.token_urlsafe(32)
        t = ApiToken(token_hash=sha(token), org_id=user.org_id, user_id=user.id, name=body.name,
                     expires=now() + timedelta(days=body.days))
        s.add(t)
        evidence.append(s, user.org_id, "api_token_created", t.token_hash[:12], {"by": user.email, "name": body.name, "days": body.days})
        s.commit()
        return {"token": token, "id": t.token_hash[:12], "name": t.name, "expires": t.expires}  # token shown once

    @app.get("/api/tokens")
    def list_api_tokens(user: Admin, s: DB):
        """Return organisation token metadata/creator email, newest created first.

        user needs an admin browser session. s joins creators. Fields are id, name,
        created_by, created, expires and last_used. Secrets are omitted. Expired rows
        remain listed. Twelve-character displayed hash prefixes can collide."""
        rows = s.execute(select(ApiToken, User.email).join(User, User.id == ApiToken.user_id)
                         .where(ApiToken.org_id == user.org_id).order_by(ApiToken.created.desc()))
        return [{"id": t.token_hash[:12], "name": t.name, "created_by": e, "created": t.created, "expires": t.expires,
                 "last_used": t.last_used} for t, e in rows]

    @app.delete("/api/tokens/{token_id}", status_code=204)
    def revoke_api_token(token_id: str, user: Admin, s: DB):
        """Delete one matching organisation API-token hash prefix and return 204.

        token_id must have length twelve. user needs an admin browser session.
        Missing match returns 404. Append evidence and commit. A prefix collision
        is not independently disambiguated. Storage/evidence errors can propagate."""
        t = s.scalar(select(ApiToken).where(ApiToken.org_id == user.org_id, ApiToken.token_hash.startswith(token_id[:12], autoescape=True),
                                            func.length(token_id) == 12))
        if not t:
            raise HTTPException(404, "Token not found")
        evidence.append(s, user.org_id, "api_token_revoked", token_id, {"by": user.email, "name": t.name})
        s.delete(t)
        s.commit()

    class Enroll(BaseModel):
        token: str = Field(max_length=200)
        hostname: str = Field(min_length=1, max_length=255)
        os_name: str = Field("", max_length=255)
        ecosystem: str = Field("", max_length=100)

    @app.post("/api/agent/enroll", status_code=201)
    def agent_enroll(body: Enroll, s: DB):
        # The enrolment token authorizes asset creation, without independent host attestation.
        """Create a new host asset and return asset_id plus its one-time agent_key.

        body supplies a valid enrolment token, hostname and optional OS text. No
        hostname deduplication or host-side attestation occurs. Every accepted call
        creates another asset. Inherit sandbox from the token. Store a key hash.
        Commit asset/evidence before returning the raw key. A later client failure
        does not remove that enrolment. Token/rate/asset limits return 403 or 429.
        Database, evidence and key errors can propagate. No browser session is needed."""
        et = s.get(EnrollToken, sha(body.token))
        if not et or et.revoked or (et.expires and et.expires < now()):
            raise HTTPException(403, "Invalid, expired or revoked enrolment token")
        if over_limit(s, "enroll:" + et.token_hash, ENROLL_MAX_PER_TOKEN_HOUR):
            raise HTTPException(429, f"At most {ENROLL_MAX_PER_TOKEN_HOUR} enrolments an hour per token; try again later")
        room_for_asset(s, et.org_id)
        key = "nma_" + secrets.token_urlsafe(32)
        asset = Asset(org_id=et.org_id, hostname=body.hostname, os_name=body.os_name, ecosystem=body.ecosystem,
                      agent_key_hash=sha(key), sandbox=et.sandbox, enrolled_by=et.token_hash[:12], owner=et.owner)
        s.add(asset)
        s.flush()
        evidence.append(s, et.org_id, "asset_enrolled", asset.id, {"token": et.token_hash[:12], "hostname": body.hostname})
        s.commit()
        return {"asset_id": asset.id, "agent_key": key}

    def room_for_asset(s: Session, org_id: str) -> None:
        """Refuse when the current organisation asset count reaches the configured limit.

        s is the Session and org_id selects all asset kinds. Raise HTTP 403 at the
        limit. This query is not a reservation or a concurrency-safe quota lock."""
        # devices and container images have caps of their own (DECISIONS 129, 139)
        if s.scalar(select(func.count()).select_from(Asset).where(Asset.org_id == org_id, Asset.kind.not_in(("device", "image")))) >= MAX_ASSETS_PER_ORG:
            raise HTTPException(403, f"This organisation has reached its limit of {MAX_ASSETS_PER_ORG} assets "
                                     "(NIMSTEAD_MAX_ASSETS_PER_ORG); delete unused ones or ask your Nimstead administrator")

    class Pkg(BaseModel):
        ecosystem: str = Field(max_length=100)
        name: str = Field(max_length=255)
        version: str = Field(max_length=255)
        source: str | None = Field(None, max_length=255)
        source_version: str | None = Field(None, max_length=255)  # None from agents older than this, and where it equals version

    class Inventory(BaseModel):
        os_name: str = Field("", max_length=255)
        ecosystem: str = Field("", max_length=100)
        packages: list[Pkg] = Field(max_length=50_000)
        agent_version: str = Field("", max_length=50)
        auto_update: bool | None = None  # None: agent older than 0.2.0, can't update itself
        update_error: str | None = Field(None, max_length=500)
        tls_group: str | None = Field(None, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")  # None: unknown, or agent older than 0.13.0
        tls_group_problem: str | None = Field(None, max_length=200)
        facts: dict | None = None  # checked by facts_ok: small, flat, plain values
        collection: dict | None = None  # checked by engine's valid_document: closed and bounded. None: agent older than this
        neighbours: Any = None  # checked row by row by neighbours.store, which drops what doesn't fit; None: agent older than 0.7.0, or off
        runtime: Any = None  # what runs (DECISIONS 161), checked by runtime.valid; None: agent older than 0.10.0, Windows, or off
        access: Any = None  # who can get in (DECISIONS 165), checked by access.valid; None: agent older than 0.11.0, Windows, or off

    def facts_ok(f: dict) -> bool:
        """Return whether a facts dictionary passes structural and JSON-length bounds.

        Check root size/keys, nested list/dictionary depth/count, string lengths
        and scalar types. No per-fact semantic validation occurs. The final limit
        uses json.dumps character length, not encoded HTTP bytes. Serialization
        and invalid direct input errors can propagate."""
        def plain(v, depth=0):
            if v is None or isinstance(v, (bool, int, float)):
                return True
            if isinstance(v, str):
                return len(v) <= 500
            if isinstance(v, list):
                return depth < 4 and len(v) <= 500 and all(plain(x, depth + 1) for x in v)  # lists of rows (jar locations)
            if isinstance(v, dict):
                return depth < 3 and len(v) <= 200 and all(isinstance(k, str) and len(k) <= 100 and plain(x, depth + 1) for k, x in v.items())
            return False
        return len(f) <= 64 and all(isinstance(k, str) and len(k) <= 64 for k in f) and plain(f) and len(json.dumps(f)) <= 64_000

    def current_agent(s: DB, authorization: Annotated[str | None, Header()] = None) -> Asset:
        """Return the host whose stored key hash matches exact Bearer authorization.

        s is the request Session. Reject absent/wrong scheme, unknown key and
        non-host assets with HTTP 401. This lookup checks no agent freshness,
        local consent or current enrolment-token validity. Database errors propagate."""
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(401, "Missing agent key")
        asset = s.scalar(select(Asset).where(Asset.agent_key_hash == sha(authorization.removeprefix("Bearer "))))
        if not asset or asset.kind != "host":  # application assets hold an SBOM upload token, never an agent key
            raise HTTPException(401, "Unknown agent key")
        return asset

    def store_scan_report(asset_id: str, scanned: tuple | None) -> None:
        """Attempt engine report persistence in a new Session after inventory response.

        asset_id selects a surviving asset. scanned optionally supplies the previous
        engine result tuple. Catch/log ordinary query/evaluation/storage errors inside
        the context. Session construction/entry/exit can still raise. This task is
        not a durable queue and can fail after inventory already committed."""
        with Sessions() as s:
            try:
                if a := s.get(Asset, asset_id):
                    engine.asset_report(s, a, scanned)
            except Exception:
                log.exception("engine report for asset %s failed", asset_id)

    @app.post("/api/agent/inventory")
    def agent_inventory(body: Inventory, s: DB, asset: Annotated[Asset, Depends(current_agent)], tasks: BackgroundTasks):
        """Update stored host metadata, rescan and return open/resolved counts.

        body supplies validated inventory fields. asset is the authenticated host.
        Enforce per-host interval and organisation attempt rate. The latter check
        commits its quota record before later processing. Invalid collection
        metadata becomes null. Missing facts retain previous facts. Invalid facts
        retain previous facts and can mark host_facts failed when collection exists.

        Replace agent-origin package rows unless a declared package_db source is
        non-ok or has zero count. Other reports, including no collection document,
        can replace with an empty list. Preserve SBOM rows. Rescan can commit before
        job verification/policy work. Commit again before background report storage.
        A later error can follow earlier persistence. Return 429 for rate refusal.
        Stored-data, database, evidence and mapper errors can propagate."""
        if asset.last_inventory_at and now() - asset.last_inventory_at < timedelta(seconds=INVENTORY_MIN_SECONDS):
            raise HTTPException(429, f"Inventory already received; send at most one every {INVENTORY_MIN_SECONDS}s")
        if over_limit(s, "inventory:" + asset.org_id, ORG_INVENTORY_MAX_PER_HOUR):  # many fake hosts can't bypass the per-host limit
            raise HTTPException(429, "This organisation is sending too many inventories; try again later")
        asset.last_inventory_at = now()
        asset.os_name, asset.ecosystem, asset.last_seen = body.os_name or asset.os_name, body.ecosystem or asset.ecosystem, now()
        asset.agent_version, asset.auto_update, asset.agent_update_error = body.agent_version, body.auto_update, body.update_error
        asset.tls_group, asset.tls_group_problem = body.tls_group, body.tls_group_problem
        asset.silent_alerted_at = None
        # never the last report's: it describes the packages arriving now, or says nothing. What doesn't fit is dropped, like facts
        asset.collection = body.collection if valid_document(body.collection) else None
        if body.collection is not None and asset.collection is None:  # judged like an agent older than 0.5.0 (DECISIONS 125): say why
            log.warning("collection document from %s (agent %s) rejected: nothing is judged until one fits", asset.hostname, body.agent_version)
        if body.facts is not None:
            if facts_ok(body.facts):  # facts that don't fit are dropped, never the packages with them
                asset.facts = body.facts
            elif asset.collection:  # the stored facts are the last report's, and the engine must know
                asset.collection = {**asset.collection, "sources": {**asset.collection["sources"], "host_facts": {
                    "state": "failed", "count": 0, "error": "these facts were too large for the server, so older ones are stored"}}}
        neighbours.store(s, asset, body.neighbours)
        if body.runtime is not None:  # before the rescan, which ranks findings and holds fixes open by it
            runtime.store(s, asset, body.runtime)
        elif (((body.collection or {}).get("sources") or {}).get("runtime") or {}).get("state") == "off":
            runtime.forget_replaced(s, asset)  # the host opted out: its last sighting must not hold fixes open for ever
        if body.access is not None:  # before the rescan, whose settings checks read it
            access.store(s, asset, body.access)
        elif (((body.collection or {}).get("sources") or {}).get("access") or {"state": "off"}).get("state") == "off":
            # opted out, or an agent that doesn't read it (older, or moved back to one): no stale key may link this host to
            # anything (code review: a downgraded agent's last read linked hosts for ever)
            access.forget(s, asset)
        db_read = ((asset.collection or {}).get("sources") or {}).get("package_db")
        # DECISIONS 83: a Linux list not read in full doesn't replace the last; nor one that arrived shorter than read (T3, as the engine judges it)
        short = db_read and sum(p.ecosystem == asset.ecosystem for p in body.packages) < (db_read.get("count") or 0)
        replaced = not (db_read and (db_read["state"] != "ok" or not db_read.get("count") or short))
        if replaced:
            s.execute(delete(InstalledPackage).where(InstalledPackage.asset_id == asset.id, InstalledPackage.origin == "agent"))
            s.add_all(InstalledPackage(asset_id=asset.id, origin="agent", **p.model_dump()) for p in body.packages)
        s.flush()
        result = rescan(s, asset)
        if replaced:  # the kept list is the one from before the fix: judging the job on it would call it not fixed
            remediate.verify(s, asset)
        remediate.auto_remediate(s, asset)
        s.commit()
        tasks.add_task(store_scan_report, asset.id, s.info.pop(("engine_scan", asset.id), None))  # rescan's engine pass already evaluated it
        return result

    class DirectoryEntry(BaseModel):
        name: str = Field(min_length=1, max_length=255)
        os: str = Field("", max_length=255)
        os_version: str = Field("", max_length=100)
        last_logon: datetime | None = None

    class Directory(BaseModel):
        domain: str = Field(min_length=1, max_length=255)
        computers: list[DirectoryEntry] = Field(max_length=20_000)

    def csv_safe(v: str) -> str:  # same rule as the findings export: no formula injection into spreadsheets
        return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v

    @app.post("/api/agent/directory")
    def agent_directory(body: Directory, s: DB, asset: Annotated[Asset, Depends(current_agent)]):
        """Replace the organisation's entire stored directory list with this agent's body.

        Require directory_source on the authenticated asset and permit 24 uploads
        per asset per hour. Normalize domain/name text and deduplicate names.
        The caller supplies observations. Enabled status is not independently checked.
        Store last_logon without timezone information or offset conversion.
        The quota attempt commits before replacement. Successful replacement commits
        all rows and returns computers count. Other flagged sources can also replace
        this list. Permission/quota failures are 403/429. Invalid stored/database data
        can propagate errors."""
        if not asset.directory_source:  # any other host's key acts only on its own asset (DECISIONS 27, 102)
            raise HTTPException(403, "An admin has to choose this machine as the directory source on the Assets page first")
        if over_limit(s, "directory:" + asset.id, 24):
            raise HTTPException(429, "Directory already received recently")
        domain = body.domain.strip().lower()
        # one directory per org, replaced whole: a fake host inventing domains can't grow the shared database
        s.execute(delete(DirectoryComputer).where(DirectoryComputer.org_id == asset.org_id))
        seen = set()
        for c in body.computers:
            name = c.name.strip().lower()
            if name and name not in seen:
                seen.add(name)
                s.add(DirectoryComputer(org_id=asset.org_id, domain=domain, name=name, os=c.os, os_version=c.os_version,
                                        last_logon=c.last_logon.replace(tzinfo=None) if c.last_logon else None))
        s.commit()
        return {"computers": len(seen)}

    @app.get("/api/directory/unmanaged")
    def unmanaged_computers(user: CurrentUser, s: DB, format: str | None = None):
        """Return recent stored directory observations without an enrolled short-name match.

        Require a session or eligible read token. Use a 30-day last_logon cutoff,
        excluding missing logons. Compare host short names across the organisation,
        without requiring a matching domain. Source enabled status is trusted.
        Return six fields per row, or six-column CSV only for format=csv. No new
        directory query or explicit commit occurs. Stored-data/database errors propagate."""
        hosts = {h.lower().split(".")[0] for h in s.scalars(select(Asset.hostname).where(Asset.org_id == user.org_id, Asset.kind == "host"))}
        cutoff = now() - timedelta(days=30)
        rows = [c for c in s.scalars(select(DirectoryComputer).where(DirectoryComputer.org_id == user.org_id).order_by(DirectoryComputer.name))
                if c.name.split(".")[0] not in hosts and c.last_logon and c.last_logon >= cutoff]
        out = [{"domain": c.domain, "name": c.name, "os": c.os, "os_version": c.os_version, "last_logon": c.last_logon,
                "end_of_support": (lambda r: r.label if r and lifecycle.verdict(r, None, now().date()) else None)(
                    lifecycle.directory_row(c.os, c.os_version))} for c in rows]
        if format == "csv":
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(["domain", "name", "os", "os_version", "last_logon", "end_of_support"])
            for r in out:
                w.writerow([csv_safe(str(r[k] or "")) for k in ("domain", "name", "os", "os_version", "last_logon", "end_of_support")])
            return Response(buf.getvalue(), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=unmanaged-windows.csv"})
        return out

    class ContainersReport(BaseModel):
        v: int = 1
        complete: bool = False  # True only when every runtime listed its containers and each was read (agent `containers`)
        images: list[Any] = Field(default_factory=list, max_length=containers.MAX_IMAGES_PER_REPORT)  # checked one by one by containers.image
        listed: Any = None  # each runtime's whole `ps` listing, checked by containers.listed: only it takes rows away
        runtimes: Any = None
        error: str | None = Field(None, max_length=300)

    @app.post("/api/agent/containers")
    def agent_containers(body: ContainersReport, s: DB, asset: Annotated[Asset, Depends(current_agent)], tasks: BackgroundTasks):
        """Record the running containers this host's agent read and the images they run (DECISIONS 138-140); return counts.

        At most four reports an hour per host (the agent sends one per report, 6-hourly). New images, images that stopped
        or came back, and images whose hosts' criticality changed are rescanned here; each new image's engine report is
        stored after the response, as an inventory's is. Commits."""
        if over_limit(s, "containers:" + asset.id, 4):
            raise HTTPException(429, "Containers already received this hour")
        if over_limit(s, "containers-org:" + asset.org_id, ORG_INVENTORY_MAX_PER_HOUR):
            raise HTTPException(429, "This organisation is sending too many container reports; try again later")
        out, created, others = containers.store(s, asset, body.model_dump())
        s.commit()
        waiting = 0
        for image in created:  # its contents go on the record once, as an inventory's do
            rescan(s, image)
            scanned = s.info.pop(("engine_scan", image.id), None)
            waiting += len(scanned[2]) if scanned else 0
            # all of them wait for the response: past one host's worth, the rest are judged again, one at a time (DECISIONS 209)
            tasks.add_task(store_scan_report, image.id, scanned if waiting <= engine_model.MAX_VERDICTS else None)
        for image in others:
            rescan(s, image, inventory_received=False)
        return out

    class NetworkChecks(BaseModel):
        devices: list[Any] = Field(max_length=32)  # each checked row by row by neighbours.record_checks

    class NetworkChecksResult(BaseModel):
        checked: int  # devices judged
        refused: int  # dropped: not this host's own neighbour, not a private address, malformed, or over the device cap
        open: int  # findings these checks saw (one per issue and endpoint)

    @app.post("/api/agent/network-checks", response_model=NetworkChecksResult)
    def agent_network_checks(body: NetworkChecks, s: DB, asset: Annotated[Asset, Depends(current_agent)]):
        """Judge what this host's opted-in agent observed on devices it chose itself (DECISIONS 129) and return counts.

        Only devices in this host's own stored neighbour rows on private IPv4 ranges count; the rest are refused.
        At most four reports an hour per host (its timer sends one every six hours). Commits."""
        if over_limit(s, "netchecks:" + asset.id, 4):
            raise HTTPException(429, "Network checks already received this hour")
        if over_limit(s, "netchecks-org:" + asset.org_id, ORG_NETCHECKS_MAX_PER_HOUR):
            raise HTTPException(429, "This organisation is sending too many network checks; try again later")
        out = neighbours.record_checks(s, asset, body.devices)
        s.commit()
        return out

    @app.get("/api/network/unmanaged")
    def unmanaged_devices(request: Request, user: CurrentUser, s: DB, format: str | None = None):
        """Return devices the organisation's agents saw in their own neighbour tables that are none of its agents.

        Require a session or eligible read token. One row per MAC with addresses, vendor, seen_by hostnames and
        first/last seen, newest first; rows unseen for 30 days are gone. CSV for format=csv. Nothing is probed."""
        caller = getattr(request.state, "api_token", None) or user.id  # one busy read token can't lock people out; nine at once can, for the hour
        if over_limit(s, f"unmanaged:{user.org_id}:{caller}", UNMANAGED_MAX_PER_HOUR) or over_limit(s, "unmanaged:" + user.org_id, UNMANAGED_ORG_MAX_PER_HOUR):
            raise HTTPException(429, "The device list was read too often this hour; try again later")
        s.commit()
        out = neighbours.unmanaged(s, user.org_id)
        if format == "csv":
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(["mac", "vendor", "addresses", "seen_by", "first_seen", "last_seen"])
            for r in out:
                w.writerow([csv_safe(str(x)) for x in (r["mac"], r["vendor"], " ".join(r["addresses"]), " ".join(r["seen_by"]), r["first_seen"], r["last_seen"])])
            return Response(buf.getvalue(), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=unmanaged-devices.csv"})
        return out

    BASELINE_COLUMNS = ["hostname", "baseline", "version", "rule_id", "vuln_id", "severity", "status", "setting", "expected", "found", "note"]

    def windows_hosts(s: Session, org_id: str):
        return s.scalars(select(Asset).where(Asset.org_id == org_id, Asset.kind == "host", Asset.ecosystem == "Windows").order_by(Asset.hostname))

    @app.get("/api/baselines")
    def baseline_fleet(user: CurrentUser, s: DB):
        """Return baselines/hosts/no_baseline for the caller's stored Windows host facts.

        Select kind=host and ecosystem=Windows. Host summaries omit rules.
        Aggregate outcome counts sum hosts. automated/manual describe each baseline's size.
        No new collection or finding changes occur. Requires a session or eligible
        read-only token. Bundled-rule and incompatible stored-fact errors propagate."""
        hosts, fleet, none = [], {}, 0
        for a in windows_hosts(s, user.org_id):
            r = winbaseline.evaluate(a.os_name, a.facts)
            if not r:
                none += 1
                continue
            r.pop("rules")
            hosts.append({"asset_id": a.id, "hostname": a.hostname, "last_seen": a.last_seen, **r})
            f = fleet.setdefault(r["baseline_id"], {**{k: r[k] for k in ("baseline_id", "name", "version", "automated", "manual")},
                                                    "hosts": 0, "pass": 0, "fail": 0, "not_assessed": 0, "not_applicable": 0})
            f["hosts"] += 1
            for k in ("pass", "fail", "not_assessed", "not_applicable"):
                f[k] += r[k]
        return {"baselines": list(fleet.values()), "hosts": hosts, "no_baseline": none}

    @app.get("/api/baselines.csv")
    def export_baselines(user: CurrentUser, s: DB):
        """Stream the organisation's baseline results as spreadsheet-safe CSV.

        Emit BASELINE_COLUMNS for automated rules and explicit manual rows. Read
        stored Windows hosts through a separate Session. Omit unmatched hosts.
        Share a 30/hour organisation export quota with findings CSV and commit the
        quota attempt. Strings use csv_safe's formula-prefix guard.

        Requires a user session or a read-only organisation API token. API tokens cannot use write methods.

        Operation-specific HTTP errors: 429. See detail in the response.
        Authentication and request-validation errors also apply where required."""
        if over_limit(s, "export:" + user.org_id, EXPORT_MAX_PER_HOUR):  # hosts times rules: each one reads every Windows host's facts
            raise HTTPException(429, f"At most {EXPORT_MAX_PER_HOUR} exports an hour")
        org_id = user.org_id

        def rows():  # streamed from its own session, like the findings export
            buf = io.StringIO()
            w = csv.writer(buf)

            def line(cells):
                buf.seek(0)
                buf.truncate()
                w.writerow([csv_safe(str(c)) for c in cells])
                return buf.getvalue()
            yield line(BASELINE_COLUMNS)
            with Sessions() as s2:
                for a in windows_hosts(s2, org_id):
                    r = winbaseline.evaluate(a.os_name, a.facts)
                    if not r:
                        continue
                    for x in r["rules"]:
                        yield line([a.hostname, r["name"], r["version"], x["id"], x["v"], x["severity"], x["status"], x["setting"], x["expected"], x["found"], x["note"]])
                    for x in winbaseline.for_host(a.os_name)["not_automated"]:
                        yield line([a.hostname, r["name"], r["version"], x["id"], x["v"], x["sev"], "not assessed (manual)", "", "", "", ""])
        return StreamingResponse(rows(), media_type="text/csv", headers={"Content-Disposition": 'attachment; filename="nimstead-baselines.csv"'})

    @app.get("/api/baselines/{asset_id}")
    def baseline_host(asset_id: str, user: CurrentUser, s: DB):
        """Return the Windows baseline evaluation for an organisation-owned host.

        asset_id must identify an owned host with an OS-name baseline match. Return
        asset_id/hostname plus result counts and automated rule rows. No refresh,
        persistence or conformance certification occurs.

        Requires a user session or a read-only organisation API token. API tokens cannot use write methods.

        Operation-specific HTTP errors: 404. See detail in the response.
        Authentication and request-validation errors also apply where required."""
        a = s.get(Asset, asset_id)
        if not a or a.org_id != user.org_id or a.kind != "host":
            raise HTTPException(404, "No such host")
        r = winbaseline.evaluate(a.os_name, a.facts)
        if not r:
            raise HTTPException(404, "No baseline for this host's operating system")
        return {"asset_id": a.id, "hostname": a.hostname, **r}

    @app.get("/api/agent/manifest")
    def agent_manifest(s: DB, asset: Annotated[Asset, Depends(current_agent)]):
        # paused is unsigned on purpose: it can only withhold an update, which the server could do anyway
        """Return the organisation's update pause flag and any valid signed release for the served agent.

        Return paused plus optional release/sig strings. paused is unsigned and
        can withhold an update. No release/sig fields appear when signed_release()
        returns None. This helper does not enforce the agent's channel or anti-rollback rules.

        Requires this asset's agent bearer key."""
        return {"paused": s.get(Org, asset.org_id).agent_updates_paused, **(signed_release() or {})}

    @app.get("/api/agent/jobs")
    def agent_jobs(s: DB, asset: Annotated[Asset, Depends(current_agent)]):
        """Dispatch eligible approved jobs to this agent and return their execution plans.

        Polling sweeps timeouts and commits job changes. Maintenance, production,
        mode and policy-canary gates apply. Local opt-in is the agent's responsibility.

        Requires this asset's agent bearer key."""
        return remediate.dispatch(s, asset)

    class JobReport(BaseModel):
        outcome: str = Field(max_length=30)
        steps: list[dict] = Field(default_factory=list, max_length=200)
        versions: dict[str, str | None] | None = Field(None, max_length=500)
        error: str | None = Field(None, max_length=5000)
        offered: list | None = Field(None, max_length=10)  # Windows Update's offer instead of the job's KBs; checked in plan_step

    def plan_step(job_id: str, offered: list) -> None:
        with Sessions() as s:  # after the response: an MSRC month can take longer than the agent waits
            remediate.plan_step(s, s.get(RemediationJob, job_id), offered)

    @app.post("/api/agent/jobs/{job_id}/report")
    def agent_job_report(job_id: str, body: JobReport, s: DB, asset: Annotated[Asset, Depends(current_agent)], tasks: BackgroundTasks):
        """Record an outcome for a job owned by this agent and return its resulting status.

        Applied enters verifying. Inventory normally judges findings, with a separate
        Windows stepping-success path. Commit before optional background step planning.
        Aborted reports with offered updates can fetch MSRC data after the response.

        Requires this asset's agent bearer key.

        Operation-specific HTTP errors: 404, 409. See detail in the response.
        Authentication and request-validation errors also apply where required."""
        job = s.get(RemediationJob, job_id)
        if not job or job.asset_id != asset.id:
            raise HTTPException(404, "Job not found")
        try:
            remediate.report(s, job, body.outcome, body.steps, body.error, body.versions)
        except remediate.RemediationError as e:
            raise HTTPException(409, str(e)) from None
        s.commit()
        if job.status == "aborted" and body.offered:  # an earlier cumulative update may be the way forward (DECISIONS 95)
            tasks.add_task(plan_step, job.id, body.offered)
        return {"status": job.status}

    # --- assets ------------------------------------------------------------

    # the facts the asset list shows; the rest (up to 64 KB a host: listeners, certificates, baseline) stays server-side (DECISIONS 101)
    LIST_FACTS = ("os_unmatched", "pending_reboot", "wsus", "wufb_quality_deferral_days", "last_update_success", "domain_role", "edition_id", "esu")

    def asset_json(a: Asset, counts: dict, paused: bool = False, release: bool | None = None, apps: dict | None = None,
                   runs: list | None = None) -> dict:
        """Return common and kind-specific fields for database Asset a.

        counts supplies open_by_priority without recalculation. Optional apps is
        included only when truthy. paused/release control host update classification.
        An omitted release probes signed distribution availability for hosts. Host
        facts retain LIST_FACTS names only. Non-host rows omit host metadata.
        runs: the container rows list_assets gathered for it (an image's: where it
        runs; a host's: what it runs), at most 100 listed with the total.
        No database write occurs. Source/cache/key and malformed-value errors can
        propagate. Callers can pass empty counts/default policy context."""
        if release is None and a.kind == "host":
            release = signed_release() is not None
        runs = runs or []
        sources = (a.collection or {}).get("sources") or {}
        db_line = sources.get("package_db") or {}
        # read and judged: an empty list counts as unread, as the engine counts it (R4.3), and so does a platform no feed maps
        read = db_line.get("state") == "ok" and bool(db_line.get("count")) and bool(a.ecosystem)
        return {
            "id": a.id, "hostname": a.hostname, "os_name": a.os_name, "ecosystem": a.ecosystem,
            "kind": a.kind, "owner": a.owner, "criticality": a.criticality, "internet_facing": a.internet_facing, "directory_source": a.directory_source, "sandbox": a.sandbox,
            "ring": a.ring, "health_units": a.health_units,
            "first_seen": a.first_seen, "last_seen": a.last_seen, "open_by_priority": counts,
            **({"apps": apps} if apps else {}),
            **({"agent_version": a.agent_version, "agent_outdated": a.agent_version != latest_agent_version(),
                "agent_update": agent_update_status(a, paused, release), "agent_update_error": a.agent_update_error,
                "tls_group": a.tls_group, "tls_group_problem": a.tls_group_problem,
                "not_reporting": a.last_seen < now() - notify.SILENT_AFTER, "facts": {k: v for k, v in (a.facts or {}).items() if k in LIST_FACTS},
                # whether a Linux host or a Mac installs updates by itself; None: not read there (DECISIONS 203)
                "auto_updates": {"state": auto[0], "how": auto[1]} if (auto := autoupdate.judge(a.facts or {})) else None,
                "maintenance_window": a.maintenance_window}
               if a.kind == "host" else {}),
            **({"verified": a.verified_at is not None, "verified_at": a.verified_at, "txt_name": external.txt_name(a.hostname),
                "txt_value": external.txt_value(a.org_id, a.hostname), "proof_path": external.PROOF_PATH} if a.kind == "external" else {}),
            **({"image_id": (a.facts or {}).get("image_id"), "running_on": runs[:100], "containers_total": len(runs),
                "hosts_total": len({r["host_id"] for r in runs}), "packages_read": read,
                # what was read in the image, source by source: its OS package list and its applications (DECISIONS 155)
                "read": [{"source": n, **{k: v for k, v in sources[n].items() if k in ("state", "count", "error")}}
                         for n in ("package_db", *containers.APP_LINES.values()) if isinstance(sources.get(n), dict)],
                "not_read_why": None if read else (a.facts or {}).get("os_unmatched") or db_line.get("error")
                or ("read to its end, with nothing in it" if db_line.get("state") == "ok" else "no package list was read")}
               if a.kind == "image" else {}),
            **({"containers": runs[:100], "containers_total": len(runs)} if a.kind == "host" and runs else {}),
        }

    @app.get("/api/assets", response_model=list[dict[str, Any]])  # written by pydantic's serializer: jsonable_encoder took most of the time
    def list_assets(user: CurrentUser, s: DB):
        """Return organisation assets with finding counts, agent status, and application coverage.

        Sort by hostname. Kind-specific metadata comes from asset_json. Application
        coverage counts mapping capability, not completed verdicts. No collection
        occurs. Signed-release/cache, mapper and database errors can propagate.

        Requires a user session or a read-only organisation API token. API tokens cannot use write methods."""
        rows = s.execute(
            select(Finding.asset_id, Finding.priority, func.count())
            .where(Finding.org_id == user.org_id, Finding.status == "open")
            .group_by(Finding.asset_id, Finding.priority)
        ).all()
        counts: dict[str, dict] = defaultdict(dict)
        for aid, prio, n in rows:
            counts[aid][prio] = n
        assets = s.scalars(select(Asset).where(Asset.org_id == user.org_id).order_by(Asset.hostname)).all()
        paused, release = s.get(Org, user.org_id).agent_updates_paused, signed_release() is not None
        apps = app_coverage(s, user.org_id)[0]
        # where each image runs, and what each host runs: one query for the org (DECISIONS 139)
        runs: dict[str, list] = defaultdict(list)
        for c in s.execute(select(Container.name, Container.runtime, Container.ref, Container.first_seen, Container.asset_id,
                                  Container.image_asset_id, Asset.hostname).join(Asset, Asset.id == Container.asset_id)
                           .where(Container.org_id == user.org_id).order_by(Asset.hostname, Container.name)):  # columns, not objects: an org can run 10,000 containers
            row = {"name": c.name, "runtime": c.runtime, "ref": c.ref, "since": c.first_seen}
            runs[c.image_asset_id].append({**row, "host_id": c.asset_id, "hostname": c.hostname})
            runs[c.asset_id].append({**row, "image_id": c.image_asset_id})
        return [asset_json(a, counts[a.id], paused, release, apps.get(a.id), runs.get(a.id, [])) for a in assets]

    @app.get("/api/coverage")
    def coverage(user: CurrentUser, s: DB):
        """Return assessed/inventory_only mapping counts and at most 200 unmatched groups.

        Require a session or eligible read token. Count stored WinApp rows, not
        completed checks or available advisories. Group unmatched names/publishers
        by distinct asset IDs, ordered by descending count then name. No explicit
        commit or new collection occurs. Mapper/database errors propagate."""
        per_asset, missed = app_coverage(s, user.org_id)
        top = sorted(missed.items(), key=lambda m: (-len(m[1]), m[0][0]))[:200]
        return {"assessed": sum(a["assessed"] for a in per_asset.values()),
                "inventory_only": sum(a["inventory_only"] for a in per_asset.values()),
                "not_assessed": [{"name": n, "publisher": p, "hosts": len(ids)} for (n, p), ids in top]}

    def owned_asset(s: Session, user: User, asset_id: str) -> Asset:
        """Return asset_id from Session s when it belongs to user's organisation.

        Missing or differently owned assets raise HTTP 404. No kind or write-role
        check occurs here. Database errors propagate."""
        a = s.get(Asset, asset_id)
        if not a or a.org_id != user.org_id:
            raise HTTPException(404, "Asset not found")
        return a

    def images_run_by(s: Session, host: Asset) -> list[Asset]:
        return list(s.scalars(select(Asset).where(Asset.id.in_(select(Container.image_asset_id).where(Container.asset_id == host.id)))))

    def rerank_images(s: Session, images: list[Asset]) -> None:
        """Re-score the images whose ranking changed: each ranks by the most critical, most exposed host that runs it
        (DECISIONS 139). rescan commits."""
        changed = containers.refresh(s, images)
        for image in images:
            if image.id in changed:
                rescan(s, image, inventory_received=False)

    @app.delete("/api/assets/{asset_id}", status_code=204)
    def delete_asset(asset_id: str, user: Admin, s: DB):
        """Delete an owned asset and its findings, packages, jobs and scan records.

        asset_id selects any owned kind. user requires an admin browser session.
        Append deletion evidence, delete rows and commit. Return HTTP 204 without
        a body. The ledger remains. This does not stop a resident agent or dispatched
        host process. A host's views of devices it checked go with it (they're its
        evidence alone), as do the images no other host runs; the images it shared
        are re-ranked by the hosts left. Missing/unowned assets return 404.
        Storage/evidence errors can propagate."""
        a = owned_asset(s, user, asset_id)
        views = [d for d in s.scalars(select(Asset).where(Asset.org_id == a.org_id, Asset.kind == "device"))
                 if (d.facts or {}).get("checked_by") == a.id] if a.kind == "host" else []
        ran = images_run_by(s, a) if a.kind == "host" else []
        images = containers.only_on(s, a) if a.kind == "host" else []  # images no other host runs go with it, as its device views do
        for gone in (a, *views, *images):  # a device's name is its address: personal data, kept out of the permanent ledger
            evidence.append(s, user.org_id, "asset_deleted", gone.id, {"by": user.email, "hostname": "device" if gone.kind == "device" else gone.hostname})
            for model in (Finding, InstalledPackage, Neighbour, RemediationJob, ScanRecord, Container):
                s.execute(delete(model).where(model.asset_id == gone.id))
            s.execute(delete(Container).where(Container.image_asset_id == gone.id))
            s.delete(gone)
        s.commit()  # release the org lock evidence.append took: rescan locks each image, and the hourly pass locks image then org
        rerank_images(s, [i for i in ran if i not in images])  # the hosts left decide how the rest rank
        s.commit()

    @app.get("/api/assets/{asset_id}/scan-report")
    def asset_scan_report(asset_id: str, user: CurrentUser, s: DB):
        """Return the grouped engine report for asset_id's stored inventory.

        Requires a session or eligible read-only token. Ownership failure returns 404.
        May create a retained ScanRecord and commit the session, even though this is GET.
        Retains five records per asset. An external target returns its last scan's
        stored network report (404 before its first scan); nothing is probed here."""
        a = owned_asset(s, user, asset_id)
        if a.kind in ("external", "device"):
            rep = s.scalar(select(ScanRecord.report).where(ScanRecord.asset_id == a.id).order_by(ScanRecord.created.desc(), ScanRecord.id).limit(1))
            if rep is None:
                raise HTTPException(404, "Not scanned yet")
            return rep
        return engine.asset_report(s, a)

    @app.get("/api/attack-paths")
    def attack_paths(user: CurrentUser, s: DB):
        """Return organisation fleet paths from latest stored reports and current host facts.

        Requires a session or eligible read-only token. Does not rescan assets.
        The organisation limit is 120 reads per hour, with 429 on refusal.
        Response has hosts, edges, truncated, chains and choke_points (DECISIONS 168-169): SSH key edges between Linux hosts
        beside Windows ones, and the single actions that cut the most machines off. At most 2000 edges and
        50 chain starts are returned. Only a likely way in (a setting, known exploited, EPSS 10% or more, or no
        EPSS yet) starts chains and choke points; a host whose way in isn't carries `unlikely` with its highest
        EPSS (DECISIONS 172). `flow` holds every machine reached, in full, with its route, the link onto it and which choke
        points cut it off, and each start's own reach (DECISIONS 173). This GET commits its usage counter."""
        if over_limit(s, "attack-paths:" + user.org_id, 120):  # a whole-fleet read: shared server, so bounded per organisation
            raise HTTPException(429, "Attack paths were read too often this hour; try again later")
        s.commit()
        newest = (select(ScanRecord.asset_id, func.max(ScanRecord.created).label("at")).where(ScanRecord.org_id == user.org_id)
                  .group_by(ScanRecord.asset_id).subquery())
        latest = {}  # only the report's attack paths and sshd state: decoding whole reports was most of a 2 s read at 1,000 hosts
        for aid, paths, ssh in s.execute(select(ScanRecord.asset_id, ScanRecord.report["attack_paths"], ScanRecord.report["ssh"])
                                         .join(newest, and_(ScanRecord.asset_id == newest.c.asset_id, ScanRecord.created == newest.c.at)).order_by(ScanRecord.id)):
            if aid not in latest:  # two records stored in the same instant: either is the latest
                latest[aid] = {"attack_paths": paths, **({"ssh": ssh} if ssh is not None else {})} if paths is not None else {}
        win = dict(s.execute(select(InstalledPackage.asset_id, InstalledPackage.version).join(Asset, Asset.id == InstalledPackage.asset_id)
                             .where(Asset.org_id == user.org_id, InstalledPackage.ecosystem == "Windows")).all())
        keys = dict(s.execute(select(AssetAccess.asset_id, AssetAccess.data).where(AssetAccess.org_id == user.org_id)).all())  # one query (DECISIONS 168)
        # each way in's EPSS, by its CVE ids (the table's key): an id with no score is left out, which counts as likely (DECISIONS 172)
        cves = sorted({r for v in latest.values() for p in v.get("attack_paths") or [] if p.get("kind") == "network"
                       for w in p["steps"][0]["ways"] for r in w.get("refs") or [w["ref"]] if r.startswith("CVE-")})
        epss = {}
        for i in range(0, len(cves), 500):
            epss |= dict(s.execute(select(Epss.cve, Epss.score).where(Epss.cve.in_(cves[i:i + 500]))).all())
        rows = s.execute(select(Asset.id, Asset.hostname, Asset.facts, Asset.internet_facing).where(Asset.org_id == user.org_id, Asset.kind != "device"))
        out = engine_fleet.build([{"id": aid, "hostname": hostname, "facts": facts or {}, "os_version": win.get(aid, ""),
                                   "report": latest.get(aid) or None, "internet_facing": facing, "epss": epss,
                                   "linux": "os_id" in (facts or {}), **({"access": keys[aid]} if aid in keys else {})}
                                  for aid, hostname, facts, facing in rows])
        return JSONResponse(out)  # plain JSON types already: no encoder walk over every edge and row

    class AssetPatch(BaseModel):
        criticality: Literal["low", "medium", "high", "critical"] | None = None
        internet_facing: bool | None = None
        directory_source: bool | None = None
        ring: Literal[0, 1] | None = None
        health_units: list[str] | None = Field(None, max_length=20)
        maintenance_window: dict | None = None  # {} = use the organisation's
        owner: str | None = Field(None, max_length=100, pattern=OWNER_PATTERN)  # "" = no owner

    @app.patch("/api/assets/{asset_id}")
    def update_asset(asset_id: str, body: AssetPatch, user: Admin, s: DB):
        """Update owned asset context, rescan and return an asset record.

        body supplies optional context/ring/services/window fields. Null values are
        omitted. Empty health_units clears that list. Empty window stores null to
        inherit organisation policy. Even an empty patch appends evidence/rescans.
        Return empty open_by_priority rather than recalculated totals. Optional app
        coverage is absent. Host update classification uses default paused=False.

        Requires an admin browser session. Ownership failure returns 404. Invalid
        services/windows return 422. Rescan can commit before response construction,
        whose source/cache reads can still fail. Other storage/evidence errors propagate."""
        a = owned_asset(s, user, asset_id)
        context = body.model_dump(exclude_none=True)
        owner_only = context.keys() == {"owner"}
        if a.kind == "image" and not owner_only:  # an image's owner is the team that builds it, so that one is its own
            raise HTTPException(409, "An image's criticality and internet exposure follow the hosts that run it: change them on those hosts")
        if body.health_units and not all(remediate.SAFE_NAME.match(u) for u in body.health_units):
            raise HTTPException(422, "Invalid systemd unit name")
        if body.maintenance_window and not remediate.valid_window(body.maintenance_window):
            raise HTTPException(422, "Maintenance window needs days (0-6, Monday=0), start HH:MM, hours 1-24 and a time zone")
        respelt = {}
        if "owner" in context:
            typed = tidy_owner(context["owner"])
            if typed and a.owner and typed != a.owner and typed.casefold() == a.owner.casefold():
                # the same team spelt another way: respell it everywhere rather than split it (DECISIONS 145)
                respelt = {"renamed_from": a.owner, "assets_renamed": respell_owner(s, a.org_id, a.owner, typed)}
                context["owner"] = typed
            else:
                context["owner"] = owner_name(s, a.org_id, typed)
        for k, v in context.items():
            setattr(a, k, v or None if k in ("maintenance_window", "owner") else v)
        s.flush()
        evidence.append(s, a.org_id, "asset_context_changed", a.id, {"by": user.email, **context, **respelt})
        s.commit()  # the ledger append locks the org row: release it before the engine runs
        if owner_only:  # no score depends on the owner
            return asset_json(a, {})
        rescan(s, a, inventory_received=False)  # context changed -> scores change
        if a.kind == "host":
            rerank_images(s, images_run_by(s, a))
            s.commit()
        return asset_json(a, {})

    # --- applications & SBOM upload ----------------------------------------

    # --- external targets: outside-in scans of hosts the org proves it owns ----------

    class TargetNew(BaseModel):
        hostname: str = Field(min_length=4, max_length=253)
        criticality: Literal["low", "medium", "high", "critical"] = "medium"

    def owned_target(s: Session, user: User, target_id: str) -> Asset:
        """Return an owned external asset from s for user and target_id.

        Reuse owned_asset and refuse other kinds with HTTP 404. No proof request
        or scan occurs. Database errors propagate."""
        a = owned_asset(s, user, target_id)
        if a.kind != "external":
            raise HTTPException(404, "Not an external target")
        return a

    @app.post("/api/targets", status_code=201)
    def create_target(body: TargetNew, user: Admin, s: DB):
        """Create an external target for a public DNS hostname and return its asset record.

        body contains hostname and optional criticality. Normalize hostname case,
        whitespace and trailing dots. Return the asset record with TXT/path proof fields.
        Creation commits the asset and ledger event without proving ownership or authorising a scan.

        Requires an organisation admin browser session; API tokens are refused.

        Operation-specific HTTP errors: 403 for asset quota, 409 for duplicate, 422 for invalid hostname.
        Authentication and request-validation errors also apply where required."""
        host = body.hostname.strip().lower().rstrip(".")
        if not external.HOSTNAME.fullmatch(host):
            raise HTTPException(422, "Enter a public DNS hostname, e.g. www.example.com")
        # Unique per org only: each org proves ownership with its own TXT token, so another tenant's claim (verified or
        # not) can neither block the real owner nor reveal that someone else monitors the host.
        if s.scalar(select(Asset.id).where(Asset.org_id == user.org_id, Asset.kind == "external", Asset.hostname == host)):
            raise HTTPException(409, "That host is already a target")
        room_for_asset(s, user.org_id)
        t = now()  # last_seen == first_seen until the first scan ("not scanned yet" in the UI)
        a = Asset(org_id=user.org_id, hostname=host, kind="external", criticality=body.criticality, internet_facing=True,
                  agent_key_hash=sha(secrets.token_urlsafe(32)), first_seen=t, last_seen=t)  # no agent: key never handed out
        s.add(a)
        s.flush()
        evidence.append(s, user.org_id, "asset_created", a.id, {"by": user.email, "name": host, "kind": "external"})
        s.commit()
        return asset_json(a, {})

    @app.post("/api/targets/{target_id}/verify")
    def verify_target(target_id: str, user: Admin, s: DB):
        """Verify DNS and address ownership for an external target and return its asset record.

        target_id identifies an owned external asset. Performs DNS and HTTP(S) proof
        requests against the first checked address. On first success, commit verification
        and its ledger event. Return the asset record with proof fields.

        Requires an organisation admin browser session; API tokens are refused.

        Operation-specific HTTP errors: 404 for unavailable target, 409 for failed proof/address checks,
        or 429 for more than EXTVERIFY_MAX_PER_HOUR checks per organisation per hour.
        Authentication and request-validation errors also apply where required."""
        a = owned_target(s, user, target_id)
        if over_limit(s, "extverify:" + user.org_id, EXTVERIFY_MAX_PER_HOUR):
            raise HTTPException(429, f"At most {EXTVERIFY_MAX_PER_HOUR} ownership checks an hour")
        value = external.txt_value(a.org_id, a.hostname)
        try:
            found = external.owned(a.org_id, a.hostname, dns_lookup or sso.txt_records)
        except dns.exception.DNSException:
            raise HTTPException(503, "DNS didn't answer; try again in a minute") from None
        if not found:
            raise HTTPException(409, f"TXT record not found: add {external.txt_name(a.hostname)} = {value}")
        try:  # the name is yours; now the server it points at must say so too (re-checked against every scanned address)
            ip = check_public_url(f"https://{a.hostname}/")[0]
        except ValueError as e:
            raise HTTPException(409, f"Not verifiable: {e}") from None
        if not external.address_proven(ip, a.hostname, value):
            raise HTTPException(409, f"{ip} doesn't serve the value at {external.PROOF_PATH}: serve {value} there over HTTPS or HTTP")
        if a.verified_at is None:
            a.verified_at = now()
            evidence.append(s, a.org_id, "external_target_verified", a.id, {"by": user.email, "host": a.hostname})
            s.commit()
        return asset_json(a, {})

    @app.post("/api/targets/{target_id}/scan")
    def scan_target(target_id: str, user: Admin, s: DB):
        """Recheck ownership, scan the external target, and return its findings result.

        target_id identifies an owned external asset. Return address, open observed
        issue count, newly resolved count, and skipped descriptions. The scan can
        commit findings/ledger changes. Scope refusal can also commit a proof event.

        Requires an organisation admin browser session; API tokens are refused.

        Operation-specific HTTP errors: 404 for unavailable target, 409 for scope refusal,
        or 429 for more than ten manual scans per organisation per hour.
        Authentication and request-validation errors also apply where required."""
        a = owned_target(s, user, target_id)
        if over_limit(s, "extscan:" + user.org_id, EXTSCAN_MAX_PER_HOUR):  # bounds what a tenant can aim at a DNS name it controls
            raise HTTPException(429, f"At most {EXTSCAN_MAX_PER_HOUR} manual scans an hour; verified targets are also scanned hourly")
        try:
            return external.scan(s, a, dns_lookup or sso.txt_records)
        except external.ScanRefused as e:
            raise HTTPException(409, str(e)) from None

    class AppNew(BaseModel):
        name: str = Field(min_length=1, max_length=255)
        criticality: Literal["low", "medium", "high", "critical"] = "medium"
        internet_facing: bool = False

    @app.post("/api/assets", status_code=201)
    def create_application(body: AppNew, user: Admin, s: DB):
        """Create an application asset and return its record plus upload_token.

        body supplies name/context. user requires an admin browser session. No name
        deduplication occurs. The one-time nmu_ token is stored as a hash and permits
        this asset's SBOM uploads. Enforce the current asset-count quota with 403
        on refusal. Commit asset/evidence before returning. Later response loss
        does not undo creation. Storage/evidence errors can propagate."""
        room_for_asset(s, user.org_id)
        token ="nmu_" + secrets.token_urlsafe(32)  # CI upload token: SBOM endpoint only, rejected by every agent endpoint
        a = Asset(org_id=user.org_id, hostname=body.name, kind="application", criticality=body.criticality,
                  internet_facing=body.internet_facing, agent_key_hash=sha(token))
        s.add(a)
        s.flush()
        evidence.append(s, user.org_id, "asset_created", a.id, {"by": user.email, "name": a.hostname, "kind": a.kind})
        s.commit()
        return {**asset_json(a, {}), "upload_token": token}  # token shown once

    @app.post("/api/assets/{asset_id}/sbom")
    async def upload_sbom(asset_id: str, request: Request, s: DB):
        """Read raw CycloneDX/SPDX JSON and return parser plus rescan counts.

        asset_id selects the asset. request supplies bytes and either its bearer
        key or an admin session. Authenticated from the headers before the body is
        read (an anonymous caller can't make the server buffer 10 MiB), then read with
        a 10MiB streamed cap and HTTP 413 on excess. Preserve agent-origin rows. Defer parse/store
        work to ingest_sbom. Invalid formats return 422, wrong keys 401, too many uploads 429. Other
        authentication/ownership failures and storage/evidence errors can occur."""
        a, by = await run_in_threadpool(sbom_caller, asset_id, request, s)
        return await run_in_threadpool(ingest_sbom, a, by, await request.body(), s)  # the app's max_body_size caps it

    def sbom_caller(asset_id: str, request: Request, s: Session) -> tuple[Asset, str]:
        """Return (asset, who) for an SBOM upload from its headers alone.

        An exact Bearer header takes precedence over any browser session: it must match
        that asset's own key (401 otherwise). Otherwise require an admin session and an
        owned asset; replacing an SBOM resolves findings, so read-only members can't.
        Then count the upload: 429 past SBOM_MAX_PER_HOUR for the asset or the org's inventory quota."""
        auth = request.headers.get("authorization", "")
        if auth.startswith("Bearer "):
            a = s.scalar(select(Asset).where(Asset.agent_key_hash == sha(auth.removeprefix("Bearer "))))
            if not a or a.id != asset_id:
                raise HTTPException(401, "Unknown key for this asset")
            who = "key"
        else:
            user = admin_user(request, current_user(request, s))
            a, who = owned_asset(s, user, asset_id), user.email
        if a.kind not in ("host", "application"):  # an image's packages are what hosts read from it; a target or device has none
            raise HTTPException(409, "SBOMs are uploaded to applications or machines")
        if over_limit(s, "sbom:" + a.id, SBOM_MAX_PER_HOUR) or over_limit(s, "inventory:" + a.org_id, ORG_INVENTORY_MAX_PER_HOUR):
            raise HTTPException(429, f"At most {SBOM_MAX_PER_HOUR} SBOM uploads an hour per asset, within the organisation's inventory limit")
        return a, who

    def ingest_sbom(a: Asset, by: str, raw: bytes, s: Session) -> dict:
        """Authenticate, replace SBOM-origin rows and return mapping/rescan counts.

        a and by come from sbom_caller; raw is the full document and s is the Session.

        Parse before replacing. Empty valid inventory clears SBOM rows. Update
        last_seen for any kind, retain agent rows and append a raw-byte digest event.
        Rescan commits storage. It receives inventory_received=False and does not
        perform the agent job-verification/automatic-planning sequence here. Parse
        failures return 422. Other errors can propagate after earlier effects."""
        try:  # a container image's OS packages only on an application: a host's agent reads its own (DECISIONS 142)
            pkgs, counts = sbom.parse(sbom.load(raw), os_packages=a.kind == "application")
        except (ValueError, RecursionError) as e:  # bad JSON, bad UTF-8 or SbomError
            raise HTTPException(422, f"Invalid SBOM: {e}") from None
        s.execute(delete(InstalledPackage).where(InstalledPackage.asset_id == a.id, InstalledPackage.origin == "sbom"))
        s.add_all(InstalledPackage(asset_id=a.id, origin="sbom", ecosystem=e, name=n, version=v, source=src, source_version=sv)
                  for e, n, v, src, sv in pkgs)
        if a.kind == "application":  # the image's base OS, so the engine judges its packages as that release's (C10)
            a.ecosystem = counts["distro"] or ""
        a.last_seen = now()
        s.flush()
        evidence.append(s, a.org_id, "sbom_received", a.id, {
            "name": a.hostname, "by": by, "sha256": hashlib.sha256(raw).hexdigest(), **counts})
        s.commit()  # the ledger append locks the org row: release it before the engine runs (as agent_containers does)
        return {**counts, **rescan(s, a, inventory_received=False)}

    # --- findings ----------------------------------------------------------

    def due_of(f: Finding, sla_at) -> datetime | None:
        """Return first_seen plus the historical SLA days for the finding's current priority.

        sla_at resolves the policy at first_seen. Nonopen findings return None.
        Unknown priority uses 180 days. Incompatible timestamps/policy values propagate errors."""
        return f.first_seen + timedelta(days=sla_at(f.first_seen).get(f.priority, 180)) if f.status == "open" else None

    def finding_json(f: Finding, hostname: str, due: datetime | None = None, kind: str = "host", back: bool = False) -> dict:
        """Return a full finding row with caller-supplied hostname, asset kind and optional deadline.

        accepted_until is omitted. Without due, the returned due field is None even
        for an open finding. back says the ledger records the finding's return after a fix
        (evidence.came_back); it decides which date Cyber Essentials' 14 days run from.
        Does not query or change f. Model/plan-helper errors propagate."""
        ce_why, ce_from, ce_last, ce_late = evidence.ce_deadline(f, back, now())
        return {
            # the vendor's release date of the fix and its rating, and Cyber Essentials' view by the evidence pack's own
            # rules: why the finding is in scope, which date its 14 days run from, and their last day (DECISIONS 199)
            "released": f.released.isoformat() if f.released else None, "vendor_severity": f.vendor_severity,
            "ce_scope": ce_why, "ce_clock": ce_from, "ce_due": ce_last.isoformat() if ce_last else None, "ce_late": ce_late,
            "due": due.isoformat() if due else None,
            "id": f.id, "asset_id": f.asset_id, "hostname": hostname, "asset_kind": kind, "ecosystem": f.ecosystem,
            "package": f.package, "installed_version": f.installed_version, "fixed_version": f.fixed_version,
            "setting_fix": f.ecosystem == "WinConfig" and f.package in remediate.CONFIG_FIXES,
            # the same rule Home's recommended fixes use; only a host is ever planned on (DECISIONS 141)
            # ... and not a fix already installed that waits for a restart (DECISIONS 162)
            "plannable": kind == "host" and remediate.fix_path(f.ecosystem, f.package)["plannable"] and f.runtime != "restart",
            "refusal": remediate.fix_path(f.ecosystem, f.package)["refusal"],  # why it never plans (a Mac's), or null
            # how far the curated rule behind a Windows app finding was proven on a real VM (W13; sandbox/winapps_evidence.py)
            "rule_evidence": (WINAPP_EVIDENCE.get(f.package, ("pattern",))[0] if f.ecosystem == "WinApp"
                              else macapps.evidence(f.package) if f.ecosystem == macapps.ECOSYSTEM else None),
            "vuln_id": f.vuln_id, "advisory_ids": f.advisory_ids, "summary": f.summary, "cvss": f.cvss,
            "epss": f.epss, "kev": f.kev, "score": f.score, "priority": f.priority, "reasons": f.reasons,
            "status": f.status, "first_seen": f.first_seen, "last_seen": f.last_seen, "resolved_at": f.resolved_at,
            "runtime": f.runtime,
        }

    class FindingFilter(BaseModel):
        status: Literal["open", "resolved", "accepted"] = "open"
        priority: str | None = None
        asset_id: str | None = None
        q: str | None = Field(None, max_length=200)  # part of a package, vulnerability id or host name
        package: str | None = Field(None, max_length=255)  # one package, or one vulnerability, by its whole name
        vuln_id: str | None = Field(None, max_length=100)
        fixable: bool | None = None
        kev: bool | None = None
        overdue: bool | None = None  # open and past its deadline
        ce_late: bool | None = None  # open and past Cyber Essentials' 14 days, as the evidence pack counts them (DECISIONS 199)
        ce_soon: bool | None = None  # open, not past them yet, and past them within a week (DECISIONS 202)
        ecosystem: str | None = Field(None, max_length=100)  # one distribution or ecosystem ("Debian:13"): a package's own fix
        owner: str | None = Field(None, max_length=100)  # the asset's owner; "" = assets with no owner (DECISIONS 145)
        # what runs (DECISIONS 161): one or more of listening, loaded, not_loaded, restart
        runtime: str | None = Field(None, max_length=60, pattern=r"^(listening|loaded|not_loaded|restart)(,(listening|loaded|not_loaded|restart))*$")

    @app.get("/api/findings")
    def list_findings(user: CurrentUser, s: DB, f: Annotated[FindingFilter, Query()], limit: int = Query(500, ge=1, le=5000),
                      sort: Literal["score", "package", "host", "vuln", "newest"] = "score", view: Literal["full", "list"] = "full",
                      offset: int = Query(0, ge=0)):
        """Return an array of organisation findings matching the query filters.

        limit defaults to 500 (maximum 5000); offset starts at zero. view=list returns a compact
        row with one reason. Use the count endpoint with the same filters for the matching total.
        ce_late=true keeps the open findings past Cyber Essentials' 14 days, the ones an evidence
        pack ending now counts in ce_in_scope_overdue. ce_soon=true keeps the ones not past them
        yet that will be within 7 days. A full row carries released (the vendor's
        release date of the fix, or null), vendor_severity, ce_scope (vendor, cvss, kev, unrated,
        or null out of scope), ce_clock (release, fix_seen, detection: the date the 14 days run
        from), ce_due (their last day) and ce_late (whether they have passed, by ce_late's own
        test); the last two are null out of scope, with no fix known, or when not open.

        Requires a user session or a read-only organisation API token. API tokens cannot use write methods."""
        rows = find(s, user.org_id, f, limit, sort, offset)
        if view == "list":  # what the table shows (one reason); the drawer fetches the rest by id
            return [{"id": x.id, "asset_id": x.asset_id, "hostname": h, "asset_kind": kind, "ecosystem": x.ecosystem, "package": x.package,
                     "installed_version": x.installed_version, "fixed_version": x.fixed_version, "vuln_id": x.vuln_id, "kev": x.kev, "score": x.score,
                     "priority": x.priority, "reasons": x.reasons[:1], "runtime": x.runtime} for x, h, kind in rows]
        rows, sla_at = list(rows), evidence.sla_history(s, user.org_id)
        back = evidence.came_back(s, user.org_id, [x.id for x, *_ in rows])
        return [finding_json(x, h, due_of(x, sla_at), kind, x.id in back) for x, h, kind in rows]

    @app.get("/api/findings/count")
    def count_findings(user: CurrentUser, s: DB, f: Annotated[FindingFilter, Query()]):
        """Return {total: integer} for the caller's findings matching query filters f.

        Includes the overdue=true and ce_late=true predicates without list pagination. Requires a user
        session or eligible read-only API token. Does not expire accepted findings."""
        return {"total": s.scalar(select(func.count()).select_from(find_stmt(s, user.org_id, f).subquery()))}

    PRIORITY_RANK = {"fix-now": 0, "next": 1, "planned": 2, "low": 3}

    @app.get("/api/findings/groups")
    def group_findings(user: CurrentUser, s: DB, f: Annotated[FindingFilter, Query()], by: Literal["vuln", "package"] = "vuln"):
        """Return up to 500 grouped finding rows for the caller's organisation.

        f supplies filters, as for the list. by defaults to vuln; package
        groups also separate ecosystems. Sort worst priority, score, then count.
        fixed_version is the highest known fix only for a single ecosystem. It
        does not prove every grouped issue has a fix. Version comparison errors can
        propagate. Requires a session or eligible read-only API token."""
        sub = find_stmt(s, user.org_id, f).subquery()
        k = sub.c.vuln_id if by == "vuln" else sub.c.package
        rank = func.min(case(*((sub.c.priority == p, n) for p, n in PRIORITY_RANK.items()), else_=9))
        rows = s.execute(
            select(k, func.count(), func.count(sub.c.asset_id.distinct()), func.max(sub.c.score), func.max(case((sub.c.kev, 1), else_=0)),
                   rank, func.count(sub.c.package.distinct()), func.min(sub.c.package), func.min(sub.c.vuln_id),
                   func.count(sub.c.vuln_id.distinct()), func.min(sub.c.ecosystem), func.count(sub.c.ecosystem.distinct()))
            .group_by(k, *([] if by == "vuln" else [sub.c.ecosystem]))
            .order_by(rank, func.max(sub.c.score).desc(), func.count().desc()).limit(500)).all()
        names = {n: p for p, n in PRIORITY_RANK.items()}
        fixes: dict = defaultdict(set)  # (key, ecosystem) -> the fixes of the findings in it
        for key, eco, v in s.execute(select(k, sub.c.ecosystem, sub.c.fixed_version).where(sub.c.fixed_version.is_not(None)).distinct()):
            fixes[key, eco].add(v)
        return [{"key": r[0], "findings": r[1], "hosts": r[2], "score": r[3], "kev": bool(r[4]), "priority": names.get(r[5], "low"),
                 "fixed_version": highest(r[10], fixes[r[0], r[10]]) if r[11] == 1 and (r[0], r[10]) in fixes else None, "packages": r[6], "package": r[7], "vuln_id": r[8], "vulns": r[9],
                 "ecosystem": r[10] if r[11] == 1 else None} for r in rows]  # one distro's rows, or (by vulnerability) several

    CSV_COLUMNS = ["hostname", "package", "installed_version", "fixed_version", "vuln_id", "priority", "score", "cvss", "epss",
                   "kev", "status", "first_seen", "last_seen", "resolved_at", "summary", "owner", "runtime",
                   "released", "ce_due"]  # new columns go last: scripts read by position

    @app.get("/api/findings.csv")
    def export_findings(user: CurrentUser, s: DB, f: Annotated[FindingFilter, Query()]):
        """Stream all matching findings as CSV, escaping spreadsheet formula prefixes.

        f supplies filters, including overdue=true and ce_late=true. No list pagination applies.
        Streams through a separate Session with CSV_COLUMNS in fixed order; the last two are
        released (the vendor's release date of the fix) and ce_due (the last of Cyber Essentials'
        14 days), each empty where the full row's field is null.
        Adds a leading apostrophe to string cells beginning =, +, -, @, tab or CR.
        Shares a 30/hour organisation export quota with baseline CSV and commits
        that quota attempt. The response is text/csv with an attachment filename.

        Requires a user session or a read-only organisation API token. API tokens cannot use write methods.

        Operation-specific HTTP errors: 429. See detail in the response.
        Authentication and request-validation errors also apply where required."""
        if over_limit(s, "export:" + user.org_id, EXPORT_MAX_PER_HOUR):  # each one reads a whole tenant's findings
            raise HTTPException(429, f"At most {EXPORT_MAX_PER_HOUR} exports an hour")
        org_id = user.org_id

        def rows():  # streamed in batches from its own session: a whole tenant's findings never sit in memory at once
            buf = io.StringIO()
            w = csv.writer(buf)

            def line(cells):
                buf.seek(0)
                buf.truncate()
                w.writerow(cells)
                return buf.getvalue()
            yield line(CSV_COLUMNS)
            with Sessions() as s2:
                owners = dict(s2.execute(select(Asset.id, Asset.owner).where(Asset.org_id == org_id)).all())
                back = evidence.came_back(s2, org_id)
                for x, h, kind in find(s2, org_id, f):
                    d = {**finding_json(x, h, kind=kind, back=x.id in back), "owner": owners.get(x.asset_id)}
                    # cells a spreadsheet would run as a formula (package names and summaries come from hosts and advisories)
                    yield line([csv_safe(v) if isinstance(v, str) else v for v in (d[c] for c in CSV_COLUMNS)])
        return StreamingResponse(rows(), media_type="text/csv",
                                 headers={"Content-Disposition": f'attachment; filename="nimstead-findings-{f.status}.csv"'})

    SORTS = {"score": (Finding.score.desc(),), "package": (Finding.package, Finding.score.desc()), "host": (Asset.hostname, Finding.score.desc()),
             "vuln": (Finding.vuln_id, Finding.score.desc()), "newest": (Finding.first_seen.desc(), Finding.score.desc())}

    def find(s: Session, org_id: str, f: FindingFilter, limit: int | None = None, sort: str = "score", offset: int = 0):
        stmt = find_stmt(s, org_id, f).order_by(*SORTS[sort], Asset.hostname, Finding.id).offset(offset)  # ties read by host, then stay put
        return s.execute(stmt.limit(limit) if limit else stmt, execution_options={"yield_per": 1000})

    def find_stmt(s: Session, org_id: str, f: FindingFilter):
        """The filtered findings with their asset's name and kind, unordered."""
        status, priority, asset_id, q, fixable, kev = f.status, f.priority, f.asset_id, f.q, f.fixable, f.kev
        stmt = (
            select(Finding, Asset.hostname, Asset.kind).join(Asset, Asset.id == Finding.asset_id)
            .where(Finding.org_id == org_id, Finding.status == status)
        )
        if priority:
            stmt = stmt.where(Finding.priority.in_(priority.split(",")))
        if asset_id:
            stmt = stmt.where(Finding.asset_id == asset_id)
        if f.ecosystem:
            stmt = stmt.where(Finding.ecosystem == f.ecosystem)
        if f.package:
            stmt = stmt.where(Finding.package == f.package)
        if f.vuln_id:
            stmt = stmt.where(Finding.vuln_id == f.vuln_id)
        if f.owner is not None:
            stmt = stmt.where(Asset.owner == f.owner if f.owner else Asset.owner.is_(None))
        if kev is not None:
            stmt = stmt.where(Finding.kev == kev)
        if f.overdue:
            stmt = stmt.where(evidence.overdue_sql(s, org_id, now()))
        if f.ce_late:
            stmt = stmt.where(evidence.ce_late_sql(now()))
        if f.ce_soon:
            stmt = stmt.where(evidence.ce_soon_sql(now()))
        if f.runtime:
            stmt = stmt.where(Finding.runtime.in_(f.runtime.split(",")))
        if fixable is not None:
            # a setting, an end of support or an exposure never has a fixed version, but there is always something to do
            has_fix = Finding.fixed_version.is_not(None) | Finding.ecosystem.in_(("WinConfig", "LinuxConfig", "UpdateConfig", lifecycle.ECOSYSTEM, external.ECOSYSTEM, neighbours.ECOSYSTEM, windrivers.ECOSYSTEM))
            stmt = stmt.where(has_fix if fixable else ~has_fix)
        if q:
            like = f"%{q.lower()}%"
            stmt = stmt.where(func.lower(Finding.package).like(like) | func.lower(Finding.vuln_id).like(like) | func.lower(Asset.hostname).like(like))
        return stmt

    @app.get("/api/findings/{finding_id}")
    def get_finding(finding_id: str, user: CurrentUser, s: DB):
        """Return an owned finding with full detail, package context, and its remediation deadline.

        finding_id identifies an owned finding in any status. package_fix describes
        known fixed versions among currently open findings for its asset/ecosystem/package,
        or None. It is not a guarantee that all those findings have fixes.
        Version comparison errors can propagate.

        Requires a user session or a read-only organisation API token. API tokens cannot use write methods.

        Operation-specific HTTP errors: 404. See detail in the response.
        Authentication and request-validation errors also apply where required."""
        f = s.get(Finding, finding_id)
        if not f or f.org_id != user.org_id:
            raise HTTPException(404, "Finding not found")
        a = s.get(Asset, f.asset_id)
        out = {**finding_json(f, a.hostname, due_of(f, evidence.sla_history(s, user.org_id)), a.kind, bool(evidence.came_back(s, f.org_id, [f.id]))),
               "owner": a.owner}
        # the ticket its fix is tracked in (DECISIONS 150), if one reached the tracker
        out["ticket"] = tickets.ticket_for(tickets.links(s, user.org_id), a.owner, tickets.action_of(a.kind, a.id, f.ecosystem, f.package))
        image = a.kind == "image"  # how it's fixed, and where it runs (DECISIONS 141); null for every other kind
        out["rebuild"] = remediate.REBUILD if image else None
        out["runs_on"] = sorted(set(s.scalars(select(Asset.hostname).join(Container, Container.asset_id == Asset.id)
                                              .where(Container.image_asset_id == a.id)))) if image else None
        fixes = s.scalars(select(Finding.fixed_version).where(Finding.asset_id == f.asset_id, Finding.ecosystem == f.ecosystem,
                                                              Finding.package == f.package, Finding.status == "open")).all()
        known = [v for v in fixes if v]
        out["package_fix"] = {"version": highest(f.ecosystem, known), "open": len(fixes)} if known else None
        # where an application package sits (its own metadata's location: a jar inside a jar, a venv, a binary), from the
        # asset's package rows; an image's are what its rebuild must change (DECISIONS 155)
        out["running"] = finding_runtime(s, a, f)
        out["locations"] = sorted(s.scalars(select(InstalledPackage.source).where(
            InstalledPackage.asset_id == a.id, InstalledPackage.ecosystem == f.ecosystem, InstalledPackage.name == f.package,
            InstalledPackage.version == f.installed_version, InstalledPackage.source.is_not(None)).distinct()))[:20] if f.ecosystem in sbom.ECOSYSTEMS else []
        return out

    def finding_runtime(s: Session, a: Asset, f: Finding) -> dict | None:
        """What runs, for one finding's drawer: its state in words, the source's binaries each program loads or runs replaced,
        where those programs listen, and the read it rests on; None when the host has never sent a read (DECISIONS 161)."""
        if a.kind != "host" or f.ecosystem != a.ecosystem:
            return None
        rv = runtime.view(s, a)
        if rv.row is None:
            return None
        bins = sorted(set(s.scalars(select(InstalledPackage.name).where(
            InstalledPackage.asset_id == a.id, InstalledPackage.ecosystem == a.ecosystem,
            or_(InstalledPackage.source == f.package, and_(InstalledPackage.source.is_(None), InstalledPackage.name == f.package))))) or {f.package})
        state, binary = rv.state(bins)
        programs = [{"name": p["name"], "users": p["users"], "listen": p["listen"], "loads": sorted(set(p["loads"]) & set(bins)),
                     "replaced": sorted(set(p["replaced"]) & set(bins))} for p in rv.row.programs or [] if set(p["loads"]) & set(bins)]
        return {"state": "restart" if f.runtime == "restart" and f.status != "resolved" else state, "binary": binary, "binaries": bins,
                "reason": rv.reason(f.package, binary, state), "programs": programs[:20], "read_at": rv.row.read_at,
                "read_state": rv.row.state, "read_problem": rv.row.problem, "since": rv.row.since,
                "covered": runtime.covered(rv.row, rv.t)}

    @app.get("/api/assets/{asset_id}/runtime")
    def asset_runtime(asset_id: str, user: CurrentUser, s: DB):
        """Return what runs on a host as its agent last read it: programs (listening first) with their users, listening
        addresses and how many packages each loads, the packages each runs a replaced copy of, and how much of the seven days
        of reads is covered. null for a host that has never sent a read, or any other kind of asset (DECISIONS 161).

        Requires a user session or a read-only organisation API token. API tokens cannot use write methods.

        Operation-specific HTTP errors: 404. See detail in the response.
        Authentication and request-validation errors also apply where required."""
        return runtime.detail(s, owned_asset(s, user, asset_id))

    class Accept(BaseModel):
        reason: str = Field(min_length=10, max_length=2000)
        days: int = Field(90, ge=1, le=365)  # acceptance expires; never permanent

    @app.post("/api/findings/{finding_id}/accept")
    def accept_finding(finding_id: str, body: Accept, user: Admin, s: DB):
        """Record time-limited risk acceptance with a reason and return the updated finding.

        finding_id must be open or already accepted (409 otherwise). body has a reason of 10–2000
        characters and days from 1–365, default 90. Commit acceptance and ledger
        event. Existing resolved_at is retained. The full row omits accepted_until.

        Requires an organisation admin browser session; API tokens are refused.

        Operation-specific HTTP errors: 404, 409. See detail in the response.
        Authentication and request-validation errors also apply where required."""
        f = s.get(Finding, finding_id)
        if not f or f.org_id != user.org_id:
            raise HTTPException(404, "Finding not found")
        # a resolved finding has nothing to accept: accepting it would drop a real fix out of the evidence counts
        if f.status not in ("open", "accepted"):
            raise HTTPException(409, f"This finding is {f.status}; only open findings can be accepted")
        accept(s, user, f, body)
        s.commit()
        return finding_json(f, (a := s.get(Asset, f.asset_id)).hostname, kind=a.kind, back=bool(evidence.came_back(s, f.org_id, [f.id])))

    def accept(s: Session, user: User, f: Finding, body: Accept, everywhere: bool = False) -> None:
        f.status, f.accepted_until = "accepted", now() + timedelta(days=body.days)
        evidence.append(s, user.org_id, "finding_accepted", f.id, {
            "by": user.email, "reason": body.reason, "expires_in_days": body.days, "vuln_id": f.vuln_id, "package": f.package,
            **({"everywhere": True} if everywhere else {}),
        })

    class AcceptEverywhere(Accept):
        vuln_id: str = Field(min_length=1, max_length=200)

    @app.post("/api/findings/accept")
    def accept_everywhere(body: AcceptEverywhere, user: Admin, s: DB):
        """Accept currently open findings for body.vuln_id in the admin's organisation.

        body also supplies the acceptance reason/days. Return {accepted: count},
        commit each decision's ledger entry, or return 404 when none are open.
        New hosts are not covered. Requires an admin browser session."""
        rows = s.scalars(select(Finding).where(Finding.org_id == user.org_id, Finding.vuln_id == body.vuln_id, Finding.status == "open")).all()
        if not rows:
            raise HTTPException(404, "No open findings for that vulnerability")
        for f in rows:
            accept(s, user, f, body, everywhere=True)
        s.commit()
        return {"accepted": len(rows)}

    class AcceptMany(Accept):
        ids: list[str] = Field(min_length=1, max_length=1000)

    @app.post("/api/findings/accept-many")
    def accept_many(body: AcceptMany, user: Admin, s: DB):
        """Accept the admin's open findings among body.ids, with reason and expiry days.

        ids has 1–1000 strings; duplicate IDs count once. Skip unavailable or nonopen
        findings. Return accepted/skipped unique-ID counts and commit ledger entries,
        even when no rows match. Requires an organisation admin browser session."""
        rows = s.scalars(select(Finding).where(Finding.org_id == user.org_id, Finding.id.in_(set(body.ids)), Finding.status == "open")).all()
        for f in rows:
            accept(s, user, f, body)
        s.commit()
        return {"accepted": len(rows), "skipped": len(set(body.ids)) - len(rows)}

    class Revoke(BaseModel):
        reason: str = Field(min_length=3, max_length=2000)

    @app.post("/api/findings/{finding_id}/revoke-acceptance")
    def revoke_acceptance(finding_id: str, body: Revoke, user: Admin, s: DB):
        """Reopen an accepted finding with a recorded reason and return its updated detail.

        finding_id must identify an accepted owned finding. body.reason has 3–2000
        characters. Commit status=open, accepted_until=None and the ledger event.
        Existing resolved_at is retained. The returned full row has due=None; a
        subsequent detail/list GET computes the deadline.

        Requires an organisation admin browser session; API tokens are refused.

        Operation-specific HTTP errors: 404, 409. See detail in the response.
        Authentication and request-validation errors also apply where required."""
        f = s.get(Finding, finding_id)
        if not f or f.org_id != user.org_id:
            raise HTTPException(404, "Finding not found")
        if f.status != "accepted":
            raise HTTPException(409, "This finding isn't accepted")
        f.status, f.accepted_until = "open", None
        evidence.append(s, user.org_id, "finding_acceptance_revoked", f.id, {"by": user.email, "reason": body.reason,
                                                                             "vuln_id": f.vuln_id, "package": f.package})
        s.commit()
        return finding_json(f, (a := s.get(Asset, f.asset_id)).hostname, kind=a.kind, back=bool(evidence.came_back(s, f.org_id, [f.id])))

    # --- remediation -------------------------------------------------------

    def job_json(j: RemediationJob, hostname: str, restarts: dict | None = None) -> dict:
        """Return 17 public fields for job j with caller-supplied hostname, and restarts when given (job_restarts).

        Lists/dictionaries are shared until response serialization. No query or commit
        occurs. Incompatible model/package values can raise errors."""
        return {**({"restarts": restarts} if restarts is not None else {}),
            "id": j.id, "asset_id": j.asset_id, "hostname": hostname, "status": j.status, "manager": j.manager,
            "action_key": j.action_key, "packages": j.packages, "finding_ids": j.finding_ids, "summary": j.summary,
            "created_by": j.created_by, "approved_by": j.approved_by, "created": j.created, "updated": j.updated,
            "steps": j.steps, "error": j.error, "result_versions": j.result_versions,
            "forward_only": remediate.forward_only(j),
        }

    def job_restarts(s: Session, jobs: list[RemediationJob]) -> dict[str, dict]:
        """job id -> the services its fix would restart and the programs it would leave running, for Linux jobs not yet run,
        from each host's latest read (DECISIONS 163): what the approval names."""
        todo = [j for j in jobs if j.status in ("planned", "approved") and j.manager in remediate.LINUX_MANAGERS]
        # the latest programs only, once per host (security audit: the memory columns can be large)
        by_host = defaultdict(list)
        for j in todo:
            by_host[j.asset_id].append(j)
        ids, out = list(by_host), {}

        def add(h, programs):
            out.update({j.id: runtime.restarts(programs, [str(p.get("name", "")) for p in j.packages or []]) for j in by_host.pop(h)})
        for i in range(0, len(ids), 500):  # in chunks: a database allows only so many bound values
            for h, programs in s.execute(select(AssetRuntime.asset_id, AssetRuntime.programs).where(AssetRuntime.asset_id.in_(ids[i:i + 500]))
                                         .execution_options(yield_per=20)):  # a few hosts' programs in memory at a time, never an organisation's
                add(h, programs)
        for h in list(by_host):  # no read from it yet
            add(h, None)
        return out

    class PlanReq(BaseModel):
        asset_id: str
        ecosystem: str = Field(max_length=100)
        package: str = Field(max_length=255)
        include: list[str] = Field(default_factory=list, max_length=20)

    @app.post("/api/remediation/jobs", status_code=201)
    def create_job(body: PlanReq, user: Admin, s: DB):
        """Plan a package fix on an owned asset and return the job without executing it.

        Requires an organisation admin browser session; API tokens are refused.

        Commit the plan and evidence before returning 17 job fields. Local consent,
        mode and production approval gates are not planning prerequisites.
        Operation-specific HTTP errors: 404 for an unavailable asset, 409 for plan refusal.
        Authentication and request-validation errors also apply where required."""
        a = owned_asset(s, user, body.asset_id)
        try:
            job = remediate.plan(s, a, body.ecosystem, body.package, user.email, body.include)
        except remediate.RemediationError as e:
            raise HTTPException(409, str(e)) from None
        s.commit()
        return job_json(job, a.hostname, job_restarts(s, [job]).get(job.id))

    class PlanMany(BaseModel):
        asset_ids: list[str] = Field(min_length=1, max_length=5000)
        ecosystem: str = Field(max_length=100)
        package: str = Field(max_length=255)

    @app.post("/api/remediation/jobs/batch", status_code=201)
    def create_jobs(body: PlanMany, user: Admin, s: DB):
        """Return jobs/errors after one action is planned across 1..5000 requested assets.

        Requires an admin browser session. Deduplicate asset IDs in request order.
        Commit each successful plan. Ownership/RemediationError refusals roll back
        that iteration and add asset_id/error text. Other errors can stop the request
        after earlier commits. HTTP 201 can contain only errors. No approval occurs."""
        jobs, errors = [], []
        for aid in dict.fromkeys(body.asset_ids):
            try:
                a = owned_asset(s, user, aid)
                job = remediate.plan(s, a, body.ecosystem, body.package, user.email)
                s.commit()
                jobs.append(job_json(job, a.hostname, job_restarts(s, [job]).get(job.id)))
            except (remediate.RemediationError, HTTPException) as e:
                s.rollback()
                errors.append({"asset_id": aid, "error": str(getattr(e, "detail", e))})
        return {"jobs": jobs, "errors": errors}

    @app.get("/api/remediation/jobs")
    def list_jobs(user: CurrentUser, s: DB, status: str | None = None):
        """Return every active job, each machine's newest job for those fixes, and the 500 newest others.

        Active is planned, approved, dispatched or verifying. A cancelled job doesn't count as a
        machine's newest. With status, return only the 500 most recent jobs in those states, given
        as comma-separated names. Sweep and commit stale jobs first. status text is split on commas without
        trimming or enum validation. Sort by updated descending. Approved rows add
        waits_for_window as a UTC timestamp or null. Other rows omit that field.

        Requires a user session or a read-only organisation API token. API tokens cannot use write methods."""
        remediate.sweep(s, user.org_id)
        mine, latest = RemediationJob.org_id == user.org_id, RemediationJob.updated.desc()
        stmt = (select(RemediationJob, Asset.hostname, Asset.maintenance_window).join(Asset, Asset.id == RemediationJob.asset_id)
                .where(mine).order_by(latest))
        if status:
            stmt = stmt.where(RemediationJob.status.in_(status.split(","))).limit(500)
        else:  # an older failure of a fix still waiting elsewhere must be here: approving it warns from this list
            active = RemediationJob.status.in_(remediate.ACTIVE)
            waiting = select(RemediationJob.action_key).where(mine, active).correlate(None)
            ranked = select(RemediationJob.id, func.row_number().over(partition_by=(RemediationJob.action_key, RemediationJob.asset_id), order_by=latest).label("n")).where(
                mine, RemediationJob.status != "cancelled", RemediationJob.action_key.in_(waiting)).subquery()
            keep = or_(active, RemediationJob.id.in_(select(ranked.c.id).where(ranked.c.n == 1)))
            others = select(RemediationJob.id).where(mine, ~keep).order_by(latest).limit(500).correlate(None)
            stmt = stmt.where(or_(keep, RemediationJob.id.in_(others)))
        org_window = s.get(Org, user.org_id).maintenance_window
        out, rows = [], s.execute(stmt).all()
        restarts = job_restarts(s, [j for j, *_ in rows])
        for j, h, window in rows:
            d = job_json(j, h, restarts.get(j.id))
            if j.status == "approved":  # approved but outside its window: say when it can start (plan T40)
                inside, nxt = remediate.window_state(window or org_window)
                d["waits_for_window"] = None if inside or nxt is None else nxt.strftime("%Y-%m-%dT%H:%M:%SZ")
            out.append(d)
        return out

    @app.get("/api/windows-updates")
    def windows_updates(user: CurrentUser, s: DB):
        """Return Windows update groups across this organisation without the per-host detail lists.

        Sweep and commit timeouts first. Return eight fields per summary row.
        Stored host/build coverage and rollout suggestions are not a new scan.

        Requires a user session or a read-only organisation API token. API tokens cannot use write methods."""
        remediate.sweep(s, user.org_id)
        return [{k: v for k, v in r.items() if k not in ("missing", "plan_asset_ids")} for r in remediate.kb_fleet(s, user.org_id)]

    @app.get("/api/windows-updates/{kb}")
    def windows_update_hosts(kb: str, user: CurrentUser, s: DB, product: str = Query(max_length=255)):
        """Return host-level detail for a Windows KB and exact product query.

        Sweep and commit timeouts first. Return ten fields, including missing hosts
        and suggested plan_asset_ids. Only the three newest groups per product are
        eligible for lookup. No collection or approval occurs.

        Requires a user session or a read-only organisation API token. API tokens cannot use write methods.

        Operation-specific HTTP errors: 404. See detail in the response.
        Authentication and request-validation errors also apply where required."""
        remediate.sweep(s, user.org_id)
        row = next((r for r in remediate.kb_fleet(s, user.org_id) if r["kb"] == kb and r["product"] == product), None)
        if not row:
            raise HTTPException(404, "Update not found")
        return row

    class ApproveReq(BaseModel):
        forward_only: bool = False  # the approver accepts a fix that can't be undone (winget, plan T22)

    @app.post("/api/remediation/jobs/{job_id}/approve")
    def approve_job(job_id: str, user: Admin, s: DB, body: ApproveReq | None = None):
        """Approve a planned job and return its detail.

        A change that cannot be rolled back requires forward_only acknowledgement in the body.

        Requires an organisation admin browser session; API tokens are refused.

        Operation-specific HTTP errors: 404, 409. See detail in the response.
        Authentication and request-validation errors also apply where required."""
        job = s.get(RemediationJob, job_id)
        if not job or job.org_id != user.org_id:
            raise HTTPException(404, "Job not found")
        try:
            remediate.approve(s, job, user.email, forward_only_ack=bool(body and body.forward_only))
        except remediate.RemediationError as e:
            raise HTTPException(409, str(e)) from None
        s.commit()
        return job_json(job, s.get(Asset, job.asset_id).hostname)

    @app.post("/api/remediation/jobs/{job_id}/cancel")
    def cancel_job(job_id: str, user: Admin, s: DB):
        """Cancel a job when its current state permits cancellation; return the updated job.

        Requires an organisation admin browser session; API tokens are refused.

        Operation-specific HTTP errors: 404, 409. See detail in the response.
        Authentication and request-validation errors also apply where required."""
        job = s.get(RemediationJob, job_id)
        if not job or job.org_id != user.org_id:
            raise HTTPException(404, "Job not found")
        try:
            remediate.cancel(s, job, user.email)
        except remediate.RemediationError as e:
            raise HTTPException(409, str(e)) from None
        s.commit()
        return job_json(job, s.get(Asset, job.asset_id).hostname)

    class Policy(BaseModel):
        remediation_mode: Literal["suggest", "approve", "auto"] | None = None
        canary_soak_hours: int | None = Field(None, ge=1, le=720)
        maintenance_window: dict | None = None  # {} clears it (any time); see remediate.valid_window
        reboot_deadline_hours: int | None = Field(None, ge=1, le=168)
        agent_updates_paused: bool | None = None
        sla_days: dict[Literal["fix-now", "next", "planned", "low"], Annotated[int, Field(ge=1, le=365)]] | None = None

    @app.get("/api/settings")
    def get_settings(user: CurrentUser, s: DB):
        """Return organisation policy, deadlines, agent update status, and server release status.

        Nine fields include cached platform data and the production permission flag.
        Reading signed-agent/cache metadata can perform local I/O and raise errors.

        Requires a user session or a read-only organisation API token. API tokens cannot use write methods."""
        o = s.get(Org, user.org_id)
        return {"remediation_mode": o.remediation_mode, "canary_soak_hours": o.canary_soak_hours, "sla_days": evidence.sla_days(o),
                "maintenance_window": o.maintenance_window, "reboot_deadline_hours": o.reboot_deadline_hours,
                "agent_updates_paused": o.agent_updates_paused, "signed_agent_release": signed_release() is not None,
                "platform": updates.status(),
                "production_remediation_allowed": remediate.production_allowed()}

    @app.patch("/api/settings")
    def update_settings(body: Policy, user: Admin, s: DB):
        """Update organisation policy, record the decision, and return current settings.

        Omitted/null fields keep existing values. An empty maintenance_window clears
        the organisation window. SLA keys merge with existing policy. Commit all
        changes before the settings response, whose cache/key lookup can still fail.

        Requires an organisation admin browser session; API tokens are refused.

        Operation-specific HTTP errors: 422. See detail in the response.
        Authentication and request-validation errors also apply where required."""
        o = s.get(Org, user.org_id)
        changes = body.model_dump(exclude_none=True)
        if "sla_days" in changes:  # organisation-defined periods (NIST SI-2): given priorities change, the rest stay
            changes["sla_days"] = {**o.sla_days, **changes["sla_days"]}
        if "maintenance_window" in changes:
            if changes["maintenance_window"] and not remediate.valid_window(changes["maintenance_window"]):
                raise HTTPException(422, "Maintenance window needs days (0-6, Monday=0), start HH:MM, hours 1-24 and a time zone")
            changes["maintenance_window"] = changes["maintenance_window"] or None
        for k, v in changes.items():
            setattr(o, k, v)
        evidence.append(s, o.id, "policy_changed", o.id, {"by": user.email, **changes})
        s.commit()
        return get_settings(user, s)

    # --- OIDC single sign-on -------------------------------------------------

    def sso_org(s: Session, email: str | None, org_id: str | None) -> Org | None:
        """Return an SSO-enabled organisation selected by ID or verified email domain.

        s supplies storage. Truthy org_id takes precedence without domain lookup.
        Otherwise scan enabled organisations and select the first verified domain
        match. Missing configuration returns None. No proof/provider call occurs."""
        if org_id:
            o = s.get(Org, org_id)
            return o if o and o.sso_issuer else None
        domain = (email or "").rpartition("@")[2].lower()
        # ponytail: scans SSO-enabled orgs; add an indexed domain table when there are thousands
        return next((o for o in s.scalars(select(Org).where(Org.sso_issuer.is_not(None)))
                     if domain and domain in o.sso_verified_domains), None)

    def sso_redirect_uri(request: Request) -> str:
        """Return server_origin(request) plus the fixed callback path."""
        return server_origin(request) + "/api/auth/sso/callback"

    def sso_fail(reason: str) -> RedirectResponse:
        """Return a 303 sign-in redirect with reason and delete the SSO cookie.

        reason is interpolated into the query. No pending database flow is removed
        here. Caller supplies a known error label."""
        resp = RedirectResponse(f"/signin?sso_error={reason}", status_code=303)
        resp.delete_cookie(sso_cookie(), secure=SECURE_COOKIES)
        return resp

    @app.post("/api/auth/sso/start")
    async def sso_start(request: Request, s: DB):
        # POST from the sign-in form, never a GET: the Origin check refuses a flow started by another site, which could
        # otherwise sign a victim's browser into an attacker's org (login CSRF) or bounce them to any URL (open redirect).
        """Parse URL-encoded email/org from a POST and return an SSO redirect.

        request body uses first values and replacement decoding. Overlong email/org
        returns a not_configured redirect. sso_begin executes in a worker thread.
        The shared origin guard applies when Origin is supplied. Body/backend
        errors can propagate. This request does not itself create a user session."""
        form = parse_qs((await request.body()).decode(errors="replace"))
        email, org = (form.get("email") or [None])[0], (form.get("org") or [None])[0]
        if (email and len(email) > 320) or (org and len(org) > 32):
            return sso_fail("not_configured")
        return await run_in_threadpool(sso_begin, request, s, email, org)

    def sso_begin(request: Request, s: Session, email: str | None, org: str | None):
        """Create and commit one pending OIDC flow, then return its provider redirect.

        request/s supply origin/storage. email/org select configuration. Require
        client credentials and verified domains. Catch SSOError as sign-in redirects.
        Store state/nonce/verifier and set a scoped HttpOnly/Lax flow cookie. A new
        browser flow replaces that cookie. Backend/storage errors can propagate."""
        o = sso_org(s, email, org)
        if not o or not (o.sso_client_id and o.sso_client_secret and o.sso_verified_domains):
            return sso_fail("not_configured")
        try:
            url, flow = oidc.start(o.sso_issuer, o.sso_client_id, sso_redirect_uri(request))
        except sso.SSOError as e:
            log.warning("SSO start failed for org %s: %s (%s)", o.id, e, e.__cause__)
            return sso_fail(str(e))
        s.execute(delete(PendingLogin).where(PendingLogin.expires < now()))
        s.add(PendingLogin(state=flow["state"], org_id=o.id, data={"nonce": flow["nonce"], "verifier": flow["verifier"]},
                           expires=now() + timedelta(seconds=sso.FLOW_SECONDS)))
        s.commit()
        resp = RedirectResponse(url, status_code=303)
        # Lax, not Strict: the IdP's redirect back is a cross-site navigation. The cookie binds the flow to this browser (login CSRF).
        resp.set_cookie(sso_cookie(), flow["state"], max_age=sso.FLOW_SECONDS, httponly=True, samesite="lax", secure=SECURE_COOKIES)
        return resp

    @app.get("/api/auth/sso/callback")
    def sso_callback(request: Request, s: DB, code: str | None = None, state: str | None = None, error: str | None = None):
        """Consume a pending flow and return a success or sign-in error redirect.

        request supplies the flow cookie and code/state/error query parameters.
        Delete/commit any found pending row before cookie, expiry or provider checks.
        Require verified email and a configured verified domain. Refuse identities
        already attached elsewhere. New SSO users are members. Existing same-org
        users retain role and origin. Commit evidence/new session before response.
        SSOError becomes a redirect. Other backend/storage/claim errors can propagate."""
        pending = s.get(PendingLogin, state) if state else None
        if pending:  # single use, whatever happens next
            s.delete(pending)
            s.commit()
        cookie = request.cookies.get(sso_cookie())
        if not pending or pending.expires < now() or not cookie or not secrets.compare_digest(cookie, state):
            return sso_fail("state")
        flow = {**pending.data, "state": state}
        o = s.get(Org, pending.org_id)
        if error or not code or not o or not (o.sso_issuer and o.sso_client_id and o.sso_client_secret):
            return sso_fail("idp_error")
        try:
            claims = oidc.finish(o.sso_issuer, o.sso_client_id, sso.unseal(o.sso_client_secret), sso_redirect_uri(request), code, flow)
        except sso.SSOError as e:
            log.warning("SSO login failed for org %s: %s (%s)", o.id, e, e.__cause__)
            return sso_fail(str(e))
        email = claims.get("email")
        if not isinstance(email, str) or email.count("@") != 1 or len(email) > 320:
            return sso_fail("no_email")
        email = email.lower()
        if claims.get("email_verified") not in (True, "true"):
            return sso_fail("email_unverified")
        if email.rpartition("@")[2] not in o.sso_verified_domains:
            return sso_fail("domain_not_allowed")
        user = s.scalar(select(User).where(User.email == email))
        if user and user.org_id != o.id:  # emails are globally unique; never let an IdP sign into another tenant's account
            return sso_fail("account_elsewhere")
        if not user:
            user = User(org_id=o.id, email=email, password_hash=NO_PASSWORD, origin="sso")
            s.add(user)
            s.flush()
            evidence.append(s, o.id, "sso_user_created", user.id, {"email": email, "issuer": o.sso_issuer})
        evidence.append(s, o.id, "sso_login", user.id, {"email": email})
        resp = RedirectResponse("/", status_code=303)
        resp.delete_cookie(sso_cookie(), secure=SECURE_COOKIES)
        start_session(s, user, resp)
        return resp

    class SSOConfig(BaseModel):
        issuer: str = Field("", max_length=500)  # empty = switch SSO off
        client_id: str = Field("", max_length=300)
        client_secret: str | None = Field(None, max_length=500)  # write-only; omit to keep the stored one
        domains: list[str] = Field(default_factory=list, max_length=20)
        required: bool = False

    def sso_json(o: Org, request: Request) -> dict:
        """Return issuer/client_id/secret-set/domains/required/redirect/domain-check fields.

        o supplies saved configuration and request supplies public-origin fallback.
        Checks describe stored verification, not fresh DNS. Secret plaintext is
        omitted. TXT token generation can invoke the key backend and raise."""
        return {"issuer": o.sso_issuer or "", "client_id": o.sso_client_id or "", "client_secret_set": bool(o.sso_client_secret),
                "domains": o.sso_domains, "required": o.sso_required, "redirect_uri": sso_redirect_uri(request),
                "domain_checks": [{"domain": d, "verified": d in o.sso_verified_domains, "txt_name": f"_nimstead-verify.{d}",
                                   "txt_value": f"nimstead-verify={sso.domain_token(o.id, d)}"} for d in o.sso_domains]}

    @app.post("/api/settings/sso/verify")
    def verify_sso_domains(request: Request, user: Admin, s: DB):
        """Check only unverified, unclaimed saved domains and return sso_json.

        request/user/s provide origin, admin browser identity and storage. Preserve
        previously verified domains without a new DNS check. Commit new verifications
        and evidence when any pass. Existing verification can survive removed TXT.
        No live provider-login test occurs. Backend/storage errors can propagate."""
        o = s.get(Org, user.org_id)
        taken = {d for other in s.scalars(select(Org).where(Org.id != o.id)) for d in other.sso_verified_domains}
        try:
            newly = [d for d in o.sso_domains
                     if d not in o.sso_verified_domains and d not in taken and sso.domain_verified(o.id, d, dns_lookup or sso.txt_records)]
        except dns.exception.DNSException:
            raise HTTPException(503, "DNS didn't answer; try again in a minute") from None
        if newly:
            o.sso_verified_domains = sorted({*o.sso_verified_domains, *newly})
            evidence.append(s, o.id, "sso_domain_verified", o.id, {"by": user.email, "domains": newly})
            s.commit()
        return sso_json(o, request)

    @app.get("/api/settings/sso")
    def get_sso(request: Request, user: Admin, s: DB):
        """Return saved SSO fields and proof instructions for an admin browser user.

        request supplies public-origin fallback and s supplies organisation storage.
        Secret presence does not prove provider connectivity. Backend errors can raise."""
        return sso_json(s.get(Org, user.org_id), request)

    @app.put("/api/settings/sso")
    def put_sso(body: SSOConfig, request: Request, user: Admin, s: DB):
        """Replace saved SSO configuration and return sso_json after commit.

        body defaults matter: omitted/empty issuer disables SSO and clears its
        credentials/domains. Otherwise require a public issuer shape, client ID,
        existing/new secret and domains. Empty/null client_secret retains the old
        secret. Keep verification for domains still configured. Conflicting verified
        claims return 409, invalid fields 422. user needs an admin browser session.
        Secret/evidence/storage/response failures can occur after earlier commits."""
        o = s.get(Org, user.org_id)
        issuer, domains = body.issuer.strip(), sorted({d.strip().lower() for d in body.domains if d.strip()})
        if not issuer:
            o.sso_issuer = o.sso_client_id = o.sso_client_secret = None
            o.sso_domains, o.sso_verified_domains, o.sso_required = [], [], False
        else:
            try:
                check_public_url(issuer, resolve=False)  # https only; private targets are refused again at fetch time
            except ValueError as e:
                raise HTTPException(422, f"Issuer URL: {e}") from None
            if bad := [d for d in domains if not re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", d)]:
                raise HTTPException(422, f"Not a valid domain: {bad[0]}")
            secret = sso.seal(body.client_secret) if body.client_secret else o.sso_client_secret
            if not (body.client_id.strip() and secret and domains):
                raise HTTPException(422, "Client id, client secret and at least one email domain are required")
            for other in s.scalars(select(Org).where(Org.sso_issuer.is_not(None), Org.id != o.id)):
                if clash := set(domains) & set(other.sso_verified_domains):  # unverified claims can't block the real owner
                    raise HTTPException(409, f"Domain {sorted(clash)[0]} is already used by another organisation's SSO")
            o.sso_issuer, o.sso_client_id, o.sso_client_secret = issuer, body.client_id.strip(), secret
            if body.required and not o.sso_required:  # members signed in with a password are signed out, as sign-in now refuses them
                s.execute(delete(WebSession).where(WebSession.user_id.in_(select(User.id).where(
                    User.org_id == o.id, User.origin == "password", User.admin.is_(False)))))
            o.sso_domains, o.sso_required = domains, body.required
            o.sso_verified_domains = [d for d in o.sso_verified_domains if d in domains]
        evidence.append(s, o.id, "sso_configured", o.id, {
            "by": user.email, "issuer": o.sso_issuer, "client_id": o.sso_client_id, "domains": o.sso_domains,
            "required": o.sso_required, "client_secret": "[redacted]" if o.sso_client_secret else None,
            "secret_changed": bool(body.client_secret),
        })
        s.commit()
        return sso_json(o, request)

    # --- failure alerts ------------------------------------------------------

    class NotifyConfig(BaseModel):
        webhook_url: str | None = Field(None, max_length=500)  # omit to keep, "" to remove (Slack URLs are secrets: never echoed back)
        webhook_format: Literal["slack", "json"] | None = None
        emails: list[EmailStr] | None = Field(None, max_length=10)
        weekly_summary: bool | None = None  # Monday's progress summary to these destinations (DECISIONS 147); omit to keep

    def notify_json(o: Org, s: Session) -> dict:
        recent = s.scalars(select(Notification).where(Notification.org_id == o.id).order_by(Notification.id.desc()).limit(5)).all()
        url = notify.webhook_url(o)
        return {
            "webhook_set": bool(url), "webhook_host": urlsplit(url).hostname if url else None, "webhook_format": o.notify_webhook_format,
            "emails": o.notify_emails, "emails_confirmed": notify.recipients(o), "email_available": links_by_mail(),
            "weekly_summary": o.weekly_summary,
            # per channel: a dead webhook must not be hidden by an email that went through a second later
            "last_delivery_failed": any(not next(n for n in recent if n.channel == ch).ok for ch in {n.channel for n in recent}),
            "recent": [{"ts": n.ts, "kind": n.kind, "channel": n.channel, "urgent": n.urgent, "ok": n.ok, "error": n.error} for n in recent],
        }

    @app.get("/api/settings/notifications")
    def get_notifications(user: Admin, s: DB):
        """Return webhook/email configuration, confirmation state, and recent notification outcomes.

        recent contains at most five latest delivery rows overall. Failure status
        uses the latest row per channel within that sample. Webhook URL is not returned.
        Secret unsealing can perform synchronous backend I/O and propagate failures.

        Requires an organisation admin browser session; API tokens are refused."""
        return notify_json(s.get(Org, user.org_id), s)

    @app.put("/api/settings/notifications")
    def put_notifications(body: NotifyConfig, request: Request, user: Admin, s: DB):
        """Save notification settings and request confirmation for newly added email recipients.

        body.webhook_url None keeps the URL, empty removes it. Format None keeps
        the format. emails None keeps recipients; [] clears them. Normalize email
        case and duplicates, retain confirmations for remaining addresses, and commit
        settings/ledger changes. Added recipients request mail only when SMTP is
        configured and the 20/hour confirmation quota permits. Delivery is not guaranteed.

        Requires an organisation admin browser session; API tokens are refused.

        Operation-specific HTTP errors: 422. See detail in the response.
        Authentication and request-validation errors also apply where required."""
        o = s.get(Org, user.org_id)
        added = []
        if body.webhook_url is not None:
            if body.webhook_url:
                try:
                    check_public_url(body.webhook_url, resolve=False)  # re-checked with DNS resolution at every delivery
                except ValueError as e:
                    raise HTTPException(422, f"Webhook URL: {e}") from None
            o.notify_webhook_url = sso.seal(body.webhook_url) if body.webhook_url else None
        if body.webhook_format:
            o.notify_webhook_format = body.webhook_format
        if body.emails is not None:
            emails = sorted({e.lower() for e in body.emails})
            added = [e for e in emails if e not in o.notify_emails]
            o.notify_emails, o.notify_emails_confirmed = emails, [e for e in o.notify_emails_confirmed if e in emails]
        if body.weekly_summary is not None:
            if body.weekly_summary and not o.weekly_summary:  # the first one goes the Monday after, not the hour it's switched on
                o.weekly_summary_sent = progress.due_week(progress.now()) or o.weekly_summary_sent
            o.weekly_summary = body.weekly_summary
        url = notify.webhook_url(o)
        evidence.append(s, o.id, "notifications_configured", o.id, {
            "by": user.email, "webhook_host": urlsplit(url).hostname if url else None,
            "format": o.notify_webhook_format, "emails": o.notify_emails, "weekly_summary": o.weekly_summary,
        })
        s.commit()
        base = public_base()
        for e in added:  # each new address must confirm before it gets alerts; the email itself is fixed text
            if links_by_mail() and not over_limit(s, "confirm-mail:" + o.id, CONFIRM_MAIL_MAX_PER_HOUR):
                q = urlencode({"org": o.id, "email": e, "token": notify.confirm_token(o.id, e)})
                notify.send_confirmation(s.get_bind(), o.id, e, f"{base}/api/notify/confirm?{q}")
        return notify_json(o, s)

    CONFIRM_PAGE = ("<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width'><title>Nimstead alerts</title>"
                    "<body style='font-family:system-ui;max-width:32rem;margin:4rem auto;padding:0 1rem'>{}</body>")
    CONFIRM_INVALID = CONFIRM_PAGE.format("<p>This confirmation link is invalid or no longer needed.</p>")

    def confirmable(s: Session, org: str, email: str, token: str) -> Org | None:
        o = s.get(Org, org[:32])
        email = email.lower()
        ok = o and email in o.notify_emails and secrets.compare_digest(token, notify.confirm_token(o.id, email))
        return o if ok else None

    @app.get("/api/notify/confirm")
    def confirm_page(s: DB, org: str = "", email: str = "", token: str = ""):
        """Return an email-alert consent form for query org/email/token, or HTML 404 on failed proof.

        The GET does not confirm consent. Tokens have no time-based expiry here.
        Their validity depends on the configured address and secret-key backend.
        Incompatible proof values or backend/database failures can propagate."""
        if not confirmable(s, org, email, token):
            return Response(CONFIRM_INVALID, 404, media_type="text/html")
        # a button, not an automatic confirm: mail scanners open links on their own
        return Response(CONFIRM_PAGE.format("<h1>Nimstead security alerts</h1><p>Send security alerts to this address?</p>"
                                            "<form method=post><button>Yes, send me alerts</button></form>"), media_type="text/html")

    @app.post("/api/notify/confirm")
    def confirm_email(s: DB, org: str = "", email: str = "", token: str = ""):
        """Confirm query org/email/token and return HTML 200, or HTML 404 when invalid.

        Query email is lowercased and must remain configured. Repeated confirmation
        is valid. First confirmation commits the recipient list and ledger event.
        No session is required. Key-backend and database failures can propagate."""
        o = confirmable(s, org, email, token)
        if not o:
            return Response(CONFIRM_INVALID, 404, media_type="text/html")
        email = email.lower()
        if email not in o.notify_emails_confirmed:
            o.notify_emails_confirmed = sorted({*o.notify_emails_confirmed, email})
            evidence.append(s, o.id, "notification_email_confirmed", o.id, {"email": email})
            s.commit()
        return Response(CONFIRM_PAGE.format(f"<p>Confirmed: {html.escape(email)} will receive Nimstead security alerts.</p>"),
                        media_type="text/html")

    LINK_TITLES = {"signup": ("Create your Nimstead account", "Create my account"),
                   "invite": ("Join {org} on Nimstead", "Join"), "reset": ("Choose a new Nimstead password", "Set password")}

    def link_form(p: PendingSignup, org: Org | None, error: str = "") -> str:
        """Return escaped password-selection HTML for pending signup p and optional org.

        error is escaped message text. Purpose selects a fixed title/button.
        Rendering consumes no token or session. Unknown purpose/data errors can raise."""
        title, button = LINK_TITLES[p.purpose]
        org = org.name if org else ""
        err = f"<p role=alert style='color:#b0122c'>{html.escape(error)}</p>" if error else ""
        # a form, not an automatic confirm: mail scanners open links on their own; the password is chosen here, by the address owner
        return CONFIRM_PAGE.format(
            f"<h1>{html.escape(title.format(org=org))}</h1><p>{html.escape(p.email)}</p>{err}<form method=post>"
            "<label>Password (at least 12 characters)<br><input type=password name=password minlength=12 maxlength=200 required "
            "autocomplete=new-password style='width:100%;padding:.5rem;margin:.25rem 0 1rem'></label>"
            f"<button>{button}</button></form>")

    def pending_link(s: Session, token: str) -> tuple[PendingSignup | None, Org | None]:
        """Return (pending record,optional organisation) for hashed token in Session s.

        Missing/expired records return (None,None), without deletion. No token
        consumption or commit occurs. Invalid types/storage errors can propagate."""
        p = s.get(PendingSignup, sha(token))
        if not p or p.expires < now():
            return None, None
        return p, s.get(Org, p.org_id) if p.org_id else None

    @app.get("/api/auth/signup/confirm")
    def signup_confirm_page(s: DB, token: str = ""):
        """Return password-selection HTML for a valid link, otherwise HTML 404.

        s selects query token. GET does not consume it or establish a session.
        Backend/storage/rendering errors can propagate."""
        p, org = pending_link(s, token)
        if not p:
            return Response(CONFIRM_INVALID, 404, media_type="text/html")
        return Response(link_form(p, org), media_type="text/html")

    @app.post("/api/auth/signup/confirm")
    async def signup_confirm(request: Request, s: DB, token: str = ""):
        """Parse the first form password and complete the query token's account link.

        request supplies replacement-decoded URL-encoded data and s supplies storage.
        Invalid link/password returns HTML 404/422. Signup/reset success redirects
        to sign-in without a session. Invitation success creates a member session.
        Processing runs in a worker thread. Backend/storage errors can propagate."""
        form = parse_qs((await request.body()).decode(errors="replace"))
        return await run_in_threadpool(finish_link, s, token, (form.get("password") or [""])[0])

    def finish_link(s: Session, token: str, password: str):
        """Complete pending token with password, returning HTML or a 303 redirect.

        s supplies storage. Invalid/expired link returns 404. Password length outside
        12..200 returns 422 without consuming the link. Then stage token deletion.
        Reset updates a password user, revokes sessions/API tokens and redirects to
        sign-in. Signup creates a new admin/org and redirects to sign-in. Invitation
        creates a member/session when its org still exists and doesn't require SSO (409 otherwise). Existing users return
        409 with token consumption. MFA secrets remain unchanged. Commit failures,
        hashing/evidence/backend errors can propagate. Concurrent use is not locked."""
        p, org = pending_link(s, token)
        if not p:
            return Response(CONFIRM_INVALID, 404, media_type="text/html")
        if not 12 <= len(password) <= 200:
            return Response(link_form(p, org, "Choose a password of at least 12 characters."), 422, media_type="text/html")
        s.delete(p)  # single use
        user = s.scalar(select(User).where(User.email == p.email))
        if p.purpose == "reset":
            if not user or user.origin != "password":
                s.commit()
                return Response(CONFIRM_INVALID, 404, media_type="text/html")
            user.password_hash = ph.hash(password)
            for model in (WebSession, ApiToken):  # recovering an account: whatever a thief made with it goes too
                s.execute(delete(model).where(model.user_id == user.id))
            evidence.append(s, user.org_id, "password_reset", user.id, {"email": user.email})
            s.commit()
            # no session: signing in again still needs the authenticator code, which an emailed link can't stand in for
            return RedirectResponse("/signin?reset=1", status_code=303)
        if user or (p.purpose == "invite" and not org):
            s.commit()
            return Response(CONFIRM_PAGE.format("<p>This address already has an account. <a href='/signin'>Sign in</a>.</p>"),
                            409, media_type="text/html")
        if p.purpose == "invite" and org.sso_required:  # sent before SSO was required: a password member would be locked out
            s.commit()
            return Response(CONFIRM_PAGE.format("<p>This organisation now requires single sign-on. <a href='/signin'>Sign in with SSO</a>.</p>"),
                            409, media_type="text/html")
        if p.purpose == "invite":
            user = User(org_id=org.id, email=p.email, password_hash=ph.hash(password))
            s.add(user)
            s.flush()
            evidence.append(s, user.org_id, "user_joined", user.id, {"email": user.email})
        else:  # a new org's admin: the first session comes from signing in, which sets up the second factor
            create_account(s, p.email, p.org_name, ph.hash(password))
            s.commit()
            return RedirectResponse("/signin?created=1", status_code=303)
        resp = RedirectResponse("/", status_code=303)
        start_session(s, user, resp)
        return resp

    @app.post("/api/settings/notifications/test", status_code=202)
    def test_notification(user: Admin, s: DB):
        """Queue a test notification to the saved destinations and return queued=true with HTTP 202.

        This acknowledges submission to the background sender, not delivery: the outcome
        appears in the recent deliveries shortly after. With no usable destination (no
        webhook, and no confirmed recipient with SMTP configured) or a failed submission
        it returns 409 and sends nothing. The five/hour organisation quota records and
        commits each attempt.

        Requires an organisation admin browser session; API tokens are refused.

        Operation-specific HTTP errors: 409, 429. See detail in the response.
        Authentication and request-validation errors also apply where required."""
        if over_limit(s, "notify-test:" + user.org_id, TEST_ALERT_MAX_PER_HOUR):
            raise HTTPException(429, f"At most {TEST_ALERT_MAX_PER_HOUR} test alerts an hour")
        if not notify.notify(s, user.org_id, "test", f"Test alert from Nimstead, requested by {user.email}"):
            raise HTTPException(409, "No alert destination to test: save a webhook, or confirm a recipient on a server with SMTP configured")
        return {"queued": True}

    # --- tickets (DECISIONS 150-153) ---------------------------------------

    TICKET_ACTIONS_PER_HOUR = 6  # test connection, and sync now: each per org
    JIRA_PROJECT = re.compile(r"[A-Z][A-Z0-9_]{0,254}")
    GITLAB_PROJECT = re.compile(r"[A-Za-z0-9_.][A-Za-z0-9_.-]*(/[A-Za-z0-9_.][A-Za-z0-9_.-]*)+")

    class TicketRoute(BaseModel):
        owner: str = Field(min_length=1, max_length=100, pattern=OWNER_PATTERN)
        project: str = Field(min_length=1, max_length=255)

    class TicketConfig(BaseModel):
        kind: Literal["jira", "gitlab"]
        site: str = Field(max_length=500)
        user: str = Field("", max_length=320)  # Jira Cloud account email; "" = the token is a bearer token (Data Center, GitLab)
        token: str | None = Field(None, max_length=2000)  # omit or "" to keep the saved one; never returned
        default_project: str = Field("", max_length=255)
        routes: list[TicketRoute] = Field(default_factory=list, max_length=200)
        min_priority: Literal["fix-now", "next", "planned", "low"] = "fix-now"
        enabled: bool = False

    def tickets_json(cfg: TicketSettings | None, s: Session, org_id: str) -> dict:
        rows = s.execute(select(Ticket.project, Ticket.state, func.count()).where(Ticket.org_id == org_id, Ticket.key.is_not(None))
                         .group_by(Ticket.project, Ticket.state)).all()
        failing = s.execute(select(Ticket.key, Ticket.project, Ticket.title, Ticket.error).where(Ticket.org_id == org_id, Ticket.error.is_not(None))
                            .order_by(Ticket.opened_at.desc()).limit(5)).all()
        owners = sorted(set(s.scalars(select(Asset.owner).where(Asset.org_id == org_id, Asset.owner.is_not(None)).distinct())), key=str.casefold)
        base = {"kind": "jira", "site": "", "user": "", "token_set": False, "default_project": "", "routes": [], "min_priority": "fix-now",
                "enabled": False, "last_sync": None}
        if cfg:
            base |= {"kind": cfg.kind, "site": cfg.site, "user": cfg.user, "token_set": bool(cfg.token), "default_project": cfg.default_project,
                     "routes": cfg.routes, "min_priority": cfg.min_priority, "enabled": cfg.enabled, "last_sync": cfg.last_sync}
        return base | {
            "open_by_project": {p: n for p, st, n in rows if st == "open"}, "closed": sum(n for _, st, n in rows if st == "closed"),
            "failing": [{"key": k, "project": p, "title": t, "error": e} for k, p, t, e in failing], "owners": owners,
            "public_url": public_base() is not None,
        }

    @app.get("/api/settings/tickets")
    def get_tickets(user: Admin, s: DB):
        """Return the org's tracker settings (never the token: token_set says whether one is saved), the last sync, open
        tickets by project, tickets whose last change failed, and the org's owner names for routing.

        Requires an organisation admin browser session; API tokens are refused."""
        return tickets_json(s.get(TicketSettings, user.org_id), s, user.org_id)

    @app.put("/api/settings/tickets")
    def put_tickets(body: TicketConfig, user: Admin, s: DB):
        """Save the tracker settings (DECISIONS 150-153) and return them as GET does.

        site must be https with no credentials, query or fragment (a path is kept: Jira Data Center may live under one).
        Jira projects are keys (upper-cased); GitLab projects are namespace/project paths. An owner may have one route;
        owner names take the org's spelling. A new site or tracker needs a new token (the saved one is never sent to
        another site) and Nimstead forgets the tickets it opened in the old one. Switching on needs a saved token.
        Recorded in the ledger without the token.

        Requires an organisation admin browser session; API tokens are refused.

        Operation-specific HTTP errors: 409, 422. See detail in the response.
        Authentication and request-validation errors also apply where required."""
        site = body.site.strip().rstrip("/")
        try:
            check_public_url(site, resolve=False)  # https and no credentials; the address is checked at every call
        except ValueError as e:
            raise HTTPException(422, f"Site URL: {e}") from None
        u = urlsplit(site)
        if u.query or u.fragment:
            raise HTTPException(422, "Site URL: no query or fragment, just the address people open the tracker at")
        site = f"https://{u.netloc.lower()}{u.path}"  # a host in another case is the same site, not a move
        secret = (body.token or "").strip()  # a pasted token's stray space would otherwise be sent, and echoed by an HTTP error
        if secret and not re.fullmatch(r"[\x21-\x7e]+", secret):
            raise HTTPException(422, "Token: letters, digits and punctuation only, with no spaces")
        user_name = body.user.strip()
        if body.kind == "gitlab" and user_name:
            raise HTTPException(422, "GitLab signs in with the token alone: leave the email empty")
        if user_name and not re.fullmatch(r"[^@\s]+@[^@\s]+", user_name):
            raise HTTPException(422, "Email: the Jira Cloud account the API token belongs to")

        def project(p: str) -> str:
            p = p.strip().upper() if body.kind == "jira" else p.strip().strip("/")
            if p and not (JIRA_PROJECT if body.kind == "jira" else GITLAB_PROJECT).fullmatch(p):
                raise HTTPException(422, f"Not a {'Jira project key (like PAY)' if body.kind == 'jira' else 'GitLab project path (like group/project)'}: {p[:60]}")
            return p
        routes, seen = [], set()
        for r in body.routes:
            owner = owner_name(s, user.org_id, r.owner)
            if not owner:
                continue
            if owner.casefold() in seen:
                raise HTTPException(422, f"{owner} has two routes: give each team one project")
            seen.add(owner.casefold())
            routes.append({"owner": owner, "project": project(r.project)})
        default_project = project(body.default_project)
        cfg = s.get(TicketSettings, user.org_id, with_for_update=True)  # the lock a sync's claim takes: a move can't land mid-claim
        moved = cfg is not None and bool(cfg.site) and (cfg.kind, cfg.site) != (body.kind, site)
        if moved and not secret:
            raise HTTPException(422, "A new site or tracker needs its own token: the saved one is never sent elsewhere")
        if moved and cfg.sync_started and now() - cfg.sync_started < tickets.STALE_CLAIM:
            raise HTTPException(409, "A sync is running: change the tracker once it has finished, in a few minutes")
        sealed = sso.seal(secret) if secret else cfg.token if cfg else None
        if body.enabled and not sealed:
            raise HTTPException(422, "Save a token before switching ticketing on")
        if cfg is None:
            cfg = TicketSettings(org_id=user.org_id)
            s.add(cfg)
        forgot = 0
        if moved:  # the old tracker's tickets are no longer Nimstead's to update
            forgot = len(s.scalars(select(Ticket.id).where(Ticket.org_id == user.org_id)).all())
            s.execute(delete(Ticket).where(Ticket.org_id == user.org_id))
        cfg.kind, cfg.site, cfg.user, cfg.token = body.kind, site, user_name, sealed
        cfg.default_project, cfg.routes, cfg.min_priority, cfg.enabled = default_project, routes, body.min_priority, body.enabled
        evidence.append(s, user.org_id, "tickets_configured", user.org_id, {
            "by": user.email, "kind": cfg.kind, "site": cfg.site, "user": cfg.user, "default_project": cfg.default_project,
            "routes": routes, "min_priority": cfg.min_priority, "enabled": cfg.enabled, "token": "[redacted]" if sealed else None,
            "token_changed": bool(secret), "forgot_tickets": forgot,
        })
        s.commit()
        return tickets_json(cfg, s, user.org_id)

    def saved_tickets(s: Session, org_id: str) -> TicketSettings:
        cfg = s.get(TicketSettings, org_id)
        if cfg is None or not cfg.site:
            raise HTTPException(409, "Save the tracker settings first")
        return cfg

    @app.post("/api/settings/tickets/test")
    def test_tickets(user: Admin, s: DB):
        """Sign in to the saved tracker and look up every project tickets can go to; return {ok, message} in words. Writes
        nothing to the tracker. Six an hour per org.

        Requires an organisation admin browser session; API tokens are refused.

        Operation-specific HTTP errors: 409, 429. See detail in the response.
        Authentication and request-validation errors also apply where required."""
        cfg = saved_tickets(s, user.org_id)
        if over_limit(s, "tickets-test:" + user.org_id, TICKET_ACTIONS_PER_HOUR):
            raise HTTPException(429, f"At most {TICKET_ACTIONS_PER_HOUR} connection tests an hour")
        try:
            return {"ok": True, "message": tickets.test_connection(cfg)}
        except tickets.TrackerError as e:
            return {"ok": False, "message": str(e)}

    @app.get("/api/settings/tickets/preview")
    def preview_tickets(user: Admin, s: DB):
        """What a sync would do now, with no call to the tracker: the tickets it would open (project, title, priority),
        how many it would update, close and reopen, and the findings not sent because their owner has no route.

        Requires an organisation admin browser session; API tokens are refused.

        Operation-specific HTTP errors: 409. See detail in the response.
        Authentication and request-validation errors also apply where required."""
        return tickets.preview(s, user.org_id, saved_tickets(s, user.org_id))

    @app.post("/api/settings/tickets/sync", status_code=202)
    def sync_tickets(background: BackgroundTasks, user: Admin, s: DB):
        """Start a sync now, after the response (it can take minutes on a slow tracker); the result appears as last_sync.
        A sync already running for the org is left to finish. Six an hour per org.

        Requires an organisation admin browser session; API tokens are refused.

        Operation-specific HTTP errors: 409, 429. See detail in the response.
        Authentication and request-validation errors also apply where required."""
        if not saved_tickets(s, user.org_id).enabled:
            raise HTTPException(409, "Switch ticketing on first")
        if over_limit(s, "tickets-sync:" + user.org_id, TICKET_ACTIONS_PER_HOUR):
            raise HTTPException(429, f"At most {TICKET_ACTIONS_PER_HOUR} syncs an hour")

        def run(bind, org_id):
            with Session(bind, expire_on_commit=False) as s2:  # as the app's sessions: a commit per ticket mustn't reload every row
                tickets.sync(s2, org_id)
        background.add_task(run, s.get_bind(), user.org_id)
        return {"started": True}

    # --- AI (optional) -----------------------------------------------------

    @app.get("/api/ai/status")
    def ai_status(user: CurrentUser):
        """Return enabled configuration Boolean without a provider request.

        user needs a session or eligible read token. This is configuration presence,
        not provider reachability. Environment/backend errors can propagate."""
        return {"enabled": ai.enabled()}

    def ai_budget(s: Session, user: User) -> None:
        """Commit enabled AI attempt quotas for user and its organisation through s.

        Disabled configuration returns immediately. Check user before organisation,
        with short-circuit refusal. User refusal therefore records no organisation
        attempt. Each reached counter commits, including refused attempts. Raise
        HTTP 429 on excess. This is not a provider-call or cache-miss count."""
        if not ai.enabled():
            return
        if over_limit(s, "ai:" + user.id, AI_MAX_PER_USER_HOUR) or over_limit(s, "ai-org:" + user.org_id, AI_MAX_PER_ORG_HOUR):
            raise HTTPException(429, "AI limit reached for this hour; try again later")

    @app.post("/api/ai/explain/{finding_id}")
    def ai_explain(finding_id: str, user: CurrentUser, s: DB):
        """Return text/model for finding_id's owned detail through ai.explain.

        user requires a session. s resolves the finding and commits enabled quotas
        before cache/provider work. Missing finding returns 404. AIUnavailable maps
        to 503 and quota refusal to 429. Other data/backend errors propagate.
        Model names configured policy, not necessarily a provider fallback model."""
        f = get_finding(finding_id, user, s)
        ai_budget(s, user)
        try:
            return {"text": ai.explain(f), "model": ai.MODEL}
        except ai.AIUnavailable as e:
            raise HTTPException(503, str(e)) from None

    class AskReq(BaseModel):
        text: str = Field(min_length=2, max_length=500)

    @app.post("/api/ai/search")
    def ai_search(body: AskReq, user: CurrentUser, s: DB):
        """Return five validated filter fields from body.text via ai.parse_search.

        user requires a session. s commits enabled attempt quotas before provider
        work. The caller applies the returned filters separately. AIUnavailable maps
        to 503 and quota refusal to 429. Other backend/data errors propagate."""
        ai_budget(s, user)
        try:
            return ai.parse_search(body.text).model_dump()
        except ai.AIUnavailable as e:
            raise HTTPException(503, str(e)) from None

    # --- progress over time (DECISIONS 146) --------------------------------

    @app.get("/api/progress")
    def get_progress(user: CurrentUser, s: DB, days: int = Query(90, ge=7, le=365)):  # the page offers 30, 90 and 365
        """Return open findings per day, findings opened and resolved per week, and each owner's numbers.

        Days are UTC, by priority, with overdue and accepted; rebuilt from the ledger and the current findings, with the
        basis they rest on (entries read, ledger head, findings left out). The last day equals the open findings now. Range totals use the evidence pack's period rules. Nothing is stored
        or written. Requires a user session or a read-only organisation API token. At most PROGRESS_MAX_PER_HOUR reads
        an hour per organisation (429): each one reads the organisation's whole finding history."""
        if over_limit(s, "progress:" + user.org_id, PROGRESS_MAX_PER_HOUR):
            raise HTTPException(429, "Progress was read too often this hour; try again later")
        return progress.replay(s, user.org_id, days)

    PROGRESS_DAY_COLUMNS = ["date", *(f"open_{p}" for p in progress.PRIORITIES), "overdue", "accepted"]
    PROGRESS_OWNER_COLUMNS = ["owner", "open", "fix_now", "overdue", "accepted", "open_at_start", "resolved", "resolved_on_time",
                              "mean_days_to_resolve"]

    @app.get("/api/progress.csv")
    def export_progress(user: CurrentUser, s: DB, days: int = Query(90, ge=7, le=365), table: Literal["days", "owners"] = "days"):
        """Return /api/progress as CSV: one row per day (table=days) or per owner (table=owners, no owner as an empty cell).

        Owner names that a spreadsheet would run as a formula get a leading apostrophe. Shares the 30/hour export quota
        with the findings export. Requires a user session or a read-only organisation API token.

        Operation-specific HTTP errors: 429. See detail in the response."""
        if over_limit(s, "export:" + user.org_id, EXPORT_MAX_PER_HOUR):
            raise HTTPException(429, f"At most {EXPORT_MAX_PER_HOUR} exports an hour")
        r = progress.replay(s, user.org_id, days)
        buf = io.StringIO()
        w = csv.writer(buf)
        if table == "days":
            w.writerow(PROGRESS_DAY_COLUMNS)
            w.writerows([d["date"], *(d["open"][p] for p in progress.PRIORITIES), d["overdue"], d["accepted"]] for d in r["days"])
        else:
            w.writerow(PROGRESS_OWNER_COLUMNS)
            w.writerows([csv_safe(o["owner"] or ""), *(o[k] for k in PROGRESS_OWNER_COLUMNS[1:])] for o in r["owners"])
        return Response(buf.getvalue(), media_type="text/csv",
                        headers={"Content-Disposition": f'attachment; filename="nimstead-progress-{table}-{days}d.csv"'})

    # --- evidence ----------------------------------------------------------

    # the ledger page's "show" filter: entry kinds by what a reviewer is looking for
    LEDGER_GROUPS = {
        "decisions": ("finding_accepted", "finding_acceptance_revoked", "remediation_planned", "remediation_approved", "remediation_cancelled",
                      "policy_changed", "asset_context_changed", "asset_deleted"),
        "fixes": ("remediation_%",),
        "detections": ("finding_opened", "finding_reopened", "finding_resolved", "inventory_received", "sbom_received", "external_scan%"),
        "access": ("%login%", "password_%", "mfa_%", "user_%", "sessions_revoked", "api_token_%", "enroll_token_%", "sso_%"),
    }

    @app.get("/api/evidence/ledger")
    def ledger(user: CurrentUser, s: DB, limit: int = Query(100, ge=1, le=1000),
               group: Literal["decisions", "fixes", "detections", "access"] | None = None):
        """Return problems, newest entries and matching total for the user's ledger.

        user needs a session or eligible read token. s queries the organisation.
        limit is 1..1000, default 100. Optional group selects fixed category patterns.
        Integrity uses cached-prefix verification with periodic full checks. It is
        not scoped to the category/limit. Read and total queries are separate.
        Database/checkpoint/backend or malformed stored-data errors can propagate."""
        q = select(LedgerEntry).where(LedgerEntry.org_id == user.org_id)
        if group:
            q = q.where(or_(*(LedgerEntry.kind.like(k) if "%" in k else LedgerEntry.kind == k for k in LEDGER_GROUPS[group])))
        rows = s.scalars(q.order_by(LedgerEntry.seq.desc()).limit(limit))
        # full=False: only what's new since the last check (a full one runs at least hourly)
        return {"problems": evidence.verify_chain(s, user.org_id, full=False), "entries": [evidence.entry_dict(e) for e in rows],
                "total": s.scalar(select(func.count()).select_from(q.subquery()))}

    @app.get("/api/evidence/public-key")
    def evidence_public_key():
        """Return pem, slh_pem (when packs are co-signed with SLH-DSA), fingerprint_sha256 (of both keys then),
        fingerprint_ed25519_sha256 (the Ed25519 key's alone, which nimstead-evidence/1 packs from before 0.17.0 verify
        against), verifier_sha256, and quantum_safe with quantum_safe_reason (why not, or None), without authentication.

        signing_key can create a local key or call the configured backend. Hashes
        identify returned public key/verifier bytes. This response is not its own
        independent trust channel. File/key/backend/encoding errors propagate."""
        pem, slh = evidence.public_pem(evidence.signing_key()), evidence.slh_public_pem()
        return {"pem": pem.decode(), **({"slh_pem": slh.decode()} if slh else {}),
                "fingerprint_sha256": verify_pack.fingerprint(pem, slh), "fingerprint_ed25519_sha256": verify_pack.fingerprint(pem),
                "verifier_sha256": evidence.verifier_sha256(),
                # only Vault mode can lack the key: without Vault the server makes its own
                "quantum_safe": slh is not None, "quantum_safe_reason": None if slh else
                "this Vault has no SLH-DSA key (transit key nimstead-evidence-slh, type slh-dsa, Vault Enterprise)"}

    @app.get("/api/evidence/verify.py")
    def evidence_verifier():
        """Return current offline verifier source as text/x-python, without authentication.

        Source read/decoding errors propagate. Download success alone does not
        establish a separately trusted hash or key fingerprint."""
        return Response(evidence.verifier_source(), media_type="text/x-python")

    @app.get("/api/evidence/report")
    def evidence_report(user: CurrentUser, s: DB, days: int = Query(90, ge=1, le=730), summary: bool = False):
        """Return current evidence data for trailing days, default 90 and range 1..730.

        user needs a session or eligible read token and s supplies stored records.
        Both modes use an integer ledger entry count with head_hash only. summary
        omits assets/findings. This does not sign or independently verify the full
        ledger here. Database, checkpoint and malformed stored-data errors propagate."""
        pack = evidence.build_pack(s, user.org_id, *evidence.default_period(days), with_entries=False)
        pack["ledger"] = {"head_hash": pack["ledger"]["head_hash"], "entries": pack["ledger"]["entries"]}  # a count: the page lists them
        if summary:  # the Evidence page shows metrics and controls; every finding and asset (megabytes on a fleet) is for the pack
            pack.pop("findings", None)
            pack.pop("assets", None)
        return pack

    @app.get("/api/evidence/pack")
    def evidence_pack(user: CurrentUser, s: DB, days: int = Query(90, ge=1, le=730)):
        # the chain since the last full check (one runs at least hourly, and whenever an anchor moved), then every entry the
        # pack holds, re-hashed as it is built: reading and hashing the whole ledger twice was most of a pack's time
        """Return an application/zip evidence attachment for trailing days, default 90.

        user needs a session or eligible read token. s verifies cached/new ledger
        integrity, creates a checkpoint and builds/signs period data. Verify included
        entries again before signing. Integrity refusals return 409. Checkpoint/key
        side effects can precede later failures. The ZIP's key is not an independent
        trust anchor. Database/file/key/backend errors can propagate."""
        if over_limit(s, "evidence-pack:" + user.id, EVIDENCE_PACKS_PER_HOUR, 3600):  # per person: one member can't use up an auditor's
            raise HTTPException(429, f"At most {EVIDENCE_PACKS_PER_HOUR} evidence packs an hour; try again later")
        with keys.one_read_per_key():  # with Vault, each key's versions are read once for this pack, not seven times
            if problems := evidence.verify_chain(s, user.org_id, full=False):
                raise HTTPException(409, f"Ledger integrity check failed; refusing to sign: {problems[:3]}")
            evidence.checkpoint(s, user.org_id)
            pack = evidence.build_pack(s, user.org_id, *evidence.default_period(days))
            if problems := evidence.entry_problems(user.org_id, pack["ledger"]["entries"]):
                raise HTTPException(409, f"Ledger integrity check failed; refusing to sign: {problems[:3]}")
            data = evidence.pack_zip(pack)
        name = f"nimstead-evidence-{datetime.now():%Y%m%d}.zip"
        return Response(data, media_type="application/zip", headers={"Content-Disposition": f'attachment; filename="{name}"'})

    @app.get("/.well-known/security.txt", include_in_schema=False)
    def security_txt():
        """Return public text security contacts, policy URL and a generated expiry.

        Optional NIMSTEAD_SECURITY_CONTACT precedes the fixed Nimstead contact.
        Expiry is midnight UTC 180 calendar days after now's date. No value validation
        or independent RFC-conformance check occurs. No user data is queried."""
        contacts = [c for c in (os.environ.get("NIMSTEAD_SECURITY_CONTACT", ""), "mailto:security@nimstead.systems") if c]
        expires = (now() + timedelta(days=180)).strftime("%Y-%m-%dT00:00:00Z")  # regenerated on every request
        body = "".join(f"Contact: {c}\n" for c in contacts) + (
            f"Expires: {expires}\nPolicy: https://github.com/Nimstead/assure/blob/main/SECURITY.md\nPreferred-Languages: en\n")
        return Response(body, media_type="text/plain")

    @app.get("/api/health", include_in_schema=False)
    def health(s: DB):
        """Return public deployment-health JSON with 200 or 503, without authentication.

        s first queries the database, then migration state. Head or unmanaged counts
        as healthy. Behind returns 503 with migrations. Query/migration exceptions
        return 503 with db=unavailable and no migrations field. Session dependency
        failures can occur before this catch. Version lookup/response errors can
        propagate. This is not a complete service/dependency health assessment."""
        try:
            s.execute(select(1))
            at = migration_state(s)
        except Exception as e:
            log.warning("health: database unavailable: %s", e)
            return JSONResponse({"status": "error", "version": updates.current_version(), "db": "unavailable"}, 503)
        ok = at in ("head", "unmanaged")
        return JSONResponse({"status": "ok" if ok else "error", "version": updates.current_version(), "db": "ok", "migrations": at},
                            200 if ok else 503)

    def restarts_to_finish(s: Session, org_id: str, limit: int = 10) -> list[dict]:
        """Fixes on disk that a running program keeps from counting (DECISIONS 161): per package, the open findings held for a
        restart, the machines, and the programs on them the latest read saw running the replaced copy. Most urgent first."""
        rows = s.execute(select(Finding.package, Finding.asset_id, Asset.hostname, func.count(), func.max(Finding.kev.cast(Integer)), func.max(Finding.score))
                         .join(Asset, Asset.id == Finding.asset_id)
                         .where(Finding.org_id == org_id, Finding.status.in_(("open", "accepted")), Finding.runtime == "restart")
                         .group_by(Finding.package, Finding.asset_id, Asset.hostname)).all()
        if not rows:
            return []
        held = runtime.held_programs(s, org_id, sorted({r[1] for r in rows}))
        out: dict[str, dict] = {}
        for pkg, aid, host, n, kev, score in rows:
            o = out.setdefault(pkg, {"package": pkg, "findings": 0, "kev": False, "max_score": 0, "hosts": [], "asset_ids": [], "programs": set()})
            o["findings"] += n
            o["kev"] = o["kev"] or bool(kev)
            o["max_score"] = max(o["max_score"], score or 0)
            o["hosts"].append(host)
            o["asset_ids"].append(aid)
            o["programs"] |= {p for r in (held.get(aid) or {}).values() if r.get("source") == pkg for p in r.get("programs", [])}
        ranked = sorted(out.values(), key=lambda o: (o["kev"], o["max_score"], o["findings"]), reverse=True)[:limit]
        return [{**o, "hosts": sorted(o["hosts"]), "asset_ids": sorted(o["asset_ids"]), "programs": sorted(o["programs"])} for o in ranked]

    def images_to_rebuild(s: Session, org_id: str, limit: int = 10) -> list[dict]:
        """Container images with open findings, most urgent first (KEV, worst score, count, as Fix first ranks upgrades), each
        with the packages its rebuild must bring (highest fixed version per package) and the hosts that run it."""
        images = select(Asset.id).where(Asset.org_id == org_id, Asset.kind == "image")  # the image's findings by asset_id, not every open one
        ranked = s.execute(select(Finding.asset_id, func.max(Finding.kev.cast(Integer)), func.max(Finding.score), func.count(Finding.id))
                           .where(Finding.asset_id.in_(images), Finding.status == "open").group_by(Finding.asset_id)).all()
        out, idx = [], tickets.links(s, org_id)
        for aid, kev, max_score, n in sorted(ranked, key=lambda r: (bool(r[1]), r[2] or 0, r[3]), reverse=True)[:limit]:
            a = s.get(Asset, aid)
            fixes: dict[tuple[str, str], set] = defaultdict(set)  # (ecosystem, package): an image carries OS and application packages
            vulns: Counter = Counter()
            prio = "low"
            for eco, pkg, fixed, p in s.execute(select(Finding.ecosystem, Finding.package, Finding.fixed_version, Finding.priority)
                                                .where(Finding.asset_id == aid, Finding.status == "open")):
                vulns[eco, pkg] += 1
                if fixed:
                    fixes[eco, pkg].add(fixed)
                prio = min(prio, p, key=lambda x: PRIORITY_RANK.get(x, 9))
            hosts = sorted(set(s.scalars(select(Asset.hostname).join(Container, Container.asset_id == Asset.id).where(Container.image_asset_id == aid))))
            out.append({"asset_id": aid, "name": a.hostname, "os_name": a.os_name, "ecosystem": a.ecosystem, "kev": bool(kev), "max_score": max_score,
                        "findings": n, "priority": prio, "hosts": hosts, "ticket": tickets.ticket_for(idx, a.owner, tickets.action_of("image", aid, "", "")),
                        "fixes": [{"package": p, "ecosystem": e, "fixed_version": highest(e, fixes[e, p]), "vulns": vulns[e, p]}
                                  for e, p in sorted(fixes, key=lambda k: (-vulns[k], k))][:8],
                        "unfixed": sum(v for k, v in vulns.items() if k not in fixes)})
        return out

    @app.get("/api/summary")
    def summary(user: CurrentUser, s: DB):
        """Return asset/priority counts, up to ten actions and twenty attention jobs.

        user requires a session or eligible read token. Sweep/commit job timeouts
        first. Rank open fixable groups by KEV, maximum score and distinct CVE count.
        Select a highest stored fix using ecosystem ordering or lexical fallback.
        Inspect at most fifty recent jobs per action. Include active/failed attempt
        hints and fix-path classification without creating a plan.

        Host attention uses stored last_seen and current update classifications.
        Asset count includes all kinds. This GET can write timeout state. Queries
        are not one atomic snapshot. Comparator, source/cache, storage and evidence
        failures can propagate after the sweep commit."""
        remediate.sweep(s, user.org_id)
        is_open = (Finding.org_id == user.org_id, Finding.status == "open")
        # A setting has no fixed version, but one the agent can change is a fix like any other
        fixable = or_(Finding.fixed_version.is_not(None), and_(Finding.ecosystem == "WinConfig", Finding.package.in_(remediate.CONFIG_FIXES)))
        # a fix already installed that waits for a restart is under restarts, not recommended again (DECISIONS 162): left out of
        # the ranking here, and of each fix's rows in Python (cheaper than the same condition in every row query)
        not_held = or_(Finding.runtime.is_(None), Finding.runtime != "restart")
        by_priority = dict(s.execute(select(Finding.priority, func.count()).where(*is_open).group_by(Finding.priority)).all())
        # Group fixes into actions: "upgrade openssl to X" clears N findings on M hosts. Rank in SQL, detail only the top 10.
        # A container image's findings are fixed by a rebuild, never a plan (DECISIONS 141): images_to_rebuild lists them.
        # By the org's few image ids, not a join: a join looks up the asset of every open finding (home page 0.3 s -> 0.7 s at 300k)
        not_image = Finding.asset_id.not_in(select(Asset.id).where(Asset.org_id == user.org_id, Asset.kind == "image"))
        ranked = s.execute(
            select(Finding.ecosystem, Finding.package, func.max(Finding.kev.cast(Integer)), func.max(Finding.score),
                   func.count(Finding.vuln_id.distinct()))
            .where(*is_open, fixable, not_held, not_image).group_by(Finding.ecosystem, Finding.package)
        ).all()
        top, idx = [], tickets.links(s, user.org_id)
        for eco, pkg, kev, max_score, _ in sorted(ranked, key=lambda r: (bool(r[2]), r[3], r[4]), reverse=True)[:10]:
            rows = s.execute(select(Finding.fixed_version, Finding.vuln_id, Asset.hostname, Asset.id, Finding.summary, Finding.runtime).join(Asset, Asset.id == Finding.asset_id)
                             .where(*is_open, Finding.ecosystem == eco, Finding.package == pkg, fixable, not_image)).all()
            rows = [r for r in rows if r[5] != "restart"]
            fixes = {r[0] for r in rows if r[0]}
            fixed = highest(eco, fixes) if fixes else None
            asset_ids = sorted({r[3] for r in rows})
            # A fix already in flight for this package: Home links to it instead of offering "Plan fix", which the API refuses
            # while one is active. Failed ones are listed under "needs a look" and can be planned again.
            mine = (RemediationJob.org_id == user.org_id, RemediationJob.action_key == f"{eco}|{pkg}", RemediationJob.asset_id.in_(asset_ids))
            # every job in flight (one per machine at most), not the newest 50 of all statuses: Home counts them as already planned
            active = s.scalars(select(RemediationJob).where(*mine, RemediationJob.status.in_(remediate.ACTIVE))
                               .order_by(RemediationJob.updated.desc())).all()
            # The newest finished attempt, if it failed: Home says so rather than offering the same plan blind.
            last = s.scalar(select(RemediationJob).where(*mine, RemediationJob.status.not_in(remediate.ACTIVE))
                            .order_by(RemediationJob.updated.desc()).limit(1))
            # one ticket per team behind this fix (DECISIONS 150): the owners of its machines, each team's ticket once
            owners = sorted(set(s.scalars(select(Asset.owner).where(Asset.id.in_(asset_ids)))), key=lambda o: o or "") if idx[1] else []
            found = [t for o in owners if (t := tickets.ticket_for(idx, o, tickets.action_of("host", "", eco, pkg)))]
            top.append({"tickets": list({t["url"]: t for t in found}.values()),
                        "ecosystem": eco, "package": pkg, "fixed_version": fixed, "hosts": sorted({r[2] for r in rows}),
                        "asset_ids": asset_ids, "busy_asset_ids": sorted({j.asset_id for j in active}),
                        "job": {"id": active[0].id, "status": active[0].status} if active else None,
                        "last_attempt": {"id": last.id, "status": last.status, "error": last.error, "asset_id": last.asset_id} if last and last.status in remediate.ALERT_STATUSES else None,
                        "vulns": sorted({r[1] for r in rows}), "kev": bool(kev), "max_score": max_score,
                        # what runs (DECISIONS 161): machines where a program has loaded it, and where one listening on the network has
                        "runtime": {"listening": len({r[3] for r in rows if r[5] == "listening"}),
                                    "loaded": len({r[3] for r in rows if r[5] in ("listening", "loaded")}),
                                    "not_loaded": len({r[3] for r in rows if r[5] == "not_loaded"})},
                        "summary": rows[0][4] if eco == "WinConfig" else None, **remediate.fix_path(eco, pkg)})
        # only the four columns the counts read: each host row also carries facts and a collection document
        hosts = s.scalars(select(Asset).options(load_only(Asset.last_seen, Asset.agent_version, Asset.auto_update, Asset.agent_update_error))
                          .where(Asset.org_id == user.org_id, Asset.kind == "host")).all()
        paused, release = s.get(Org, user.org_id).agent_updates_paused, signed_release() is not None
        # devices with no agent that a network check found something on: one per MAC, however many machines checked it
        device_open = s.execute(select(Asset.facts, func.count(Finding.id)).join(Finding, Finding.asset_id == Asset.id).where(
            Asset.org_id == user.org_id, Asset.kind == "device", Finding.status == "open").group_by(Asset.id)).all()
        return {
            "restarts": restarts_to_finish(s, user.org_id),
            "images_to_rebuild": images_to_rebuild(s, user.org_id),
            "devices_with_issues": len({(facts or {}).get("mac") for facts, _ in device_open}),
            "assets": s.scalar(select(func.count()).select_from(Asset).where(Asset.org_id == user.org_id, Asset.kind != "device")),
            "hosts_not_reporting": sum(a.last_seen < now() - notify.SILENT_AFTER for a in hosts),
            "agents_need_attention": sum(agent_update_status(a, paused, release) in ("failed", "off", "reinstall") for a in hosts),
            "open_by_priority": by_priority,
            "top_actions": top,
            "attention": [job_json(j, h) for j, h in s.execute(
                select(RemediationJob, Asset.hostname).join(Asset, Asset.id == RemediationJob.asset_id)
                .where(RemediationJob.org_id == user.org_id, RemediationJob.status.in_(remediate.ALERT_STATUSES))  # a cancel is deliberate, not a problem
                .order_by(RemediationJob.updated.desc()).limit(20))],
        }

    # Built web UI (cd web && npm run build): one process serves everything. SPA routes fall back to index.html.
    if WEB_DIST.is_dir():
        app.mount("/assets", HashedAssets(directory=WEB_DIST / "assets"), name="assets")

        @app.get("/{path:path}", include_in_schema=False)
        def spa(path: str):
            """Return the captured web directory's index with no-cache, except api/ paths.

            path is the fallback route text. Unknown api/ paths return HTTP 404.
            Other missing-file routes can return the SPA index rather than a file
            404. File errors propagate. Registered only when WEB_DIST exists during
            app creation. No API authentication is added here."""
            if path.startswith("api/"):
                raise HTTPException(404, "Not found")
            return FileResponse(WEB_DIST / "index.html", headers={"Cache-Control": "no-cache"})

    return app

