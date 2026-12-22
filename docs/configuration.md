# Configuration

Nimstead Assure is configured with environment variables. With Docker Compose, put configured variables in `.env` (see [`.env.example`](../.env.example)). Add variables absent from [`compose.yaml`](../compose.yaml) under its `x-app: environment:` section. Both the app and feed updater then receive them.

## Server

| Variable | Default | What it does |
|---|---|---|
| `NIMSTEAD_PUBLIC_URL` | the request's own address | The address agents and browsers use, such as `https://assure.example.com`. Changes made from a browser at this address are accepted when it is `https`, whatever the proxy in front. Baked into the agent install scripts and SSO callbacks. Set it in production. Besides `localhost` and the server's IP address, it is the only name a new server takes its first account at (an origin in `NIMSTEAD_ALLOWED_ORIGINS` works too). Emailed links (sign-up, password reset, invitations, alert-recipient confirmations) are built only from it, never from the request's own address, so without it those emails aren't sent. |
| `NIMSTEAD_DB` | `sqlite:///./nimstead.db` | Database URL. Use `postgresql+psycopg://user:pass@host/db` in production and run `alembic upgrade head` (the Docker image does this on start). |
| `NIMSTEAD_SECURE_COOKIES` | `1` | `0` allows sign-in over plain HTTP from a non-localhost address. Development only. |
| `NIMSTEAD_ALLOWED_ORIGINS` | none | Extra comma-separated origins allowed to make changes (the same origin and an `https` `NIMSTEAD_PUBLIC_URL` always are). |
| `NIMSTEAD_INVENTORY_MIN_SECONDS` | `30` | Minimum gap between two inventories from one agent. |
| `NIMSTEAD_UPDATE_CHANNEL` | `stable` | Which releases this server takes: `stable`, `beta` (beta and stable) or `preview` (everything, earliest). Read by **Settings → This server** and `deploy/update.sh`, and judged by the channel signed into each release, never GitHub's labels. Select `preview` only for installations that should receive early releases. |
| `NIMSTEAD_UPDATE_CHECK` | `1` | `0` disables release discovery, distribution-file fetches, and update alerts in the feed updater. Offline distribution requires the manifest/signature and any named runtime archives. See [platform updates](reference/platform-updates.md). |
| `NIMSTEAD_RELEASE_DIR` | `./release` (`/data/release` in Docker) | Signed release files, the release check's state and `deploy/update.sh`'s last result. Agents only update when this holds a release signed for the agent the server serves. |
| `FORWARDED_ALLOW_IPS` | `127.0.0.1` | Read by uvicorn: the comma-separated addresses or networks of the reverse proxies whose `X-Forwarded-For` and `X-Forwarded-Proto` are trusted. Without it every visitor counts as the proxy's address, so they share one limit on failed sign-ins, sign-ups and password resets. [How to find the address](how-to/configure-https.md#tell-assure-the-proxys-address). Never `*` if anyone can reach the port directly: they could then claim any address. |
| `NIMSTEAD_BIND` | `127.0.0.1` | Compose only: the host address the app's port listens on. Keep it on loopback behind your HTTPS proxy; `0.0.0.0` lets anyone on the network reach it, including to create the first account. |
| `NIMSTEAD_MAX_ASSETS_PER_ORG` | `5000` | Most assets (hosts, applications and external targets) one organisation may have. Anyone who can sign up gets an organisation, so this bounds what one can load onto the server. |
| `NIMSTEAD_ENROLL_MAX_PER_TOKEN_HOUR` | `2000` | Most machines one enrolment token can enrol in an hour (a fleet rollout enrols quickly; the asset cap bounds the total). |
| `NIMSTEAD_ORG_INVENTORY_MAX_PER_HOUR` | `20000` | Most agent inventories one organisation may send in an hour (on top of one per agent every 30 seconds). |
| `NIMSTEAD_API_DOCS` | `0` | `1` serves Swagger UI at `/api/docs`. Off by default because it runs scripts from a CDN on this origin; `/api/openapi.json` is always served for tools. |
| `NIMSTEAD_SECURITY_CONTACT` | none | Your own security contact (`mailto:…` or a URL), listed first in `/.well-known/security.txt` before Nimstead's. |

## Keys and evidence storage

Without Vault, keys are files on disk. That's fine for evaluation; for production use Vault so keys never leave it.

| Variable | Default | What it does |
|---|---|---|
| `NIMSTEAD_VAULT_ADDR`, `NIMSTEAD_VAULT_TOKEN` | none | Use Vault transit for evidence signing, the SSO secret and domain tokens. |
| `NIMSTEAD_VAULT_MOUNT` | `transit` | Transit mount path. |
| `NIMSTEAD_VAULT_SIGNING_KEY` | `nimstead-evidence` | Ed25519 key that signs evidence packs and checkpoints. |
| `NIMSTEAD_VAULT_SLH_KEY` | `nimstead-evidence-slh` | SLH-DSA-SHA2-192s key (Vault Enterprise) that co-signs packs and each day's first checkpoint. You create it; without it packs are Ed25519 only. See [quantum-safe signatures](explanation/post-quantum.md#vault). |
| `NIMSTEAD_VAULT_SECRET_KEY` | `nimstead-secrets` | Key for encryption and HMAC. |
| `NIMSTEAD_SIGNING_KEY_FILE` | `./nimstead-signing.pem` (`/data/…` in Docker) | On-disk signing key, created on first use (mode 0600). Like the other two key files, it must be the server's own regular file, not a link, and not open to group or others; the error names the `chown` or `chmod 600` that fixes it. |
| `NIMSTEAD_SLH_KEY_FILE` | `./nimstead-signing-slh.key` (`/data/…` in Docker) | On-disk SLH-DSA key that co-signs packs and checkpoints, created on first use (mode 0600). Back it up with the signing key. |
| `NIMSTEAD_SECRET_KEY_FILE` | `./nimstead-secret.key` (`/data/…` in Docker) | On-disk secret key, created on first use (mode 0600). |
| `NIMSTEAD_CHECKPOINT_DIR` | `./checkpoints` (`/data/…` in Docker) | Where signed ledger checkpoints go without S3. |
| `NIMSTEAD_CHECKPOINT_S3` | none | `s3://bucket/prefix` for write-once checkpoints. Create the bucket with object lock. |
| `NIMSTEAD_S3_ENDPOINT` | AWS | Endpoint for S3-compatible storage. |
| `NIMSTEAD_CHECKPOINT_RETAIN_DAYS` | `3650` | Object-lock retention per checkpoint. |

Publish your evidence key fingerprint (`GET /api/evidence/public-key`) to auditors through a channel other than the evidence pack itself.

## Remediation

| Variable | Default | What it does |
|---|---|---|
| `NIMSTEAD_ALLOW_PRODUCTION_REMEDIATION` | off | `1` lets fixes target hosts that weren't enrolled with a sandbox token. Leave it off until you've watched fixes and rollbacks work on sandbox hosts. |

Each host must also opt in locally (`--allow-remediation` at install). The server can't turn remediation on for a host.

## Devices on your networks

Each agent from 0.7.0 reports its own neighbour table (the addresses its machine already talks to) and its own addresses. Assets lists the devices none of your machines accounts for. To leave a host's table out, set `"neighbours": false` in that agent's configuration file.

A host can also check the devices next to it for exposed services, with fixed read-only checks it chooses itself (DECISIONS 129). Like remediation, only the host can turn this on: `--allow-network-checks` at install (Linux installer), or `$env:NIMSTEAD_ALLOW_NETWORK_CHECKS = "1"` before running the Windows installer. The server can't turn it on or choose what is checked. To turn it off, set `"network_checks": false` in that agent's configuration file.

## Containers

Agents from 0.8.0 read the packages inside a Linux host's running Docker and Podman containers at each report. To stop one host doing so, enrol it with `--no-containers` or set `"containers": false` in that agent's configuration file; the server can't turn it back on.

| Variable | Default | Effect |
| --- | --- | --- |
| `NIMSTEAD_MAX_IMAGES_PER_ORG` | `2000` | Container images one organisation can hold. Images don't count against `NIMSTEAD_MAX_ASSETS_PER_ORG`; past this cap a new image is refused and the report that carried it counts as incomplete |

## Alerts

| Variable | Default | What it does |
|---|---|---|
| `NIMSTEAD_SMTP_URL` | none | `smtp://user:pass@host:587` (STARTTLS) or `smtps://host:465`. Credentials are never sent without TLS. |
| `NIMSTEAD_OPEN_SIGNUP` | off | `1` = dev/test/demo only: sign-ups create accounts instantly, which tells anyone whether an email has an account. Off: the first account sets the server up, later sign-ups finish from an emailed link (SMTP needed; without it they're closed and staff join by SSO). |
| `NIMSTEAD_SMTP_FROM` | none | Sender address for alert email. Each recipient added in Settings first gets a confirmation email (fixed text, a link built from `NIMSTEAD_PUBLIC_URL`) and receives alerts only after confirming. |

Webhook and email recipients are set by an admin in **Settings**.

See [notification reference](reference/notifications.md) for consent, payloads, retries, and transport limits. An unauthenticated `smtp://` connection can send message content without TLS when the server does not advertise STARTTLS.

## Outbound requests

Webhooks, SSO and ticket trackers are called only over HTTPS, at public addresses, with the connection pinned to the address checked.

| Variable | Default | What it does |
|---|---|---|
| `NIMSTEAD_ALLOW_PRIVATE_HOSTS` | none | Comma-separated hostnames (exact, any case) that may resolve to private or loopback addresses: an intranet Jira, GitLab, identity provider or webhook receiver. Never link-local (cloud metadata), multicast or reserved addresses. Applies to webhooks, SSO and trackers, not to outside-in scans. Set by the server operator; an org admin can't change it, but every organisation on the server can reach a named host, on any port and path, so on a shared server name only hosts all of them may use. |

Ticket trackers (Jira or GitLab) are set up by an admin in **Settings**, not with environment variables. See [Send fixes to Jira or GitLab](how-to/send-tickets.md) and the [ticket reference](reference/tickets.md).

## Single sign-on

Set up in **Settings** by an org admin, not with environment variables. Register `<NIMSTEAD_PUBLIC_URL>/api/auth/sso/callback` at your identity provider. Each email domain must be proven with a DNS TXT record before it routes sign-ins.

Anyone your identity provider lets in from a verified domain gets an account at their first SSO sign-in. So removing someone in **People** signs them out, but they can sign back in until you also remove them at the identity provider. While SSO is required, invitations are refused: people join by signing in with SSO.

| Variable | Default | What it does |
|---|---|---|
| `NIMSTEAD_DNS_SERVER` | system resolver | `host[:port]` used for domain and external-target TXT checks. |

## AI (optional)

| Variable | Default | What it does |
|---|---|---|
| `ANTHROPIC_API_KEY` | none | Enables explanations and natural-language search. Either this key or `ANTHROPIC_AUTH_TOKEN` enables requests. |
| `ANTHROPIC_AUTH_TOKEN` | none | Alternative Anthropic credential that also enables AI requests. |
| `NIMSTEAD_AI` | on when either credential is set | Exactly `0` disables AI calls even with credentials. |
| `NIMSTEAD_AI_MODEL` | `claude-opus-5-5` | Model name read at module import. Restart the API after a change. |

See [optional AI reference](reference/optional-ai.md) for transmitted fields, response formats, limits, and failures.

## Development only

| Variable | What it does |
|---|---|
| `NIMSTEAD_ALLOW_PRIVATE_TARGETS=1` | Lets webhooks and the IdP live on a private network. Turns off SSRF protection for private addresses. Never in production. |
| `NIMSTEAD_WEB_DIST`, `NIMSTEAD_AGENT_FILE` | Override where the built UI and the served agent file are read from. |
