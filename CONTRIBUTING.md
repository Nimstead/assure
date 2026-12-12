# Contributing

## Setup

Run each command below from the repository root. Parentheses keep directory changes inside that command.

You need [uv](https://docs.astral.sh/uv/) (it installs Python 3.15, from `api/.python-version`) and Node.js 26, the LTS line `web/.nvmrc` names (the locked web test dependencies need 22.22.2, 24.15 or 26+).

```bash
(cd api && uv sync --locked)
```

```bash
(cd web && npm ci && npm run build)
```

Then run the app as in [Install → Without Docker](docs/install.md#without-docker), with `NIMSTEAD_SECURE_COOKIES=0` if you browse from another machine over plain HTTP. For live UI work, `cd web && npm run dev` proxies the API on port 8000.

## Before you open a pull request

```bash
(cd api && uv run ruff check src tests ../agent ../sandbox ../scripts && uv run pytest -q)
```

```bash
(cd web && npm test && npm run e2e)
```

CI runs the same checks, plus the API suite on PostgreSQL 17. Pull requests are squash-merged, so the PR title becomes the commit message: say what changed and why.

## Documentation

Keep one reader task per page: tutorials teach through doing, how-to guides complete tasks, reference pages define contracts, and explanations give context. Start from the [documentation index](docs/README.md).

Document public Python interfaces and exported web functions in the existing docstring/JSDoc style. Keep parameter types in signatures, describe side effects and failures, and test executable examples. Run `python scripts/check_docs.py --report` after changes; review contracts as well as coverage counts.

## Keeping dependencies current

Dependabot proposes updates every Monday (`.github/dependabot.yml`), after a 7-day cooldown. Security fixes are never held back.

- **Grouped minor and patch PRs merge themselves.** There's one per ecosystem: `docker`, `compose`, `actions`, `api`, `web` and `signing`. Each merges once the required checks pass (`dependabot-automerge.yml`). If one is still open, a check failed: open it and fix or close it.
- **Majors come one per PR, and security fixes in their own group.** These wait for you. Read the release notes and look for breaking changes that touch code we call. A test-only or build-only major (jsdom, a GitHub action) is usually safe once CI passes. A runtime major (Python, Node) needs the full suite, plus `sandbox/compose.py` for the image.
- **Runtime bumps take two files.** When Dependabot bumps the Python or Node image, also change `api/.python-version` or `web/.nvmrc`. The workflows read those files, and `scripts/check_pins.py` fails CI until both sides match.
- **PostgreSQL majors are ignored.** A new major can't start on the old data volume. Upgrading needs its own plan: `pg_upgrade` or dump and restore in `deploy/update.sh`, proven in a sandbox, with a rollback.

The weekly pass:
1. Run `gh pr list --author app/dependabot`.
2. Merge or close anything left open.
3. Takes under 10 minutes.

Dependabot can't track three things, so check them at each agent release:

- `agent/windows-runtime.json`: python.org's newest 3.x patch. Take the SHA-256s from the downloads, and check them against python.org's published hashes.
- `agent/macos-runtime.json`: python-build-standalone's newest build, with hashes from the release's asset digests.
- `[build-system] requires` in `api/pyproject.toml` (`uv_build>=…,<next minor`). Move its upper bound when the uv image moves to a new minor.

`scripts/sign-requirements.txt` is tracked by Dependabot. To regenerate it by hand:
`echo "cryptography==X.Y.Z" | uv pip compile - --universal --generate-hashes --no-header -o scripts/sign-requirements.txt`. This reproduces the file exactly. Don't edit it by hand.

## Releasing

Use [Release Assure](docs/how-to/release-assure.md) to sign and publish a release. For compromised keys or a bad release, use [release recovery](docs/how-to/recover-release.md).

## How we work

- **Prove it, then claim it.** A feature is done when a test shows it works. For package managers, Windows Update, SSO, DNS, and mail, test the real service through [`sandbox/`](sandbox). A mock does not establish real-service behavior. [STATUS.md](STATUS.md) records what is proven and what isn't. Update it in the same PR.
- **Write down why.** Decisions with a reason worth keeping go in [DECISIONS.md](DECISIONS.md), newest last.
- **The agent is one file.** [`agent/nimstead_agent.py`](agent/nimstead_agent.py) uses only the standard library and runs on Python 3.9+. Hosts do not need an installed Python package environment. Bump `AGENT_VERSION` whenever you change it: the server uses it to flag outdated agents.
- **Schema changes need a migration.** Add an Alembic revision in `api/migrations/versions/` (history is linear). `tests/test_migrations.py` checks it matches the models.
- **Nothing changes a host silently.** Remediation code fails closed: refuse, report and roll back instead of guessing. Keep it that way.
- **Licence.** By contributing, you agree your contribution is licensed under the project's [licence](LICENSE.md) (FSL-1.1-ALv2).
- **Security issues** go to [SECURITY.md](SECURITY.md), never to a public issue.
