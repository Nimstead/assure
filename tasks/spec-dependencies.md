# Spec: Dependency currency and Dependabot upkeep — V1

Status: implemented 2026-12-12 (#119, #120, #121, #122; running-stack proof and agent lint target in #123); one check waits for Monday's Dependabot run (criterion 4). Approved by the owner as recommended (2026-12-12): auto-merge grouped minor/patch PRs with `audit` added to required checks; Python 3.15 server now; Postgres stays on 17 with majors ignored; catch-up in two PRs. Plan: `tasks/plan-dependencies.md`, tasks: `tasks/todo-dependencies.md`. Surveyed against `origin/main` at `abfc21c` (0.18.0).

## Objective

Two things, for the owner (the only maintainer, per CODEOWNERS):

1. **Catch up.** Every dependency and runtime is on its latest stable release, or a written reason says why not.
2. **Stay caught up cheaply.** Keeping current should take a few minutes a week: a handful of grouped PRs that are green or easy to read, and no pins that Dependabot can't see.

### Why now: what the survey found

- **Dependabot works, but nobody acts on it.** 18 of its PRs are open, the oldest from 2026-10-26 (#13, #16). None has been merged since the first four on 2026-10-26. CI is green on the ones checked (#16, #43, #70, #116), so the cost is the volume of one-package PRs, not failures. Without groups or a cooldown, each week adds more.
- **Some pins are invisible to Dependabot**, so they drift without anyone noticing:

  | Pin | Where | Now | Latest | Why Dependabot misses it |
  |---|---|---|---|---|
  | uv image | `Dockerfile` (`COPY --from=ghcr.io/astral-sh/uv:0.9@…`) | 0.9 | 0.13.15 | Not a `FROM` line: no PR in 7 weeks |
  | Postgres in CI | `ci.yml` (`docker run postgres:17@…`) | copy of compose's digest | — | A `run:` string; it must match `compose.yaml` by hand |
  | Python in CI | `ci.yml`, `oracle.yml` (`uv python install 3.14`) | 3.14 | 3.15.3 | A `run:` string |
  | Node in CI | `ci.yml`, `release.yml` (`node-version: 22`) | 22 | 26 LTS | An action input |
  | pip-audit | `ci.yml` (`uvx pip-audit==2.10.1`) | 2.10.1 | 2.10.1 | A `run:` string (current today, untracked) |
  | Signing deps | `scripts/sign-requirements.txt` (hashed) | cryptography 50.0.2 | 51.0.1 | No `pip` entry in `dependabot.yml` |
  | Agent runtimes | `agent/windows-runtime.json`, `agent/macos-runtime.json` | 3.15.2 / 3.15.3 | 3.15.3 | Custom JSON, by design (DECISIONS 31) |

- **Runtimes are a major version behind.** The server image runs Python 3.14, but the agents already ship 3.15. The web build uses Node 22 (maintenance, end of life 2027-04), while Node 26 is the current LTS.

### Current drift (latest from PyPI, npm and GitHub, 2026-12-12)

- **Python (api/uv.lock):** 31 packages behind, all minor or patch except `cryptography` 50→51. Notable: `anthropic` 2.3→2.20, `fastapi` 0.162→0.168, `httpx` 0.28→0.29, `uvicorn` 0.54→0.56, `sqlalchemy` 2.1.6→2.1.10, `boto3` 1.43→1.44, `ruff` 0.17.2→0.17.7, `pytest` 9.1→9.2.
- **Web (web/package-lock.json):** 19 behind. Majors: `jsdom` 30→31, `@testing-library/jest-dom` 7→8. The rest are minor or patch (vite 8.4, vitest 5.1, playwright 1.66, lucide-react 1.91, tanstack, tailwind 4.3.5, …).
- **Base images:** `node:22-slim`→26, `python:3.14-slim`→3.15, `postgres:17` (19 is out, see Open Questions), uv 0.9→0.13.
- **Actions:** `astral-sh/setup-uv` v7→v10.4.2, `actions/attest-build-provenance` v2→v4.2.2, `actions/setup-node` 7.1→7.2. checkout and upload-artifact are current.
- **Build backend:** `uv_build>=0.13.1,<0.14.0` matches uv 0.13. Dependabot doesn't move that upper bound, so check it when uv 0.14 ships.

## Tech stack (unchanged)

Python 3.14→3.15 with uv (api), React 19 + Vite 8 + TypeScript 7 (web), stdlib-only agent on bundled CPython, Postgres 17 via compose, GitHub Actions. Pinning stays as it is: base images by digest, actions by commit SHA, packages by lockfile.

## Scope

### A. Catch-up (one PR, or two if the runtime bumps need their own)

1. `uv lock --upgrade` in `api/`, with the pyproject lower bounds raised to match (as Dependabot does).
2. `npm update` plus the two majors (jsdom 31, jest-dom 8) in `web/`.
3. Python 3.15 for the server: `api/.python-version`, `requires-python = ">=3.15"`, Dockerfile `python:3.15-slim@…`, and every `uv python install` in the workflows. The lock already has cp315 wheels for every native dependency (psycopg-binary, uvloop, cryptography, pydantic-core, argon2, httptools, jiter).
4. Node 26 LTS: Dockerfile `node:26-slim@…`, plus `node-version` in `ci.yml` and `release.yml`.
5. uv 0.13 image in the Dockerfile.
6. Actions: setup-uv v10, attest-build-provenance v4, setup-node 7.2, each pinned to a commit SHA with its `# vN` comment.
7. `scripts/sign-requirements.txt` regenerated with the same hashed form (cryptography 51).
8. Windows agent runtime 3.15.2→3.15.3: new URLs and SHA-256s from python.org. Shipped with the next agent release, as its note says.
9. Once main has these, Dependabot closes its now-outdated PRs on its own. Close any that are left with a comment pointing at the catch-up PR.

### B. Make it easy to stay current

1. **`dependabot.yml`:**
   - Per ecosystem, minor and patch updates go into one grouped PR. Majors stay as single PRs, so each gets its own look.
   - Security updates get their own group (`applies-to: security-updates`), so a fix isn't held up behind routine bumps.
   - `cooldown: default-days: 7`: a release must be a week old before it's proposed. This guards against hijacked releases, which matters for a product that signs its own releases.
   - Same day for every ecosystem (`schedule: weekly, day: monday`), so the weekly upkeep is one sitting.
   - New `pip` entry for `/scripts` (sign-requirements).
   - `ignore` Postgres major versions: a major can't start on the old data volume (see Open Questions).
2. **No blind pins left:**
   - Dockerfile: `FROM ghcr.io/astral-sh/uv:0.13@… AS uv` and then `COPY --from=uv …`, so Dependabot's docker updater sees it.
   - `ci.yml` reads the Postgres image from `compose.yaml` instead of repeating the digest, so a Dependabot compose bump changes CI's database too.
   - The workflows take Python from `api/.python-version` (`uv python install` with no version argument, from `api/`) and Node from one file (`node-version-file`), so a bump is one edit.
   - pip-audit moves to a place Dependabot tracks (the `dev` dependency group, or the `pypa/gh-action-pip-audit` action pinned by SHA). Pick the smaller one in planning.
3. **A consistency check** (`scripts/check_pins.py`, run in the CI `api (sqlite)` job next to `check_docs.py`). It fails with a message naming the file to change if:
   - the Dockerfile's Python major.minor ≠ `api/.python-version`;
   - the Dockerfile's Node major ≠ the Node version file.

   A Dependabot PR that bumps only the image then fails with a clear message instead of drifting silently.
4. **Optional auto-merge** for grouped minor and patch PRs (Open Question 1): a small workflow using `dependabot/fetch-metadata` and `gh pr merge --auto --squash`. It merges only when every required check passes; majors and anything else stay manual.
5. **Document the routine** in a short "Keeping dependencies current" section in `CONTRIBUTING.md`, written for the owner:
   - the weekly pass;
   - the release-time checks for what Dependabot can't track (the agent runtime JSONs, the `uv_build` upper bound);
   - how to tell a safe major from a risky one.

## Commands

```
# api
cd api && uv lock --upgrade && uv sync --locked
cd api && uv run ruff check src tests ../agent ../sandbox ../scripts
cd api && uv run pytest -q
cd api && uv run python ../scripts/check_docs.py
cd api && uv run python ../scripts/export_api_docs.py --check
cd api && uv run python ../scripts/check_pins.py        # new
# web
cd web && npm update && npm ci && npm run lint && npm test && npm run build
cd web && npm run e2e
# image
docker build -t nimstead/assure:dev .
# audit (as CI)
cd api && uv export --no-dev --no-hashes -o requirements.txt && uvx pip-audit --strict --disable-pip --no-deps -r requirements.txt
cd web && npm audit --omit=dev --audit-level=high
```

## Project structure (files this touches)

```
.github/dependabot.yml                 groups, cooldown, pip entry, postgres ignore
.github/workflows/ci.yml               action SHAs, python/node from one file, postgres from compose, check_pins
.github/workflows/release.yml          action SHAs, node from one file
.github/workflows/oracle.yml           python from .python-version
.github/workflows/dependabot-automerge.yml   only if Open Question 1 is yes
Dockerfile                             node 26, python 3.15, uv 0.13 as a FROM stage
api/.python-version, api/pyproject.toml, api/uv.lock
web/package.json, web/package-lock.json (+ node version file)
scripts/sign-requirements.txt, scripts/check_pins.py (new) + its test
agent/windows-runtime.json             next agent release
CONTRIBUTING.md                        upkeep section
DECISIONS.md                           one entry: grouping, cooldown, auto-merge choice, postgres policy
CHANGELOG.md                           under the next release, per the release routine
```

## Code style

As the repo does now:

- A one-line comment for each pin's *why*, as `dependabot.yml` and the Dockerfile already have.
- Actions as `uses: owner/action@<sha>  # vN`.
- `check_pins.py` is a small stdlib script shaped like `scripts/check_docs.py`: no new dependency, and it exits non-zero with a plain-English line per mismatch.

## Testing strategy

- The full CI suite must be green on the catch-up PR: api sqlite and postgres, web (tsc, vitest, build), docker, audit, windows-runtime, plus `npm run e2e` locally, since jsdom and jest-dom majors and Vite minors touch the test stack.
- `check_pins.py` gets a test in `api/tests/` with one passing and one mismatched fixture each for Python and Node.
- The Python 3.15 server is proven by the image building, `/api/health` answering, and `alembic upgrade head` running on Postgres (`compose up` locally, as the docker job does).
- The `dependabot.yml` schema is checked by GitHub when pushed. Within a week of merging, confirm Dependabot's next run opens grouped PRs (Insights → Dependency graph → Dependabot shows the run log).
- Auto-merge (if chosen): proved on the first grouped PR, which must merge itself only after the required checks pass.

## Boundaries

- **Always:**
  - keep digest and SHA pinning;
  - run the full suite before a bump lands;
  - regenerate hashed requirements, never hand-edit them;
  - take runtime hashes from the publisher (python.org, GitHub release digests);
  - note each pin's reason.
- **Ask first:**
  - enabling the repo's "Allow auto-merge" setting (it's off);
  - changing required checks;
  - any Postgres major;
  - adding a dependency (beyond pip-audit moving, if that's the route picked);
  - anything that changes the release or signing workflow beyond action SHAs.
- **Never:**
  - unpin to a floating tag;
  - auto-merge majors;
  - let anything automated touch the release environment or signing keys;
  - change the agent's stdlib-only rule;
  - push to main directly (PRs only, per branch protection).

## Success criteria

1. Every direct dependency, base image and action is on its latest stable release on main, except items listed with a reason (Postgres, any major that breaks and gets deferred).
2. All CI checks are green on main after the catch-up, and the image serves `/api/health` on Python 3.15 and Node 26 built assets.
3. Zero Dependabot PRs older than the catch-up remain open.
4. `dependabot.yml` has groups, a cooldown, a security group, a `pip` entry for `/scripts`, and a Postgres major ignore. Its first run after merging opens at most one minor/patch PR per ecosystem.
5. Every pin in the table above is either tracked by Dependabot or caught by `check_pins.py`, except the agent runtime JSONs, which the CONTRIBUTING routine lists for each agent release.
6. Python and Node versions each live in one file the workflows read.
7. CONTRIBUTING.md says how to do the weekly pass in under 10 minutes.

### Evidence (2026-12-12)

1. **Met.** Every package moved to latest in #119; runtimes, images and actions in #120. The only exception is Postgres, which stays on major 17 at the 17.12 digest, with the reason above.
2. **Met.**
   - All six checks passed on #119, #120 and #121, and on main's push runs for `c64b023` and `ccef1e6`.
   - The CI `docker` job builds the image on Python 3.15 and Node 26 and checks its OpenSSL.
   - Running stack (2026-12-13, #123): `sandbox/compose.py` PASS on the 3.15/Node 26 image. It built from the tree, ran compose up, reached migrations at head, enrolled a real agent, pulled the real KEV feed, restarted, ran as non-root on loopback only, and survived the documented backup and restore. `sandbox/platform_update.py` PASS too. Both proofs had gone stale since they last ran (container images became assets in 0.10, composite release signing arrived in 0.17) and were brought up to date.
3. **Met.** No Dependabot PRs are open. Dependabot closed #66–70, #106, #115 and #116 itself. I closed #13, #16, #17, #24 and #40–43 with comments naming #119 or #120, and left a note on #106 explaining the Postgres policy.
4. **Config met; the PR part waits for Monday.**
   - Groups, cooldown, security groups, the `pip` entry and the Postgres major ignore are all in `dependabot.yml`.
   - The first runs on main after #121 succeeded for docker, actions, uv, npm and pip, and opened no PRs (everything is current or inside the cooldown).
   - The compose run failed. It had failed every week since 2026-10-28, trying to look up Nimstead's own built image on Docker Hub; the follow-up PR ignores that image.
   - Still to see: grouped PRs opening, and one merging itself (Checkpoint C).
5. **Met.** The uv image is a `FROM` stage. CI's Postgres is read from compose. Python and Node come from their version files, guarded by `check_pins.py`. pip-audit is in the `audit` group, and `sign-requirements.txt` has a `pip` entry. The agent runtime JSONs are listed in CONTRIBUTING.
6. **Met.** Python lives in `api/.python-version` and Node in `web/.nvmrc`.
7. **Met.** See CONTRIBUTING, "Keeping dependencies current".

## Out of scope (deferred)

- **Postgres 18 or 19.** It needs a data-directory upgrade path (`pg_upgrade` or dump and restore) in `deploy/update.sh`, with a sandbox proof and a rollback story, per DECISIONS 32. Its own spec. 17 is supported until 2029-11.
- **Renovate instead of Dependabot.** It could track the custom pins (regex managers), but it's a new third-party app with repo write access. The check script covers the gap without one.
- **Automating the agent-runtime bumps** (a job that opens a PR when python.org or python-build-standalone publish a release). They change once a month at most and ship with signed agent releases, so a release-checklist line is enough for now.
- **`busybox:1.36` in `sandbox/containers.py`.** A throwaway test fixture, not shipped.
- **The macOS runner labels** (`macos-15-intel`): GitHub retires these on its own schedule; handle when warned.

## Open questions

1. **Auto-merge grouped minor/patch PRs once required checks pass?** This needs "Allow auto-merge" turned on in repo settings (currently off). Required checks are api sqlite, api postgres, web and docker. `audit` and `windows-runtime` aren't required today; should they be? *Recommendation:* yes to auto-merge, with the 7-day cooldown, and add `audit` to the required checks. Every release is still gated by your signing approval.
2. **Python 3.15 for the server now, or stay on 3.14?** 3.14 has bugfix support until 2027-10. *Recommendation:* move now. The agents already run 3.15 and every native wheel exists.
3. **Postgres: stay on 17, with majors ignored, until a separate upgrade-path spec?** *Recommendation:* yes. Closing #106 (17→19) is part of this work.
4. **Catch-up as one PR or two** (packages, then runtimes and images)? *Recommendation:* two. If Python 3.15 or Node 26 breaks something, the package bumps can still land.
