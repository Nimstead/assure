# Todo: dependency currency and Dependabot upkeep (spec `tasks/spec-dependencies.md`, plan `tasks/plan-dependencies.md`)

There are three branches from `origin/main`, each in its own worktree and each started after the previous one is merged. Check the branch right before each commit and push.

Commands, also in the spec:
- API: `(cd api && uv run ruff check src tests ../agent ../sandbox ../scripts && PYTHONUTF8=1 uv run pytest -q)`
- Docs: `(cd api && PYTHONUTF8=1 uv run python ../scripts/check_docs.py && uv run python ../scripts/export_api_docs.py --check)`
- Web: `(cd web && npm ci && npm run lint && npm test && npm run build && npm run e2e)`
- Image: `docker compose up -d --build`, then `curl -s localhost:8000/api/health`
- The Postgres suite runs in CI (`api (postgres)`).

---

## PR 1 — branch `deps-catch-up`

### T1: Python packages to latest — done (`0175ebc`, branch `deps-catch-up`)
**Description:** `uv lock --upgrade` in `api/`. Raise each direct dependency's lower bound in `pyproject.toml` to the version locked, as Dependabot would.

**Acceptance criteria:**
- [x] `uv lock --upgrade --dry-run` reports nothing left to update
- [x] Every direct dependency's `>=` in pyproject equals its locked version
- [x] The anthropic 2.3→2.20 and cryptography 51 changelogs are checked for breaking notes, and anything relevant is fixed

**Verification:** API and docs commands green locally; all CI checks green on the PR.

**Dependencies:** None. **Files:** `api/pyproject.toml`, `api/uv.lock`. **Scope:** S

### T2: Web packages to latest — done (`1fdad70`, `466a04f`, branch `deps-catch-up`)
**Description:** Bring every web dependency to its latest version. The minors and patches go in one commit; jsdom 31 and @testing-library/jest-dom 8, with any fixes they need, go in a second.

**Acceptance criteria:**
- [x] Every web dependency's locked version equals its latest on npm
- [x] package.json `^` ranges match the locked versions
- [x] If either major needs more than a small fix, defer it instead, with a line in the spec's Deferred list

**Verification:** Web command green locally, including e2e; `npm audit --omit=dev --audit-level=high` clean.

**Dependencies:** None. **Files:** `web/package.json`, `web/package-lock.json`, and the vitest setup file if jest-dom 8 moved its import. **Scope:** S

### T3: Signing requirements regenerated — done (`816638b`, branch `deps-catch-up`)
**Description:** Regenerate `scripts/sign-requirements.txt` in the same hashed, universal form, so it picks up cryptography 51. Never hand-edit it.

**Acceptance criteria:**
- [x] The file has cryptography 51.0.1 and current cffi and pycparser, with full hash sets and the same markers
- [x] `test_signing_runs_only_hash_pinned_code_next_to_the_key` passes
- [x] `pip install --require-hashes --only-binary :all: -r scripts/sign-requirements.txt` succeeds in a fresh venv

**Verification:** That install, plus `pytest tests/test_workflows.py`.

**Dependencies:** None. **Files:** `scripts/sign-requirements.txt`. **Scope:** XS

### Checkpoint A
- [x] All CI checks green, then merged: #119 squash-merged as `c64b023`
- [ ] Dependabot closes its outdated package PRs; list any it leaves for T15

---

## PR 2 — branch `deps-runtimes`

### T4: Python 3.15 server, one version file — done (`2117fb8`, branch `deps-runtimes`)
**Description:** Move the server to Python 3.15:
- `api/.python-version` set to 3.15, and `requires-python = ">=3.15"`, then re-lock
- Dockerfile on `python:3.15-slim@<digest>`
- every `uv python install 3.14` in the workflows changed to `uv python install`, which reads `.python-version` (in `ci.yml` the job's working directory is already `api`; check `oracle.yml`)
- apply ruff `UP` fixes for the new target

**Acceptance criteria:**
- [x] No `3.14` left in the Dockerfile, the workflows or `api/` config (docs only where they describe history)
- [x] The image's Python is 3.15, and the suite passes on 3.15 in CI on both databases
- [x] A local `uv export --locked --no-dev --format cyclonedx1.5 --preview-features sbom-export` works, as release.yml's `sbom` job runs it

**Verification:** API and docs commands; image command (health answers, `docker compose exec app python -V` shows 3.15).

**Dependencies:** PR 1 merged. **Files:** `api/.python-version`, `api/pyproject.toml`, `api/uv.lock`, `Dockerfile`, `.github/workflows/ci.yml`, `.github/workflows/oracle.yml`, plus any source ruff rewrites. **Scope:** M

### T5: Node 26 LTS, one version file — done (`a2da921`, branch `deps-runtimes`)
**Description:** Add `web/.nvmrc` with `26`. The Dockerfile moves to `node:26-slim@<digest>`. `ci.yml` and release.yml's `sbom` job use `node-version-file: web/.nvmrc` instead of `node-version: 22`.

**Acceptance criteria:**
- [x] No `node-version: 22` and no `node:22` left
- [x] The web build passes in CI and in the image build on Node 26

**Verification:** Web command on local Node 26.15; docker job green.

**Dependencies:** PR 1 merged. **Files:** `web/.nvmrc`, `Dockerfile`, `.github/workflows/ci.yml`, `.github/workflows/release.yml`. **Scope:** S

### T6: uv 0.13 as a named Dockerfile stage — done (`552a74e`, branch `deps-runtimes`)
**Description:** Add `FROM ghcr.io/astral-sh/uv:0.13@<digest> AS uv` and change the copy to `COPY --from=uv /uv /usr/local/bin/uv`. The digest comes from the registry for the `0.13` tag.

**Acceptance criteria:**
- [x] The image builds, and `uv --version` in the build is 0.13.x
- [x] The tag and digest are both present, as the Dockerfile's header requires

**Verification:** `docker build .` locally; docker job green.

**Dependencies:** None (same PR as T4/T5 to avoid Dockerfile conflicts). **Files:** `Dockerfile`. **Scope:** XS

### T7: Actions to current majors — done (`c572ee9`, branch `deps-runtimes`)
**Description:** Move setup-uv to v10.4.2, attest-build-provenance to v4.2.2 and setup-node to v7.2.0, each by its commit SHA with a `# vN` comment, in every workflow. Read the setup-uv v8, v9 and v10 release notes and the attest v3 and v4 notes first, and adjust inputs if any changed.

**Acceptance criteria:**
- [x] Every `uses:` of these three points at the new SHA (grep shows no old SHA)
- [x] `test_actions_are_pinned_to_commits_and_ci_is_read_only` and `test_the_signing_job_downloads_no_package_tool` pass
- [x] The breaking changes found are noted in the PR body, with what was changed for them

**Verification:** CI green, covering every setup-uv and setup-node use except release.yml's. The release.yml uses are checked at the next preview release (plan risk table).

**Dependencies:** None. **Files:** `ci.yml`, `release.yml`, `oracle.yml`, `macos-proof.yml`. **Scope:** S

### T8: CI's Postgres read from compose.yaml — done (`ad9d1e1`, `280deab`, branch `deps-runtimes`)
**Description:** In `ci.yml`'s "Start PostgreSQL" step, read the image from `compose.yaml` (`img=$(sed -n 's/^ *image: \(postgres:[^ ]*\).*/\1/p' compose.yaml)`, failing if it's empty) instead of the copied digest. Update `test_actions_are_pinned_to_commits_and_ci_is_read_only`: it now asserts that compose's Postgres image has a digest and that CI reads compose, replacing the `@sha256:` check on CI's steps.

**Acceptance criteria:**
- [x] `ci.yml` holds no Postgres digest; the test proves the digest is in compose.yaml and that CI reads it
- [x] The `api (postgres)` job is green

**Verification:** `pytest tests/test_workflows.py`; CI.

**Dependencies:** None. **Files:** `.github/workflows/ci.yml`, `api/tests/test_workflows.py`. **Scope:** XS

### T9: Windows agent runtime 3.15.3 — done (`13429e5`, branch `deps-runtimes`)
**Description:** Update `agent/windows-runtime.json` to 3.15.3: the URLs, and SHA-256s taken from python.org's downloads (computed after download, and checked against python.org's published hashes).

**Acceptance criteria:**
- [x] Version, the three URLs and the three hashes are updated
- [x] The `windows-runtime` CI job (which downloads and checks them) is green

**Verification:** CI `windows-runtime`. It ships with the next agent release; mention it in CHANGELOG Unreleased (T14).

**Dependencies:** None. **Files:** `agent/windows-runtime.json`. **Scope:** XS

### Checkpoint B
- [ ] All CI checks green
- [ ] `docker compose up -d --build`: health answers, schema at head, UI loads, feeds container starts
- [ ] Merged (you, or on your word); Dependabot closes the runtime and image PRs

---

## PR 3 — branch `deps-upkeep`

### T10: `scripts/check_pins.py`, with a test, in CI — done (`63744c2`, branch `deps-upkeep`)
**Description:** A stdlib script shaped like `check_docs.py`. It fails, with one line per mismatch naming the file to change, if:
- the Dockerfile's `python:X.Y` ≠ `api/.python-version`
- the Dockerfile's `node:N` ≠ `web/.nvmrc`

Add it to the `api` job next to `check_docs.py` (sqlite matrix leg).

**Acceptance criteria:**
- [x] The test covers, for each of Python and Node, one case that passes and one mismatch, with the message checked
- [x] It passes on the real repo
- [x] CI runs it

**Verification:** Write the test first and watch it fail; then the API command and CI.

**Dependencies:** PR 2 merged. **Files:** `scripts/check_pins.py`, `api/tests/test_check_pins.py`, `.github/workflows/ci.yml`. **Scope:** S

### T11: pip-audit in an `audit` dependency group — done (`20eb4e6`, branch `deps-upkeep`)
**Description:** Add `[dependency-groups] audit = ["pip-audit==2.10.1"]`. The audit job runs `uv run --only-group audit pip-audit --strict --disable-pip --no-deps -r requirements.txt` instead of `uvx pip-audit==2.10.1 …`.

**Acceptance criteria:**
- [x] The lock includes the audit group; `uv sync` on its own doesn't install it
- [x] The audit job is green, with its flags unchanged

**Verification:** Run the job's commands locally; CI `audit`.

**Dependencies:** PR 2 merged. **Files:** `api/pyproject.toml`, `api/uv.lock`, `.github/workflows/ci.yml`. **Scope:** S

### T12: `dependabot.yml` rewritten — done (`ba5ee4f`, branch `deps-upkeep`)
**Description:** Rewrite the config:
- per ecosystem, a `*-minor-patch` group (`update-types: [minor, patch]`) and a `*-security` group (`applies-to: security-updates`)
- `cooldown: {default-days: 7}`
- `schedule: {interval: weekly, day: monday}` everywhere
- a new `pip` entry for `/scripts`
- on the `docker-compose` entry, `ignore` postgres `version-update:semver-major`
- keep the one-line why-comments

**Acceptance criteria:**
- [x] `uvx check-jsonschema --builtin-schema vendor.dependabot .github/dependabot.yml` passes
- [x] The group names match the list in T13's workflow
- [x] `test_workflow_yaml_parses` passes

**Verification:** That schema check and pytest. After merging, the Dependabot run log shows no config error.

**Dependencies:** None (same PR as T13). **Files:** `.github/dependabot.yml`. **Scope:** XS

### T13: Auto-merge workflow and repo settings — done (`99d396b`, branch `deps-upkeep`)
**Description:** Add `.github/workflows/dependabot-automerge.yml`, built as the plan decided:
- `on: pull_request`
- runs only for `dependabot[bot]`
- `dependabot/fetch-metadata` pinned by SHA
- `gh pr merge --auto --squash "$PR_URL"` when `dependency-group` is in the minor/patch list
- job-level `contents: write, pull-requests: write`

After it's green: `gh api` to turn on `allow_auto_merge` and to add `audit` to main's required status checks. Both are approved in the spec; I report them when done.

**Acceptance criteria:**
- [x] The workflow passes `test_actions_are_pinned_to_commits_and_ci_is_read_only`
- [x] A test asserts that it runs only for Dependabot, merges only listed groups, and never uses `pull_request_target`
- [x] Repo settings read back `allow_auto_merge: true`, with `audit` among the required checks (set 2026-12-12; #120 and #121 auto-merged)

**Verification:** pytest; `gh api repos/{owner}/{repo}` and the branch protection read back. The real proof, the first grouped PR merging itself after its checks pass, comes at Checkpoint C.

**Dependencies:** T12. **Files:** `.github/workflows/dependabot-automerge.yml`, `api/tests/test_workflows.py`. **Scope:** S

### T14: Documentation — done (`3598c47`, branch `deps-upkeep`)
**Description:**
- CONTRIBUTING.md gets a "Keeping dependencies current" section: the weekly pass in under 10 minutes; the release-time checks Dependabot can't do (both agent runtime JSONs, the `uv_build` upper bound); how to regenerate `scripts/sign-requirements.txt` (`echo "cryptography==X" | uv pip compile - --universal --generate-hashes --no-header -o scripts/sign-requirements.txt`, which reproduces the file exactly); safe versus risky majors; Postgres majors need their own upgrade spec.
- DECISIONS.md gets one entry: groups, cooldown, auto-merge scope, one source per version, Postgres policy.
- CHANGELOG.md `[Unreleased]` gets Python 3.15 server, Node 26, the Windows runtime 3.15.3, and package refresh lines.

**Acceptance criteria:**
- [x] `check_docs.py` passes
- [x] The CONTRIBUTING section names every pin from the spec's table that check_pins and Dependabot don't cover

**Verification:** Docs command.

**Dependencies:** T10–T13. **Files:** `CONTRIBUTING.md`, `DECISIONS.md`, `CHANGELOG.md`. **Scope:** S

### T15: Close the leftover Dependabot PRs — done (2026-12-12)
**Description:**
- Close #106 (postgres 17→19), with a comment pointing to the Postgres policy in DECISIONS.
- Close any other Dependabot PR still open from before PR 1, with a comment naming the PR that superseded it.

**Acceptance criteria:**
- [x] `gh pr list --author app/dependabot` shows no PR created before PR 3 merged (0 open)

**Verification:** That list.

**Dependencies:** PR 3 merged. **Files:** none. **Scope:** XS

### Checkpoint C
- [ ] Every spec success criterion checked off, with the evidence written in the spec
- [ ] Spec, plan and todo committed with PR 3
- [ ] A week later: grouped PRs opened on Monday; a minor/patch group merged itself after passing its checks
