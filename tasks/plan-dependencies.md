# Implementation Plan: Dependency currency and Dependabot upkeep

Source spec: `tasks/spec-dependencies.md` (approved 2026-12-12). Tasks: `tasks/todo-dependencies.md`.

## Overview

The work ships as three PRs, each on its own branch from `origin/main` and built in a separate git worktree (the main folder is shared with other sessions). Each PR starts after the previous one is merged, because each re-locks or re-reads files the one before it changed.

| PR | Branch | Tasks | What it lands |
|---|---|---|---|
| 1 | `deps-catch-up` | T1–T3 | Every Python, web and signing package at latest |
| 2 | `deps-runtimes` | T4–T9 | Python 3.15, Node 26 LTS, uv 0.13 image, current actions, Windows runtime 3.15.3, CI Postgres read from compose |
| 3 | `deps-upkeep` | T10–T15 | `check_pins.py`, pip-audit tracked, grouped Dependabot with cooldown, auto-merge, docs, leftover PRs closed |

## Architecture decisions

- **One source per version.** Python: `api/.python-version`, read by `uv python install` (with no version argument) and checked against the Dockerfile. Node: `web/.nvmrc`, read through `node-version-file` and checked against the Dockerfile. The Postgres image: `compose.yaml`, which CI reads instead of keeping a copy.
- **pip-audit goes in its own `audit` dependency group** in `api/pyproject.toml`, run with `uv run --only-group audit pip-audit …`. Dependabot's uv updater bumps every group. `dev` stays the only default group, so local `uv sync` doesn't install it. CI keeps its exact flags. The other option, `pypa/gh-action-pip-audit`, was rejected because its inputs don't map one-to-one onto `--disable-pip --no-deps`.
- **The uv image becomes a named stage:** `FROM ghcr.io/astral-sh/uv:0.13@… AS uv`, then `COPY --from=uv /uv …`. Dependabot reads `FROM` lines, and it never proposed the `COPY --from=` reference in seven weeks.
- **Auto-merge keys on the group name, not the semver label.** The workflow merges only when `dependabot/fetch-metadata` reports a `dependency-group` from the minor/patch group list. Those groups can't hold majors, so the check doesn't depend on how a mixed group's update type is reported. It uses `on: pull_request`, a job condition on `github.event.pull_request.user.login == 'dependabot[bot]'`, `permissions: contents: write, pull-requests: write` on that job only, and `gh pr merge --auto --squash`. This is the pattern GitHub documents; there's no `pull_request_target`. CI's own `permissions: {contents: read}` doesn't change, and `test_workflows.py` asserts it.
- **The cooldown applies only to version updates.** Dependabot doesn't delay security updates, so the 7 days never holds back a fix for a known vulnerability.
- **Postgres majors are ignored in the `docker-compose` entry** (`version-update:semver-major`). Digest and minor updates to `postgres:17` keep coming.
- **Repo settings, as approved:** turn on "Allow auto-merge" and add `audit` to the required checks on main. I make both changes with `gh api` in T13, after PR 3's workflow is green, and report them when done.

## Task list

### Phase 1: Packages (PR 1)
- [x] T1: Python packages to latest
- [x] T2: Web packages to latest, including jsdom 31 and jest-dom 8
- [x] T3: Signing requirements regenerated (cryptography 51)

### Checkpoint A: after PR 1
- [x] All CI checks green; `npm run e2e` green locally (#119, merged as `c64b023`)
- [ ] Merged; Dependabot closes its now-outdated package PRs (#17, #24, #40–43, #67–70)

### Phase 2: Runtimes and images (PR 2)
- [x] T4: Python 3.15 server, one version file
- [x] T5: Node 26 LTS, one version file
- [x] T6: uv 0.13 as a named Dockerfile stage
- [x] T7: Actions to current majors (setup-uv v10, attest-build-provenance v4, setup-node 7.2)
- [x] T8: CI's Postgres read from compose.yaml
- [x] T9: Windows agent runtime 3.15.3

### Checkpoint B: after PR 2
- [ ] All CI checks green, including windows-runtime
- [ ] `docker compose up -d --build` locally: `/api/health` answers, the schema is at head, the UI loads
- [x] Merged: #120 auto-merged as `ccef1e6` once its checks passed; Dependabot closes #13, #16, #66, #115, #116

### Phase 3: Upkeep (PR 3)
- [x] T10: `scripts/check_pins.py` with a test, wired into CI
- [x] T11: pip-audit in an `audit` dependency group
- [x] T12: `dependabot.yml`: groups, cooldown, security group, `pip` entry, Postgres major ignore
- [x] T13: Auto-merge workflow and the two repo settings
- [x] T14: CONTRIBUTING upkeep section, DECISIONS entry, CHANGELOG Unreleased
- [x] T15: Close the leftover Dependabot PRs

### Checkpoint C: complete
- [x] Every spec success criterion checked off, with evidence (spec, "Evidence"; criterion 2's running-stack check and criterion 4's PR check are still open)
- [ ] Next Monday's Dependabot run opens grouped PRs; the first minor/patch group merges itself after CI passes. This is checked a week after merging, and it's the one criterion that can't be proven on the day.

## Risks and mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| setup-uv v8–v10 changed inputs or defaults (cache, Python discovery) | Med | Read each major's release notes before bumping. All 8 uses are in jobs CI runs, except release.yml's `sbom` job, which runs only on a tag. |
| attest-build-provenance v4 runs only on a tag push | Med | Diff its inputs against v2 before bumping. Check it at the next preview release, which the release routine already verifies. If it fails, revert that one SHA. |
| Python 3.15 behaviour changes (removed deprecations, sqlite3, perf of pure-Python SLH-DSA) | Med | Full suite on both databases in CI, plus the image built and run with compose. The lock already has cp315 wheels for every native package. |
| ruff's `UP` rules flag new rewrites once `requires-python` is 3.15 | Low | Apply `ruff check --fix` for UP only and review the diff. Keep it in T4's commit so it's clearly mechanical. |
| jsdom 31 or jest-dom 8 breaks tests | Med | Done as its own commit inside T2. If the fix is more than small, defer that one major with a reason in the spec, and the rest still lands. |
| anthropic 2.3→2.20 changes the client API used in `api/src/nimstead/ai.py` | Low | Check the changelog for breaking notes. `ai.py` has tests, and the suite must pass. |
| release.yml's `sbom` job runs `uv export` with requires-python ≥3.15 on a runner without 3.15 | Low | uv downloads a matching Python by default. Prove it with a local `uv export --locked --no-dev --format cyclonedx1.5`; it's watched at the next release. |
| Dependabot rejects the new `dependabot.yml` only once it's on main | Low | Validate locally against the SchemaStore schema (`uvx check-jsonschema --builtin-schema vendor.dependabot`) before pushing, then read the run log in Insights → Dependency graph → Dependabot after merging. |
| Auto-merge lands a bad minor in main | Low | Only grouped minor/patch PRs, after a 7-day cooldown and all required checks (now including `audit`). Every release is still gated by the owner's signing approval. |
| Another session switches branches in the main folder | Med | All work happens in worktrees; check the branch right before each commit and push (memory: shared checkout). |

## Open questions

None. The spec's four questions were answered as recommended.
