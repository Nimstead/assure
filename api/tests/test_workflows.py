"""GitHub workflow files must parse: the Release workflow only runs on a tag push, so a YAML slip there surfaces at
release time, not in CI (seen for real: an unquoted ': ' in a run step)."""

from pathlib import Path

import pytest
import yaml

GITHUB = Path(__file__).parents[2] / ".github"


@pytest.mark.parametrize("path", sorted(GITHUB.rglob("*.yml")), ids=lambda p: p.name)
def test_workflow_yaml_parses(path):
    assert isinstance(yaml.safe_load(path.read_text(encoding="utf-8")), dict)


def test_release_notes_come_from_the_changelog():
    publish = next(s for s in yaml.safe_load((GITHUB / "workflows" / "release.yml").read_text())["jobs"]["sign"]["steps"]
                   if s.get("name") == "Publish")["run"]
    assert "--notes-file notes.md" in publish and "CHANGELOG.md" in publish


def test_actions_are_pinned_to_commits_and_ci_is_read_only():
    """A moved tag can't change what runs (round 4): every action by full commit SHA, CI's token read-only."""
    for path in (GITHUB / "workflows").glob("*.yml"):
        for job in yaml.safe_load(path.read_text())["jobs"].values():
            for step in job.get("steps", []):
                if "uses" in step:
                    ref = step["uses"].split("@")[1]
                    assert len(ref) == 40 and all(c in "0123456789abcdef" for c in ref), f"{path.name}: {step['uses']}"
    ci = yaml.safe_load((GITHUB / "workflows" / "ci.yml").read_text())
    assert ci["permissions"] == {"contents": "read"} and "audit" in ci["jobs"]


def test_ci_postgres_is_compose_postgres_pinned_by_digest():
    """CI's database is the image compose.yaml runs, read from it (one pin that Dependabot keeps current), by digest."""
    compose = yaml.safe_load((GITHUB.parent / "compose.yaml").read_text())
    assert "@sha256:" in compose["services"]["db"]["image"]
    steps = str(yaml.safe_load((GITHUB / "workflows" / "ci.yml").read_text())["jobs"]["api"]["steps"])
    assert "compose.yaml" in steps and "@sha256:" not in steps  # no second copy of the digest to drift


def test_signing_runs_only_hash_pinned_code_next_to_the_key():
    sign = yaml.safe_load((GITHUB / "workflows" / "release.yml").read_text())["jobs"]
    steps = sign["sign"]["steps"]
    env_steps = [s for s in steps if "NIMSTEAD_RELEASE_KEY" in str(s.get("env", {}))]
    assert len(env_steps) == 1 and "-I scripts/sign_release.py" in env_steps[0]["run"]
    assert "--require-hashes" in str(steps) and "NIMSTEAD_RELEASE_KEY" not in str(sign["sbom"])
    req = (GITHUB.parent / "scripts" / "sign-requirements.txt").read_text()
    pinned = [ln for ln in req.splitlines() if ln and not ln.startswith((" ", "#"))]
    assert pinned and all("==" in ln for ln in pinned) and req.count("--hash=sha256:") >= len(pinned)


def test_the_signing_job_downloads_no_package_tool():
    """The signing job's code is the runner image plus hash-pinned wheels: no setup-uv or setup-python, whose 'latest'
    binary would run before the key is used (round 4 review)."""
    steps = yaml.safe_load((GITHUB / "workflows" / "release.yml").read_text())["jobs"]["sign"]["steps"]
    uses = [s["uses"].split("@")[0] for s in steps if "uses" in s]
    assert set(uses) <= {"actions/checkout", "actions/attest-build-provenance"}, uses
    assert "pip install" in str(steps) and "--only-binary :all:" in str(steps)


def test_runtimes_are_hash_checked_in_a_job_without_the_key():
    jobs = yaml.safe_load((GITHUB / "workflows" / "release.yml").read_text())["jobs"]
    rt = jobs["runtimes"]
    assert "NIMSTEAD_RELEASE_KEY" not in str(rt) and "environment" not in rt
    steps = [s.get("run", "") for s in rt["steps"]]
    assert steps.index(next(s for s in steps if "fetch_runtimes.py" in s)) < steps.index(next(s for s in steps if "gh release upload" in s))


def test_pip_audit_comes_from_the_lock():
    """pip-audit is a locked `audit` dependency group, so Dependabot's uv updater keeps it current (not a version
    pinned in a run: string), and the audit keeps its flags."""
    steps = str(yaml.safe_load((GITHUB / "workflows" / "ci.yml").read_text())["jobs"]["audit"]["steps"])
    assert "uvx pip-audit" not in steps and "--only-group audit pip-audit --strict --disable-pip --no-deps" in steps
    pyproject = (GITHUB.parent / "api" / "pyproject.toml").read_text()
    assert 'audit = [\n    "pip-audit==' in pyproject


def test_dependabot_automerge_merges_only_grouped_minor_patch_prs_from_dependabot():
    """Auto-merge is for Dependabot's own grouped minor/patch PRs and nothing else: no pull_request_target (which runs
    untrusted code with the repository's tokens), write access only in that one job, and exactly the groups
    dependabot.yml defines as minor/patch, so a major or a security group (which may hold majors) is left for a person."""
    wf = yaml.safe_load((GITHUB / "workflows" / "dependabot-automerge.yml").read_text())
    on = wf.get("on", wf.get(True))  # PyYAML reads the bare key `on` as True
    assert on == "pull_request" and wf["permissions"] == {}
    [job] = wf["jobs"].values()
    assert job["if"] == "github.event.pull_request.user.login == 'dependabot[bot]'"
    assert job["permissions"] == {"contents": "write", "pull-requests": "write"}
    meta, merge = job["steps"]
    assert meta["uses"].startswith("dependabot/fetch-metadata@") and "skip-commit-verification" not in meta.get("with", {})
    assert "gh pr merge --auto --squash" in merge["run"]
    listed = set(yaml.safe_load(merge["if"].split("fromJSON('")[1].split("')")[0]))
    updates = yaml.safe_load((GITHUB / "dependabot.yml").read_text())["updates"]
    minor_patch = {name for u in updates for name, g in u["groups"].items()
                   if g["applies-to"] == "version-updates" and g.get("update-types") == ["minor", "patch"]}
    assert listed == minor_patch and len(listed) == len(updates) == 6


def test_dependabot_skips_the_images_compose_builds_itself():
    """compose.yaml builds Nimstead's own image from source (pull_policy: build); Dependabot looked it up on Docker Hub
    as if it were a pulled image and the whole compose update failed every week from 2026-10-28 to 2026-12-12."""
    services = yaml.safe_load((GITHUB.parent / "compose.yaml").read_text())["services"]
    built = {s["image"].split(":")[0] for s in services.values() if s.get("pull_policy") == "build"}
    [compose] = [u for u in yaml.safe_load((GITHUB / "dependabot.yml").read_text())["updates"]
                 if u["package-ecosystem"] == "docker-compose"]
    ignored = {i["dependency-name"] for i in compose["ignore"] if "update-types" not in i}
    assert built == {"nimstead/assure"} and built <= ignored
