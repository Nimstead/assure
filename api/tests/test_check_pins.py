"""scripts/check_pins.py: the Dockerfile's Python and Node match the one file CI reads each from, so a Dependabot bump
of an image alone fails with the file to change instead of drifting (tasks/spec-dependencies.md)."""

import importlib.util
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("check_pins", ROOT / "scripts" / "check_pins.py")
check_pins = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check_pins)


def repo(tmp_path, python_image="3.15", python_file="3.15", node_image="26", node_file="26"):
    (tmp_path / "api").mkdir()
    (tmp_path / "web").mkdir()
    (tmp_path / "Dockerfile").write_text(
        f"FROM node:{node_image}-slim@sha256:{'a' * 64} AS web\nRUN npm ci\n\n"
        f"FROM ghcr.io/astral-sh/uv:0.13@sha256:{'b' * 64} AS uv\n\n"
        f"FROM python:{python_image}-slim@sha256:{'c' * 64}\nCOPY --from=uv /uv /usr/local/bin/uv\n")
    (tmp_path / "api" / ".python-version").write_text(python_file + "\n")
    (tmp_path / "web" / ".nvmrc").write_text(node_file + "\n")
    return tmp_path


def test_matching_versions_pass(tmp_path):
    assert check_pins.problems(repo(tmp_path)) == []


def test_python_image_bumped_alone_names_the_file_to_change(tmp_path):
    [msg] = check_pins.problems(repo(tmp_path, python_image="3.16"))
    assert "python:3.16" in msg and "api/.python-version" in msg and "3.15" in msg


def test_python_version_file_bumped_alone_fails_too(tmp_path):
    assert len(check_pins.problems(repo(tmp_path, python_file="3.16"))) == 1


def test_node_image_bumped_alone_names_the_file_to_change(tmp_path):
    [msg] = check_pins.problems(repo(tmp_path, node_image="28"))
    assert "node:28" in msg and "web/.nvmrc" in msg and "26" in msg


def test_node_version_file_bumped_alone_fails_too(tmp_path):
    assert len(check_pins.problems(repo(tmp_path, node_file="28"))) == 1


def test_a_missing_image_line_is_reported_not_passed(tmp_path):
    r = repo(tmp_path)
    (r / "Dockerfile").write_text("FROM debian:13\n")
    assert len(check_pins.problems(r)) == 2


def test_the_real_repo_passes():
    assert check_pins.problems(ROOT) == []


def test_ci_runs_it():
    steps = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text())["jobs"]["api"]["steps"]
    assert any("scripts/check_pins.py" in s.get("run", "") for s in steps)
