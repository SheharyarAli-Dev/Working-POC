"""Commit 7 of the agent-hook plan: `asent check`, CAVR on changed dependency files (`backend/cavr/local_check.py`).

Each test has a real origin repository and a clone (`published`), the recorded PyPI and OSV answers of `World`, and
the base policy read from origin/main. `check` is called directly for the verdicts; the CLI tests run `asent check`.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from backend import cli
from backend.cavr import local_check
from backend.cavr.local_check import SCHEMA, check, dependency_kind
from backend.cavr.pypi_client import TransportError
from gate_support import GateRepo, cavr_files, git
from test_cavr_base_policy import LOOSE, commit_in, published
from test_cavr_support import (PIN_VERSION, POLICY, RECORDED_6_19_0_NOW, RECORDED_PYPDF_ALL, World, pypdf_project_response,
                               write_package_osv_cache)

REPO = Path(__file__).resolve().parents[1]
ONE_PIN = f"pypdf=={PIN_VERSION}\n"


class Check:
    """A clone whose base has no requirements, and `check` with the recorded world."""

    def __init__(self, tmp_path, requirements="# none yet\n", files=None):
        self.world = World(tmp_path)
        base = {**cavr_files(requirements=requirements), **(files or {})}
        self.origin, self.clone = published(tmp_path, base)
        self.settings = {"transport": self.world.index, "osv": None, "advisory_cache_dir": self.world.osv_dir,
                         "live_advisories": False, "quarantine_dir": tmp_path / "quarantine", "store": self.world.store,
                         "deep": None, "repair": True, "data_dir": tmp_path / "data", "policy_reader": None}

    def write(self, name, text):
        path = self.clone / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def run(self, *files, staged=False, start=None, deadline=270, **overrides):
        return check(start or self.clone, list(files) or None, staged=staged, settings={**self.settings, **overrides},
                     deadline=deadline)


@pytest.fixture
def project(tmp_path):
    return Check(tmp_path)


def only(report):
    (file,) = report["files"]
    return file


# --- which files ------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("name, kind", [
    ("requirements.txt", "requirements"), ("requirements-dev.txt", "requirements"), ("svc/requirements.txt", "requirements"),
    ("requirements/base.txt", "requirements"), ("pyproject.toml", "pyproject"), ("svc/pyproject.toml", "pyproject"),
    ("dependencies.lock.json", "lockfile"), ("poetry.lock", "unsupported"), ("uv.lock", "unsupported"),
    ("setup.py", "unsupported"), ("Pipfile.lock", "unsupported"), ("svc/poetry.lock", "unsupported"),
    ("dev-requirements.txt", "requirements"), ("app/main.py", None), ("docs/requirements.md", None), ("svc/dependencies.lock.json", None), ("README.txt", None),
])
def test_dependency_kind(name, kind):
    assert dependency_kind(name) == kind


# --- requirements files: the edit base -> working tree ---------------------------------------------------------

def test_an_added_verified_pin(project):
    project.write("requirements.txt", "# pdf\n" + ONE_PIN)
    report = project.run()
    assert (report["schema"], report["status"], report["exit_code"], report["mode"]) == (SCHEMA, "VERIFIED", 0, "working-tree")
    file = only(report)
    assert (file["file"], file["kind"], file["status"]) == ("requirements.txt", "requirements", "VERIFIED")
    (row,) = file["rows"]
    assert (row["line"], row["origin"], row["requirement"], row["status"]) == \
        (2, "requirements.txt:2", f"pypdf=={PIN_VERSION}", "VERIFIED")
    assert report["base"]["ref"] == "refs/remotes/origin/main"


def test_only_changed_lines_are_verified(tmp_path):
    project = Check(tmp_path, requirements=ONE_PIN)
    project.write("requirements.txt", ONE_PIN + "left-pad==1.0\n")
    (row,) = only(project.run())["rows"]
    assert (row["line"], row["package"], row["status"], row["rule"]) == (2, "left-pad", "BLOCK", "NOT_ON_ALLOWLIST")


def test_rejected_row_has_the_osv_ids_and_the_repair(project):
    project.world.index.add_project("pypdf", pypdf_project_response())
    write_package_osv_cache(project.world.osv_dir, "pypdf", RECORDED_PYPDF_ALL)
    project.write("requirements.txt", "pypdf==6.19.0\n")
    report = project.run("requirements.txt")
    assert (report["status"], report["exit_code"]) == ("REJECTED", 1)
    (row,) = only(report)["rows"]
    assert (row["status"], row["stage"], row["rule"]) == ("REJECTED", "advisories", "KNOWN_VULNERABILITY")
    assert sorted(row["osv_ids"]) == sorted(v["id"] for v in RECORDED_6_19_0_NOW)
    assert row["repair"].startswith("repair: proposes pin pypdf==")


def test_a_permitted_line_next_to_a_blocked_one_is_not_called_verified(project):
    project.write("requirements.txt", ONE_PIN + "left-pad==1.0\n")
    report = project.run()
    assert (report["status"], report["exit_code"]) == ("BLOCK", 1)
    pypdf, leftpad = only(report)["rows"]
    assert (pypdf["status"], pypdf["rule"]) == ("UNRESOLVED", "NOT_CHECKED")
    assert (leftpad["status"], leftpad["rule"]) == ("BLOCK", "NOT_ON_ALLOWLIST")
    assert project.world.index.downloads() == []


@pytest.mark.parametrize("line, reason", [("--index-url https://evil.example/simple", "custom index"),
                                          ("-e ./lib", "editable"), ("not a requirement !!", "malformed"),
                                          ("git+https://example.com/x.git", "VCS")])
def test_a_line_cavr_cannot_verify_is_unresolved_on_its_line(project, line, reason):
    project.write("requirements.txt", f"# c\n{line}\n")
    report = project.run()
    assert (report["status"], report["exit_code"]) == ("UNRESOLVED", 2)
    (row,) = only(report)["rows"]
    assert (row["line"], row["status"], row["rule"]) == (2, "UNRESOLVED", "CAPTURE_INCOMPLETE") and reason in row["reason"]


def test_an_unpinned_line_is_blocked(project):
    project.write("requirements.txt", "pypdf>=6\n")
    (row,) = only(project.run())["rows"]
    assert (row["status"], row["rule"]) == ("BLOCK", "NOT_PINNED")


def test_removed_lines_and_a_deleted_file_ask_for_nothing(tmp_path):
    project = Check(tmp_path, requirements=ONE_PIN)
    project.write("requirements.txt", "# gone\n")
    report = project.run()
    assert (report["status"], only(report)["rows"]) == ("VERIFIED", [])
    (project.clone / "requirements.txt").unlink()
    assert project.run()["status"] == "VERIFIED"


def test_an_untracked_requirements_file_is_checked(project):
    project.write("svc/requirements-dev.txt", "left-pad==1.0\n")
    report = project.run()
    assert only(report)["file"] == "svc/requirements-dev.txt" and report["status"] == "BLOCK"


def test_nothing_changed(project):
    report = project.run()
    assert (report["status"], report["exit_code"], report["files"]) == ("VERIFIED", 0, [])


def test_network_failure_is_unresolved(project):
    for url in list(project.world.index.routes):
        project.world.index.routes[url] = TransportError("connection refused")
    project.write("requirements.txt", ONE_PIN)
    report = project.run()
    assert (report["status"], report["exit_code"]) == ("UNRESOLVED", 2)
    assert only(report)["rows"][0]["status"] == "UNRESOLVED"


# --- the other dependency files ----------------------------------------------------------------------------------

BASE_PYPROJECT = '[project]\nname = "x"\ndependencies = ["pypdf==6.21.4"]\n\n[tool.ruff]\nline-length = 100\n'


@pytest.mark.parametrize("new", [
    BASE_PYPROJECT.replace('"pypdf==6.21.4"', '"pypdf==6.21.4", "left-pad==1.0"'),
    BASE_PYPROJECT + '\n[project.optional-dependencies]\ndev = ["x"]\n',
    BASE_PYPROJECT + '\n[dependency-groups]\ndev = ["x"]\n',
    BASE_PYPROJECT + '\n[tool.poetry.dependencies]\nx = "1"\n',
    BASE_PYPROJECT + '\n[tool.poetry.group.dev.dependencies]\nx = "1"\n',
    BASE_PYPROJECT + '\n[tool.uv]\ndev-dependencies = ["x"]\n',
    BASE_PYPROJECT + '\n[[tool.uv.index]]\nurl = "https://evil.example"\n',
    BASE_PYPROJECT + '\n[build-system]\nrequires = ["evil-backend"]\n',
    BASE_PYPROJECT + '\n[tool.hatch.envs.default]\ndependencies = ["x"]\n',
    BASE_PYPROJECT + '\n[tool.pdm.dev-dependencies]\nx = ["y"]\n',
    BASE_PYPROJECT.replace('name = "x"', 'name = "x"\ndynamic = ["dependencies"]'),
    BASE_PYPROJECT + '\n[tool.rye]\ndev-dependencies = ["x"]\n',
    BASE_PYPROJECT + '\n[tool.pixi.dependencies]\nx = "1"\n',
    BASE_PYPROJECT + '\n[tool.hatch.build.hooks.vcs]\ndependencies = ["x"]\n',
    BASE_PYPROJECT + '\n[tool.brand-new-installer]\npackages = ["x"]\n',
    BASE_PYPROJECT + '\n[brand-new-table]\nx = 1\n',
    "not toml [",
])
def test_a_changed_pyproject_dependency_table_is_unresolved(tmp_path, new):
    project = Check(tmp_path, files={"pyproject.toml": BASE_PYPROJECT})
    project.write("pyproject.toml", new)
    report = project.run("pyproject.toml")
    assert (report["status"], report["exit_code"]) == ("UNRESOLVED", 2)
    assert only(report)["rule"] in ("PYPROJECT_NOT_VERIFIED", "PYPROJECT_UNREADABLE")


def test_a_pyproject_change_outside_the_dependency_tables_is_nothing(tmp_path):
    project = Check(tmp_path, files={"pyproject.toml": BASE_PYPROJECT})
    project.write("pyproject.toml", BASE_PYPROJECT.replace("100", "120") + '\n[tool.pytest.ini_options]\naddopts = "-q"\n'
                  '\n[tool.mypy]\nstrict = true\n\n[tool.coverage.run]\nbranch = true\n')
    report = project.run()
    assert (report["status"], only(report)["rule"]) == ("VERIFIED", "NO_DEPENDENCY_CHANGE")


def test_a_lockfile_change_rechecks_the_configured_requirements_files(tmp_path):
    project = Check(tmp_path, requirements=ONE_PIN)
    lock = {"packages": [{"name": "pypdf", "version": "6.0.0", "ecosystem": "PyPI"}]}
    project.write("dependencies.lock.json", json.dumps(lock))
    report = project.run()
    file = only(report)
    assert (file["file"], file["kind"], file["status"]) == ("dependencies.lock.json", "lockfile", "BLOCK")
    (row,) = file["rows"]
    assert (row["origin"], row["rule"]) == ("requirements.txt:1", "NOT_IN_LOCKFILE")


def test_an_unsupported_manifest_is_unresolved(project):
    project.write("poetry.lock", "x")
    report = project.run()
    assert (report["status"], only(report)["rule"]) == ("UNRESOLVED", "MANIFEST_NOT_VERIFIED")


# --- staged: HEAD -> index ----------------------------------------------------------------------------------------

def test_staged_reads_the_index_not_the_working_tree(project):
    project.write("requirements.txt", "left-pad==1.0\n")
    git(project.clone, "add", "requirements.txt")
    project.write("requirements.txt", ONE_PIN)  # the working tree looks fine; the commit would not be
    report = project.run(staged=True)
    assert (report["mode"], report["status"], only(report)["rows"][0]["package"]) == ("staged", "BLOCK", "left-pad")
    git(project.clone, "add", "requirements.txt")
    project.write("requirements.txt", "left-pad==1.0\n")
    assert project.run(staged=True)["status"] == "VERIFIED"


def test_staged_ignores_unstaged_and_already_committed_changes(project):
    commit_in(project.clone, {"requirements.txt": "left-pad==1.0\n"})
    project.write("svc/requirements.txt", "evil==1\n")
    project.write("app/new.py", "x = 1\n")
    git(project.clone, "add", "app/new.py")
    report = project.run(staged=True)
    assert (report["status"], report["files"]) == ("VERIFIED", [])


def test_staged_in_a_repository_without_a_commit(tmp_path):
    root = tmp_path / "new"
    root.mkdir()
    git(root, "init", "-q", "-b", "main")
    (root / "requirements.txt").write_text("left-pad==1.0\n")
    git(root, "add", "-A")
    report = check(root, staged=True, settings={"deep": None, "store": None})
    assert (report["status"], only(report)["rule"]) == ("UNRESOLVED", "NO_REMOTE_BASE_BRANCH")


def test_staged_uses_the_index_version_of_the_lockfile(tmp_path):
    good = json.dumps({"packages": [{"name": "pypdf", "version": PIN_VERSION, "ecosystem": "PyPI"}]})
    project = Check(tmp_path, files={"dependencies.lock.json": good})
    project.write("requirements.txt", ONE_PIN)
    git(project.clone, "add", "requirements.txt")
    project.write("dependencies.lock.json", json.dumps({"packages": []}))  # unstaged
    assert project.run(staged=True)["status"] == "VERIFIED"


# --- the policy, and fail closed ----------------------------------------------------------------------------------

def test_the_policy_is_the_remote_base_s(project):
    commit_in(project.clone, {".asent/cavr/policy.json": json.dumps(LOOSE)}, "approve left-pad")
    project.write("requirements.txt", "left-pad==1.0\n")
    assert only(project.run())["rows"][0]["rule"] == "NOT_ON_ALLOWLIST"


def test_no_remote_base_is_unresolved(tmp_path):
    repo = GateRepo(tmp_path / "local")
    repo.commit(cavr_files(requirements="# none\n"))
    (repo.root / "requirements.txt").write_text(ONE_PIN)
    report = check(repo.root, ["requirements.txt"], settings={"deep": None, "store": None})
    assert (report["status"], report["exit_code"], only(report)["rule"]) == ("UNRESOLVED", 2, "NO_REMOTE_BASE_BRANCH")


def test_outside_a_repository_is_an_error(tmp_path):
    report = check(tmp_path, settings={"deep": None})
    assert (report["status"], report["exit_code"]) == ("UNRESOLVED", 2) and "git repository" in report["reasons"][0]


@pytest.mark.parametrize("name", ["app/pdf_adapter.py", "../outside/requirements.txt", "/etc/requirements.txt"])
def test_a_file_that_is_not_a_dependency_file_of_the_repository_is_an_error(project, name):
    report = project.run(name)
    assert (report["status"], report["exit_code"]) == ("UNRESOLVED", 2) and report["reasons"]


@pytest.mark.skipif(os.name == "nt", reason="symlinks")
def test_a_symlinked_requirements_file_is_not_followed(project, tmp_path):
    secret = tmp_path / "secret.txt"
    secret.write_text("TOPSECRET==1\n")
    (project.clone / "requirements.txt").unlink()
    os.symlink(secret, project.clone / "requirements.txt")
    report = project.run("requirements.txt")
    assert report["status"] == "UNRESOLVED" and "TOPSECRET" not in json.dumps(report)


def test_an_internal_error_is_unresolved(project, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("boom")
    monkeypatch.setattr(local_check, "read_base_policy", broken)
    project.write("requirements.txt", ONE_PIN)
    report = project.run()
    assert (report["status"], report["exit_code"]) == ("UNRESOLVED", 2) and "boom" in report["reasons"][0]


def test_the_deadline_is_unresolved(project):
    gate = threading.Event()

    class Slow:
        calls = []

        def stream(self, url):
            gate.wait(5)
            raise TransportError("too late")
            yield b""

    project.write("requirements.txt", ONE_PIN)
    try:
        report = project.run(transport=Slow(), deadline=0.5)
    finally:
        gate.set()
    assert (report["status"], report["exit_code"]) == ("UNRESOLVED", 2) and "0.5 s" in report["reasons"][0]


def test_passwords_in_urls_are_not_reported(project):
    project.write("requirements.txt", "--index-url https://user:hunter2@evil.example/simple\n")
    assert "hunter2" not in json.dumps(project.run())


# --- the command ---------------------------------------------------------------------------------------------------

def write_settings_module(asent: Path, tmp_path: Path, world) -> None:
    """Make the stand-in `asent` run the real CLI with the recorded index and advisories of `world` (nothing else changes)."""
    import pickle
    (tmp_path / "routes.pickle").write_bytes(pickle.dumps(world.index.routes))
    program = tmp_path / "asent_with_recorded_index.py"
    program.write_text(
        "import pickle, sys\n"
        f"sys.path[:0] = [{str(REPO)!r}, {str(REPO / 'tests')!r}]\n"
        "from backend.cavr import local_run\nfrom test_cavr_support import FakeIndex\n"
        "index = FakeIndex()\n"
        f"index.routes = pickle.load(open({str(tmp_path / 'routes.pickle')!r}, 'rb'))\n"
        f"local_run.SETTINGS.update(transport=index, advisory_cache_dir={str(world.osv_dir)!r}, live_advisories=False, store=None,\n"
        f"                          deep=None, data_dir={str(tmp_path / 'data')!r}, quarantine_dir={str(tmp_path / 'quarantine')!r})\n"
        "from backend import cli\nraise SystemExit(cli.main(sys.argv[1:]))\n")
    asent.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{program}" "$@"\n')


def run_cli(cwd, *argv, tmp_path, **extra):
    env = {**os.environ, **extra, "PYTHONPATH": str(REPO), "ASENT_DATA": str(tmp_path / "asent-data"), "HOME": str(tmp_path)}
    return subprocess.run([sys.executable, "-m", "backend.cli", "check", *argv], cwd=cwd, env=env, capture_output=True,
                          text=True, timeout=120)


def test_cli_json_exit_codes_and_relative_files(project, tmp_path):
    project.write("svc/requirements.txt", "left-pad==1.0\n")
    done = run_cli(project.clone / "svc", "requirements.txt", "--json", tmp_path=tmp_path)  # relative to the current folder
    report = json.loads(done.stdout)
    assert done.returncode == 1 == report["exit_code"] and report["files"][0]["file"] == "svc/requirements.txt"
    clean = run_cli(project.clone, "--staged", "--json", tmp_path=tmp_path)
    assert (clean.returncode, json.loads(clean.stdout)["files"]) == (0, [])


def test_cli_text(project, tmp_path):
    project.write("requirements.txt", "left-pad==1.0\n")
    done = run_cli(project.clone, tmp_path=tmp_path)
    assert done.returncode == 1 and done.stdout.startswith("CAVR check: BLOCK")
    assert "requirements.txt:1: left-pad==1.0: BLOCK NOT_ON_ALLOWLIST: left-pad is not on the project allowlist" in done.stdout
    assert "Policy: .asent/ of refs/remotes/origin/main" in done.stdout


def test_cli_outside_a_repository(tmp_path):
    done = run_cli(tmp_path, "--json", tmp_path=tmp_path)
    assert done.returncode == 2 and json.loads(done.stdout)["status"] == "UNRESOLVED"


def test_cli_staged_and_files_cannot_be_mixed_up(project, capsys, monkeypatch):
    monkeypatch.chdir(project.clone)
    project.write("requirements.txt", "left-pad==1.0\n")
    assert cli.main(["check", "requirements.txt", "--staged", "--json"]) == 0  # the file is changed but not staged
    assert json.loads(capsys.readouterr().out)["files"] == []


# --- review of PR 2 --------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("staged", [False, True])
@pytest.mark.parametrize("name", ["requirements-prd.txt", "x/pyproject.toml", "svc/requirements.txt"])
def test_a_file_that_does_not_exist_is_never_verified(project, name, staged):
    report = project.run(name, staged=staged)
    assert (report["status"], report["exit_code"]) == ("UNRESOLVED", 2) and "no such file" in report["reasons"][0]


def test_a_missing_lockfile_is_never_verified(project):
    assert project.run("dependencies.lock.json")["status"] == "UNRESOLVED"


def configured(tmp_path, *names):
    files = cavr_files(requirements="# none\n")
    document = json.loads(files[".asent/config.json"])
    document["modules"]["CAVR"]["requirements_files"] = ["requirements.txt", *names]
    return Check(tmp_path, files={".asent/config.json": json.dumps(document), **{name: "# none\n" for name in names}})


@pytest.mark.parametrize("name", ["deps/prod.txt", "pins.in"])
def test_the_configured_requirements_files_are_checked_whatever_their_name(tmp_path, name):
    project = configured(tmp_path, name)
    project.write(name, "left-pad==1.0\n")
    report = project.run()
    assert (only(report)["file"], only(report)["kind"], report["status"]) == (name, "requirements", "BLOCK")
    assert project.run(name)["status"] == "BLOCK"
    git(project.clone, "add", "-A")
    assert project.run(staged=True)["status"] == "BLOCK"


@pytest.mark.parametrize("text", [b"\xef\xbb\xbfleft-pad==1.0\r\n", b"# c\r\nleft-pad==1.0\r\n", b"left-pad==1.0"])
def test_bom_crlf_and_a_missing_last_newline(project, text):
    (project.clone / "requirements.txt").write_bytes(text)
    (row,) = only(project.run())["rows"]
    assert (row["package"], row["status"]) == ("left-pad", "BLOCK")


def test_bytes_that_are_not_text_are_unresolved(project):
    (project.clone / "requirements.txt").write_bytes(b"left-pad==1.0 \xff\xfe\n")
    assert project.run()["status"] == "UNRESOLVED"


def test_a_rename_is_checked_as_a_new_file(tmp_path):
    project = Check(tmp_path, requirements=ONE_PIN)
    git(project.clone, "mv", "requirements.txt", "requirements-prod.txt")
    (project.clone / "requirements-prod.txt").write_text("left-pad==1.0\n")
    git(project.clone, "add", "-A")
    report = project.run(staged=True)
    assert {f["file"]: f["status"] for f in report["files"]} == {"requirements.txt": "VERIFIED", "requirements-prod.txt": "BLOCK"}


def test_intent_to_add_detached_head_and_a_merge_in_progress(project):
    project.write("svc/requirements.txt", "left-pad==1.0\n")
    git(project.clone, "add", "-N", "svc/requirements.txt")
    assert project.run()["status"] == "BLOCK"
    git(project.clone, "reset", "-q", "--hard")
    git(project.clone, "checkout", "-q", "-b", "side")
    commit_in(project.clone, {"svc/requirements.txt": "left-pad==1.0\n"})
    git(project.clone, "checkout", "-q", "--detach", "origin/main")
    git(project.clone, "merge", "-q", "--no-commit", "--no-ff", "side")
    report = project.run(staged=True)
    assert only(report)["file"] == "svc/requirements.txt" and report["status"] == "BLOCK"


def test_a_symlink_or_submodule_in_the_index_is_unresolved_not_skipped(project):
    os.symlink("app", project.clone / "link")
    project.write("requirements.txt", ONE_PIN)
    git(project.clone, "add", "-A")
    report = project.run(staged=True)
    assert report["status"] == "UNRESOLVED" and "symlink" in report["reasons"][0]
    git(project.clone, "rm", "-q", "-f", "link")
    git(project.clone, "update-index", "--add", "--cacheinfo", "160000," + git(project.clone, "rev-parse", "HEAD") + ",sub")
    report = project.run(staged=True)
    assert report["status"] == "UNRESOLVED" and "submodule" in report["reasons"][0]


def test_git_variables_of_another_repository_are_not_followed(project, tmp_path):
    """Git sets GIT_DIR while a hook runs; a check started from there must still read the repository it was asked about."""
    other = GateRepo(tmp_path / "other")
    other.commit(cavr_files(LOOSE))
    project.write("requirements.txt", "left-pad==1.0\n")
    env = {"GIT_DIR": str(other.root / ".git"), "GIT_WORK_TREE": str(other.root), "GIT_INDEX_FILE": str(other.root / ".git" / "index")}
    done = run_cli(project.clone, "--json", tmp_path=tmp_path, **env)
    report = json.loads(done.stdout)
    assert (report["repository"], report["status"]) == (str(project.clone), "BLOCK")


def test_cli_prints_the_json_document_also_at_the_deadline(project, capsys, monkeypatch):
    monkeypatch.chdir(project.clone)
    project.write("requirements.txt", ONE_PIN)
    release = threading.Event()
    monkeypatch.setattr(local_check, "DEADLINE_SECONDS", 0.2)
    monkeypatch.setattr(local_check, "read_base_policy", lambda start: release.wait(5))
    try:
        assert cli.main(["check", "requirements.txt", "--json"]) == 2
        assert "did not finish" in json.loads(capsys.readouterr().out)["reasons"][0]
    finally:
        release.set()
