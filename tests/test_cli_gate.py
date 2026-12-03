"""Packaging step 3: `asent --version`, `--json`, and `asent gate` defaults.

`asent gate` with no arguments gates the current repository: its top level (found from any
subdirectory), head HEAD, and a base that is the repository's default branch:

1. `origin/HEAD` when it names an existing remote-tracking branch (refs/remotes/origin/<name>);
2. otherwise the local branch `main`, then the local branch `master` (branches only, never a tag);
3. otherwise no base: REVIEW, exit 2, with the reason in the report.

Every case is a real git repository; the decision itself comes from the unchanged `run_gate`.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from backend import cli
from backend.config import VERSION
from backend.gate import defaults
from gate_support import GateRepo, config, git

NO_MODULES = config(CAVR={"enabled": False, "reason": "x"})


def repo_on(tmp_path, branch, name="repo"):
    repo = GateRepo(tmp_path / name)
    git(repo.root, "symbolic-ref", "HEAD", f"refs/heads/{branch}")  # unborn, so `main` never exists
    return repo


def gate_json(capsys, *argv):
    code = cli.main(["gate", "--json", *argv])
    out = capsys.readouterr().out
    return code, json.loads(out)


# --- default branch ----------------------------------------------------------------------------------

def test_origin_head_names_the_default_branch_even_when_it_is_not_main_or_master(tmp_path, capsys, monkeypatch):
    upstream = repo_on(tmp_path, "trunk", "upstream")
    trunk = upstream.commit({".asent/config.json": NO_MODULES, "README.md": "x\n"})
    clone = tmp_path / "clone"
    git(tmp_path, "clone", "-q", str(upstream.root), str(clone))
    assert git(clone, "symbolic-ref", "refs/remotes/origin/HEAD") == "refs/remotes/origin/trunk"
    git(clone, "checkout", "-q", "-b", "main")  # a local main exists but origin/HEAD wins
    git(clone, "-c", "user.email=t@e.invalid", "-c", "user.name=t", "commit", "-q", "--allow-empty", "-m", "head")
    (clone / "sub").mkdir()
    monkeypatch.chdir(clone / "sub")
    assert defaults.default_base(clone) == ("refs/remotes/origin/trunk", "origin/HEAD")
    code, report = gate_json(capsys)
    assert report["base"] == {"ref": "refs/remotes/origin/trunk", "sha": trunk}
    assert report["head"]["ref"] == "HEAD" and report["head"]["sha"] == git(clone, "rev-parse", "HEAD")
    assert report["repository"] == str(clone.resolve())
    assert (clone / "asent-report.json").is_file() and (clone / "asent-summary.md").is_file()
    assert code == report["exit_code"] == 2  # README-only project: no module applies


def test_dangling_origin_head_falls_back_to_main(tmp_path):
    repo = GateRepo(tmp_path / "repo")
    repo.commit({"README.md": "x\n"})
    git(repo.root, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/gone")
    assert defaults.default_base(repo.root) == ("refs/heads/main", "branch main")


def test_main_is_used_without_origin(tmp_path, capsys, monkeypatch):
    repo = GateRepo(tmp_path / "repo")
    base = repo.commit({".asent/config.json": NO_MODULES})
    git(repo.root, "checkout", "-q", "-b", "feature")
    head = repo.commit({"README.md": "x\n"})
    monkeypatch.chdir(repo.root)
    code, report = gate_json(capsys)
    assert report["base"] == {"ref": "refs/heads/main", "sha": base} and report["head"]["sha"] == head


def test_main_is_preferred_over_master(tmp_path):
    repo = GateRepo(tmp_path / "repo")
    repo.commit({"README.md": "x\n"})
    git(repo.root, "branch", "master")
    assert defaults.default_base(repo.root) == ("refs/heads/main", "branch main")


def test_master_is_used_when_there_is_no_main(tmp_path, capsys, monkeypatch):
    repo = repo_on(tmp_path, "master")
    base = repo.commit({".asent/config.json": NO_MODULES})
    monkeypatch.chdir(repo.root)
    assert defaults.default_base(repo.root) == ("refs/heads/master", "branch master")
    _, report = gate_json(capsys)
    assert report["base"] == {"ref": "refs/heads/master", "sha": base}


def test_a_tag_named_main_is_not_a_default_branch(tmp_path):
    repo = repo_on(tmp_path, "trunk")
    repo.commit({"README.md": "x\n"}, tag="main")
    assert defaults.default_base(repo.root) == (None, None)


def test_no_default_branch_is_review_with_a_clear_reason(tmp_path, capsys, monkeypatch):
    repo = repo_on(tmp_path, "trunk")
    repo.commit({".asent/config.json": NO_MODULES})
    monkeypatch.chdir(repo.root)
    code, report = gate_json(capsys)
    assert code == 2 and report["decision"] == "REVIEW" and report["exit_code"] == 2
    assert report["base"]["ref"] is None and report["base"]["sha"] is None
    assert any("no base commit" in r and "origin/HEAD" in r and "--base" in r for r in report["reasons"]), report["reasons"]
    assert (repo.root / "asent-report.json").is_file()


def test_explicit_base_and_head_override_the_defaults(tmp_path, capsys, monkeypatch):
    repo = repo_on(tmp_path, "trunk")  # no default branch at all
    first = repo.commit({".asent/config.json": NO_MODULES})
    second = repo.commit({"README.md": "x\n"})
    monkeypatch.chdir(repo.root)
    _, report = gate_json(capsys, "--base", first, "--head", second)
    assert report["base"] == {"ref": first, "sha": first} and report["head"] == {"ref": second, "sha": second}


def test_worktree_head_gates_current_changes_without_moving_head_or_index(tmp_path, capsys):
    repo = GateRepo(tmp_path / "repo")
    base = repo.commit({".asent/config.json": NO_MODULES, "README.md": "base\n"})
    (repo.root / "README.md").write_text("candidate\n")
    (repo.root / "new.txt").write_text("untracked candidate\n")
    head_before = git(repo.root, "rev-parse", "HEAD")
    index_before = git(repo.root, "write-tree")

    _, report = gate_json(capsys, "--repository", str(repo.root), "--base", base, "--head", "WORKTREE",
                          "--output-dir", str(tmp_path / "out"))

    assert report["head"]["ref"] == "WORKTREE"
    assert report["head"]["sha"] != head_before
    assert git(repo.root, "rev-parse", "HEAD") == head_before
    assert git(repo.root, "write-tree") == index_before


def test_outside_a_git_repository_is_review(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    code, report = gate_json(capsys)
    assert code == 2 and report["decision"] == "REVIEW"
    assert any("not a git repository" in r or "no base commit" in r for r in report["reasons"])
    assert (tmp_path / "asent-report.json").is_file()


def test_run_gate_with_no_base_is_review(tmp_path):
    from backend.gate.runner import run_gate
    repo = GateRepo(tmp_path / "repo")
    repo.commit({"README.md": "x\n"})
    code, report = run_gate(repo.root, None, "HEAD", tmp_path / "out")
    assert code == 2 and report["decision"] == "REVIEW" and report["reasons"][0].startswith("no base commit")


# --- --json --------------------------------------------------------------------------------------------

def test_gate_json_prints_exactly_the_written_report(tmp_path, capsys):
    repo = GateRepo(tmp_path / "repo")
    base = repo.commit({".asent/config.json": NO_MODULES})
    code, printed = gate_json(capsys, "--repository", str(repo.root), "--base", base, "--head", base,
                              "--output-dir", str(tmp_path / "out"))
    assert printed == json.loads((tmp_path / "out/asent-report.json").read_text())
    assert code == printed["exit_code"]


def test_runtime_dir_gate_is_visible_through_dashboard_api_without_cleaning_store(tmp_path):
    """The CLI and FastAPI service read/write the same configured runtime database."""
    import textwrap

    from backend.config import ROOT

    infra_root = ROOT / "demo_project/InvoiceHub/infra"
    infra = {f"infra/{path.relative_to(infra_root).as_posix()}": path.read_text()
             for path in infra_root.rglob("*.tf")}
    obligations = json.dumps({"obligations": [{"id": "invoice-data", "principal": "aws_iam_role.app",
                                                "protected_asset": "aws_s3_bucket.invoice_data",
                                                "actions": ["s3:GetObject", "s3:PutObject"]}]})
    repo = GateRepo(tmp_path / "repo")
    base = repo.commit({**infra, ".asent/config.json": config(SABLE={"enabled": True},
                                                               CAVR={"enabled": False, "reason": "not used"},
                                                               SATRA={"enabled": False, "reason": "not used"}),
                        ".asent/sable/obligations.json": obligations})
    runtime, output = tmp_path / "shared-runtime", tmp_path / "out"
    script = textwrap.dedent("""
        import contextlib, io, json, os
        from pathlib import Path
        from fastapi.testclient import TestClient
        from backend import cli
        from backend.gate import runner
        from backend.main import app, service as api_service
        from backend.orchestrator.run_context import RunContext

        runtime = Path(os.environ['ASENT_DATA']).resolve()
        assert api_service.store.path == runtime / 'asent.sqlite3'
        existing = RunContext(run_id='api-active-run', lifecycle='ANALYZING')
        api_service.store.save_run(existing)

        created = []
        original_mkdtemp = runner.tempfile.mkdtemp
        def record_gate_temp(*args, **kwargs):
            value = original_mkdtemp(*args, **kwargs)
            if kwargs.get('prefix') == 'asent-gate-':
                created.append(Path(value))
            return value
        runner.tempfile.mkdtemp = record_gate_temp

        output = io.StringIO()
        args = ['gate', '--json', '--repository', os.environ['GATE_REPOSITORY'],
                '--base', os.environ['GATE_BASE'], '--head', os.environ['GATE_BASE'],
                '--output-dir', os.environ['GATE_OUTPUT'], '--runtime-dir', str(runtime)]
        with contextlib.redirect_stdout(output):
            code = cli.main(args)
        report = json.loads(output.getvalue())
        report_file = Path(os.environ['GATE_OUTPUT']) / 'asent-report.json'
        assert json.loads(report_file.read_text()) == report
        assert report['data_dir'] == str(runtime)
        assert code == report['exit_code'] == 0, report['reasons']
        assert created == []  # shared persistence does not use a system temporary work directory
        assert (runtime / 'asent.sqlite3').is_file()
        assert not any((runtime / 'exports').iterdir())
        assert api_service.store.run('api-active-run').lifecycle == 'ANALYZING'

        with TestClient(app, base_url='http://127.0.0.1') as client:
            runs = client.get('/api/runs').raise_for_status().json()
            assert runs[0]['run_id'] == report['run_id']
            evidence = client.get(f"/api/runs/{report['run_id']}/evidence").raise_for_status().json()
            assert any(item['analyzer'] == 'SABLE' and item['integrity_valid'] for item in evidence)
            events = client.get(f"/api/runs/{report['run_id']}/events").raise_for_status().json()
            assert any(event['kind'] == 'final_gate.changed' and event['data']['decision'] == 'ACCEPT'
                       for event in events)
            api_report = client.get(f"/api/runs/{report['run_id']}/report").raise_for_status().json()
            assert api_report['run']['final_decision'] == report['decision']
            assert any(row['integrity_valid'] for row in api_report['evidence_state'])
        print('shared API run/evidence/events/report verified')
    """)
    env = {**os.environ, "ASENT_DATA": str(runtime), "GATE_REPOSITORY": str(repo.root),
           "GATE_BASE": base, "GATE_OUTPUT": str(output)}
    result = subprocess.run([sys.executable, "-c", script], cwd=ROOT, env=env,
                            capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "shared API run/evidence/events/report verified" in result.stdout


def test_gate_text_output_names_the_chosen_base(tmp_path, capsys, monkeypatch):
    repo = GateRepo(tmp_path / "repo")
    repo.commit({".asent/config.json": NO_MODULES})
    monkeypatch.chdir(repo.root)
    cli.main(["gate"])
    out = capsys.readouterr().out
    assert "base refs/heads/main (branch main)" in out and "ASENT gate: REVIEW (exit 2)" in out


def test_version(capsys):
    assert cli.main(["--version"]) == 0
    assert capsys.readouterr().out == f"asent {VERSION}\n"
    assert cli.main(["--version", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == {"name": "asent", "version": VERSION}


def test_no_command_is_a_usage_error(capsys):
    with pytest.raises(SystemExit) as stop:
        cli.main([])
    assert stop.value.code == 2 and "asent" in capsys.readouterr().err


def test_init_json(tmp_path, capsys):
    (tmp_path / "requirements.txt").write_text("pypdf==6.19.0\nhttpx>=0.27\n")
    assert cli.main(["init", "--repository", str(tmp_path), "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert ".asent/config.json" in out["files"] and out["not_copied"] == ["httpx>=0.27"] and out["starter"] is True
    assert cli.main(["init", "--repository", str(tmp_path), "--json"]) == 2  # exists, not --force
    assert "error" in json.loads(capsys.readouterr().out)
