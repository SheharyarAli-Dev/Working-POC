"""Reproducible Terraform CLI validation for controlled local SABLE fixtures.

Resolves the Terraform binary via ASENT_TERRAFORM_BIN, PATH, or ~/.local/bin/terraform.
Runs only `terraform init -backend=false -input=false` and `terraform validate` on isolated
temporary copies. Never runs `terraform apply` or accesses AWS/cloud resources.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = [
    ROOT / "demo_project" / "InvoiceHub" / "infra",
    ROOT / "scenarios" / "sable" / "preserved",
    ROOT / "scenarios" / "sable" / "regressed",
    ROOT / "scenarios" / "sable" / "widened",
    ROOT / "scenarios" / "sable" / "unknown",
    ROOT / "scenarios" / "sable" / "unresolved_role_binding",
]


def _resolve_terraform() -> str | None:
    configured = os.environ.get("ASENT_TERRAFORM_BIN")
    if configured and Path(configured).is_file():
        return configured
    on_path = shutil.which("terraform")
    if on_path:
        return on_path
    user_local = Path.home() / ".local" / "bin" / "terraform"
    if user_local.is_file():
        return str(user_local)
    return None


@pytest.fixture(scope="module")
def terraform_env(tmp_path_factory):
    binary = _resolve_terraform()
    if not binary:
        pytest.skip("Terraform CLI binary not found (set ASENT_TERRAFORM_BIN or install terraform)")
    cache = tmp_path_factory.mktemp("tf-plugin-cache")
    env = {**os.environ, "TF_PLUGIN_CACHE_DIR": str(cache), "TF_IN_AUTOMATION": "1"}
    return binary, env


from backend.integrations import tooling


def test_resolve_terraform_finds_configured_or_user_local_binary(tmp_path, monkeypatch):
    fake_tf = tmp_path / "terraform"
    fake_tf.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_tf.chmod(0o755)
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    monkeypatch.setenv("ASENT_TERRAFORM_BIN", str(fake_tf))
    assert tooling.resolve_terraform() == str(fake_tf)
    assert tooling.availability()["terraform"]["available"] is True
    assert tooling.availability()["terraform"]["path"] == str(fake_tf)


@pytest.mark.parametrize("fixture_dir", FIXTURES, ids=[str(p.relative_to(ROOT)) for p in FIXTURES])
def test_sable_fixture_passes_terraform_init_and_validate(fixture_dir: Path, tmp_path: Path, terraform_env):
    binary, env = terraform_env
    work = tmp_path / "infra"
    shutil.copytree(fixture_dir, work)

    init_proc = subprocess.run(
        [binary, "init", "-backend=false", "-input=false", "-no-color"],
        cwd=work,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert init_proc.returncode == 0, init_proc.stdout + init_proc.stderr

    val_proc = subprocess.run(
        [binary, "validate", "-no-color"],
        cwd=work,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert val_proc.returncode == 0, val_proc.stdout + val_proc.stderr
    assert "Success! The configuration is valid." in val_proc.stdout
