from backend.satra.pytest_runner import _trusted_test_targets


def test_trusted_targets_selects_configured_project_file(tmp_path):
    suite = tmp_path / "suite"
    tests = suite / "asent_assurance"
    tests.mkdir(parents=True)
    (tests / "test_security.py").write_text("def test_security(): pass\n")
    (tests / "test_archive.py").write_text("def test_archive(): pass\n")

    assert _trusted_test_targets(suite, {"test_archive"}) == ["asent_assurance/test_archive.py"]


def test_trusted_targets_runs_full_suite_for_stale_or_empty_selection(tmp_path):
    suite = tmp_path / "suite"
    tests = suite / "asent_assurance"
    tests.mkdir(parents=True)
    (tests / "test_security.py").write_text("def test_security(): pass\n")
    (tests / "test_archive.py").write_text("def test_archive(): pass\n")

    assert _trusted_test_targets(suite, {"test_authz_idor"}) == ["asent_assurance"]
    assert _trusted_test_targets(suite, set()) == ["asent_assurance"]
    assert _trusted_test_targets(suite, {"test_archive", "test_security"}) == ["asent_assurance"]
