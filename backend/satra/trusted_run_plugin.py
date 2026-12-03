"""pytest plugin for SATRA's trusted gate runs: the head becomes importable only as code under test.

`pytest_runner.run_pytest` copies this file to a read-only directory, puts that directory on PYTHONPATH and
loads it with `-p asent_satra_trusted_run`; nothing else in that directory exists. The interpreter starts
with `-P -s`, so neither the working directory (/work, the head) nor a user site directory is on sys.path,
and pytest, pluggy and the standard library are imported from the image before any head file can be.

Before the initial conftests are loaded, this plugin removes any sys.path entry inside the head and appends
the head (ASENT_SATRA_HEAD) at the END of sys.path, after the standard library and site-packages, so a head
module can never shadow pytest, _pytest or an installed package. Each `pythonpath` entry of the trusted
pytest.ini that lies inside ASENT_SATRA_TRUSTED is mapped to the same relative path inside the head
(`pythonpath = src` -> /work/src), in ini order, before the head root itself.
"""
import json
import os
import sys
from pathlib import Path

import pytest


def _inside(path, root):
    return path == root or root in path.parents


@pytest.hookimpl(tryfirst=True)
def pytest_load_initial_conftests(early_config, parser, args):
    trusted = os.environ.get("ASENT_SATRA_TRUSTED")
    head = os.environ.get("ASENT_SATRA_HEAD")
    isolated = os.environ.get("ASENT_SATRA_ISOLATED") == "1"
    if not trusted or (not isolated and not head) or (isolated and head):
        raise pytest.UsageError("trusted runner needs trusted suite and exactly the configured execution mode")
    trusted = Path(trusted)
    wanted = []
    for entry in early_config.getini("pythonpath"):
        entry = Path(entry)
        if _inside(entry, trusted):
            wanted.append(str(entry if isolated else head / entry.relative_to(trusted)))
    if not isolated:
        head = Path(head)
        wanted.append(str(head))
        sys.path[:] = [p for p in sys.path if not _inside(Path(p or os.curdir).absolute(), head)]
    for path in dict.fromkeys(wanted):
        sys.path.append(path)


def pytest_collection_finish(session):
    """Write a runner-owned test inventory into its private results mount."""
    target = os.environ.get("ASENT_TEST_MANIFEST")
    if not target:
        return
    payload = {
        "version": 1,
        "run_id": os.environ.get("ASENT_RUN_ID"),
        "snapshot_id": os.environ.get("ASENT_SNAPSHOT_ID"),
        "execution_id": os.environ.get("ASENT_EXECUTION_ID"),
        "contract_digest": os.environ.get("ASENT_CONTRACT_DIGEST"),
        "suite_digest": os.environ.get("ASENT_SUITE_DIGEST"),
        "image_id": os.environ.get("ASENT_IMAGE_ID"),
        "launch_config_digest": os.environ.get("ASENT_LAUNCH_CONFIG_DIGEST"),
        "execution_role": os.environ.get("ASENT_EXECUTION_ROLE"),
        "nodeids": sorted(item.nodeid for item in session.items),
    }
    path = Path(target)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, sort_keys=True, separators=(",", ":"))
        handle.flush()
        os.fsync(handle.fileno())
