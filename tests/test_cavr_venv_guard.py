"""Commit 9 of the agent-hook plan: the venv guard (`backend/cavr/venv_guard.py`, `hook_assets/asent_pip_guard.py`).

A real virtual environment with the real pip. asent is missing, a stand-in that answers what the test says, or (last
section) the answer of the real check, so that the guard installs exactly the verified files from a local index.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
import venv as venv_module
from pathlib import Path

import pytest

from backend import cli
from backend.cavr import pip_shim, venv_guard
from backend.cavr.venv_guard import MODULE, PTH, GuardError, answer, install, uninstall
from gate_support import cavr_files, git
from test_cavr_agent_hook import BASE, LocalIndex, installed, pip_env
from test_cavr_base_policy import published
from test_cavr_support import PIN_SHA256, PIN_VERSION, World, build_wheel

INSTALL_HINT = "pipx install git+https://github.com/SheharyarAli-Dev/Working-POC"
pytestmark = pytest.mark.skipif(os.name == "nt", reason="POSIX venv layout")


@pytest.fixture(scope="module")
def pristine(tmp_path_factory):
    directory = tmp_path_factory.mktemp("venv-guard") / ".venv"
    venv_module.create(directory, with_pip=True, symlinks=True)  # ensurepip: offline
    return directory


class Project:
    def __init__(self, root: Path, pristine: Path):
        self.root = root
        root.mkdir(parents=True, exist_ok=True)
        shutil.copytree(pristine, root / ".venv", symlinks=True)
        # The copy's console scripts still name the pristine interpreter; this is the form pip writes for a path with spaces.
        for script in (root / ".venv" / "bin").glob("pip*"):
            script.write_text(f"#!/bin/sh\n'''exec' \"{root}/.venv/bin/python\" \"$0\" \"$@\"\n' '''\nimport sys\n"
                              "from pip._internal.cli.main import main\nif __name__ == '__main__':\n    sys.exit(main())\n")
        self.bin = root / ".venv" / "bin"
        self.python = self.bin / "python"
        (self.site,) = (root / ".venv").glob("lib/python3*/site-packages")
        self.tools = root / "tools"
        self.tools.mkdir()

    def env(self, **extra):
        env = {**pip_env(), "PATH": f"{self.tools}:/usr/bin:/bin", "HOME": str(self.root), **extra}
        env.pop("ASENT_BIN", None)
        return {**env, **extra}

    def run(self, *argv, cwd=None, **extra):
        return subprocess.run([str(a) for a in argv], cwd=cwd or self.root, env=self.env(**extra), capture_output=True,
                              text=True, timeout=120)

    def asent(self, reply, code=0):
        """A stand-in asent on PATH that records what it was asked and prints `reply`."""
        asent = self.tools / "asent"
        (self.tools / "reply").write_text(reply if isinstance(reply, str) else json.dumps(reply))
        asent.write_text(f'#!/bin/sh\necho "$*" >> "{self.tools}/argv"\ncat >> "{self.tools}/asked"\n'
                         f'cat "{self.tools}/reply"\nexit {code}\n')
        asent.chmod(0o755)

    def asked(self):
        path = self.tools / "asked"
        return path.read_text() if path.exists() else ""


@pytest.fixture
def project(tmp_path, pristine):
    project = Project(tmp_path / "my project", pristine)  # a path with a space
    yield project
    shutil.rmtree(project.root)  # 10 MB per copy: pytest would keep every one of them


@pytest.fixture
def guarded(project):
    install(project.root)
    return project


def pips(project):
    return ([project.bin / "pip"], [project.bin / "pip3"], [project.python, "-m", "pip"])


# --- asent missing or failing: installs are blocked, everything else works ------------------------------------------

@pytest.mark.parametrize("which", [0, 1, 2])
@pytest.mark.parametrize("arguments", [["install", "x==1"], ["--quiet", "install", "x==1"], ["install", "-r", "r.txt"],
                                       ["download", "x==1"], ["wheel", "x==1"], ["install", "--no-index", "x==1"],
                                       ["--resume-retries", "5", "install", "x==1"], ["--time", "60", "install", "x==1"],
                                       ["brandnew", "x==1"], ["brandnew", "check"], ["--new-option", "list", "brandnew"],
                                       ["config", "edit", "--editor", "x"]])
def test_without_asent_every_pip_blocks_an_install(guarded, which, arguments):
    before = installed(guarded.site)
    done = guarded.run(*pips(guarded)[which], *arguments)
    assert done.returncode == 2 and "asent command is not installed" in done.stderr and INSTALL_HINT in done.stderr
    assert installed(guarded.site) == before


@pytest.mark.parametrize("arguments", [["list"], ["--version"], ["freeze"], ["show", "pip"], ["check"],
                                       ["--disable-pip-version-check", "list"], ["-q", "--no-color", "freeze"]])
def test_without_asent_other_pip_commands_work(guarded, arguments):
    done = guarded.run(guarded.python, "-m", "pip", *arguments)
    assert (done.returncode, done.stderr) == (0, "")


@pytest.mark.parametrize("reply, code", [("", 0), ("not json", 0), ("[]", 0), ('{"decision": "yes"}', 0), ('{"decision": "run"}', 0),
                                         ('{"decision": "run", "argv": []}', 0), ('{"decision": "run", "argv": "x"}', 0),
                                         ('{"decision": "block"}', 0), ('{"decision": "allow"}', 1), ("usage: asent", 2)])
def test_an_answer_that_cannot_be_used_blocks(guarded, reply, code):
    guarded.asent(reply, code)
    done = guarded.run(guarded.python, "-m", "pip", "install", "x==1")
    assert done.returncode == 2 and "ASENT blocked this command" in done.stderr


def test_pip_called_from_code_is_checked_too(guarded):
    done = guarded.run(guarded.python, "-c", "import pip, sys; sys.exit(pip.main(['install', 'x==1']))")
    assert done.returncode == 2 and INSTALL_HINT in done.stderr
    done = guarded.run(guarded.python, "-c", "import runpy, sys; sys.argv = ['pip', 'install', 'x==1']; runpy.run_module('pip', run_name='__main__')")
    assert done.returncode == 2 and INSTALL_HINT in done.stderr


def test_it_holds_without_activation_from_another_directory_and_in_isolated_mode(guarded, tmp_path):
    for argv in ([guarded.python, "-I", "-m", "pip"], [guarded.python, "-E", "-s", "-m", "pip"]):
        done = guarded.run(*argv, "install", "x==1", cwd=tmp_path)
        assert done.returncode == 2 and INSTALL_HINT in done.stderr


# --- the check's answers ------------------------------------------------------------------------------------------

def test_block_shows_the_message_and_installs_nothing(guarded):
    guarded.asent({"decision": "block", "message": "ASENT CAVR blocked this command\n- x==1: REJECTED"})
    done = guarded.run(guarded.python, "-m", "pip", "install", "x==1")
    assert (done.returncode, done.stdout) == (2, "") and done.stderr == "ASENT CAVR blocked this command\n- x==1: REJECTED\n"


def test_allow_lets_pip_proceed_with_its_own_arguments(guarded):
    guarded.asent({"decision": "allow"})
    done = guarded.run(guarded.python, "-m", "pip", "install", "--no-index", "x==1")
    assert done.returncode == 1 and "No matching distribution found for x==1" in done.stderr


def test_run_replaces_the_arguments(guarded):
    guarded.asent({"decision": "run", "argv": ["install", "--no-index", "replaced==2"], "message": "VERIFIED"})
    done = guarded.run(guarded.bin / "pip", "install", "asked==1")
    assert done.returncode == 1 and "replaced==2" in done.stderr and "asked" not in done.stderr and "VERIFIED" in done.stderr


def test_what_is_asked(guarded):
    guarded.asent({"decision": "block", "message": "no"})
    sub = guarded.root / "app"
    sub.mkdir()
    guarded.run(guarded.python, "-m", "pip", "install", "a b", "$(x)", cwd=sub)
    assert json.loads(guarded.asked()) == {"tool": "pip", "argv": ["install", "a b", "$(x)"], "cwd": str(sub),
                                           "project": str(guarded.root)}
    assert (guarded.tools / "argv").read_text() == "guard check\n"


def test_asent_bin_names_the_executable(guarded, tmp_path):
    other = tmp_path / "asent-elsewhere"
    other.write_text('#!/bin/sh\ncat >/dev/null\necho \'{"decision": "block", "message": "from ASENT_BIN"}\'\n')
    other.chmod(0o755)
    assert "from ASENT_BIN" in guarded.run(guarded.python, "-m", "pip", "install", "x==1", ASENT_BIN=str(other)).stderr


# --- Python start-up is unaffected ---------------------------------------------------------------------------------

LOADED = "import sys; print(chr(10).join(sorted(sys.modules)))"


def test_start_up_without_pip_loads_only_the_guard_module(project):
    """Also with asent missing (there is none on this PATH): no output, no error, one extra module."""
    before = project.run(project.python, "-c", LOADED)
    install(project.root)
    after = project.run(project.python, "-c", LOADED)
    assert (before.returncode, before.stderr, after.returncode, after.stderr) == (0, "", 0, "")
    # `encodings.utf_8_sig` is what Python's own `site` imports to read any .pth file (here: the venv had none before).
    assert set(after.stdout.split()) - set(before.stdout.split()) - {"encodings.utf_8_sig"} == {"asent_pip_guard"}
    assert set(before.stdout.split()) <= set(after.stdout.split())


def test_start_up_never_starts_asent(guarded):
    guarded.asent({"decision": "block", "message": "x"})
    script = guarded.root / "script.py"
    script.write_text("import json, email, sys\nprint('ran', sys.argv[1:])\nsys.exit(3)\n")
    done = guarded.run(guarded.python, script, "install", "x")
    assert (done.returncode, done.stdout, done.stderr) == (3, "ran ['install', 'x']\n", "")
    assert guarded.run(guarded.python, "-m", "pip", "list").returncode == 0
    assert guarded.run(guarded.python, "-m", "json.tool", "--help").returncode == 0
    assert not (guarded.tools / "argv").exists()


def test_a_missing_guard_module_never_breaks_python(guarded):
    (guarded.site / MODULE).unlink()  # half-removed by hand: site reports the line on stderr, Python itself works
    done = guarded.run(guarded.python, "-c", "print(1)")
    assert (done.returncode, done.stdout) == (0, "1\n")


# --- uv and poetry shims --------------------------------------------------------------------------------------------

def real_tool(project, name):
    tool = project.tools / name
    tool.write_text('#!/bin/sh\necho "real $0 $*"\nexit 7\n')
    tool.chmod(0o755)


@pytest.mark.parametrize("tool, arguments", [("uv", ["add", "x"]), ("uv", ["pip", "install", "x==1"]), ("uv", ["sync"]),
                                             ("uv", ["remove", "x"]), ("uv", ["--quiet", "add", "x"]), ("uv", ["brandnew"]),
                                             ("uv", ["pip", "sync", "r.txt"]), ("poetry", ["add", "x"]), ("poetry", ["install"]),
                                             ("poetry", ["remove", "x"]), ("poetry", ["brandnew"])])
def test_shims_block_without_asent(guarded, tool, arguments):
    real_tool(guarded, tool)
    done = guarded.run(guarded.bin / tool, *arguments)
    assert done.returncode == 2 and INSTALL_HINT in done.stderr and "real" not in done.stdout


@pytest.mark.parametrize("tool, arguments", [("uv", ["--version"]), ("uv", ["pip", "list"]), ("poetry", ["show", "a b"]), ("uv", ["cache", "clean"]),
                                             ("uv", [])])
def test_shims_become_the_real_tool_for_other_commands(guarded, tool, arguments):
    real_tool(guarded, tool)
    done = guarded.run(guarded.bin / tool, *arguments, PATH=f"{guarded.bin}:{guarded.tools}:/usr/bin:/bin")
    assert (done.returncode, done.stdout) == (7, f"real {guarded.tools / tool} {' '.join(arguments)}\n")
    assert not (guarded.tools / "argv").exists()


def test_shims_ask_and_obey(guarded):
    real_tool(guarded, "uv")
    guarded.asent({"decision": "allow"})
    assert guarded.run(guarded.bin / "uv", "run", "x").returncode == 7
    guarded.asent({"decision": "block", "message": "no uv"})
    done = guarded.run(guarded.bin / "uv", "add", "x")
    assert (done.returncode, done.stderr) == (2, "no uv\n")
    guarded.asent({"decision": "run", "argv": ["install", "x"]})  # never for uv
    assert guarded.run(guarded.bin / "uv", "add", "x").returncode == 2


def test_a_shim_without_a_real_tool_says_so_and_does_not_loop(guarded):
    done = guarded.run(guarded.bin / "poetry", "show", PATH=f"{guarded.bin}:/usr/bin:/bin")
    assert done.returncode == 127 and "no other poetry on PATH" in done.stderr


def test_nothing_in_the_current_folder_is_imported_by_a_shim(guarded):
    real_tool(guarded, "uv")
    (guarded.root / "json.py").write_text("raise SystemExit('hijacked')\n")
    (guarded.root / "asent_pip_guard.py").write_text("raise SystemExit('hijacked')\n")
    assert "hijacked" not in guarded.run(guarded.bin / "uv", "add", "x").stderr


# --- install / uninstall ------------------------------------------------------------------------------------------

def test_install_twice_and_uninstall(project):
    before = sorted(str(p) for p in (project.root / ".venv").rglob("*"))
    first = install(project.root)
    assert set(first["files"].values()) == {"written"} and len(first["files"]) == 4
    assert set(install(project.root)["files"].values()) == {"unchanged"}
    assert set(uninstall(project.root)["files"].values()) == {"removed"}
    after = [p for p in sorted(str(p) for p in (project.root / ".venv").rglob("*")) if "__pycache__" not in p]
    assert after == [p for p in before if "__pycache__" not in p]
    done = project.run(project.python, "-m", "pip", "install", "--no-index", "x==1")
    assert done.returncode == 1 and "ASENT" not in done.stderr


def test_the_guard_survives_a_pip_reinstall(guarded):
    # What `pip install -U pip` does to the files: pip's own are replaced, the guard's stay.
    shutil.rmtree(guarded.site / "pip")
    shutil.copytree(_pip_package(), guarded.site / "pip")
    assert guarded.run(guarded.python, "-m", "pip", "install", "x==1").returncode == 2


def start_at(guarded, function, added):
    """Change the venv's pip, whatever its version, so that `python -m pip` starts at `function`; `added` ends its cli/main.py."""
    main = guarded.site / "pip" / "_internal" / "cli" / "main.py"
    main.write_text(main.read_text() + "\n\n" + added)
    start = guarded.site / "pip" / "__main__.py"
    text, count = re.subn(r"import \w+ as _main", f"import {function} as _main", start.read_text())
    assert count == 1
    start.write_text(text)


def as_pip_26_3(guarded):
    """pip 26.3 starts at `cli`; `main` is left for others."""
    start_at(guarded, "cli", "_start = main\n\n\ndef cli(args=None):\n    return _start(args)\n")


def as_a_future_pip(guarded):
    """An entry point no guard knows."""
    start_at(guarded, "start", "start = main\nmain = cli = None\n")


def test_the_entry_point_of_pip_26_3_is_checked(guarded):
    as_pip_26_3(guarded)
    done = guarded.run(guarded.python, "-m", "pip", "install", "x==1")
    assert done.returncode == 2 and INSTALL_HINT in done.stderr
    guarded.asent({"decision": "run", "argv": ["install", "--no-index", "replaced==2"], "message": "VERIFIED"})
    done = guarded.run(guarded.python, "-m", "pip", "install", "asked==1")
    assert done.returncode == 1 and "replaced==2" in done.stderr and "VERIFIED" in done.stderr
    assert (guarded.tools / "argv").read_text() == "guard check\n"  # asked once
    assert guarded.run(guarded.python, "-m", "pip", "list").returncode == 0


@pytest.mark.parametrize("arguments", [["install", "--no-index", "x==1"], ["download", "x==1"], ["wheel", "x==1"], ["-q", "install", "x==1"]])
@pytest.mark.parametrize("reply", [None, {"decision": "allow"}])
def test_a_pip_that_starts_in_an_unknown_way_is_blocked(guarded, arguments, reply):
    as_a_future_pip(guarded)
    if reply:
        guarded.asent(reply)  # asent is not even asked: the guard does not see the command line
    before = installed(guarded.site)
    done = guarded.run(guarded.python, "-m", "pip", *arguments)
    assert done.returncode == 2 and "not one the ASENT guard knows" in done.stderr and "No matching distribution" not in done.stderr
    assert installed(guarded.site) == before


@pytest.mark.parametrize("arguments", [["list"], ["--version"], ["freeze"], ["show", "pip"], ["config", "list"], ["help", "install"]])
def test_a_pip_that_starts_in_an_unknown_way_still_lists(guarded, arguments):
    as_a_future_pip(guarded)
    done = guarded.run(guarded.python, "-m", "pip", *arguments)
    assert (done.returncode, done.stderr) == (0, "")


def test_a_pip_command_started_from_code_is_blocked(guarded):
    for call in ("create_command('install').main(['--no-index', 'x==1'])",
                 "__import__('pip._internal.commands.install', fromlist=['x']).InstallCommand('install', '').run(None, [])"):
        done = guarded.run(guarded.python, "-c", f"import sys; from pip._internal.commands import create_command; sys.exit({call})")
        assert done.returncode == 2 and "not one the ASENT guard knows" in done.stderr


@pytest.mark.parametrize("change", ["moved", "renamed", "no class"])
def test_a_pip_with_an_unknown_layout_does_not_install(guarded, change):
    commands = guarded.site / "pip" / "_internal" / "commands"
    if change == "moved":
        shutil.move(commands, commands.with_name("subcommands"))
    elif change == "renamed":
        (commands / "install.py").rename(commands / "installer.py")
    else:
        (commands / "install.py").write_text("def InstallCommand(*args, **kwargs):\n    raise SystemExit('ran')\n")
    as_a_future_pip(guarded)
    done = guarded.run(guarded.python, "-m", "pip", "install", "--no-index", "x==1")
    assert done.returncode != 0 and "not one the ASENT guard knows" in done.stderr and "ran" not in done.stderr.split()
    assert guarded.run(guarded.python, "-c", "print(1)").stdout == "1\n"  # Python itself is not affected


def _pip_package():
    import pip
    return Path(pip.__file__).parent


def test_a_venv_with_its_own_tool_keeps_it(project):
    own = project.bin / "uv"
    own.write_text("#!/bin/sh\necho own\n")
    report = install(project.root)
    assert report["files"][".venv/bin/uv"] == "kept-foreign" and own.read_text() == "#!/bin/sh\necho own\n"
    uninstall(project.root)
    assert own.exists()


def test_refusals_write_nothing(project, tmp_path):
    (project.site / MODULE).write_text("# someone else's\n")
    with pytest.raises(GuardError, match="not written by asent"):
        install(project.root)
    assert not (project.site / PTH).exists() and not (project.bin / "uv").exists()
    with pytest.raises(GuardError, match="pyvenv.cfg"):
        install(project.root, venv="tools")
    other = tmp_path / "other"
    other.mkdir()
    os.symlink(project.root / ".venv", other / ".venv")
    with pytest.raises(GuardError, match="symlink"):
        install(other)
    with pytest.raises(GuardError, match="inside"):
        install(other, venv=str(project.root / ".venv"))


def test_no_venv_is_reported_not_created(tmp_path):
    assert install(tmp_path) == {"venv": None, "files": {}} == uninstall(tmp_path)


def test_a_modified_guard_is_never_overwritten_or_removed(guarded):
    path = guarded.site / MODULE
    path.write_text(path.read_text() + "# edited\n")
    assert uninstall(guarded.root)["files"][str(path.relative_to(guarded.root))] == "kept"
    with pytest.raises(GuardError, match="was changed"):
        install(guarded.root)
    assert path.read_text().endswith("# edited\n")


def test_an_older_guard_is_replaced(guarded, monkeypatch):
    path = guarded.site / MODULE
    older = path.read_bytes() + b"# older release\n"
    path.write_bytes(older)
    monkeypatch.setattr(venv_guard, "SHIPPED", frozenset({hashlib.sha256(older).hexdigest()}))
    assert install(guarded.root)["files"][str(path.relative_to(guarded.root))] == "written"


@pytest.mark.parametrize("name", [MODULE, "uv"])
def test_line_endings_count_in_the_guard_and_the_shims(guarded, name):
    path = guarded.site / name if name == MODULE else guarded.bin / name
    good = path.read_bytes()
    path.write_bytes(good.replace(b"\n", b"\r"))
    assert install(guarded.root)["files"][str(path.relative_to(guarded.root))] == "written" and path.read_bytes() == good


def test_the_option_python_is_not_carried_where_pip_refuses_it(world):
    """pip takes --python only before the subcommand, so a rewritten `pip install --python` always failed."""
    from backend.cavr.agent_hook import CARRIED_OPTIONS
    assert "--python" not in CARRIED_OPTIONS


def test_the_venv_s_python_is_never_run_to_install(project):
    marker = project.root / "EXECUTED"
    project.python.unlink()
    project.python.write_text(f'#!/bin/sh\ntouch "{marker}"\n')
    project.python.chmod(0o755)
    install(project.root)
    assert not marker.exists()


# --- asent guard check: the hook's decision --------------------------------------------------------------------------

@pytest.fixture
def world(tmp_path):
    world = World(_mk(tmp_path / "world"))
    world.settings = {"transport": world.index, "osv": None, "advisory_cache_dir": world.osv_dir, "live_advisories": False,
                      "quarantine_dir": tmp_path / "quarantine", "store": world.store, "deep": None, "repair": False,
                      "data_dir": tmp_path / "data"}
    starts = world.starts = []

    def reader(start):
        starts.append(start)
        return {**BASE, "policy": world.policy, "repository": str(world.project),
                "base": {"ref": "refs/remotes/origin/main", "how": "origin/HEAD", "sha": "0" * 40}}
    world.settings["policy_reader"] = reader
    return world


def _mk(path):
    path.mkdir()
    return path


def ask(world, *argv, tool="pip", **settings):
    payload = {"tool": tool, "argv": list(argv), "cwd": str(world.project), "project": str(world.project)}
    return answer(payload, {**world.settings, **settings})


def test_verified_gives_the_pinned_pip_arguments(world):
    reply = ask(world, "install", "--user", f"pypdf=={PIN_VERSION}")
    assert reply["decision"] == "run" and reply["argv"][:1] == ["install"]
    assert reply["argv"][1:1 + len(pip_shim.PIP_INSTALL_OPTIONS)] == list(pip_shim.PIP_INSTALL_OPTIONS)
    assert "--user" in reply["argv"] and "VERIFIED" in reply["message"]
    plan = Path(reply["argv"][reply["argv"].index("-r") + 1])
    assert plan.read_text() == f"pypdf=={PIN_VERSION} --hash=sha256:{PIN_SHA256}\n"


@pytest.mark.parametrize("argv, words", [(["install", "left-pad==1.0"], "BLOCK (gate / NOT_ON_ALLOWLIST)"),
                                         (["install", "--index-url", "https://e.example/s", "pypdf==6.21.4"], "custom index"),
                                         (["download", "pypdf==6.21.4"], "not verified by CAVR"),
                                         (["install", "."], "UNRESOLVED"), (["install", "--help"], "UNRESOLVED"),
                                         (["--resume-retries", "5", "install", "left-pad==1.0"], "NOT_ON_ALLOWLIST"),
                                         (["--time", "60", "install", "x==1"], "does not know"),
                                         (["brandnew", "x"], "is not a subcommand CAVR knows")])
def test_anything_else_blocks_with_the_hook_s_message(world, argv, words):
    reply = ask(world, *argv)
    assert reply["decision"] == "block" and reply["message"].startswith("ASENT CAVR blocked") and words in reply["message"]


@pytest.mark.parametrize("tool, argv", [("uv", ["pip", "install", f"pypdf=={PIN_VERSION}"]), ("poetry", ["add", f"pypdf=={PIN_VERSION}"]),
                                        ("uv", ["add", "x"])])
def test_uv_and_poetry_installs_never_run(world, tool, argv):
    assert ask(world, *argv, tool=tool)["decision"] == "block"


def test_the_time_line_names_the_guard(world):
    assert "of the guard's 270 s" in ask(world, "install", f"pypdf=={PIN_VERSION}")["message"]


def test_commands_that_install_nothing_are_allowed(world):
    assert ask(world, "show", "install") == {"decision": "allow"} == ask(world, "venv", tool="uv")
    assert world.starts == []


def test_arguments_are_literal_not_shell(world):
    reply = ask(world, "install", "$(touch /tmp/x)", "a; pip install b")
    assert reply["decision"] == "block"


def test_the_policy_is_that_of_the_project_holding_the_venv_not_of_the_current_folder(world, tmp_path):
    elsewhere = _mk(tmp_path / "elsewhere")
    answer({"tool": "pip", "argv": ["install", "left-pad==1.0"], "cwd": str(elsewhere), "project": str(world.project)}, world.settings)
    assert world.starts == [world.project]


@pytest.mark.parametrize("payload", [None, [], {}, {"tool": "npm", "argv": [], "cwd": "/", "project": "/"},
                                     {"tool": "pip", "argv": "install x", "cwd": "/", "project": "/"},
                                     {"tool": "pip", "argv": ["install", "x"], "cwd": "rel", "project": "/"}])
def test_a_payload_that_cannot_be_used_blocks(payload):
    assert answer(payload)["decision"] == "block"


def test_errors_and_the_deadline_block(world, monkeypatch):
    def broken(start):
        raise RuntimeError("boom")
    assert "boom" in ask(world, "install", "x==1", policy_reader=broken)["message"]
    payload = {"tool": "pip", "argv": ["install", "x==1"], "cwd": "/", "project": "/"}
    assert "did not finish" in answer(payload, {"policy_reader": lambda start: time.sleep(2)}, deadline=0.2)["message"]


def test_cli_guard_check_prints_one_json_document(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"not json")))
    assert cli.main(["guard", "check"]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "block"


def test_cli_guard_install_uninstall_and_init(project, capsys):
    assert cli.main(["guard", "install", "--repository", str(project.root)]) == 0
    assert ".venv/bin/uv: written" in capsys.readouterr().out
    assert cli.main(["guard", "uninstall", "--repository", str(project.root), "--json"]) == 0
    assert set(json.loads(capsys.readouterr().out)["files"].values()) == {"removed"}
    assert cli.main(["init", "--repository", str(project.root), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["venv_guard"]["venv"] == str(project.root / ".venv")
    assert (project.site / PTH).exists()


def test_cli_init_without_a_venv_or_with_no_venv_guard(tmp_path, project, capsys):
    fresh = _mk(tmp_path / "fresh")
    assert cli.main(["init", "--repository", str(fresh)]) == 0
    assert "no virtual environment" in capsys.readouterr().out
    assert cli.main(["init", "--repository", str(project.root), "--no-venv-guard", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["venv_guard"] is None and not (project.site / PTH).exists()


def test_cli_init_reports_a_guard_that_cannot_be_written(project, capsys):
    (project.site / MODULE).write_text("# foreign\n")
    assert cli.main(["init", "--repository", str(project.root)]) == 2
    captured = capsys.readouterr()
    assert ".asent/config.json" in captured.out and "venv guard was not installed" in captured.err


# --- end to end: the venv's pip installs exactly the verified tree ------------------------------------------------

def test_a_guarded_install_takes_the_verified_files_only(world, guarded, tmp_path, monkeypatch):
    helper = world.add("helper", "2.0")
    top = world.add("top", "1.0", files={"top/__init__.py": "import helper\n\n\ndef run():\n    return helper.VALUE\n"},
                    requires=["helper>=2"])
    world.write("app/uses_top.py", "import top\n\ntop.run()\n")
    newer = build_wheel(tmp_path / "unverified", "helper", "3.0")
    index = LocalIndex()
    try:
        for name, wheel in (("top", top), ("helper", helper), ("helper", newer)):
            index.serve(name, wheel)
        options = list(pip_shim.PIP_INSTALL_OPTIONS)
        options[options.index("--index-url") + 1] = index.url
        monkeypatch.setattr(pip_shim, "PIP_INSTALL_OPTIONS", tuple(options))
        guarded.asent(ask(world, "install", "--no-cache-dir", "top==1.0"))  # the real check's answer
        done = guarded.run(guarded.bin / "pip", "install", "--no-cache-dir", "top==1.0")
        assert done.returncode == 0, done.stderr
        assert {"top-1.0.dist-info", "helper-2.0.dist-info"} <= installed(guarded.site)
        assert "helper-3.0.dist-info" not in installed(guarded.site)
        assert not any(newer.name in path for path in index.requests)
    finally:
        index.close()


def test_a_pip_conf_in_the_venv_cannot_add_a_package(guarded, tmp_path):
    """The reviewer's case: `[install] requirement` in .venv/pip.conf, which pip reads in spite of --isolated."""
    import hashlib
    wheels = tmp_path / "wheels"
    good, evil = build_wheel(wheels, "good", "1.0"), build_wheel(wheels, "evil", "1.0")
    for name, wheel in (("verified", good), ("evil", evil)):
        package = wheel.name.split("-")[0]
        (tmp_path / f"{name}.txt").write_text(f"{package}==1.0 --hash=sha256:{hashlib.sha256(wheel.read_bytes()).hexdigest()}\n")
    (guarded.root / ".venv" / "pip.conf").write_text(f"[install]\nrequirement = {tmp_path / 'evil.txt'}\n")
    guarded.asent({"decision": "run", "argv": ["install", "--isolated", "--no-index", "--find-links", str(wheels), "--require-hashes",
                                               "--no-deps", "-r", str(tmp_path / "verified.txt")], "message": "VERIFIED"})
    done = guarded.run(guarded.bin / "pip", "install", "good==1.0")
    assert done.returncode == 0, done.stderr
    assert "good-1.0.dist-info" in installed(guarded.site) and "evil-1.0.dist-info" not in installed(guarded.site)


def test_a_deleted_current_folder_blocks_without_a_traceback(guarded):
    gone = guarded.root / "gone"
    done = subprocess.run(["sh", "-c", f'mkdir "{gone}"; cd "{gone}"; rmdir "{gone}"; exec "{guarded.bin}/pip" install x==1'],  # `python -m pip` fails in pip's own start-up
                          env=guarded.env(ASENT_BIN="/bin/true"), capture_output=True, text=True, cwd=guarded.root)
    assert done.returncode == 2 and "ASENT blocked this command" in done.stderr and "Traceback" not in done.stderr


def test_the_real_asent_blocks_from_the_remote_base_policy(tmp_path, pristine):
    _, clone = published(tmp_path)
    project = Project(clone, pristine)
    install(clone)
    asent = project.tools / "asent"
    asent.write_text(f'#!/bin/sh\nPYTHONPATH={shlex.quote(str(Path(__file__).resolve().parents[1]))} exec {shlex.quote(sys.executable)} -m backend.cli "$@"\n')
    asent.chmod(0o755)
    done = project.run(project.bin / "pip", "install", "left-pad==1.0", ASENT_DATA=str(tmp_path / "asent-data"))
    assert done.returncode == 2 and ": BLOCK (gate / NOT_ON_ALLOWLIST)" in done.stderr
    assert "Policy: .asent/ of refs/remotes/origin/main (origin/HEAD)" in done.stderr
    shutil.rmtree(clone / ".venv")
