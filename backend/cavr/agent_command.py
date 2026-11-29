"""C1 capture for AI coding agents: find the package installs in one shell command line.

`parse_command(text, cwd) -> list[Install]` reads the command an agent gives its shell tool (Claude Code's Bash
tool, see `agent_hook`). It never runs anything. An empty list means "no install": the command passes untouched.
Each `Install` is one of three things:

    verifiable and rewritable   problem None, no_rewrite None, span set: a plain `pip install ...` in the
                                top-level command; `agent_hook` verifies `pip_argv` and, when VERIFIED, replaces
                                the text at `span` with the hash-pinned install of exactly the verified tree
    verifiable, not rewritable  problem None, no_rewrite set: an install CAVR can verify but whose text cannot be
                                replaced (inside `bash -c`, `$(...)`, a loop or `( )`; uv, pipx, poetry); it is
                                verified so the agent gets the verdict, and blocked even when VERIFIED
    blocked                     problem set: a form that cannot be verified at all (computed arguments, an
                                unknown directory, an installer CAVR does not support, a command it cannot read)

How the text is read (POSIX shell rules, the parts an install can hide in):

- Quotes and backslashes are removed as the shell removes them, so `p''ip install x` is `pip install x`.
- The line is split at `&&`, `||`, `;`, `|`, `&`, newlines and parentheses into simple commands. Redirections and
  their targets are taken out; a here-document's body is data, except when it is fed to a shell.
- In front of the program: reserved words (`if`, `then`, `do`, `{`, ...), `NAME=value` assignments and wrappers
  (`sudo`, `env`, `command`, `exec`, `time`, `timeout`, `nice`, ... in `WRAPPERS`, with the options each one has) are
  skipped. A wrapper option that is not listed blocks when the command names an installer: the next word may be its
  value or the program. `xargs`, `find` and `watch` take their command from elsewhere: if an installer is named after
  them, the command is blocked.
- Programs that run another program (`poetry run`, `conda run`, `docker exec`, `flock`, ... in `RUNNERS`) are
  searched for an installer program among their arguments; an install found there is not rewritable. `su -c`,
  `runuser -c` and `script -c` strings are read again.
- Any other program this module does not know blocks when its arguments name an installer and, after it, an install
  word (`chronic pip install x`, `trap "pip install x" EXIT`), except `DATA_PROGRAMS` (`echo`, `grep`, `git commit`, ...).
- An installer's subcommand passes only when it is known to install nothing (`PIP_HARMLESS`, `UV_HARMLESS`, ...); one
  this module does not know is blocked, and so is any pip command after an option it does not know.
- A computed subcommand or module (`pip $SUB`, `python -m $M install`) blocks, and so does a shell that reads its
  commands from a pipe or `-s` (`echo 'pip install x' | sh`) when the command line names an installer, and a computed
  program (`$P $S x`) when an earlier assignment names one. A glob or brace expansion counts as computed.
- `bash -c STRING`, `sh -c STRING`, `eval ...`, `$(...)`, backticks, `<(...)`, those inside `${...}`, `$((...))` and an
  unquoted here-document, and a here-document fed to a shell are read again, up to `MAX_DEPTH` levels; installs found
  there are not rewritable.
- `cd DIR` (a literal directory) followed by `&&`, `;` or a newline, or by `|| exit` and then one of those,
  changes the directory of the commands after it (`|| return` does not stop a command line outside a function). Any other `cd`, `pushd` or `popd` makes it unknown; an
  install after that is blocked.
- `NAME=value` with an installer variable (`PIP_*`, `UV_*`, ...) in front of an install, or exported earlier in
  the same command, blocks it: such a variable can change the index or the options the install uses.

Not seen (documented limitations): installs made by code the agent writes and runs (`python -c`, a script, a
script piped to a shell that names no installer), aliases and functions defined outside this command, a program name
computed from something other than this command (a file, an environment variable) with computed arguments, `ssh host
pip install` (it runs elsewhere and passes), `DATA_PROGRAMS` made to run something by their own options, and
installers this module does not name.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from backend.cavr.capture import PIP_PROGRAM, PYTHON_PROGRAM

MAX_DEPTH = 4  # levels of `bash -c` / `eval` / `$(...)` read again; deeper is blocked

# What a computed or unreadable command is searched for (quotes and backslashes removed first). `-mpip` counts too.
INSTALLER = (r"(?<![\w.-])(?:-[A-Za-z]*m)?(pip[0-9.]*t?|pipx|uvx?|poetry|pipenv|pdm|conda|mamba|micromamba|easy_install"
             r"|pip-sync|pip-review|rye|hatch|pixi|piptools)(\.exe)?")
INSTALLER_WORD = re.compile(INSTALLER + r"(?![\w-])", re.IGNORECASE)
INSTALL_WORDS = {"install", "add", "sync", "inject", "download", "wheel"}
# An installer named with an install word after it, or an installer whose every use installs.
NAMED_INSTALL = re.compile(INSTALLER + r"(?=[\s,;]|$).*?(?<![\w-])(install|add|sync|inject|download|wheel|lock|update|upgrade"
                           r"|create|remove|tool)(?![\w-])"
                           r"|(?<![\w.-])(uvx?|easy_install|pip-sync|pip-review)(\.exe)?\s+\S", re.IGNORECASE | re.DOTALL)
ASSIGNMENT = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)(?:\[.*?\])?\+?=", re.DOTALL)
INSTALLER_ENV = re.compile(r"^(PIP|UV|PIPX|POETRY|PDM|CONDA)_")
HARMLESS_ENV = {"PIP_DISABLE_PIP_VERSION_CHECK", "PIP_NO_INPUT", "PIP_NO_COLOR", "PIP_PROGRESS_BAR", "PIP_QUIET",
                "PIP_VERBOSE", "PIP_NO_CACHE_DIR", "PIP_ROOT_USER_ACTION", "PIP_REQUIRE_VIRTUALENV",
                "PIP_BREAK_SYSTEM_PACKAGES", "UV_NO_PROGRESS", "UV_QUIET"}

OPERATORS = ("&&", "||", ";;&", ";;", ";&", "|&", "&>>", "&>", ">>", "<<<", "<<-", "<<", "<>", ">&", "<&", ">|",
             ";", "&", "|", "(", ")", "<", ">")
REDIRECTS = {"<", ">", ">>", "<<", "<<-", "<<<", "<>", ">&", "<&", ">|", "&>", "&>>"}
HEREDOCS = {"<<", "<<-"}
SEQUENCING = {"&&", ";", "\n", None}  # after `cd DIR`, these keep the new directory for the next command
SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "mksh", "ash"}
OPENING = {"if", "while", "until", "for", "select", "case"}
CLOSING = {"fi", "done", "esac"}
MIDDLE = {"then", "else", "elif", "do", "!", "coproc"}
HEADERS = {"for", "select", "case"}  # the rest of such a segment is not a command
FEEDERS = {"xargs", "parallel", "find", "watch"}
# Programs that run another program given in their arguments: name -> subcommands that do it (None: every use).
RUNNERS = {"poetry": {"run"}, "pipenv": {"run"}, "pdm": {"run"}, "rye": {"run"}, "hatch": {"run"},
           "conda": {"run"}, "mamba": {"run"}, "micromamba": {"run"}, "pyenv": {"exec"}, "asdf": {"exec"},
           "mise": {"exec", "x"}, "direnv": {"exec"}, "docker": {"exec", "run"}, "podman": {"exec", "run"},
           "tox": {"exec", "run"}, "flock": None, "ionice": None, "chrt": None, "taskset": None, "unshare": None,
           "nsenter": None, "firejail": None, "xvfb-run": None, "dbus-run-session": None, "strace": None,
           "ltrace": None, "catchsegv": None}
RUNNERS.update({"runuser": None, "script": None})  # `runuser -u app -- CMD`, BSD `script -q FILE CMD`
STRING_RUNNERS = {"su", "runuser", "script", "flock"}  # run the string given with -c / --command / --session-command
# A runner's command that is one of these is not an install: the scan of its arguments stops there.
STOP_PROGRAMS = {"echo", "printf", "git", "grep", "cat", "ls", "test", "true", "false", "make", "pytest", "npm",
                 "node", "tail", "head"}
DIRECT_RUNNERS = {"poetry", "pipenv", "pdm", "rye", "hatch", "pyenv"}  # the program comes right after `run` / `exec`
# Programs for which a word is only text: `grep "pip install" docs` runs nothing. Any other program this module does
# not know that is given an install in its arguments (`chronic pip install x`, `trap "pip install x" EXIT`) is blocked.
DATA_PROGRAMS = {"echo", "printf", "grep", "egrep", "fgrep", "rg", "cat", "ls", "test", "[", "[[", "true", "false", ":", "head",
                 "tail", "wc", "uniq", "cut", "tr", "diff", "which", "type", "whereis", "touch", "mkdir", "cp", "mv", "rm",
                 "tee", "read", "mapfile", "jq", "curl", "pytest", "ssh", "scp", "asent", "return", "set", "unset", "apt", "apt-get", "brew"}
STDIN_RUNNERS = {"at", "batch", "crontab"}  # they run what they read
STARTUP_VARIABLES = {"BASH_ENV", "ENV", "PROMPT_COMMAND"}
GIT_DATA = {"commit", "log", "tag", "show", "status", "add", "notes", "stash", "branch", "checkout", "switch", "merge",
            "diff", "blame"}
GH_DATA = {"pr", "issue", "release", "search"}


@dataclass(frozen=True)
class _Options:
    """The options of a wrapper in front of a program. One that is not listed here makes the command unreadable."""
    flags: str = ""                        # short options without a value
    values: str = ""                       # short options with one
    long_flags: frozenset = frozenset()    # an attached `=value` is allowed
    long_values: frozenset = frozenset()


WRAPPERS = {
    "sudo": _Options("ABbEHknPS", "ugpCTUrt", frozenset({"--preserve-env", "--set-home", "--non-interactive", "--stdin",
                     "--background", "--askpass", "--reset-timestamp"}), frozenset({"--user", "--group", "--prompt", "--other-user"})),
    "doas": _Options("n", "uC"),
    "env": _Options("i0v", "uC", frozenset({"--ignore-environment", "--null", "--debug"}), frozenset({"--unset", "--chdir"})),
    "command": _Options("pvV"), "builtin": _Options(), "exec": _Options("cl", "a"), "nohup": _Options(),
    "setsid": _Options("cfw", "", frozenset({"--ctty", "--fork", "--wait"})),
    "time": _Options("pvaqV", "fo", frozenset({"--portability", "--verbose", "--append", "--quiet"}), frozenset({"--format", "--output"})),
    "nice": _Options("", "n", frozenset(), frozenset({"--adjustment"})),
    "timeout": _Options("v", "sk", frozenset({"--foreground", "--preserve-status", "--verbose"}), frozenset({"--signal", "--kill-after"})),
    "stdbuf": _Options("", "ioe", frozenset(), frozenset({"--input", "--output", "--error"})),
    "busybox": _Options(), "toybox": _Options(),
}
SHELL_LETTERS = set("abcefhiklmnoprstuvxBCDEHIOPT")
SHELL_LONG_FLAGS = {"--login", "--norc", "--noprofile", "--posix", "--restricted", "--verbose", "--noediting", "--debugger",
                    "--help", "--version"}
SHELL_LONG_VALUES = {"--rcfile", "--init-file"}

PIP_GLOBAL_VALUES = {"--log", "--log-file", "--local-log", "--proxy", "--retries", "--timeout", "--exists-action",
                     "--trusted-host", "--cert", "--client-cert", "--cache-dir", "--python", "--keyring-provider",
                     "--use-feature", "--use-deprecated", "--resume-retries", "--default-timeout"}
PIP_GLOBAL_FLAGS = {"--help", "--debug", "--isolated", "--require-virtualenv", "--require-venv", "--verbose", "--version", "--quiet",
                    "--no-input", "--no-cache-dir", "--disable-pip-version-check", "--no-color", "--no-python-version-warning"}
PIP_SHORT_FLAGS = re.compile(r"-[hvVq]+")
# Subcommands known to install nothing. Anything else (also one this list does not know yet) is not passed.
PIP_HARMLESS = {"uninstall", "freeze", "inspect", "list", "show", "check", "config", "search", "cache", "index", "hash",
                "completion", "debug", "help"}
UNKNOWN_SUBCOMMAND = "is not a subcommand CAVR knows"
PIP_UNVERIFIED = {"download": "it can run a package's build code", "wheel": "it can run a package's build code",
                  "lock": "it resolves and can run a package's build code"}
UV_HARMLESS = {"cache", "python", "help", "init", "auth"}
UV_FROZEN_HARMLESS = {"export", "tree"}  # these lock first (which can run build code) unless --frozen is given
UV_PIP_HARMLESS = {"list", "show", "freeze", "check", "tree", "uninstall", "help"}
PIPX_FLAGS = {"--force", "-f", "--include-deps", "--quiet", "-q", "--verbose", "-v", "--global",
              "--system-site-packages", "--fetch-missing-python", "--include-apps"}
PIPX_VALUES = {"--suffix", "--python"}
PIPX_HARMLESS = {"list", "uninstall", "uninstall-all", "uninject", "ensurepath", "environment", "completions", "pin", "unpin", "help"}
POETRY_GLOBAL_FLAGS = {"-q", "--quiet", "-v", "-vv", "-vvv", "--verbose", "-n", "--no-interaction", "--ansi",
                       "--no-ansi", "--no-plugins", "--no-cache"}
POETRY_ADD_FLAGS = {"-D", "--dev", "--optional", "--allow-prereleases", "--dry-run", "--lock"} | POETRY_GLOBAL_FLAGS
POETRY_ADD_VALUES = {"-G", "--group", "-E", "--extras", "--python", "--platform", "--markers"}
POETRY_HARMLESS = {"about", "cache", "check", "config", "debug", "env", "export", "help", "init", "list", "new", "run", "search",
                   "shell", "show", "source", "version"}
OTHER_INSTALLERS = {  # program -> subcommands known to install nothing (None: every use is blocked)
    **{name: {"list", "info", "search", "config", "activate", "deactivate", "clean", "doctor", "compare", "notices", "init",
              "shell", "run", "help"} for name in ("conda", "mamba", "micromamba")},
    "pipenv": {"graph", "check", "audit", "scripts", "shell", "run", "verify", "requirements", "activate", "open"},
    "pdm": {"list", "show", "info", "search", "config", "run", "outdated", "venv", "cache", "completion", "init", "export"},
    "rye": {"list", "show", "config", "run", "version", "init"},
    "hatch": {"version", "config", "status", "clean", "help"},  # its `run`, `test`, `env` and `dep` install the project's dependencies
    "pixi": {"info", "search", "config", "help", "completion"},
    "easy_install": None, "pip-sync": None, "pip-review": None, "pip-compile": None, "uvx": None,
}
PYTHON_MODULES = {"pipenv": "pipenv", "pdm": "pdm", "hatch": "hatch", "conda": "conda", "rye": "rye", "easy_install": "easy_install",
                  "piptools": "pip-sync", "pip_review": "pip-review"}  # module of `python -m` -> its key above
# Options accepted in front of the subcommand: (without a value, with one). Any other one blocks: the next word may be its value.
COMMON_FLAGS = {"-h", "--help", "-V", "--version", "-q", "--quiet", "-v", "-vv", "-vvv", "--verbose", "--no-color"}
TOOL_OPTIONS = {
    "poetry": (POETRY_GLOBAL_FLAGS, {"-C", "--directory", "-P", "--project"}),
    "pipenv": ({"--bare", "--clear", "--venv", "--where", "--py"}, {"--python"}),
    "pdm": (set(), {"-c", "--config", "-p", "--project"}),
    "hatch": ({"--no-interactive"}, {"-e", "--env", "-p", "--project", "--data-dir", "--cache-dir", "--config"}),
    "mamba": (set(), {"-n", "--name", "-p", "--prefix", "-r", "--root-prefix", "--rc-file"}),
    "micromamba": (set(), {"-n", "--name", "-p", "--prefix", "-r", "--root-prefix", "--rc-file"}),
}
EXACT_VERSION = re.compile(r"\d+(\.\d+)*([a-zA-Z0-9.+!-]*)")
POETRY_AT = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?@(.+)$")

NOT_REWRITABLE_TOOL = ("{tool} installs through its own resolver, so CAVR cannot pin it to the verified files; "
                       "use `pip install name==version` (CAVR then runs the hash-pinned install), or ask the user")


@dataclass
class Install:
    """One install found in the command. See the module docstring for the three kinds."""
    tool: str                          # "pip", "uv pip", "pipx", "poetry", or the installer that was named
    raw: str                           # the simple command as written, for messages
    pip_argv: list[str] | None = None  # the pip-equivalent command the capture reads: ["pip", "install", ...]
    cwd: Path | None = None            # the directory it runs in; None when unknown
    span: tuple[int, int] | None = None   # program start .. last argument end in the top-level text
    program_text: str | None = None       # the program part as written ("pip", ".venv/bin/python -m pip")
    problem: str | None = None            # why it is blocked without being verified
    no_rewrite: str | None = None         # why a VERIFIED verdict still cannot let it run


class ParseError(ValueError):
    pass


@dataclass
class _Word:
    text: str
    start: int
    end: int
    literal: bool = True   # False when it holds an expansion ($VAR, $(...), backticks, ~, *, ?, {a,b}): its value is not known
    subs: list[str] = field(default_factory=list)  # bodies of $(...), `...`, <(...) inside it
    quoted: bool = False   # some of it was quoted
    brackets: bool = False  # an unquoted [...], which is a glob for a program name and an extra in `pkg[x]`

    @property
    def certain(self) -> bool:
        """The shell passes on exactly this one word."""
        return self.literal and not self.brackets


@dataclass
class _Op:
    value: str
    start: int
    end: int
    body: str | None = None  # a here-document's body
    subs: list[str] = field(default_factory=list)  # $(...) and backticks the shell runs in that body


def parse_command(text, cwd) -> list[Install]:
    """Every install in `text`, a command line run in directory `cwd`. Never raises."""
    if not isinstance(text, str):
        return [Install(tool="?", raw=repr(text)[:200], problem="the command is not text")]
    try:
        return _Parser().parse(text, Path(cwd), depth=0, nested=None)
    except Exception as exc:  # a fault in the parser must not let an install through unseen
        if mentions_installer(text):
            return [Install(tool="?", raw=text[:500], problem=f"the command could not be read: {type(exc).__name__}: {exc}")]
        return []


def mentions_installer(text: str) -> bool:
    """True when `text`, with quotes and backslashes removed, names a package installer anywhere."""
    return bool(INSTALLER_WORD.search(re.sub(r"['\"\\]", "", text)))


def names_install(text: str) -> bool:
    """True when `text` names a package installer and, after it, an install word (or an installer that only installs)."""
    return bool(NAMED_INSTALL.search(re.sub(r"['\"\\]", "", text)))


def rewrite_text(text: str, replacements) -> str:
    """`text` with each (span, new text) replaced. Spans must be set, inside `text` and not overlap."""
    ordered = sorted(replacements, key=lambda item: (item[0] or (-1, -1))[0])
    out, position = [], 0
    for span, new in ordered:
        if span is None:
            raise ValueError("an install without a span cannot be rewritten")
        start, end = span
        if not (position <= start <= end <= len(text)):
            raise ValueError(f"span {span} overlaps another one or lies outside the command")
        out += [text[position:start], new]
        position = end
    return "".join(out + [text[position:]])


# --- lexer --------------------------------------------------------------------------------------------------

class _Lexer:
    def __init__(self, text: str):
        self.text, self.i, self.tokens = text, 0, []
        self.pending: list[int] = []  # token indexes of here-document operators waiting for their bodies

    def run(self) -> list:
        text = self.text
        while self.i < len(text):
            c = text[self.i]
            if c in " \t":  # bash keeps a carriage return as part of a word
                self.i += 1
            elif c == "\\" and text.startswith("\n", self.i + 1):
                self.i += 2
            elif c == "#":
                end = text.find("\n", self.i)
                self.i = len(text) if end < 0 else end
            elif c == "\n":
                self.tokens.append(_Op("\n", self.i, self.i + 1))
                self.i += 1
                self._heredoc_bodies()
            elif c in "<>" and text.startswith("(", self.i + 1):
                self.tokens.append(self._word())
            else:
                op = next((op for op in OPERATORS if text.startswith(op, self.i)), None)
                if op:
                    self.tokens.append(_Op(op, self.i, self.i + len(op)))
                    if op in HEREDOCS:
                        self.pending.append(len(self.tokens) - 1)
                    self.i += len(op)
                else:
                    self.tokens.append(self._word())
        self._heredoc_bodies()
        return self.tokens

    def _heredoc_bodies(self):
        text = self.text
        for index in self.pending:
            op = self.tokens[index]
            target = self.tokens[index + 1] if index + 1 < len(self.tokens) else None
            if not isinstance(target, _Word):
                raise ParseError("a here-document has no delimiter")
            body, self.i, ended = self._heredoc(self.i, target.text, op.value == "<<-", target.quoted)
            if not ended and mentions_installer(body):
                raise ParseError("a here-document has no end")
            op.body = body
            if not target.quoted:
                op.subs = _Lexer(body).expansions(quoted=True)
        self.pending = []

    def _heredoc(self, position, delimiter, strip_tabs, quoted):
        """(body, index after the delimiter line, whether that line was found) of a here-document at `position`."""
        text, lines = self.text, []
        while position < len(text):
            end = text.find("\n", position)
            end = len(text) if end < 0 else end
            line = text[position:end]
            while not quoted and end < len(text) and (len(line) - len(line.rstrip("\\"))) % 2:  # `\` joins the next line
                start = end + 1
                end = text.find("\n", start)
                end = len(text) if end < 0 else end
                line = line[:-1] + text[start:end]
            position = end + 1
            if (line.lstrip("\t") if strip_tabs else line) == delimiter:
                return "\n".join(lines), position, True
            lines.append(line)
        return "\n".join(lines), position, False

    def _word(self) -> _Word:
        text, start = self.text, self.i
        word = _Word("", start, start)
        buf, bare = [], []  # bare: only the characters written without quotes
        while self.i < len(text):
            c = text[self.i]
            if c in " \t\n;&|()":
                break
            if c in "<>":
                if not text.startswith("(", self.i + 1):
                    break
                end = self._match_paren(self.i + 2)
                word.subs.append(text[self.i + 2:end])
                word.literal = False
                buf.append(text[self.i:end + 1])
                self.i = end + 1
            elif c == "'":
                end = text.find("'", self.i + 1)
                if end < 0:
                    raise ParseError("unterminated single quote")
                buf.append(text[self.i + 1:end])
                word.quoted = True
                self.i = end + 1
            elif c == '"':
                word.quoted = True
                self._double_quoted(word, buf)
            elif c == "\\":
                if text.startswith("\n", self.i + 1):
                    self.i += 2
                else:
                    word.quoted = True
                    buf.append(text[self.i + 1:self.i + 2])
                    self.i += 2
            elif c == "$":
                self._dollar(word, buf)
            elif c == "`":
                self._backtick(word, buf)
            else:
                if c == "~" and self.i == start:
                    word.literal = False
                buf.append(c)
                bare.append(c)
                self.i += 1
        written = "".join(bare)
        if re.search(r"[*?]|\{.*(,|\.\.).*\}", written, re.DOTALL):
            word.literal = False  # a glob or a brace expansion
        word.brackets = bool(re.search(r"\[.+\]", written, re.DOTALL))
        word.text, word.end = "".join(buf), self.i
        return word

    def _double_quoted(self, word, buf):
        text = self.text
        self.i += 1
        while self.i < len(text):
            c = text[self.i]
            if c == '"':
                self.i += 1
                return
            if c == "\\" and self.i + 1 < len(text):
                following = text[self.i + 1]
                if following in '$`"\\':
                    buf.append(following)
                elif following != "\n":
                    buf.append("\\" + following)
                self.i += 2
            elif c == "$":
                self._dollar(word, buf, quoted=True)
            elif c == "`":
                self._backtick(word, buf)
            else:
                buf.append(c)
                self.i += 1
        raise ParseError("unterminated double quote")

    def _dollar(self, word, buf, quoted=False):
        text, start = self.text, self.i
        following = text[self.i + 1:self.i + 2]
        if following == "(":  # also $((...)): as a command it holds the same $(...), and `$((cmd) | x)` is one
            end = self._match_paren(self.i + 2)
            word.subs.append(text[self.i + 2:end])
            self.i = end + 1
        elif following == "{":
            end = self._match_brace(self.i + 2, quoted)
            word.subs += _Lexer(text[self.i + 2:end]).expansions(quoted)
            self.i = end + 1
        elif following == "'" and not quoted:
            position = self.i + 2
            while position < len(text) and text[position] != "'":
                position += 2 if text[position] == "\\" else 1
            if position >= len(text):
                raise ParseError("unterminated $'")
            word.quoted, word.literal = True, False  # still "computed", but searched by what it says
            buf.append(ANSI_ESCAPE.sub(_ansi, text[self.i + 2:position]))
            self.i = position + 1
            return
        elif following == '"' and not quoted:
            self.i += 1  # $"..." is a translated string: read it as a double-quoted one
            word.literal, word.quoted = False, True
            self._double_quoted(word, buf)
            return
        elif following and (following.isalnum() or following in "_@*#?$!-"):
            position = self.i + 2
            if following.isalpha() or following == "_":
                while position < len(text) and (text[position].isalnum() or text[position] == "_"):
                    position += 1
            self.i = position
        else:
            buf.append("$")  # a lone `$` is literal
            self.i += 1
            return
        word.literal = False
        buf.append(text[start:self.i])

    def _backtick(self, word, buf):
        text, position = self.text, self.i + 1
        inner = []
        while position < len(text) and text[position] != "`":
            if text[position] == "\\" and position + 1 < len(text):
                inner.append(text[position + 1])
                position += 2
            else:
                inner.append(text[position])
                position += 1
        if position >= len(text):
            raise ParseError("unterminated backtick")
        word.subs.append("".join(inner))
        word.literal = False
        buf.append(text[self.i:position + 1])
        self.i = position + 1

    def _match_paren(self, position: int) -> int:
        """Index of the `)` closing the `(` just before `position`; quotes, nesting, comments and here-documents respected."""
        text, depth, word_start, waiting = self.text, 1, True, []
        while position < len(text):
            c, at_start = text[position], word_start
            word_start = c in " \t\n;&|()"
            if c == "#" and at_start:
                end = text.find("\n", position)
                position = len(text) if end < 0 else end
                word_start = False
            elif at_start and CASE.match(text, position):
                raise ParseError("`case` inside $( )")  # its patterns hold unbalanced parentheses
            elif text.startswith("<<<", position):
                position += 3
            elif text.startswith("<<", position):
                match = HEREDOC.match(text, position)
                if not match:
                    raise ParseError("a here-document inside $( ) has a delimiter CAVR cannot read")
                plain = match.group("plain")
                delimiter = plain if plain is not None else match.group("single") if match.group("single") is not None else match.group("double")
                waiting.append((delimiter.removeprefix("\\"), bool(match.group("tabs")), plain is None or plain.startswith("\\")))
                position = match.end()
            elif c == "\n" and waiting:
                position += 1
                for delimiter, tabs, quoted in waiting:
                    _, position, _ = self._heredoc(position, delimiter, tabs, quoted)
                waiting, position = [], min(position, len(text))
            elif c == "(":
                depth, position = depth + 1, position + 1
            elif c == ")":
                depth -= 1
                if depth == 0:
                    return position
                position += 1
            else:
                position = self._skip(position, quoted=False)
        raise ParseError("unbalanced parentheses")

    def _match_brace(self, position: int, quoted: bool) -> int:
        """Index of the `}` closing the `${` just before `position`."""
        while position < len(self.text):
            if self.text[position] == "}":
                return position
            position = self._skip(position, quoted)
        raise ParseError("unterminated ${")

    def _skip(self, position: int, quoted: bool) -> int:
        """The index after the character, quoted string or expansion at `position`."""
        text, c = self.text, self.text[position]
        if c == "\\":
            return position + 2
        if c == "'" and not quoted:
            end = text.find("'", position + 1)
            if end < 0:
                raise ParseError("unterminated single quote")
            return end + 1
        if c == '"':
            position += 1
            while position < len(text) and text[position] != '"':
                position = self._skip(position, quoted=True)
            if position >= len(text):
                raise ParseError("unterminated double quote")
            return position + 1
        if c == "`":
            position += 1
            while position < len(text) and text[position] != "`":
                position += 2 if text[position] == "\\" else 1
            if position >= len(text):
                raise ParseError("unterminated backtick")
            return position + 1
        if text.startswith("$(", position):
            return self._match_paren(position + 2) + 1
        if text.startswith("${", position):
            return self._match_brace(position + 2, quoted) + 1
        if text.startswith("$'", position) and not quoted:
            position += 2
            while position < len(text) and text[position] != "'":
                position += 2 if text[position] == "\\" else 1
            return position + 1
        return position + 1

    def expansions(self, quoted: bool) -> list[str]:
        """The bodies of every $(...), `...` and <(...) the shell runs in this text (a here-document body, ${...})."""
        text, position, found, outer = self.text, 0, [], quoted
        while position < len(text):
            if text[position] == '"':  # what is inside double quotes is expanded too
                quoted, position = outer or not quoted, position + 1
                continue
            end = self._skip(position, quoted)
            if text.startswith("$(", position) or (not quoted and text[position] in "<>" and text.startswith("(", position + 1)):
                end = self._match_paren(position + 2) + 1
                found.append(text[position + 2:end - 1])
            elif text[position] == "`":
                found.append(re.sub(r"\\(.)", r"\1", text[position + 1:end - 1], flags=re.DOTALL))
            elif text.startswith("${", position):
                found += _Lexer(text[position + 2:end - 1]).expansions(quoted)
            position = end
        return found


ANSI_ESCAPE = re.compile(r"\\(x[0-9a-fA-F]{1,2}|u[0-9a-fA-F]{1,4}|U[0-9a-fA-F]{1,8}|[0-7]{1,3}|.)", re.DOTALL)
STDIN_FILE = re.compile(r"^(-$|/dev/(stdin|fd/)|/proc/)")
CASE = re.compile(r"case[ \t\n]")
HEREDOC = re.compile(r"<<(?P<tabs>-?)[ \t]*(?:'(?P<single>[^'\n]*)'|\"(?P<double>[^\"\n]*)\"|(?P<plain>\\?[\w.+-]+))(?=[\s;&|()<>]|$)")


# --- parser -------------------------------------------------------------------------------------------------

@dataclass
class _Segment:
    words: list
    redirects: list          # (operator, target word)
    after: str | None        # the separator that ends it
    start: int
    end: int


@dataclass
class _State:
    cwd: Path | None
    cwd_problem: str | None = None
    tainted: list[str] = field(default_factory=list)  # installer variables set or exported earlier in this command
    pending_cd: Path | None = None  # `cd DIR ||`: DIR becomes the directory if `exit` follows
    parens: int = 0
    braces: int = 0
    keywords: int = 0

    @property
    def compound(self) -> bool:
        return self.parens > 0 or self.braces > 0 or self.keywords > 0


class _Parser:
    def __init__(self):
        self.values: list[str] = []  # assignments seen so far, at every level: what a computed program may be

    def parse(self, text: str, cwd: Path | None, depth: int, nested: str | None) -> list[Install]:
        if depth > MAX_DEPTH:
            if mentions_installer(text):
                return [Install(tool="?", raw=text[:500], cwd=cwd,
                                problem=f"the command is nested more than {MAX_DEPTH} levels deep (bash -c, eval, $(...)); "
                                        "CAVR does not read it")]
            return []
        try:
            tokens = _Lexer(text).run()
            segments = _segments(tokens)
        except ParseError as exc:
            if mentions_installer(text):
                return [Install(tool="?", raw=text[:500], cwd=cwd,
                                problem=f"the command cannot be read ({exc}) and it names a package installer")]
            return []
        state = _State(cwd)
        found = []
        for index, segment in enumerate(segments):
            found += self._segment(text, segment, state, depth, nested)
        return found

    def _segment(self, text, segment: _Segment, state: _State, depth, nested) -> list[Install]:
        found = []
        for word in segment.words + [target for _, target in segment.redirects]:
            for body in word.subs:
                found += self.parse(body, state.cwd, depth + 1, "inside a command substitution ($(...) or backticks)")
        for op, target in segment.redirects:
            for body in op.subs:
                found += self.parse(body, state.cwd, depth + 1, "inside a command substitution in a here-document")
            if op.value == "<<<":
                self.values.append(target.text)  # `read c <<< "pip install x"; $c`
        words = list(segment.words)
        raw = text[segment.start:segment.end]

        # Reserved words in front of the command.
        while words and words[0].literal and words[0].text in OPENING | CLOSING | MIDDLE | {"{", "}", "function"}:
            word = words.pop(0).text
            if word in OPENING:
                state.keywords += 1
                if word in HEADERS:
                    self.values += [w.text for w in words]
                    return found
            elif word in CLOSING:
                state.keywords = max(0, state.keywords - 1)
            elif word == "{":
                state.braces += 1
            elif word == "}":
                state.braces = max(0, state.braces - 1)
            elif word == "function" and words:
                words.pop(0)
        if segment.after == "(":
            state.parens += 1
        compound = state.compound or segment.after == "("
        if segment.after == ")":
            compound = True
        reason = nested or ("inside a compound command (if / for / while / case / { } / ( ))" if compound else None)
        found += self._simple(text, words, segment, state, depth, reason, raw)
        if segment.after == ")":
            state.parens = max(0, state.parens - 1)
        return found

    def _simple(self, text, words, segment, state, depth, reason, raw) -> list[Install]:
        env_names = []
        while words and ASSIGNMENT.match(words[0].text):
            self.values.append(words[0].text)
            env_names.append(ASSIGNMENT.match(words.pop(0).text).group(1))
        if not words:
            state.tainted += [name for name in env_names if _installer_variable(name)]
            return []
        cwd = state.cwd
        cwd_problem = state.cwd_problem

        # Wrappers in front of the program.
        while words and words[0].literal:
            name = _basename(words[0].text)
            if name in FEEDERS:
                rest = " ".join(word.text for word in words[1:])
                if mentions_installer(rest):
                    return [self._blocked(name, raw, cwd, f"{name} supplies the install's arguments at run time; "
                                                          "CAVR cannot see what would be installed")]
                return []
            if name == "time" and len(words) > 1 and (words[1].text in ("{", "!") or ASSIGNMENT.match(words[1].text)):
                words.pop(0)  # the reserved word: `time { ...; }`, `time X=1 cmd`
                while words and (words[0].text in ("{", "!") or ASSIGNMENT.match(words[0].text)):
                    if ASSIGNMENT.match(words[0].text):
                        env_names.append(ASSIGNMENT.match(words[0].text).group(1))
                    reason = reason or ("inside a compound command" if words[0].text == "{" else None)
                    state.braces += words.pop(0).text == "{"
                continue
            if name not in WRAPPERS:
                break
            spelled = list(words)
            words.pop(0)
            used, unknown = _skip_options(name, words)
            if unknown is None and name in ("sudo", "doas", "env"):
                while words and "=" in words[0].text and not words[0].text.startswith(("=", "-")):
                    if not words[0].certain:
                        unknown = words[0].text
                        break
                    self.values.append(words[0].text)
                    env_names.append(words.pop(0).text.partition("=")[0])
            if unknown is None and name == "timeout" and words:
                unknown = None if words[0].certain else words[0].text
                words.pop(0)  # the duration
                if words and words[0].text == "--":
                    words.pop(0)
            if unknown is not None:
                if mentions_installer(" ".join(word.text for word in spelled)) or mentions_installer(_glued(unknown)):
                    return [self._blocked(name, raw, cwd, f"CAVR does not know `{unknown}` after {name}, so it cannot tell which "
                                                          "command runs; run the install as a plain command")]
                return []
            if name == "command" and used & {"-v", "-V"}:
                return []
            if name == "env" and used & {"-C", "--chdir"}:
                cwd, cwd_problem = None, "env -C changes the directory"
        if not words:
            return []

        program, args = words[0], words[1:]
        if not program.certain:
            known = args and args[0].certain and args[0].text in PIP_HARMLESS | {"--version", "-V"}
            if any(mentions_installer(word.text) for word in words) or any(arg.literal and arg.text in INSTALL_WORDS for arg in args) \
                    or any(names_install(value) or (mentions_installer(value) and not known) for value in self.values):
                return [self._blocked("?", raw, cwd, f"the program name is computed ({program.text}); "
                                                     "CAVR cannot tell what it runs")]
            return []
        name = _basename(program.text)

        if name == "cd" or name in ("pushd", "popd"):
            self._cd(name, args, segment, state)
            return []
        if name == "exit":
            if state.pending_cd is not None and not state.compound and segment.after in SEQUENCING:
                state.cwd, state.cwd_problem = state.pending_cd, None
            state.pending_cd = None
            return []
        state.pending_cd = None
        if name in ("set", "printf", "read", "mapfile"):
            self.values += [arg.text for arg in args]  # `set -- pip install x; "$@"`, `printf -v c "pip install x"; $c`
        if any(variable in STARTUP_VARIABLES for variable in env_names) and self._assigned():
            return [self._blocked(name, raw, cwd, "BASH_ENV / ENV / PROMPT_COMMAND names commands a shell runs first, and the line "
                                                  "names a package installer")]
        if name in ("export", "declare", "typeset", "readonly", "local"):
            for arg in args:
                self.values.append(arg.text)
                variable = ASSIGNMENT.match(arg.text).group(1) if ASSIGNMENT.match(arg.text) else arg.text
                if _installer_variable(variable):
                    state.tainted.append(variable)
            return []
        key = name.lower().removesuffix(".exe")
        if key in STRING_RUNNERS:
            script = _command_string(args)
            if script is not None:
                if not script.literal:
                    if mentions_installer(raw) or any(mentions_installer(value) for value in self.values):
                        return [self._blocked(key, raw, cwd, f"`{key} -c` runs a computed string")]
                    return []
                found = self.parse(script.text, cwd, depth + 1, f"inside `{key} -c`")
                if found:
                    return found
        if key in RUNNERS:
            found = self._runner(key, text, words, segment, state, depth, reason, raw, cwd)
            if found is not None:
                return found

        tainted = [n for n in env_names if _installer_variable(n)] + state.tainted
        context = _Context(text=text, segment=segment, raw=raw, cwd=cwd, cwd_problem=cwd_problem,
                           tainted=tainted, reason=reason, program=program, depth=depth)

        if key in SHELLS:
            return self._shell(args, segment, context)
        if name in (".", "source"):
            return self._fed(name, args, context)
        if name == "eval":
            if not all(arg.literal for arg in args):
                return [self._blocked("eval", raw, cwd, "eval of a computed string")] \
                    if mentions_installer(raw) or mentions_installer(" ".join(arg.text for arg in args)) or any(mentions_installer(value) for value in self.values) else []
            return self.parse(" ".join(arg.text for arg in args), cwd, depth + 1, "inside eval")
        if PIP_PROGRAM.match(name):
            return self._pip(args, context, program.end)
        if PYTHON_PROGRAM.match(name):
            return self._python(args, context)
        if key == "uv":
            return self._uv(args, context)
        if key == "pipx":
            return self._pipx(args, context)
        if key == "poetry":
            return self._poetry(args, context)
        if key in OTHER_INSTALLERS:
            return self._other(key, args, context)
        return self._unknown_program(key, args, context)

    def _other(self, key, args, context):
        """conda, pipenv, pdm, hatch, ...: passes only a subcommand that is known to install nothing."""
        subcommands = OTHER_INSTALLERS[key]
        if subcommands is None:
            sub, problem = None, f"{key} is not verified by CAVR (it verifies `pip install name==version`); use pip, or ask the user to run it"
        else:
            position, unknown = _subcommand(args, *_tool_options(key))
            sub = args[position].text if position is not None else None
            if unknown is not None:
                problem = f"CAVR does not know the option {unknown} before the {key} subcommand" if _has_operand(args) else None
            elif position is not None and not args[position].certain:
                problem = f"the {key} subcommand is computed; CAVR cannot tell what it does"
            elif sub is not None and sub not in subcommands:
                problem = f"{key} {sub} is not verified by CAVR (it verifies `pip install name==version`); use pip, or ask the user to run it"
            elif key == "pdm" and sub == "run" and any(arg.text.endswith(".py") for arg in args[position + 1:position + 2]):
                problem = "`pdm run script.py` installs what the script declares; run it with `pdm run python script.py`"
            else:
                problem = None
        return [self._blocked(f"{key} {sub}" if sub else key, context.raw, context.cwd, problem)] if problem else []

    def _unknown_program(self, key, args, context):
        """[] unless a program this module cannot read is given an install: `chronic pip install x`, `trap "pip install x" EXIT`."""
        if (key in STDIN_RUNNERS or (key == "make" and any(arg.text == "-" for arg in args))) and mentions_installer(context.text):
            return [self._blocked(key, context.raw, context.cwd, f"`{key}` reads commands CAVR cannot see, and this command line "
                                                                 "names a package installer")]
        first = next((arg.text for arg in args if not arg.text.startswith("-")), None)
        if key == "git":
            rest = args[2:] if args and args[0].text == "-C" else args
            data = bool(rest) and rest[0].certain and rest[0].text in GIT_DATA
        else:
            data = key in DATA_PROGRAMS or (key == "gh" and first in GH_DATA)
        said = " ".join(_without_substitutions(word) for word in args)
        glued = any(names_install(_glued(arg.text)) for arg in args)
        if data or not (glued or names_install(said)):
            return []
        return [self._blocked(key, context.raw, context.cwd, f"`{key}` is given a command that installs a package, and CAVR does not "
                                                             f"know how {key} runs it; run the install as a plain command")]

    def _runner(self, key, text, words, segment, state, depth, reason, raw, cwd):
        """The installs run through runner `key`, [] for none, or None to read the command the normal way.

        For an installer (`poetry run`) the subcommand must be the first word after known options; for the others it may
        come anywhere (`docker compose exec`). After it, every word that is an installer program is tried as the start
        of the command it runs; a computed program that could be an install blocks. A STOP_PROGRAMS word ends the search
        unless it can be something else than the program (`docker exec node pip ...`, `conda run -n test pip ...`). A
        runner line that names an installer the search could not place blocks.
        """
        subcommands = RUNNERS[key]
        start = 1
        if key in HANDLED:
            position, _ = _subcommand(words[1:], *_tool_options(key))
            if position is None or not words[1 + position].certain or words[1 + position].text not in subcommands:
                return None  # `poetry add`, `conda install`, ...: their own reading
            start = position + 2
        elif subcommands is not None:
            at = next((index for index, word in enumerate(words[1:], start=1)
                       if word.literal and word.text in subcommands), None)
            if at is None:
                rest = " ".join(word.text for word in words[1:])
                return [self._blocked(key, raw, cwd, f"`{key}` names a package installer in a form CAVR cannot read")] \
                    if mentions_installer(rest) else []
            start = at + 1
        seen, blocked = False, []
        for index in range(start, len(words)):
            word = words[index]
            if not word.certain:
                later = [w for w in words[index + 1:] if w.literal]
                if mentions_installer(word.text) or any(w.text in INSTALL_WORDS for w in later):
                    return [self._blocked(key, raw, cwd, f"the program run through `{key}` is computed ({word.text}); "
                                                         "CAVR cannot tell what it runs")]
                continue
            program = _basename(word.text)
            if program in STOP_PROGRAMS and ((key in DIRECT_RUNNERS and index == start)
                                             or not any(_installer_program(_basename(w.text)) for w in words[index + 1:])):
                break
            if _installer_program(program):
                seen = True
                found = self._simple(text, words[index:], segment, state, depth, reason or f"run through `{key}`", raw)
                if found and all(install.problem is None for install in found):
                    return found
                # The word may be an option's value, not the program (`flock /tmp/pip pip install`, `docker run --name pip img ls`).
                certain = any(w.literal and w.text in ("install", *PIP_UNVERIFIED) for w in words[index + 1:]) \
                    or not words[index - 1].text.startswith("-")
                blocked = blocked or [i for i in found if certain or i.problem is None or not i.problem.endswith(UNKNOWN_SUBCOMMAND)]
        else:
            if not seen and subcommands is not None:
                rest = " ".join(word.text for word in words[start:])
                if mentions_installer(rest):
                    return [self._blocked(key, raw, cwd, f"`{key}` names a package installer in a form CAVR cannot read")]
            if not seen and subcommands is None:
                return None  # `strace -o log make`: nothing of an install; read it as usual
        return blocked or (None if key in HANDLED else [])

    # --- directories ----------------------------------------------------------------------------------------

    def _cd(self, name, args, segment, state):
        state.pending_cd = None
        if name != "cd" or len(args) > 1:
            state.cwd, state.cwd_problem = None, f"`{name}` changes the directory in a way CAVR does not follow"
            return
        if not args:
            target = Path.home()
        elif not args[0].literal or args[0].text == "-":
            state.cwd, state.cwd_problem = None, f"`cd {args[0].text}` goes to a directory CAVR cannot know"
            return
        else:
            target = Path(args[0].text)
        if state.cwd is None and not target.is_absolute():
            return
        target = (target if target.is_absolute() else state.cwd / target).resolve()
        if state.compound or segment.after not in SEQUENCING | {"||"}:
            state.cwd, state.cwd_problem = None, f"`{name}` inside a compound command or before `{segment.after}`"
            return
        if segment.after == "||":  # `cd DIR || exit`: the commands after it run in DIR or not at all
            state.cwd, state.cwd_problem, state.pending_cd = None, f"`cd` followed by `||` without `exit`", target
            return
        state.cwd, state.cwd_problem = target, None

    # --- installers ---------------------------------------------------------------------------------------------

    def _shell(self, args, segment, context):
        position, has_c, has_s, unknown = 0, False, False, None
        while position < len(args) and unknown is None:
            word = args[position]
            if word.text in ("-", "--"):
                position += 1
                break
            if not word.text.startswith(("-", "+")):
                break
            option, equals, _ = word.text.partition("=")
            values = 0  # words this option takes
            if not word.certain:
                unknown = word.text
            elif option.startswith("--"):
                values = 1 if option in SHELL_LONG_VALUES and not equals else 0
                unknown = None if option in SHELL_LONG_VALUES or word.text in SHELL_LONG_FLAGS else word.text
            else:
                letters = word.text[1:]
                values = sum(letter in "oO" for letter in letters)
                unknown = None if set(letters) <= SHELL_LETTERS else word.text
                has_c, has_s = has_c or "c" in letters, has_s or "s" in letters
            if any(not value.certain for value in args[position + 1:position + 1 + values]):
                unknown = word.text
            position += 1 + values
        name = _basename(context.program.text)
        if unknown is not None:
            if mentions_installer(context.raw) or self._assigned():
                return [self._blocked(name, context.raw, context.cwd, f"CAVR does not know `{unknown}` after {name}")]
            return []
        if has_c:
            if position >= len(args):
                return []
            script, rest = args[position], " ".join(arg.text for arg in args[position + 1:])
            if mentions_installer(rest):
                return [self._blocked(name, context.raw, context.cwd, f"`{name} -c` is given a package installer as an argument ($0, $1, ...)")]
            if not script.literal:
                if mentions_installer(script.text) or (script.text.startswith(("$", "`")) and self._assigned()):
                    return [self._blocked(name, context.raw, context.cwd, f"`{name} -c` runs a computed string")]
                return []
            return self.parse(script.text, context.cwd, context.depth + 1, f"inside `{name} -c`")
        return self._fed(name, args[position:], context, has_s)

    def _assigned(self) -> bool:
        return any(mentions_installer(value) for value in self.values)

    def _fed(self, name, operands, context, reads_stdin=False):
        """A shell (or `.` / `source`) that reads its commands from a script file, a here-document or standard input."""
        found, fed = [], False
        for op, target in context.segment.redirects:
            body = op.body if op.value in HEREDOCS else target.text if op.value == "<<<" else None
            if body is not None:
                fed = True
                found += self.parse(body, context.cwd, context.depth + 1, f"inside a here-document fed to {name}")
        script = operands[0] if operands else None
        if script is not None and not script.literal and (script.subs or script.text.startswith(("$", "`"))) \
                and (names_install(" ".join(word.text for word in operands)) or self._assigned()):
            return found + [self._blocked(name, context.raw, context.cwd, f"`{name}` reads computed commands that name a package installer")]
        reads_stdin = reads_stdin or script is None or bool(STDIN_FILE.match(script.text))
        if reads_stdin and not fed and mentions_installer(context.text):
            found.append(self._blocked(name, context.raw, context.cwd,
                                       f"`{name}` reads its commands from a pipe or stdin, which CAVR cannot see, and "
                                       "this command line names a package installer"))
        return found or self._unknown_program(name, operands, context)

    def _pip(self, args, context, program_end, tool="pip"):
        position, unknown = _subcommand(args, PIP_GLOBAL_FLAGS, PIP_GLOBAL_VALUES, PIP_SHORT_FLAGS)
        watched = next((arg.text for arg in args if arg.literal and arg.text in ("install", *PIP_UNVERIFIED)), None)
        if unknown is not None:
            # An option this parser does not know may take the next word as its value: what comes after is a guess.
            if not _has_operand(args):
                return []
            label = f"{tool} {watched}" if watched else tool
            return [self._blocked(tool, context.raw, context.cwd, f"`{label}` comes after the option {unknown}, which "
                                                                  "CAVR does not know; put options after the subcommand")]
        if position is not None and not args[position].certain:
            return [self._blocked(tool, context.raw, context.cwd, f"the {tool} subcommand is computed "
                                                                  f"({args[position].text}); CAVR cannot tell what it does")]
        sub = args[position].text if position is not None else None
        if sub == "config" and any(not arg.literal or arg.text == "edit" for arg in args[position + 1:]):
            return [self._blocked(tool, context.raw, context.cwd, f"`{tool} config edit` runs an editor command CAVR cannot read")]
        if sub is None or sub in PIP_HARMLESS:
            return []
        if not all(arg.literal for arg in args):
            computed = next(arg.text for arg in args if not arg.literal)
            return [self._blocked(tool, context.raw, context.cwd, f"an argument is computed ({computed}); "
                                                                  "CAVR cannot know what would be installed")]
        if sub in PIP_UNVERIFIED:
            return [self._blocked(tool, context.raw, context.cwd, f"`{tool} {sub}` is not verified by CAVR: "
                                                                  f"{PIP_UNVERIFIED[sub]}")]
        if sub != "install":
            return [self._blocked(tool, context.raw, context.cwd, f"`{tool} {sub}` {UNKNOWN_SUBCOMMAND}")]
        return [self._install(tool, ["pip", *(arg.text for arg in args)], context, program_end,
                              args[-1].end if args else program_end)]

    def _python(self, args, context):
        position = 0
        while position < len(args):
            option = args[position].text
            if option == "--check-hash-based-pycs":
                position += 2
                continue
            if option.startswith("--") and any(arg.text.startswith("-m") for arg in args) and mentions_installer(context.raw):
                return [self._blocked("python", context.raw, context.cwd, f"the option {option} before -m is not known to CAVR")]
            if not option.startswith("-") or option == "-" or option.startswith("--"):
                # a script, stdin, or --version / --help; `python .../site-packages/pip install x` is an install
                return self._unknown_program("python", args[position:], context)
            letters = option[1:]
            for index, letter in enumerate(letters):
                if letter in "WX":
                    position += 1 if letters[index + 1:] else 2
                    break
                if letter == "c":
                    return []  # `python -c CODE`: code the agent wrote (a documented limitation)
                if letter == "m":
                    module_word = args[position]
                    module = letters[index + 1:]
                    if not module:
                        position += 1
                        if position >= len(args):
                            return []
                        module_word, module = args[position], args[position].text
                    rest = args[position + 1:]
                    if not module_word.literal:
                        computed = any(arg.literal and arg.text in INSTALL_WORDS for arg in rest)
                        return [self._blocked("python -m", context.raw, context.cwd,
                                              f"the module is computed ({module_word.text}); CAVR cannot tell what it "
                                              "runs")] if computed or mentions_installer(context.raw) else []
                    if module.removesuffix(".__main__") == "pip":
                        return self._pip(rest, context, module_word.end)
                    top = module.partition(".")[0]
                    if top == "uv":
                        return self._uv(rest, context)
                    if top == "pipx":
                        return self._pipx(rest, context)
                    if top == "poetry":
                        return self._poetry(rest, context)
                    if top in PYTHON_MODULES:
                        return self._other(PYTHON_MODULES[top], rest, context)
                    if top == "pip":
                        return [self._blocked("python -m", context.raw, context.cwd, f"`python -m {module}` is not a form of pip CAVR reads")]
                    if top == "venv" and any(not arg.literal or arg.text.startswith("--upgrade-") for arg in rest):
                        return [self._blocked("python -m venv", context.raw, context.cwd, "`venv --upgrade-deps` (or a computed argument) "
                                                                                          "installs packages CAVR does not verify")]
                    return self._unknown_program("python -m " + module, rest, context)
            else:
                position += 1
        return []

    def _uv(self, args, context):
        if not args:
            return []
        if not args[0].literal or (args[0].text == "pip" and len(args) > 1 and not args[1].literal):
            return [self._blocked("uv", context.raw, context.cwd, "the uv subcommand is computed; CAVR cannot tell "
                                                                  "what it does")]
        if args[0].text.startswith("-"):
            if any(not arg.text.startswith("-") for arg in args):
                return [self._blocked("uv", context.raw, context.cwd, "uv options before the subcommand are not "
                                                                      "supported by CAVR")]
            return []
        sub = args[0].text
        if sub == "pip":
            pip_sub = args[1].text if len(args) > 1 else None
            if pip_sub == "install":
                found = self._pip(args[1:], context, args[0].end, tool="uv pip")
                for install in found:
                    install.no_rewrite = install.no_rewrite or NOT_REWRITABLE_TOOL.format(tool="uv pip")
                return found
            if pip_sub is None or pip_sub in UV_PIP_HARMLESS:
                return []
            return [self._blocked(f"uv pip {pip_sub}", context.raw, context.cwd, f"`uv pip {pip_sub}` is not verified by CAVR")]
        options = {arg.text for arg in args[1:]}
        if sub in UV_HARMLESS or (sub in UV_FROZEN_HARMLESS and "--frozen" in options) or (sub == "venv" and not context.tainted and all(arg.literal and not arg.text.startswith("--seed") for arg in args)) \
                or (sub == "version" and len(args) == 1):
            return []
        return [self._blocked(f"uv {sub}", context.raw, context.cwd,
                              f"`uv {sub}` can install from uv's own resolution or lockfile, which CAVR does not "
                              "verify; use `pip install name==version`, or ask the user")]

    def _pipx(self, args, context):
        if not args:
            return []
        if not args[0].literal:
            return [self._blocked("pipx", context.raw, context.cwd, "the pipx subcommand is computed")]
        if args[0].text.startswith("-"):
            if any(not arg.text.startswith("-") for arg in args):
                return [self._blocked("pipx", context.raw, context.cwd, "pipx options before the subcommand are not supported by CAVR")]
            return []
        sub = args[0].text
        if sub in PIPX_HARMLESS:
            return []
        if sub not in ("install", "inject"):
            return [self._blocked(f"pipx {sub}", context.raw, context.cwd, f"`pipx {sub}` is not verified by CAVR")]
        if not all(arg.literal for arg in args):
            return [self._blocked("pipx", context.raw, context.cwd, "an argument is computed")]
        pip_argv, specs, position = ["pip", "install"], [], 1
        skip_venv = sub == "inject"
        rest = args[1:]
        while position - 1 < len(rest):
            word = rest[position - 1].text
            position += 1
            option, equals, value = word.partition("=")
            if option == "--pip-args":
                return [self._blocked("pipx", context.raw, context.cwd, "`--pip-args` passes options CAVR cannot check")]
            if option in PIPX_FLAGS:
                continue
            if option in PIPX_VALUES | {"--preinstall", "--index-url", "-i"}:
                if not equals:
                    value = rest[position - 1].text if position - 1 < len(rest) else ""
                    position += 1
                if option == "--preinstall":
                    specs.append(value)
                elif option in ("--index-url", "-i"):
                    pip_argv += ["--index-url", value]
                continue
            if option in ("--editable", "-e"):
                pip_argv.append("--editable")
                continue
            if word.startswith("-"):
                pip_argv.append(word)  # unknown: the capture records it as unsupported
                continue
            if skip_venv:
                skip_venv = False
                continue
            specs.append(word)
        install = self._install("pipx", pip_argv + specs, context, None, None)
        install.no_rewrite = NOT_REWRITABLE_TOOL.format(tool="pipx")
        return [install]

    def _poetry(self, args, context):
        position, unknown = _subcommand(args, *_tool_options("poetry"))
        if unknown is not None:
            return [self._blocked("poetry", context.raw, context.cwd, f"CAVR does not know the option {unknown} before the poetry "
                                                                      "subcommand")] if _has_operand(args) else []
        if position is None:
            return []
        if not args[position].certain:
            return [self._blocked("poetry", context.raw, context.cwd, "the poetry subcommand is computed")]
        sub = args[position].text
        if sub in POETRY_HARMLESS:
            return []
        if sub != "add":
            return [self._blocked(f"poetry {sub}", context.raw, context.cwd,
                                  f"`poetry {sub}` can install from Poetry's own resolution or lockfile, which CAVR does "
                                  "not verify; ask the user to run it")]
        if any(arg.text.split("=")[0] in ("-C", "--directory", "-P", "--project") for arg in args[:position]):
            return [self._blocked("poetry", context.raw, context.cwd, "`poetry -C/--directory/--project` changes "
                                                                      "the project CAVR would check")]
        rest = args[position + 1:]
        if not all(arg.literal for arg in rest):
            return [self._blocked("poetry", context.raw, context.cwd, "an argument is computed")]
        specs, index = [], 0
        while index < len(rest):
            word = rest[index].text
            index += 1
            option, equals, _ = word.partition("=")
            if option == "--source":
                return [self._blocked("poetry", context.raw, context.cwd, "`--source` installs from another index")]
            if option in ("-e", "--editable"):
                return [self._blocked("poetry", context.raw, context.cwd, "editable installs are not verified")]
            if option in POETRY_ADD_FLAGS:
                continue
            if option in POETRY_ADD_VALUES:
                index += 0 if equals else 1
                continue
            if word.startswith("-"):
                return [self._blocked("poetry", context.raw, context.cwd, f"option {option} is not supported by CAVR")]
            specs.append(_poetry_spec(word))
        install = self._install("poetry", ["pip", "install", *specs], context, None, None)
        install.no_rewrite = NOT_REWRITABLE_TOOL.format(tool="poetry add")
        return [install]

    # --- results ------------------------------------------------------------------------------------------------

    def _install(self, tool, pip_argv, context, program_end, last_end) -> Install:
        install = Install(tool=tool, raw=context.raw, pip_argv=list(pip_argv), cwd=context.cwd)
        if context.tainted:
            install.problem = (f"the environment variable {context.tainted[0]} changes how the installer finds or "
                               "installs packages; CAVR verifies only the default PyPI form")
        elif context.cwd is None:
            install.problem = f"the directory it runs in is not known ({context.cwd_problem or 'cd'})"
        if context.reason:
            install.no_rewrite = f"the install is {context.reason}; run it as a plain command"
        elif program_end is not None:
            start = context.program.start
            inside = [op for op, _ in context.segment.redirects if start < op.start < last_end]
            if inside:
                install.no_rewrite = "a redirection sits between the install's arguments"
            else:
                install.span = (start, last_end)
                install.program_text = context.text[start:program_end]
        return install

    @staticmethod
    def _blocked(tool, raw, cwd, problem) -> Install:
        return Install(tool=tool, raw=raw, cwd=cwd, problem=problem)


@dataclass
class _Context:
    text: str
    segment: _Segment
    raw: str
    cwd: Path | None
    cwd_problem: str | None
    tainted: list
    reason: str | None
    program: _Word
    depth: int


def _segments(tokens) -> list[_Segment]:
    segments, words, redirects = [], [], []
    start = None
    position = 0
    while position < len(tokens):
        token = tokens[position]
        position += 1
        if isinstance(token, _Word):
            start = token.start if start is None else start
            words.append(token)
            continue
        if token.value in REDIRECTS:
            if position >= len(tokens) or not isinstance(tokens[position], _Word):
                raise ParseError(f"`{token.value}` has no target")
            target = tokens[position]
            position += 1
            if words and words[-1].end == token.start and not words[-1].quoted and re.fullmatch(r"[0-9]+|\{\w+\}", words[-1].text):
                words.pop()  # a file descriptor: `2>&1`, `{fd}>log`
            start = token.start if start is None else start
            redirects.append((token, target))
            continue
        end = token.start
        segments.append(_Segment(words, redirects, token.value, start if start is not None else token.start, end))
        words, redirects, start = [], [], None
    if words or redirects:
        last = (words[-1].end if words else redirects[-1][1].end)
        if redirects:
            last = max(last, redirects[-1][1].end)
        segments.append(_Segment(words, redirects, None, start, last))
    return segments


HANDLED = {"poetry"} | set(OTHER_INSTALLERS)  # runners with their own reading of other subcommands


def _installer_program(name: str) -> bool:
    """True for a program the parser reads as a possible install: pip, python, the installers, a shell."""
    key = name.lower().removesuffix(".exe")
    return bool(PIP_PROGRAM.match(name) or PYTHON_PROGRAM.match(name)) or key in {"uv", "pipx", "poetry", "eval"} \
        or key in OTHER_INSTALLERS or key in SHELLS


def _ansi(match) -> str:
    """One escape of $'...': \\x70, \\160, \\u0070; the control characters as a blank."""
    code = match.group(1)
    if code[0] in "xuU" and len(code) > 1:
        return chr(min(int(code[1:], 16), 0x10FFFF))
    if code[0] in "01234567":
        return chr(int(code, 8) & 0xFF)
    return " " if code in "abeEfnrtv" else code


def _skip_options(name, words):
    """Take the options of wrapper `name` off `words`. Returns (the options seen, the first word CAVR does not know or None)."""
    known, used = WRAPPERS[name], set()
    while words and words[0].text.startswith("-"):
        word = words.pop(0)
        if not word.certain:
            return used, word.text
        if word.text == "--":
            break
        if name == "env" and word.text == "-" or name == "nice" and re.fullmatch(r"-[0-9]+", word.text):
            continue
        option, equals, _ = word.text.partition("=")
        if option.startswith("--"):
            used.add(option)
            takes = option in known.long_values and not equals
            if option not in known.long_values | known.long_flags:
                return used, word.text
        else:
            takes = False
            for index, letter in enumerate(word.text[1:], start=1):
                used.add("-" + letter)
                if letter in known.values:
                    takes = index == len(word.text) - 1  # else the rest of the word is the value
                    break
                if letter not in known.flags:
                    return used, word.text
            if word.text == "-":
                return used, word.text
        if takes:
            if not words or not words[0].certain:
                return used, word.text
            words.pop(0)
    return used, None


def _subcommand(args, flags, values, short=re.compile(r"-[qv]+")):
    """(position of the subcommand or None, the first option that is not known or None).

    A value that is not certain to be one word (`$X`, `{a,b}`) makes its option unknown: the shell may pass on more.
    """
    position = 0
    while position < len(args) and args[position].text.startswith("-"):
        word = args[position]
        name, equals, _ = word.text.partition("=")
        if not word.certain:
            return None, word.text
        if name in values:
            if not equals and position + 1 < len(args) and not args[position + 1].certain:
                return None, word.text
            position += 1 if equals else 2
        elif not equals and (word.text in flags or short.fullmatch(word.text)):
            position += 1
        else:
            return None, word.text
    return (position if position < len(args) else None), None


def _tool_options(key):
    flags, values = TOOL_OPTIONS.get(key, (set(), set()))
    return flags | COMMON_FLAGS, values


def _has_operand(args) -> bool:
    return any(not arg.certain or not arg.text.startswith("-") for arg in args)


def _without_substitutions(word) -> str:
    """The word's text without the $(...) bodies, which are read on their own."""
    text = word.text
    for body in word.subs:
        text = text.replace(body, "")
    return text


def _glued(text: str) -> str:
    """`-c"pip install x"` with the option letters taken off in every way: " cpip install x", " pip install x", ..."""
    return " ".join(text[index:] for index in range(1, min(len(text), 8))) if text.startswith("-") else ""


def _command_string(args):
    """The string of `-c STRING` / `-cSTRING` / `--command=STRING` / `-qc STRING` among `args`, or None."""
    for index, arg in enumerate(args):
        text = arg.text
        if text.startswith(("--command=", "--session-command=")):
            return _Word(text.partition("=")[2], arg.start, arg.end, arg.literal, arg.subs)
        if text.startswith("-c") and len(text) > 2:
            return _Word(text[2:], arg.start, arg.end, arg.literal, arg.subs)
        if text in ("-c", "--command", "--session-command") or (text.startswith("-") and not text.startswith("--")
                                                                 and text.endswith("c")):
            return args[index + 1] if index + 1 < len(args) else None
    return None


def _basename(text: str) -> str:
    return re.split(r"[\\/]", text)[-1]


def _installer_variable(name: str) -> bool:
    return bool(INSTALLER_ENV.match(name)) and name not in HARMLESS_ENV


def _poetry_spec(word: str) -> str:
    match = POETRY_AT.match(word)
    if not match or "://" in word:
        return word
    name, extras, version = match.group(1), match.group(2) or "", match.group(3)
    return f"{name}{extras}=={version}" if EXACT_VERSION.fullmatch(version) else f"{name}{extras}"
