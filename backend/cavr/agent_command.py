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
  (`sudo`, `env`, `command`, `exec`, `time`, `timeout`, `nice`, `nohup`, ...) are skipped. `xargs`, `find` and
  `watch` take their command from elsewhere: if an installer is named after them, the command is blocked.
- Programs that run another program (`poetry run`, `conda run`, `docker exec`, `flock`, `ionice`, ... in
  `RUNNERS`) are searched for an installer program among their arguments; an install found there is not
  rewritable. `su -c`, `runuser -c` and `script -c` strings are read again.
- An installer's subcommand passes only when it is known to install nothing (`PIP_HARMLESS`, `UV_HARMLESS`, ...); one
  this module does not know is blocked, and so is a watched pip subcommand after an option it does not know.
- A computed subcommand or module (`pip $SUB`, `python -m $M install`) blocks, and so does a shell that reads its
  commands from a pipe or `-s` (`echo 'pip install x' | sh`) when the command line names an installer.
- `bash -c STRING`, `sh -c STRING`, `eval ...`, `$(...)`, backticks, `<(...)` and a here-document fed to a shell
  are read again, up to `MAX_DEPTH` levels; installs found there are not rewritable.
- `cd DIR` (a literal directory) followed by `&&`, `;` or a newline, or by `|| exit` and then one of those,
  changes the directory of the commands after it (`|| return` does not stop a command line outside a function). Any other `cd`, `pushd` or `popd` makes it unknown; an
  install after that is blocked.
- `NAME=value` with an installer variable (`PIP_*`, `UV_*`, ...) in front of an install, or exported earlier in
  the same command, blocks it: such a variable can change the index or the options the install uses.

Not seen (documented limitations): installs made by code the agent writes and runs (`python -c`, a script, a
script piped to a shell that names no installer), aliases and functions defined outside this command, programs
that run other programs and are not in `RUNNERS` (`ssh host pip install` runs elsewhere and passes), and
installers this module does not name.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from backend.cavr.capture import PIP_PROGRAM, PYTHON_PROGRAM

MAX_DEPTH = 4  # levels of `bash -c` / `eval` / `$(...)` read again; deeper is blocked

# What a computed or unreadable command is searched for (quotes and backslashes removed first).
INSTALLER_WORD = re.compile(r"(?<![\w.-])(pip[0-9.]*|pipx|uvx?|poetry|pipenv|pdm|conda|mamba|micromamba|easy_install"
                            r"|pip-sync|rye)(\.exe)?(?![\w-])", re.IGNORECASE)
INSTALL_WORDS = {"install", "add", "sync", "inject"}
ASSIGNMENT = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=")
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
MIDDLE = {"then", "else", "elif", "do", "!"}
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
    "easy_install": None, "pip-sync": None, "uvx": None,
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
    literal: bool = True   # False when it holds an expansion ($VAR, $(...), backticks, ~): its value is not known
    subs: list[str] = field(default_factory=list)  # bodies of $(...), `...`, <(...) inside it


@dataclass
class _Op:
    value: str
    start: int
    end: int
    body: str | None = None  # a here-document's body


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
            if c in " \t\r":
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
            lines = []
            while self.i < len(text):
                end = text.find("\n", self.i)
                end = len(text) if end < 0 else end
                line = text[self.i:end]
                self.i = end + 1
                if (line.lstrip("\t") if op.value == "<<-" else line) == target.text:
                    break
                lines.append(line)
            op.body = "\n".join(lines)
        self.pending = []

    def _word(self) -> _Word:
        text, start = self.text, self.i
        word = _Word("", start, start)
        buf = []
        while self.i < len(text):
            c = text[self.i]
            if c in " \t\r\n;&|()":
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
                self.i = end + 1
            elif c == '"':
                self._double_quoted(word, buf)
            elif c == "\\":
                if text.startswith("\n", self.i + 1):
                    self.i += 2
                else:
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
                self.i += 1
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
                self._dollar(word, buf)
            elif c == "`":
                self._backtick(word, buf)
            else:
                buf.append(c)
                self.i += 1
        raise ParseError("unterminated double quote")

    def _dollar(self, word, buf):
        text, start = self.text, self.i
        following = text[self.i + 1:self.i + 2]
        if text.startswith("$((", self.i):
            self.i = self._closing_double_paren(self.i + 3)
        elif following == "(":
            end = self._match_paren(self.i + 2)
            word.subs.append(text[self.i + 2:end])
            self.i = end + 1
        elif following == "{":
            end = text.find("}", self.i + 2)
            if end < 0:
                raise ParseError("unterminated ${")
            self.i = end + 1
        elif following == "'":
            position = self.i + 2
            while position < len(text) and text[position] != "'":
                position += 2 if text[position] == "\\" else 1
            if position >= len(text):
                raise ParseError("unterminated $'")
            self.i = position + 1
        elif following == '"':
            self.i += 1  # $"..." is a translated string: read it as a double-quoted one
            word.literal = False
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
        """Index of the `)` closing the `(` just before `position`; quotes and nesting respected."""
        text, depth = self.text, 1
        while position < len(text):
            c = text[position]
            if c == "\\":
                position += 2
                continue
            if c == "'":
                end = text.find("'", position + 1)
                if end < 0:
                    raise ParseError("unterminated single quote")
                position = end + 1
                continue
            if c == '"':
                position += 1
                while position < len(text) and text[position] != '"':
                    position += 2 if text[position] == "\\" else 1
                position += 1
                continue
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth == 0:
                    return position
            position += 1
        raise ParseError("unbalanced parentheses")

    def _closing_double_paren(self, position: int) -> int:
        end = self.text.find("))", position)
        if end < 0:
            raise ParseError("unterminated $((")
        return end + 2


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
        words = list(segment.words)
        raw = text[segment.start:segment.end]

        # Reserved words in front of the command.
        while words and words[0].literal and words[0].text in OPENING | CLOSING | MIDDLE | {"{", "}", "function"}:
            word = words.pop(0).text
            if word in OPENING:
                state.keywords += 1
                if word in HEADERS:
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
            env_names.append(ASSIGNMENT.match(words.pop(0).text).group(1))
        if not words:
            state.tainted += [name for name in env_names if _installer_variable(name)]
            return []
        cwd = state.cwd
        cwd_problem = state.cwd_problem

        # Wrappers in front of the program.
        while words and words[0].literal:
            name = _basename(words[0].text)
            if name in ("sudo", "doas"):
                words.pop(0)
                while words and words[0].text.startswith("-"):
                    option = words.pop(0).text
                    if option == "--":
                        break
                    if option in ("-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-U", "-T") and words:
                        words.pop(0)
            elif name == "env":
                words.pop(0)
                while words:
                    option = words[0].text
                    if option == "--":
                        words.pop(0)
                        break
                    if ASSIGNMENT.match(option):
                        env_names.append(ASSIGNMENT.match(words.pop(0).text).group(1))
                    elif option in ("-u", "--unset"):
                        words[:2] = []
                    elif option in ("-C", "--chdir") or option.startswith("--chdir="):
                        words[:1 if "=" in option else 2] = []
                        cwd, cwd_problem = None, "env -C changes the directory"
                    elif option in ("-S", "--split-string") or option.startswith("--split-string="):
                        if mentions_installer(" ".join(w.text for w in words)):
                            return [self._blocked("env", raw, cwd, "env -S hides the command in one string; CAVR does not read it")]
                        return []
                    elif option.startswith("-"):
                        words.pop(0)
                    else:
                        break
            elif name == "command":
                words.pop(0)
                if words and words[0].text in ("-v", "-V"):
                    return []
                if words and words[0].text == "-p":
                    words.pop(0)
            elif name == "exec":
                words.pop(0)
                while words and words[0].text in ("-c", "-l", "-a"):
                    if words.pop(0).text == "-a" and words:
                        words.pop(0)
            elif name in ("nohup", "setsid"):
                words.pop(0)
            elif name == "time":
                words.pop(0)
                if words and words[0].text == "-p":
                    words.pop(0)
            elif name == "nice":
                words.pop(0)
                if words and words[0].text in ("-n", "--adjustment"):
                    words[:2] = []
                elif words and re.fullmatch(r"-\d+|--adjustment=.*|-n\d+", words[0].text):
                    words.pop(0)
            elif name == "timeout":
                words.pop(0)
                while words and words[0].text.startswith("-"):
                    option = words.pop(0).text
                    if option in ("-s", "--signal", "-k", "--kill-after") and words:
                        words.pop(0)
                if words:
                    words.pop(0)  # the duration
            elif name == "stdbuf":
                words.pop(0)
                while words and words[0].text.startswith("-"):
                    option = words.pop(0).text
                    if option in ("-i", "-o", "-e") and words:
                        words.pop(0)
            elif name in FEEDERS:
                rest = " ".join(word.text for word in words[1:])
                if mentions_installer(rest):
                    return [self._blocked(name, raw, cwd, f"{name} supplies the install's arguments at run time; "
                                                          "CAVR cannot see what would be installed")]
                return []
            else:
                break
        if not words:
            return []

        program, args = words[0], words[1:]
        if not program.literal:
            if mentions_installer(program.text) or any(arg.literal and arg.text in INSTALL_WORDS for arg in args):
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
        if name == "export":
            for arg in args:
                variable = ASSIGNMENT.match(arg.text).group(1) if ASSIGNMENT.match(arg.text) else arg.text
                if _installer_variable(variable):
                    state.tainted.append(variable)
            return []
        key = name.lower().removesuffix(".exe")
        if key in STRING_RUNNERS:
            script = _command_string(args)
            if script is not None:
                if not script.literal:
                    return ([self._blocked(key, raw, cwd, f"`{key} -c` runs a computed string")]
                            if mentions_installer(script.text) else [])
                return self.parse(script.text, cwd, depth + 1, f"inside `{key} -c`")
        if key in RUNNERS:
            found = self._runner(key, text, words, segment, state, depth, reason, raw, cwd)
            if found is not None:
                return found

        tainted = [n for n in env_names if _installer_variable(n)] + state.tainted
        context = _Context(text=text, segment=segment, raw=raw, cwd=cwd, cwd_problem=cwd_problem,
                           tainted=tainted, reason=reason, program=program, depth=depth)

        if name in SHELLS:
            return self._shell(args, segment, context)
        if name == "eval":
            if not all(arg.literal for arg in args):
                return [self._blocked("eval", raw, cwd, "eval of a computed string")] if mentions_installer(raw) else []
            return self.parse(" ".join(arg.text for arg in args), cwd, depth + 1, "inside eval")
        if PIP_PROGRAM.match(name):
            return self._pip(args, context, program.end)
        if PYTHON_PROGRAM.match(name):
            return self._python(args, context)
        if name == "uv":
            return self._uv(args, context)
        if name == "pipx":
            return self._pipx(args, context)
        if name == "poetry":
            return self._poetry(args, context)
        if key in OTHER_INSTALLERS:
            subcommands = OTHER_INSTALLERS[key]
            sub_word = next((arg for arg in args if not arg.text.startswith("-")), None)
            sub = sub_word.text if sub_word is not None else None
            if sub_word is not None and not sub_word.literal:
                return [self._blocked(key, raw, cwd, f"the {key} subcommand is computed; CAVR cannot tell what it does")]
            if subcommands is None or (sub is not None and sub not in subcommands):
                label = key if subcommands is None else f"{key} {sub}"
                return [self._blocked(label, raw, cwd, f"{label} is not verified by CAVR (it verifies `pip install "
                                                       "name==version`); use pip, or ask the user to run it")]
        return []

    def _runner(self, key, text, words, segment, state, depth, reason, raw, cwd):
        """The installs run through runner `key`, [] for none, or None to read the command the normal way.

        The runner's subcommand (`run`, `exec`) may come anywhere after its options (`docker compose exec`,
        `hatch -e test run`). After it, every word that is an installer program is tried as the start of the command
        it runs; a computed program that could be an install blocks; a STOP_PROGRAMS word ends the search. A runner
        line that names an installer the search could not place blocks.
        """
        subcommands = RUNNERS[key]
        start = 1
        if subcommands is not None:
            at = next((index for index, word in enumerate(words[1:], start=1)
                       if word.literal and word.text in subcommands), None)
            if at is None:
                if key in HANDLED:
                    return None  # `poetry add`, `conda install`, ...: their own reading
                rest = " ".join(word.text for word in words[1:])
                return [self._blocked(key, raw, cwd, f"`{key}` names a package installer in a form CAVR cannot read")] \
                    if mentions_installer(rest) else []
            start = at + 1
        seen, blocked = False, []
        for index in range(start, len(words)):
            word = words[index]
            if not word.literal:
                later = [w for w in words[index + 1:] if w.literal]
                if mentions_installer(word.text) or any(w.text in INSTALL_WORDS for w in later):
                    return [self._blocked(key, raw, cwd, f"the program run through `{key}` is computed ({word.text}); "
                                                         "CAVR cannot tell what it runs")]
                continue
            program = _basename(word.text)
            if program in STOP_PROGRAMS:
                return blocked
            if _installer_program(program):
                seen = True
                found = self._simple(text, words[index:], segment, state, depth, reason or f"run through `{key}`", raw)
                if found and all(install.problem is None for install in found):
                    return found
                # The word may not be the program at all (`flock /tmp/pip pip install`, `docker run --name pip img ls`).
                watched = any(w.literal and w.text in ("install", *PIP_UNVERIFIED) for w in words[index + 1:])
                blocked = blocked or [i for i in found if watched or not i.problem.endswith(UNKNOWN_SUBCOMMAND)]
        if seen:
            return blocked
        if subcommands is None:
            return None  # `strace -o log make`: nothing of an install; read it as usual
        rest = " ".join(word.text for word in words[start:])
        return [self._blocked(key, raw, cwd, f"`{key}` names a package installer in a form CAVR cannot read")] \
            if mentions_installer(rest) else []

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
        position, has_c, has_s = 0, False, False
        while position < len(args) and args[position].text.startswith(("-", "+")) and args[position].text not in ("-", "--"):
            option = args[position].text
            if option in ("-o", "+o", "-O", "+O"):
                position += 2
                continue
            if not option.startswith("--") and "c" in option[1:]:
                has_c = True
            if not option.startswith("--") and "s" in option[1:]:
                has_s = True
            position += 1
        if position < len(args) and args[position].text == "--":
            position += 1
        name = _basename(context.program.text)
        if has_c:
            if position >= len(args):
                return []
            script = args[position]
            if not script.literal:
                if mentions_installer(script.text):
                    return [self._blocked(name, context.raw, context.cwd, f"`{name} -c` runs a computed string")]
                return []
            return self.parse(script.text, context.cwd, context.depth + 1, f"inside `{name} -c`")
        found, fed = [], False
        for op, target in segment.redirects:
            body = op.body if op.value in HEREDOCS else target.text if op.value == "<<<" else None
            if body is not None:
                fed = True
                found += self.parse(body, context.cwd, context.depth + 1, f"inside a here-document fed to {name}")
        reads_stdin = has_s or position >= len(args) or args[position].text == "-"
        if reads_stdin and not fed and mentions_installer(context.text):
            found.append(self._blocked(name, context.raw, context.cwd,
                                       f"`{name}` reads its commands from a pipe or stdin, which CAVR cannot see, and "
                                       "this command line names a package installer"))
        return found

    def _pip(self, args, context, program_end, tool="pip"):
        position, unknown = self._subcommand_position(args)
        watched = next((arg.text for arg in args if arg.literal and arg.text in ("install", *PIP_UNVERIFIED)), None)
        if unknown is not None:
            # An option this parser does not know may take the next word as its value: what comes after is a guess.
            if watched is None:
                return []
            return [self._blocked(tool, context.raw, context.cwd, f"`{tool} {watched}` comes after the option {unknown}, which "
                                                                  "CAVR does not know; put options after the subcommand")]
        if position is not None and not args[position].literal:
            return [self._blocked(tool, context.raw, context.cwd, f"the {tool} subcommand is computed "
                                                                  f"({args[position].text}); CAVR cannot tell what it does")]
        sub = args[position].text if position is not None else None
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

    @staticmethod
    def _subcommand_position(args):
        """(position of the subcommand or None, the first option this parser does not know or None)."""
        position = 0
        while position < len(args) and args[position].text.startswith("-"):
            option = args[position].text
            name, equals, _ = option.partition("=")
            if name in PIP_GLOBAL_VALUES:
                position += 1 if equals else 2
            elif not equals and (option in PIP_GLOBAL_FLAGS or PIP_SHORT_FLAGS.fullmatch(option)):
                position += 1
            else:
                return None, option
        return (position if position < len(args) else None), None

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
                return []  # a script, stdin, or --version / --help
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
                    if module == "pip":
                        return self._pip(rest, context, module_word.end)
                    if module == "uv":
                        return self._uv(rest, context)
                    if module == "pipx":
                        return self._pipx(rest, context)
                    if module == "poetry":
                        return self._poetry(rest, context)
                    return []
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
        if sub in UV_HARMLESS or (sub in UV_FROZEN_HARMLESS and "--frozen" in options) or (sub == "venv" and "--seed" not in options) \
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
        position = 0
        while position < len(args) and args[position].text.startswith("-"):
            option = args[position].text
            if option.split("=")[0] in ("-C", "--directory", "-P", "--project"):
                return [self._blocked("poetry", context.raw, context.cwd, "`poetry -C/--directory/--project` changes "
                                                                          "the project CAVR would check")]
            position += 1
        if position >= len(args):
            return []
        if not args[position].literal:
            return [self._blocked("poetry", context.raw, context.cwd, "the poetry subcommand is computed")]
        sub = args[position].text
        if sub in POETRY_HARMLESS:
            return []
        if sub != "add":
            return [self._blocked(f"poetry {sub}", context.raw, context.cwd,
                                  f"`poetry {sub}` can install from Poetry's own resolution or lockfile, which CAVR does "
                                  "not verify; ask the user to run it")]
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
            if words and words[-1].end == token.start and words[-1].text.isdigit():
                words.pop()  # a file descriptor number: `2>&1`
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


def _command_string(args):
    """The string of `-c STRING` / `--command=STRING` / `-qc STRING` among `args`, or None."""
    for index, arg in enumerate(args):
        text = arg.text
        if text.startswith(("--command=", "--session-command=")):
            return _Word(text.partition("=")[2], arg.start, arg.end, arg.literal, arg.subs)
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
