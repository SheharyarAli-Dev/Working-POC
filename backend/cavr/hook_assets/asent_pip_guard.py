# asent-guard-version: 1
# Written into this virtual environment by `asent init` / `asent guard install`; removed by `asent guard uninstall`.
#
# `asent_pip_guard.pth` imports this module at every start of this environment's Python, so it does as little as
# possible: it puts one finder on sys.meta_path that answers only for some names of pip, and imports nothing. Only when
# pip itself is started are its entry points wrapped (ENTRIES: their module and function changed over the versions): a
# pip command that can install (a PIP_WATCHED word, or a subcommand that is not in PIP_HARMLESS) is first checked by
# `asent guard check`, the same check as the Claude Code hook. VERIFIED: pip runs the hash-pinned install of exactly the
# verified files. Anything else, also asent missing or failing: pip exits 2 and nothing is installed (fail closed).
#
# No list of entry points is complete (pip 26.3 added `cli`), so pip's command objects are the second stop: one that can
# install runs only inside an entry point that got asent's answer. A pip that starts in an unknown way is blocked there,
# and a pip whose command modules are not where they are expected is not imported at all. Every other pip command, and
# every Python that is not pip, is not affected.
#
# `uv` and `poetry` do not use this environment's pip; the shims `bin/uv` and `bin/poetry` call `shim()` below. They
# work only while the environment is activated (they must come first on PATH).
import sys

PIP_WATCHED = ("install", "download", "wheel", "lock")
PIP_HARMLESS = ("uninstall", "freeze", "inspect", "list", "show", "check", "config", "search", "cache", "index", "hash",
                "completion", "debug", "help")
PIP_FLAGS = ("-q", "-v", "--quiet", "--verbose", "--isolated", "--no-input", "--disable-pip-version-check", "--no-cache-dir", "--no-color",
             "--no-python-version-warning", "--require-virtualenv", "--debug")  # known not to take the next word as their value
# What a shim passes on without asking: how the command must start. Everything else is asked about, also what is new.
TOOL_HARMLESS = {"uv": (("--version",), ("-V",), ("--help",), ("-h",), ("help",), ("cache",), ("python",), ("init",),
                        ("pip", "list"), ("pip", "show"), ("pip", "freeze"), ("pip", "check"), ("pip", "tree"), ("pip", "uninstall")),
                 "poetry": (("--version",), ("-V",), ("--help",), ("-h",), ("help",), ("about",), ("check",), ("config",),
                            ("env",), ("init",), ("list",), ("new",), ("search",), ("show",), ("source",), ("version",))}
# Where pip starts: pip 20 and later (`main`; since 26.3 also `cli`), 19.3, and 10 to 19.2.
ENTRIES = ("pip._internal.cli.main", "pip._internal.main", "pip._internal")
ENTRY_FUNCTIONS = ("main", "cli")
COMMANDS = "pip._internal.commands."
HARMLESS_COMMANDS = PIP_HARMLESS + ("configuration",)  # the module of `pip config`
LAYOUT = {"pip": ("_internal", "commands", "install.py"), "pip._internal": ("commands", "install.py")}
APPROVED = []  # not empty while pip runs a command that asent allowed
TIMEOUT_SECONDS = 300  # `asent guard check` answers within its own 270 s deadline
INSTALL_HINT = ("Install or upgrade ASENT, then retry:   pipx install git+https://github.com/SheharyarAli-Dev/Working-POC\n"
                "(or set ASENT_BIN to the asent executable). Do not work around this check.")
UNKNOWN_PIP = ("ASENT blocked pip (fail-closed): this pip is not one the ASENT guard knows (%s), so it cannot check what would be "
               "installed. Upgrade ASENT, then run `asent guard install`; or use an older pip.")


class PipGuardFinder:
    @classmethod
    def find_spec(cls, name, path=None, target=None):
        command = name[len(COMMANDS):] if name.startswith(COMMANDS) else ""
        if name not in LAYOUT and name not in ENTRIES and (not command or command in HARMLESS_COMMANDS):
            return None
        for finder in sys.meta_path:
            find = getattr(finder, "find_spec", None)
            spec = find(name, path, target) if find is not None and finder is not cls else None
            if spec is not None:
                if name in LAYOUT:
                    check_layout(spec, LAYOUT[name])
                if name != "pip":
                    spec.loader = GuardedLoader(spec.loader)
                return spec
        return None


def check_layout(spec, parts):
    """Refuse a pip whose install command is not where the guard would see it."""
    import os
    folders = list(spec.submodule_search_locations or ())
    if len(folders) != 1 or not os.path.isfile(os.path.join(folders[0], *parts)):
        why = UNKNOWN_PIP % (folders[0] if folders else spec.origin)
        sys.stderr.write(why + "\n")
        raise ImportError(why)


class GuardedLoader:
    """pip's own loader; after it ran the module, its entry points or commands are the guarded ones."""

    def __init__(self, loader):
        self.loader = loader

    def __getattr__(self, name):
        return getattr(self.loader, name)

    def create_module(self, spec):
        return self.loader.create_module(spec)

    def exec_module(self, module):
        self.loader.exec_module(module)
        if module.__name__ in ENTRIES:
            for name in ENTRY_FUNCTIONS:
                if callable(getattr(module, name, None)):
                    setattr(module, name, guarded(getattr(module, name)))
        else:
            guard_commands(module)


def guard_commands(module):
    """Every command class of `module` runs only when asent allowed it."""
    found = [value for value in vars(module).values()
             if isinstance(value, type) and value.__module__ == module.__name__ and callable(getattr(value, "run", None))]
    if not found and module.__name__[len(COMMANDS):] in PIP_WATCHED:
        raise ImportError(UNKNOWN_PIP % module.__name__)
    for value in found:
        for name in ("main", "run"):
            if callable(getattr(value, name, None)):
                setattr(value, name, only_approved(getattr(value, name)))


def only_approved(original):
    def method(*args, **kwargs):
        if APPROVED:
            return original(*args, **kwargs)
        sys.stderr.write(UNKNOWN_PIP % "it was not started through an entry point the guard knows" + "\n")
        return 2

    return method


def passes(argv):
    """True for a pip command that is known to install nothing; everything else is asked about."""
    if any(word in PIP_WATCHED for word in argv):
        return False
    words = list(argv)
    while words and words[0] in PIP_FLAGS:
        words.pop(0)
    if words and words[0] == "config" and "edit" in words:
        return False  # it runs an editor command
    return all(word.startswith("-") for word in words) or words[0] in PIP_HARMLESS


def guarded(original):
    def main(args=None):
        argv = list(sys.argv[1:] if args is None else args)
        if APPROVED or passes(argv):  # APPROVED: one entry point calls another one
            return original(argv)
        answer = ask("pip", argv)
        if answer["decision"] == "allow":
            return approved(original, argv)
        if answer["decision"] == "run":
            import os
            # pip's --isolated still reads the global and this environment's pip.conf, which could add a requirement.
            os.environ["PIP_CONFIG_FILE"] = os.devnull
            if answer.get("message"):
                sys.stderr.write(answer["message"] + "\n")
            return approved(original, answer["argv"])
        sys.stderr.write(answer["message"] + "\n")
        return 2

    return main


def approved(original, argv):
    APPROVED.append(True)
    try:
        return original(argv)
    finally:
        APPROVED.pop()


def ask(tool, argv):
    """{"decision": "allow" | "run" | "block", ...} from `asent guard check`; anything unexpected is "block"."""
    import json
    import os
    import shutil
    import subprocess
    asent = shutil.which(os.environ.get("ASENT_BIN") or "asent")
    if asent is None:
        return _block("the asent command is not installed (not found on PATH)")
    env = {key: value for key, value in os.environ.items() if key not in ("PYTHONHOME", "PYTHONPATH", "__PYVENV_LAUNCHER__")}
    try:
        payload = {"tool": tool, "argv": argv, "cwd": os.getcwd(), "project": os.path.dirname(os.path.abspath(sys.prefix))}
        done = subprocess.run([asent, "guard", "check"], input=json.dumps(payload).encode(), stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=TIMEOUT_SECONDS, env=env)
        answer = json.loads(done.stdout.decode("utf-8")) if done.returncode == 0 else None
    except Exception as exc:
        return _block("`asent guard check` failed (%s: %s)" % (type(exc).__name__, exc))
    if not isinstance(answer, dict):
        return _block("`asent guard check` failed (exit %s: %s)"
                      % (done.returncode, done.stderr.decode("utf-8", "replace").strip()[:300]))
    decision, argv_, message = answer.get("decision"), answer.get("argv"), answer.get("message")
    if decision == "allow":
        return {"decision": "allow"}
    if decision == "run" and tool == "pip" and isinstance(argv_, list) and argv_ and all(isinstance(a, str) for a in argv_):
        return {"decision": "run", "argv": argv_, "message": message if isinstance(message, str) else ""}
    if decision == "block" and isinstance(message, str) and message:
        return {"decision": "block", "message": message}
    return _block("`asent guard check` gave an answer that cannot be used")


def _block(why):
    return {"decision": "block", "message": "ASENT blocked this command (fail-closed): it can install a Python package, and "
                                            "%s, so CAVR cannot check it.\n%s" % (why, INSTALL_HINT)}


def shim(tool, here):
    """`bin/uv` and `bin/poetry` in directory `here`: check, then become the real tool later on PATH. Never returns."""
    import os
    argv = sys.argv[1:]
    if argv and not any(tuple(argv[:len(start)]) == start for start in TOOL_HARMLESS[tool]):
        answer = ask(tool, argv)
        if answer["decision"] != "allow":
            sys.stderr.write(answer["message"] + "\n")
            raise SystemExit(2)
    here = os.path.realpath(here)
    for directory in os.environ.get("PATH", "").split(os.pathsep):
        if not directory or os.path.realpath(directory) == here:
            continue
        candidate = os.path.join(directory, tool)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            os.execv(candidate, [tool] + argv)
    sys.stderr.write("%s: command not found (the ASENT guard found no other %s on PATH)\n" % (tool, tool))
    raise SystemExit(127)


sys.meta_path.insert(0, PipGuardFinder)
