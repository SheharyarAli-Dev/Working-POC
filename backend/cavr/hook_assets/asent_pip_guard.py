# asent-guard-version: 1
# Written into this virtual environment by `asent init` / `asent guard install`; removed by `asent guard uninstall`.
#
# `asent_pip_guard.pth` imports this module at every start of this environment's Python, so it does as little as
# possible: it puts one finder on sys.meta_path that answers for a single name, pip's `pip._internal.cli.main`, and
# imports nothing. Only when pip itself is started is that module's `main` wrapped: a pip command that can install
# (a PIP_WATCHED word, or a subcommand that is not in PIP_HARMLESS) is first checked by `asent guard check`, the same check as the Claude Code hook. VERIFIED: pip runs the
# hash-pinned install of exactly the verified files. Anything else, also asent missing or failing: pip exits 2 and
# nothing is installed (fail closed). Every other pip command, and every Python that is not pip, is not affected.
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
TARGET = "pip._internal.cli.main"
TIMEOUT_SECONDS = 300  # `asent guard check` answers within its own 270 s deadline
INSTALL_HINT = ("Install or upgrade ASENT, then retry:   pipx install git+https://github.com/SheharyarAli-Dev/Working-POC\n"
                "(or set ASENT_BIN to the asent executable). Do not work around this check.")


class PipGuardFinder:
    @classmethod
    def find_spec(cls, name, path=None, target=None):
        if name != TARGET:
            return None
        for finder in sys.meta_path:
            find = getattr(finder, "find_spec", None)
            spec = find(name, path, target) if find is not None and finder is not cls else None
            if spec is not None:
                spec.loader = GuardedLoader(spec.loader)
                return spec
        return None


class GuardedLoader:
    """pip's own loader; after it ran the module, `main` is the guarded one. A failure here means pip does not run."""

    def __init__(self, loader):
        self.loader = loader

    def __getattr__(self, name):
        return getattr(self.loader, name)

    def create_module(self, spec):
        return self.loader.create_module(spec)

    def exec_module(self, module):
        self.loader.exec_module(module)
        module.main = guarded(module.main)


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
        if passes(argv):
            return original(argv)
        answer = ask("pip", argv)
        if answer["decision"] == "allow":
            return original(argv)
        if answer["decision"] == "run":
            import os
            # pip's --isolated still reads the global and this environment's pip.conf, which could add a requirement.
            os.environ["PIP_CONFIG_FILE"] = os.devnull
            if answer.get("message"):
                sys.stderr.write(answer["message"] + "\n")
            return original(answer["argv"])
        sys.stderr.write(answer["message"] + "\n")
        return 2

    return main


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
