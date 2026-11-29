#!/bin/sh
# ASENT CAVR check for Claude Code: a PreToolUse hook on the Bash tool (https://code.claude.com/docs/en/hooks).
# Written by `asent init` or `asent hook install claude-code`; removed by `asent hook uninstall claude-code`.
# asent-check-version: 4
#
# Fail closed. `asent hook claude-code` decides: exit 0 lets the command through (for a VERIFIED install, rewritten
# to the hash-pinned install of the verified files), exit 2 blocks it with the reason on stderr for the agent.
# When asent is missing, or fails to start or answer, a command that names a package installer is blocked with
# the install instructions; any other command passes, so the session stays usable.
# ASENT_BIN may name the asent executable (default: `asent` on PATH).

input=$(cat) || exit 2
asent="${ASENT_BIN:-asent}"
why=""
if command -v "$asent" >/dev/null 2>&1; then
  err_file=$(mktemp 2>/dev/null) || err_file=""
  if [ -n "$err_file" ]; then
    printf '%s' "$input" | "$asent" hook claude-code 2>"$err_file"
    status=$?
    if [ "$status" -eq 0 ]; then
      rm -f "$err_file"
      exit 0
    fi
    if [ "$status" -eq 2 ] && grep -q '^ASENT CAVR blocked' "$err_file"; then
      cat "$err_file" >&2
      rm -f "$err_file"
      exit 2
    fi
    detail=$(head -c 300 "$err_file" | tr '\n' ' ')
    rm -f "$err_file"
    why="\`$asent hook claude-code\` failed (exit $status: $detail)"
  else
    why="no temporary file could be created for asent's answer"
  fi
else
  why="the asent command is not installed (not found on PATH)"
fi

# The input is JSON: a newline, tab or carriage return in the command is written \n, \t, \r; they become spaces.
# The text is then searched twice: with quotes and backslashes removed (p''ip, pi\p) and with them turned into
# spaces (C:\venv\pip.exe). Either match blocks.
installers='(^|[^A-Za-z0-9_.-]|-[A-Za-z]*m)(pip[0-9.]*t?|pipx|uvx?|poetry|pipenv|pdm|conda|mamba|micromamba|easy_install|pip-sync|pip-review|rye|hatch|pixi|piptools)(\.exe)?([^A-Za-z0-9_-]|$)'
spaced=$(printf '%s' "$input" | sed 's/\\[nrt]/ /g')
if printf '%s' "$spaced" | tr -d "'\"\\\\" | grep -Eiq "$installers" ||
   printf '%s' "$spaced" | tr "'\"\\\\" '   ' | grep -Eiq "$installers"; then
  cat >&2 <<EOF
ASENT blocked this command (fail-closed): it may install a Python package, and $why, so CAVR cannot check it.
Install or upgrade ASENT, then retry:   pipx install git+https://github.com/SheharyarAli-Dev/Working-POC
(or set ASENT_BIN to the asent executable). Do not work around this check; tell the user if ASENT cannot be installed.
EOF
  exit 2
fi
exit 0
