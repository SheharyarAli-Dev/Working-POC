#!/bin/sh
# ASENT CAVR check of staged dependency files (git pre-commit and pre-merge-commit hook).
# Written by `asent init` or `asent git-hooks install`; removed by `asent git-hooks uninstall`.
# asent-pre-commit-version: 1
#
# Fail closed. `asent check --staged` decides: exit 0 VERIFIED (also when no dependency file is staged) lets the commit
# through, anything else blocks it. When asent is missing or cannot run the check, a commit is blocked if a staged name
# looks like a dependency file. A commit can skip this on purpose (git commit --no-verify); the required `asent gate`
# check on the pull request cannot be skipped that way.
# ASENT_BIN may name the asent executable (default: `asent` on PATH).

asent="${ASENT_BIN:-asent}"
if command -v "$asent" >/dev/null 2>&1; then
  output=$("$asent" check --staged 2>&1)
  status=$?
  [ "$status" -eq 0 ] && exit 0
  if printf '%s\n' "$output" | LC_ALL=C grep -q '^CAVR check: '; then # the report, also when a warning was printed first
    printf '%s\n' "$output" >&2
    if [ "$status" -eq 1 ]; then
      echo "ASENT blocked this commit: a staged dependency is rejected or not allowed (see above)." >&2
    else
      echo "ASENT blocked this commit (fail-closed): CAVR could not decide (see above)." >&2
    fi
    exit 1
  fi
  why="\`$asent check --staged\` could not run (exit $status; an older asent needs upgrading)"
else
  why="the asent command is not installed"
fi

# Without an answer from asent: one name per line (NUL-separated, so git quotes nothing; a newline in a name becomes ?).
# If git fails, a name that matches is printed instead, so that the commit is blocked.
staged=$({ git diff --cached --name-only --no-renames --no-ext-diff -z || printf 'requirements.txt'; } | LC_ALL=C tr '\n\000' '?\n') || staged=requirements.txt
dependency='(^|/)([^/]*requirements[^/]*\.(txt|in)|[^/]*constraints[^/]*\.txt|pylock(\.[^/]*)?\.toml|pyproject\.toml|poetry\.lock|uv\.lock|pdm\.lock|Pipfile|Pipfile\.lock|setup\.py|setup\.cfg)$|(^|/)requirements/(.*/)?[^/]*\.(txt|in)$|^dependencies\.lock\.json$'
printf '%s\n' "$staged" | LC_ALL=C grep -Eq "$dependency"
[ "$?" -eq 1 ] && exit 0 # grep says 1 only for "no line matches"; an error is not a pass
cat >&2 <<MESSAGE
ASENT blocked this commit (fail-closed): dependency files are staged and $why, so CAVR cannot check them.
Install or upgrade ASENT, then commit again:   pipx install git+https://github.com/SheharyarAli-Dev/Working-POC
(or set ASENT_BIN to the asent executable).
MESSAGE
exit 1
