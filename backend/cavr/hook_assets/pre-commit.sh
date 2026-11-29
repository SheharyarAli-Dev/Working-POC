#!/bin/sh
# ASENT CAVR check of staged dependency files (git pre-commit hook).
# Written by `asent init` or `asent git-hooks install`; removed by `asent git-hooks uninstall`.
# asent-pre-commit-version: 1
#
# Fail closed. Nothing happens when no dependency file is staged. Otherwise `asent check --staged` decides: exit 0
# VERIFIED lets the commit through; anything else, also asent missing or failing, blocks it. A commit can skip this on
# purpose (git commit --no-verify); the required `asent gate` check on the pull request cannot be skipped that way.
# ASENT_BIN may name the asent executable (default: `asent` on PATH).

staged=$(git -c core.quotePath=false diff --cached --name-only --no-renames --no-ext-diff) || {
  echo "ASENT blocked this commit (fail-closed): the staged files could not be listed." >&2
  exit 1
}
dependency='(^|/)(requirements[^/]*\.txt|pyproject\.toml|poetry\.lock|uv\.lock|pdm\.lock|Pipfile|Pipfile\.lock|setup\.py|setup\.cfg)"?$|(^|/)"?requirements/(.*/)?[^/]*\.txt"?$|^dependencies\.lock\.json$'
printf '%s\n' "$staged" | grep -Eq "$dependency" || exit 0

asent="${ASENT_BIN:-asent}"
if ! command -v "$asent" >/dev/null 2>&1; then
  cat >&2 <<'MESSAGE'
ASENT blocked this commit (fail-closed): dependency files are staged and the asent command is not installed, so CAVR cannot check them.
Install ASENT, then commit again:   pipx install git+https://github.com/SheharyarAli-Dev/Working-POC
(or set ASENT_BIN to the asent executable).
MESSAGE
  exit 1
fi
"$asent" check --staged >&2
status=$?
[ "$status" -eq 0 ] && exit 0
case "$status" in
  1) echo "ASENT blocked this commit: a staged dependency is rejected or not allowed (see above)." >&2 ;;
  *) echo "ASENT blocked this commit (fail-closed): CAVR could not decide, or asent could not run the check (exit $status; an older asent needs upgrading)." >&2 ;;
esac
exit 1
