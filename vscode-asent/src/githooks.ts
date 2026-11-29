// Reads `asent git-hooks install --auto --json` (backend/cavr/git_hooks.py), which connects the committed
// .githooks/pre-commit. It decides nothing: asent never overrides an existing hooks path, and the extension only says
// what asent did. No vscode import, so it is unit-tested in plain Node.

const STATES = ["set", "already", "connected", "kept-existing", "other-hooks", "opted-out", "not-ours", "not-executable"];

export interface GitHooks {
  state: string;
  line: string | null;
  existing: string | null;
}

export interface Notice {
  text: string; // fixed text: nothing from the repository is put into a notification
  undo: string; // the button that records "not here" (asent git-hooks uninstall --keep-files)
  details: string[]; // for the output channel
}

export class GitHooksError extends Error {}

export function readGitHooks(value: unknown): GitHooks {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw new GitHooksError("not an asent git-hooks result");
  const v = value as Record<string, unknown>;
  if (typeof v.error === "string") throw new GitHooksError(v.error);
  if (typeof v.hooks_path !== "string" || !STATES.includes(v.hooks_path)) throw new GitHooksError("not an asent git-hooks result");
  const str = (x: unknown) => (typeof x === "string" ? x : null);
  return { state: v.hooks_path, line: str(v.line), existing: str(v.existing) };
}

export function gitHooksNotice(result: GitHooks): Notice | null {
  if (result.state === "set") {
    return { text: "ASENT: commits in this repository now run the CAVR check of staged dependency files (core.hooksPath = .githooks).",
      undo: "Undo", details: [] };
  }
  if (result.state === "not-executable") {
    return {
      text: "ASENT: the committed git hook is not executable, so git ignores it and commits are not checked.",
      undo: "Don't show again",
      details: ["git ignores .githooks/pre-commit because it is not executable. Run `asent git-hooks install`, then commit the mode."],
    };
  }
  if (result.state === "kept-existing") {
    return {
      text: "ASENT: this repository's git hooks were left as they are. To check staged dependency files, add one line to your pre-commit and pre-merge-commit hooks.",
      undo: "Don't show again",
      details: [`git hooks left as they are: ${result.existing ?? "there are hooks already"}. Add this line to its pre-commit and pre-merge-commit hooks (executable files):`, `  ${result.line ?? ""}`],
    };
  }
  return null;
}
