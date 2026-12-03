// The argument lists the extension gives `asent`. Each value is one array element in `--name=value`
// form, so a value that starts with "-" can never be read as another option, and no shell ever sees it.
import * as path from "path";

export const REPORT_NAME = "asent-report.json";

export function reportFile(folder: string): string {
  return path.join(folder, REPORT_NAME);
}

// The development product gates a private snapshot of the current working tree, including staged, unstaged,
// and non-ignored untracked files. --output-dir puts the report where `report` and the watcher look.
// An empty base is left out: asent then picks the repository's default branch itself.
export function gateArgs(folder: string, base: string): string[] {
  const args = ["gate", "--json", "--head=WORKTREE", `--output-dir=${folder}`];
  const trimmed = base.trim();
  return trimmed ? [...args, `--base=${trimmed}`] : args;
}

export function reportArgs(file: string): string[] {
  return ["report", "--json", `--file=${file}`];
}

export function initArgs(folder: string): string[] {
  return ["init", "--json", `--repository=${folder}`];
}

export function doctorArgs(): string[] {
  return ["doctor", "--json"];
}

// `asent check` of one file, given relative to the folder and after `--`, so a file name can never be an option.
export function checkArgs(folder: string, relative: string): string[] {
  return ["check", "--json", `--repository=${folder}`, "--", relative];
}

// `--auto` connects only a committed .githooks that holds exactly asent's own hook, and writes no file.
export function gitHooksArgs(folder: string): string[] {
  return ["git-hooks", "install", "--auto", "--json", `--repository=${folder}`];
}

export function gitHooksUndoArgs(folder: string): string[] {
  return ["git-hooks", "uninstall", "--keep-files", "--json", `--repository=${folder}`];
}

export function dashboardArgs(): string[] {
  return ["dashboard", "--json"];
}
