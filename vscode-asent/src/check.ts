// CAVR's check of a saved dependency file: which files, when, and how the report of `asent check --json`
// (schema asent.check.v1, backend/cavr/local_check.py) becomes Problems entries. It decides nothing: statuses, rules and
// reasons are copied. Fail closed: a report it cannot read, or a check that could not run, is a warning, never silence.
// No vscode import, so it is unit-tested in plain Node.

export const CHECK_SCHEMA = "asent.check.v1";
export const CHECK_DELAY_MS = 1500;
const EXIT_CODES: Record<string, number> = { VERIFIED: 0, REJECTED: 1, BLOCK: 1, UNRESOLVED: 2 };
const STATUSES = Object.keys(EXIT_CODES);

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const str = (v: unknown): string | null => (typeof v === "string" ? v : null);
const oneLine = (s: string) => s.replace(/\s+/g, " ").trim();

export interface Problem {
  line: number; // 0-based
  severity: "error" | "warning";
  message: string;
}

export interface CheckReport {
  status: string;
  files: Obj[];
  reasons: string[];
}

export class CheckError extends Error {}

/** The requirements files the folder's .asent/config.json names. It only picks files to check: asent decides by the base's config. */
export function configuredFiles(configText: string): string[] {
  try {
    const files = JSON.parse(configText)?.modules?.CAVR?.requirements_files;
    return Array.isArray(files) ? files.filter((f): f is string => typeof f === "string") : [];
  } catch {
    return [];
  }
}

/** *requirements*.txt, the configured ones, pyproject.toml and the lockfile, by path relative to the workspace folder. */
export function isDependencyFile(relative: string, configured: string[] = []): boolean {
  const parts = relative.replace(/\\/g, "/").split("/");
  if (!relative || parts[0] === "" || parts.includes("..") || /^[A-Za-z]:/.test(relative)) return false;
  const name = parts[parts.length - 1];
  if (configured.includes(parts.join("/")) || /requirements.*\.txt$/.test(name) || (name.endsWith(".txt") && parts.slice(0, -1).includes("requirements"))) return true;
  if (/requirements.*\.in$/.test(name) || (name.endsWith(".in") && parts.slice(0, -1).includes("requirements")) || /constraints.*\.txt$/.test(name) || /^pylock(\..*)?\.toml$/.test(name)) return true;
  return name === "pyproject.toml" || (parts.length === 1 && name === "dependencies.lock.json");
}

/**
 * The report about `file` (relative to the workspace folder, which may lie below the repository's top). Anything partial
 * is refused: a report without rows, about other files, or whose exit code says something else would hide a problem.
 */
export function readCheck(value: unknown, file: string): CheckReport {
  if (isObj(value) && typeof value.error === "string") throw new CheckError(value.error);
  if (!isObj(value) || value.schema !== CHECK_SCHEMA) throw new CheckError(`not a CAVR check report (expected schema ${CHECK_SCHEMA})`);
  if (typeof value.status !== "string" || !STATUSES.includes(value.status)) throw new CheckError("the check report has no known status");
  if (!Array.isArray(value.files) || !value.files.every(isObj)) throw new CheckError("the check report has no list of files");
  if (value.exit_code !== EXIT_CODES[value.status]) throw new CheckError("the check report's exit code does not match its status");
  for (const entry of value.files as Obj[]) {
    if (!Array.isArray(entry.rows) || !entry.rows.every((row) => isObj(row) && typeof row.status === "string") || typeof entry.status !== "string") {
      throw new CheckError("the check report has a file without a status or rows");
    }
    if (!sameFile(entry.file, file)) throw new CheckError("the check report is about another file");
  }
  if (value.files.length > 1 || (value.files.length === 0 && value.status === "VERIFIED")) throw new CheckError("the check report is not about this file");
  const reasons = Array.isArray(value.reasons) ? value.reasons.filter((r): r is string => typeof r === "string") : [];
  return { status: value.status, files: value.files as Obj[], reasons };
}

const sameFile = (reported: unknown, asked: string): boolean => {
  const wanted = asked.replace(/\\/g, "/");
  return typeof reported === "string" && (reported === wanted || reported.endsWith("/" + wanted));
};
const severity = (status: unknown): Problem["severity"] => (status === "REJECTED" || status === "BLOCK" ? "error" : "warning");
const lineOf = (v: unknown): number => (Number.isInteger(v) && (v as number) >= 1 ? (v as number) - 1 : 0);

/** The entries for the one saved file: one per line that is not VERIFIED. */
export function checkProblems(report: CheckReport): Problem[] {
  const out: Problem[] = [];
  for (const file of report.files) {
    const rows = Array.isArray(file.rows) ? file.rows.filter(isObj) : [];
    const before = out.length;
    for (const row of rows) {
      if (row.status === "VERIFIED") continue;
      // A lockfile change re-checks other files: their line numbers are not lines of the lockfile.
      const elsewhere = file.kind === "lockfile";
      const parts = [`CAVR ${str(row.status) ?? "?"} ${str(row.rule) ?? "?"}: ${elsewhere ? `${str(row.origin) ?? "?"}: ` : ""}` +
        `${str(row.requirement) ?? "?"}: ${str(row.reason) ?? ""}`];
      for (const key of ["osv", "deep", "repair"]) if (str(row[key])) parts.push(str(row[key])!);
      out.push({ line: elsewhere ? 0 : lineOf(row.line), severity: severity(row.status), message: oneLine(parts.join(". ")) });
    }
    if (out.length === before && file.status !== "VERIFIED") {
      out.push({ line: 0, severity: severity(file.status), message: oneLine(`CAVR ${str(file.status) ?? "?"} ${str(file.rule) ?? "?"}: ${str(file.reason) ?? ""}`) });
    }
  }
  if (!out.length && report.status !== "VERIFIED") {
    out.push({ line: 0, severity: severity(report.status), message: oneLine(`CAVR ${report.status}: ${report.reasons.join("; ") || "the report gives no reason"}`) });
  }
  return out;
}

export function failureProblem(e: unknown): Problem {
  return { line: 0, severity: "warning", message: oneLine(`CAVR UNRESOLVED: the check could not run: ${e instanceof Error ? e.message : String(e)}`) };
}

export interface SchedulerOptions<R> {
  delayMs: number;
  run(key: string, signal: AbortSignal): Promise<R>;
  result(key: string, report: R): void;
  failure(key: string, error: unknown): void;
  busy(running: boolean): void;
  set?(fn: () => void, ms: number): number;
  clear?(id: number): void;
}

/**
 * Runs one check per file, `delayMs` after its last save. A newer save stops the older run and drops its result, so
 * what is shown is always about the newest content. `saved` only sets a timer: it never delays the editor.
 */
export class CheckScheduler<R> {
  private timers = new Map<string, number>();
  private running = new Map<string, AbortController>();
  private disposed = false;
  private readonly set: (fn: () => void, ms: number) => number;
  private readonly clear: (id: number) => void;

  constructor(private readonly options: SchedulerOptions<R>) {
    this.set = options.set ?? ((fn, ms) => setTimeout(fn, ms) as unknown as number);
    this.clear = options.clear ?? ((id) => clearTimeout(id));
  }

  saved(key: string): void {
    this.forget(key);
    if (this.disposed) return;
    this.timers.set(key, this.set(() => { this.timers.delete(key); void this.start(key); }, this.options.delayMs));
  }

  /** Stops the timer and the run of one file (it was saved again, or deleted). */
  forget(key: string): void {
    const timer = this.timers.get(key);
    if (timer !== undefined) this.clear(timer);
    this.timers.delete(key);
    const run = this.running.get(key);
    if (!run) return;
    this.running.delete(key);
    run.abort();
    this.options.busy(this.running.size > 0);
  }

  dispose(): void {
    this.disposed = true;
    for (const key of [...this.timers.keys(), ...this.running.keys()]) this.forget(key);
  }

  private async start(key: string): Promise<void> {
    const controller = new AbortController();
    this.running.set(key, controller);
    this.options.busy(true);
    const current = () => this.running.get(key) === controller;
    try {
      const report = await this.options.run(key, controller.signal);
      if (current()) this.options.result(key, report);
    } catch (e) {
      if (current()) this.options.failure(key, e);
    } finally {
      if (current()) {
        this.running.delete(key);
        this.options.busy(this.running.size > 0);
      }
    }
  }
}
