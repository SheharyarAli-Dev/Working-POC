// src/check.ts: which saved files are checked, when (debounce / cancel), and how `asent check --json` becomes Problems
// entries. The reports below have the shape backend/cavr/local_check.py writes (tests/test_cavr_check_cli.py); they are
// inputs of a display function, not results.
import * as assert from "assert";
import { configuredFiles, isDependencyFile, readCheck, checkProblems, failureProblem, CheckScheduler, CheckError, CheckReport } from "../../src/check";
import { checkArgs } from "../../src/args";
import { AsentCancelled, AsentNotFound, AsentOutputError } from "../../src/cli";

const row = (over: object = {}) => ({
  line: 2, origin: "requirements.txt:2", requirement: "pypdf==6.19.0", package: "pypdf", version: "6.19.0",
  status: "REJECTED", stage: "advisories", rule: "KNOWN_VULNERABILITY", reason: "affected by 18 known advisories",
  osv_ids: ["GHSA-1"], osv: "OSV: 1 advisories: GHSA-1", deep: null, repair: "repair: proposes pin pypdf==6.21.4 (re-check VERIFIED); not applied",
  ...over,
});
const CODES: Record<string, number> = { VERIFIED: 0, REJECTED: 1, BLOCK: 1, UNRESOLVED: 2 };
const report = (file: object, over: { status?: string; [key: string]: unknown } = {}) => ({
  schema: "asent.check.v1", mode: "working-tree", status: "REJECTED", exit_code: CODES[over.status ?? "REJECTED"], reasons: [],
  files: [{ file: "requirements.txt", kind: "requirements", status: "REJECTED", rule: "R", reason: "why", rows: [], ...file }], ...over,
});

describe("which saved files are checked", () => {
  it("requirements*.txt, pyproject.toml and the lockfile", () => {
    for (const name of ["requirements.txt", "dev-requirements.txt", "requirements-dev.txt", "svc/requirements.txt", "requirements/base.txt", "pyproject.toml", "requirements.in", "requirements/base.in", "pylock.toml",
      "pylock.dev.toml", "dev-constraints.txt", "svc/pyproject.toml", "dependencies.lock.json"]) assert.strictEqual(isDependencyFile(name), true, name);
  });
  it("nothing else", () => {
    for (const name of ["app.py", "README.txt", "docs/requirements.md", "svc/dependencies.lock.json", "", "../requirements.txt",
      "/etc/requirements.txt", "deps/prod.txt"]) assert.strictEqual(isDependencyFile(name), false, name);
  });
  it("the files .asent/config.json names, whatever they are called", () => {
    const names = configuredFiles('{"modules": {"CAVR": {"requirements_files": ["deps/prod.txt", "pins.in", 3]}}}');
    assert.deepStrictEqual(names, ["deps/prod.txt", "pins.in"]);
    assert.ok(isDependencyFile("deps/prod.txt", names) && isDependencyFile("deps\\prod.txt", names) && !isDependencyFile("../pins.in", ["../pins.in"]));
    for (const bad of ["", "{oops", "[]", "null", '{"modules": {"CAVR": {"requirements_files": "x"}}}']) assert.deepStrictEqual(configuredFiles(bad), []);
  });
  it("Windows separators", () => assert.strictEqual(isDependencyFile("svc\\requirements.txt"), true));
});

describe("checkArgs", () => {
  it("an argument array; the file comes after -- so a name can never be an option", () => {
    assert.deepStrictEqual(checkArgs("/w/my project", "--staged.txt"), ["check", "--json", "--repository=/w/my project", "--", "--staged.txt"]);
  });
});

describe("readCheck", () => {
  it("refuses anything that is not a check report", () => {
    for (const bad of [null, [], "x", {}, { schema: "asent.gate.v1" }, report({}, { schema: "asent.check.v2" }),
      report({}, { status: "ACCEPT" }), report({}, { files: "no" })]) {
      assert.throws(() => readCheck(bad, "requirements.txt"), CheckError, JSON.stringify(bad));
    }
  });
  it("refuses a partial report: it would clear the problems of the file", () => {
    const verified = { status: "VERIFIED" };
    for (const bad of [report({}, { ...verified, files: [] }), report({ ...verified, file: "other.txt" }, verified), report({ ...verified, rows: undefined }, verified),
      report({ ...verified, rows: {} }, verified), report({ ...verified, rows: ["x"] }, verified), report({ ...verified, rows: [{}] }, verified),
      report({ ...verified, status: undefined }, verified), report(verified, { ...verified, exit_code: 1 }), report({}, { exit_code: 0 }),
      { ...report(verified, verified), files: [...report(verified, verified).files, ...report(verified, verified).files] }]) {
      assert.throws(() => readCheck(bad, "requirements.txt"), CheckError, JSON.stringify(bad));
    }
  });
  it("accepts a folder below the repository's top, but not a name that only ends alike", () => {
    const at = (file: string) => report({ file, status: "VERIFIED" }, { status: "VERIFIED" });
    assert.deepStrictEqual(checkProblems(readCheck(at("svc/requirements/base.txt"), "requirements\\base.txt")), []);
    assert.throws(() => readCheck(at("dev-requirements.txt"), "requirements.txt"), CheckError);
  });
  it("shows asent's own error text", () => {
    assert.throws(() => readCheck({ error: "asent: unknown command check" }, "requirements.txt"), /unknown command check/);
  });
});

describe("checkProblems", () => {
  const problems = (value: unknown, file = "requirements.txt") => checkProblems(readCheck(value, file));
  it("a rejected line: error on its line, with rule, reason, OSV ids and repair", () => {
    assert.deepStrictEqual(problems(report({ rows: [row()] })), [{
      line: 1, severity: "error",
      message: "CAVR REJECTED KNOWN_VULNERABILITY: pypdf==6.19.0: affected by 18 known advisories. OSV: 1 advisories: GHSA-1. " +
        "repair: proposes pin pypdf==6.21.4 (re-check VERIFIED); not applied",
    }]);
  });
  it("BLOCK is an error and UNRESOLVED a warning; the deep line is included", () => {
    const [block, unresolved] = problems(report({ rows: [row({ status: "BLOCK", line: 1 }), row({ status: "UNRESOLVED", line: 3, deep: "deep: demo==1.0 UNRESOLVED X" })] }));
    assert.deepStrictEqual([block.severity, block.line, unresolved.severity, unresolved.line], ["error", 0, "warning", 2]);
    assert.match(unresolved.message, /deep: demo==1\.0 UNRESOLVED X/);
  });
  it("a VERIFIED line gives no entry", () => {
    assert.deepStrictEqual(problems(report({ status: "VERIFIED", rows: [row({ status: "VERIFIED" })] }, { status: "VERIFIED" })), []);
  });
  it("a file without rows that is not VERIFIED gets one entry on its first line", () => {
    assert.deepStrictEqual(problems(report({ kind: "pyproject", status: "UNRESOLVED", rule: "PYPROJECT_NOT_VERIFIED", reason: "a dependency table changed" }, { status: "UNRESOLVED" })),
      [{ line: 0, severity: "warning", message: "CAVR UNRESOLVED PYPROJECT_NOT_VERIFIED: a dependency table changed" }]);
  });
  it("lockfile rows are about other files: first line, with their origin", () => {
    const [p] = problems(report({ file: "dependencies.lock.json", kind: "lockfile", status: "BLOCK", rows: [row({ status: "BLOCK" })] }), "dependencies.lock.json");
    assert.strictEqual(p.line, 0);
    assert.match(p.message, /requirements\.txt:2/);
  });
  it("no file in the report and not VERIFIED: the reasons are shown, never silence", () => {
    assert.deepStrictEqual(problems(report({}, { status: "UNRESOLVED", files: [], reasons: ["internal error in the CAVR check: boom"] })),
      [{ line: 0, severity: "warning", message: "CAVR UNRESOLVED: internal error in the CAVR check: boom" }]);
  });
  it("a status that contradicts its rows or is unknown is never shown as verified", () => {
    assert.strictEqual(problems(report({ status: "VERIFIED", rows: [] }, { status: "UNRESOLVED" })).length, 1);
    assert.strictEqual(problems(report({ rows: [row({ status: "FINE" })] }))[0].severity, "warning");
  });
  it("line breaks and odd values in the report stay inside one line", () => {
    const [p] = problems(report({ rows: [row({ reason: "a\nb", line: -4, rule: 7, osv: {}, repair: null })] }));
    assert.strictEqual(p.line, 0);
    assert.doesNotMatch(p.message, /\n/);
  });
});

describe("failureProblem: a check that could not run is a warning, never silence", () => {
  for (const e of [new AsentNotFound("asent", "ENOENT"), new AsentOutputError("check", 2, "usage: asent"), new AsentCancelled("timed out"), new Error("x\ny")]) {
    it(e.message.split("\n")[0], () => {
      const p = failureProblem(e);
      assert.strictEqual(p.severity, "warning");
      assert.match(p.message, /^CAVR UNRESOLVED: the check could not run: /);
      assert.doesNotMatch(p.message, /\n/);
    });
  }
});

// --- scheduler -------------------------------------------------------------------------------------

class FakeTimers {
  now = 0;
  private next = 1;
  private timers = new Map<number, { at: number; fn: () => void }>();
  set = (fn: () => void, ms: number): number => { this.timers.set(this.next, { at: this.now + ms, fn }); return this.next++; };
  clear = (id: number): void => { this.timers.delete(id); };
  advance(ms: number): void {
    this.now += ms;
    for (const [id, t] of [...this.timers]) if (t.at <= this.now && this.timers.delete(id)) t.fn();
  }
}
const settle = () => new Promise((r) => setImmediate(r));

describe("CheckScheduler", () => {
  const setup = () => {
    const timers = new FakeTimers();
    const runs: { key: string; signal: AbortSignal; done: (r: CheckReport) => void; fail: (e: Error) => void }[] = [];
    const results: [string, string][] = [];
    const busy: boolean[] = [];
    const scheduler = new CheckScheduler<CheckReport>({
      delayMs: 1500, set: timers.set, clear: timers.clear,
      run: (key, signal) => new Promise((done, fail) => runs.push({ key, signal, done, fail })),
      result: (key, r) => results.push([key, r.status]),
      failure: (key, e) => results.push([key, (e as Error).message]),
      busy: (b) => busy.push(b),
    });
    return { timers, runs, results, busy, scheduler };
  };
  const ok = (status: string) => ({ status, files: [], reasons: [] }) as unknown as CheckReport;

  it("waits 1.5 s after the last save of a file, and runs once", () => {
    const { timers, runs, scheduler } = setup();
    scheduler.saved("a"); timers.advance(1000);
    scheduler.saved("a"); timers.advance(1000);
    assert.strictEqual(runs.length, 0);
    timers.advance(500);
    assert.deepStrictEqual(runs.map((r) => r.key), ["a"]);
  });
  it("saving returns at once: nothing runs during the save", () => {
    const { runs, scheduler } = setup();
    assert.strictEqual(scheduler.saved("a"), undefined);
    assert.strictEqual(runs.length, 0);
  });
  it("a newer save stops the run of the older one, whose result is dropped", async () => {
    const { timers, runs, results, scheduler } = setup();
    scheduler.saved("a"); timers.advance(1500);
    scheduler.saved("a");
    assert.strictEqual(runs[0].signal.aborted, true);
    timers.advance(1500);
    runs[0].done(ok("OLD")); runs[1].done(ok("NEW"));
    await settle();
    assert.deepStrictEqual(results, [["a", "NEW"]]);
  });
  it("a stopped run's error is dropped, a real failure is reported", async () => {
    const { timers, runs, results, scheduler } = setup();
    scheduler.saved("a"); timers.advance(1500);
    scheduler.saved("a"); runs[0].fail(new AsentCancelled("cancelled"));
    timers.advance(1500); runs[1].fail(new Error("boom"));
    await settle();
    assert.deepStrictEqual(results, [["a", "boom"]]);
  });
  it("a run that throws at once is reported too", async () => {
    const timers = new FakeTimers();
    const errors: string[] = [];
    const scheduler = new CheckScheduler<CheckReport>({ delayMs: 10, set: timers.set, clear: timers.clear,
      run: () => { throw new Error("not found"); }, result: () => undefined, failure: (_k, e) => errors.push((e as Error).message), busy: () => undefined });
    scheduler.saved("a"); timers.advance(10);
    await settle();
    assert.deepStrictEqual(errors, ["not found"]);
  });
  it("files are independent; busy is true until the last one ends", async () => {
    const { timers, runs, busy, scheduler } = setup();
    scheduler.saved("a"); scheduler.saved("b"); timers.advance(1500);
    assert.strictEqual(runs.length, 2);
    runs[0].done(ok("VERIFIED")); await settle();
    assert.strictEqual(busy[busy.length - 1], true);
    runs[1].done(ok("VERIFIED")); await settle();
    assert.strictEqual(busy[busy.length - 1], false);
  });
  it("forget and dispose stop timers and runs", async () => {
    const { timers, runs, results, scheduler } = setup();
    scheduler.saved("a"); scheduler.forget("a"); timers.advance(5000);
    assert.strictEqual(runs.length, 0);
    scheduler.saved("b"); timers.advance(1500); scheduler.saved("c"); scheduler.dispose(); timers.advance(5000);
    assert.strictEqual(runs[0].signal.aborted, true);
    runs[0].done(ok("X")); await settle();
    assert.deepStrictEqual([runs.length, results.length], [1, 0]);
    scheduler.saved("d"); timers.advance(5000);
    assert.strictEqual(runs.length, 1);
  });
});
