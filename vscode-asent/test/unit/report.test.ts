// src/report.ts on real `asent gate --json` reports (test/fixtures/reports), and on broken input.
import * as assert from "assert";
import * as fs from "fs";
import * as path from "path";
import { parseReport, fromJson, ReportError, GateReport } from "../../src/report";
import { fixtureJson, fixtureText, hasFixture } from "./fixtures";

const card = (report: GateReport, key: string) => {
  const found = report.modules.find((m) => m.key === key);
  assert.ok(found, `no ${key} card`);
  return found;
};

describe("parseReport on real gate reports", () => {
  it("ACCEPT: decision, commits, config digest, CAVR pass and disabled modules never shown as passed", () => {
    const raw = fixtureJson("reports", "accept.json");
    const report = parseReport(fixtureText("reports", "accept.json"));
    assert.strictEqual(report.decision, "ACCEPT");
    assert.strictEqual(report.exitCode, 0);
    assert.deepStrictEqual(report.base, { ref: raw.base.ref, sha: raw.base.sha });
    assert.deepStrictEqual(report.head, { ref: raw.head.ref, sha: raw.head.sha });
    assert.strictEqual(report.configDigest, raw.config.digest);
    assert.match(report.configDigest ?? "", /^[0-9a-f]{64}$/);
    assert.deepStrictEqual(report.modules.map((m) => [m.key, m.title]), [["CAVR", "CAVR"], ["SATRA", "SATRA-RV"], ["SABLE", "SABLE"]]);
    const cavr = card(report, "CAVR");
    assert.strictEqual(cavr.result, "pass");
    assert.strictEqual(cavr.status, "VERIFIED");
    assert.strictEqual(cavr.reason, raw.modules.CAVR.reason);
    for (const key of ["SATRA", "SABLE"]) {
      assert.strictEqual(card(report, key).result, "not assessed (disabled by base config)");
      assert.strictEqual(card(report, key).assessed, false);
    }
    assert.strictEqual(report.findings.length, 0, "an ACCEPT has nothing for the Problems tab");
  });

  it("retains the backend run ID so the API evidence is matched without guessing", () => {
    const raw = fixtureJson("reports", "accept.json");
    raw.run_id = "run-bound-to-backend";
    assert.strictEqual(fromJson(raw).runId, "run-bound-to-backend");
  });

  it("ACCEPT: CAVR key evidence names the verified package with its real SHA-256", () => {
    const report = parseReport(fixtureText("reports", "accept.json"));
    const evidence = card(report, "CAVR").evidence.join("\n");
    assert.match(evidence, /requirements\.txt: VERIFIED ALL_CHECKS_PASSED/);
    assert.match(evidence, /pypdf==6\.19\.0: VERIFIED, sha256 7e5d6e730e7d/);
  });

  it("CAVR BLOCK: the denylist rule is the evidence, and requirements.txt goes to the Problems tab without a line", () => {
    const report = parseReport(fixtureText("reports", "cavr-block.json"));
    assert.strictEqual(report.decision, "BLOCK");
    assert.strictEqual(report.exitCode, 1);
    assert.deepStrictEqual(report.reasons, ["CAVR: REJECTED"]);
    const cavr = card(report, "CAVR");
    assert.strictEqual(cavr.result, "block");
    assert.strictEqual(cavr.status, "REJECTED");
    assert.match(cavr.evidence.join("\n"), /requirements\.txt: BLOCK DENYLIST: reqeusts is on the project denylist/);
    assert.deepStrictEqual(report.findings, [{
      module: "CAVR", file: "requirements.txt", line: null, severity: "error",
      message: "CAVR BLOCK DENYLIST: reqeusts is on the project denylist: typosquat of requests",
    }]);
  });

  it("REVIEW: config changed in head is shown, although CAVR itself passes", () => {
    const report = parseReport(fixtureText("reports", "review.json"));
    assert.strictEqual(report.decision, "REVIEW");
    assert.strictEqual(report.exitCode, 2);
    assert.strictEqual(report.configChangedInHead, true);
    assert.deepStrictEqual(report.reasons, ["ASENT configuration changed in this change; requires maintainer review"]);
    assert.strictEqual(card(report, "CAVR").result, "pass");
    assert.strictEqual(report.findings.length, 0);
  });

  it("SABLE BLOCK: obligation, successor and the unexpected resource are the key evidence; no Problems entry without a line", () => {
    const report = parseReport(fixtureText("reports", "sable-block.json"));
    assert.strictEqual(report.decision, "BLOCK");
    const sable = card(report, "SABLE");
    assert.strictEqual(sable.result, "block");
    assert.strictEqual(sable.status, "REGRESSED");
    const evidence = sable.evidence.join("\n");
    assert.match(evidence, /invoice-data: REGRESSED: Missing, widened or misbound role-to-asset authorization/);
    assert.match(evidence, /successor module\.storage\.aws_s3_bucket\.active_invoices/);
    assert.match(evidence, /unexpected resource \$\{module\.storage\.aws_s3_bucket\.archive_invoices\.arn\}\/\*/);
    assert.strictEqual(report.findings.length, 0);
  });

  const satra = hasFixture("reports", "satra-block.json") ? it : it.skip;
  satra("SATRA BLOCK: REJECT with the failing trusted tests as evidence " +
    (hasFixture("reports", "satra-block.json") ? "" : "(SKIPPED: test/fixtures/reports/satra-block.json needs Docker; " +
      "run the manual workflow 'VS Code extension fixtures' and commit its satra-block.json)"), () => {
    const report = parseReport(fixtureText("reports", "satra-block.json"));
    assert.strictEqual(report.decision, "BLOCK");
    assert.strictEqual(report.exitCode, 1);
    const row = card(report, "SATRA");
    assert.strictEqual(row.title, "SATRA-RV");
    assert.strictEqual(row.result, "block");
    assert.strictEqual(row.status, "REJECT");
    const evidence = row.evidence.join("\n");
    assert.match(evidence, /APPLICATION_REGRESSION: failing test test_other_user_denied/);
    assert.match(evidence, /trusted_candidate: \d+ passed, [1-9]\d* failed/);
  });

  it("shows PR-aware test selection and fail-safe full-suite fallback", () => {
    const raw = fixtureJson("reports", "accept.json");
    const evidenceId = "test-satra-selection";
    raw.modules.SATRA = { ...raw.modules.SATRA, assessed: true, evidence_id: evidenceId, result: "pass", status: "VERIFIED" };
    raw.assurance.evidence.push({ evidence_id: evidenceId, analyzer: "SATRA", details: { test_selection: {
      available_tests: ["test_security", "test_invoice"],
      requested_tests: ["test_authz_idor"],
      selected_tests: ["test_security", "test_invoice"],
      fallback: true,
      reason: "Mapped trusted test file(s) unavailable: test_authz_idor",
    } } });
    const evidence = card(fromJson(raw), "SATRA").evidence.join("\n");
    assert.match(evidence, /PR-aware tests: full-suite fallback; requested 1, running 2/);
    assert.match(evidence, /test selection: Mapped trusted test file\(s\) unavailable/);
    assert.match(evidence, /running tests: test_security, test_invoice/);
  });
});

describe("parseReport refuses anything that is not an ASENT gate report", () => {
  const accept = () => fixtureJson("reports", "accept.json");

  it("not JSON", () => {
    assert.throws(() => parseReport("{broken"), (e: unknown) => e instanceof ReportError && /not valid JSON/.test(e.message));
  });

  it("JSON that is not an object", () => {
    for (const text of ["[]", "null", "42", '"ACCEPT"']) {
      assert.throws(() => parseReport(text), ReportError, text);
    }
  });

  it("another schema (e.g. the doctor's output)", () => {
    assert.throws(() => parseReport(fixtureText("doctor", "doctor.json")), /expected schema asent\.gate\.v1/);
  });

  it("an unknown decision is never mapped to one of the three", () => {
    for (const decision of ["PASS", "accept", "", null]) {
      assert.throws(() => fromJson({ ...accept(), decision }), /unknown decision/);
    }
  });

  it("a missing module row", () => {
    const raw = accept();
    delete raw.modules.SATRA;
    assert.throws(() => fromJson(raw), /SATRA is missing/);
  });

  it("missing base/head objects", () => {
    assert.throws(() => fromJson({ ...accept(), base: null }), /base/);
  });

  it("odd field types become null instead of guesses, and nothing crashes", () => {
    const raw = accept();
    raw.config.digest = 12;
    raw.modules.CAVR.reason = { not: "text" };
    raw.assurance = "not an object";
    raw.reasons = "one string";
    const report = fromJson(raw);
    assert.strictEqual(report.configDigest, null);
    assert.strictEqual(card(report, "CAVR").reason, null);
    assert.deepStrictEqual(card(report, "CAVR").evidence, []);
    assert.deepStrictEqual(report.reasons, []);
  });
});

describe("CAVR repair proposal (backend/cavr/repair_proposal.py) in the key evidence", () => {
  // Derived input, not a fixture: the real ACCEPT report with the package rejected and a `repair` block of the
  // shape the backend writes (fields as in tests/test_cavr_repair.py::test_6_19_0_proposes_6_21_4).
  const withRepair = (repair: any) => {
    const raw = fixtureJson("reports", "accept.json");
    const record = raw.assurance.evidence.find((e: any) => e.evidence_id === raw.modules.CAVR.evidence_id);
    Object.assign(record.details.pipeline[0].packages[0], { status: "REJECTED", mapped: "REJECTED", repair });
    return card(fromJson(raw), "CAVR").evidence;
  };

  it("a proposed pin is shown with its re-check and as not applied, after its package and the package's reason", () => {
    const evidence = withRepair({ result: "PROPOSED", rule: "REPAIR_PROPOSED", pin: { requirement: "pypdf==6.21.4", recheck: { status: "VERIFIED" } }, removal: null });
    const at = evidence.findIndex((line) => line.startsWith("pypdf==6.19.0: REJECTED"));
    assert.ok(at >= 0, evidence.join("\n"));
    assert.ok(evidence[at + 1].startsWith("reason: "), evidence[at + 1]);
    assert.strictEqual(evidence[at + 2], "repair: proposes pin pypdf==6.21.4 (re-check VERIFIED); not applied");
  });

  it("a removal, and no repair found, are shown as they are", () => {
    assert.ok(withRepair({ result: "PROPOSED", pin: null, removal: { name: "demo" } }).includes("repair: proposes remove demo; not applied"));
    assert.ok(withRepair({ result: "NO_REPAIR_FOUND", rule: "NO_SAFE_CANDIDATE", reason: "none safe" })
      .includes("repair: no repair found (NO_SAFE_CANDIDATE: none safe)"));
  });

  it("a package without a block gets no repair line", () => {
    assert.ok(!withRepair(null).some((line) => line.startsWith("repair:")));
  });
});

describe("CAVR deep line, cause and reason in the key evidence", () => {
  // Real deep results: backend/cavr/recorded/m2-demo-runs.json holds 14 sandbox runs recorded with Docker, each with
  // the package's deep result and the `deep_line` that `asent report` printed for it. The report row is built the
  // way backend/cavr/gate_adapter.py:_deep_row builds it; the panel must show the same text as `asent report`.
  const recorded = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "..", "..", "..", "backend", "cavr", "recorded",
    "m2-demo-runs.json"), "utf8"));
  const DEEP_EVIDENCE = ["image_id", "trace_sha256", "trace_lines", "trace_check", "run_rule", "decisive_run", "key_events",
    "escalation_reasons", "claim", "not_exercised", "runs", "triggers", "residual", "unexplored_guards", "drives", "loop",
    "causal", "causal_graph"];
  const reportRow = (deep: any) => {
    const row: any = { status: deep.status, rule: deep.rule, reason: deep.reason, elapsed_seconds: deep.elapsed_seconds };
    for (const key of DEEP_EVIDENCE) row[key] = (deep.evidence || {})[key] ?? null;
    row.baseline_sha256 = ((deep.evidence || {}).baseline || {}).sha256 ?? null;
    return row;
  };
  const evidenceWith = (change: (pkg: any, details: any) => void) => {
    const raw = fixtureJson("reports", "accept.json");
    const record = raw.assurance.evidence.find((e: any) => e.evidence_id === raw.modules.CAVR.evidence_id);
    change(record.details.pipeline[0].packages[0], record.details);
    return card(fromJson(raw), "CAVR").evidence;
  };

  for (const [name, run] of Object.entries<any>(recorded.runs)) {
    it(`recorded run ${name}: the deep line is the one asent report printed`, () => {
      const pkg = run.verdict.packages[0];
      const evidence = evidenceWith((row) => Object.assign(row, {
        name: pkg.package, version: pkg.version, status: pkg.status, reason: pkg.reason, deep: reportRow(pkg.evidence.deep),
      }));
      assert.ok(evidence.includes(run.deep_line.replace(/^CAVR /, "")), `${run.deep_line}\n---\n${evidence.join("\n")}`);
    });
  }

  it("a rejected package shows its reason, its deep line with the cause, then the repair, in that order", () => {
    const run = recorded.runs.env_ci;
    const pkg = run.verdict.packages[0];
    const evidence = evidenceWith((row) => Object.assign(row, {
      name: "demo", version: "1.0", status: "REJECTED", reason: pkg.reason, deep: reportRow(pkg.evidence.deep),
      repair: { result: "NO_REPAIR_FOUND", rule: "NOT_REPAIRABLE", reason: "deep rejection" },
    }));
    const at = evidence.indexOf("demo==1.0: REJECTED, sha256 7e5d6e730e7d");
    assert.ok(at >= 0, evidence.join("\n"));
    assert.strictEqual(evidence[at + 1], `reason: ${pkg.reason.replace(/\s+/g, " ").trim()}`);
    assert.ok(evidence[at + 2].startsWith("deep: demo==1.0 REJECTED DEEP_CONTRACT_VIOLATION") && evidence[at + 2].endsWith("caused by CI=true"));
    assert.strictEqual(evidence[at + 3], "repair: no repair found (NOT_REPAIRABLE: deep rejection)");
  });

  it("an escalated package without a deep result says why the deep stage did not run", () => {
    const evidence = evidenceWith((row, details) => {
      Object.assign(row, { status: "UNRESOLVED", reason: "sink reachable", escalation: "deep analysis required (M2)", deep: null });
      details.deep_stage = { enabled: false, rule: "IMAGE_MISSING", reason: "deep stage off: image asent-sandbox:local not found" };
    });
    assert.ok(evidence.includes("deep: not run (deep stage off: image asent-sandbox:local not found)"), evidence.join("\n"));
  });

  it("a verified package without deep data gets no reason or deep line", () => {
    const evidence = evidenceWith(() => undefined);
    assert.ok(!evidence.some((line) => line.startsWith("reason:") || line.startsWith("deep:")), evidence.join("\n"));
  });
});

describe("Problems entries from CAVR package call sites", () => {
  // Derived input, not a fixture: the real ACCEPT report with ONLY the package's status changed to a
  // rejection, because no recorded real run rejects a package that the project calls. It checks that
  // the call sites the report lists (file + line) become the locations.
  it("a rejected package is reported at each call site the report lists", () => {
    const raw = fixtureJson("reports", "accept.json");
    const record = raw.assurance.evidence.find((e: any) => e.evidence_id === raw.modules.CAVR.evidence_id);
    const entry = record.details.pipeline[0];
    Object.assign(entry, { status: "BLOCK", mapped: "REJECTED", rule: "ADVISORY", reason: "derived for this test" });
    Object.assign(entry.packages[0], { status: "BLOCK", mapped: "REJECTED", rule: "ADVISORY", reason: "derived for this test" });
    const findings = fromJson(raw).findings;
    assert.deepStrictEqual(findings.map((f) => [f.file, f.line, f.severity]), [
      ["requirements.txt", null, "error"],
      ["app/pdf_adapter.py", 7, "error"],
      ["app/pdf_adapter.py", 8, "error"],
    ]);
    assert.strictEqual(findings[1].message, "CAVR BLOCK ADVISORY: pypdf==6.19.0 is called here (pypdf.apply_configuration): derived for this test");
  });

  it("UNRESOLVED is a warning, not an error", () => {
    const raw = fixtureJson("reports", "cavr-block.json");
    const record = raw.assurance.evidence.find((e: any) => e.evidence_id === raw.modules.CAVR.evidence_id);
    Object.assign(record.details.pipeline[0], { status: "UNRESOLVED", mapped: "UNRESOLVED" });
    assert.strictEqual(fromJson(raw).findings[0].severity, "warning");
  });

  it("entries with no usable file, or a line that is not a positive integer, are left out or file-level", () => {
    const raw = fixtureJson("reports", "accept.json");
    const record = raw.assurance.evidence.find((e: any) => e.evidence_id === raw.modules.CAVR.evidence_id);
    const entry = record.details.pipeline[0];
    Object.assign(entry, { mapped: "REJECTED", file: 7 });
    Object.assign(entry.packages[0], { mapped: "REJECTED" });
    entry.packages[0].contract.call_sites = [{ file: "a.py", line: 0 }, { file: "", line: 3 }, { file: "b.py", line: 2.5 }];
    assert.deepStrictEqual(fromJson(raw).findings.map((f) => [f.file, f.line]), [["a.py", null], ["b.py", null]]);
  });
});
