// src/html.ts: the dashboard panel's HTML. No scripts, strict CSP, everything from the report escaped.
import * as assert from "assert";
import { renderPanel, escapeHtml, csp } from "../../src/html";
import { parseReport, fromJson } from "../../src/report";
import { fixtureJson, fixtureText } from "./fixtures";
import { PersistedDashboard } from "../../src/backend";

const NONCE = "bm9uY2Utb2YtdGhlLXRlc3Q=";
const render = (name: string) => renderPanel(parseReport(fixtureText("reports", name)), { nonce: NONCE });

describe("panel HTML", () => {
  it("strict CSP: nothing but the one nonce'd inline style; no scripts at all", () => {
    assert.strictEqual(csp(NONCE), `default-src 'none'; style-src 'nonce-${NONCE}'; img-src 'none'; font-src 'none'; script-src 'none'; frame-src 'none'; form-action 'none'; base-uri 'none'`);
    for (const name of ["accept.json", "cavr-block.json", "review.json", "sable-block.json"]) {
      const html = render(name);
      assert.ok(html.includes(`<meta http-equiv="Content-Security-Policy" content="${csp(NONCE)}">`), name);
      assert.doesNotMatch(html, /<script/i);
      assert.doesNotMatch(html, /\son[a-z]+=/i, "no inline event handlers");
      assert.doesNotMatch(html, /\s(src|href|action)=/i, "no resource or link attributes");
      assert.doesNotMatch(html, /@import|url\(/i, "no remote fonts or stylesheets");
      assert.strictEqual((html.match(/<style/g) ?? []).length, 1);
      assert.ok(html.includes(`<style nonce="${NONCE}">`));
    }
  });

  it("colours come only from VS Code theme variables (light, dark and high contrast follow the theme)", () => {
    const style = render("accept.json").match(/<style[^>]*>([\s\S]*?)<\/style>/)![1];
    assert.doesNotMatch(style.replace(/var\(--vscode-[a-zA-Z0-9-]+(, *[^)]+)?\)/g, ""), /#[0-9a-f]{3,8}\b|rgb\(|hsl\(/i);
    assert.match(style, /var\(--vscode-editor-background/);
    assert.match(style, /var\(--vscode-font-family/);
  });

  it("ACCEPT: big banner, three cards, commits and config digest", () => {
    const raw = fixtureJson("reports", "accept.json");
    raw.run_id = "gate-run-42";
    const html = renderPanel(parseReport(JSON.stringify(raw)), { nonce: NONCE });
    assert.match(html, /<section class="banner accept"[^>]*>\s*<h1>ACCEPT<\/h1>/);
    assert.ok(html.includes("run gate-run-42"));
    for (const title of ["CAVR", "SATRA-RV", "SABLE"]) assert.ok(html.includes(`<h2>${title}</h2>`), title);
    assert.ok(html.includes(raw.base.sha) && html.includes(raw.head.sha) && html.includes(raw.config.digest));
    assert.ok(html.includes("not assessed (disabled by base config)"));
    assert.ok(html.includes("pypdf==6.19.0: VERIFIED, sha256 7e5d6e730e7d"));
  });

  it("BLOCK and REVIEW banners carry their own class", () => {
    assert.match(render("cavr-block.json"), /<section class="banner block"[^>]*>\s*<h1>BLOCK<\/h1>/);
    assert.match(render("review.json"), /<section class="banner review"[^>]*>\s*<h1>REVIEW<\/h1>/);
    assert.match(render("review.json"), /Config changed in head<\/dt><dd>yes/);
  });

  it("text from the report is escaped (a report cannot inject markup)", () => {
    const raw = fixtureJson("reports", "cavr-block.json");
    raw.reasons = [`<script>alert(1)</script>`];
    raw.modules.CAVR.reason = `<img src=x onerror=alert(1)>"'&`;
    const html = renderPanel(fromJson(raw), { nonce: NONCE });
    assert.doesNotMatch(html, /<script|<img/i);
    assert.ok(html.includes("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert.ok(html.includes("&lt;img src=x onerror=alert(1)&gt;&quot;&#39;&amp;"));
  });

  it("escapeHtml", () => {
    assert.strictEqual(escapeHtml(`<a href="x">'&'</a>`), "&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;");
  });

  it("no report yet: a plain message, still no scripts", () => {
    const html = renderPanel(null, { nonce: NONCE, message: "No asent-report.json <here>" });
    assert.ok(html.includes("No asent-report.json &lt;here&gt;"));
    assert.doesNotMatch(html, /<script|<h1>(ACCEPT|BLOCK|REVIEW)/);
  });

  it("a nonce that is not base64 is refused (it is placed inside the CSP)", () => {
    assert.throws(() => renderPanel(null, { nonce: "x'; script-src *" }), /nonce/);
  });

  it("renders one persisted run with module evidence, event history, integrity and bounded claim", () => {
    const raw = fixtureJson("reports", "accept.json");
    raw.run_id = "run-123";
    const report = parseReport(JSON.stringify(raw));
    const common = { run_id: "run-123", candidate_snapshot: "candidate-sha", integrity_valid: true, stale: false };
    const dashboard: PersistedDashboard = {
      state: "ready", baseUrl: "http://127.0.0.1:8000", repository: "/workspace/invoicehub", requestedRunId: "run-123",
      runs: [], run: { run_id: "run-123", created_at: "now", lifecycle: "COMPLETE", final_decision: "ACCEPT",
        reasons: ["All applicable modules supplied current evidence"], candidate_snapshot: "candidate-sha",
        gate: { repository: "/workspace/invoicehub", base: { ref: "main", sha: "base-sha" }, head: { ref: "WORKTREE", sha: "head-sha" } },
        applicable: ["CAVR", "SATRA", "SABLE"] },
      events: [{ id: 1, run_id: "run-123", kind: "final_gate.changed", timestamp: "now", data: { decision: "ACCEPT" } }],
      evidence: [
        { ...common, analyzer: "CAVR", status: "VERIFIED", evidence_id: "cavr-1", details: { reason: "Dependency verified", pipeline: [{ file: "requirements.txt", status: "VERIFIED", rule: "ALL_CHECKS_PASSED", packages: [{ name: "pypdf", version: "6.21.4", status: "VERIFIED", sha256: "artifact-sha" }] }] } },
        { ...common, analyzer: "SATRA", status: "ACCEPT", evidence_id: "satra-1", details: { reason: "Trusted tests passed", test_selection: { requested_tests: ["test_path_traversal"], selected_tests: ["test_security"], fallback: true, reason: "Mapped test unavailable" }, executions: { trusted_candidate: { available: true, passed: 15, failed: 0, errors: 0, isolation: "container with network none" } }, oracle: { valid_counterfactual: true, mutant_operator: "RETURN_TRUE" } } },
        { ...common, analyzer: "SABLE", status: "PRESERVED", evidence_id: "sable-1", details: { reason: "Modeled obligation preserved", obligations: [{ id: "least-privilege", status: "PRESERVED", reason: "Exact modeled least privilege holds", details: { baseline_graph: { nodes: [{ id: "aws_s3_bucket.data" }], edges: [] }, candidate_graph: { nodes: [{ id: "aws_s3_bucket.data" }], edges: [] } } }] } },
      ],
      report: { run: { run_id: "run-123" }, evidence_state: [{ module: "CAVR", integrity_valid: true, snapshot: "candidate-sha", stale: false }],
        bounded_claim: "Supported obligations only.", residual_uncertainty: [], event_count: 1 },
      bindingWarnings: [], error: null, refreshedAt: "now",
    };
    const html = renderPanel(report, { nonce: NONCE }, dashboard);
    assert.match(html, /\.module-evidence-grid \{ grid-template-columns:minmax\(0,1fr\); \}/);
    assert.match(html, /class="dashboard-grid module-evidence-grid"/);
    for (const value of ["run-123", "Same-run identity", "pypdf==6.21.4", "full-suite fallback", "trusted_candidate", "least-privilege", "final_gate.changed", "Supported obligations only."]) {
      assert.ok(html.includes(value), value);
    }
    assert.match(html, /CLI report ID and decision match this persisted run/);
    assert.doesNotMatch(html, /<script/i);
  });

  it("escapes package-controlled evidence and reports missing module evidence as unavailable", () => {
    const dashboard: PersistedDashboard = {
      state: "ready", baseUrl: "http://127.0.0.1:8000", repository: "/workspace/invoicehub", requestedRunId: "run-123",
      runs: [], run: { run_id: "run-123", lifecycle: "COMPLETE", final_decision: "REVIEW", gate: { repository: "/workspace/invoicehub" } },
      events: [], evidence: [{ run_id: "run-123", analyzer: "CAVR", status: "UNKNOWN", evidence_id: "c1", details: { reason: "<script>alert(1)</script>" } }],
      report: { run: { run_id: "run-123" }, evidence_state: [], bounded_claim: "Supported scope.", residual_uncertainty: [] },
      bindingWarnings: [], error: null, refreshedAt: "now",
    };
    const html = renderPanel(null, { nonce: NONCE }, dashboard);
    assert.ok(html.includes("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert.ok(html.includes("No persisted SATRA-RV — Test integrity evidence record"));
    assert.ok(html.includes("No persisted SABLE — Infrastructure continuity evidence record"));
    assert.doesNotMatch(html, /<script/i);
  });
});
