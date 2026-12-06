// The dashboard panel's HTML, built here from a parsed report. The webview runs no script at all
// (enableScripts: false and script-src 'none'), loads nothing (default-src 'none'), and its only style
// is one inline <style> allowed by a per-render nonce. Colours are VS Code's theme variables, so the
// panel follows light, dark and high-contrast themes. Every value from the report is escaped.
// No vscode import (unit-tested in plain Node).
import { GateReport, ModuleCard } from "./report";
import type { JsonObject, PersistedDashboard } from "./backend";

export function escapeHtml(text: string): string {
  return text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

export function csp(nonce: string): string {
  return `default-src 'none'; style-src 'nonce-${nonce}'; img-src 'none'; font-src 'none'; script-src 'none'; ` +
    `frame-src 'none'; form-action 'none'; base-uri 'none'`;
}

const e = (v: string | null | undefined, empty = "—") => escapeHtml(v ?? empty);
const short = (sha: string | null) => (sha ? sha.slice(0, 12) : "unresolved");
const resultClass = (r: string | null) => (r === "pass" ? "pass" : r === "block" ? "block" : r === "review" ? "review" : "muted");

const STYLE = `
:root { color-scheme: light dark; }
body { font-family: var(--vscode-font-family, sans-serif); font-size: var(--vscode-font-size, 13px);
  color: var(--vscode-foreground); background: var(--vscode-editor-background); margin: 0; padding: 16px 20px 32px; }
.banner { border: 1px solid var(--vscode-panel-border, transparent); border-left-width: 8px; border-radius: 4px;
  padding: 14px 18px; margin-bottom: 16px; background: var(--vscode-editorWidget-background); }
.banner h1 { font-size: 2.6em; letter-spacing: 0.06em; margin: 0 0 4px; }
.banner.accept { border-left-color: var(--vscode-testing-iconPassed); } .banner.accept h1 { color: var(--vscode-testing-iconPassed); }
.banner.review { border-left-color: var(--vscode-editorWarning-foreground); } .banner.review h1 { color: var(--vscode-editorWarning-foreground); }
.banner.block { border-left-color: var(--vscode-errorForeground); } .banner.block h1 { color: var(--vscode-errorForeground); }
.sub, .note, dt { color: var(--vscode-descriptionForeground); }
.banner ul { margin: 8px 0 0; padding-left: 20px; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 12px; margin-bottom: 16px; }
.card { border: 1px solid var(--vscode-widget-border, var(--vscode-panel-border, transparent)); border-radius: 4px;
  padding: 12px 14px; background: var(--vscode-sideBar-background, var(--vscode-editor-background)); min-width: 0; }
.card h2 { font-size: 1.15em; margin: 0 0 6px; }
.chip { display: inline-block; padding: 1px 8px; border-radius: 9px; font-weight: 600; border: 1px solid currentColor; }
.chip.pass { color: var(--vscode-testing-iconPassed); } .chip.block { color: var(--vscode-errorForeground); }
.chip.review { color: var(--vscode-editorWarning-foreground); } .chip.muted { color: var(--vscode-descriptionForeground); }
.card p { margin: 8px 0; overflow-wrap: anywhere; }
.card ul { margin: 6px 0 0; padding-left: 18px; } .card li { margin: 2px 0; overflow-wrap: anywhere; }
code, .mono { font-family: var(--vscode-editor-font-family, monospace); font-size: 0.95em; overflow-wrap: anywhere; }
dl { display: grid; grid-template-columns: max-content 1fr; gap: 4px 14px; margin: 0; }
dd { margin: 0; overflow-wrap: anywhere; }
.dashboard-head { display:flex; justify-content:space-between; align-items:flex-start; gap:16px; flex-wrap:wrap; }
.dashboard-head h1 { margin:0 0 6px; font-size:1.8em; }
.dashboard-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(300px,1fr)); gap:12px; margin:14px 0; }
.module-evidence-grid { grid-template-columns:minmax(0,1fr); }
.dashboard-card { border:1px solid var(--vscode-panel-border, transparent); border-radius:5px; padding:12px 14px; background:var(--vscode-sideBar-background,var(--vscode-editor-background)); min-width:0; }
.dashboard-card h2 { margin:0 0 8px; font-size:1.2em; }
.dashboard-card h3 { margin:12px 0 4px; font-size:1em; }
.dashboard-card p { margin:5px 0; overflow-wrap:anywhere; }
.dashboard-card ul { padding-left:18px; margin:5px 0; }
.dashboard-card li { margin:3px 0; overflow-wrap:anywhere; }
.dashboard-meta { display:grid; grid-template-columns:max-content minmax(0,1fr); gap:4px 12px; }
.dashboard-meta dt { color:var(--vscode-descriptionForeground); }
.dashboard-meta dd { margin:0; overflow-wrap:anywhere; }
.dashboard-note { padding:8px 10px; border-left:4px solid var(--vscode-editorWarning-foreground); background:var(--vscode-editorWidget-background); margin:10px 0; }
.dashboard-error { border-left-color:var(--vscode-errorForeground); }
.dashboard-table { width:100%; border-collapse:collapse; }
.dashboard-table th,.dashboard-table td { text-align:left; border-bottom:1px solid var(--vscode-panel-border,transparent); padding:5px; vertical-align:top; overflow-wrap:anywhere; }
.dashboard-events { max-height:360px; overflow:auto; }
.dashboard-event { border-bottom:1px solid var(--vscode-panel-border,transparent); padding:7px 0; }
.dashboard-event time { color:var(--vscode-descriptionForeground); font-size:.9em; }
.dashboard-raw { max-height:420px; overflow:auto; white-space:pre-wrap; overflow-wrap:anywhere; font-size:.88em; }
.dashboard-toolbar { color:var(--vscode-descriptionForeground); font-size:.92em; }
.dashboard-toolbar code { color:var(--vscode-foreground); }
.dashboard-status { font-weight:700; }
details { margin-top:8px; }
summary { cursor:pointer; }
`;

function card(m: ModuleCard): string {
  const evidence = m.evidence.length
    ? `<ul>${m.evidence.map((line) => `<li><span class="mono">${escapeHtml(line)}</span></li>`).join("")}</ul>`
    : `<p class="note">No evidence record${m.assessed ? "" : " (not assessed)"}.</p>`;
  return `<article class="card">
  <h2>${escapeHtml(m.title)}</h2>
  <span class="chip ${resultClass(m.result)}">${e(m.result, "unknown")}</span>
  <span class="sub">status ${e(m.status)}</span>
  <p>${e(m.reason, "No reason in the report.")}</p>
  ${evidence}
</article>`;
}

function page(nonce: string, body: string): string {
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(nonce)) throw new Error("nonce must be base64");
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="${csp(nonce)}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ASENT</title>
<style nonce="${nonce}">${STYLE}</style>
</head>
<body>
${body}
</body>
</html>`;
}

export interface PanelOptions {
  nonce: string;
  message?: string; // shown instead of a report (no report yet, or why it could not be read)
}

export function renderPanel(report: GateReport | null, options: PanelOptions, dashboard?: PersistedDashboard): string {
  if (dashboard) return page(options.nonce, renderIntegratedDashboard(report, dashboard, options.message));
  if (!report) return page(options.nonce, `<p class="note">${e(options.message, "No ASENT report.")}</p>`);
  return page(options.nonce, renderCliSummary(report));
}

function renderCliSummary(report: GateReport): string {
  const d = report.decision;
  const reasons = report.reasons.length ? `<ul>${report.reasons.map((r) => `<li>${escapeHtml(r)}</li>`).join("")}</ul>` : "";
  const changed = report.configChangedInHead === null ? "unknown" : report.configChangedInHead ? "yes" : "no";
  const problems = report.configProblems.map((p) => `<dt>Config problem</dt><dd>${escapeHtml(p)}</dd>`).join("");
  return `
<section class="banner ${d.toLowerCase()}" aria-label="Gate decision">
  <h1>${d}</h1>
  <div class="sub">run ${e(report.runId, "unknown")} · exit ${report.exitCode ?? "—"} · ${e(report.generatedAt)} · ASENT ${e(report.asentVersion)}</div>
  ${reasons}
</section>
<section class="cards">
${report.modules.map(card).join("\n")}
</section>
<section class="card">
  <dl>
    <dt>Repository</dt><dd class="mono">${e(report.repository)}</dd>
    <dt>Base</dt><dd><code>${e(report.base.ref)}</code> (<code>${escapeHtml(short(report.base.sha))}</code>) <span class="note mono">${e(report.base.sha, "")}</span></dd>
    <dt>Head</dt><dd><code>${e(report.head.ref)}</code> (<code>${escapeHtml(short(report.head.sha))}</code>) <span class="note mono">${e(report.head.sha, "")}</span></dd>
    <dt>Config digest</dt><dd class="mono">${e(report.configDigest, "none")}</dd>
    <dt>Config source</dt><dd>${e(report.configSource, "base .asent/ (not loaded)")}</dd>
    <dt>Config changed in head</dt><dd>${changed}</dd>
    ${problems}
  </dl>
</section>
<p class="note">Shown as asent wrote it in asent-report.json. A decision covers only the assessed modules' supported
obligations for this exact head commit; it is not a statement of general safety.</p>`;
}

const obj = (value: unknown): JsonObject => value && typeof value === "object" && !Array.isArray(value) ? value as JsonObject : {};
const arr = (value: unknown): unknown[] => Array.isArray(value) ? value : [];
const objs = (value: unknown): JsonObject[] => arr(value).filter((v): v is JsonObject => !!v && typeof v === "object" && !Array.isArray(v));
const val = (value: unknown, empty = "—"): string => typeof value === "string" || typeof value === "number" || typeof value === "boolean"
  ? String(value) : empty;
const raw = (value: unknown): string => escapeHtml(JSON.stringify(value, null, 2) ?? "null");
const code = (value: unknown): string => `<code>${escapeHtml(val(value))}</code>`;
const listHtml = (values: unknown[], render: (item: unknown) => string): string =>
  values.length ? `<ul>${values.map(render).join("")}</ul>` : `<p class="note">No records supplied.</p>`;
const statusClass = (value: unknown): string => {
  const text = val(value, "").toUpperCase();
  return ["ACCEPT", "PRESERVED", "VERIFIED", "PASS", "COMPLETE"].includes(text) ? "pass"
    : ["REJECT", "REJECTED", "REGRESSED", "BLOCK", "ERROR"].includes(text) ? "block"
      : ["REVIEW", "UNKNOWN", "INCONCLUSIVE", "ANALYZING", "REPAIRING"].includes(text) ? "review" : "muted";
};

function moduleEvidence(title: string, ev: JsonObject | undefined, specialized: string): string {
  if (!ev) return `<article class="dashboard-card"><h2>${escapeHtml(title)}</h2><p class="note">No persisted ${escapeHtml(title)} evidence record is available for this run.</p></article>`;
  const details = obj(ev.details);
  const binding = [
    `Evidence ID: ${val(ev.evidence_id)}`,
    `Integrity: ${ev.integrity_valid === true ? "VALID" : ev.integrity_valid === false ? "FAILED" : "not reported"}`,
    `Snapshot: ${val(ev.candidate_snapshot)}`,
    `Stale: ${ev.stale === true ? "yes" : ev.stale === false ? "no" : "not reported"}`,
  ];
  const refs = arr(ev.evidence_refs);
  return `<article class="dashboard-card">
    <h2>${escapeHtml(title)} <span class="chip ${statusClass(ev.status)}">${escapeHtml(val(ev.status, "unknown"))}</span></h2>
    <p>${escapeHtml(val(details.reason, "No module reason supplied."))}</p>
    <dl class="dashboard-meta">${binding.map((line) => `<dt>${escapeHtml(line.split(":")[0])}</dt><dd class="mono">${escapeHtml(line.slice(line.indexOf(":") + 1).trim())}</dd>`).join("")}</dl>
    ${refs.length ? `<h3>Evidence artifacts</h3>${listHtml(refs, (ref) => `<li class="mono">${escapeHtml(val(ref))}</li>`)}` : ""}
    ${specialized}
    <details><summary>Complete persisted ${escapeHtml(title)} evidence JSON</summary><pre class="dashboard-raw">${raw(ev)}</pre></details>
  </article>`;
}

function cavrDetails(details: JsonObject): string {
  const entries = objs(details.pipeline);
  const rows = entries.flatMap((entry) => objs(entry.packages).map((pkg) => ({ entry, pkg })));
  const packages = rows.length ? `<table class="dashboard-table"><thead><tr><th>Package</th><th>Status</th><th>Artifact SHA-256</th><th>Reason / deep evidence</th></tr></thead><tbody>${rows.map(({ entry, pkg }) => {
    const deep = obj(pkg.deep);
    const reason = val(pkg.reason, val(entry.reason, ""));
    const name = `${val(pkg.name, "?")}==${val(pkg.version, "?")}`;
    const deepStatus = deep.status ? `Deep: ${val(deep.status)} ${val(deep.rule, "")}` : val(pkg.escalation, "");
    return `<tr><td>${code(name)}</td><td><span class="chip ${statusClass(pkg.status)}">${escapeHtml(val(pkg.status, "unknown"))}</span></td><td class="mono">${escapeHtml(val(pkg.sha256))}</td><td>${escapeHtml([reason, deepStatus].filter(Boolean).join(" · ") || "No additional package reason supplied.")}</td></tr>`;
  }).join("")}</tbody></table>` : `<p class="note">No package rows were returned by CAVR for this run.</p>`;
  const pipeline = entries.map((entry) => `<li>${code(entry.file)} — ${escapeHtml(val(entry.status))} · ${escapeHtml(val(entry.rule, ""))}: ${escapeHtml(val(entry.reason, ""))}</li>`).join("");
  const findings = objs(details.findings).concat(objs(details.nodes).filter((node) => ["REJECTED", "UNRESOLVED"].includes(val(node.status).toUpperCase())));
  return `<h3>Dependency assessment</h3>${packages}${pipeline ? `<h3>Pipeline evidence</h3><ul>${pipeline}</ul>` : ""}
    ${details.deep_stage ? `<p>Deep stage: ${escapeHtml(val(obj(details.deep_stage).enabled))} · ${escapeHtml(val(obj(details.deep_stage).reason))}</p>` : ""}
    ${findings.length ? `<h3>Reported findings / unresolved nodes</h3>${listHtml(findings, (f) => `<li>${escapeHtml(val(obj(f).rule, val(obj(f).status)))}: ${escapeHtml(val(obj(f).reason, val(obj(f).file, "")))}</li>`)}` : `<p class="note">CAVR supplied no rejected or unresolved package finding for this run.</p>`}`;
}

function satraDetails(details: JsonObject): string {
  const selection = obj(details.test_selection);
  const executions = obj(details.executions);
  const oracle = obj(details.oracle);
  const executionRows = Object.entries(executions).map(([name, value]) => {
    const result = obj(value);
    return `<tr><td>${escapeHtml(name)}</td><td>${result.available === false ? `Not run: ${escapeHtml(val(result.reason))}` : `${escapeHtml(val(result.passed))} passed / ${escapeHtml(val(result.failed))} failed / ${escapeHtml(val(result.errors))} errors`}</td><td>${escapeHtml(val(result.isolation, "not supplied"))}</td></tr>`;
  }).join("");
  const findings = objs(details.findings);
  const fallback = selection.fallback === true;
  return `<h3>Trusted test selection</h3><p class="${fallback ? "dashboard-note" : ""}">${selection.fallback === undefined ? "Test selection metadata was not supplied." : fallback ? "Fail-safe full-suite fallback was used." : "Selected trusted test suite was used."}</p>
    <dl class="dashboard-meta"><dt>Requested</dt><dd>${listHtml(arr(selection.requested_tests), (v) => `<li>${escapeHtml(val(v))}</li>`)}</dd><dt>Executed</dt><dd>${listHtml(arr(selection.selected_tests), (v) => `<li>${escapeHtml(val(v))}</li>`)}</dd><dt>Selection reason</dt><dd>${escapeHtml(val(selection.reason, "not supplied"))}</dd><dt>Sandbox limits</dt><dd class="mono">${escapeHtml(JSON.stringify(details.sandbox_limits ?? "not supplied"))}</dd></dl>
    <h3>Baseline, candidate and counterfactual executions</h3>${executionRows ? `<table class="dashboard-table"><thead><tr><th>Execution</th><th>Result</th><th>Isolation</th></tr></thead><tbody>${executionRows}</tbody></table>` : `<p class="note">No execution records supplied.</p>`}
    <h3>Counterfactual</h3><p>${escapeHtml(val(oracle.mutant_operator, "No counterfactual operator supplied."))} · valid: ${escapeHtml(val(oracle.valid_counterfactual, "unknown"))} · accepted: ${escapeHtml(val(oracle.accepted, "unknown"))} · ${escapeHtml(val(oracle.reason, "No counterfactual reason supplied."))}</p>
    ${findings.length ? `<h3>Findings</h3>${listHtml(findings, (item) => { const f = obj(item); return `<li>${escapeHtml(val(f.diagnosis))}: ${escapeHtml(val(f.reason, arr(f.tests).map((test) => val(test)).join(", ")))}</li>`; })}` : `<p class="note">No SATRA finding was returned.</p>`}`;
}

function sableDetails(details: JsonObject): string {
  const obligations = objs(details.obligations);
  if (!obligations.length) return `<p class="note">No SABLE obligation evidence was returned. This is not a preservation result.</p>`;
  return obligations.map((obligation) => {
    const d = obj(obligation.details);
    const graph = (name: string, title: string) => {
      const value = obj(d[name]); const nodes = objs(value.nodes); const edges = objs(value.edges);
      return `<h3>${title}</h3><p>Resources: ${nodes.length ? nodes.map((n) => escapeHtml(val(n.id))).join(" · ") : "No parsed resource nodes supplied."}</p><p>References: ${edges.length ? edges.map((edge) => `${escapeHtml(val(edge.source))} → ${escapeHtml(val(edge.target))} (${escapeHtml(val(edge.relation))})`).join("; ") : "No resource references supplied."}</p>`;
    };
    const projected = obj(d.projected_authorization);
    const hypotheses = objs(d.hypotheses);
    const limits = [d.limitations, d.unsupported, d.unresolved, d.unsupported_semantics].flatMap(arr);
    return `<section><h3>${escapeHtml(val(obligation.id))}: <span class="chip ${statusClass(obligation.status)}">${escapeHtml(val(obligation.status))}</span></h3><p>${escapeHtml(val(obligation.reason))}</p>
      ${graph("baseline_graph", "Baseline parsed resources")}${graph("candidate_graph", "Candidate parsed resources")}
      ${hypotheses.length ? `<h3>Correspondence candidates</h3>${listHtml(hypotheses, (item) => { const h = obj(item); return `<li>${code(h.address)} · score ${escapeHtml(val(h.score))} · ${escapeHtml(objs(h.signals).map((s) => val(s.signal)).join(", "))}</li>`; })}` : ""}
      ${Object.keys(projected).length ? `<h3>Authorization projection</h3><dl class="dashboard-meta"><dt>Successor</dt><dd>${code(d.successor ?? projected.successor)}</dd><dt>Holds</dt><dd>${escapeHtml(val(projected.holds, "unknown"))}</dd><dt>Expected actions</dt><dd>${escapeHtml(arr(projected.expected_actions).map((x) => val(x)).join(", ") || "not supplied")}</dd><dt>Observed actions</dt><dd>${escapeHtml(arr(projected.actual_actions).map((x) => val(x)).join(", ") || "not supplied")}</dd><dt>Unexpected resources</dt><dd>${escapeHtml(arr(projected.unexpected_resources).map((x) => val(x)).join(", ") || "none reported")}</dd></dl>` : `<p class="note">No authorization projection fields were supplied.</p>`}
      ${limits.length ? `<p class="dashboard-note">Limitations / unresolved semantics: ${escapeHtml(limits.map((x) => typeof x === "string" ? x : JSON.stringify(x)).join(" · "))}</p>` : `<p class="note">The evidence includes no explicit unsupported-semantics list; scope remains the bounded SABLE model described by the ASENT policy.</p>`}</section>`;
  }).join("");
}

function renderIntegratedDashboard(report: GateReport | null, dashboard: PersistedDashboard, message?: string): string {
  if (dashboard.state !== "ready" || !dashboard.run) {
    const title = dashboard.state === "unavailable" ? "Backend unavailable" : dashboard.state === "not-found" ? "Run ID not found" : dashboard.state === "empty" ? "No persisted runs for this repository" : "Waiting for persisted run";
    const status = dashboard.error ? `<p class="dashboard-note dashboard-error">${escapeHtml(dashboard.error)}</p>` : `<p class="note">${escapeHtml(message ?? "The extension will continue polling this workspace's local ASENT API.")}</p>`;
    return `${report ? renderCliSummary(report) : ""}<section class="dashboard-card"><h1>${escapeHtml(title)}</h1><p class="dashboard-toolbar">Repository: <code>${escapeHtml(dashboard.repository)}</code> · API: <code>${escapeHtml(dashboard.baseUrl)}</code></p>${status}</section>`;
  }
  const run = dashboard.run; const runId = val(run.run_id); const gate = obj(run.gate);
  const decision = val(run.final_decision, "REVIEW"); const cliRunId = report?.runId ?? null;
  const reportMatches = !!report && report.runId === runId && report.decision === decision;
  const mismatch = report && cliRunId !== runId
    ? `<p class="dashboard-note">Selected backend run is ${escapeHtml(runId)}. The workspace CLI report refers to ${escapeHtml(cliRunId ?? "no run ID")}; the two are not being combined.</p>`
    : report && report.decision !== decision ? `<p class="dashboard-note dashboard-error">The CLI report and backend shared decision differ. Inspect both records before relying on either result.</p>` : "";
  const evidence = dashboard.evidence;
  const byModule = (name: string) => evidence.find((ev) => val(ev.analyzer).toUpperCase() === name);
  const modules = [
    moduleEvidence("CAVR — Dependency assurance", byModule("CAVR"), byModule("CAVR") ? cavrDetails(obj(byModule("CAVR")!.details)) : ""),
    moduleEvidence("SATRA-RV — Test integrity", byModule("SATRA"), byModule("SATRA") ? satraDetails(obj(byModule("SATRA")!.details)) : ""),
    moduleEvidence("SABLE — Infrastructure continuity", byModule("SABLE"), byModule("SABLE") ? sableDetails(obj(byModule("SABLE")!.details)) : ""),
  ].join("");
  const integrity = objs(dashboard.report?.evidence_state);
  const events = dashboard.events.slice(-40).reverse();
  const history = dashboard.runs.slice(0, 8);
  const reasons = arr(run.reasons);
  const bounded = val(dashboard.report?.bounded_claim, "No bounded-claim statement supplied by the backend report.");
  const uncertainties = arr(dashboard.report?.residual_uncertainty);
  const eventMarkup = listHtml(events, (item) => {
    const ev = obj(item); const data = obj(ev.data);
    const summary = data.reason ?? data.message ?? data.status ?? data.decision ?? data.stage ?? data.module ?? "Persisted event data";
    return `<li class="dashboard-event"><strong>${escapeHtml(val(ev.kind, "event"))}</strong> · <time>${escapeHtml(val(ev.timestamp))}</time><p>${escapeHtml(typeof summary === "string" ? summary : JSON.stringify(summary))}</p><details><summary>Event payload</summary><pre class="dashboard-raw">${raw(data)}</pre></details></li>`;
  });
  const historyMarkup = listHtml(history.filter((item) => val(item.run_id) !== runId), (item) => {
    const itemRun = obj(item); return `<li>${code(itemRun.run_id)} · ${escapeHtml(val(itemRun.created_at))} · ${escapeHtml(val(itemRun.final_decision, "in progress"))} · ${escapeHtml(val(itemRun.lifecycle))}</li>`;
  });
  const warnings = dashboard.bindingWarnings.length ? `<div class="dashboard-note dashboard-error"><strong>Evidence binding warnings</strong>${listHtml(dashboard.bindingWarnings, (w) => `<li>${escapeHtml(val(w))}</li>`)}</div>` : "";
  const integrityMarkup = integrity.length ? listHtml(integrity, (item) => `<li>${escapeHtml(val(obj(item).module))}: ${escapeHtml(val(obj(item).integrity_valid, "not reported"))} · snapshot ${escapeHtml(val(obj(item).snapshot))} · stale ${escapeHtml(val(obj(item).stale, "not reported"))}</li>`) : `<p class="note">No evidence integrity summary was returned.</p>`;
  const cli = report ? `<details><summary>CLI report summary ${reportMatches ? "(same run ID and decision)" : "(separate record)"}</summary>${renderCliSummary(report)}</details>` : "";
  const eventCount = val(dashboard.report?.event_count, String(dashboard.events.length));
  const bannerClass = decision === "ACCEPT" ? "accept" : decision === "BLOCK" ? "block" : "review";
  return `<section class="banner ${bannerClass}"><div class="dashboard-head"><div><h1>ASENT integrated gate</h1><div class="sub">Persisted backend run · ${escapeHtml(val(run.lifecycle))}</div></div><span class="chip ${statusClass(decision)}">${escapeHtml(decision)}</span></div><p>${reasons.length ? escapeHtml(reasons.map((r) => val(r)).join(" · ")) : "No gate reason supplied."}</p></section>
    ${mismatch}
    <section class="dashboard-card"><h2>Same-run identity</h2><dl class="dashboard-meta"><dt>Run ID</dt><dd class="mono">${escapeHtml(runId)}</dd><dt>Repository</dt><dd class="mono">${escapeHtml(val(gate.repository))}</dd><dt>Run created</dt><dd>${escapeHtml(val(run.created_at))}</dd><dt>Candidate snapshot</dt><dd class="mono">${escapeHtml(val(run.candidate_snapshot))}</dd><dt>Base</dt><dd>${code(obj(gate.base).ref)} · ${code(obj(gate.base).sha)}</dd><dt>Head</dt><dd>${code(obj(gate.head).ref)} · ${code(obj(gate.head).sha)}</dd><dt>Candidate commit</dt><dd>${code(run.clean_commit)}</dd><dt>Applicable modules</dt><dd>${escapeHtml(arr(run.applicable).map((x) => val(x)).join(", ") || "not supplied")}</dd><dt>Report binding</dt><dd>${reportMatches ? "CLI report ID and decision match this persisted run" : cliRunId ? `CLI report differs; its ID is ${escapeHtml(cliRunId)}` : "No matching CLI report ID was supplied"}</dd></dl><p class="dashboard-toolbar">API <code>${escapeHtml(dashboard.baseUrl)}</code> · refreshed ${escapeHtml(dashboard.refreshedAt)} · ${escapeHtml(eventCount)} persisted events</p></section>
    <section class="dashboard-grid module-evidence-grid">${modules}</section>
    ${warnings}
    <section class="dashboard-grid"><article class="dashboard-card"><h2>Backend activity</h2><p>Events read from this run's persisted event stream. No trigger type is inferred.</p><div class="dashboard-events">${eventMarkup}</div></article><article class="dashboard-card"><h2>Evidence binding and scope</h2><p>Integrity summary returned by the backend report.</p>${integrityMarkup}<h3>Bounded claim</h3><p>${escapeHtml(bounded)}</p><h3>Residual uncertainty</h3>${uncertainties.length ? listHtml(uncertainties, (v) => `<li>${escapeHtml(typeof v === "string" ? v : JSON.stringify(v))}</li>`) : `<p class="note">No residual uncertainty entries were returned.</p>`}</article></section>
    <section class="dashboard-card"><h2>Recent runs for this repository</h2><p>Use “ASENT: Select persisted run” from the Command Palette to inspect a historical backend run.</p>${historyMarkup}</section>
    <p class="note">Backend evidence is bound to the selected persisted run. Unsupported or absent fields remain unavailable; ACCEPT covers only applicable, supported obligations.</p>${cli}`;
}
