// Reads an `asent gate --json` / `asent report --json` document (schema asent.gate.v1).
//
// Nothing here decides anything: decision, results, statuses and reasons are copied from the report.
// This module only checks the report's shape (fail closed: anything that is not an ASENT gate report
// is refused with ReportError) and picks out what the panel, the status bar and the Problems tab show.
// No vscode import, so it is unit-tested in plain Node.

export const SCHEMA = "asent.gate.v1";
export const DECISIONS = ["ACCEPT", "REVIEW", "BLOCK"] as const;
export type Decision = (typeof DECISIONS)[number];

const MODULES = [
  { key: "CAVR", title: "CAVR" },
  { key: "SATRA", title: "SATRA-RV" },
  { key: "SABLE", title: "SABLE" },
] as const;
const MAX_EVIDENCE = 30; // per module card; a package can have verdict, reason, deep and repair lines

export interface ModuleCard {
  key: "CAVR" | "SATRA" | "SABLE";
  title: string;
  result: string | null; // pass / block / review / not assessed (...) / not applicable, as the report says
  status: string | null; // the module's own status (VERIFIED, REJECTED, REJECT, REGRESSED, ...)
  assessed: boolean;
  reason: string | null;
  evidence: string[]; // short lines from the module's evidence record
}

export interface Finding {
  module: "CAVR";
  file: string; // relative to the repository, as the report gives it
  line: number | null; // 1-based; null when the report gives no line
  severity: "error" | "warning";
  message: string;
}

export interface GateReport {
  runId: string | null;
  decision: Decision;
  exitCode: number | null;
  repository: string | null;
  generatedAt: string | null;
  asentVersion: string | null;
  base: { ref: string | null; sha: string | null };
  head: { ref: string | null; sha: string | null };
  configDigest: string | null;
  configSource: string | null;
  configChangedInHead: boolean | null;
  configProblems: string[];
  reasons: string[];
  modules: ModuleCard[];
  findings: Finding[];
  tools: Record<string, boolean>;
}

export class ReportError extends Error {}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const str = (v: unknown): string | null => (typeof v === "string" ? v : null);
const num = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) ? v : null);
const bool = (v: unknown): boolean | null => (typeof v === "boolean" ? v : null);
const list = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const strings = (v: unknown): string[] => list(v).filter((x): x is string => typeof x === "string");
const objs = (v: unknown): Obj[] => list(v).filter(isObj);
const oneLine = (s: string) => s.replace(/\s+/g, " ").trim();
const positiveLine = (v: unknown): number | null => (Number.isInteger(v) && (v as number) >= 1 ? (v as number) : null);

export function parseReport(text: string): GateReport {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch (e) {
    throw new ReportError(`not an ASENT gate report: not valid JSON (${(e as Error).message})`);
  }
  return fromJson(value);
}

export function fromJson(value: unknown): GateReport {
  if (!isObj(value)) throw new ReportError("not an ASENT gate report: not a JSON object");
  if (value.schema !== SCHEMA) throw new ReportError(`not an ASENT gate report: expected schema ${SCHEMA}`);
  const decision = value.decision;
  if (typeof decision !== "string" || !(DECISIONS as readonly string[]).includes(decision)) {
    throw new ReportError(`not an ASENT gate report: unknown decision ${JSON.stringify(decision)}`);
  }
  const commit = (side: "base" | "head") => {
    const v = value[side];
    if (!isObj(v)) throw new ReportError(`not an ASENT gate report: ${side} is missing`);
    return { ref: str(v.ref), sha: str(v.sha) };
  };
  const rows = value.modules;
  if (!isObj(rows)) throw new ReportError("not an ASENT gate report: modules is missing");
  const records = objs(isObj(value.assurance) ? value.assurance.evidence : undefined);
  const config = isObj(value.config) ? value.config : {};
  const tools: Record<string, boolean> = {};
  if (isObj(value.tools)) for (const [k, v] of Object.entries(value.tools)) if (typeof v === "boolean") tools[k] = v;

  const modules = MODULES.map(({ key, title }): ModuleCard => {
    const row = rows[key];
    if (!isObj(row)) throw new ReportError(`not an ASENT gate report: module ${key} is missing`);
    const id = str(row.evidence_id);
    const record = id ? records.find((r) => r.evidence_id === id) : undefined;
    const details = record && isObj(record.details) ? record.details : {};
    return {
      key, title, result: str(row.result), status: str(row.status), assessed: row.assessed === true,
      reason: str(row.reason), evidence: EVIDENCE[key](details).map(oneLine).slice(0, MAX_EVIDENCE),
    };
  });
  const cavrId = str((rows.CAVR as Obj).evidence_id);
  const cavrRecord = cavrId ? records.find((r) => r.evidence_id === cavrId) : undefined;

  return {
    runId: str(value.run_id),
    decision: decision as Decision,
    exitCode: num(value.exit_code),
    repository: str(value.repository),
    generatedAt: str(value.generated_at),
    asentVersion: str(value.asent_version),
    base: commit("base"),
    head: commit("head"),
    configDigest: str(config.digest),
    configSource: str(config.source),
    configChangedInHead: bool(config.changed_in_head),
    configProblems: strings(config.problems),
    reasons: strings(value.reasons),
    modules,
    findings: cavrRecord && isObj(cavrRecord.details) ? cavrFindings(cavrRecord.details) : [],
    tools,
  };
}

// --- key evidence per module: field names as the modules write them ------------------------------

const EVIDENCE: Record<ModuleCard["key"], (d: Obj) => string[]> = {
  // backend/cavr/gate_adapter.py: details.pipeline[] = one entry per requirements file, with packages[].
  // Per package: the verdict, its reason (when not VERIFIED), the deep line with its cause (or why the deep stage
  // did not run for an escalated package), and the repair proposal. Only fields the report already holds.
  CAVR(d) {
    const out: string[] = [];
    const stage = isObj(d.deep_stage) ? d.deep_stage : null;
    for (const entry of objs(d.pipeline)) {
      out.push(`${str(entry.file) ?? "?"}: ${str(entry.status) ?? "?"} ${str(entry.rule) ?? ""}: ${str(entry.reason) ?? ""}`);
      for (const pkg of objs(entry.packages)) {
        const sha = str(pkg.sha256);
        out.push(`${str(pkg.name) ?? "?"}==${str(pkg.version) ?? "?"}: ${str(pkg.status) ?? "?"}` + (sha ? `, sha256 ${sha.slice(0, 12)}` : ""));
        if (pkg.status !== "VERIFIED" && str(pkg.reason)) out.push(`reason: ${str(pkg.reason)}`);
        if (isObj(pkg.deep)) out.push(deepLine(pkg, pkg.deep));
        else if (str(pkg.escalation)) out.push(`deep: not run (${str(stage?.reason) ?? str(pkg.escalation)})`);
        if (isObj(pkg.repair)) out.push(repairLine(pkg.repair));
      }
    }
    return out;
  },
  // backend/satra/gate_mode.py: details.findings[], details.oracle, details.executions{name: pytest result}
  SATRA(d) {
    const out: string[] = [];
    if (isObj(d.test_selection)) {
      const selection = d.test_selection;
      const selected = strings(selection.selected_tests);
      const requested = strings(selection.requested_tests);
      const mode = selection.fallback === true ? "full-suite fallback" : "selected suite";
      out.push(`PR-aware tests: ${mode}; requested ${requested.length}, running ${selected.length}`);
      if (str(selection.reason)) out.push(`test selection: ${str(selection.reason)}`);
      if (selected.length) out.push(`running tests: ${selected.join(", ")}`);
    }
    for (const f of objs(d.findings)) {
      const tests = strings(f.tests);
      out.push(`${str(f.diagnosis) ?? "?"}: ` + (tests.length ? `failing test ${tests.join(", ")}` : str(f.reason) ?? ""));
    }
    if (isObj(d.oracle)) {
      out.push(`counterfactual ${str(d.oracle.mutant_operator) ?? "?"}: valid ${String(bool(d.oracle.valid_counterfactual))}`);
    }
    if (isObj(d.executions)) {
      for (const [name, run] of Object.entries(d.executions)) {
        if (!isObj(run)) continue;
        out.push(run.available === false
          ? `${name}: not run (${str(run.reason) ?? "unavailable"})`
          : `${name}: ${num(run.passed) ?? "?"} passed, ${num(run.failed) ?? "?"} failed, ${num(run.errors) ?? "?"} errors`);
      }
    }
    return out;
  },
  // backend/sable: details.obligations[] = {id, status, reason, details{successor, projected_authorization}}
  SABLE(d) {
    const out: string[] = [];
    for (const o of objs(d.obligations)) {
      out.push(`${str(o.id) ?? "?"}: ${str(o.status) ?? "?"}: ${str(o.reason) ?? ""}`);
      const inner = isObj(o.details) ? o.details : {};
      const successor = str(inner.successor);
      if (successor) out.push(`successor ${successor} (${str(inner.correspondence_reason) ?? ""})`);
      const projected = isObj(inner.projected_authorization) ? inner.projected_authorization : null;
      if (projected) {
        out.push(`authorization holds: ${String(bool(projected.holds))}`);
        for (const r of strings(projected.unexpected_resources)) out.push(`unexpected resource ${r}`);
      }
    }
    return out;
  },
};

// The same text as `asent report` (backend/commands/report.py: cavr_deep), without its "CAVR " prefix: the deep
// verdict, then the first key event and its cause from the causal graph ("caused by CI=true"), or for VERIFIED the
// runs, or for UNRESOLVED the first sink not exercised / residual condition / unevaluable guard.
export function deepLine(pkg: Obj, deep: Obj): string {
  let line = `deep: ${py(pkg.name)}==${py(pkg.version)} ${py(deep.status)} ${py(deep.rule)}`;
  const key = list(deep.key_events)[0];
  if (isObj(key)) {
    const address = isObj(key.address) ? key.address : {};
    const target = truthy(key.path) ? key.path
      : truthy(address.host) ? `${py(address.host)}:${py(address.port)}`
      : truthy(address.path) ? address.path : list(key.argv).slice(0, 3).map(py).join(" ");
    line += ` - ${py(truthy(key.capability) ? key.capability : key.rule)} ${py(key.syscall)} ${py(target)} = ${truthy(key.ok) ? "ok" : py(key.errno)}`;
    const cause = isObj(deep.causal) ? deep.causal.cause : null;
    if (truthy(cause)) line += ` ${py(cause)}`;
  } else if (deep.status === "VERIFIED") {
    const runs = objs(deep.runs);
    const counter = runs.filter((r) => r.kind === "counterfactual").length;
    const driven = list(isObj(deep.drives) ? deep.drives.driven : null).length;
    line += ` (${runs.length} run(s): canary-only + ${counter} counterfactual, ${driven} call site(s) driven; nothing outside the contract)`;
  } else {
    const missed = objs(deep.escalation_reasons).find((r) => !truthy(r.exercised));
    const residual = objs(isObj(deep.residual) ? deep.residual.entries : null)[0];
    const guard = objs(deep.unexplored_guards)[0];
    if (missed) line += ` - not exercised: ${py(missed.file)}:${py(missed.line)} ${py(missed.sink)} (${py(missed.placement)})`;
    else if (residual) line += ` - ${py(residual.file)}:${py(residual.line)} \`${py(residual.predicate)}\`: ${py(residual.outcome)}`;
    else if (guard) {
      line += ` - unevaluable guard ${py(guard.file)}:${py(guard.line)} \`${py(guard.predicate)}\` gates ` +
        `${list(guard.capabilities).map(py).join(", ")} (${py(guard.risk)} risk), no run showed it`;
    }
  }
  return line;
}

// Python's truthiness and str(), so the line is the one `asent report` prints for the same values.
function truthy(v: unknown): boolean {
  if (Array.isArray(v)) return v.length > 0;
  if (isObj(v)) return Object.keys(v).length > 0;
  return Boolean(v);
}
function py(v: unknown): string {
  if (v === null || v === undefined) return "None";
  if (v === true) return "True";
  if (v === false) return "False";
  return typeof v === "string" ? v : typeof v === "number" ? String(v) : JSON.stringify(v);
}

// backend/cavr/repair_proposal.py: a proposal for a person to approve; CAVR never applies it.
function repairLine(repair: Obj): string {
  const result = str(repair.result) ?? "?";
  if (result !== "PROPOSED") return `repair: ${result === "NOT_ATTEMPTED" ? "not attempted" : "no repair found"} (${str(repair.rule) ?? "?"}: ${str(repair.reason) ?? ""})`;
  const parts: string[] = [];
  const pin = isObj(repair.pin) ? repair.pin : null;
  if (pin) {
    const recheck = isObj(pin.recheck) ? pin.recheck : {};
    parts.push(`pin ${str(pin.requirement) ?? "?"} (re-check ${str(recheck.status) ?? "?"})`);
  }
  const removal = isObj(repair.removal) ? repair.removal : null;
  if (removal) parts.push(`remove ${str(removal.name) ?? "?"}`);
  return `repair: proposes ${parts.join(" or ")}; not applied`;
}

// --- Problems tab: only where the report names a file ------------------------------------------

function cavrFindings(d: Obj): Finding[] {
  const findings: Finding[] = [];
  const severity = (mapped: unknown) => (mapped === "REJECTED" ? "error" : "warning") as Finding["severity"];
  for (const entry of objs(d.pipeline)) {
    if (entry.mapped === "VERIFIED") continue;
    const file = str(entry.file);
    if (file) {
      findings.push({ module: "CAVR", file, line: null, severity: severity(entry.mapped),
        message: oneLine(`CAVR ${str(entry.status) ?? "?"} ${str(entry.rule) ?? ""}: ${str(entry.reason) ?? ""}`) });
    }
    for (const pkg of objs(entry.packages)) {
      if (pkg.mapped === "VERIFIED") continue;
      const contract = isObj(pkg.contract) ? pkg.contract : {};
      for (const site of objs(contract.call_sites)) {
        const siteFile = str(site.file);
        if (!siteFile) continue;
        findings.push({ module: "CAVR", file: siteFile, line: positiveLine(site.line), severity: severity(pkg.mapped),
          message: oneLine(`CAVR ${str(pkg.status) ?? "?"} ${str(pkg.rule) ?? ""}: ${str(pkg.name) ?? "?"}==${str(pkg.version) ?? "?"} ` +
            `is called here (${str(site.symbol) ?? "?"}): ${str(pkg.reason) ?? ""}`) });
      }
    }
  }
  return findings;
}
