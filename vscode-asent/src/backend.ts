import * as http from "http";
import { URL } from "url";

export type JsonObject = Record<string, unknown>;

export interface PersistedDashboard {
  state: "ready" | "waiting" | "empty" | "not-found" | "unavailable";
  baseUrl: string;
  repository: string;
  requestedRunId: string | null;
  runs: JsonObject[];
  run: JsonObject | null;
  events: JsonObject[];
  evidence: JsonObject[];
  report: JsonObject | null;
  bindingWarnings: string[];
  error: string | null;
  refreshedAt: string;
}

export type JsonRequest = (url: string, timeoutMs: number) => Promise<unknown>;

const object = (value: unknown): value is JsonObject => typeof value === "object" && value !== null && !Array.isArray(value);
const text = (value: unknown): string | null => typeof value === "string" ? value : null;

/** The VS Code extension only sends evidence requests to a loopback HTTP API. */
export function normalizeApiBase(value: string): string {
  let url: URL;
  try { url = new URL(value); } catch { throw new Error("ASENT API URL is invalid."); }
  if (url.protocol !== "http:" || !["127.0.0.1", "localhost", "[::1]"].includes(url.hostname) ||
      url.username || url.password || url.search || url.hash || (url.pathname !== "/" && url.pathname !== "")) {
    throw new Error("ASENT API URL must be an HTTP loopback origin such as http://127.0.0.1:8000.");
  }
  return url.origin;
}

function requestJson(url: string, timeoutMs: number): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const req = http.get(url, { headers: { accept: "application/json" } }, (res) => {
      const chunks: Buffer[] = [];
      let size = 0;
      res.on("data", (chunk: Buffer) => {
        size += chunk.length;
        if (size > 8 * 1024 * 1024) {
          req.destroy(new Error("ASENT API response exceeded the 8 MiB limit."));
          return;
        }
        chunks.push(chunk);
      });
      res.on("end", () => {
        const body = Buffer.concat(chunks).toString("utf8");
        if ((res.statusCode ?? 500) < 200 || (res.statusCode ?? 500) >= 300) {
          reject(new Error(`ASENT API returned HTTP ${res.statusCode ?? "?"}: ${body.slice(0, 300)}`));
          return;
        }
        try { resolve(JSON.parse(body)); }
        catch { reject(new Error("ASENT API returned invalid JSON.")); }
      });
    });
    req.setTimeout(timeoutMs, () => req.destroy(new Error("ASENT API request timed out.")));
    req.on("error", reject);
  });
}

function route(base: string, path: string): string {
  return `${base}${path}`;
}

function blank(state: PersistedDashboard["state"], baseUrl: string, repository: string,
  requestedRunId: string | null, runs: JsonObject[] = [], error: string | null = null): PersistedDashboard {
  return { state, baseUrl, repository, requestedRunId, runs, run: null, events: [], evidence: [], report: null,
    bindingWarnings: [], error, refreshedAt: new Date().toISOString() };
}

/** Load only runs whose gate repository is exactly this VS Code workspace. A supplied ID is never guessed. */
export async function loadPersistedDashboard(apiUrl: string, repository: string, requestedRunId: string | null,
  request: JsonRequest = requestJson): Promise<PersistedDashboard> {
  let base: string;
  try { base = normalizeApiBase(apiUrl); }
  catch (error) { return blank("unavailable", apiUrl, repository, requestedRunId, [], error instanceof Error ? error.message : String(error)); }
  try {
    const rawRuns = await request(route(base, "/api/runs"), 3000);
    if (!Array.isArray(rawRuns) || !rawRuns.every(object)) throw new Error("ASENT API /api/runs response has an unsupported shape.");
    const runs = rawRuns.filter((run) => object(run.gate) && run.gate.repository === repository);
    const sorted = [...runs].sort((a, b) => String(b.created_at ?? "").localeCompare(String(a.created_at ?? "")));
    const selected = requestedRunId
      ? sorted.find((run) => run.run_id === requestedRunId)
      : sorted[0];
    if (!selected) {
      return blank(requestedRunId ? "not-found" : "empty", base, repository, requestedRunId, sorted,
        requestedRunId ? "The CLI report run ID is not present in the backend history for this repository." : null);
    }
    const runId = text(selected.run_id);
    if (!runId) throw new Error("ASENT API run is missing its run ID.");
    const encoded = encodeURIComponent(runId);
    const [rawRun, rawEvents, rawEvidence, rawReport] = await Promise.all([
      request(route(base, `/api/runs/${encoded}`), 4000),
      request(route(base, `/api/runs/${encoded}/events`), 4000),
      request(route(base, `/api/runs/${encoded}/evidence`), 4000),
      request(route(base, `/api/runs/${encoded}/report`), 4000),
    ]);
    if (!object(rawRun) || rawRun.run_id !== runId || !object(rawRun.gate) || rawRun.gate.repository !== repository) {
      throw new Error("ASENT API run detail does not match the selected repository and run ID.");
    }
    if (!Array.isArray(rawEvents) || !rawEvents.every(object) || !Array.isArray(rawEvidence) || !rawEvidence.every(object)) {
      throw new Error("ASENT API event or evidence response has an unsupported shape.");
    }
    if (!object(rawReport) || !object(rawReport.run) || rawReport.run.run_id !== runId) {
      throw new Error("ASENT API report is not bound to the selected run ID.");
    }
    const warnings: string[] = [];
    const candidate = text(rawRun.candidate_snapshot);
    for (const ev of rawEvidence) {
      if (ev.run_id !== runId) warnings.push(`Evidence ${text(ev.evidence_id) ?? "(unknown ID)"} belongs to a different run.`);
      if (candidate && text(ev.candidate_snapshot) !== candidate) warnings.push(`${text(ev.analyzer) ?? "Module"} evidence is bound to a different candidate snapshot.`);
      if (ev.integrity_valid === false) warnings.push(`${text(ev.analyzer) ?? "Module"} evidence integrity validation failed.`);
      if (ev.stale === true) warnings.push(`${text(ev.analyzer) ?? "Module"} evidence is marked stale.`);
    }
    for (const event of rawEvents) if (event.run_id !== runId) warnings.push(`Event ${String(event.id ?? "(unknown ID)")} belongs to a different run.`);
    return { state: "ready", baseUrl: base, repository, requestedRunId, runs: sorted, run: rawRun,
      events: rawEvents, evidence: rawEvidence, report: rawReport, bindingWarnings: [...new Set(warnings)],
      error: null, refreshedAt: new Date().toISOString() };
  } catch (error) {
    return blank("unavailable", base, repository, requestedRunId, [], error instanceof Error ? error.message : String(error));
  }
}

