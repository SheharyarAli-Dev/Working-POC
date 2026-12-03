import * as assert from "assert";
import { JsonObject, JsonRequest, loadPersistedDashboard, normalizeApiBase } from "../../src/backend";

const repository = "/workspace/invoicehub";
const run: JsonObject = {
  run_id: "run-123", created_at: "2026-12-02T10:00:00Z", final_decision: "ACCEPT", lifecycle: "COMPLETE",
  candidate_snapshot: "candidate-sha", gate: { repository, base: { ref: "main" }, head: { ref: "WORKTREE" } },
};
const evidence: JsonObject[] = ["CAVR", "SATRA", "SABLE"].map((analyzer) => ({
  run_id: "run-123", analyzer, evidence_id: `${analyzer}-evidence`, status: "VERIFIED",
  candidate_snapshot: "candidate-sha", integrity_valid: true, stale: false, details: {},
}));
const responses: Record<string, unknown> = {
  "/api/runs": [run, { ...run, run_id: "other", gate: { repository: "/another/repo" } }],
  "/api/runs/run-123": run,
  "/api/runs/run-123/events": [{ id: 1, run_id: "run-123", kind: "run.created", timestamp: "now", data: {} }],
  "/api/runs/run-123/evidence": evidence,
  "/api/runs/run-123/report": { schema: "asent.assurance.v1", run },
};

describe("local persisted-run API binding", () => {
  it("loads run details, events, evidence, and report only for the exact repository and requested run ID", async () => {
    const calls: string[] = [];
    const request: JsonRequest = async (url) => {
      const path = new URL(url).pathname;
      calls.push(path);
      return responses[path];
    };
    const result = await loadPersistedDashboard("http://127.0.0.1:8000", repository, "run-123", request);
    assert.strictEqual(result.state, "ready");
    assert.strictEqual(result.run?.run_id, "run-123");
    assert.strictEqual(result.events[0].run_id, "run-123");
    assert.deepStrictEqual(result.evidence.map((item) => item.analyzer), ["CAVR", "SATRA", "SABLE"]);
    assert.strictEqual(result.report?.schema, "asent.assurance.v1");
    assert.deepStrictEqual(result.bindingWarnings, []);
    assert.ok(calls.includes("/api/runs/run-123/report"));
    assert.ok(!calls.some((path) => path.includes("/other/")));
  });

  it("does not guess a run when the report ID is missing from this repository's history", async () => {
    const request: JsonRequest = async (url) => responses[new URL(url).pathname];
    const result = await loadPersistedDashboard("http://127.0.0.1:8000", repository, "missing-id", request);
    assert.strictEqual(result.state, "not-found");
    assert.strictEqual(result.run, null);
    assert.match(result.error ?? "", /run ID is not present/);
  });

  it("flags evidence bound to another candidate rather than presenting it as current", async () => {
    const badEvidence = [{ ...evidence[0], candidate_snapshot: "old-candidate", integrity_valid: false, stale: true }];
    const request: JsonRequest = async (url) => {
      const path = new URL(url).pathname;
      if (path.endsWith("/evidence")) return badEvidence;
      return responses[path];
    };
    const result = await loadPersistedDashboard("http://127.0.0.1:8000", repository, "run-123", request);
    assert.strictEqual(result.state, "ready");
    assert.strictEqual(result.bindingWarnings.length, 3);
  });

  it("restricts the API origin to loopback HTTP", () => {
    assert.strictEqual(normalizeApiBase("http://localhost:8000/"), "http://localhost:8000");
    assert.throws(() => normalizeApiBase("https://example.com"), /loopback/);
    assert.throws(() => normalizeApiBase("http://example.com:8000"), /loopback/);
    assert.throws(() => normalizeApiBase("http://127.0.0.1:8000/path"), /loopback/);
  });

  it("returns an unavailable state when the local API cannot be reached", async () => {
    const request: JsonRequest = async () => { throw new Error("connection refused"); };
    const result = await loadPersistedDashboard("http://127.0.0.1:8000", repository, null, request);
    assert.strictEqual(result.state, "unavailable");
    assert.match(result.error ?? "", /connection refused/);
  });
});
