import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import ts from 'typescript';

const source = await readFile(new URL('../src/components/runWorkflowApi.ts', import.meta.url), 'utf8');
const javascript = ts.transpile(source, { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 });
const api = await import(`data:text/javascript;base64,${Buffer.from(javascript).toString('base64')}`);

const response = (body, ok = true, status = 200) => ({ ok, status, json: async () => body });

test('initial history loads persisted runs from the existing API', async () => {
  const calls = [];
  const runs = [{ run_id: 'newest', final_decision: 'ACCEPT' }];
  const result = await api.loadWorkflowRuns(async (url) => { calls.push(url); return response(runs); });
  assert.deepEqual(calls, ['/api/runs']);
  assert.deepEqual(result, runs);
});

test('refresh sees a newly persisted run without starting a workflow', async () => {
  let runs = [{ run_id: 'first' }];
  const fetcher = async () => response(runs);
  assert.equal((await api.loadWorkflowRuns(fetcher))[0].run_id, 'first');
  runs = [{ run_id: 'codex-hook-run' }, ...runs];
  assert.equal((await api.loadWorkflowRuns(fetcher))[0].run_id, 'codex-hook-run');
});

test('historical selection loads the run, events, and evidence contracts', async () => {
  const calls = [];
  const payloads = {
    '/api/runs/older%2Frun': { run_id: 'older/run', final_decision: 'REVIEW' },
    '/api/runs/older%2Frun/events': [{ id: 4, kind: 'final_gate.changed' }],
    '/api/runs/older%2Frun/evidence': [{ analyzer: 'CAVR', status: 'VERIFIED' }],
  };
  const data = await api.loadWorkflowRunData(async (url) => { calls.push(url); return response(payloads[url]); }, 'older/run');
  assert.deepEqual(calls, Object.keys(payloads));
  assert.deepEqual(data, { run: payloads[calls[0]], events: payloads[calls[1]], evidence: payloads[calls[2]] });
});

test('failed refresh can be retried and a later request succeeds', async () => {
  let attempts = 0;
  const fetcher = async () => ++attempts === 1
    ? response({ detail: 'unavailable' }, false, 503)
    : response([{ run_id: 'retry-success' }]);
  await assert.rejects(api.loadWorkflowRuns(fetcher), /503/);
  assert.equal((await api.loadWorkflowRuns(fetcher))[0].run_id, 'retry-success');
  assert.equal(attempts, 2);
});

test('polling skips overlapping refreshes and stops on unmount cleanup', async () => {
  const originalSetInterval = globalThis.setInterval;
  const originalClearInterval = globalThis.clearInterval;
  let callback;
  let cleared;
  globalThis.setInterval = (fn, delay) => { callback = fn; assert.equal(delay, 5000); return 42; };
  globalThis.clearInterval = (id) => { cleared = id; };
  try {
    let calls = 0;
    let finish;
    const stop = api.startWorkflowPolling(() => { calls++; return new Promise((resolve) => { finish = resolve; }); });
    callback();
    callback();
    await Promise.resolve();
    assert.equal(calls, 1);
    finish();
    await Promise.resolve();
    stop();
    callback();
    assert.equal(calls, 1);
    assert.equal(cleared, 42);
  } finally {
    globalThis.setInterval = originalSetInterval;
    globalThis.clearInterval = originalClearInterval;
  }
});

test('manual workflow still posts to the existing endpoint with manual mode', async () => {
  const component = await readFile(new URL('../src/components/RunWorkflowModule.tsx', import.meta.url), 'utf8');
  assert.match(component, /fetch\('\/api\/runs',\s*\{\s*method:\s*'POST'/);
  assert.match(component, /JSON\.stringify\(\{ scenario: selectedScenario, mode: 'manual' \}\)/);
});

test('shared SATRA view renders evidence from the selected shared run only', async () => {
  const component = await readFile(new URL('../src/components/RunWorkflowModule.tsx', import.meta.url), 'utf8');
  assert.match(component, /const satraEvidence = evidenceFor\('SATRA'\)/);
  assert.match(component, /satraDetails\.executions/);
  assert.match(component, /FULL-SUITE FALLBACK/);
  assert.match(component, /NOT RECORDED/);
  assert.match(component, /satraDetails\.oracle\?\.diagnosis/);
  assert.match(component, /raw\?\.seccomp_args/);
  assert.doesNotMatch(component, /fetch\('\/api\/satra\/runs/);
});
