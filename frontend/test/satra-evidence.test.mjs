import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import ts from 'typescript';

const source = await readFile(new URL('../src/components/satraEvidencePresentation.ts', import.meta.url), 'utf8');
const javascript = ts.transpile(source, { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 });
const view = await import(`data:text/javascript;base64,${Buffer.from(javascript).toString('base64')}`);

test('missing SATRA evidence is rendered as not recorded, never as invented success', () => {
  assert.equal(view.recordedCount(undefined), 'Not recorded');
  assert.equal(view.summarizeExecution(undefined), 'Not recorded');
  assert.equal(view.summarizeExecution({}), 'Not recorded (Not recorded passed, Not recorded failed, Not recorded errors)');
  assert.equal(view.gateCounts(undefined), null);
});

test('backend SATRA evidence is rendered with its real counts and outcome', () => {
  assert.equal(view.summarizeExecution({ available: true, exit_code: 1, passed: 23, failed: 2, errors: 0 }), 'FAIL (23 passed, 2 failed, 0 errors)');
  assert.deepEqual(view.gateCounts([{ passed: true }, { passed: false }]), { passed: 1, total: 2 });
});

test('unavailable SATRA execution preserves the backend reason', () => {
  assert.equal(view.summarizeExecution({ available: false, reason: 'Docker unavailable' }), 'Unavailable: Docker unavailable');
});

test('standalone SATRA view labels recorded scenario evidence and has no fabricated totals', async () => {
  const component = await readFile(new URL('../src/components/SatraModule.tsx', import.meta.url), 'utf8');
  assert.match(component, /RECORDED SCENARIO · SIMULATED EVIDENCE/);
  assert.doesNotMatch(component, /\?\?\s*(7|25|23)\b|100% \(oracle intact\)|200 OK|0ea2ab3|PRESERVED_WITHIN_MODEL'/);
  assert.match(component, /Not recorded/);
});
