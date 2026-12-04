import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import ts from 'typescript';

const source = await readFile(new URL('../src/components/satraEvidencePresentation.ts', import.meta.url), 'utf8');
const javascript = ts.transpile(source, { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 });
const view = await import(`data:text/javascript;base64,${Buffer.from(javascript).toString('base64')}`);

test('primaryContractView reports unavailable when no contract is present', () => {
  assert.deepEqual(view.primaryContractView({}), {
    available: false,
    ruleId: 'Not recorded',
    family: 'Not recorded',
    subject: 'Not recorded',
    action: 'Not recorded',
    file: 'Not recorded',
    route: null,
    obligation: 'Not recorded',
  });
});

test('primaryContractView exposes family, rule, subject, action and region', () => {
  const evidence = {
    primary_contract: {
      subject: 'invoice route',
      action: 'read',
      family: 'authz',
      expected_secure_outcome: 'only the owner may read an invoice',
      region: { file: 'app/routes/invoice.ts', route: { path: '/invoice/:id' } },
      source_of_authority: { policy_rule_id: 'RULE-01' },
    },
  };
  const v = view.primaryContractView(evidence);
  assert.equal(v.available, true);
  assert.equal(v.family, 'authz');
  assert.equal(v.ruleId, 'RULE-01');
  assert.equal(v.subject, 'invoice route');
  assert.equal(v.action, 'read');
  assert.equal(v.file, 'app/routes/invoice.ts');
  assert.equal(v.route, '/invoice/:id');
  assert.equal(v.obligation, 'only the owner may read an invoice');
});

test('testSelectionView reports unavailable when no selection details exist', () => {
  assert.deepEqual(view.testSelectionView({}), {
    available: false,
    selected: [],
    pruned: [],
    fallback: null,
    optimized: false,
    reason: 'Not recorded',
    map: {},
  });
});

test('testSelectionView reports optimization only when pruned and not fallback', () => {
  const evidence = {
    test_selection_details: {
      selected_tests: ['test_a'],
      pruned_tests: ['test_b', 'test_c'],
      fallback: false,
      optimization: { claimed: true, reason: 'Pruned 2 unrelated test families with localized evidence' },
      tests: { test_a: { selected: true, reason: 'AST impact' }, test_b: { selected: false, reason: 'Pruned' } },
    },
  };
  const v = view.testSelectionView(evidence);
  assert.equal(v.available, true);
  assert.deepEqual(v.selected, ['test_a']);
  assert.deepEqual(v.pruned, ['test_b', 'test_c']);
  assert.equal(v.fallback, false);
  assert.equal(v.optimized, true);
  assert.equal(v.reason, 'Pruned 2 unrelated test families with localized evidence');
});

test('testSelectionView does not claim optimization on full-suite fallback', () => {
  const evidence = {
    test_selection_details: {
      selected_tests: ['test_a', 'test_b'],
      pruned_tests: [],
      fallback: true,
      optimization: { claimed: false, reason: 'No trusted test family could be selected; run the complete suite' },
      tests: {},
    },
  };
  const v = view.testSelectionView(evidence);
  assert.equal(v.optimized, false);
  assert.equal(v.fallback, true);
});

test('runtimeEvidenceView withholds container identity when runtime is not verified', () => {
  const evidence = { runtime_evidence_verified: false, assurance: 'DOWNGRADED' };
  const proof = {
    runtime_evidence_verified: false,
    assurance: 'DOWNGRADED',
    container_ids: { baseline: 'cid-base', candidate: 'cid-cand' },
    image_digest: 'sha256:abc',
    docker_command: 'docker run ...',
  };
  const v = view.runtimeEvidenceView(evidence, proof);
  assert.equal(v.verified, false);
  assert.equal(v.assurance, 'DOWNGRADED');
  assert.equal(v.label, 'DOWNGRADED — RUNTIME NOT VERIFIED');
  assert.equal(v.baselineContainer, 'Withheld — runtime not verified');
  assert.equal(v.candidateContainer, 'Withheld — runtime not verified');
  assert.equal(v.imageDigest, 'Withheld — runtime not verified');
  assert.equal(v.command, 'docker run ...');
});

test('runtimeEvidenceView reveals container identity only when verified', () => {
  const evidence = { runtime_evidence_verified: true, assurance: 'VERIFIED' };
  const proof = {
    runtime_evidence_verified: true,
    assurance: 'VERIFIED',
    container_ids: { baseline: 'cid-base', candidate: 'cid-cand' },
    image_digest: 'sha256:abc',
  };
  const v = view.runtimeEvidenceView(evidence, proof);
  assert.equal(v.label, 'DOCKER RUNTIME VERIFIED');
  assert.equal(v.baselineContainer, 'cid-base');
  assert.equal(v.candidateContainer, 'cid-cand');
  assert.equal(v.imageDigest, 'sha256:abc');
});

test('runtimeEvidenceView reports not recorded when nothing is present', () => {
  const v = view.runtimeEvidenceView({}, {});
  assert.equal(v.verified, null);
  assert.equal(v.assurance, 'Not recorded');
  assert.equal(v.label, 'RUNTIME EVIDENCE NOT RECORDED');
  assert.equal(v.command, 'Not recorded');
});

test('baselineExpectationView reports absent when no expected baseline exists', () => {
  assert.deepEqual(view.baselineExpectationView({}), {
    expected: false,
    family: null,
    gatePassed: null,
    detail: null,
  });
});

test('baselineExpectationView exposes expected baseline family and gate state', () => {
  const evidence = {
    oracle: { expected_baseline_violation: { family: 'authz', families: ['authz'], rule_id: 'RULE-01' } },
    evaluation: { gate_results: { gate5_sandbox_baseline_pass: { passed: true, detail: 'baseline violation reproduced' } } },
  };
  const v = view.baselineExpectationView(evidence);
  assert.equal(v.expected, true);
  assert.equal(v.family, 'authz');
  assert.equal(v.gatePassed, true);
  assert.equal(v.detail, 'baseline violation reproduced');
});
