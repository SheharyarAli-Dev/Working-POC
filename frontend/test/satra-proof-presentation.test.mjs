import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import ts from 'typescript';

const source = await readFile(new URL('../src/components/satraProofPresentation.ts', import.meta.url), 'utf8');
const javascript = ts.transpile(source, { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 });
const view = await import(`data:text/javascript;base64,${Buffer.from(javascript).toString('base64')}`);
const component = await readFile(new URL('../src/components/SatraModule.tsx', import.meta.url), 'utf8');

test('live proof payload without container IDs or image digest displays honest missing values', () => {
  const liveProof = {
    run_id: 'satra-live-example',
    docker_command: 'asent-sandbox:local --network none --read-only',
    commit_hashes: { baseline: 'base-sha', candidate: 'candidate-sha' },
  };

  assert.deepEqual(view.proofMetadata(liveProof), {
    baselineContainer: 'Not recorded',
    candidateContainer: 'Not recorded',
    imageDigest: 'Not recorded',
    baselineCommit: 'base-sha',
    candidateCommit: 'candidate-sha',
  });
  assert.match(component, /proofMetadata\(proofData\)/);
  assert.match(component, /SANDBOX COMMAND \/ CONFIGURATION REPORTED BY BACKEND/);
});

test('simulated proof payload preserves provided container, image, and commit evidence', () => {
  const simulatedProof = {
    container_ids: { baseline: 'base-container', candidate: 'candidate-container' },
    image_digest: 'sha256:example',
    commit_hashes: { baseline: 'base-sha', candidate: 'candidate-sha' },
  };

  assert.deepEqual(view.proofMetadata(simulatedProof), {
    baselineContainer: 'base-container',
    candidateContainer: 'candidate-container',
    imageDigest: 'sha256:example',
    baselineCommit: 'base-sha',
    candidateCommit: 'candidate-sha',
  });
});

test('missing commit hashes render Not recorded rather than throwing', () => {
  assert.deepEqual(view.proofMetadata({}), {
    baselineContainer: 'Not recorded',
    candidateContainer: 'Not recorded',
    imageDigest: 'Not recorded',
    baselineCommit: 'Not recorded',
    candidateCommit: 'Not recorded',
  });
  assert.match(component, /proofDetails\.baselineCommit/);
  assert.match(component, /proofDetails\.candidateCommit/);
});
