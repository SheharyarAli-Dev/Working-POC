export function recordedCount(value: unknown): string {
  return typeof value === 'number' && Number.isFinite(value) ? String(value) : 'Not recorded';
}

export function summarizeExecution(result: any): string {
  if (!result || typeof result !== 'object') return 'Not recorded';
  if (result.available === false) return `Unavailable${result.reason ? `: ${result.reason}` : ''}`;
  const outcome = result.exit_code === 0 ? 'PASS' : result.exit_code === 1 ? 'FAIL' : 'Not recorded';
  return `${outcome} (${recordedCount(result.passed)} passed, ${recordedCount(result.failed)} failed, ${recordedCount(result.errors)} errors)`;
}

export function gateCounts(gates: any): { passed: number; total: number } | null {
  if (!Array.isArray(gates)) return null;
  return { passed: gates.filter((gate) => gate?.passed === true).length, total: gates.length };
}

export const NOT_RECORDED = 'Not recorded';

export function primaryContractView(evidence: any) {
  const contract = evidence?.primary_contract;
  if (!contract || typeof contract !== 'object') {
    return { available: false, ruleId: NOT_RECORDED, family: NOT_RECORDED, subject: NOT_RECORDED, action: NOT_RECORDED, file: NOT_RECORDED, route: null, obligation: NOT_RECORDED };
  }
  const region = contract.region && typeof contract.region === 'object' ? contract.region : {};
  const authority = contract.source_of_authority && typeof contract.source_of_authority === 'object' ? contract.source_of_authority : {};
  return {
    available: true,
    ruleId: authority.policy_rule_id || contract.rule_id || NOT_RECORDED,
    family: contract.family || NOT_RECORDED,
    subject: contract.subject || NOT_RECORDED,
    action: contract.action || NOT_RECORDED,
    file: region.file || NOT_RECORDED,
    route: region.route?.path || null,
    obligation: contract.expected_secure_outcome ? String(contract.expected_secure_outcome) : NOT_RECORDED,
  };
}

export function testSelectionView(evidence: any) {
  const details = evidence?.test_selection_details;
  if (!details || typeof details !== 'object') {
    return { available: false, selected: [] as string[], pruned: [] as string[], fallback: null, optimized: false, reason: NOT_RECORDED, map: {} };
  }
  const selected = Array.isArray(details.selected_tests) ? details.selected_tests : [];
  const pruned = Array.isArray(details.pruned_tests) ? details.pruned_tests : [];
  const fallback = typeof details.fallback === 'boolean' ? details.fallback : null;
  const claimed = details.optimization?.claimed === true;
  return {
    available: true,
    selected,
    pruned,
    fallback,
    optimized: claimed && pruned.length > 0 && fallback === false,
    reason: details.optimization?.reason || details.reason || NOT_RECORDED,
    map: details.tests && typeof details.tests === 'object' ? details.tests : {},
  };
}

export function runtimeEvidenceView(evidence: any, proof?: any) {
  const wellKnown = typeof evidence?.runtime_evidence_verified === 'boolean'
    ? evidence.runtime_evidence_verified
    : typeof proof?.runtime_evidence_verified === 'boolean' ? proof.runtime_evidence_verified : null;
  const assurance = evidence?.assurance || proof?.assurance
    || (wellKnown === true ? 'VERIFIED' : wellKnown === false ? 'DOWNGRADED' : NOT_RECORDED);
  const ids = proof?.container_ids && typeof proof.container_ids === 'object' ? proof.container_ids : {};
  const verifiedOnly = wellKnown === true;
  return {
    verified: wellKnown,
    assurance,
    label: wellKnown === true ? 'DOCKER RUNTIME VERIFIED' : wellKnown === false ? 'DOWNGRADED — RUNTIME NOT VERIFIED' : 'RUNTIME EVIDENCE NOT RECORDED',
    baselineContainer: verifiedOnly ? (ids.baseline || NOT_RECORDED) : 'Withheld — runtime not verified',
    candidateContainer: verifiedOnly ? (ids.candidate || NOT_RECORDED) : 'Withheld — runtime not verified',
    imageDigest: verifiedOnly ? (proof?.image_digest || NOT_RECORDED) : 'Withheld — runtime not verified',
    command: proof?.docker_command || NOT_RECORDED,
  };
}

export function baselineExpectationView(evidence: any) {
  const gate = evidence?.evaluation?.gate_results?.gate5_sandbox_baseline_pass;
  const expected = evidence?.oracle?.expected_baseline_violation ?? gate?.expected_baseline_violation ?? null;
  const hasExpected = Boolean(expected);
  const families = expected && Array.isArray(expected.families) ? expected.families.join(', ') : null;
  return {
    expected: hasExpected,
    family: hasExpected ? (expected.family || families || expected.rule_id || NOT_RECORDED) : null,
    gatePassed: typeof gate?.passed === 'boolean' ? gate.passed : null,
    detail: gate?.detail || null,
  };
}

export function executionSummary(evidence: any, key: string): string {
  return summarizeExecution(evidence?.executions?.[key]);
}
