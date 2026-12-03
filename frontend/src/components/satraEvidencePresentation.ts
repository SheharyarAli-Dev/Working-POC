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
