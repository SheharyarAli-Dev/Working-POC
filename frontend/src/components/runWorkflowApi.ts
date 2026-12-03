export interface WorkflowRun {
  run_id: string;
  created_at?: string;
  scenario?: string;
  mode?: string;
  lifecycle?: string;
  final_decision?: string;
  candidate_snapshot?: string;
  [key: string]: unknown;
}

export interface WorkflowRunData {
  run: WorkflowRun;
  events: any[];
  evidence: any[];
}

type FetchLike = (input: string) => Promise<{
  ok: boolean;
  status: number;
  json(): Promise<any>;
}>;

async function readJson(fetcher: FetchLike, url: string): Promise<any> {
  const response = await fetcher(url);
  if (!response.ok) throw new Error(`Request failed (${response.status}): ${url}`);
  return response.json();
}

export async function loadWorkflowRuns(fetcher: FetchLike): Promise<WorkflowRun[]> {
  const runs = await readJson(fetcher, '/api/runs');
  if (!Array.isArray(runs)) throw new Error('Run history response was not a list');
  return runs;
}

export async function loadWorkflowRunData(fetcher: FetchLike, runId: string): Promise<WorkflowRunData> {
  const [run, events, evidence] = await Promise.all([
    readJson(fetcher, `/api/runs/${encodeURIComponent(runId)}`),
    readJson(fetcher, `/api/runs/${encodeURIComponent(runId)}/events`),
    readJson(fetcher, `/api/runs/${encodeURIComponent(runId)}/evidence`),
  ]);
  return { run, events, evidence };
}

/** Runs refreshes at a fixed cadence, skipping ticks while one is still pending. */
export function startWorkflowPolling(refresh: () => Promise<void>, intervalMs = 5000): () => void {
  let stopped = false;
  let pending = false;
  const tick = async () => {
    if (stopped || pending) return;
    pending = true;
    try {
      await refresh();
    } finally {
      pending = false;
    }
  };
  const timer = setInterval(() => { void tick(); }, intervalMs);
  return () => {
    stopped = true;
    clearInterval(timer);
  };
}
