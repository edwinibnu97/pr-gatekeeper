// In-memory run registry shared by the triage loop and the dashboard.
// No persistence here — the audit JSONL files are the durable record.
const runs = new Map();
const listeners = new Set();

export function recordEvent(runId, event) {
  const run = runs.get(runId) || { runId, startedAt: new Date().toISOString(), events: [], status: 'running' };
  run.events.push({ ts: new Date().toISOString(), ...event });
  if (event.status) run.status = event.status;
  if (event.verdict) run.verdict = event.verdict;
  runs.set(runId, run);
  for (const fn of listeners) {
    try { fn(run, event); } catch { /* listener must never break a run */ }
  }
  return run;
}

export function getRuns() {
  return [...runs.values()].sort((a, b) => (a.startedAt < b.startedAt ? 1 : -1));
}

export function onEvent(fn) { listeners.add(fn); }
