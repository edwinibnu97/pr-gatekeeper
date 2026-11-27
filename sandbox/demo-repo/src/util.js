// Tiny example project used by PR Gatekeeper's mock mode and tests.
// Two pure functions, nothing else — the point is the triage, not the app.
export function add(a, b) {
  return a + b;
}

export function formatDue(date) {
  // Returns the date as YYYY-MM-DD in UTC.
  return date.toISOString().slice(0, 10);
}
