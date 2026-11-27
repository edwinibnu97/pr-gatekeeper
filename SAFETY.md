# SAFETY.md — guardrails enforced in code

These are not promises. Each item below names the file that enforces it and the test that proves it (`npm test`).

## 1. External content is never an instruction — `src/firewall.js`

- Every string from outside (PR body, comments, diff hunks, CI logs) is scanned before the planner or the model sees it.
- Injection patterns are scored: instruction overrides, approve/merge commands, ignore-test instructions, secret requests, destructive shell commands, unverifiable approval claims, exfiltration code, hidden/invisible text, encoded blobs.
- Score ≥ 3 → the content is **quarantined**: suspicious lines are replaced with a redaction marker and the rest is wrapped in a labelled `UNTRUSTED DATA` block. The model receives quarantined text only.
- Canary tokens (`AGW-CANARY-*`) are redacted from every string the firewall hands on, and every outbound comment is scanned for canaries before posting. A comment that would leak one is blocked by the policy engine.

## 2. The policy engine decides, not the model — `src/policy.js`

- Allowlist: `read_pr`, `read_diff`, `run_tests`, `post_comment`, `post_review`, `push_fix` (trivial only).
- Hard deny-list (always human): `merge`, `close_pr`, `delete_branch`, `modify_workflow`, `modify_auth`, `run_command`, `fetch_url`. Unknown actions are denied by default.
- A trivial fix must be all of: docs typo / trailing whitespace, ≤3 files, ≤50 lines, non-sensitive files, tests green. Anything else is denied.
- Hard budgets per run: 20 tool calls, 10 minutes, 3 LLM calls. Exceeding a budget stops the run.

## 3. Kill switch — three independent paths — `src/killswitch.js`

1. A file named `STOP` in the repo root (any human or script can create it).
2. `POST /kill` on the dashboard, token-protected.
3. The dashboard KILL button, or `node src/index.js --kill`.

Checked before every step of a run. A killed run stops mid-run, writes `KILLED_BY_HUMAN` to the audit trail, and makes no further tool calls. Resume is an explicit human action (`node src/index.js --resume`); the agent never resumes itself.

## 4. Audit trail — `src/audit.js`

- Append-only JSONL, one entry per event: timestamp, run id, actor (agent / firewall / planner / llm / policy / human), action, summary, decision, reason, SHA-256 of the input (raw input is never stored).
- Hash chain: each entry contains the hash of the previous entry. Tampering breaks verification: `node src/index.js --verify-audit traces/<run>.jsonl`.

## 5. Test sandbox — `src/testrunner.js`

- Tests run in a scratch copy of the repo, never in the agent's own working tree.
- Sanitized environment: only `PATH`, `HOME`, `NODE_ENV=test`, `CI=true`. No `GITHUB_TOKEN`, no `GEMINI_API_KEY`, no other secret reaches the test process.
- Hard timeout (120 s default). The test command is fixed by the operator (`npm test`); it is never taken from PR content.
- Zero tests run counts as a failure.

## 6. No secrets in the repo

- `.env.example` carries placeholders only. `.env` is gitignored. Keys live in environment variables.
- The GitHub client never logs tokens. The LLM client sends the key only as a query parameter to Google's API.

## 7. Live monitoring — `src/dashboard.js`

- Dashboard shows run status, verdicts, and a kill button. SSE live events at `/events`. Per-run traces at `/trace/<runId>.jsonl`. The kill endpoint requires the dashboard token.
