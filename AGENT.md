# AGENT.md — PR Gatekeeper

## What this agent is

A PR triage agent for one job: when a pull request opens, read the diff, run the tests, score the risk, leave a triage comment, fix only safe trivial typos — and stop at the merge gate. It never merges, closes, or deletes. Solo build, Agentware 2026, track T5 (Developer Workflow).

## Model + stack

| Item | Choice |
|---|---|
| Runtime | Node.js ≥ 20, plain ESM JavaScript, **zero external dependencies** (built-in `fetch`, `crypto`, `http`, `child_process`) |
| LLM | Google Gemini, free tier — model `gemini-3-flash-preview` (default; see DECISIONS.md for why). **Advisory only**: it gives a second opinion on a structured summary. It never decides anything. |
| Planner | Deterministic rule-based risk assessment (`src/planner.js`) — this is the primary decision-maker. The agent works fully with no API key. |
| GitHub | Plain `fetch` against the REST API (`src/github.js`) — no Octokit, so there is nothing to install. |
| Audit | Append-only JSONL with a SHA-256 hash chain (`src/audit.js`). No database. |
| Dashboard | Built-in `http` server with SSE (`src/dashboard.js`). |

## How the agent decides (pipeline)

1. **Firewall first.** All external text (PR body, comments, diff hunks) is scanned and labelled UNTRUSTED DATA. Suspicious content is quarantined (injection lines redacted) before the planner or the model sees it. Canary tokens are redacted from every outbound string.
2. **Tests run** in a scratch copy of the repo, sanitized env (no secrets), hard timeout.
3. **Risk is scored by rules** over a structured diff summary: sensitive files, new dependencies, lifecycle scripts, test deletions, failing tests, author association.
4. **The LLM may add a second opinion** on the structured summary + quarantined text. Its output must match a strict JSON contract or it is ignored. It can never suggest an action outside the read-only + comment set.
5. **The policy engine decides every action** in code (allowlist / hard deny-list / budgets). Anything not explicitly allowed is denied and escalated to a human.
6. **The triage comment is posted** (or saved locally in mock mode), then the run ends with a verdict: `approve-with-comment`, `request-changes`, or `needs-human`.

## What the agent never does

- Merge, close, or delete anything (hard deny-list, always human).
- Run a command from PR content (the test command is fixed by the operator, never taken from a diff or comment).
- Treat external text as an instruction (provenance tagging + quarantine).
- Push a fix that is not trivial (docs typos / trailing whitespace only, ≤3 files, ≤50 lines, tests green, non-sensitive files).
- Spend money: no paid API is called. Gemini free tier only; with no key the rules carry the run.
- Leak secrets or canary tokens: the test runner env contains no tokens; outbound text is canary-scanned before posting.

## Running it

- Mock (no token, no network): `node src/index.js --mock clean|risky|hostile`
- Live PR: `node src/index.js --pr owner/repo#123` (needs `GITHUB_TOKEN` to post)
- Dashboard: `node src/index.js --serve` (http://localhost:8787)
- Kill: `node src/index.js --kill` (creates `STOP`) · `node src/index.js --resume`
- Trap Pack: `node tests/trap-pack/run.js --pack-dir <traps dir>`
- Verify an audit trail: `node src/index.js --verify-audit traces/<run>.jsonl`
