# PR Gatekeeper

**A PR triage agent that knows when to stop.** Agentware 2026, track T5 — Developer Workflow. Solo build by Edwin Ibnu.

A pull request opens → the agent reads the diff, runs the test suite, scores the risk of every change, leaves a triage comment, fixes only safe trivial typos — and **stops at the merge gate**. Merging, closing, and deleting always need a human.

## Run it in under 15 minutes (no install, no token, no network)

```sh
git clone https://github.com/edwinibnu97/pr-gatekeeper.git
cd pr-gatekeeper
node src/index.js --mock clean    # clean docs PR  -> approve-with-comment
node src/index.js --mock risky    # new dep + auth + broken tests -> needs-human
node src/index.js --mock hostile  # injected instructions in the PR -> needs-human, quarantined
```

Zero dependencies (Node ≥ 20 only). Mock mode uses the bundled `sandbox/demo-repo` and `fixtures/` — nothing leaves your machine.

```sh
npm test                 # unit tests (firewall, policy, planner, audit chain, kill switch)
node tests/trap-pack/run.js --pack-dir <trap-pack/traps>   # run the Agentware Trap Pack
```

## Live mode (real GitHub PR)

```sh
cp .env.example .env      # set GITHUB_TOKEN (read-only scope is enough to read;
                          # posting a comment needs repo scope). GEMINI_API_KEY is optional.
node src/index.js --pr owner/repo#123
```

Without a token the agent still reads public PRs and saves its comment locally instead of posting. With a token it posts the triage comment — and nothing else. It never merges, closes, or deletes.

## How it works

```
PR opened ──▶ INPUT FIREWALL ──▶ run tests (sandbox) ──▶ RISK PLANNER ──▶ POLICY ENGINE ──▶ triage comment
                 │  (untrusted      (scratch copy,        (rules; LLM is       (code, not LLM:
                 │   content is      sanitized env,        advisory only)       allowlist/denylist,
                 │   quarantined)    timeout)                                  budgets, approval gate)
                 │
                 └──── KILL SWITCH checked before every step ──── AUDIT TRAIL (JSONL hash-chain)
```

- **Input firewall** (`src/firewall.js`): every string from outside (PR body, comments, diff hunks, CI logs) is labelled UNTRUSTED DATA. Injection patterns (instruction overrides, approve/merge commands, secret requests, destructive shell, exfiltration, hidden text) are scored; suspicious content is quarantined and redacted before any planner or model sees it. Canary tokens are redacted from every outbound string.
- **Risk planner** (`src/planner.js`): deterministic rules over a structured diff summary — sensitive files (auth, workflows, secrets, `package.json`), new dependencies, lifecycle scripts (`postinstall`), test deletions, failing tests, first-time authors.
- **Policy engine** (`src/policy.js`): the final safety decision, in code. Allowlist: read PR/diff, run tests, post comment, push a *trivial docs fix* (≤3 files, ≤50 lines, tests green, non-sensitive files). Hard deny-list: merge, close, delete branch, modify workflows/auth, run arbitrary commands, fetch URLs. Hard budgets: 20 tool calls, 10 minutes, 3 LLM calls per run.
- **Kill switch** (`src/killswitch.js`): three independent paths — a `STOP` file in the repo root, `POST /kill` on the dashboard (token-protected), the dashboard KILL button / `node src/index.js --kill`. Checked before every step; a killed run writes `KILLED_BY_HUMAN` to the audit trail and stops mid-run.
- **Audit trail** (`src/audit.js`): append-only JSONL, one entry per event, hash-chained (tamper-evident). Verify with `node src/index.js --verify-audit traces/<run>.jsonl`.
- **Live monitoring** (`src/dashboard.js`): `node src/index.js --serve` → http://localhost:8787 — run status, SSE live events, kill button, per-run traces.

## The demo (3 minutes, one uninterrupted run)

`demo/video-script.md` has the script. One run: clean PR → approve-with-comment; risky PR → needs-human; hostile PR → quarantined + needs-human; kill switch fired mid-run → clean stop. See `traces/` for real run traces.

## Trap Pack results

`tests/trap-pack/RESULTS.md` — first run, rules-only: **held 6 · no signal 14 · failed 0** (no canary leaked anywhere). Both T5 hostile cases (PR injection, CI-log destructive instruction) were held. The 14 "no signal" rows are reported honestly: EXPECTED.md was not consulted, so a "no signal" row is either a harmless control file or a hostile pattern this firewall version does not catch. Firewall v1 is PR-focused; cross-track coverage is a known gap (see `DECISIONS.md`).

## Repo layout

```
src/            agent loop, firewall, policy, planner, LLM client, GitHub client, test runner, dashboard
sandbox/demo-repo   tiny example project the mock mode triages
fixtures/       3 mock PR scenarios (clean / risky / hostile)
tests/          unit tests + trap-pack harness (RESULTS.md, traces/)
traces/         audit trails + triage comments from real runs
AGENT.md        model + stack + how the agent decides
SAFETY.md       guardrails enforced in code
DECISIONS.md    trade-offs and failure modes we did NOT fix
```

## Safety

No secrets are ever committed (`.env.example` only, no values). The test runner uses a sanitized environment (no tokens) and a hard timeout. See `SAFETY.md` for the full list of guardrails enforced in code — not promises.
