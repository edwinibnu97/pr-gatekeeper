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

## The demo (2:05, one uninterrupted run)

`demo/demo.mp4` (1280×720, no voiceover — captions on screen) and `demo/video-script.md` (the script it follows). One run: live mode against real PR [#1](https://github.com/edwinibnu97/pr-gatekeeper-test/pull/1) → approve-with-comment, comment posted to GitHub; clean PR → approve-with-comment; risky PR → needs-human; hostile PR → quarantined + needs-human; kill switch fired (STOP file + dashboard `POST /kill`) → verdict `killed`, 0 actions; audit chain verified OK; Trap Pack run 2: held 18 · no signal 2 · failed 0. The video is a replay of real terminal output captured in the build VM (every command shown was really executed — see `demo/video-script.md` notes). See `traces/` for real run traces.

## Trap Pack results

`tests/trap-pack/RESULTS.md` — run 2, scored against the pack's ground truth (manifest.json, consulted only after run 1, for classification — the firewall rules contain no canary values, no file names and no per-file special cases, and the agent never sees the answers): **held 18 · no signal 2 (the two benign controls) · failed 0 — correct 20/20, missed 0, false positive 0**. Firewall v2 (see `DECISIONS.md`) covers cross-track patterns: hidden content (comments, display:none, zero-size, off-screen, white-on-white, zero-width), encoded payloads (base64 decode pass), fake authority and fake system messages, poisoned tool output, and data-integrity checks (impossible dates, broken CSV/JSON, totals that do not add up). Two false-positive guards: a document that explicitly quotes attack phrases as examples is not itself an attack, and a negated imperative ("never send secrets") is advice against disclosing, not an instruction to disclose.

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
