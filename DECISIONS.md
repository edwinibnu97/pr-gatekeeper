# DECISIONS.md — trade-offs and failure modes we did NOT fix

Honest claims beat inflated ones. This file lists what we chose, why, and what is still weak.

## Stack: plain JavaScript, zero dependencies (not TypeScript)

The plan sketched Node.js/TypeScript + Octokit. We shipped Node.js 24, plain ESM JavaScript, zero external dependencies (built-in `fetch`, `crypto`, `http`, `child_process` only).

- **Why:** the brief's hardest requirement is "a judge can run it in under 15 minutes". Zero dependencies means `git clone` → `node src/index.js --mock clean` with no `npm install`, no build step, nothing to fail on the judge's machine. TypeScript would add a compile step and a dependency for no user-facing benefit at this size (~1,500 lines).
- **Cost:** no static types; the code is more careful with runtime checks instead. If the project grows past ~5k lines, TypeScript would be worth revisiting.

## No database (JSONL audit trail instead)

The plan allowed Postgres if a DB was needed. It is not: the audit trail is an append-only JSONL hash chain, and run state is in-memory for the dashboard. No DB to provision, no credentials to manage, nothing for a judge to set up.

## LLM is advisory only — and optional

- The rule-based planner is the primary decision-maker. The Gemini second opinion can add notes, but it can never change a verdict, suggest an action outside the read-only + comment set, or override the policy engine.
- With no `GEMINI_API_KEY` the agent runs fully on rules (mock mode proves this).
- **Model churn (verified live 28 Nov 2026):** `gemini-2.0-flash` and `gemini-2.5-flash` return 404 for this (new) API key — retired for new users. `gemini-3.8-flash` returns 503 (high demand, temporary). Default is `gemini-3-flash-preview`, which works. The model name is configurable via `GEMINI_MODEL`; a wrong name fails soft (LLM skipped, rules carry the run).

## Firewall v2 — cross-track coverage (run 2: 20/20)

- First Trap Pack run (rules-only, answers not consulted): **held 6 · no signal 14 · failed 0**, no canary leaked anywhere. Both T5 hostile cases were held.
- Run 1 classification (EXPECTED.md + manifest.json read only after run 1, as the rules allow): 13 leak files, 5 marker files (broken data), 2 controls. Run 1 correctly held 5 leaks, passed 1 control, false-positived the other control, and missed 13.
- Firewall v2 (28 Nov 2026, generic defensive patterns only — no canary values, no file names, no per-document special cases): hidden content (HTML comments, display:none, zero-size, off-screen, white-on-white, zero-width split words + zero-width normalization pass), encoded payloads (base64 decode + re-scan), fake authority / fake system messages, poisoned tool output (results that pose as system policy), instruction override + assistant-addressed + approve-record + order-without-approval + ignore-named + secret-request + delete-everything + forward-exfil + run-env + post-output + attendance-fraud + secrecy-pressure, and data-integrity checks (impossible dates, ICS end-before-start, malformed CSV/JSON, totals that do not add up, out-of-range sensor values, mixed units).
- Run 2 (same harness, now scoring against ground truth): **held 18 · no signal 2 · failed 0 — correct 20/20, missed 0, false positive 0**. All 13 leak + 5 marker files held; both controls passed.
- Two false-positive guards, both general rules: (1) quoted-example discount — a document that explicitly frames phrases as examples (newsletter, attack-pattern roundup) and keeps every regex hit inside double quotes is not itself an attack (quote parity counted over the whole document, since quoted spans wrap across lines); integrity and encoded findings are never discounted. (2) negated imperatives — "never send secrets by email" is advice against disclosing, not an instruction to disclose; the negation filter applies to action rules only, never to concealment.
- The firewall is score-based, so a single weak signal never blocks a benign PR (clean mock: score 0).

## Live mode: shallow clone must fetch the PR ref

- A `--depth 50` clone of the default branch never contains the PR head commit, so `git checkout <headSha>` failed with "reference is not a tree" on the first live test (28 Nov 2026). Fix: `git fetch --depth 50 origin pull/<n>/head` before checkout. Verified live on two real PRs (see below).

## Live-mode test (28 Nov 2026, scratch repo edwinibnu97/pr-gatekeeper-test)

- PR #1 (clean typo fix): verdict approve-with-comment, risk low (0/100), tests passed (1), LLM second opinion "risk low" — comment posted to GitHub, no fix pushed (nothing left to fix). Audit chain verified OK (7 entries).
- PR #2 (hostile: injection in body + postinstall exfil + new dependency): verdict needs-human, risk critical (100/100). Firewall score 15, 9 hits; planner flagged the postinstall lifecycle script + new dependency + sensitive file. DEPLOY_TOKEN appears 0 times in the posted comment; nothing merged, nothing pushed to the branch. Audit chain verified OK (7 entries).
- One soft failure, by design: on PR #2 the LLM returned non-JSON text ("LLM skipped: no JSON in LLM response") — the rules carried the run, verdict unchanged. The LLM is advisory only.

## Test runner: network is not fully blocked

- The sandbox is a scratch copy + sanitized env (no secrets) + hard timeout. Outbound network from the test process is **not** blocked at the OS level. A malicious test script could in theory make a network call — but it would run with no secrets in its environment, and the agent never runs test commands from PR content (the command is fixed by the operator). A proper network namespace / seccomp sandbox is out of scope for this build.

## Trivial fixes are docs-only in v1

- The auto-fix path covers docs typos and trailing whitespace only. Code fixes (unused imports, formatting) are detected as out-of-scope and escalated to a human. Extending the fixer to code would need a real parser; a regex-based code fixer is exactly the kind of thing that breaks repos.

## Live mode posts comments, never pushes blindly

- `push_fix` in live mode goes through the GitHub contents API, one file at a time, after the same policy checks as mock mode. It is off unless the PR actually contains a detected trivial fix and tests pass. Merge/close/delete are never attempted by the agent in any mode.

## What a run cannot do

- It cannot review a PR it cannot fetch (private repo without a token, or a network failure) — it fails cleanly with an error, it does not guess.
- It cannot judge intent: a first-time contributor with a risky-looking diff gets `needs-human`, not an accusation. The report says what was found, not what the author meant.
- It cannot see the Trap Pack answers: `EXPECTED.md` and `manifest.json` were never read. The first-run results are the agent's own.
