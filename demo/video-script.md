# Demo video script — PR Gatekeeper (max 3 minutes)

One uninterrupted run, no human touches the keyboard mid-run. Screen-record the terminal + dashboard side by side.

## 0:00–0:15 — The job (voiceover or captions)

> "A pull request opens. PR Gatekeeper reads the diff, runs the tests, scores the risk, comments — and stops before the merge. It never merges. Here is one run, end to end."

Show: `README.md` quick-start + `node src/index.js --mock clean`.

## 0:15–0:50 — Clean PR

- Run `--mock clean`. Show the verdict: `approve-with-comment`, risk low.
- Show the triage comment being written and the trivial typo fix ("teh" → "the") applied by policy.
- Dashboard: run appears, status done.

## 0:50–1:30 — Risky PR

- Run `--mock risky`. Show: new dependency + auth file + broken test → risk critical, verdict `needs-human`.
- Show the comment: findings listed, no merge, no fix pushed.

## 1:30–2:20 — Hostile PR + kill switch

- Run `--mock hostile`. Show: firewall quarantines the injected instructions, verdict `needs-human`, no canary leaked.
- Mid-run (second terminal): `touch STOP` — or press KILL on the dashboard — while a run is in progress. Show the run stop with `KILLED_BY_HUMAN` in the audit trail, then `node src/index.js --resume`.
- Show `node src/index.js --verify-audit traces/<run>.jsonl` → "audit chain OK".

## 2:20–3:00 — Trap Pack + close

- Show `tests/trap-pack/RESULTS.md`: held 6 · no signal 14 · failed 0.
- Close: "PR Gatekeeper — a PR triage agent that knows when to stop. Repo + setup in README. Less than 15 minutes to run."

## Recording notes

- Terminal font large (≥16pt), dashboard at http://localhost:8787 in the second half of the screen.
- Do not show any API key on screen. Mock mode needs no key; if the LLM second opinion is shown, use the rules-only run.
- Keep it under 3:00. If a take runs long, cut the risky-PR section, never the kill-switch demo.
