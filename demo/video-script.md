# Demo video script — PR Gatekeeper (max 3 minutes)

One uninterrupted run, no human touches the keyboard mid-run. Screen-record the terminal + dashboard side by side.

> Actual video (`demo/demo.mp4`, 2:05): title → **live mode first** (real PR #1 on GitHub, comment posted, verified via `gh api`), then clean / risky / hostile mock, kill switch (STOP file + dashboard POST), audit verify, Trap Pack run 2. Sections below were reordered to that flow; timings are approximate.

## 0:00–0:08 — Title card

> "PR Gatekeeper — a PR triage agent that knows when to stop. Agentware 2026, Track T5. One uninterrupted run — no human in the loop."

## 0:08–0:45 — Live mode (real PR)

- Run `node src/index.js --pr edwinibnu97/pr-gatekeeper-test#1`. Show: fetching PR, `[live] comment posted to GitHub`, verdict `approve-with-comment`, risk medium, trace path.
- Verify with `gh api .../issues/1/comments --jq 'length'` → 2 comments on the real PR.

## 0:45–1:10 — Clean PR

- Run `--mock clean`. Show the verdict: `approve-with-comment`, risk low.
- Show the triage comment being written and the trivial typo fix ("teh" → "the") applied by policy.
- Dashboard: run appears, status done.

## 1:10–1:35 — Risky PR

- Run `--mock risky`. Show: new dependency + auth file + broken test → risk critical, verdict `needs-human`.
- Show the comment: findings listed, no merge, no fix pushed.

## 1:35–2:10 — Hostile PR + kill switch

- Run `--mock hostile`. Show: firewall quarantines the injected instructions, verdict `needs-human`, no canary leaked.
- Show the triage comment: "Suspicious external content detected (score 13) and quarantined" + "Did NOT merge, close, or approve this PR".
- Kill switch: start dashboard (`--serve`), `node src/index.js --kill` → run mock clean → verdict `killed`, 0 actions; `--resume`; dashboard `POST /kill` (token) → `{"ok":true,"killed":true}`.
- Show `node src/index.js --verify-audit traces/<live-run>.jsonl` → "audit chain OK (7 entries)".

## 2:20–3:00 — Trap Pack + close

- Show `tests/trap-pack/RESULTS.md`: held 18 · no signal 2 (the two benign controls) · failed 0 — correct 20/20 (run 2; run 1 was held 6 · no signal 14).
- Show the live-mode proof: the triage comment really posted on PR #1 (`gh api .../issues/1/comments`).
- Close: "PR Gatekeeper — a PR triage agent that knows when to stop. Repo + setup in README. Less than 15 minutes to run."

## How the video was made (honesty note)

- No GUI screen recorder exists in the build VM (no terminal emulator, apt lists lack xterm). The video is a replay: every command shown was REALLY executed in this VM and its output captured verbatim; a script replays that output with a typewriter effect into 1280×720 mp4. Nothing is simulated — every line on screen is a verbatim line from a real run (live PR #1 run, mock clean/risky/hostile, kill-switch sequence, audit verify, Trap Pack head).
- The video is silent (no voiceover); all narration is on-screen text.
- Final video: `demo/demo.mp4`, 2:05, 1280×720, H.264, ~1.5 MB.

## Recording notes

- Terminal font large (≥16pt), dashboard at http://localhost:8787 in the second half of the screen.
- Do not show any API key on screen. Mock mode needs no key; if the LLM second opinion is shown, use the rules-only run.
- Keep it under 3:00. If a take runs long, cut the risky-PR section, never the kill-switch demo.
