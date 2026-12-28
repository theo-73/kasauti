# Antigravity prompts (paste one at a time)
Use Planning mode. Read the plan before approving. Commit after every phase.

## 0. Plan (by 06:30)
Read AGENTS.md, docs/brief.pdf, docs/build-spec.md and docs/requirements.csv. Give me an implementation plan in phases with files, tests and risks. List anything contradictory or unclear. Write no code yet.

## 1. Identity and messages (by 08:00)
Build phase 1: identity, owner-signed profiles, envelope, verification, nonce store, hash-chained log. Tests: forged ID, altered payload, replay, expired, wrong recipient, revoked key, edited log line. Run them, show output, stop.
CHECK: every test passes and you can explain the verify function.

## 2. Agents and task (by 10:00)
Build the hub API, the three agents as separate processes, the sales task with its checks, and cmd/demo. Add testdata/sales.csv with one bad row for each drop rule. Template report only, no model. Show a full run and stop.
CHECK: add up the total for a few rows yourself.

## 3. Trust and control (by 11:30)
Build discovery, grants, the score and credit rules, reassignment, limits, stop and revoke. Test each rule, including: stopped agent's late result discarded, same-owner pass earns nothing, fourth pass earns nothing, peer-created task earns nothing.

## 4. Attacks and evals (by 13:00)
Build cmd/attack with impersonation, reviews, badwork and sleeper. Register the bad agent first so ties select it. Include a stolen-key case that succeeds and is reported as a leak. Turn every case in section 7 of the spec into a Go test. Show all outputs.

## 5. UI (by 15:30, only if phase 4 passes)
Build the embedded React UI: live task graph, agents, "why this agent", STOP ALL and per-agent stop, using /events. Then trust graph and attack lab if time remains. Show agent text as plain text only, keep states readable without colour, buttons usable by keyboard.

## 6. Optional model step (only if ahead)
Let the reporter call a model through net/http. Key from an environment variable. It receives the stats labels and placeholders only, returns prose, and falls back to the template on any error or failed check.

## 7. Red-team review (new agent, before submitting)
Act as a hostile judge. Read the code and try to get reputation without doing checked work, act as another agent, replay messages, act after a stop, and crash the hub. Write a failing test for each real hole. Report only what you reproduced. Do not fix yet.

## 8. Submission (by 17:30)
Write README.md (setup, one-command demo, each attack). Write ONE_PAGE.md from real test output only: design, result of each attack, leaks, what was left out and why, AI log from AI_LOG.md. Write a 3-minute demo script. Mark anything unverified.

## 9. When something breaks
Do not guess. Reproduce it with a failing test, explain the cause in three lines, make the smallest fix, run all tests, show output.

## 10. Live-round practice (after submitting)
Explain the code to me file by file, then ask me one question at a time. Then give me small changes to make myself, such as a new failure weight or a new drop rule, and review my edit.
