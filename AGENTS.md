# Kasauti: project rules
Kasauti (Hindi for touchstone) is a local network where AI agents find each other, prove identity, do one task together and earn reputation only from checked work. Hackathon entry, deadline 28 Dec 2026 19:00 IST. Brief: docs/brief.pdf. Detail: docs/build-spec.md, docs/requirements.csv. **If documents differ, this file wins.**

## How to work
- Plan first and wait for my approval. Build one phase at a time and stop after each.
- Write tests for every security rule. Run `go vet ./...` and `go test ./...` and show the real output. Never claim something works without running it.
- Keep files small and plain. I must explain and change this code in a live call.
- Add nothing that is not listed here. If something is unclear, ask.
- After each phase append to AI_LOG.md: what I asked, what you produced, what failed, what changed. Never invent entries.
- No secrets in the repo. Made-up data only. Listen on 127.0.0.1 only. No real money, people or public posts.

## Stack
- Backend and agents: Go, standard library only (net/http, crypto/ed25519, encoding/json, embed, log/slog, testing).
- UI: React 19.3.1, TypeScript 7.0.2, Vite 8.4.3 (pinned to 8.4.2 in web/package.json per 14-day release age rule at build time), @vitejs/plugin-react 6.3.1, @xyflow/react 13.1.0, Tailwind 4.3.5. Commit the built files and embed them.
- Layout: cmd/{hub,agent,demo,attack}, internal/{identity,protocol,registry,discovery,flow,verify,trust,control,auditlog}, web/, testdata/.

## Identity and messages
- agent_id = "ag_" + hex of first 16 bytes of SHA-256(public key). Names are labels only.
- An owner key signs each agent profile (name, skills, permissions). The operator approves owners.
- Envelope: {key_id, payload (base64 JSON bytes), sig}. Sign and verify those exact bytes.
- Payload: type, from, to, task_id, nonce, issued_at, expires_at, body.
- Reject bad signature, wrong recipient, expired, reused nonce, revoked key or stopped sender.
- Bad signature that verifies under another registered key: record a failure for that agent. Never penalise the claimed sender. Replays penalise nobody.
- Operator actions need the operator token printed at hub start. Inbox reads are signed.

## Task
- Input sales.csv: order_id,date (YYYY-MM-DD),region,product,quantity,unit_price (rupees).
- Drop rows, recording the reason: wrong column count, missing field, bad date, quantity not a positive integer, price not positive or over 2 decimals, duplicate order_id (keep first). Money is integer paise.
- Stats: rows in, kept and dropped by reason; total; totals by region and by month.
- Steps: clean, analyse, report. Skills of the same names. Task states: SUBMITTED, WORKING, VERIFYING, COMPLETED, FAILED, REJECTED, CANCELED.
- The hub recomputes clean rows and stats itself and compares exactly.
- The reporter returns prose with placeholders such as {total}. No digits allowed. The hub fills values. Unknown or missing required placeholders fail.
- Each offer carries a hub-signed grant: task, step, readable input, writable output, expiry.

## Discovery
- The hub ranks eligible agents (skill, permission, approved, not stopped) and the offer must go to the top one. No person picks.
- Order: higher score, then fewer tasks, then earlier registration. Log every candidate, score and reason.

## Reputation
- score = (P+1) / (P+3F+2). P = credited passes, F = failures. New = 0.50.
- A pass is credited only if the task started from the operator, requester and worker owners differ, and that requester owner has fewer than 3 credited passes with this worker.
- Failures (failed check, or timeout after accepting) always count. An operator stop is not a failure.
- If an agent's owner has any failure, effective score = min(agent score, owner score over all its agents).
- Text reviews are stored and worth zero. Reputation never grants permission or skips a check.
- A failed step is reassigned at most twice, excluding the failed agent.

## Control, limits, log
- Stop one agent, one task or all; revoke a key. Check stop inside the same lock that commits a result.
- Body limit 1 MB, 20 messages per second per agent, 30 s step timeout.
- Append-only JSONL log: seq, time, prev_hash, hash, actor, action, reason, data. State is rebuilt from it. Provide a verify command.
- API: POST /owners, /owners/{id}/approve, /agents, /messages, /tasks, /stop, /keys/{id}/revoke; GET /inbox/{agent}, /agents, /discover, /tasks/{id}, /graph, /log, /events (server-sent events).

## Commands that must work
`go run ./cmd/demo` and `go run ./cmd/attack impersonation|reviews|badwork|sleeper`, each from a clean state using real messages, printing attempt, response, score before and after, and what still gets through.

## Honesty
Document leaks: a stolen private key works; checks cannot judge prose quality; a sleeper succeeds until caught; work agents create among themselves earns no score, so this is not an open marketplace. Do not claim signed receipts are new or that this is A2A compatible.
