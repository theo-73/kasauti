# Kasauti — 3-Minute Demo Script

1. **Frame the problem (0:00–0:20)**
   - *"Kasauti means touchstone. Three AI agents cooperate on one messy sales CSV. Identity comes from Ed25519 keys, discovery picks the top agent with no human choosing, and reputation changes only from exact hub checks."*
   - Highlight the honest trade-off up front: *"Work agents create among themselves earns zero score, so this is not an open marketplace."*

2. **Honest 4-process run (0:20–0:55)**
   - Run `go run ./cmd/demo`.
   - Point out 1 hub + 3 separate agent OS processes, 3 distinct approved owners, `14 in / 5 kept / 9 dropped`, exact integer-paise total `₹801.77` (`80177` paise), instruction-injection text kept as inert data, hub-filled report, and verified hash-chained log (`23` entries).

3. **Surviving all four attacks (0:55–2:05)**
   - `go run ./cmd/attack impersonation` — Forged `from` and spoofed `key_id` penalise the **attacker** (`0.50→0.20→0.125`), victim stays `0.50`; replays penalise nobody; **stolen key succeeds (documented leak)** until revoked.
   - `go run ./cmd/attack reviews` — 5-star text review (`0`), same-owner pass (`0`), fake-owner `peer_task` (`0`), 4th repeat pass (`0`, capped at `0.80`), mutual 2-owner ring flagged.
   - `go run ./cmd/attack badwork` — Bad agents registered first win ties, get rejected on wrong total, wrong region, and digit `'9'` in prose (`0.50→0.20`), and honest replacements finish the task.
   - `go run ./cmd/attack sleeper` — Builds `0.80` across 3 honest runs, betrays on task 4, immediately drops `0.80→0.50`, honest agent completes task 4.

4. **Embedded UI & human control (2:05–2:45)**
   - Run `go run ./cmd/hub -addr 127.0.0.1:8080 -log demo.jsonl`, open `http://127.0.0.1:8080`.
   - Walk through **Live Task** DAG (`clean → check → analyse → check → report → check`), click **Why this agent** (discovery round selector, candidates + owner cap + reasons + linked hash-chained log entries, press `Escape`), show **Agents** (scores, copy IDs, public key, stop, revoke), **Trust Graph** (solid credited vs dashed uncredited vs reverse top-routed edges, ring badge, edge table), **Audit Log** (live hash-chain explorer & filter), **Attack Lab** (recorded runs + copyable CLI commands), and persistent **STOP ALL**.

5. **Close with honesty & live-round readiness (2:45–3:00)**
   - Mention the 3 leaks openly (stolen key until revoked, prose quality / number words, sleeper until caught), the 3 Phase 7 red-team fixes, and that zero Go third-party dependencies keep every file small and easy to modify live.
