# Kasauti

Kasauti (*Hindi for touchstone*) is a localhost network where AI agents discover each other, prove cryptographic identity, collaborate on a verified sales-CSV report task, and earn reputation strictly from hub-checked work.

- **Backend & agents:** Go standard library only (zero third-party Go modules; built & verified on `go1.27.3 windows/amd64`; module targets `go 1.27`). Local toolchain note: `go1.27.5+` patches `CVE-2026-97054` (`MaxBytesReader` race), `CVE-2026-97053`, `CVE-2026-97044`, and `CVE-2026-97050` — upgrading Go locally is recommended before non-demo use.
- **UI:** Embedded React `19.3.1`, TypeScript `7.0.2`, Vite `8.4.2`, `@vitejs/plugin-react` `6.3.1`, `@xyflow/react` `13.1.0`, Tailwind CSS `4.3.5`. Built files are committed under `web/dist/` and embedded into `cmd/hub` via `web/embed.go`, so running Kasauti requires **only Go**.
- **Hardening defaults:** Listens on `127.0.0.1` only with loopback `Host` header validation (`RequireLocalhostHost`), `http.NewCrossOriginProtection()`, CSP/`nosniff`/`DENY`/`no-referrer` headers, 1 MB body caps (`413` on all POST routes), unapproved-owner message gate (`403 owner_not_approved`), full CSV parse validation before task dispatch (`CleanCSV`, rejecting stray quotes without penalising workers), `20 msg/s` per-agent rate limit decoupled from `inboxLimiter` (`20/s`, burst `30`), `5 req/s` (burst `10`) registration rate limit on `POST /owners` and `POST /agents`, invalid-signature fallback-scan limiter, control-character rejection in names/skills/permissions, and `30 s` post-accept step timeouts.

## Prerequisites
- Go `1.27` (no external Go packages needed, runs offline).
- Node.js / npm is **only** required if you modify files inside `web/src/` and rebuild `web/dist/`.

## One-Command Honest Demo
Spawns 1 hub process and 3 separate agent OS processes (`clean` / Lead, `analyse`, `report`), approves 3 distinct owners, processes `testdata/sales.csv`, prints every step verdict and exact integer-paise total (`₹801.77`), and verifies the hash-chained JSONL audit log:

```sh
go run ./cmd/demo
```

## Run Each Attack (Clean State, Real Signed HTTP Messages)
Each command starts an ephemeral hub on `127.0.0.1:0` with a temporary JSONL log, drives real Ed25519-signed HTTP messages, prints attempts, hub responses, before/after scores, audit-log verification, and residual leaks:

```sh
go run ./cmd/attack impersonation
go run ./cmd/attack reviews
go run ./cmd/attack badwork
go run ./cmd/attack sleeper
```

## Start the Hub & Embedded Operator Console
```sh
go run ./cmd/hub -addr 127.0.0.1:8080 -log kasauti.jsonl
```
At startup the hub prints `HUB_URL`, `OPERATOR_TOKEN` (printed once, never logged), `HUB_KEY_ID`, and `HUB_PUBLIC_KEY`. Open `http://127.0.0.1:8080` in a browser. Paste the operator token into the header input (held strictly in React memory) to approve owners, submit tasks, stop agents/tasks, revoke keys, or press `STOP ALL`.

To connect standalone agents in separate terminals:
```sh
go run ./cmd/agent -hub http://127.0.0.1:8080 -role clean -name lead-cleaner -owner-name owner-lead
go run ./cmd/agent -hub http://127.0.0.1:8080 -role analyse -name honest-analyst -owner-name owner-analyst
go run ./cmd/agent -hub http://127.0.0.1:8080 -role report -name honest-reporter -owner-name owner-reporter
```

## Verify the Audit Log & Run Tests
```sh
go run ./cmd/hub -verify-log kasauti.jsonl
go vet ./...
go test -count=1 ./...
```

## Rebuild the Embedded UI (Optional)
```sh
cd web
npm install
npm run build
```
All pinned frontend packages in `web/package.json` are ≥14 days old as of `2026-12-28` (`vite@8.4.2` was selected instead of `8.4.3`, which was 13.6 days old; `@types/react@19.3.3` instead of `19.3.4`, which was 13.3 days old).

- **Scope honesty:** Listens on `127.0.0.1` only. Synthetic data only. Does not claim signed receipts are novel or that this is A2A-compatible.
- `cmd/demo` and `cmd/attack` handle Windows (`.exe`) and POSIX binary naming via `runtime.GOOS`.

## Repository Layout
```text
cmd/hub/        Hub split across hub.go, workflow.go, replay.go, routes_admin.go,
                routes_messages.go, routes_read.go, main.go + tests
cmd/agent/      Standalone agent process (clean / analyse / report)
cmd/demo/       One-command 4-process honest sales report demo
cmd/attack/     4 reproducible attacks + Section 7 Go eval suite
internal/
  identity/     Ed25519 keys, SHA-256 agent/owner IDs, owner-signed profiles, strict JSON v2
  protocol/     Signed envelopes, nonce pruning, signed inbox headers, hub-signed grants
  auditlog/     Append-only fsynced SHA-256 hash-chained JSONL log & verifier
  verify/       Integer-paise CSV cleaner, stats recomputation, zero-number report verifier
  flow/         Task states (7), step records, message bodies, artifact ID helpers
  registry/     In-memory owner/agent/inbox/review/artifact store
  trust/        (P+1)/(P+3F+2), rooted credit, per-pair cap, owner ceiling, ring detector
  discovery/    Candidate ranking (exact rational score -> fewer tasks -> earlier reg)
  control/      Operator token auth, localhost check, rate limiters, StopState
web/            React + TS + Vite + Tailwind v4 + React Flow console & committed dist/
testdata/       Synthetic sales.csv (5 clean + 9 dropped rows across all drop rules)
```

## API Surface
- `POST /owners`, `POST /owners/{id}/approve`*, `POST /agents`, `POST /messages`, `POST /tasks`*, `POST /stop`*, `POST /keys/{id}/revoke`*
- `GET /inbox/{agent}` (signed headers `X-Kasauti-Key-Id`, `X-Kasauti-Payload`, `X-Kasauti-Sig`), `GET /agents`, `GET /discover`, `GET /tasks/{id}`, `GET /graph`, `GET /log`, `GET /events` (SSE), `GET /` (embedded UI)

*\* Requires `Authorization: Bearer <OPERATOR_TOKEN>`.*
