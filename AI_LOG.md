# Kasauti AI Log

## Phase 0 & 1 — Plan, Decisions, Identity, Protocol, Audit Log
- **Asked:** Read `AGENTS.md`, `docs/brief.pdf`, `docs/build-spec.md`, and `docs/requirements.csv`, produce a phased implementation plan with contradictions/risks/research (no code, no timeline), then pick the best-researched defaults for the open decisions and begin building precisely.
- **Produced:**
  - Verified local toolchain (`go1.27.3`, Node `v22.18.0`, npm `10.9.3`, git `2.51.0`), npm publish dates vs `NFR05` (caught `vite@8.4.3` at ~13.6 days old and `@types/react@19.3.4` at ~13.3 days old), Go `1.27.5` CVE notes, and native Go 1.27 `encoding/json/v2` support.
  - Unpacked the 5 pack files from `kasauti-antigravity-pack.zip` into the workspace; added `go.mod` (`go 1.27`, zero external dependencies) and `.gitignore` (keeps `web/dist/` tracked, excludes keys/secrets/logs).
  - Implemented `internal/identity/identity.go` + tests (Ed25519 keygen with redacted private key formatting, `ag_`/`ow_`/`key_` SHA-256 IDs, owner-signed exact-bytes profiles, strict JSON helpers on `encoding/json/v2`).
  - Implemented `internal/protocol/envelope.go`, `internal/protocol/grant.go` + tests (exact-bytes signed envelopes, duplicate-key/case-sensitive/trailing-token rejection, bad-signature cross-key impersonation attribution, non-penalising replays/expiries/wrong-recipient/stopped/revoked, scoped pruning `NonceStore` with max TTL, signed `GET /inbox/{agent}` headers, hub-signed task grants with artifact ID validation).
  - Implemented `internal/auditlog/log.go` + tests (append-only fsynced SHA-256 hash-chained JSONL writer, >64 KB safe line reader, `Open` refuses tampered logs, `VerifyFile`, `Replay`).
- **Key engineering decisions applied:**
  - C1: Reassign all 3 steps up to 2× excluding failed agent (`AGENTS.md` precedence); fail clean or fall back to template report after retries exhaust.
  - C2: Lead queries `GET /discover` and posts `offer` via `POST /messages`; hub re-ranks, enforces `to == #1`, attaches hub-signed grant, logs all candidates.
  - C3: Reserved `ow_operator` for `clean`; Lead's owner (`ow_lead`) requests `analyse`/`report` on operator-rooted tasks; 3 distinct owners in demo.
  - C4: Owner failure ceiling uses pooled Beta `(ΣP_i + 1) / (ΣP_i + 3ΣF_i + 2)` (Sybil-dilution resistant vs arithmetic mean).
  - C5: Signed `GET /inbox/{agent}` uses `X-Kasauti-Key-Id`, `X-Kasauti-Payload`, `X-Kasauti-Sig` headers verified through `VerifyEnvelope`.
  - C6: Return `hub_key_id`/`hub_public_key` inside existing endpoints (Phase 2); verify log via `cmd/hub -verify-log <path>`.
  - C18: Use Go 1.27 stable stdlib `encoding/json/v2` (`RejectUnknownMembers`, `MatchCaseInsensitiveNames(false)`, `AllowDuplicateNames(false)`, `Deterministic(true)`).
- **What failed:** Nothing failed compilation or tests. Found one unused dead assertion line (`strings.HasPrefix(sg.HubPublicKey, "")`) in `internal/protocol/envelope_test.go` during self-review.
- **What changed:** Removed the unused `strings` import and dead assertion from `internal/protocol/envelope_test.go`; re-ran `go vet ./...` and `go test -v ./...`. Note: local Go is `go1.27.3` (not `1.27.5` referenced in `docs/build-spec.md`).

## Phase 2 — Hub API, Sales Verification, Three Agent Processes, Demo
- **Asked:** Proceed to build Phase 2.
- **Produced:**
  - `testdata/sales.csv` (14 data rows: 5 clean including float-rounding checks `0.10`/`0.20` and an instruction-injection product cell, plus 9 bad rows covering every drop rule).
  - `internal/verify/sales.go` & `sales_test.go` (integer-paise CSV cleaner with `FieldsPerRecord = -1`, BOM/CRLF handling, deterministic drop precedence, exact overflow-guarded stats, exact comparison, report template verifier rejecting ASCII/Unicode digits and unknown/missing/malformed placeholders).
  - `internal/flow/task.go`, `internal/registry/registry.go`, `internal/control/auth.go` (7 task states, step records, `CleanSummary`, logical artifact store, owner/agent/inbox/review registry, immutable `KeySnapshot`, constant-time operator token check, `127.0.0.1`-only guard).
  - `cmd/hub/hub.go`, `cmd/hub/main.go`, `cmd/hub/hub_test.go` (API routes through `POST /tasks`, `POST /messages`, `GET /inbox/{agent}`, `GET /agents`, `GET /discover`, `GET /tasks/{id}`, `GET /graph`, `GET /log`, `GET /events`, `-verify-log`, full audit-log state rebuild).
  - `cmd/agent/main.go` (single binary run as 3 separate OS processes for `clean`, `analyse`, `report`; self-registers owner/profile without seeing operator token, polls signed inbox, verifies hub-signed grants, Lead discovers Analyst and Reporter via `GET /discover`).
  - `cmd/demo/main.go` (compiles `hub.exe` and `agent.exe` into temp dir for clean Windows termination, runs full honest pipeline, prints verdicts/stats/report, verifies JSONL chain).
- **What failed:**
  1. First run of `cmd/hub` test and `cmd/demo` failed under `encoding/json/v2` `RejectUnknownMembers(true)` because partial inline structs in `rebuildLocked()` and client response decoders omitted extra fields written to the log/responses.
  2. Second `cmd/demo` run failed at `analyse` with `row count mismatch: got (5/5/0), want (14/5/9)` because Analyst received only `clean.csv` (least privilege) without the verified drop counts from `clean`.
- **What changed:**
  1. Aligned all `rebuildLocked()` structs in `cmd/hub/hub.go` strictly with logged fields (preserving strict tampering checks on replay) and used standard `json.Unmarshal` for non-security client response decoding in `cmd/agent/main.go` and `cmd/hub/hub_test.go`.
  2. Added `flow.CleanSummary` (`rows_in`, `kept`, `dropped_total`, `dropped_by_reason`), attached only the hub-verified summary alongside `clean.csv` on `analyse` offers (never exposing raw rows to Analyst), and persisted it in `step_verify_pass` log replay.
  3. Re-ran `go vet ./...` (exit `0`), `go test -v ./...` (exit `0`), and `go run ./cmd/demo` (exit `0`, `COMPLETED` in `5.156s`, `23` verified log entries).

## Phase 3 — Discovery, Rooted Credit, Reassignment, Limits, Stop, Revoke
- **Asked:** Proceed to Phase 3.
- **Produced:**
  - `internal/trust/trust.go` & `trust_test.go` (exact rational `(P+1)/(P+3F+2)` scoring via `big.Int` comparison, rooted credit rules: operator-rooted + distinct owners + max 3 credited passes per `(requester_owner, worker)`, always-counted failures, pooled Beta owner failure ceiling resisting fresh-Sybil mean dilution, score event trail linked to `log_seq`, credited/attempted edges and 2-owner mutual-credit ring detection).
  - `internal/discovery/discovery.go` & `discovery_test.go` (logs all candidates with eligibility/exclusion reasons; orders by exact effective score, fewer tasks, earlier registration).
  - `internal/control/control.go` & `control_test.go` (token-bucket rate limiter `20 msg/s` per agent + invalid-sig fallback scan limiter, `StopState`, `MaxReassignments = 2`, `30 s` step limit / `5 s` offer limit).
  - Split hub into `cmd/hub/hub.go` and `cmd/hub/handlers.go`; added `POST /stop` (agent/task/all, atomic check under `Hub.mu`), `POST /keys/{id}/revoke`, `peer_task` (unrooted, +0 credit), impersonation penalty attribution, 2× reassignment across all steps + deterministic template fallback after report retries exhaust, background timeout watcher, enriched `/agents`, `/discover`, `/graph` (credited/attempted edges + mutual rings), and full log replay for all new actions.
  - Updated `cmd/agent/main.go` to exit immediately on cooperative `stop` notices (in addition to halting on `401`/`403` inbox responses).
  - Added `cmd/hub/phase3_test.go` covering offer-to-#2 rejection, reassignment + report fallback, rebuild parity, concurrent stop-vs-late-result race, 1 MB body cap (`413`), 20 msg/s flood (`429`), key revocation (`401`), unrooted `peer_task` (`+0`), impersonation penalty attribution, and timeout-after-accept failure + reassignment.
- **What failed:** First compile of `cmd/hub` failed due to missing `"net/http"` import in `cmd/hub/hub.go` and an unused `rr` variable in `cmd/hub/phase3_test.go` (plus `CandidateView` rename to `discovery.Candidate` in `hub_test.go`).
- **What changed:** Added `"net/http"` to `cmd/hub/hub.go`, asserted `rr.Code == http.StatusCreated` in `cmd/hub/phase3_test.go` (removing a duplicate check left by edit), and updated `hub_test.go` to use `discovery.Candidate`. Re-ran `go vet ./...` (`0`), `go test -v ./...` (`0`), and `go run ./cmd/demo` (`0`, `COMPLETED` in `4.447s`, `23` verified entries).

## Phase 4 — Attack Runner (`cmd/attack`) & Section 7 Eval Suite
- **Asked:** Proceed next properly (Phase 4).
- **Produced:**
  - `cmd/attack/helpers.go` (ephemeral compiled `hub.exe` harness, real signed HTTP envelopes, signed inbox reads, discovery/offer/accept/result helpers, audit log verify).
  - `cmd/attack/main.go` (`impersonation`, `reviews`, `badwork`, `sleeper` — each from clean state using real signed HTTP messages, printing attempt, hub response, score before/after, verified log count, and honest residual leaks).
  - `cmd/attack/eval_test.go` (`TestSection7Evals` — 9 subtest groups covering every Section 7 scenario from `docs/build-spec.md`, printing `cases_matched`, `false_rejections=0`, `accepted_after_stop=0`).
- **What failed:** First `go vet ./...` / `go test` failed on two `%s` format verbs passed boolean expressions (`topID == sleeper.ID`, `top4 == sleeper.ID`) in `cmd/attack/main.go`.
- **What changed:** Switched both format verbs to `%v`; re-ran `go vet ./...` (`0`), `go test -v ./cmd/attack/...` (`0`, `9/9` groups, `false_rejections=0`, `accepted_after_stop=0`), and all four `go run ./cmd/attack <mode>` runs (all exit `0` with verified hash-chained logs). Note: `08_expired_and_wrong_task_grant_and_flood` tests an expired+untrusted grant over HTTP, while a genuinely hub-signed expired grant is covered in `internal/protocol/envelope_test.go` (`TestGrantVerification`).

## Phase 5 — Embedded React Operator Console (`web/`)
- **Asked:** Proceed next properly (Phase 5).
- **Produced:**
  - `web/package.json` & `web/package-lock.json` pinned strictly to releases ≥14 days old (`NFR05`): `react@19.3.1`, `react-dom@19.3.1`, `@xyflow/react@13.1.0`, `typescript@7.0.2`, `vite@8.4.2` (chosen over `8.4.3`, which was 13.6 days old), `@vitejs/plugin-react@6.3.1`, `tailwindcss@4.3.5`, `@tailwindcss/vite@4.3.5`, `@types/react@19.3.3` (chosen over `19.3.4`, 13.3 days old), `@types/react-dom@19.3.0`. Zero icon packages (inline SVGs only).
  - `web/vite.config.ts`, `web/tsconfig.json`, `web/index.html`, `web/src/vite-env.d.ts`, `web/embed.go` (`//go:embed all:dist`), and committed production build under `web/dist/`.
  - `web/src/index.css` (explicit `@layer theme, base, xyflow, components, utilities;` cascade order, OKLCH warm basalt & burnished gold tokens, offline-safe system font stack, `tabular-nums`, `prefers-reduced-motion`).
  - `web/src/{types.ts,api.ts,attackData.ts,App.tsx,main.tsx}` and components `{Icons,StatusBadge,LiveTaskView,AgentsView,WhyDrawer,TrustGraphView,AttackLabView}.tsx`:
    - Live task DAG (`clean → check → analyse → check → report → check`), CSV submit, stop task, verified accounting, hub-filled plain-text report.
    - Agents & Owners table with approval, stop agent, revoke key, and score ceiling display.
    - Accessible `Why this agent` drawer (Escape to close, discovery candidates, score history, linked hash-chained log entries).
    - Trust Graph with solid credited edges, dashed uncredited edges, mutual-credit ring highlight, and zero-weight text reviews.
    - Attack Lab displaying recorded Phase 4 outputs + copyable CLI commands (no unlisted subprocess endpoint added to the hub).
    - Persistent `STOP ALL` button across every view; operator token stored strictly in React memory (never `localStorage`/`sessionStorage`/URL).
  - Wired `web.Dist` into `cmd/hub/handlers.go` (`GET /`, returning `404` for missing assets) and added `TestEmbeddedUIServedFromHub` in `cmd/hub/hub_test.go`.
- **What failed:**
  1. Initial `tsc --noEmit` failed with `TS2882` on `./index.css` side-effect import (missing `src/vite-env.d.ts`).
  2. First live browser inspection caught diagonal edge loops behind cards in `LiveTaskView` and `TrustGraphView`, tight bottom padding on the React Flow canvases, top-aligned text inside `<select id="task-select">`, and muted disabled button contrast.
- **What changed:**
  1. Added `web/src/vite-env.d.ts` (`/// <reference types="vite/client" />`).
  2. Added explicit `Position.Right`/`Left`/`Top`/`Bottom` handles + `type: 'smoothstep'`, taller canvas heights (`370px`/`390px`) with generous `fitViewOptions` padding, explicit `h-[44px] leading-[44px] py-0` on `<select>`, left-to-right owner layout in `TrustGraphView`, and `disabled:opacity-60 disabled:cursor-not-allowed` on `STOP ALL`.
  3. Rebuilt `web/dist` (`1.03s`, exit `0`), re-ran `go vet ./...` (`0`), `go test ./...` (`0`), recompiled `hub.exe` (`0`), and re-verified in the browser (0 console errors, 0 failed network requests, clean edges/arrowheads/padding). Note: Vite emits non-fatal build notices for chunk size (>500 kB due to React Flow) and `react-compiler-runtime` `"use no memo"` directive.

## Phase 7 — Red-Team Review, Fixes, Secret Scan, Submission Docs
- **Asked:** Run Phase 7 (skipping optional Phase 6 LLM step).
- **Produced:**
  - `cmd/hub/redteam_test.go` reproducing 3 real holes found during hostile code review:
    1. `GET /inbox/{agent}` bypassed `badSigLimiter`, allowing unauthenticated O(N) Ed25519 fallback key scans.
    2. `processDeclineLocked` returned `HTTP 200` for an unassigned agent declining another agent's offer.
    3. `VerifyAndFillReport` checked `unicode.IsDigit` instead of `unicode.IsNumber`, letting `½` / `Ⅳ` bypass the zero-number rule.
  - Minimal fixes in `cmd/hub/handlers.go` (`limitedKeySnapshot` + `429` on `handleGetInbox`; assigned-agent check + `403`/`409` on `processDeclineLocked`) and `internal/verify/sales.go` (`unicode.IsNumber`).
  - Wrote `README.md`, `ONE_PAGE.md`, and `DEMO_SCRIPT.md` grounded strictly in verified outputs and honest disclosures.
- **What failed:** Initial run of `TestRedTeamReproducesRealHoles` failed 3/3 as expected (`REDTEAM EXIT: 1`), confirming all three holes existed.
- **What changed:** Applied the minimal fixes above, then ran `go vet ./...` (`0`), `go test -count=1 ./...` (`0`, all packages uncached incl. red-team and Section 7 eval tests), `go run ./cmd/demo` (`0`, `COMPLETED` in `12.785s`, `23` verified entries), and a regex secret scan (`0` matches across `58` repo files). Note: `go test -race` remains unverified on Windows without GCC, and local builds use `go1.27.3` rather than `1.27.5`.


## Phase 8 — Hardening Audit Remediation, Hub Split, UI Polish, Git Init
- **Asked:** Verify the full Tiers 1–7 remediation list against actual code, then properly proceed and fix Batches A–D.
- **Produced:**
  - **Backend & hub split (`cmd/hub/`, `internal/`):** Deleted superseded `cmd/hub/handlers.go` (1,013 lines) and split into `hub.go` (223), `workflow.go` (381), `replay.go` (374), `routes_admin.go` (343), `routes_messages.go` (561), and `routes_read.go` (196). Added `agentLimiter` & `Actor: ve.PenalizeAgentID` attribution on Step-3 impersonation and `GET /inbox/{agent}`; non-panicking `appendLog` returning `(Entry, error)` with `defer h.mu.Unlock()` and log-before-commit ordering; `regLimiter` (`5/s`, burst `10`) + whitespace/length/count bounds (`identity.go`, `registry.go`) + uniform `413` on all POST routes; `http.NewCrossOriginProtection()`, CSP/`nosniff`/`DENY`/`no-referrer` headers, and `control.RequireLocalhostHost`; synchronized `auditlog.Log.ReadAll()` + in-memory `h.entries` cache + checked replay errors and fallback `ReportTemplate`/`sr.Reason`/`report.txt` restore; immediate `decline` reassignment; clearing stale `Verdict`/`Reason`/`LogSeq` on reassignment; `processReviewLocked` recipient/`Rating`/`Text` validation; dead `"stop"` notice removal, immediate revoke step release, and Lead-stop task cancellation; fixed stale `ComputeStats` comment (`sales.go`).
  - **CLI & tests:** Cross-platform `.exe` naming via `runtime.GOOS` (`cmd/demo/main.go`, `cmd/attack/helpers.go`); `%.3f` impersonation output (`cmd/attack/main.go`); poll-error logging and clean loop return in `cmd/agent/main.go`; added `cmd/hub/hardening_test.go` (incl. genuine hub-signed expired grant via `NewWithConfig`), `internal/control/auth_test.go`, and `internal/registry/registry_test.go`.
  - **Embedded UI (`web/`):** Verified `forceColorMode="light"` (not `colorMode`) in `@xyflow/react@13.1.0` `dist/index.d.ts`. Fixed `api.ts` `parsed.reason` fallback for bad-CSV `400`s; darkened `--ink-muted` to `oklch(0.47 0.014 73)` (`>=5.8:1` contrast) and removed all hardcoded hex colors (verified `0` hits in `web/src`); moved custom classes into `@layer components`; added `ErrorBoundary.tsx`; upgraded `WhyDrawer.tsx` (focus save/restore/trap, backdrop close, logged `discover` snapshot + live toggle, exact `relatedLogs` filter, `task_id`/`step` in score history); fixed `TrustGraphView.tsx` dual-edge click bug (`edge.data`) and curve separation; added `dropped_by_reason`, collapsible `report_template`, empty-state readiness strip, `key_id`/`task_count`/`reg_seq`, inline 2-click confirmations (`STOP ALL` / `Revoke`), token `Clear` button, clipboard error fallback, `150ms` debounced SSE, `sm:sticky` mobile header, and `ArrowLeft`/`ArrowRight` + `role="tabpanel"` on both tab bars. Rebuilt `web/dist` (`1.22s`, exit `0`).
  - **Docs & git:** Synced `README.md`, `ONE_PAGE.md`, and `AI_LOG.md`; secret scan `0` hits across `68` files; verified `web/src/attackData.ts` log counts match real post-fix runs (`14`, `69`, `47`, `73`).
- **What failed:**
  1. Initial post-hardening `go run ./cmd/attack badwork` tripped the new `regLimiter` (`5/s`, burst `10`) on the 6th rapid owner/agent registration (12 calls) and discarded errors silently, causing `honest-reporter` to stay unregistered and triggering hub template fallback (`39` log entries instead of `47`).
  2. Full `go test -count=1 ./...` failed in `TestOfferMustGoToTopAndReassignAndReportFallback` (`cmd/hub/phase3_test.go:121`) for the exact same rapid 12-call `429` burst.
  3. Browser `prefers-color-scheme: dark` media emulation was unavailable in the webview browser environment (`forceColorMode="light"` remains unverified visually under OS dark mode).
- **What changed:**
  1. Kept `regLimiter` strict (`5/s`, burst `10`) and added `429` retry backoff (`250ms`, up to 6 attempts) in `cmd/attack/helpers.go` (`postRegJSON`) and `cmd/hub/hub_test.go` (`registerTestAgent`); checked every registration error in `cmd/attack/main.go`.
  2. Re-ran `go run ./cmd/attack badwork` (`EXIT: 0`, honest reporter reassigned, `47` verified entries) and `go test -count=1 ./cmd/hub/...` (`ok 5.475s`, `EXIT: 0`).
  3. Live browser inspection on `http://127.0.0.1:8080` verified `0` console/CSP errors, `0` failed network requests, visible SVG arrowheads in `Live Task` and `Trust Graph`, `dropped_by_reason`, expanded `report_template`, `Clear` button, `WhyDrawer` logged snapshot/live toggle/`Escape`/backdrop, `Agents` metadata, and keyboard tab navigation.


## Phase 9 — Deep Audit Remediation, Audit Log Tab & UI Polish
- **Asked:** Verify the second prioritized remediation list against actual code, then properly proceed and fix.
- **Produced:**
  - **Backend & protocol:** Blocked unapproved owners from posting messages (`403 owner_not_approved`, non-penalising) and validated non-empty/registered `TargetAgent` on reviews (`cmd/hub/routes_messages.go`). Replaced `ValidateCSVHeader` with full `verify.CleanCSV` syntax validation in `handleCreateTask` and `processPeerTaskLocked`, and stopped `processResultLocked` from penalising workers on unparseable `raw.csv`. Added dedicated `inboxLimiter` (`20/s`, burst `30`) decoupled from `agentLimiter` (`cmd/hub/hub.go`, `routes_read.go`). Fixed `replay.go` (`task_reject` metadata, `step_verify_pass` `credit_reason`, `step_timeout` `score_before` logging & exact score text, `task_cancel` canceling `pending`/`offered`/`accepted`, checked `t.Steps[d.Step]` lookups) and `workflow.go` (canceling all non-terminal steps on Lead stop/revoke). Rejected control characters (`unicode.IsControl`) in owner/agent names, skills, and permissions (`identity.go`, `registry.go`, `routes_admin.go`). Made `owner_approve`, `stop`, and `key_revoke` idempotent; removed dead `var _ registry.Owner` and unused `registry` import in `routes_admin.go`. Added `PreviewPassCredit` in `internal/trust/trust.go`. Documented Option A policy on stopped-agent impersonation in `internal/protocol/envelope.go` and `ONE_PAGE.md`, and retained `flow.StateVerifying` per `AGENTS.md` with a clarifying comment.
  - **CLI & tests:** Added `sendSignedRetry` and `readInbox` `429` retry-with-fresh-nonce backoff (leaving `sendSigned` single-shot for flood tests) in `cmd/attack/helpers.go`; removed discarded errors in `cmd/attack/main.go`, asserted `pass_cap_reached` on pass #4, called `lh2.verifyLog()` on the ring hub, and escaped control chars via `stripControl`. Defaulted `cmd/agent/main.go` `-poll` to `250ms`, added `429`/error backoff, declined unparseable CSV / missing `CleanSummary`, halted on `401`/`403` from `sendSigned`, and removed dead `notice.Kind == "stop"` handling. Updated `cmd/demo/main.go` with `findRepoRoot()`, `os.Interrupt` before `Kill()`, and `stripControl`. Added `TestUnapprovedOwnerMalformedCSVControlCharsInboxLimiterIdempotencyAndReplay` in `cmd/hub/hardening_test.go`.
  - **UI & docs:** Added 5th tab `AuditLogView.tsx` (hash-chain explorer, action/text filter, expandable JSON payload, copy hash & verify command). Upgraded `TrustGraphView.tsx` (custom `OwnerNode` with explicit right/left/top/bottom handles, reverse-edge top routing, `SELF ×N` badge, `onPaneClick` clear, accessible edge summary table, agent names in reviews, ring `log_seq` links), `WhyDrawer.tsx` (discovery round selector, `owner_score` ceiling, lifecycle events, `"Showing latest 20 of N"`, body scroll lock, visible `Skill` label), `AgentsView.tsx` (pending-owners-first sort, copy IDs, expandable `public_key`, `.touch-target` on score button, 2-click `Stop`/`Revoke` confirms, inline token hint), `LiveTaskView.tsx` (`Upload .csv`, 2-click `Stop Task` confirm, `.touch-target` `<summary>`), and `App.tsx` (SSE reconnect `hasConnectedOnce` re-fetch, separate `sseError` banner). Synced `web/src/attackData.ts` (`capturedAt`, 3-decimal `impersonation` scores, `ring hub: 28`), `AttackLabView.tsx`, `README.md`, `ONE_PAGE.md`, `DEMO_SCRIPT.md`, `AGENTS.md`, and `docs/build-spec.md`.
- **What failed:**
  1. Initial live reproduction of `go run ./cmd/attack reviews` (3× check before fixes) failed 2/3 times (`HTTP 0`, `62` and `65` entries) because `leadA` sent 23 signed calls across shared `agentLimiter` and discarded errors.
  2. First draft of `cmd/attack/helpers.go` edit failed target matching once (missing line context for imports); re-applied cleanly, and kept `sendSigned` single-shot so `eval_test.go` flood tests still observe `429`.
  3. Missing `"fmt"` import caught before running tests in `cmd/hub/hardening_test.go`; added before test run.
- **What changed:**
  1. After decoupling `inboxLimiter`, adding `sendSignedRetry`/`readInbox` backoff, and checking all errors, `go run ./cmd/attack reviews` passed `3/3` back-to-back (`69` entries, ring hub `28`, `pass #4 -> HTTP 200 pass_cap_reached`).
  2. Verified `0` hardcoded hex colors in `web/src`, `npm run build` (`1.20s`, exit `0`), `go vet ./...` (`0`), `go test -count=1 ./...` (`0`), `go test -count=1 ./cmd/hub/...` (`ok 5.989s`, exit `0`), `go run ./cmd/demo` (`COMPLETED` in `12.744s`, `23` entries, exit `0`), all 4 attacks (`14`, `69`, `47`, `73` entries, all exit `0`), secret scan (`0` hits across `69` non-dist text files), and live browser inspection (`0` console/CSP/React Flow handle errors, `0` failed network requests).


## Phase 10 — Visual, Mobile, Focus & Safety Polish
- **Asked:** Check out and analyze the pre-submission remediation list, then proceed with Tier 1 fixes and safe Tier 2 quick wins.
- **Produced:**
  - **UI & mobile (`web/src/`):** Fixed `@xyflow/react` v13 `parsePadding` bug (`Math.floor(0.24) === 0`) by switching `fitViewOptions.padding` to `'12%'` (`LiveTaskView.tsx`) and `'14%'` (`TrustGraphView.tsx`) and adding `minZoom={0.25}`. Added `shrink-0` and scroll-to-top on header tabs (`App.tsx`). Split `'leak'` (amber triangle) vs `'blocked'` (green shield) in `StatusBadge.tsx`. Memoized `closeWhy` (`App.tsx`) and stored `onClose` in a ref (`WhyDrawer.tsx`) so SSE refreshes never steal focus. Hidden read-only React Flow handles via CSS (`index.css`), gave `TrustGraphView` distinct `top-src-c`/`top-tgt-c`/`top-src-u`/`top-tgt-u` lanes, rendered two-line DAG agent labels and `log —` on pending steps (`LiveTaskView.tsx`), added 1 MB `.csv` upload guard (`LiveTaskView.tsx`), capped Audit Log JSON `<pre>` at `max-h-72 overflow-y-auto`, and filtered `TrustGraphView` `ringSeqs` by exact `requester_owner` pairs.
  - **Backend & CLI:** Added `MaxFilledReportBytes = 65536` expansion cap (`internal/verify/sales.go`) + bomb test (`sales_test.go`). Checked raw profile field lengths (`identity.go`) and trimmed stored `Name`/`Skills`/`Permissions` (`registry.go`). Added `owner.Approved` gate on `GET /inbox/{agent}` (`routes_read.go`), logged post-mutex `message_reject` entries and rejected control chars in review text (`routes_messages.go`), logged `requester_owner` on `step_verify_pass` (`routes_messages.go`, `replay.go`), and skipped unsupported `os.Interrupt` on Windows in `cmd/demo/main.go`.
  - **Docs:** Cleaned drafting residue in `ONE_PAGE.md`, corrected `O(1)` → `O(N)` `GET /log` note, clarified `%.3f` scope, added restart nonce-replay and `hubKP` regeneration disclosures, and updated demo timing.
- **What failed:**
  1. Adding `owner.Approved` to `GET /inbox/{agent}` caused standalone `cmd/agent` processes to exit immediately on their first poll before the operator could approve their owner (`task-690`).
  2. `TestImpersonationFloodRateLimitAndActorAndInboxPenalty` failed under cold Windows `fsync()` load (`0.94s–1.09s` for 30 sequential calls, letting the `20 msg/s` limiter refill past 30).
- **What changed:**
  1. Updated `cmd/agent/main.go` to log once and wait politely on `403 owner_not_approved` (still halting immediately on `revoked`/`stopped`), and rebuilt `agent.exe`.
  2. Updated `TestImpersonationFloodRateLimitAndActorAndInboxPenalty` in `cmd/hub/hardening_test.go` to send 40 requests concurrently (`sync.WaitGroup` + `atomic.Bool`).
  3. Verified: `npm run build` (`1.93s`, exit `0`), `0` hex hits in `web/src`, `go vet ./...` (`0`), `go test -count=1 ./cmd/hub/...` (`ok 5.905s`, exit `0`), earlier full `go test -count=1 ./...` green on all other packages incl. `verify` expansion-cap test, `go run ./cmd/demo` (`COMPLETED` in `30.697s` cold, `23` entries, exit `0`), and live browser verification across `1280×720` and `390×844` (`0` console/CSP/handle errors, `0` failed requests, `145px`/`170px` padding, non-overlapping mobile tabs, `fitsInsideCanvas: true`, focus stable after `1.5s`, distinct `LEAK`/`BLOCKED` badges, `<pre>` `max-h-72`).
