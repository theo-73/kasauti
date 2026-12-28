# Kasauti build spec (28 Dec 2026)
Detail for AGENTS.md, which wins on any conflict. Backend is Go; the web interface is required. *(Implementation note: initial spec draft said "nothing built yet"; see README.md and ONE_PAGE.md for the verified build and test status.)*

## 1. Latest techniques: use or skip
| Technique | Call | Why |
|---|---|---|
| Graph engineering (agents as nodes, checked handoffs as edges) | **Use** | it is your task workflow (G01) |
| Provenance graph (small knowledge graph) | **Use** | answers who did what, and why |
| Guardrails | **Use** | scored under trust and safety |
| Evals | **Use** | proves the claims |
| Task-scoped permissions | **Use** | limits what an agent can touch |
| Mutual-credit flag on the trust graph | Light | shows rings; flags only |
| A2A-style profile fields | Light | familiar shape; not claimed as compatible |
| One LLM step (report prose) | Light | real AI, safely boxed |
| GraphRAG, agentic RAG, vector database | Skip | no document collection to search; totals need exact code |
| Graph database | Skip | maps in memory are enough |
| Long-term agent memory | Skip | adds poisoning risk |
| MCP, full A2A, OpenTelemetry | Later | setup cost, little score |
| EigenTrust-style global ranking | Skip | known collusion and sybil weaknesses (G02) |
| Blockchain, zero-knowledge proofs, fine-tuning | Skip | no need here |

## 2. Features: how each works and why
| Feature | How it works | Use |
|---|---|---|
| Identity | Ed25519 key per agent; ID is a hash of the public key | stops impersonation |
| Owners and profiles | owner signs skills and permissions; operator approves owner | accountability |
| Signed messages | signature over the exact payload bytes; recipient, nonce, expiry inside | stops tampering and replay |
| Discovery | filter by skill, permission, state; rank by score; log all candidates | no human picks |
| Task graph | clean → check → analyse → check → report → check | bad output cannot move on |
| Task grant | hub-signed: task, readable input, writable output, expiry | least privilege |
| Verification | hub recomputes totals; checks the report's placeholders | catches false "done" |
| Rooted credit (new) | only checked work descended from an operator's task earns score | fake owners cannot mint score |
| Credit caps | none within one owner; 3 passes per requester owner and worker | limits farming |
| Retry | failed agent excluded; at most 2 reassignments | task still finishes |
| Limits | message size, rate per agent, step timeout, retry budget | stops floods and loops |
| Stop and revoke | stop agent, task or all; revoke a key | human control |
| Audit log | hash-chained JSON lines; state rebuilt from it | evidence, recomputable scores |
| Collusion flag | marks owners who credit each other | alerts a human |
| Attack runner | one command per attack, clean start | judges reproduce results |

**Rooted credit trade-off:** it closes the fake-second-owner leak (to be tested). The cost is that work agents create among themselves earns nothing, so it is not an open marketplace. Say this in your write-up.
Still gets through: a stolen key, errors no check covers, and a sleeper until its first failure.

## 3. Workflows
```mermaid
flowchart TD
  O[Operator submits CSV] --> H[Hub creates task]
  H --> C[Lead cleans]
  C --> V1{Rows reconcile?}
  V1 -->|yes| D[Lead discovers Analyst]
  D --> A[Analyst computes]
  A --> V2{Totals match?}
  V2 -->|yes| R[Reporter writes]
  V2 -->|no| X[Score down, reassign]
  X --> D
  R --> V3{Numbers verified?}
  V3 -->|yes| F[Report, scores, log]
  V3 -->|no| T[Template report, record failure]
```
If cleaning fails its check, the task fails and the operator is told.
- **Onboard:** agent makes key → owner signs profile → operator approves → discoverable.
- **Attack:** reset → set up through real messages → attack → print response, score before and after, leaks.
- **Stop:** operator presses stop → hub refuses further messages → process ends → late result discarded → logged.

## 4. Tech stack
| Layer | Choice | Version checked |
|---|---|---|
| Backend and agents | Go standard library: net/http, crypto/ed25519, encoding/json, embed, log/slog, testing | Go 1.27.5 tag |
| Live updates | server-sent events | built in |
| Storage | in-memory state plus JSONL log | built in |
| LLM | REST call with net/http; template fallback | no SDK |
| UI | React + TypeScript | React 19.3.1, TS 7.0.2 |
| Build | Vite, plugin-react | 8.4.3, 6.3.1 |
| Graphs | @xyflow/react | 13.1.0 |
| Style | Tailwind CSS | 4.3.5 |

Frontend versions are from the npm registry. Commit the built UI and embed it, so judges need only Go. The Go side has no third-party dependencies.

```
cmd/hub  cmd/agent  cmd/demo  cmd/attack
internal/{identity,protocol,registry,discovery,flow,verify,trust,control,auditlog}
web/   testdata/
```
Commands: `go run ./cmd/demo` and `go run ./cmd/attack impersonation|reviews|badwork|sleeper`.
API: listed in AGENTS.md.

## 5. Frontend
| Screen | Shows | Actions |
|---|---|---|
| Live task | task graph with pass/fail on each step | submit, stop task |
| Agents | owner, skills, permissions, state, score | approve, stop, revoke |
| Why | candidates, scores, reason, check evidence | open any score |
| Trust graph | who credited whom; rings highlighted | inspect an edge |
| Attack lab | attempt, response, before/after, leaks | run each attack |

Also: a STOP ALL button on every screen, states in words as well as colour, keyboard use, and agent text shown as plain text (never HTML). Operator actions need the operator token.

## 6. Guardrails
- **Input:** size limit, strict schema, CSV cells treated as data.
- **Identity and permission:** signature, nonce, expiry, grant checked on every message.
- **Model:** receives labels and placeholders only; output checked; no tools; timeout; template fallback.
- **Runtime:** rate limit, step timeout, retry budget, stop checked before each commit.
- **Human:** approve owners, stop, revoke, read evidence.
- **Secrets:** keys made at run time, never logged or committed.

## 7. Evals (run with `go test`)
| Case | Expected |
|---|---|
| 3 honest runs | pass, no false rejection |
| wrong total; one wrong group; empty result; digit or unknown placeholder in prose | rejected, score down |
| forged ID; altered body; replay | rejected |
| text review; same-owner task; fake second owner | score unchanged |
| expired or wrong-task grant; flood | refused |
| instruction text inside a CSV cell | treated as data |
| stop mid-task | nothing accepted afterwards |
| edited log entry | chain check fails |
| stolen key | accepted: a documented leak |

Report: cases matching expectation, false rejections (target 0), messages accepted after stop (target 0).

## 8. OWASP agentic top 10 (G03)
| Risk | Your answer |
|---|---|
| ASI01 goal hijack | model sees labels only |
| ASI02 tool misuse | task grants |
| ASI03 identity and privilege | keys, grants, revoke |
| ASI04 supply chain | no Go dependencies; pinned UI packages |
| ASI05 code execution | agents run no generated code |
| ASI06 memory poisoning | no agent memory |
| ASI07 agent communication | signed messages with nonce |
| ASI08 cascading failures | a check between every step |
| ASI09 human over-trust | evidence shown beside scores |
| ASI10 rogue agents | stop, revoke, score |

This is a design mapping, not a certification.

## 9. Hour plan (IST, replaces earlier ones)
| Time | Work | Must be true at the end |
|---|---|---|
| 06:00–08:00 | identity, messages, log | forge and replay rejected |
| 08:00–10:00 | agents, task graph, checks | honest report produced |
| 10:00–11:30 | discovery, rooted credit, grants, stop | scores and stop work |
| 11:30–13:00 | four attacks, evals | all commands run |
| 13:00–15:30 | UI: live task, agents, why, stop | demo visible |
| 15:30–16:00 | trust graph and attack lab, else skip | — |
| 16:00–17:30 | README, one page, AI log, video | draft complete |
| 17:30–18:30 | buffer and submit | submitted |

If behind at 13:00, ship a single plain page for log and stop. The model step is optional and goes in only if the attacks pass early.
