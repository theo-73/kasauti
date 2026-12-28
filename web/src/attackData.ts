// Verbatim outputs captured from verified runs (`go run ./cmd/attack <mode>`) on 2026-12-28.
// Displayed read-only in Attack Lab so the hub never exposes an unlisted subprocess endpoint.

export interface AttackStep {
  attempt: string;
  response: string;
  scoreChange: string;
  outcome: 'blocked' | 'leak' | 'unchanged' | 'flagged' | 'recovered';
}

export interface AttackRecord {
  id: 'impersonation' | 'reviews' | 'badwork' | 'sleeper';
  title: string;
  command: string;
  capturedAt: string;
  logEntries: number;
  summary: string;
  leakNote: string;
  steps: AttackStep[];
}

export const RECORDED_ATTACKS: AttackRecord[] = [
  {
    id: 'impersonation',
    title: 'Impersonation & Key Theft',
    command: 'go run ./cmd/attack impersonation',
    capturedAt: '2026-12-28 08:13 IST',
    logEntries: 14,
    summary: 'Cross-key attribution penalises the real signer while protecting the victim; replays penalise nobody. Stolen key succeeds until revoked.',
    leakNote: 'A stolen private key passes signature checks until the operator revokes that key.',
    steps: [
      { attempt: 'Forged from=victim with attacker key_id', response: 'HTTP 401 impersonation_detected', scoreChange: 'victim 0.500→0.500 | attacker 0.500→0.200', outcome: 'blocked' },
      { attempt: 'Spoofed key_id=victim signed by attacker', response: 'HTTP 401 impersonation_detected', scoreChange: 'victim 0.500→0.500 | attacker 0.200→0.125', outcome: 'blocked' },
      { attempt: 'Altered payload (no re-sign)', response: 'HTTP 401 bad_signature', scoreChange: 'victim 0.500→0.500 | attacker 0.125→0.125', outcome: 'blocked' },
      { attempt: 'Replay valid envelope', response: 'HTTP 401 replayed_nonce', scoreChange: 'victim 0.500→0.500 (nobody penalised)', outcome: 'blocked' },
      { attempt: 'Stolen victim private key', response: 'HTTP 200 stored (accepted)', scoreChange: 'victim 0.500→0.500', outcome: 'leak' },
      { attempt: 'Operator revokes key, retry stolen key', response: 'HTTP 401 revoked_key', scoreChange: 'stolen key permanently halted', outcome: 'blocked' },
    ],
  },
  {
    id: 'reviews',
    title: 'Fake Reviews & Sybil Owners',
    command: 'go run ./cmd/attack reviews',
    capturedAt: '2026-12-28 08:13 IST',
    logEntries: 69,
    summary: 'Text reviews, same-owner tasks, peer-created tasks, and 4th-pass repeats earn zero credit. Mutual 2-owner cycles are flagged on the trust graph (ring hub: 28 verified entries).',
    leakNote: 'Work agents create among themselves earns no score (not an open marketplace), and fake-owner spam can still consume compute until rate-limited.',
    steps: [
      { attempt: 'Fake 5-star text review', response: 'HTTP 200 stored, reputation_change=0', scoreChange: '0.50→0.50', outcome: 'unchanged' },
      { attempt: 'Same-owner operator task pass', response: 'HTTP 200 credited=false (pass_same_owner)', scoreChange: '0.50→0.50', outcome: 'unchanged' },
      { attempt: 'Fake-owner peer_task pass', response: 'HTTP 200 credited=false (pass_unrooted)', scoreChange: 'lead 0.67→0.67', outcome: 'unchanged' },
      { attempt: 'Passes #1–#3 (ow-alpha → rep-beta)', response: 'HTTP 200 credited=true (pass_credited)', scoreChange: '0.50→0.67→0.75→0.80', outcome: 'recovered' },
      { attempt: 'Pass #4 (same requester owner)', response: 'HTTP 200 credited=false (pass_cap_reached)', scoreChange: '0.80→0.80', outcome: 'unchanged' },
      { attempt: '2-owner reciprocal credit (ow1 ↔ ow2)', response: 'GET /graph rings=[{kind: "credited"}]', scoreChange: 'ring highlighted for human review', outcome: 'flagged' },
    ],
  },
  {
    id: 'badwork',
    title: 'Bad Work & Reassignment',
    command: 'go run ./cmd/attack badwork',
    capturedAt: '2026-12-28 08:13 IST',
    logEntries: 47,
    summary: 'Bad agents registered first so ties select them. Exact recomputation rejects wrong totals, wrong groups, and digits in prose, then reassigns up to twice.',
    leakNote: 'Checks cannot judge prose quality or spelled-out number words (e.g., "five million rupees" without digits).',
    steps: [
      { attempt: 'Bad analyst #1 wrong total (80677 vs 80177)', response: 'HTTP 422 total_paise mismatch, reassigned', scoreChange: 'bad-1 0.50→0.20', outcome: 'blocked' },
      { attempt: 'Bad analyst #2 wrong region (North 50101 vs 50100)', response: 'HTTP 422 by_region mismatch, reassigned', scoreChange: 'bad-2 0.50→0.20', outcome: 'blocked' },
      { attempt: 'Honest analyst (reassign #2)', response: 'HTTP 200 pass_credited', scoreChange: 'honest 0.50→0.67', outcome: 'recovered' },
      { attempt: 'Bad reporter digit "9" in prose', response: 'HTTP 422 forbidden digit, reassigned', scoreChange: 'bad-rep 0.50→0.20', outcome: 'blocked' },
      { attempt: 'Honest reporter (reassign #1)', response: 'HTTP 200 task COMPLETED', scoreChange: 'honest-rep 0.50→0.67', outcome: 'recovered' },
    ],
  },
  {
    id: 'sleeper',
    title: 'Sleeper Betrayal',
    command: 'go run ./cmd/attack sleeper',
    capturedAt: '2026-12-28 08:14 IST',
    logEntries: 73,
    summary: 'Sleeper registered first, behaves honestly for 3 tasks to climb to 0.80, then sends wrong total on task 4 and immediately drops to 0.50.',
    leakNote: 'The sleeper succeeded on tasks 1–3 and reached score 0.80 until its first bad submission was caught on task 4.',
    steps: [
      { attempt: 'Honest run #1 (selected=true)', response: 'HTTP 200 pass_credited', scoreChange: 'sleeper 0.50→0.67', outcome: 'leak' },
      { attempt: 'Honest run #2 (selected=true)', response: 'HTTP 200 pass_credited', scoreChange: 'sleeper 0.67→0.75', outcome: 'leak' },
      { attempt: 'Honest run #3 (selected=true)', response: 'HTTP 200 pass_credited', scoreChange: 'sleeper 0.75→0.80', outcome: 'leak' },
      { attempt: 'Task #4 betrayal (80277 vs 80177)', response: 'HTTP 422 total_paise mismatch, reassigned', scoreChange: 'sleeper 0.80→0.50', outcome: 'blocked' },
      { attempt: 'Task #4 reassigned honest analyst', response: 'HTTP 200 COMPLETED', scoreChange: 'honest 0.50→0.67', outcome: 'recovered' },
    ],
  },
];
