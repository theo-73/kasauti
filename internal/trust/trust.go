package trust

import (
	"fmt"
	"maps"
	"math/big"
	"slices"
	"strings"
)

const MaxPassesPerPair = 3

// Rational represents an exact non-negative fraction Num/Den for tie-safe ranking.
type Rational struct {
	Num int64 `json:"num"`
	Den int64 `json:"den"`
}

// Float converts r to float64 for display only.
func (r Rational) Float() float64 {
	if r.Den == 0 {
		return 0
	}
	return float64(r.Num) / float64(r.Den)
}

// Score computes (P+1)/(P+3F+2). New agents (P=0, F=0) score 1/2 = 0.50.
func Score(passes, failures int) Rational {
	return Rational{
		Num: int64(passes + 1),
		Den: int64(passes + 3*failures + 2),
	}
}

// CompareRational returns -1 if a < b, 0 if a == b, +1 if a > b using exact integer math.
func CompareRational(a, b Rational) int {
	lhs := new(big.Int).Mul(big.NewInt(a.Num), big.NewInt(b.Den))
	rhs := new(big.Int).Mul(big.NewInt(b.Num), big.NewInt(a.Den))
	return lhs.Cmp(rhs)
}

// MinRational returns the smaller of a and b.
func MinRational(a, b Rational) Rational {
	if CompareRational(a, b) <= 0 {
		return a
	}
	return b
}

// ScoreEvent links a score decision or verdict to its audit log sequence number.
type ScoreEvent struct {
	AgentID string  `json:"agent_id"`
	OwnerID string  `json:"owner_id"`
	TaskID  string  `json:"task_id,omitempty"`
	Step    string  `json:"step,omitempty"`
	Kind    string  `json:"kind"`
	Reason  string  `json:"reason"`
	Before  float64 `json:"before"`
	After   float64 `json:"after"`
	LogSeq  uint64  `json:"log_seq"`
}

// ScoreView exposes an agent's raw, owner, and effective reputation scores.
type ScoreView struct {
	AgentID         string       `json:"agent_id"`
	OwnerID         string       `json:"owner_id"`
	CreditedPasses  int          `json:"credited_passes"`
	Failures        int          `json:"failures"`
	RawScore        float64      `json:"raw_score"`
	OwnerScore      float64      `json:"owner_score"`
	OwnerHasFailure bool         `json:"owner_has_failure"`
	EffectiveScore  float64      `json:"effective_score"`
	RawRat          Rational     `json:"-"`
	EffectiveRat    Rational     `json:"-"`
	Events          []ScoreEvent `json:"events,omitempty"`
}

// GraphEdge represents owner-to-owner credit flow for the trust graph view.
type GraphEdge struct {
	FromOwner string `json:"from_owner"`
	ToOwner   string `json:"to_owner"`
	Count     int    `json:"count"`
	Credited  bool   `json:"credited"`
}

// MutualRing flags a 2-owner cycle where owners credit (or attempt to credit) each other.
type MutualRing struct {
	OwnerA string `json:"owner_a"`
	OwnerB string `json:"owner_b"`
	Kind   string `json:"kind"` // "credited" or "attempted"
}

// Ledger tracks rooted credits, failures, per-pair caps, owner ceilings, and trust graph edges.
// Callers must hold their own mutex when calling Ledger methods.
type Ledger struct {
	agentOwner     map[string]string
	passes         map[string]int
	failures       map[string]int
	pairCredits    map[string]int
	events         map[string][]ScoreEvent
	creditedEdges  map[string]int
	attemptedEdges map[string]int
}

// NewLedger creates an empty trust Ledger.
func NewLedger() *Ledger {
	return &Ledger{
		agentOwner:     make(map[string]string),
		passes:         make(map[string]int),
		failures:       make(map[string]int),
		pairCredits:    make(map[string]int),
		events:         make(map[string][]ScoreEvent),
		creditedEdges:  make(map[string]int),
		attemptedEdges: make(map[string]int),
	}
}

// RegisterAgent records agentID under ownerID.
func (l *Ledger) RegisterAgent(agentID, ownerID string) {
	l.agentOwner[agentID] = ownerID
}

// Effective computes the agent's raw score, owner pooled score, and effective score.
// If an owner has any failure across its agents, effective = min(agent score, pooled owner score).
// Pooled Beta avoids mean-dilution via fresh Sybil agents.
func (l *Ledger) Effective(agentID string) ScoreView {
	ownerID := l.agentOwner[agentID]
	p := l.passes[agentID]
	f := l.failures[agentID]
	raw := Score(p, f)

	sumP, sumF := 0, 0
	for id, ow := range l.agentOwner {
		if ow == ownerID {
			sumP += l.passes[id]
			sumF += l.failures[id]
		}
	}
	ownerHasFailure := sumF > 0
	ownerRat := raw
	eff := raw
	if ownerHasFailure {
		ownerRat = Score(sumP, sumF)
		eff = MinRational(raw, ownerRat)
	}
	return ScoreView{
		AgentID:         agentID,
		OwnerID:         ownerID,
		CreditedPasses:  p,
		Failures:        f,
		RawScore:        raw.Float(),
		OwnerScore:      ownerRat.Float(),
		OwnerHasFailure: ownerHasFailure,
		EffectiveScore:  eff.Float(),
		RawRat:          raw,
		EffectiveRat:    eff,
		Events:          slices.Clone(l.events[agentID]),
	}
}

// PreviewPassCredit computes rooted-credit outcome without mutating the ledger.
func (l *Ledger) PreviewPassCredit(agentID, requesterOwner string, startedByOperator bool) (credited bool, kind, reason string) {
	workerOwner := l.agentOwner[agentID]
	pairKey := requesterOwner + "\x00" + agentID
	switch {
	case !startedByOperator:
		return false, "pass_unrooted", "task did not start from operator (rooted credit rule: +0)"
	case requesterOwner == "" || requesterOwner == workerOwner:
		return false, "pass_same_owner", "requester and worker share owner (self-dealing rule: +0)"
	case l.pairCredits[pairKey] >= MaxPassesPerPair:
		return false, "pass_cap_reached", fmt.Sprintf("requester owner already credited %d passes to this worker (cap reached: +0)", MaxPassesPerPair)
	default:
		return true, "pass_credited", "operator-rooted checked pass credited (+1 P)"
	}
}

// RecordPass evaluates rooted-credit rules for a verified step pass.
// A pass earns credit only when: startedByOperator, requesterOwner != workerOwner,
// and fewer than 3 prior credited passes exist for (requesterOwner, workerAgentID).
func (l *Ledger) RecordPass(agentID, requesterOwner, taskID, step string, startedByOperator bool, logSeq uint64) (credited bool, kind, reason string, before, after float64) {
	before = l.Effective(agentID).EffectiveScore
	workerOwner := l.agentOwner[agentID]
	pairKey := requesterOwner + "\x00" + agentID
	edgeKey := requesterOwner + "\x00" + workerOwner

	credited, kind, reason = l.PreviewPassCredit(agentID, requesterOwner, startedByOperator)
	if credited {
		l.passes[agentID]++
		l.pairCredits[pairKey]++
		l.creditedEdges[edgeKey]++
	} else if requesterOwner != "" && workerOwner != "" {
		l.attemptedEdges[edgeKey]++
	}

	after = l.Effective(agentID).EffectiveScore
	l.events[agentID] = append(l.events[agentID], ScoreEvent{
		AgentID: agentID,
		OwnerID: workerOwner,
		TaskID:  taskID,
		Step:    step,
		Kind:    kind,
		Reason:  reason,
		Before:  before,
		After:   after,
		LogSeq:  logSeq,
	})
	return credited, kind, reason, before, after
}

// RecordFailure always increments failures for agentID (failed check, timeout after accepting,
// or impersonation signature verifying under another registered key). Never call for stops/replays.
func (l *Ledger) RecordFailure(agentID, taskID, step, kind, reason string, logSeq uint64) (before, after float64) {
	before = l.Effective(agentID).EffectiveScore
	l.failures[agentID]++
	after = l.Effective(agentID).EffectiveScore
	l.events[agentID] = append(l.events[agentID], ScoreEvent{
		AgentID: agentID,
		OwnerID: l.agentOwner[agentID],
		TaskID:  taskID,
		Step:    step,
		Kind:    kind,
		Reason:  reason,
		Before:  before,
		After:   after,
		LogSeq:  logSeq,
	})
	return before, after
}

func edgeMapToSlice(m map[string]int, credited bool) []GraphEdge {
	out := make([]GraphEdge, 0, len(m))
	for _, k := range slices.Sorted(maps.Keys(m)) {
		from, to, ok := strings.Cut(k, "\x00")
		if !ok {
			continue
		}
		out = append(out, GraphEdge{
			FromOwner: from,
			ToOwner:   to,
			Count:     m[k],
			Credited:  credited,
		})
	}
	return out
}

func findRings(m map[string]int, kind string) []MutualRing {
	seen := make(map[string]bool)
	var rings []MutualRing
	for _, k := range slices.Sorted(maps.Keys(m)) {
		a, b, ok := strings.Cut(k, "\x00")
		if !ok || a == b {
			continue
		}
		if m[b+"\x00"+a] == 0 {
			continue
		}
		x, y := a, b
		if x > y {
			x, y = y, x
		}
		pair := x + "\x00" + y
		if seen[pair] {
			continue
		}
		seen[pair] = true
		rings = append(rings, MutualRing{OwnerA: x, OwnerB: y, Kind: kind})
	}
	return rings
}

// EdgesAndRings returns credited edges, uncredited/attempted edges, and 2-owner mutual-credit rings.
func (l *Ledger) EdgesAndRings() (credited []GraphEdge, attempted []GraphEdge, rings []MutualRing) {
	credited = edgeMapToSlice(l.creditedEdges, true)
	attempted = edgeMapToSlice(l.attemptedEdges, false)
	rings = append(findRings(l.creditedEdges, "credited"), findRings(l.attemptedEdges, "attempted")...)
	if rings == nil {
		rings = []MutualRing{}
	}
	return credited, attempted, rings
}
