package trust

import (
	"math"
	"testing"
)

func approx(a, b float64) bool {
	return math.Abs(a-b) < 1e-9
}

func TestScoreFormulaAndSleeperMath(t *testing.T) {
	if got := Score(0, 0).Float(); !approx(got, 0.50) {
		t.Fatalf("new = %v, want 0.50", got)
	}
	if got := Score(3, 0).Float(); !approx(got, 0.80) {
		t.Fatalf("3 passes = %v, want 0.80", got)
	}
	if got := Score(3, 1).Float(); !approx(got, 0.50) {
		t.Fatalf("3 passes 1 fail = %v, want 0.50", got)
	}
	if got := Score(0, 1).Float(); !approx(got, 0.20) {
		t.Fatalf("0 passes 1 fail = %v, want 0.20", got)
	}
}

func TestRootedCreditCapsSameOwnerAndUnrooted(t *testing.T) {
	l := NewLedger()
	l.RegisterAgent("ag_w", "ow_worker")
	l.RegisterAgent("ag_same", "ow_worker")

	// Same-owner pass earns nothing.
	credited, kind, _, _, after := l.RecordPass("ag_w", "ow_worker", "t1", "analyse", true, 1)
	if credited || kind != "pass_same_owner" || !approx(after, 0.50) {
		t.Fatalf("same-owner pass = (%v, %q, %v)", credited, kind, after)
	}

	// Peer-created (non-operator-rooted) task earns nothing even with different owners.
	credited, kind, _, _, after = l.RecordPass("ag_w", "ow_fake", "t2", "analyse", false, 2)
	if credited || kind != "pass_unrooted" || !approx(after, 0.50) {
		t.Fatalf("unrooted pass = (%v, %q, %v)", credited, kind, after)
	}

	// First 3 operator-rooted passes from ow_lead credit (0.50 -> 0.6667 -> 0.75 -> 0.80).
	for i := 1; i <= 3; i++ {
		credited, kind, _, _, _ = l.RecordPass("ag_w", "ow_lead", "t_op", "analyse", true, uint64(10+i))
		if !credited || kind != "pass_credited" {
			t.Fatalf("pass %d should credit, got (%v, %q)", i, credited, kind)
		}
	}
	if got := l.Effective("ag_w").EffectiveScore; !approx(got, 0.80) {
		t.Fatalf("after 3 passes = %v, want 0.80", got)
	}

	// 4th pass from same requester owner earns nothing.
	credited, kind, _, _, after = l.RecordPass("ag_w", "ow_lead", "t4", "analyse", true, 20)
	if credited || kind != "pass_cap_reached" || !approx(after, 0.80) {
		t.Fatalf("4th pass = (%v, %q, %v), want (false, pass_cap_reached, 0.80)", credited, kind, after)
	}

	// Failure drops 0.80 -> 0.50.
	before, after := l.RecordFailure("ag_w", "t5", "analyse", "failure_check", "wrong total", 21)
	if !approx(before, 0.80) || !approx(after, 0.50) {
		t.Fatalf("sleeper drop = %v -> %v, want 0.80 -> 0.50", before, after)
	}
}

func TestOwnerFailureCeilingAntiSybil(t *testing.T) {
	l := NewLedger()
	l.RegisterAgent("ag_bad", "ow_bad")
	l.RecordFailure("ag_bad", "t1", "analyse", "failure_check", "wrong total", 1)
	if got := l.Effective("ag_bad").EffectiveScore; !approx(got, 0.20) {
		t.Fatalf("ag_bad = %v, want 0.20", got)
	}

	// Register 5 fresh Sybil agents under the same owner — pooled Beta must keep all pinned at 0.20.
	for i := 0; i < 5; i++ {
		id := "ag_fresh_" + string(rune('a'+i))
		l.RegisterAgent(id, "ow_bad")
		sv := l.Effective(id)
		if !sv.OwnerHasFailure || !approx(sv.EffectiveScore, 0.20) {
			t.Fatalf("fresh agent %s bypassed owner ceiling: %+v", id, sv)
		}
	}
}

func TestMutualCreditRingDetection(t *testing.T) {
	l := NewLedger()
	l.RegisterAgent("ag_a", "ow_a")
	l.RegisterAgent("ag_b", "ow_b")

	l.RecordPass("ag_b", "ow_a", "t1", "analyse", true, 1)
	l.RecordPass("ag_a", "ow_b", "t2", "analyse", true, 2)
	credited, _, rings := l.EdgesAndRings()
	if len(credited) != 2 || len(rings) != 1 || rings[0].Kind != "credited" {
		t.Fatalf("expected 1 credited mutual ring, got edges=%+v rings=%+v", credited, rings)
	}
}
