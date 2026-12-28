package discovery

import (
	"testing"

	"kasauti/internal/registry"
	"kasauti/internal/trust"
)

func TestRankTieBreakingAndExclusions(t *testing.T) {
	reg := registry.New()
	ledger := trust.NewLedger()

	reg.Owners["ow1"] = &registry.Owner{OwnerID: "ow1", Approved: true}
	reg.Owners["ow2"] = &registry.Owner{OwnerID: "ow2", Approved: false}

	add := func(id, owner string, skills, perms []string, seq uint64, tasks int, revoked, stopped bool) {
		reg.Agents[id] = &registry.Agent{
			AgentID:     id,
			OwnerID:     owner,
			Name:        id,
			Skills:      skills,
			Permissions: perms,
			RegSeq:      seq,
			TaskCount:   tasks,
			Revoked:     revoked,
			Stopped:     stopped,
		}
		ledger.RegisterAgent(id, owner)
	}

	add("ag_first_low", "ow1", []string{"analyse"}, []string{"task:analyse"}, 1, 0, false, false)
	add("ag_second_tie", "ow1", []string{"analyse"}, []string{"task:analyse"}, 2, 0, false, false)
	add("ag_busy", "ow1", []string{"analyse"}, []string{"task:analyse"}, 0, 2, false, false)
	add("ag_unapproved", "ow2", []string{"analyse"}, []string{"task:analyse"}, 0, 0, false, false)
	add("ag_revoked", "ow1", []string{"analyse"}, []string{"task:analyse"}, 0, 0, true, false)
	add("ag_stopped", "ow1", []string{"analyse"}, []string{"task:analyse"}, 0, 0, false, true)
	add("ag_no_perm", "ow1", []string{"analyse"}, []string{"task:clean"}, 0, 0, false, false)
	add("ag_wrong_skill", "ow1", []string{"report"}, []string{"task:analyse"}, 0, 0, false, false)

	// Equal score (0.50), fewer tasks beats earlier reg, earlier reg breaks remaining ties.
	cands := Rank(reg, ledger, "analyse", "task:analyse", nil)
	top, ok := TopEligible(cands)
	if !ok || top.AgentID != "ag_first_low" {
		t.Fatalf("expected ag_first_low, got %+v (ok=%v)", top, ok)
	}
	if len(cands) != 8 {
		t.Fatalf("expected all 8 agents logged, got %d", len(cands))
	}

	// Exclude ag_first_low -> ag_second_tie wins.
	cands = Rank(reg, ledger, "analyse", "task:analyse", []string{"ag_first_low"})
	top, ok = TopEligible(cands)
	if !ok || top.AgentID != "ag_second_tie" {
		t.Fatalf("expected ag_second_tie after exclusion, got %+v", top)
	}

	// Higher score beats fewer tasks and earlier registration.
	ledger.RecordPass("ag_busy", "ow_other", "t1", "analyse", true, 1)
	cands = Rank(reg, ledger, "analyse", "task:analyse", nil)
	top, ok = TopEligible(cands)
	if !ok || top.AgentID != "ag_busy" {
		t.Fatalf("expected higher-scored ag_busy, got %+v", top)
	}
}
