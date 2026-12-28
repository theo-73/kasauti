package discovery

import (
	"slices"

	"kasauti/internal/registry"
	"kasauti/internal/trust"
)

// Candidate records ranking inputs, exact eligibility status, and reason for every agent.
type Candidate struct {
	AgentID         string         `json:"agent_id"`
	Name            string         `json:"name"`
	OwnerID         string         `json:"owner_id"`
	Score           float64        `json:"score"`
	RawScore        float64        `json:"raw_score"`
	OwnerScore      float64        `json:"owner_score"`
	OwnerHasFailure bool           `json:"owner_has_failure"`
	CreditedPasses  int            `json:"credited_passes"`
	Failures        int            `json:"failures"`
	TaskCount       int            `json:"task_count"`
	RegSeq          uint64         `json:"reg_seq"`
	Eligible        bool           `json:"eligible"`
	Selected        bool           `json:"selected"`
	ExcludeReason   string         `json:"exclude_reason,omitempty"`
	effRat          trust.Rational `json:"-"`
}

// Rank evaluates every registered agent against skill, permission, owner approval,
// revocation, stop state, and step exclusion list.
// Ordering: eligible first, higher exact effective score, fewer tasks, earlier registration.
func Rank(reg *registry.Registry, ledger *trust.Ledger, skill, perm string, excluded []string) []Candidate {
	out := make([]Candidate, 0, len(reg.Agents))
	for _, a := range reg.Agents {
		sv := ledger.Effective(a.AgentID)
		c := Candidate{
			AgentID:         a.AgentID,
			Name:            a.Name,
			OwnerID:         a.OwnerID,
			Score:           sv.EffectiveScore,
			RawScore:        sv.RawScore,
			OwnerScore:      sv.OwnerScore,
			OwnerHasFailure: sv.OwnerHasFailure,
			CreditedPasses:  sv.CreditedPasses,
			Failures:        sv.Failures,
			TaskCount:       a.TaskCount,
			RegSeq:          a.RegSeq,
			Eligible:        true,
			effRat:          sv.EffectiveRat,
		}
		owner := reg.Owners[a.OwnerID]
		switch {
		case owner == nil || !owner.Approved:
			c.Eligible = false
			c.ExcludeReason = "owner_not_approved"
		case a.Revoked:
			c.Eligible = false
			c.ExcludeReason = "key_revoked"
		case a.Stopped:
			c.Eligible = false
			c.ExcludeReason = "agent_stopped"
		case !a.HasSkill(skill):
			c.Eligible = false
			c.ExcludeReason = "missing_skill"
		case !a.HasPermission(perm):
			c.Eligible = false
			c.ExcludeReason = "missing_permission"
		case slices.Contains(excluded, a.AgentID):
			c.Eligible = false
			c.ExcludeReason = "excluded_after_failure"
		}
		out = append(out, c)
	}

	slices.SortFunc(out, func(a, b Candidate) int {
		if a.Eligible != b.Eligible {
			if a.Eligible {
				return -1
			}
			return 1
		}
		if cmp := trust.CompareRational(b.effRat, a.effRat); cmp != 0 {
			return cmp
		}
		if a.TaskCount != b.TaskCount {
			return a.TaskCount - b.TaskCount
		}
		if a.RegSeq < b.RegSeq {
			return -1
		}
		if a.RegSeq > b.RegSeq {
			return 1
		}
		return 0
	})
	if len(out) > 0 && out[0].Eligible {
		out[0].Selected = true
	}
	return out
}

// TopEligible returns the #1 ranked eligible candidate, if any.
func TopEligible(candidates []Candidate) (Candidate, bool) {
	if len(candidates) > 0 && candidates[0].Eligible {
		return candidates[0], true
	}
	return Candidate{}, false
}
