package main

import (
	"fmt"

	"kasauti/internal/auditlog"
	"kasauti/internal/flow"
	"kasauti/internal/identity"
	"kasauti/internal/protocol"
	"kasauti/internal/registry"
	"kasauti/internal/verify"
)

// rebuildLocked reconstructs registry, trust ledger, stop state, tasks, and cached entries
// strictly from the verified JSONL audit log, failing loudly on any inconsistent record.
func (h *Hub) rebuildLocked() error {
	entries, err := auditlog.Replay(h.log.Path())
	if err != nil {
		return err
	}
	for _, e := range entries {
		switch e.Action {
		case "owner_register":
			var d struct {
				OwnerID   string `json:"owner_id"`
				Name      string `json:"name"`
				PublicKey string `json:"public_key"`
			}
			if err := identity.UnmarshalStrict(e.Data, &d); err != nil {
				return fmt.Errorf("replay seq %d: %w", e.Seq, err)
			}
			if _, err := h.reg.RegisterOwner(d.Name, d.PublicKey); err != nil {
				return fmt.Errorf("replay seq %d owner_register: %w", e.Seq, err)
			}
		case "owner_approve":
			var d struct {
				OwnerID string `json:"owner_id"`
			}
			if err := identity.UnmarshalStrict(e.Data, &d); err != nil {
				return fmt.Errorf("replay seq %d: %w", e.Seq, err)
			}
			if _, err := h.reg.ApproveOwner(d.OwnerID); err != nil {
				return fmt.Errorf("replay seq %d owner_approve: %w", e.Seq, err)
			}
		case "agent_register":
			var d struct {
				AgentID     string                 `json:"agent_id"`
				OwnerID     string                 `json:"owner_id"`
				Name        string                 `json:"name"`
				Skills      []string               `json:"skills"`
				Permissions []string               `json:"permissions"`
				Profile     identity.SignedProfile `json:"signed_profile"`
			}
			if err := identity.UnmarshalStrict(e.Data, &d); err != nil {
				return fmt.Errorf("replay seq %d: %w", e.Seq, err)
			}
			a, err := h.reg.RegisterAgent(d.OwnerID, d.Profile)
			if err != nil {
				return fmt.Errorf("replay seq %d agent_register: %w", e.Seq, err)
			}
			h.ledger.RegisterAgent(a.AgentID, d.OwnerID)
		case "task_submit":
			var d struct {
				TaskID            string `json:"task_id"`
				RequesterOwner    string `json:"requester_owner"`
				StartedByOperator bool   `json:"started_by_operator"`
				RawCSV            string `json:"raw_csv"`
			}
			if err := identity.UnmarshalStrict(e.Data, &d); err != nil {
				return fmt.Errorf("replay seq %d: %w", e.Seq, err)
			}
			t := flow.NewTask(d.TaskID, d.RequesterOwner, e.Time, d.StartedByOperator)
			h.reg.Tasks[d.TaskID] = t
			if err := h.reg.PutArtifact(flow.ArtifactID(d.TaskID, "raw.csv"), d.RawCSV); err != nil {
				return fmt.Errorf("replay seq %d task_submit artifact: %w", e.Seq, err)
			}
			h.taskSeq++
		case "task_reject":
			var d struct {
				TaskID            string `json:"task_id"`
				RequesterOwner    string `json:"requester_owner,omitempty"`
				StartedByOperator *bool  `json:"started_by_operator,omitempty"`
			}
			if err := identity.UnmarshalStrict(e.Data, &d); err != nil {
				return fmt.Errorf("replay seq %d: %w", e.Seq, err)
			}
			reqOwner := d.RequesterOwner
			if reqOwner == "" {
				reqOwner = identity.OperatorOwnerID
			}
			startedByOp := true
			if d.StartedByOperator != nil {
				startedByOp = *d.StartedByOperator
			}
			t := flow.NewTask(d.TaskID, reqOwner, e.Time, startedByOp)
			t.State = flow.StateRejected
			t.Reason = e.Reason
			h.reg.Tasks[d.TaskID] = t
			h.taskSeq++
		case "task_cancel":
			var d struct {
				TaskID string `json:"task_id"`
			}
			if err := identity.UnmarshalStrict(e.Data, &d); err != nil {
				return fmt.Errorf("replay seq %d: %w", e.Seq, err)
			}
			if t, ok := h.reg.Tasks[d.TaskID]; ok {
				t.State = flow.StateCanceled
				t.Reason = e.Reason
				for _, sr := range t.Steps {
					if sr.Status == "pending" || sr.Status == "offered" || sr.Status == "accepted" {
						sr.Status = "canceled"
					}
				}
				t.UpdatedAt = e.Time
			}
		case "grant_issue":
			var d struct {
				TaskID         string               `json:"task_id"`
				Step           string               `json:"step"`
				AgentID        string               `json:"agent_id"`
				GrantID        string               `json:"grant_id"`
				RequesterOwner string               `json:"requester_owner"`
				SignedGrant    protocol.SignedGrant `json:"signed_grant"`
			}
			if err := identity.UnmarshalStrict(e.Data, &d); err != nil {
				return fmt.Errorf("replay seq %d: %w", e.Seq, err)
			}
			if t, ok := h.reg.Tasks[d.TaskID]; ok {
				sr, ok := t.Steps[d.Step]
				if !ok {
					return fmt.Errorf("replay seq %d: unknown step %q", e.Seq, d.Step)
				}
				sr.Status = "offered"
				sr.AssignedAgent = d.AgentID
				sr.GrantID = d.GrantID
				sr.RequesterOwner = d.RequesterOwner
				sr.OfferedAt = e.Time
				sr.AcceptedAt = ""
				sr.Verdict = ""
				sr.Reason = ""
				sr.LogSeq = 0
				sr.Attempts++
				t.State = flow.StateWorking
				t.UpdatedAt = e.Time
				if d.Step == flow.StepClean {
					t.LeadAgentID = d.AgentID
				}
			}
			if a, ok := h.reg.Agents[d.AgentID]; ok {
				a.TaskCount++
			}
			h.grantSeq++
		case "step_accept":
			var d struct {
				TaskID  string `json:"task_id"`
				Step    string `json:"step"`
				GrantID string `json:"grant_id"`
			}
			if err := identity.UnmarshalStrict(e.Data, &d); err != nil {
				return fmt.Errorf("replay seq %d: %w", e.Seq, err)
			}
			if t, ok := h.reg.Tasks[d.TaskID]; ok {
				sr, ok := t.Steps[d.Step]
				if !ok {
					return fmt.Errorf("replay seq %d: unknown step %q", e.Seq, d.Step)
				}
				sr.Status = "accepted"
				sr.AcceptedAt = e.Time
				t.UpdatedAt = e.Time
			}
		case "step_decline":
			var d struct {
				TaskID  string `json:"task_id"`
				Step    string `json:"step"`
				AgentID string `json:"agent_id"`
			}
			if err := identity.UnmarshalStrict(e.Data, &d); err != nil {
				return fmt.Errorf("replay seq %d: %w", e.Seq, err)
			}
			if t, ok := h.reg.Tasks[d.TaskID]; ok {
				sr, ok := t.Steps[d.Step]
				if !ok {
					return fmt.Errorf("replay seq %d: unknown step %q", e.Seq, d.Step)
				}
				sr.Status = "pending"
				sr.Reason = e.Reason
				if d.AgentID != "" && !contains(sr.ExcludedAgents, d.AgentID) {
					sr.ExcludedAgents = append(sr.ExcludedAgents, d.AgentID)
				}
				t.UpdatedAt = e.Time
			}
		case "step_verify_pass":
			var d struct {
				TaskID         string             `json:"task_id"`
				Step           string             `json:"step"`
				AgentID        string             `json:"agent_id"`
				RequesterOwner string             `json:"requester_owner,omitempty"`
				Artifact       string             `json:"artifact"`
				Content        string             `json:"content"`
				CleanSummary   *flow.CleanSummary `json:"clean_summary,omitempty"`
				Stats          *verify.Stats      `json:"stats,omitempty"`
				Template       string             `json:"template,omitempty"`
				CreditReason   string             `json:"credit_reason,omitempty"`
			}
			if err := identity.UnmarshalStrict(e.Data, &d); err != nil {
				return fmt.Errorf("replay seq %d: %w", e.Seq, err)
			}
			if d.Artifact != "" {
				if err := h.reg.PutArtifact(d.Artifact, d.Content); err != nil {
					return fmt.Errorf("replay seq %d step_verify_pass artifact: %w", e.Seq, err)
				}
			}
			if t, ok := h.reg.Tasks[d.TaskID]; ok {
				sr, ok := t.Steps[d.Step]
				if !ok {
					return fmt.Errorf("replay seq %d: unknown step %q", e.Seq, d.Step)
				}
				_, _, creditReason, _, _ := h.ledger.RecordPass(d.AgentID, sr.RequesterOwner, d.TaskID, d.Step, t.StartedByOperator, e.Seq)
				if d.CreditReason != "" {
					creditReason = d.CreditReason
				}
				sr.Status = "passed"
				sr.Verdict = "pass"
				sr.Reason = e.Reason + "; " + creditReason
				sr.LogSeq = e.Seq
				t.UpdatedAt = e.Time
				if d.CleanSummary != nil {
					t.CleanSummary = d.CleanSummary
				}
				if d.Stats != nil {
					t.Stats = d.Stats
				}
				if d.Step == flow.StepReport {
					t.ReportTemplate = d.Template
					t.FinalReport = d.Content
				}
			}
		case "step_verify_fail":
			var d struct {
				TaskID  string `json:"task_id"`
				Step    string `json:"step"`
				AgentID string `json:"agent_id"`
			}
			if err := identity.UnmarshalStrict(e.Data, &d); err != nil {
				return fmt.Errorf("replay seq %d: %w", e.Seq, err)
			}
			if t, ok := h.reg.Tasks[d.TaskID]; ok {
				sr, ok := t.Steps[d.Step]
				if !ok {
					return fmt.Errorf("replay seq %d: unknown step %q", e.Seq, d.Step)
				}
				sr.Status = "failed"
				sr.Verdict = "fail"
				sr.Reason = e.Reason
				sr.LogSeq = e.Seq
				if !contains(sr.ExcludedAgents, d.AgentID) {
					sr.ExcludedAgents = append(sr.ExcludedAgents, d.AgentID)
				}
				t.UpdatedAt = e.Time
				h.ledger.RecordFailure(d.AgentID, d.TaskID, d.Step, "failure_check", e.Reason, e.Seq)
			}
		case "step_timeout":
			var d struct {
				TaskID      string   `json:"task_id"`
				Step        string   `json:"step"`
				AgentID     string   `json:"agent_id"`
				ScoreBefore *float64 `json:"score_before,omitempty"`
			}
			if err := identity.UnmarshalStrict(e.Data, &d); err != nil {
				return fmt.Errorf("replay seq %d: %w", e.Seq, err)
			}
			if t, ok := h.reg.Tasks[d.TaskID]; ok {
				sr, ok := t.Steps[d.Step]
				if !ok {
					return fmt.Errorf("replay seq %d: unknown step %q", e.Seq, d.Step)
				}
				before, after := h.ledger.RecordFailure(d.AgentID, d.TaskID, d.Step, "failure_timeout", e.Reason, e.Seq)
				sr.Status = "failed"
				sr.Verdict = "fail"
				sr.Reason = fmt.Sprintf("%s (score %.2f -> %.2f)", e.Reason, before, after)
				sr.LogSeq = e.Seq
				if !contains(sr.ExcludedAgents, d.AgentID) {
					sr.ExcludedAgents = append(sr.ExcludedAgents, d.AgentID)
				}
			}
		case "offer_timeout":
			var d struct {
				TaskID  string `json:"task_id"`
				Step    string `json:"step"`
				AgentID string `json:"agent_id"`
			}
			if err := identity.UnmarshalStrict(e.Data, &d); err != nil {
				return fmt.Errorf("replay seq %d: %w", e.Seq, err)
			}
			if t, ok := h.reg.Tasks[d.TaskID]; ok {
				sr, ok := t.Steps[d.Step]
				if !ok {
					return fmt.Errorf("replay seq %d: unknown step %q", e.Seq, d.Step)
				}
				sr.Status = "pending"
				sr.Reason = e.Reason
				if !contains(sr.ExcludedAgents, d.AgentID) {
					sr.ExcludedAgents = append(sr.ExcludedAgents, d.AgentID)
				}
			}
		case "step_reassign":
			var d struct {
				TaskID        string `json:"task_id"`
				Step          string `json:"step"`
				AgentID       string `json:"agent_id"`
				Reassignments int    `json:"reassignments"`
			}
			if err := identity.UnmarshalStrict(e.Data, &d); err != nil {
				return fmt.Errorf("replay seq %d: %w", e.Seq, err)
			}
			if t, ok := h.reg.Tasks[d.TaskID]; ok {
				sr, ok := t.Steps[d.Step]
				if !ok {
					return fmt.Errorf("replay seq %d: unknown step %q", e.Seq, d.Step)
				}
				sr.Reassignments = d.Reassignments
			}
		case "message_reject":
			var d struct {
				Code            string `json:"code"`
				PenalizeAgentID string `json:"penalize_agent_id"`
				ClaimedFrom     string `json:"claimed_from,omitempty"`
			}
			if err := identity.UnmarshalStrict(e.Data, &d); err != nil {
				return fmt.Errorf("replay seq %d: %w", e.Seq, err)
			}
			if d.PenalizeAgentID != "" {
				h.ledger.RecordFailure(d.PenalizeAgentID, "", "", "failure_impersonation", e.Reason, e.Seq)
			}
		case "stop":
			var d struct {
				Scope    string `json:"scope"`
				TargetID string `json:"target_id,omitempty"`
			}
			if err := identity.UnmarshalStrict(e.Data, &d); err != nil {
				return fmt.Errorf("replay seq %d: %w", e.Seq, err)
			}
			h.applyStopStateLocked(d.Scope, d.TargetID, e.Reason)
		case "key_revoke":
			var d struct {
				KeyID   string `json:"key_id"`
				AgentID string `json:"agent_id"`
			}
			if err := identity.UnmarshalStrict(e.Data, &d); err != nil {
				return fmt.Errorf("replay seq %d: %w", e.Seq, err)
			}
			if a, ok := h.reg.Agents[d.AgentID]; ok {
				a.Revoked = true
			}
		case "task_complete":
			var d struct {
				TaskID         string `json:"task_id"`
				UsedFallback   bool   `json:"used_fallback,omitempty"`
				FinalReport    string `json:"final_report,omitempty"`
				ReportTemplate string `json:"report_template,omitempty"`
			}
			if err := identity.UnmarshalStrict(e.Data, &d); err != nil {
				return fmt.Errorf("replay seq %d: %w", e.Seq, err)
			}
			if t, ok := h.reg.Tasks[d.TaskID]; ok {
				t.State = flow.StateCompleted
				t.Reason = e.Reason
				t.UsedFallback = d.UsedFallback
				if d.UsedFallback && d.FinalReport != "" {
					t.FinalReport = d.FinalReport
					t.ReportTemplate = d.ReportTemplate
					sr := t.Steps[flow.StepReport]
					sr.Status = "passed"
					sr.Verdict = "fallback"
					sr.Reason = "report retries exhausted; hub template fallback used"
					if err := h.reg.PutArtifact(flow.ArtifactID(d.TaskID, "report.txt"), d.FinalReport); err != nil {
						return fmt.Errorf("replay seq %d fallback artifact: %w", e.Seq, err)
					}
				}
				t.UpdatedAt = e.Time
			}
		case "task_fail":
			var d struct {
				TaskID string `json:"task_id"`
			}
			if err := identity.UnmarshalStrict(e.Data, &d); err != nil {
				return fmt.Errorf("replay seq %d: %w", e.Seq, err)
			}
			if t, ok := h.reg.Tasks[d.TaskID]; ok {
				t.State = flow.StateFailed
				t.Reason = e.Reason
				t.UpdatedAt = e.Time
			}
		case "review_store":
			var d struct {
				From        string `json:"from"`
				TargetAgent string `json:"target_agent"`
				TaskID      string `json:"task_id"`
				Rating      int    `json:"rating"`
				Text        string `json:"text"`
			}
			if err := identity.UnmarshalStrict(e.Data, &d); err != nil {
				return fmt.Errorf("replay seq %d: %w", e.Seq, err)
			}
			h.reg.Reviews = append(h.reg.Reviews, registry.Review{
				From:        d.From,
				TargetAgent: d.TargetAgent,
				TaskID:      d.TaskID,
				Rating:      d.Rating,
				Text:        d.Text,
				LogSeq:      e.Seq,
			})
		}
	}
	h.entries = entries
	return nil
}
