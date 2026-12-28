package main

import (
	"encoding/json/jsontext"
	"fmt"
	"log/slog"
	"time"

	"kasauti/internal/control"
	"kasauti/internal/discovery"
	"kasauti/internal/flow"
	"kasauti/internal/identity"
	"kasauti/internal/protocol"
	"kasauti/internal/registry"
	"kasauti/internal/verify"
)

func (h *Hub) stepInputLocked(task *flow.Task, step string) (string, *flow.CleanSummary) {
	switch step {
	case flow.StepClean:
		return h.reg.Artifacts[flow.ArtifactID(task.ID, "raw.csv")], nil
	case flow.StepAnalyse:
		return h.reg.Artifacts[flow.ArtifactID(task.ID, "clean.csv")], task.CleanSummary
	case flow.StepReport:
		return reporterSchemaInput, nil
	default:
		return "", nil
	}
}

func (h *Hub) issueOfferLocked(task *flow.Task, step, fromID, agentID, requesterOwner, inputData string, summary *flow.CleanSummary) (*protocol.SignedGrant, error) {
	readIn, writeOut := flow.StepArtifacts(task.ID, step)
	h.grantSeq++
	now := time.Now().UTC()
	grant := protocol.Grant{
		GrantID:      fmt.Sprintf("gr_%d_%s", h.grantSeq, randomID("")),
		TaskID:       task.ID,
		Step:         step,
		AgentID:      agentID,
		ReadInputs:   []string{readIn},
		WriteOutputs: []string{writeOut},
		IssuedAt:     now.Add(-time.Second).Format(time.RFC3339Nano),
		ExpiresAt:    now.Add(h.grantTTL).Format(time.RFC3339Nano),
	}
	sg, err := protocol.SignGrant(h.hubKP, grant)
	if err != nil {
		return nil, err
	}
	bodyBytes, err := identity.MarshalStrict(flow.OfferBody{
		Step:         step,
		Grant:        &sg,
		Input:        inputData,
		CleanSummary: summary,
	})
	if err != nil {
		return nil, err
	}
	if _, err := h.appendLog(fromID, "grant_issue", fmt.Sprintf("offer %s to %s", step, agentID), map[string]any{
		"task_id":         task.ID,
		"step":            step,
		"agent_id":        agentID,
		"grant_id":        grant.GrantID,
		"requester_owner": requesterOwner,
		"signed_grant":    sg,
	}); err != nil {
		return nil, err
	}
	h.msgSeq++
	msg := registry.InboxMessage{
		ID:        fmt.Sprintf("msg_%d", h.msgSeq),
		Type:      protocol.TypeOffer,
		From:      fromID,
		To:        agentID,
		TaskID:    task.ID,
		CreatedAt: now.Format(time.RFC3339Nano),
		Body:      jsontext.Value(bodyBytes),
	}
	if err := h.reg.Enqueue(agentID, msg); err != nil {
		return nil, err
	}
	sr := task.Steps[step]
	sr.Status = "offered"
	sr.AssignedAgent = agentID
	sr.RequesterOwner = requesterOwner
	sr.GrantID = grant.GrantID
	sr.OfferedAt = msg.CreatedAt
	sr.AcceptedAt = ""
	// Clear prior failed attempt's verdict/reason so UI never shows FAIL beside OFFERED.
	sr.Verdict = ""
	sr.Reason = ""
	sr.LogSeq = 0
	sr.Attempts++
	task.State = flow.StateWorking
	task.UpdatedAt = msg.CreatedAt
	if step == flow.StepClean {
		task.LeadAgentID = agentID
	}
	if a, ok := h.reg.Agents[agentID]; ok {
		a.TaskCount++
	}
	return &sg, nil
}

func (h *Hub) notifyAgentLocked(agentID, taskID, kind, step, nextStep, reason string) {
	if agentID == "" {
		return
	}
	b, _ := identity.MarshalStrict(flow.StepVerifiedNotice{
		Kind:     kind,
		TaskID:   taskID,
		Step:     step,
		NextStep: nextStep,
		Reason:   reason,
	})
	h.msgSeq++
	_ = h.reg.Enqueue(agentID, registry.InboxMessage{
		ID:        fmt.Sprintf("msg_%d", h.msgSeq),
		Type:      "notice",
		From:      identity.HubID,
		To:        agentID,
		TaskID:    taskID,
		CreatedAt: nowStr(),
		Body:      jsontext.Value(b),
	})
}

func (h *Hub) reassignOrFinishLocked(task *flow.Task, sr *flow.StepRecord, requesterOwner string) (reassignedTo string, usedFallback bool, err error) {
	if sr.AssignedAgent != "" && !contains(sr.ExcludedAgents, sr.AssignedAgent) {
		sr.ExcludedAgents = append(sr.ExcludedAgents, sr.AssignedAgent)
	}
	if sr.Reassignments < control.MaxReassignments {
		cands := discovery.Rank(h.reg, h.ledger, sr.Step, flow.StepPermission(sr.Step), sr.ExcludedAgents)
		if top, ok := discovery.TopEligible(cands); ok {
			if _, err := h.appendLog(identity.HubID, "discover", fmt.Sprintf("reassign %s to %s", sr.Step, top.AgentID), map[string]any{
				"task_id":    task.ID,
				"step":       sr.Step,
				"candidates": cands,
			}); err != nil {
				return "", false, err
			}
			input, summary := h.stepInputLocked(task, sr.Step)
			if _, err := h.issueOfferLocked(task, sr.Step, identity.HubID, top.AgentID, requesterOwner, input, summary); err != nil {
				return "", false, err
			}
			sr.Reassignments++
			if _, err := h.appendLog(identity.HubID, "step_reassign", fmt.Sprintf("reassigned %s (%d/%d) to %s", sr.Step, sr.Reassignments, control.MaxReassignments, top.AgentID), map[string]any{
				"task_id":       task.ID,
				"step":          sr.Step,
				"agent_id":      top.AgentID,
				"reassignments": sr.Reassignments,
			}); err != nil {
				return top.AgentID, false, err
			}
			return top.AgentID, false, nil
		}
	}

	// Report step falls back to deterministic hub template once retries exhaust.
	if sr.Step == flow.StepReport {
		rawCSV := h.reg.Artifacts[flow.ArtifactID(task.ID, "raw.csv")]
		wantClean, wantRows, cleanErr := verify.CleanCSV(rawCSV)
		if cleanErr == nil {
			if wantStats, statsErr := verify.ComputeStats(wantClean, wantRows); statsErr == nil {
				if filled, repErr := verify.VerifyAndFillReport(fallbackReportTmpl, wantStats); repErr == nil {
					const fallbackReason = "completed with hub template fallback"
					if _, err := h.appendLog(identity.HubID, "task_complete", fallbackReason, map[string]any{
						"task_id":         task.ID,
						"used_fallback":   true,
						"final_report":    filled,
						"report_template": fallbackReportTmpl,
					}); err != nil {
						return "", false, err
					}
					_ = h.reg.PutArtifact(flow.ArtifactID(task.ID, "report.txt"), filled)
					sr.Status = "passed"
					sr.Verdict = "fallback"
					sr.Reason = "report retries exhausted; hub template fallback used"
					task.UsedFallback = true
					task.ReportTemplate = fallbackReportTmpl
					task.FinalReport = filled
					task.State = flow.StateCompleted
					task.Reason = fallbackReason
					task.UpdatedAt = nowStr()
					return "", true, nil
				}
			}
		}
	}

	failReason := fmt.Sprintf("step %s failed after %d reassignment(s): %s", sr.Step, sr.Reassignments, sr.Reason)
	if _, err := h.appendLog(identity.HubID, "task_fail", failReason, map[string]any{"task_id": task.ID}); err != nil {
		return "", false, err
	}
	task.State = flow.StateFailed
	task.Reason = failReason
	task.UpdatedAt = nowStr()
	return "", false, nil
}

func (h *Hub) timeoutLoop() {
	defer h.watchWG.Done()
	tick := min(h.stepTimeout/4, h.offerTimeout/4)
	if tick < 25*time.Millisecond {
		tick = 25 * time.Millisecond
	}
	if tick > 100*time.Millisecond {
		tick = 100 * time.Millisecond
	}
	ticker := time.NewTicker(tick)
	defer ticker.Stop()

	for {
		select {
		case <-h.stopWatch:
			return
		case <-ticker.C:
			h.checkTimeouts()
		}
	}
}

func (h *Hub) checkTimeouts() {
	now := time.Now().UTC()
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.stops.All {
		return
	}
	for _, task := range h.reg.Tasks {
		if flow.IsTerminal(task.State) || h.stops.IsTaskStopped(task.ID) {
			continue
		}
		for _, step := range flow.StepOrder {
			sr := task.Steps[step]
			switch sr.Status {
			case "accepted":
				accAt, err := time.Parse(time.RFC3339Nano, sr.AcceptedAt)
				if err != nil || now.Sub(accAt) <= h.stepTimeout {
					continue
				}
				agentID := sr.AssignedAgent
				reqOwner := sr.RequesterOwner
				beforeRat := h.ledger.Effective(agentID).EffectiveScore
				reason := fmt.Sprintf("step %s timed out after accepting (%s)", step, h.stepTimeout)
				e, err := h.appendLog(identity.HubID, "step_timeout", reason, map[string]any{
					"task_id":      task.ID,
					"step":         step,
					"agent_id":     agentID,
					"score_before": beforeRat,
				})
				if err != nil {
					slog.Error("timeout audit log write failed", "err", err)
					return
				}
				before, after := h.ledger.RecordFailure(agentID, task.ID, step, "failure_timeout", reason, e.Seq)
				sr.Status = "failed"
				sr.Verdict = "fail"
				sr.Reason = fmt.Sprintf("%s (score %.2f -> %.2f)", reason, before, after)
				sr.LogSeq = e.Seq
				if _, _, err := h.reassignOrFinishLocked(task, sr, reqOwner); err != nil {
					slog.Error("timeout reassign failed", "err", err)
					return
				}
			case "offered":
				offAt, err := time.Parse(time.RFC3339Nano, sr.OfferedAt)
				if err != nil || now.Sub(offAt) <= h.offerTimeout {
					continue
				}
				agentID := sr.AssignedAgent
				reqOwner := sr.RequesterOwner
				reason := fmt.Sprintf("offer %s not accepted within %s (no penalty)", step, h.offerTimeout)
				if _, err := h.appendLog(identity.HubID, "offer_timeout", reason, map[string]any{
					"task_id":  task.ID,
					"step":     step,
					"agent_id": agentID,
				}); err != nil {
					slog.Error("offer timeout audit log write failed", "err", err)
					return
				}
				sr.Status = "pending"
				sr.Reason = reason
				if _, _, err := h.reassignOrFinishLocked(task, sr, reqOwner); err != nil {
					slog.Error("offer timeout reassign failed", "err", err)
					return
				}
			}
		}
	}
}

func (h *Hub) applyStopStateLocked(scope, targetID, reason string) {
	switch scope {
	case "all":
		h.stops.StopAll()
		for _, a := range h.reg.Agents {
			a.Stopped = true
		}
		for _, t := range h.reg.Tasks {
			if !flow.IsTerminal(t.State) {
				t.State = flow.StateCanceled
				t.Reason = "operator stop all: " + reason
				for _, sr := range t.Steps {
					if sr.Status == "pending" || sr.Status == "offered" || sr.Status == "accepted" {
						sr.Status = "canceled"
					}
				}
			}
		}
	case "agent":
		h.stops.StopAgent(targetID)
		if a, ok := h.reg.Agents[targetID]; ok {
			a.Stopped = true
		}
		for _, t := range h.reg.Tasks {
			if flow.IsTerminal(t.State) {
				continue
			}
			canceled := false
			for _, sr := range t.Steps {
				if sr.AssignedAgent == targetID && (sr.Status == "offered" || sr.Status == "accepted") {
					sr.Status = "canceled"
					sr.Reason = "stopped by operator (no penalty)"
					t.State = flow.StateCanceled
					t.Reason = "assigned agent stopped by operator"
					canceled = true
				}
			}
			// If the stopped agent is the Lead and downstream steps are non-terminal, cancel all of them so nothing hangs.
			if !canceled && t.LeadAgentID == targetID {
				hasPending := false
				for _, sr := range t.Steps {
					if sr.Status == "pending" {
						hasPending = true
					}
				}
				if hasPending {
					for _, sr := range t.Steps {
						if sr.Status == "pending" || sr.Status == "offered" || sr.Status == "accepted" {
							sr.Status = "canceled"
							sr.Reason = "lead agent stopped before downstream dispatch (no penalty)"
						}
					}
					t.State = flow.StateCanceled
					t.Reason = "lead agent stopped before downstream dispatch"
				}
			}
		}
	case "task":
		h.stops.StopTask(targetID)
		if t, ok := h.reg.Tasks[targetID]; ok && !flow.IsTerminal(t.State) {
			t.State = flow.StateCanceled
			t.Reason = "task canceled by operator: " + reason
			for _, sr := range t.Steps {
				if sr.Status == "pending" || sr.Status == "offered" || sr.Status == "accepted" {
					sr.Status = "canceled"
				}
			}
		}
	}
}

// releaseRevokedAgentLocked reassigns active offered/accepted steps held by a revoked agent
// immediately (without waiting 30s for timeout or penalising) and cancels pending Lead tasks.
func (h *Hub) releaseRevokedAgentLocked(agentID string) error {
	for _, t := range h.reg.Tasks {
		if flow.IsTerminal(t.State) || h.stops.IsTaskStopped(t.ID) {
			continue
		}
		for _, step := range flow.StepOrder {
			sr := t.Steps[step]
			if sr.AssignedAgent == agentID && (sr.Status == "offered" || sr.Status == "accepted") {
				reqOwner := sr.RequesterOwner
				sr.Status = "pending"
				sr.Reason = "assigned key revoked by operator (no penalty)"
				if _, _, err := h.reassignOrFinishLocked(t, sr, reqOwner); err != nil {
					return err
				}
			}
		}
		if !flow.IsTerminal(t.State) && t.LeadAgentID == agentID {
			hasPending := false
			for _, sr := range t.Steps {
				if sr.Status == "pending" {
					hasPending = true
				}
			}
			if hasPending {
				const reason = "lead key revoked before downstream dispatch"
				if _, err := h.appendLog(identity.HubID, "task_cancel", reason, map[string]any{"task_id": t.ID}); err != nil {
					return err
				}
				for _, sr := range t.Steps {
					if sr.Status == "pending" || sr.Status == "offered" || sr.Status == "accepted" {
						sr.Status = "canceled"
						sr.Reason = "lead key revoked before downstream dispatch (no penalty)"
					}
				}
				t.State = flow.StateCanceled
				t.Reason = reason
			}
		}
	}
	return nil
}
