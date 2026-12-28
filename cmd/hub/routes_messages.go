package main

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"kasauti/internal/discovery"
	"kasauti/internal/flow"
	"kasauti/internal/identity"
	"kasauti/internal/protocol"
	"kasauti/internal/registry"
	"kasauti/internal/verify"
)

// handleVerifyError rate-limits impersonation penalties/logs and records the real signer
// as audit log Actor (never the claimed victim).
func (h *Hub) handleVerifyError(w http.ResponseWriter, err error, limited bool) {
	if limited {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "invalid-signature scan rate limit exceeded", "code": "rate_limited"})
		return
	}
	var ve *protocol.VerifyError
	if !errors.As(err, &ve) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if ve.PenalizeAgentID != "" && !h.agentLimiter.Allow(ve.PenalizeAgentID, time.Now().UTC()) {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "impersonation rejection rate limit exceeded", "code": "rate_limited"})
		return
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	var before, after float64
	actor := ve.ClaimedFrom
	if ve.PenalizeAgentID != "" {
		actor = ve.PenalizeAgentID
	}
	e, logErr := h.appendLog(actor, "message_reject", ve.Message, map[string]any{
		"code":              ve.Code,
		"penalize_agent_id": ve.PenalizeAgentID,
		"claimed_from":      ve.ClaimedFrom,
	})
	if logErr != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": logErr.Error()})
		return
	}
	if ve.PenalizeAgentID != "" {
		before, after = h.ledger.RecordFailure(ve.PenalizeAgentID, "", "", "failure_impersonation", ve.Message, e.Seq)
	}
	status := http.StatusUnauthorized
	if ve.Code == protocol.CodeStoppedSender {
		status = http.StatusForbidden
	}
	writeJSON(w, status, map[string]any{
		"error":        ve.Message,
		"code":         ve.Code,
		"penalized":    ve.PenalizeAgentID,
		"score_before": before,
		"score_after":  after,
	})
}

func (h *Hub) handlePostMessage(w http.ResponseWriter, r *http.Request) {
	var env protocol.Envelope
	if !readStrictJSONOrError(w, r, &env) {
		return
	}

	h.mu.Lock()
	snap := h.reg.SnapshotKeys()
	h.mu.Unlock()

	ip := remoteHost(r)
	limitedDir := &limitedKeySnapshot{
		base:  snap,
		allow: func() bool { return h.badSigLimiter.Allow(ip, time.Now().UTC()) },
	}
	p, _, err := protocol.VerifyEnvelope(env, protocol.VerifyOptions{
		Dir:    limitedDir,
		Nonces: h.nonces,
	})
	if err != nil {
		h.handleVerifyError(w, err, limitedDir.limited)
		return
	}

	// Enforce 20 msg/s per verified agent.
	if !h.agentLimiter.Allow(p.From, time.Now().UTC()) {
		h.mu.Lock()
		_, _ = h.appendLog(p.From, "rate_limit", "agent exceeded 20 messages per second", map[string]any{"agent_id": p.From})
		h.mu.Unlock()
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "rate limit exceeded (20 msg/s per agent)", "code": "rate_limited"})
		return
	}

	// Re-check revoke and stop atomically inside the SAME mutex that commits any result.
	h.mu.Lock()
	defer h.mu.Unlock()

	sender, ok := h.reg.Agents[p.From]
	if !ok || sender.Revoked {
		_, _ = h.appendLog(p.From, "message_reject", "key revoked or unknown", map[string]any{"code": protocol.CodeRevokedKey, "penalize_agent_id": ""})
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "key revoked or unknown", "code": protocol.CodeRevokedKey})
		return
	}
	if h.stops.IsAgentStopped(p.From) || sender.Stopped {
		_, _ = h.appendLog(p.From, "message_reject", "sender agent is stopped", map[string]any{"code": protocol.CodeStoppedSender, "penalize_agent_id": ""})
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "sender agent is stopped", "code": protocol.CodeStoppedSender})
		return
	}
	if owner := h.reg.Owners[sender.OwnerID]; owner == nil || !owner.Approved {
		_, _ = h.appendLog(p.From, "message_reject", "sender owner is not approved", map[string]any{"code": "owner_not_approved", "penalize_agent_id": ""})
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "sender owner is not approved", "code": "owner_not_approved"})
		return
	}

	switch p.Type {
	case protocol.TypeOffer:
		h.processOfferLocked(w, p)
	case protocol.TypeAccept:
		h.processAcceptLocked(w, p)
	case protocol.TypeDecline:
		h.processDeclineLocked(w, p)
	case protocol.TypeResult:
		h.processResultLocked(w, p)
	case protocol.TypeReview:
		h.processReviewLocked(w, p)
	case protocol.TypePeerTask:
		h.processPeerTaskLocked(w, p)
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unsupported message type for POST /messages"})
	}
}

func (h *Hub) processPeerTaskLocked(w http.ResponseWriter, p protocol.Payload) {
	if p.To != identity.HubID {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "peer_task must be addressed to hub", "code": protocol.CodeWrongRecipient})
		return
	}
	var req struct {
		CSV string `json:"csv"`
	}
	if err := identity.UnmarshalStrict(p.Body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid peer_task body"})
		return
	}
	sender := h.reg.Agents[p.From]
	nextSeq := h.taskSeq + 1
	taskID := fmt.Sprintf("task_%d_%s", nextSeq, randomID(""))
	if _, _, err := verify.CleanCSV(req.CSV); err != nil {
		if _, logErr := h.appendLog(p.From, "task_reject", err.Error(), map[string]any{
			"task_id":             taskID,
			"requester_owner":     sender.OwnerID,
			"started_by_operator": false,
		}); logErr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": logErr.Error()})
			return
		}
		h.taskSeq = nextSeq
		t := flow.NewTask(taskID, sender.OwnerID, nowStr(), false)
		t.State = flow.StateRejected
		t.Reason = err.Error()
		h.reg.Tasks[taskID] = t
		writeJSON(w, http.StatusBadRequest, *t)
		return
	}
	cands := discovery.Rank(h.reg, h.ledger, flow.StepClean, flow.PermClean, nil)
	top, ok := discovery.TopEligible(cands)
	if !ok {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "no eligible approved clean agent"})
		return
	}
	// StartedByOperator is strictly false -> rooted credit awards +0 on every pass.
	if _, err := h.appendLog(p.From, "task_submit", "peer-created task (not operator-rooted; passes earn +0)", map[string]any{
		"task_id":             taskID,
		"requester_owner":     sender.OwnerID,
		"started_by_operator": false,
		"raw_csv":             req.CSV,
	}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if _, err := h.appendLog(identity.HubID, "discover", fmt.Sprintf("selected %s for clean", top.AgentID), map[string]any{
		"task_id":    taskID,
		"step":       flow.StepClean,
		"candidates": cands,
	}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	h.taskSeq = nextSeq
	t := flow.NewTask(taskID, sender.OwnerID, nowStr(), false)
	h.reg.Tasks[taskID] = t
	_ = h.reg.PutArtifact(flow.ArtifactID(taskID, "raw.csv"), req.CSV)
	if _, err := h.issueOfferLocked(t, flow.StepClean, p.From, top.AgentID, sender.OwnerID, req.CSV, nil); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, *t)
}

func (h *Hub) processOfferLocked(w http.ResponseWriter, p protocol.Payload) {
	var body flow.OfferBody
	if err := identity.UnmarshalStrict(p.Body, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid offer body"})
		return
	}
	task, ok := h.reg.Tasks[p.TaskID]
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "unknown task"})
		return
	}
	if h.stops.IsTaskStopped(task.ID) || flow.IsTerminal(task.State) {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "task is stopped or terminal"})
		return
	}
	if p.From != task.LeadAgentID {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "only task lead may offer downstream steps"})
		return
	}
	if body.Step != flow.StepAnalyse && body.Step != flow.StepReport {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid downstream step"})
		return
	}
	sr := task.Steps[body.Step]
	if sr.Status != "pending" {
		writeJSON(w, http.StatusConflict, map[string]any{"error": fmt.Sprintf("step %s is %s", body.Step, sr.Status)})
		return
	}
	prevStep := flow.StepClean
	if body.Step == flow.StepReport {
		prevStep = flow.StepAnalyse
	}
	if task.Steps[prevStep].Status != "passed" {
		writeJSON(w, http.StatusConflict, map[string]any{"error": fmt.Sprintf("previous step %s has not passed", prevStep)})
		return
	}

	cands := discovery.Rank(h.reg, h.ledger, body.Step, flow.StepPermission(body.Step), sr.ExcludedAgents)
	top, found := discovery.TopEligible(cands)
	if _, err := h.appendLog(p.From, "discover", fmt.Sprintf("ranked candidates for %s", body.Step), map[string]any{
		"task_id":    task.ID,
		"step":       body.Step,
		"candidates": cands,
	}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if !found {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "no eligible agent", "candidates": cands})
		return
	}
	if p.To != top.AgentID {
		_, _ = h.appendLog(identity.HubID, "offer_reject", "offer must go to top-ranked candidate", map[string]any{
			"task_id":  task.ID,
			"step":     body.Step,
			"offered":  p.To,
			"expected": top.AgentID,
		})
		writeJSON(w, http.StatusConflict, map[string]any{"error": "offer must go to top-ranked agent", "expected": top.AgentID, "candidates": cands})
		return
	}
	sender := h.reg.Agents[p.From]
	input, summary := h.stepInputLocked(task, body.Step)
	sg, err := h.issueOfferLocked(task, body.Step, p.From, top.AgentID, sender.OwnerID, input, summary)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "offered", "to": top.AgentID, "grant": sg})
}

func (h *Hub) processAcceptLocked(w http.ResponseWriter, p protocol.Payload) {
	if p.To != identity.HubID {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "accept must be addressed to hub", "code": protocol.CodeWrongRecipient})
		return
	}
	var body flow.AcceptBody
	if err := identity.UnmarshalStrict(p.Body, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid accept body"})
		return
	}
	task, ok := h.reg.Tasks[p.TaskID]
	if !ok || h.stops.IsTaskStopped(task.ID) || flow.IsTerminal(task.State) {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "task unavailable or stopped"})
		return
	}
	readIn, writeOut := flow.StepArtifacts(task.ID, body.Step)
	g, err := protocol.VerifyGrant(body.Grant, h.hubKP.PublicKey, task.ID, body.Step, p.From, readIn, writeOut, time.Now().UTC())
	if err != nil {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": err.Error()})
		return
	}
	sr, ok := task.Steps[body.Step]
	if !ok || sr.AssignedAgent != p.From || sr.GrantID != g.GrantID || sr.Status != "offered" {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "step offer mismatch"})
		return
	}
	e, err := h.appendLog(p.From, "step_accept", "agent accepted offer", map[string]any{
		"task_id":  task.ID,
		"step":     body.Step,
		"grant_id": g.GrantID,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	sr.Status = "accepted"
	sr.AcceptedAt = e.Time
	task.UpdatedAt = e.Time
	writeJSON(w, http.StatusOK, map[string]any{"status": "accepted"})
}

func (h *Hub) processDeclineLocked(w http.ResponseWriter, p protocol.Payload) {
	if p.To != identity.HubID {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "decline must be addressed to hub", "code": protocol.CodeWrongRecipient})
		return
	}
	var body flow.DeclineBody
	if err := identity.UnmarshalStrict(p.Body, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid decline body"})
		return
	}
	task, ok := h.reg.Tasks[p.TaskID]
	if !ok || h.stops.IsTaskStopped(task.ID) || flow.IsTerminal(task.State) {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "task unavailable or stopped"})
		return
	}
	sr, ok := task.Steps[body.Step]
	if !ok || sr.AssignedAgent != p.From || sr.Status != "offered" {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "only the agent holding the active offer may decline it"})
		return
	}
	if _, err := h.appendLog(p.From, "step_decline", body.Reason, map[string]any{
		"task_id":  p.TaskID,
		"step":     body.Step,
		"agent_id": p.From,
	}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	reqOwner := sr.RequesterOwner
	sr.Status = "pending"
	sr.Reason = body.Reason
	reassignedTo, usedFallback, err := h.reassignOrFinishLocked(task, sr, reqOwner)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "declined", "reassigned_to": reassignedTo, "used_fallback": usedFallback})
}

func (h *Hub) processResultLocked(w http.ResponseWriter, p protocol.Payload) {
	if p.To != identity.HubID {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "result must be addressed to hub", "code": protocol.CodeWrongRecipient})
		return
	}
	var body flow.ResultBody
	if err := identity.UnmarshalStrict(p.Body, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid result body"})
		return
	}
	task, ok := h.reg.Tasks[p.TaskID]
	if !ok || h.stops.IsTaskStopped(task.ID) || flow.IsTerminal(task.State) {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "task unavailable or stopped"})
		return
	}
	readIn, writeOut := flow.StepArtifacts(task.ID, body.Step)
	g, err := protocol.VerifyGrant(body.Grant, h.hubKP.PublicKey, task.ID, body.Step, p.From, readIn, writeOut, time.Now().UTC())
	if err != nil {
		_, _ = h.appendLog(identity.HubID, "grant_reject", err.Error(), map[string]any{
			"task_id":  task.ID,
			"step":     body.Step,
			"agent_id": p.From,
		})
		writeJSON(w, http.StatusForbidden, map[string]any{"error": err.Error()})
		return
	}
	sr, ok := task.Steps[body.Step]
	if !ok || sr.AssignedAgent != p.From || sr.GrantID != g.GrantID || sr.Status != "accepted" {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "result does not match accepted offer"})
		return
	}

	rawCSV := h.reg.Artifacts[flow.ArtifactID(task.ID, "raw.csv")]
	wantClean, wantRows, err := verify.CleanCSV(rawCSV)
	if err != nil {
		// Never penalise a worker for an unparseable task CSV owned by the requester.
		failReason := "hub failed to parse task raw CSV (no worker penalty): " + err.Error()
		if _, logErr := h.appendLog(identity.HubID, "task_fail", failReason, map[string]any{"task_id": task.ID}); logErr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": logErr.Error()})
			return
		}
		task.State = flow.StateFailed
		task.Reason = failReason
		task.UpdatedAt = nowStr()
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": failReason, "penalized": ""})
		return
	}

	switch body.Step {
	case flow.StepClean:
		if body.CleanResult == nil {
			h.failStepLocked(w, task, sr, "missing clean_result")
			return
		}
		if err := verify.CompareCleanResults(*body.CleanResult, wantClean); err != nil {
			h.failStepLocked(w, task, sr, err.Error())
			return
		}
		summary := &flow.CleanSummary{
			RowsIn:          wantClean.RowsIn,
			Kept:            wantClean.Kept,
			DroppedTotal:    wantClean.DroppedTotal,
			DroppedByReason: wantClean.DroppedByReason,
		}
		before := h.ledger.Effective(p.From).EffectiveScore
		_, _, previewReason := h.ledger.PreviewPassCredit(p.From, sr.RequesterOwner, task.StartedByOperator)
		e, err := h.appendLog(identity.HubID, "step_verify_pass", "clean rows reconciled exactly", map[string]any{
			"task_id":         task.ID,
			"step":            flow.StepClean,
			"agent_id":        p.From,
			"requester_owner": sr.RequesterOwner,
			"artifact":        writeOut,
			"content":         wantClean.CleanCSV,
			"clean_summary":   summary,
			"credit_reason":   previewReason,
		})
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		_ = h.reg.PutArtifact(writeOut, wantClean.CleanCSV)
		credited, kind, creditReason, _, after := h.ledger.RecordPass(p.From, sr.RequesterOwner, task.ID, flow.StepClean, task.StartedByOperator, e.Seq)
		sr.Status = "passed"
		sr.Verdict = "pass"
		sr.Reason = e.Reason + "; " + creditReason
		sr.LogSeq = e.Seq
		task.CleanSummary = summary
		task.State = flow.StateWorking
		task.UpdatedAt = e.Time
		h.notifyAgentLocked(task.LeadAgentID, task.ID, "step_verified", flow.StepClean, flow.StepAnalyse, "")
		writeJSON(w, http.StatusOK, map[string]any{"verdict": "pass", "credited": credited, "credit_kind": kind, "score_before": before, "score_after": after, "log_seq": e.Seq})

	case flow.StepAnalyse:
		if body.Stats == nil {
			h.failStepLocked(w, task, sr, "missing stats")
			return
		}
		wantStats, err := verify.ComputeStats(wantClean, wantRows)
		if err != nil {
			h.failStepLocked(w, task, sr, err.Error())
			return
		}
		if err := verify.CompareStats(*body.Stats, wantStats); err != nil {
			h.failStepLocked(w, task, sr, err.Error())
			return
		}
		statsJSON, _ := identity.MarshalStrict(wantStats)
		before := h.ledger.Effective(p.From).EffectiveScore
		_, _, previewReason := h.ledger.PreviewPassCredit(p.From, sr.RequesterOwner, task.StartedByOperator)
		e, err := h.appendLog(identity.HubID, "step_verify_pass", "stats matched hub recomputation exactly", map[string]any{
			"task_id":         task.ID,
			"step":            flow.StepAnalyse,
			"agent_id":        p.From,
			"requester_owner": sr.RequesterOwner,
			"artifact":        writeOut,
			"content":         string(statsJSON),
			"stats":           wantStats,
			"credit_reason":   previewReason,
		})
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		_ = h.reg.PutArtifact(writeOut, string(statsJSON))
		credited, kind, creditReason, _, after := h.ledger.RecordPass(p.From, sr.RequesterOwner, task.ID, flow.StepAnalyse, task.StartedByOperator, e.Seq)
		sr.Status = "passed"
		sr.Verdict = "pass"
		sr.Reason = e.Reason + "; " + creditReason
		sr.LogSeq = e.Seq
		task.Stats = &wantStats
		task.State = flow.StateWorking
		task.UpdatedAt = e.Time
		h.notifyAgentLocked(task.LeadAgentID, task.ID, "step_verified", flow.StepAnalyse, flow.StepReport, "")
		writeJSON(w, http.StatusOK, map[string]any{"verdict": "pass", "credited": credited, "credit_kind": kind, "score_before": before, "score_after": after, "log_seq": e.Seq})

	case flow.StepReport:
		wantStats, err := verify.ComputeStats(wantClean, wantRows)
		if err != nil {
			h.failStepLocked(w, task, sr, err.Error())
			return
		}
		filled, err := verify.VerifyAndFillReport(body.ReportTemplate, wantStats)
		if err != nil {
			h.failStepLocked(w, task, sr, err.Error())
			return
		}
		before := h.ledger.Effective(p.From).EffectiveScore
		_, _, previewReason := h.ledger.PreviewPassCredit(p.From, sr.RequesterOwner, task.StartedByOperator)
		e, err := h.appendLog(identity.HubID, "step_verify_pass", "report placeholders verified and filled by hub", map[string]any{
			"task_id":         task.ID,
			"step":            flow.StepReport,
			"agent_id":        p.From,
			"requester_owner": sr.RequesterOwner,
			"artifact":        writeOut,
			"content":         filled,
			"template":        body.ReportTemplate,
			"credit_reason":   previewReason,
		})
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		if _, err := h.appendLog(identity.HubID, "task_complete", "all three steps verified", map[string]any{
			"task_id":       task.ID,
			"used_fallback": false,
			"final_report":  filled,
		}); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		_ = h.reg.PutArtifact(writeOut, filled)
		credited, kind, creditReason, _, after := h.ledger.RecordPass(p.From, sr.RequesterOwner, task.ID, flow.StepReport, task.StartedByOperator, e.Seq)
		sr.Status = "passed"
		sr.Verdict = "pass"
		sr.Reason = e.Reason + "; " + creditReason
		sr.LogSeq = e.Seq
		task.ReportTemplate = body.ReportTemplate
		task.FinalReport = filled
		task.State = flow.StateCompleted
		task.Reason = "all steps verified"
		task.UpdatedAt = e.Time
		writeJSON(w, http.StatusOK, map[string]any{"verdict": "pass", "report": filled, "credited": credited, "credit_kind": kind, "score_before": before, "score_after": after, "log_seq": e.Seq})
	}
}

func (h *Hub) failStepLocked(w http.ResponseWriter, task *flow.Task, sr *flow.StepRecord, reason string) {
	agentID := sr.AssignedAgent
	reqOwner := sr.RequesterOwner
	before := h.ledger.Effective(agentID).EffectiveScore
	e, err := h.appendLog(identity.HubID, "step_verify_fail", reason, map[string]any{
		"task_id":  task.ID,
		"step":     sr.Step,
		"agent_id": agentID,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	_, after := h.ledger.RecordFailure(agentID, task.ID, sr.Step, "failure_check", reason, e.Seq)
	sr.Status = "failed"
	sr.Verdict = "fail"
	sr.Reason = reason
	sr.LogSeq = e.Seq
	reassignedTo, usedFallback, err := h.reassignOrFinishLocked(task, sr, reqOwner)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
		"verdict":       "fail",
		"reason":        reason,
		"score_before":  before,
		"score_after":   after,
		"reassigned_to": reassignedTo,
		"used_fallback": usedFallback,
		"log_seq":       e.Seq,
	})
}

func (h *Hub) processReviewLocked(w http.ResponseWriter, p protocol.Payload) {
	if p.To != identity.HubID {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "review must be addressed to hub", "code": protocol.CodeWrongRecipient})
		return
	}
	var body flow.ReviewBody
	if err := identity.UnmarshalStrict(p.Body, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid review body"})
		return
	}
	if strings.TrimSpace(body.TargetAgent) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "review target_agent is required"})
		return
	}
	if _, ok := h.reg.Agents[body.TargetAgent]; !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "unknown review target_agent"})
		return
	}
	if body.Rating < 1 || body.Rating > 5 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "review rating must be 1..5"})
		return
	}
	if len(body.Text) > 500 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "review text exceeds 500 bytes"})
		return
	}
	if identity.HasControlChar(body.Text) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "review text contains control characters"})
		return
	}
	e, err := h.appendLog(p.From, "review_store", "text review stored (worth zero reputation)", map[string]any{
		"from":         p.From,
		"target_agent": body.TargetAgent,
		"task_id":      p.TaskID,
		"rating":       body.Rating,
		"text":         body.Text,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	h.reg.Reviews = append(h.reg.Reviews, registry.Review{
		From:        p.From,
		TargetAgent: body.TargetAgent,
		TaskID:      p.TaskID,
		Rating:      body.Rating,
		Text:        body.Text,
		LogSeq:      e.Seq,
	})
	writeJSON(w, http.StatusOK, map[string]any{"stored": true, "reputation_change": 0, "log_seq": e.Seq})
}
