package main

import (
	"fmt"
	"io/fs"
	"net/http"
	"path"
	"strings"
	"time"

	"kasauti/internal/control"
	"kasauti/internal/discovery"
	"kasauti/internal/flow"
	"kasauti/internal/identity"
	"kasauti/internal/verify"
	"kasauti/web"
)

const cspPolicy = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'"

// Handler returns the hub HTTP handler wrapped in CrossOriginProtection and security headers.
func (h *Hub) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /owners", h.handleRegisterOwner)
	mux.HandleFunc("POST /owners/{id}/approve", h.handleApproveOwner)
	mux.HandleFunc("POST /agents", h.handleRegisterAgent)
	mux.HandleFunc("POST /messages", h.handlePostMessage)
	mux.HandleFunc("POST /tasks", h.handleCreateTask)
	mux.HandleFunc("POST /stop", h.handleStop)
	mux.HandleFunc("POST /keys/{id}/revoke", h.handleRevokeKey)
	mux.HandleFunc("GET /inbox/{agent}", h.handleGetInbox)
	mux.HandleFunc("GET /agents", h.handleListAgents)
	mux.HandleFunc("GET /discover", h.handleDiscover)
	mux.HandleFunc("GET /tasks/{id}", h.handleGetTask)
	mux.HandleFunc("GET /graph", h.handleGetGraph)
	mux.HandleFunc("GET /log", h.handleGetLog)
	mux.HandleFunc("GET /events", h.handleEvents)
	mux.HandleFunc("GET /", h.handleStaticUI())

	cop := http.NewCrossOriginProtection()
	return securityHeaders(cop.Handler(mux))
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", cspPolicy)
		next.ServeHTTP(w, r)
	})
}

func (h *Hub) handleStaticUI() http.HandlerFunc {
	sub, err := fs.Sub(web.Dist, "dist")
	if err != nil {
		return func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "embedded UI unavailable", http.StatusInternalServerError)
		}
	}
	fileServer := http.FileServer(http.FS(sub))
	return func(w http.ResponseWriter, r *http.Request) {
		clean := path.Clean("/" + r.URL.Path)
		if clean == "/" {
			fileServer.ServeHTTP(w, r)
			return
		}
		trimmed := strings.TrimPrefix(clean, "/")
		if info, err := fs.Stat(sub, trimmed); err == nil && !info.IsDir() {
			fileServer.ServeHTTP(w, r)
			return
		}
		http.NotFound(w, r)
	}
}

func (h *Hub) handleRegisterOwner(w http.ResponseWriter, r *http.Request) {
	if !h.regLimiter.Allow(remoteHost(r), time.Now().UTC()) {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "registration rate limit exceeded", "code": "rate_limited"})
		return
	}
	var req struct {
		Name      string `json:"name"`
		PublicKey string `json:"public_key"`
	}
	if !readStrictJSONOrError(w, r, &req) {
		return
	}
	trimmed := strings.TrimSpace(req.Name)
	if trimmed == "" || len(trimmed) > 80 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "owner name must be 1..80 bytes"})
		return
	}
	if identity.HasControlChar(req.Name) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "owner name contains control characters"})
		return
	}
	pub, err := identity.DecodePublicKey(req.PublicKey)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	ownerID, err := identity.OwnerIDFromPublicKey(pub)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if ownerID == identity.OperatorOwnerID {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "reserved owner_id"})
		return
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if _, exists := h.reg.Owners[ownerID]; exists {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "owner already registered"})
		return
	}
	if _, err := h.appendLog(ownerID, "owner_register", "owner registered (pending operator approval)", map[string]any{
		"owner_id":   ownerID,
		"name":       trimmed,
		"public_key": req.PublicKey,
	}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	o, err := h.reg.RegisterOwner(trimmed, req.PublicKey)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, *o)
}

func (h *Hub) handleApproveOwner(w http.ResponseWriter, r *http.Request) {
	if !control.VerifyOperatorToken(r, h.operatorToken) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "operator token required"})
		return
	}
	ownerID := r.PathValue("id")
	h.mu.Lock()
	defer h.mu.Unlock()
	o, ok := h.reg.Owners[ownerID]
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": fmt.Sprintf("unknown owner %q", ownerID)})
		return
	}
	if o.Approved {
		writeJSON(w, http.StatusOK, *o)
		return
	}
	if _, err := h.appendLog(identity.OperatorOwnerID, "owner_approve", "operator approved owner", map[string]any{
		"owner_id": ownerID,
	}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	o.Approved = true
	writeJSON(w, http.StatusOK, *o)
}

func (h *Hub) handleRegisterAgent(w http.ResponseWriter, r *http.Request) {
	if !h.regLimiter.Allow(remoteHost(r), time.Now().UTC()) {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "registration rate limit exceeded", "code": "rate_limited"})
		return
	}
	var req struct {
		OwnerID       string                 `json:"owner_id"`
		SignedProfile identity.SignedProfile `json:"signed_profile"`
	}
	if !readStrictJSONOrError(w, r, &req) {
		return
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	owner, ok := h.reg.Owners[req.OwnerID]
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("unknown owner %q", req.OwnerID)})
		return
	}
	profile, agentID, err := identity.VerifySignedProfile(req.SignedProfile, owner.PublicKey)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if _, exists := h.reg.Agents[agentID]; exists {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("agent %s already registered", agentID)})
		return
	}
	if _, err := h.appendLog(req.OwnerID, "agent_register", "owner-signed agent profile verified and registered", map[string]any{
		"agent_id":       agentID,
		"owner_id":       req.OwnerID,
		"name":           profile.Name,
		"skills":         profile.Skills,
		"permissions":    profile.Permissions,
		"signed_profile": req.SignedProfile,
	}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	a, err := h.reg.RegisterAgent(req.OwnerID, req.SignedProfile)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	h.ledger.RegisterAgent(a.AgentID, req.OwnerID)
	writeJSON(w, http.StatusCreated, map[string]any{
		"agent":          *a,
		"score":          h.ledger.Effective(a.AgentID),
		"hub_key_id":     h.HubKeyID(),
		"hub_public_key": h.HubPublicKeyB64(),
	})
}

func (h *Hub) handleCreateTask(w http.ResponseWriter, r *http.Request) {
	if !control.VerifyOperatorToken(r, h.operatorToken) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "operator token required"})
		return
	}
	var req struct {
		CSV string `json:"csv"`
	}
	if !readStrictJSONOrError(w, r, &req) {
		return
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.stops.All {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "stop all is active"})
		return
	}
	nextSeq := h.taskSeq + 1
	taskID := fmt.Sprintf("task_%d_%s", nextSeq, randomID(""))
	if _, _, err := verify.CleanCSV(req.CSV); err != nil {
		if _, logErr := h.appendLog(identity.OperatorOwnerID, "task_reject", err.Error(), map[string]any{
			"task_id":             taskID,
			"requester_owner":     identity.OperatorOwnerID,
			"started_by_operator": true,
		}); logErr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": logErr.Error()})
			return
		}
		h.taskSeq = nextSeq
		t := flow.NewTask(taskID, identity.OperatorOwnerID, nowStr(), true)
		t.State = flow.StateRejected
		t.Reason = err.Error()
		h.reg.Tasks[taskID] = t
		writeJSON(w, http.StatusBadRequest, *t)
		return
	}
	cands := discovery.Rank(h.reg, h.ledger, flow.StepClean, flow.PermClean, nil)
	top, ok := discovery.TopEligible(cands)
	if !ok {
		if _, err := h.appendLog(identity.OperatorOwnerID, "discover", "no eligible agent for clean", map[string]any{
			"task_id":    taskID,
			"step":       flow.StepClean,
			"candidates": cands,
		}); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusConflict, map[string]any{"error": "no eligible approved clean agent", "candidates": cands})
		return
	}
	if _, err := h.appendLog(identity.OperatorOwnerID, "task_submit", "operator submitted sales CSV", map[string]any{
		"task_id":             taskID,
		"requester_owner":     identity.OperatorOwnerID,
		"started_by_operator": true,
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
	t := flow.NewTask(taskID, identity.OperatorOwnerID, nowStr(), true)
	h.reg.Tasks[taskID] = t
	_ = h.reg.PutArtifact(flow.ArtifactID(taskID, "raw.csv"), req.CSV)
	if _, err := h.issueOfferLocked(t, flow.StepClean, identity.HubID, top.AgentID, identity.OperatorOwnerID, req.CSV, nil); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, *t)
}

func (h *Hub) handleStop(w http.ResponseWriter, r *http.Request) {
	if !control.VerifyOperatorToken(r, h.operatorToken) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "operator token required"})
		return
	}
	var req struct {
		Scope    string `json:"scope"`
		TargetID string `json:"target_id,omitempty"`
		Reason   string `json:"reason,omitempty"`
	}
	if !readStrictJSONOrError(w, r, &req) {
		return
	}
	if req.Reason == "" {
		req.Reason = "operator stop"
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	switch req.Scope {
	case "all":
		if h.stops.All {
			writeJSON(w, http.StatusOK, map[string]any{"stopped": true, "scope": req.Scope, "target_id": req.TargetID, "already_stopped": true})
			return
		}
	case "agent":
		a, ok := h.reg.Agents[req.TargetID]
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "unknown agent"})
			return
		}
		if a.Stopped {
			writeJSON(w, http.StatusOK, map[string]any{"stopped": true, "scope": req.Scope, "target_id": req.TargetID, "already_stopped": true})
			return
		}
	case "task":
		t, ok := h.reg.Tasks[req.TargetID]
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "unknown task"})
			return
		}
		if h.stops.IsTaskStopped(req.TargetID) || flow.IsTerminal(t.State) {
			writeJSON(w, http.StatusOK, map[string]any{"stopped": true, "scope": req.Scope, "target_id": req.TargetID, "already_stopped": true})
			return
		}
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "scope must be agent, task, or all"})
		return
	}

	e, err := h.appendLog(identity.OperatorOwnerID, "stop", req.Reason, map[string]any{
		"scope":     req.Scope,
		"target_id": req.TargetID,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	h.applyStopStateLocked(req.Scope, req.TargetID, req.Reason)
	writeJSON(w, http.StatusOK, map[string]any{"stopped": true, "scope": req.Scope, "target_id": req.TargetID, "log_seq": e.Seq})
}

func (h *Hub) handleRevokeKey(w http.ResponseWriter, r *http.Request) {
	if !control.VerifyOperatorToken(r, h.operatorToken) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "operator token required"})
		return
	}
	keyID := r.PathValue("id")
	h.mu.Lock()
	defer h.mu.Unlock()

	agentID, ok := h.reg.KeyToAgent[keyID]
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "unknown key_id"})
		return
	}
	if h.reg.Agents[agentID].Revoked {
		writeJSON(w, http.StatusOK, map[string]any{"revoked": true, "key_id": keyID, "agent_id": agentID, "already_revoked": true})
		return
	}
	e, err := h.appendLog(identity.OperatorOwnerID, "key_revoke", "operator revoked agent key", map[string]any{
		"key_id":   keyID,
		"agent_id": agentID,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	h.reg.Agents[agentID].Revoked = true
	if err := h.releaseRevokedAgentLocked(agentID); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revoked": true, "key_id": keyID, "agent_id": agentID, "log_seq": e.Seq})
}
