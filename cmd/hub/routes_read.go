package main

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"kasauti/internal/auditlog"
	"kasauti/internal/discovery"
	"kasauti/internal/flow"
	"kasauti/internal/identity"
	"kasauti/internal/protocol"
	"kasauti/internal/registry"
	"kasauti/internal/trust"
)

func (h *Hub) handleGetInbox(w http.ResponseWriter, r *http.Request) {
	agentID := r.PathValue("agent")
	h.mu.Lock()
	snap := h.reg.SnapshotKeys()
	h.mu.Unlock()

	ip := remoteHost(r)
	limitedDir := &limitedKeySnapshot{
		base:  snap,
		allow: func() bool { return h.badSigLimiter.Allow(ip, time.Now().UTC()) },
	}
	p, err := protocol.VerifyInboxReadHeaders(r.Header, agentID, protocol.VerifyOptions{
		Dir:    limitedDir,
		Nonces: h.nonces,
	})
	if err != nil {
		h.handleVerifyError(w, err, limitedDir.limited)
		return
	}

	if !h.inboxLimiter.Allow(p.From, time.Now().UTC()) {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "inbox polling rate limit exceeded", "code": "rate_limited"})
		return
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	a, ok := h.reg.Agents[agentID]
	if !ok || a.Revoked {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "key revoked or unknown"})
		return
	}
	if h.stops.IsAgentStopped(agentID) || a.Stopped {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "agent is stopped"})
		return
	}
	if owner := h.reg.Owners[a.OwnerID]; owner == nil || !owner.Approved {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "owner is not approved", "code": "owner_not_approved"})
		return
	}
	msgs, err := h.reg.DrainInbox(agentID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
		return
	}
	if msgs == nil {
		msgs = []registry.InboxMessage{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"messages": msgs})
}

func (h *Hub) handleListAgents(w http.ResponseWriter, _ *http.Request) {
	type agentWithScore struct {
		registry.Agent
		Score trust.ScoreView `json:"score"`
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	owners := make([]registry.Owner, 0, len(h.reg.Owners))
	for _, o := range h.reg.Owners {
		owners = append(owners, *o)
	}
	agents := make([]agentWithScore, 0, len(h.reg.Agents))
	for _, a := range h.reg.Agents {
		agents = append(agents, agentWithScore{Agent: *a, Score: h.ledger.Effective(a.AgentID)})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"hub_key_id":     h.HubKeyID(),
		"hub_public_key": h.HubPublicKeyB64(),
		"stop_all":       h.stops.All,
		"owners":         owners,
		"agents":         agents,
	})
}

func (h *Hub) handleDiscover(w http.ResponseWriter, r *http.Request) {
	skill := strings.TrimSpace(r.URL.Query().Get("skill"))
	perm := strings.TrimSpace(r.URL.Query().Get("permission"))
	if skill == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "skill query parameter is required"})
		return
	}
	if perm == "" {
		perm = flow.StepPermission(skill)
	}
	var excluded []string
	if rawEx := strings.TrimSpace(r.URL.Query().Get("exclude")); rawEx != "" {
		for _, part := range strings.Split(rawEx, ",") {
			if p := strings.TrimSpace(part); p != "" {
				excluded = append(excluded, p)
			}
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if taskID := strings.TrimSpace(r.URL.Query().Get("task_id")); taskID != "" {
		if t, ok := h.reg.Tasks[taskID]; ok {
			if sr, ok := t.Steps[skill]; ok {
				for _, id := range sr.ExcludedAgents {
					if !slices.Contains(excluded, id) {
						excluded = append(excluded, id)
					}
				}
			}
		}
	}
	cands := discovery.Rank(h.reg, h.ledger, skill, perm, excluded)
	writeJSON(w, http.StatusOK, map[string]any{
		"skill":      skill,
		"permission": perm,
		"candidates": cands,
	})
}

func (h *Hub) handleGetTask(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	h.mu.Lock()
	defer h.mu.Unlock()
	t, ok := h.reg.Tasks[id]
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "task not found"})
		return
	}
	writeJSON(w, http.StatusOK, *t)
}

func (h *Hub) handleGetGraph(w http.ResponseWriter, _ *http.Request) {
	type agentNode struct {
		registry.Agent
		Score trust.ScoreView `json:"score"`
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	nodes := make([]agentNode, 0, len(h.reg.Agents))
	for _, a := range h.reg.Agents {
		nodes = append(nodes, agentNode{Agent: *a, Score: h.ledger.Effective(a.AgentID)})
	}
	tasks := make([]flow.Task, 0, len(h.reg.Tasks))
	for _, t := range h.reg.Tasks {
		tasks = append(tasks, *t)
	}
	credited, attempted, rings := h.ledger.EdgesAndRings()
	reviews := slices.Clone(h.reg.Reviews)
	if reviews == nil {
		reviews = []registry.Review{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"stop_all":        h.stops.All,
		"agents":          nodes,
		"tasks":           tasks,
		"credited_edges":  credited,
		"attempted_edges": attempted,
		"rings":           rings,
		"reviews":         reviews,
	})
}

func (h *Hub) handleGetLog(w http.ResponseWriter, _ *http.Request) {
	h.mu.Lock()
	entries := slices.Clone(h.entries)
	h.mu.Unlock()
	if entries == nil {
		entries = []auditlog.Entry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

func (h *Hub) handleEvents(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	rc := http.NewResponseController(w)
	ch, unsub := h.subscribe()
	defer unsub()

	_, _ = fmt.Fprintf(w, "event: ready\ndata: {\"ok\":true}\n\n")
	_ = rc.Flush()

	for {
		select {
		case <-r.Context().Done():
			return
		case e := <-ch:
			b, err := identity.MarshalStrict(e)
			if err != nil {
				continue
			}
			if _, err := fmt.Fprintf(w, "event: log\ndata: %s\n\n", b); err != nil {
				return
			}
			if err := rc.Flush(); err != nil {
				return
			}
		}
	}
}
