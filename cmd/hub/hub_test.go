package main

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kasauti/internal/auditlog"
	"kasauti/internal/control"
	"kasauti/internal/discovery"
	"kasauti/internal/flow"
	"kasauti/internal/identity"
	"kasauti/internal/protocol"
)

func doJSON(t *testing.T, handler http.Handler, method, path, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		b, err := identity.MarshalStrict(body)
		if err != nil {
			t.Fatalf("marshal request: %v", err)
		}
		buf.Write(b)
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	return rr
}

func registerTestAgent(t *testing.T, h http.Handler, ownerName, agentName, skill string, approve bool, token string) (string, string, identity.Keypair) {
	t.Helper()
	ownerKP, _ := identity.GenerateKeypair()
	agentKP, _ := identity.GenerateKeypair()

	var rr *httptest.ResponseRecorder
	for attempt := 0; attempt < 6; attempt++ {
		rr = doJSON(t, h, http.MethodPost, "/owners", "", map[string]string{
			"name":       ownerName,
			"public_key": identity.EncodeBase64(ownerKP.PublicKey),
		})
		if rr.Code != http.StatusTooManyRequests {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if rr.Code != http.StatusCreated {
		t.Fatalf("register owner: %d %s", rr.Code, rr.Body.String())
	}
	var owner struct {
		OwnerID string `json:"owner_id"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &owner); err != nil {
		t.Fatalf("decode owner: %v", err)
	}

	if approve {
		rr = doJSON(t, h, http.MethodPost, "/owners/"+owner.OwnerID+"/approve", token, nil)
		if rr.Code != http.StatusOK {
			t.Fatalf("approve owner: %d %s", rr.Code, rr.Body.String())
		}
	}

	sp, err := identity.SignProfile(ownerKP.PrivateKey, identity.Profile{
		Name:        agentName,
		OwnerID:     owner.OwnerID,
		Skills:      []string{skill},
		Permissions: []string{flow.StepPermission(skill)},
		PublicKey:   identity.EncodeBase64(agentKP.PublicKey),
		KeyID:       agentKP.KeyID,
	})
	if err != nil {
		t.Fatalf("SignProfile: %v", err)
	}
	for attempt := 0; attempt < 6; attempt++ {
		rr = doJSON(t, h, http.MethodPost, "/agents", "", map[string]any{
			"owner_id":       owner.OwnerID,
			"signed_profile": sp,
		})
		if rr.Code != http.StatusTooManyRequests {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if rr.Code != http.StatusCreated {
		t.Fatalf("register agent: %d %s", rr.Code, rr.Body.String())
	}
	var resp struct {
		Agent struct {
			AgentID string `json:"agent_id"`
		} `json:"agent"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode agent: %v", err)
	}
	return owner.OwnerID, resp.Agent.AgentID, agentKP
}

func TestLocalhostAndOperatorAuthAndApprovalGate(t *testing.T) {
	if err := control.RequireLocalhostAddr("0.0.0.0:8080"); err == nil {
		t.Fatal("expected 0.0.0.0 bind to be rejected")
	}
	if err := control.RequireLocalhostAddr("127.0.0.1:0"); err != nil {
		t.Fatalf("expected 127.0.0.1:0 to be allowed: %v", err)
	}

	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	hub, err := New(logPath)
	if err != nil {
		t.Fatalf("New hub: %v", err)
	}
	defer hub.Close()
	handler := hub.Handler()

	// Unapproved owner's agent registers successfully but never appears eligible in /discover.
	ownerID, unapprovedID, _ := registerTestAgent(t, handler, "unapproved-owner", "cleaner", "clean", false, hub.OperatorToken())

	// Missing/wrong operator token refused on approve and tasks.
	rr := doJSON(t, handler, http.MethodPost, "/owners/"+ownerID+"/approve", "", nil)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("approve without token = %d, want 401", rr.Code)
	}
	rr = doJSON(t, handler, http.MethodPost, "/owners/"+ownerID+"/approve", "wrong-token", nil)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("approve with bad token = %d, want 401", rr.Code)
	}
	rr = doJSON(t, handler, http.MethodPost, "/tasks", "", map[string]string{"csv": "order_id,date,region,product,quantity,unit_price\n"})
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("POST /tasks without token = %d, want 401", rr.Code)
	}

	// Discover excludes unapproved owner's agent.
	rr = doJSON(t, handler, http.MethodGet, "/discover?skill=clean", "", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /discover = %d", rr.Code)
	}
	var disc struct {
		Candidates []discovery.Candidate `json:"candidates"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &disc); err != nil {
		t.Fatalf("decode discover: %v", err)
	}
	if len(disc.Candidates) != 1 || disc.Candidates[0].AgentID != unapprovedID || disc.Candidates[0].Eligible {
		t.Fatalf("expected unapproved agent excluded, got %+v", disc.Candidates)
	}
	if disc.Candidates[0].ExcludeReason != "owner_not_approved" {
		t.Fatalf("unexpected exclude reason: %q", disc.Candidates[0].ExcludeReason)
	}

	// Bad CSV header returns 400 and records task as REJECTED.
	rr = doJSON(t, handler, http.MethodPost, "/tasks", hub.OperatorToken(), map[string]string{"csv": "bad,header\n1,2\n"})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("bad CSV = %d, want 400", rr.Code)
	}
	var rej flow.Task
	_ = identity.UnmarshalStrict(rr.Body.Bytes(), &rej)
	if rej.State != flow.StateRejected {
		t.Fatalf("bad CSV task state = %q, want REJECTED", rej.State)
	}

	// Approve owner -> now discoverable; rebuild from log preserves approval and rejected task.
	rr = doJSON(t, handler, http.MethodPost, "/owners/"+ownerID+"/approve", hub.OperatorToken(), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("approve = %d %s", rr.Code, rr.Body.String())
	}
	if err := hub.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if count, err := auditlog.VerifyFile(logPath); err != nil || count == 0 {
		t.Fatalf("VerifyFile = (%d, %v)", count, err)
	}

	rebuilt, err := New(logPath)
	if err != nil {
		t.Fatalf("rebuild hub: %v", err)
	}
	defer rebuilt.Close()
	if !rebuilt.reg.Owners[ownerID].Approved {
		t.Fatal("rebuilt hub lost owner approval")
	}
	if _, ok := rebuilt.reg.Agents[unapprovedID]; !ok {
		t.Fatal("rebuilt hub lost registered agent")
	}
	if got, ok := rebuilt.reg.Tasks[rej.ID]; !ok || got.State != flow.StateRejected {
		t.Fatalf("rebuilt hub lost rejected task: %+v", got)
	}

	// Never leak operator token or private keys in audit log.
	logBytes, err := auditlog.Replay(logPath)
	if err != nil {
		t.Fatalf("Replay: %v", err)
	}
	for _, e := range logBytes {
		if strings.Contains(string(e.Data), hub.OperatorToken()) {
			t.Fatalf("operator token leaked in audit log seq %d", e.Seq)
		}
	}
}

func TestSignedReviewStoredWithoutPanic(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	hub, err := New(logPath)
	if err != nil {
		t.Fatalf("New hub: %v", err)
	}
	defer hub.Close()
	handler := hub.Handler()

	_, agID, kp := registerTestAgent(t, handler, "owner-a", "reviewer", "clean", true, hub.OperatorToken())
	body, _ := identity.MarshalStrict(flow.ReviewBody{
		TargetAgent: agID,
		Rating:      5,
		Text:        "Great job!",
	})
	now := time.Now().UTC()
	env, _ := protocol.SignEnvelope(kp, protocol.Payload{
		Type:      protocol.TypeReview,
		From:      agID,
		To:        identity.HubID,
		TaskID:    "task_none",
		Nonce:     "rev-1",
		IssuedAt:  now.Format(time.RFC3339Nano),
		ExpiresAt: now.Add(time.Minute).Format(time.RFC3339Nano),
		Body:      jsontext.Value(body),
	})
	rr := doJSON(t, handler, http.MethodPost, "/messages", "", env)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"reputation_change":0`) {
		t.Fatalf("review response = %d %s", rr.Code, rr.Body.String())
	}
}

func TestEmbeddedUIServedFromHub(t *testing.T) {
	hub, err := New(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatalf("New hub: %v", err)
	}
	defer hub.Close()
	handler := hub.Handler()

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/", nil))
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "Kasauti") {
		t.Fatalf("GET / = %d, len=%d", rr.Code, rr.Body.Len())
	}
	rr404 := httptest.NewRecorder()
	handler.ServeHTTP(rr404, httptest.NewRequest(http.MethodGet, "/assets/missing.js", nil))
	if rr404.Code != http.StatusNotFound {
		t.Fatalf("missing asset = %d, want 404", rr404.Code)
	}
}
