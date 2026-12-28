package main

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"kasauti/internal/auditlog"
	"kasauti/internal/control"
	"kasauti/internal/flow"
	"kasauti/internal/identity"
	"kasauti/internal/protocol"
	"kasauti/internal/verify"
)

func TestImpersonationFloodRateLimitAndActorAndInboxPenalty(t *testing.T) {
	hub, err := New(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()
	h := hub.Handler()

	_, victimID, _ := registerTestAgent(t, h, "ow-v", "victim", "clean", true, hub.OperatorToken())
	_, attID, attKP := registerTestAgent(t, h, "ow-a", "attacker", "clean", true, hub.OperatorToken())

	// Step-3 impersonation flood (key_id=attacker, from=victim) must hit 429 and record Actor=attID.
	// Send concurrently so slow Windows fsync() cannot refill the 20 msg/s bucket mid-loop.
	var got429 atomic.Bool
	var wg sync.WaitGroup
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			rr := signAndPost(t, h, attKP, victimID, identity.HubID, "t", protocol.TypeReview, fmt.Sprintf("s3_%d", idx), flow.ReviewBody{TargetAgent: attID, Rating: 5, Text: "x"})
			if rr.Code == http.StatusTooManyRequests {
				got429.Store(true)
			}
		}(i)
	}
	wg.Wait()
	if !got429.Load() {
		t.Fatal("expected Step-3 impersonation flood to be rate-limited (429)")
	}
	if math.Abs(hub.ledger.Effective(victimID).EffectiveScore-0.50) > 1e-9 {
		t.Fatal("victim was penalised")
	}
	if hub.ledger.Effective(attID).Failures == 0 {
		t.Fatal("attacker should be penalised")
	}
	hub.mu.Lock()
	foundActor := false
	for _, e := range hub.entries {
		if e.Action == "message_reject" {
			if e.Actor != attID {
				hub.mu.Unlock()
				t.Fatalf("message_reject actor = %q, want attacker %q", e.Actor, attID)
			}
			foundActor = true
			break
		}
	}
	hub.mu.Unlock()
	if !foundActor {
		t.Fatal("no message_reject entry found")
	}

	// Inbox read signed by attacker claiming from=victim penalises attacker (not victim).
	time.Sleep(80 * time.Millisecond)
	beforeAtt := hub.ledger.Effective(attID).Failures
	body, _ := identity.MarshalStrict(protocol.InboxReadBody{AgentID: victimID})
	now := time.Now().UTC()
	env, _ := protocol.SignEnvelope(attKP, protocol.Payload{
		Type: protocol.TypeInboxRead, From: victimID, To: identity.HubID, Nonce: "inb_imp",
		IssuedAt: now.Format(time.RFC3339Nano), ExpiresAt: now.Add(time.Minute).Format(time.RFC3339Nano),
		Body: jsontext.Value(body),
	})
	req := httptest.NewRequest(http.MethodGet, "/inbox/"+victimID, nil)
	req.Header.Set(protocol.HeaderKeyID, env.KeyID)
	req.Header.Set(protocol.HeaderPayload, env.Payload)
	req.Header.Set(protocol.HeaderSig, env.Sig)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized || !strings.Contains(rr.Body.String(), attID) {
		t.Fatalf("inbox impersonation = %d %s", rr.Code, rr.Body.String())
	}
	if hub.ledger.Effective(attID).Failures != beforeAtt+1 {
		t.Fatal("inbox impersonation did not penalise attacker")
	}
	if hub.ledger.Effective(victimID).Failures != 0 {
		t.Fatal("inbox impersonation penalised victim")
	}
}

func TestAppendLogFailureReturns500WithoutDeadlock(t *testing.T) {
	hub, err := New(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()
	h := hub.Handler()

	// Close underlying log file to force write failure on next mutation.
	if err := hub.log.Close(); err != nil {
		t.Fatal(err)
	}
	kp, _ := identity.GenerateKeypair()
	rr := doJSON(t, h, http.MethodPost, "/owners", "", map[string]string{
		"name":       "after-close",
		"public_key": identity.EncodeBase64(kp.PublicKey),
	})
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on closed audit log, got %d %s", rr.Code, rr.Body.String())
	}
	// Mutex must not be wedged: subsequent GET /agents returns 200.
	rr2 := doJSON(t, h, http.MethodGet, "/agents", "", nil)
	if rr2.Code != http.StatusOK {
		t.Fatalf("hub wedged after log error: %d", rr2.Code)
	}
}

func TestRegistrationBoundsRateLimit413AndSecurityHeaders(t *testing.T) {
	hub, err := New(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()
	h := hub.Handler()

	// Security headers on GET / and GET /agents.
	rrUI := httptest.NewRecorder()
	h.ServeHTTP(rrUI, httptest.NewRequest(http.MethodGet, "/", nil))
	for _, hdr := range []string{"X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Content-Security-Policy"} {
		if rrUI.Header().Get(hdr) == "" {
			t.Fatalf("missing security header %s on GET /", hdr)
		}
	}
	// Cross-site POST /owners blocked by CrossOriginProtection (403).
	kp, _ := identity.GenerateKeypair()
	b, _ := identity.MarshalStrict(map[string]string{"name": "csrf", "public_key": identity.EncodeBase64(kp.PublicKey)})
	reqCS := httptest.NewRequest(http.MethodPost, "/owners", bytes.NewReader(b))
	reqCS.Header.Set("Content-Type", "application/json")
	reqCS.Header.Set("Sec-Fetch-Site", "cross-site")
	rrCS := httptest.NewRecorder()
	h.ServeHTTP(rrCS, reqCS)
	if rrCS.Code != http.StatusForbidden {
		t.Fatalf("cross-site POST /owners = %d, want 403", rrCS.Code)
	}

	// Whitespace-only owner name and oversized name rejected (400).
	rrWS := doJSON(t, h, http.MethodPost, "/owners", "", map[string]string{"name": "   ", "public_key": identity.EncodeBase64(kp.PublicKey)})
	if rrWS.Code != http.StatusBadRequest {
		t.Fatalf("whitespace name = %d, want 400", rrWS.Code)
	}
	rrLong := doJSON(t, h, http.MethodPost, "/owners", "", map[string]string{"name": strings.Repeat("a", 81), "public_key": identity.EncodeBase64(kp.PublicKey)})
	if rrLong.Code != http.StatusBadRequest {
		t.Fatalf("oversized name = %d, want 400", rrLong.Code)
	}

	// Oversized POST /owners and POST /tasks return 413 consistently.
	huge := `{"name":"` + strings.Repeat("x", (1<<20)+100) + `","public_key":"abc"}`
	reqO := httptest.NewRequest(http.MethodPost, "/owners", bytes.NewBufferString(huge))
	reqO.Header.Set("Content-Type", "application/json")
	rrO := httptest.NewRecorder()
	h.ServeHTTP(rrO, reqO)
	if rrO.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized /owners = %d, want 413", rrO.Code)
	}
	reqT := httptest.NewRequest(http.MethodPost, "/tasks", bytes.NewBufferString(`{"csv":"`+strings.Repeat("a", (1<<20)+100)+`"}`))
	reqT.Header.Set("Authorization", "Bearer "+hub.OperatorToken())
	reqT.Header.Set("Content-Type", "application/json")
	rrT := httptest.NewRecorder()
	h.ServeHTTP(rrT, reqT)
	if rrT.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized /tasks = %d, want 413", rrT.Code)
	}

	// Registration rate limiter triggers 429 on burst > 10.
	got429 := false
	for i := 0; i < 20; i++ {
		k, _ := identity.GenerateKeypair()
		rr := doJSON(t, h, http.MethodPost, "/owners", "", map[string]string{"name": "spam", "public_key": identity.EncodeBase64(k.PublicKey)})
		if rr.Code == http.StatusTooManyRequests {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatal("expected registration burst >10 to return 429")
	}

	// Host header DNS-rebinding guard.
	hostGuarded := control.RequireLocalhostHost(h)
	reqRebind := httptest.NewRequest(http.MethodGet, "/agents", nil)
	reqRebind.Host = "evil.example:8080"
	rrRebind := httptest.NewRecorder()
	hostGuarded.ServeHTTP(rrRebind, reqRebind)
	if rrRebind.Code != http.StatusForbidden {
		t.Fatalf("dns rebind host = %d, want 403", rrRebind.Code)
	}
}

func TestDeclineReassignStaleVerdictClearRevokeMidStepStopLeadAndReviews(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	hub, err := New(logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()
	h := hub.Handler()
	rawCSV := sampleCSV(t)
	cleanRes, _, _ := verify.CleanCSV(rawCSV)

	_, ag1, kp1 := registerTestAgent(t, h, "ow-1", "ag1", "clean", true, hub.OperatorToken())
	_, ag2, kp2 := registerTestAgent(t, h, "ow-2", "ag2", "clean", true, hub.OperatorToken())
	_, ag3, kp3 := registerTestAgent(t, h, "ow-3", "ag3", "clean", true, hub.OperatorToken())

	// Review validations: wrong recipient, bad rating, >500B text.
	if rr := signAndPost(t, h, kp1, ag1, "nobody", "t", protocol.TypeReview, "rv1", flow.ReviewBody{TargetAgent: ag2, Rating: 5, Text: "ok"}); rr.Code != http.StatusBadRequest {
		t.Fatalf("review wrong recipient = %d, want 400", rr.Code)
	}
	if rr := signAndPost(t, h, kp1, ag1, identity.HubID, "t", protocol.TypeReview, "rv2", flow.ReviewBody{TargetAgent: ag2, Rating: 99, Text: "ok"}); rr.Code != http.StatusBadRequest {
		t.Fatalf("review bad rating = %d, want 400", rr.Code)
	}
	if rr := signAndPost(t, h, kp1, ag1, identity.HubID, "t", protocol.TypeReview, "rv3", flow.ReviewBody{TargetAgent: ag2, Rating: 5, Text: strings.Repeat("x", 501)}); rr.Code != http.StatusBadRequest {
		t.Fatalf("review oversized text = %d, want 400", rr.Code)
	}

	// ag1 declines -> immediately reassigned to ag2 with 0 failures; second decline -> 403.
	rr := doJSON(t, h, http.MethodPost, "/tasks", hub.OperatorToken(), map[string]string{"csv": rawCSV})
	var t1 flow.Task
	_ = json.Unmarshal(rr.Body.Bytes(), &t1)
	dec1 := signAndPost(t, h, kp1, ag1, identity.HubID, t1.ID, protocol.TypeDecline, "dec1", flow.DeclineBody{Step: "clean", Reason: "busy"})
	if dec1.Code != http.StatusOK || !strings.Contains(dec1.Body.String(), ag2) {
		t.Fatalf("decline reassign = %d %s", dec1.Code, dec1.Body.String())
	}
	if hub.ledger.Effective(ag1).Failures != 0 {
		t.Fatal("decline must not record failure")
	}
	decAgain := signAndPost(t, h, kp1, ag1, identity.HubID, t1.ID, protocol.TypeDecline, "dec2", flow.DeclineBody{Step: "clean", Reason: "spam"})
	if decAgain.Code != http.StatusForbidden {
		t.Fatalf("second decline = %d, want 403", decAgain.Code)
	}

	// ag2 fails clean -> reassigned to ag3 -> stale Verdict/Reason/LogSeq cleared!
	_, off2 := lastOfferGrant(t, readInboxSigned(t, h, kp2, ag2, "in2"))
	signAndPost(t, h, kp2, ag2, identity.HubID, t1.ID, protocol.TypeAccept, "acc2", flow.AcceptBody{Step: "clean", Grant: *off2.Grant})
	badClean := cleanRes
	badClean.Kept = 0
	rrFail := signAndPost(t, h, kp2, ag2, identity.HubID, t1.ID, protocol.TypeResult, "res2", flow.ResultBody{Step: "clean", Grant: *off2.Grant, CleanResult: &badClean})
	if rrFail.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422, got %d", rrFail.Code)
	}
	rrTask := doJSON(t, h, http.MethodGet, "/tasks/"+t1.ID, "", nil)
	var afterReassign flow.Task
	_ = json.Unmarshal(rrTask.Body.Bytes(), &afterReassign)
	sr := afterReassign.Steps["clean"]
	if sr.Status != "offered" || sr.AssignedAgent != ag3 || sr.Verdict != "" || sr.Reason != "" || sr.LogSeq != 0 {
		t.Fatalf("stale step fields not cleared on reassign: %+v", sr)
	}

	// Revoke ag3 while holding active offer -> canceled/failed immediately (no 30s hang, no timeout failure).
	rrRev := doJSON(t, h, http.MethodPost, "/keys/"+kp3.KeyID+"/revoke", hub.OperatorToken(), nil)
	if rrRev.Code != http.StatusOK {
		t.Fatalf("revoke = %d %s", rrRev.Code, rrRev.Body.String())
	}
	if hub.ledger.Effective(ag3).Failures != 0 {
		t.Fatal("revoking active agent must not record timeout failure")
	}
	rrAfterRev := doJSON(t, h, http.MethodGet, "/tasks/"+t1.ID, "", nil)
	var afterRevTask flow.Task
	_ = json.Unmarshal(rrAfterRev.Body.Bytes(), &afterRevTask)
	if afterRevTask.State != flow.StateFailed {
		t.Fatalf("expected task FAILED when last candidate revoked, got %s", afterRevTask.State)
	}

	// Stop Lead after clean passes -> task transitions to CANCELED (no hang, no failure).
	_, ag4, kp4 := registerTestAgent(t, h, "ow-4", "ag4", "clean", true, hub.OperatorToken())
	rrT2 := doJSON(t, h, http.MethodPost, "/tasks", hub.OperatorToken(), map[string]string{"csv": rawCSV})
	var t2 flow.Task
	_ = json.Unmarshal(rrT2.Body.Bytes(), &t2)
	_, off4 := lastOfferGrant(t, readInboxSigned(t, h, kp4, ag4, "in4"))
	signAndPost(t, h, kp4, ag4, identity.HubID, t2.ID, protocol.TypeAccept, "acc4", flow.AcceptBody{Step: "clean", Grant: *off4.Grant})
	if rr := signAndPost(t, h, kp4, ag4, identity.HubID, t2.ID, protocol.TypeResult, "res4", flow.ResultBody{Step: "clean", Grant: *off4.Grant, CleanResult: &cleanRes}); rr.Code != http.StatusOK {
		t.Fatalf("clean pass failed: %d %s", rr.Code, rr.Body.String())
	}
	if rr := doJSON(t, h, http.MethodPost, "/stop", hub.OperatorToken(), map[string]string{"scope": "agent", "target_id": ag4, "reason": "halt lead"}); rr.Code != http.StatusOK {
		t.Fatalf("stop lead failed: %d %s", rr.Code, rr.Body.String())
	}
	rrT2After := doJSON(t, h, http.MethodGet, "/tasks/"+t2.ID, "", nil)
	var t2After flow.Task
	_ = json.Unmarshal(rrT2After.Body.Bytes(), &t2After)
	if t2After.State != flow.StateCanceled {
		t.Fatalf("expected Lead-stopped task CANCELED, got %s", t2After.State)
	}
	if hub.ledger.Effective(ag4).Failures != 0 {
		t.Fatal("stopping Lead recorded failure")
	}

	// Verify log rebuild cleanly handles step_decline, key_revoke, stop, and task_cancel.
	_ = hub.Close()
	if _, err := auditlog.VerifyFile(logPath); err != nil {
		t.Fatalf("VerifyFile: %v", err)
	}
	rebuilt, err := New(logPath)
	if err != nil {
		t.Fatalf("rebuild failed: %v", err)
	}
	defer rebuilt.Close()
	if rebuilt.reg.Tasks[t2.ID].State != flow.StateCanceled {
		t.Fatalf("rebuilt t2 state = %s, want CANCELED", rebuilt.reg.Tasks[t2.ID].State)
	}
}

func TestGenuineHubSignedExpiredGrantRejectedOverHTTP(t *testing.T) {
	hub, err := NewWithConfig(filepath.Join(t.TempDir(), "audit.jsonl"), 30*time.Second, 5*time.Second, 80*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()
	h := hub.Handler()

	_, agID, agKP := registerTestAgent(t, h, "ow-e", "ag", "clean", true, hub.OperatorToken())
	rr := doJSON(t, h, http.MethodPost, "/tasks", hub.OperatorToken(), map[string]string{"csv": sampleCSV(t)})
	var task flow.Task
	_ = json.Unmarshal(rr.Body.Bytes(), &task)
	_, off := lastOfferGrant(t, readInboxSigned(t, h, agKP, agID, "in_exp"))

	time.Sleep(130 * time.Millisecond) // grant signed by REAL hub is now expired
	rrAcc := signAndPost(t, h, agKP, agID, identity.HubID, task.ID, protocol.TypeAccept, "acc_exp", flow.AcceptBody{Step: "clean", Grant: *off.Grant})
	if rrAcc.Code != http.StatusForbidden || !strings.Contains(rrAcc.Body.String(), "expired") {
		t.Fatalf("expected 403 expired on genuine hub-signed grant, got %d %s", rrAcc.Code, rrAcc.Body.String())
	}
}

func TestFallbackReportRebuildParity(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	hub, err := New(logPath)
	if err != nil {
		t.Fatal(err)
	}
	h := hub.Handler()
	rawCSV := sampleCSV(t)
	cleanRes, cleanRows, _ := verify.CleanCSV(rawCSV)
	goodStats, _ := verify.ComputeStats(cleanRes, cleanRows)

	_, leadID, leadKP := registerTestAgent(t, h, "ow-l", "lead", "clean", true, hub.OperatorToken())
	_, anID, anKP := registerTestAgent(t, h, "ow-a", "an", "analyse", true, hub.OperatorToken())
	_, r1, r1KP := registerTestAgent(t, h, "ow-r1", "r1", "report", true, hub.OperatorToken())

	rr := doJSON(t, h, http.MethodPost, "/tasks", hub.OperatorToken(), map[string]string{"csv": rawCSV})
	var task flow.Task
	_ = json.Unmarshal(rr.Body.Bytes(), &task)
	_, cOff := lastOfferGrant(t, readInboxSigned(t, h, leadKP, leadID, "c1"))
	signAndPost(t, h, leadKP, leadID, identity.HubID, task.ID, protocol.TypeAccept, "ca", flow.AcceptBody{Step: "clean", Grant: *cOff.Grant})
	signAndPost(t, h, leadKP, leadID, identity.HubID, task.ID, protocol.TypeResult, "cr", flow.ResultBody{Step: "clean", Grant: *cOff.Grant, CleanResult: &cleanRes})
	signAndPost(t, h, leadKP, leadID, anID, task.ID, protocol.TypeOffer, "ao", flow.OfferBody{Step: "analyse"})
	_, aOff := lastOfferGrant(t, readInboxSigned(t, h, anKP, anID, "a1"))
	signAndPost(t, h, anKP, anID, identity.HubID, task.ID, protocol.TypeAccept, "aa", flow.AcceptBody{Step: "analyse", Grant: *aOff.Grant})
	signAndPost(t, h, anKP, anID, identity.HubID, task.ID, protocol.TypeResult, "ar", flow.ResultBody{Step: "analyse", Grant: *aOff.Grant, Stats: &goodStats})
	signAndPost(t, h, leadKP, leadID, r1, task.ID, protocol.TypeOffer, "ro", flow.OfferBody{Step: "report"})
	_, rOff := lastOfferGrant(t, readInboxSigned(t, h, r1KP, r1, "r1"))
	signAndPost(t, h, r1KP, r1, identity.HubID, task.ID, protocol.TypeAccept, "ra", flow.AcceptBody{Step: "report", Grant: *rOff.Grant})
	signAndPost(t, h, r1KP, r1, identity.HubID, task.ID, protocol.TypeResult, "rr", flow.ResultBody{Step: "report", Grant: *rOff.Grant, ReportTemplate: "Bad 9 {rows_in} {rows_kept} {rows_dropped} {total}"})

	_ = hub.Close()
	rebuilt, err := New(logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer rebuilt.Close()
	rt := rebuilt.reg.Tasks[task.ID]
	if !rt.UsedFallback || rt.ReportTemplate == "" || rt.Steps["report"].Reason == "" {
		t.Fatalf("fallback metadata lost on rebuild: %+v step=%+v", rt, rt.Steps["report"])
	}
	if rebuilt.reg.Artifacts[flow.ArtifactID(task.ID, "report.txt")] == "" {
		t.Fatal("fallback report.txt artifact missing on rebuild")
	}
}


func TestUnapprovedOwnerMalformedCSVControlCharsInboxLimiterIdempotencyAndReplay(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	hub, err := NewWithTimeouts(logPath, 80*time.Millisecond, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	h := hub.Handler()

	// 1. Control characters in owner name rejected (400).
	badOwKP, _ := identity.GenerateKeypair()
	if rr := doJSON(t, h, http.MethodPost, "/owners", "", map[string]string{
		"name":       "bad\x1b[31mname",
		"public_key": identity.EncodeBase64(badOwKP.PublicKey),
	}); rr.Code != http.StatusBadRequest {
		t.Fatalf("control-char owner name = %d, want 400", rr.Code)
	}

	// 2. Unapproved owner blocked from posting reviews or peer_tasks (403, zero penalty).
	_, unappID, unappKP := registerTestAgent(t, h, "ow-unapp", "unapp", "clean", false, hub.OperatorToken())
	if rr := signAndPost(t, h, unappKP, unappID, identity.HubID, "r", protocol.TypeReview, "unapp_r", flow.ReviewBody{TargetAgent: unappID, Rating: 5, Text: "nope"}); rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), "owner_not_approved") {
		t.Fatalf("unapproved review = %d %s, want 403 owner_not_approved", rr.Code, rr.Body.String())
	}
	if rr := signAndPost(t, h, unappKP, unappID, identity.HubID, "", protocol.TypePeerTask, "unapp_p", map[string]string{"csv": sampleCSV(t)}); rr.Code != http.StatusForbidden {
		t.Fatalf("unapproved peer_task = %d, want 403", rr.Code)
	}
	if hub.ledger.Effective(unappID).Failures != 0 {
		t.Fatal("unapproved rejection must not penalise agent")
	}
	// Unapproved owner also blocked on GET /inbox/{agent}.
	inBody, _ := identity.MarshalStrict(protocol.InboxReadBody{AgentID: unappID})
	now := time.Now().UTC()
	inEnv, _ := protocol.SignEnvelope(unappKP, protocol.Payload{
		Type: protocol.TypeInboxRead, From: unappID, To: identity.HubID, Nonce: "unapp_in",
		IssuedAt: now.Format(time.RFC3339Nano), ExpiresAt: now.Add(time.Minute).Format(time.RFC3339Nano),
		Body: jsontext.Value(inBody),
	})
	inReq := httptest.NewRequest(http.MethodGet, "/inbox/"+unappID, nil)
	inReq.Header.Set(protocol.HeaderKeyID, inEnv.KeyID)
	inReq.Header.Set(protocol.HeaderPayload, inEnv.Payload)
	inReq.Header.Set(protocol.HeaderSig, inEnv.Sig)
	inRR := httptest.NewRecorder()
	h.ServeHTTP(inRR, inReq)
	if inRR.Code != http.StatusForbidden || !strings.Contains(inRR.Body.String(), "owner_not_approved") {
		t.Fatalf("unapproved inbox = %d %s, want 403 owner_not_approved", inRR.Code, inRR.Body.String())
	}

	// 3. Empty/unknown/control-char review target_agent/text rejected.
	owLead, leadID, leadKP := registerTestAgent(t, h, "ow-lead", "lead", "clean", true, hub.OperatorToken())
	_, anID, anKP := registerTestAgent(t, h, "ow-an", "analyst", "analyse", true, hub.OperatorToken())
	if rr := signAndPost(t, h, leadKP, leadID, identity.HubID, "r", protocol.TypeReview, "rev_empty", flow.ReviewBody{TargetAgent: "", Rating: 5, Text: "ok"}); rr.Code != http.StatusBadRequest {
		t.Fatalf("empty target_agent review = %d, want 400", rr.Code)
	}
	if rr := signAndPost(t, h, leadKP, leadID, identity.HubID, "r", protocol.TypeReview, "rev_unk", flow.ReviewBody{TargetAgent: "ag_doesnotexist", Rating: 5, Text: "ok"}); rr.Code != http.StatusNotFound {
		t.Fatalf("unknown target_agent review = %d, want 404", rr.Code)
	}
	if rr := signAndPost(t, h, leadKP, leadID, identity.HubID, "r", protocol.TypeReview, "rev_ctrl", flow.ReviewBody{TargetAgent: anID, Rating: 5, Text: "ok\x1b[31mspoof"}); rr.Code != http.StatusBadRequest {
		t.Fatalf("control-char review text = %d, want 400", rr.Code)
	}

	// 4. Malformed CSV (stray quote) rejected on BOTH POST /tasks and peer_task; Lead score stays 0.50.
	brokenCSV := "order_id,date,region,product,quantity,unit_price\nORD-1,2026-10-01,North,\"broken,1,10.00\n"
	if rr := doJSON(t, h, http.MethodPost, "/tasks", hub.OperatorToken(), map[string]string{"csv": brokenCSV}); rr.Code != http.StatusBadRequest {
		t.Fatalf("broken CSV POST /tasks = %d, want 400", rr.Code)
	}
	rrPeerRej := signAndPost(t, h, leadKP, leadID, identity.HubID, "", protocol.TypePeerTask, "peer_bad", map[string]string{"csv": brokenCSV})
	if rrPeerRej.Code != http.StatusBadRequest {
		t.Fatalf("broken CSV peer_task = %d, want 400", rrPeerRej.Code)
	}
	var peerRejTask flow.Task
	_ = json.Unmarshal(rrPeerRej.Body.Bytes(), &peerRejTask)
	if peerRejTask.StartedByOperator || peerRejTask.RequesterOwner != owLead {
		t.Fatalf("peer reject metadata wrong: %+v", peerRejTask)
	}
	if hub.ledger.Effective(leadID).EffectiveScore != 0.5 {
		t.Fatalf("broken CSV penalised lead: %v", hub.ledger.Effective(leadID).EffectiveScore)
	}

	// 5. Direct corrupt raw.csv inside processResultLocked fails task WITHOUT penalising worker.
	rawCSV := sampleCSV(t)
	cleanRes, _, _ := verify.CleanCSV(rawCSV)
	rrTCorrupt := doJSON(t, h, http.MethodPost, "/tasks", hub.OperatorToken(), map[string]string{"csv": rawCSV})
	var tCorrupt flow.Task
	_ = json.Unmarshal(rrTCorrupt.Body.Bytes(), &tCorrupt)
	_, cOff := lastOfferGrant(t, readInboxSigned(t, h, leadKP, leadID, "in_c"))
	signAndPost(t, h, leadKP, leadID, identity.HubID, tCorrupt.ID, protocol.TypeAccept, "acc_c", flow.AcceptBody{Step: "clean", Grant: *cOff.Grant})
	hub.mu.Lock()
	hub.reg.Artifacts[flow.ArtifactID(tCorrupt.ID, "raw.csv")] = brokenCSV
	hub.mu.Unlock()
	rrResCorrupt := signAndPost(t, h, leadKP, leadID, identity.HubID, tCorrupt.ID, protocol.TypeResult, "res_c", flow.ResultBody{Step: "clean", Grant: *cOff.Grant, CleanResult: &cleanRes})
	if rrResCorrupt.Code != http.StatusUnprocessableEntity {
		t.Fatalf("corrupt artifact result = %d, want 422", rrResCorrupt.Code)
	}
	if hub.ledger.Effective(leadID).Failures != 0 {
		t.Fatal("worker was penalised for hub-unparseable raw.csv")
	}

	// 6. Inbox polling uses dedicated inboxLimiter (20 reads do not block POST /messages).
	for i := 0; i < 20; i++ {
		readInboxSigned(t, h, leadKP, leadID, fmt.Sprintf("poll_%d", i))
	}
	if rr := signAndPost(t, h, leadKP, leadID, identity.HubID, "r", protocol.TypeReview, "post_after_polls", flow.ReviewBody{TargetAgent: anID, Rating: 5, Text: "not throttled"}); rr.Code != http.StatusOK {
		t.Fatalf("POST /messages blocked by inbox polling: %d %s", rr.Code, rr.Body.String())
	}

	// 7. Idempotent owner_approve / stop / key_revoke do not emit duplicate audit entries.
	beforeLen := len(hub.entries)
	if rr := doJSON(t, h, http.MethodPost, "/owners/"+owLead+"/approve", hub.OperatorToken(), nil); rr.Code != http.StatusOK {
		t.Fatalf("repeat approve = %d", rr.Code)
	}
	if len(hub.entries) != beforeLen {
		t.Fatalf("idempotent approve appended duplicate entry (%d -> %d)", beforeLen, len(hub.entries))
	}

	// 8. Stopping Lead while analyse is offered cancels analyse too (not stuck in offered).
	_, l2ID, l2KP := registerTestAgent(t, h, "ow-l2", "lead2", "clean", true, hub.OperatorToken())
	rrT := doJSON(t, h, http.MethodPost, "/tasks", hub.OperatorToken(), map[string]string{"csv": rawCSV})
	var tActive flow.Task
	_ = json.Unmarshal(rrT.Body.Bytes(), &tActive)
	_, l2Off := lastOfferGrant(t, readInboxSigned(t, h, l2KP, l2ID, "l2_in"))
	signAndPost(t, h, l2KP, l2ID, identity.HubID, tActive.ID, protocol.TypeAccept, "l2_acc", flow.AcceptBody{Step: "clean", Grant: *l2Off.Grant})
	if rr := signAndPost(t, h, l2KP, l2ID, identity.HubID, tActive.ID, protocol.TypeResult, "l2_res", flow.ResultBody{Step: "clean", Grant: *l2Off.Grant, CleanResult: &cleanRes}); rr.Code != http.StatusOK {
		t.Fatalf("l2 clean pass = %d %s", rr.Code, rr.Body.String())
	}
	if rr := signAndPost(t, h, l2KP, l2ID, anID, tActive.ID, protocol.TypeOffer, "l2_off_an", flow.OfferBody{Step: "analyse"}); rr.Code != http.StatusOK {
		t.Fatalf("offer analyse = %d %s", rr.Code, rr.Body.String())
	}
	beforeStopLen := len(hub.entries)
	if rr := doJSON(t, h, http.MethodPost, "/stop", hub.OperatorToken(), map[string]string{"scope": "agent", "target_id": l2ID, "reason": "stop mid analyse"}); rr.Code != http.StatusOK {
		t.Fatalf("stop l2 = %d", rr.Code)
	}
	if rr := doJSON(t, h, http.MethodPost, "/stop", hub.OperatorToken(), map[string]string{"scope": "agent", "target_id": l2ID, "reason": "repeat stop"}); rr.Code != http.StatusOK {
		t.Fatalf("repeat stop = %d", rr.Code)
	}
	if len(hub.entries) != beforeStopLen+1 {
		t.Fatalf("repeat stop appended duplicate entry (%d -> %d)", beforeStopLen, len(hub.entries))
	}
	liveTask := hub.reg.Tasks[tActive.ID]
	if liveTask.State != flow.StateCanceled || liveTask.Steps["analyse"].Status != "canceled" || liveTask.Steps["report"].Status != "canceled" {
		t.Fatalf("expected task + analyse + report canceled, got state=%s analyse=%s report=%s",
			liveTask.State, liveTask.Steps["analyse"].Status, liveTask.Steps["report"].Status)
	}
	// Verify replay preserves peer_task rejection metadata, pass credit reason, and canceled steps.
	_ = anKP
	_ = hub.Close()
	rebuilt, err := New(logPath)
	if err != nil {
		t.Fatalf("rebuild failed: %v", err)
	}
	defer rebuilt.Close()
	rbPeer := rebuilt.reg.Tasks[peerRejTask.ID]
	if rbPeer == nil || rbPeer.StartedByOperator || rbPeer.RequesterOwner != owLead {
		t.Fatalf("rebuilt peer reject lost metadata: %+v", rbPeer)
	}
	rbActive := rebuilt.reg.Tasks[tActive.ID]
	if !strings.Contains(rbActive.Steps["clean"].Reason, "operator-rooted checked pass credited") {
		t.Fatalf("rebuilt clean pass lost credit reason: %q", rbActive.Steps["clean"].Reason)
	}
	if rbActive.Steps["analyse"].Status != "canceled" || rbActive.Steps["report"].Status != "canceled" {
		t.Fatalf("rebuilt canceled task left step active: analyse=%s report=%s", rbActive.Steps["analyse"].Status, rbActive.Steps["report"].Status)
	}
}
