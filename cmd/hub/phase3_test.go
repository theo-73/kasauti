package main

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"kasauti/internal/auditlog"
	"kasauti/internal/flow"
	"kasauti/internal/identity"
	"kasauti/internal/protocol"
	"kasauti/internal/registry"
	"kasauti/internal/verify"
)

func signAndPost(t *testing.T, h http.Handler, kp identity.Keypair, from, to, taskID, msgType, nonce string, body any) *httptest.ResponseRecorder {
	t.Helper()
	b, err := identity.MarshalStrict(body)
	if err != nil {
		t.Fatalf("marshal body: %v", err)
	}
	now := time.Now().UTC()
	env, err := protocol.SignEnvelope(kp, protocol.Payload{
		Type:      msgType,
		From:      from,
		To:        to,
		TaskID:    taskID,
		Nonce:     nonce,
		IssuedAt:  now.Format(time.RFC3339Nano),
		ExpiresAt: now.Add(60 * time.Second).Format(time.RFC3339Nano),
		Body:      jsontext.Value(b),
	})
	if err != nil {
		t.Fatalf("SignEnvelope: %v", err)
	}
	return doJSON(t, h, http.MethodPost, "/messages", "", env)
}

func readInboxSigned(t *testing.T, h http.Handler, kp identity.Keypair, agentID, nonce string) []registry.InboxMessage {
	t.Helper()
	b, _ := identity.MarshalStrict(protocol.InboxReadBody{AgentID: agentID})
	now := time.Now().UTC()
	env, _ := protocol.SignEnvelope(kp, protocol.Payload{
		Type:      protocol.TypeInboxRead,
		From:      agentID,
		To:        identity.HubID,
		TaskID:    "",
		Nonce:     nonce,
		IssuedAt:  now.Format(time.RFC3339Nano),
		ExpiresAt: now.Add(60 * time.Second).Format(time.RFC3339Nano),
		Body:      jsontext.Value(b),
	})
	req := httptest.NewRequest(http.MethodGet, "/inbox/"+agentID, nil)
	req.Header.Set(protocol.HeaderKeyID, env.KeyID)
	req.Header.Set(protocol.HeaderPayload, env.Payload)
	req.Header.Set(protocol.HeaderSig, env.Sig)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("read inbox %s = %d %s", agentID, rr.Code, rr.Body.String())
	}
	var out struct {
		Messages []registry.InboxMessage `json:"messages"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatalf("unmarshal inbox: %v", err)
	}
	return out.Messages
}

func sampleCSV(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", "sales.csv"))
	if err != nil {
		t.Fatalf("read sales.csv: %v", err)
	}
	return string(b)
}

func lastOfferGrant(t *testing.T, msgs []registry.InboxMessage) (string, flow.OfferBody) {
	t.Helper()
	for i := len(msgs) - 1; i >= 0; i-- {
		if msgs[i].Type == protocol.TypeOffer {
			var offer flow.OfferBody
			if err := identity.UnmarshalStrict(msgs[i].Body, &offer); err != nil {
				t.Fatalf("decode offer: %v", err)
			}
			return msgs[i].TaskID, offer
		}
	}
	t.Fatalf("no offer found in %d inbox messages", len(msgs))
	return "", flow.OfferBody{}
}

func TestOfferMustGoToTopAndReassignAndReportFallback(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	hub, err := New(logPath)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer hub.Close()
	h := hub.Handler()
	rawCSV := sampleCSV(t)
	cleanRes, cleanRows, _ := verify.CleanCSV(rawCSV)
	goodStats, _ := verify.ComputeStats(cleanRes, cleanRows)

	_, leadID, leadKP := registerTestAgent(t, h, "ow-lead", "lead", "clean", true, hub.OperatorToken())
	_, badAnID, badAnKP := registerTestAgent(t, h, "ow-bad-an", "bad-analyst", "analyse", true, hub.OperatorToken())
	_, goodAnID, goodAnKP := registerTestAgent(t, h, "ow-good-an", "good-analyst", "analyse", true, hub.OperatorToken())
	_, badRep1, badRep1KP := registerTestAgent(t, h, "ow-rep1", "bad-rep-1", "report", true, hub.OperatorToken())
	_, badRep2, badRep2KP := registerTestAgent(t, h, "ow-rep2", "bad-rep-2", "report", true, hub.OperatorToken())
	_, badRep3, badRep3KP := registerTestAgent(t, h, "ow-rep3", "bad-rep-3", "report", true, hub.OperatorToken())

	rr := doJSON(t, h, http.MethodPost, "/tasks", hub.OperatorToken(), map[string]string{"csv": rawCSV})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create task: %d %s", rr.Code, rr.Body.String())
	}
	taskID, cleanOffer := lastOfferGrant(t, readInboxSigned(t, h, leadKP, leadID, "in1"))
	signAndPost(t, h, leadKP, leadID, identity.HubID, taskID, protocol.TypeAccept, "acc1", flow.AcceptBody{Step: "clean", Grant: *cleanOffer.Grant})
	rr = signAndPost(t, h, leadKP, leadID, identity.HubID, taskID, protocol.TypeResult, "res1", flow.ResultBody{Step: "clean", Grant: *cleanOffer.Grant, CleanResult: &cleanRes})
	if rr.Code != http.StatusOK {
		t.Fatalf("clean result: %d %s", rr.Code, rr.Body.String())
	}

	// Offer to #2 ranked analyst (goodAnID) must be rejected because badAnID registered first!
	rr = signAndPost(t, h, leadKP, leadID, goodAnID, taskID, protocol.TypeOffer, "off_bad_pick", flow.OfferBody{Step: "analyse"})
	if rr.Code != http.StatusConflict || !strings.Contains(rr.Body.String(), badAnID) {
		t.Fatalf("expected offer to #2 rejected naming %s, got %d %s", badAnID, rr.Code, rr.Body.String())
	}

	// Offer to #1 (badAnID) succeeds; badAnID sends wrong total -> score drops 0.50 -> 0.20, reassigned to goodAnID.
	rr = signAndPost(t, h, leadKP, leadID, badAnID, taskID, protocol.TypeOffer, "off_an1", flow.OfferBody{Step: "analyse"})
	if rr.Code != http.StatusOK {
		t.Fatalf("offer to #1: %d %s", rr.Code, rr.Body.String())
	}
	_, anOffer := lastOfferGrant(t, readInboxSigned(t, h, badAnKP, badAnID, "in_bad"))
	signAndPost(t, h, badAnKP, badAnID, identity.HubID, taskID, protocol.TypeAccept, "acc_bad", flow.AcceptBody{Step: "analyse", Grant: *anOffer.Grant})
	badStats := goodStats
	badStats.TotalPaise += 999
	rr = signAndPost(t, h, badAnKP, badAnID, identity.HubID, taskID, protocol.TypeResult, "res_bad", flow.ResultBody{Step: "analyse", Grant: *anOffer.Grant, Stats: &badStats})
	if rr.Code != http.StatusUnprocessableEntity || !strings.Contains(rr.Body.String(), goodAnID) {
		t.Fatalf("expected bad analyst rejected & reassigned to %s, got %d %s", goodAnID, rr.Code, rr.Body.String())
	}
	if s := hub.ledger.Effective(badAnID).EffectiveScore; math.Abs(s-0.20) > 1e-9 {
		t.Fatalf("bad analyst score = %v, want 0.20", s)
	}

	// Honest replacement completes analyse cleanly!
	_, goodAnOffer := lastOfferGrant(t, readInboxSigned(t, h, goodAnKP, goodAnID, "in_good"))
	signAndPost(t, h, goodAnKP, goodAnID, identity.HubID, taskID, protocol.TypeAccept, "acc_good", flow.AcceptBody{Step: "analyse", Grant: *goodAnOffer.Grant})
	rr = signAndPost(t, h, goodAnKP, goodAnID, identity.HubID, taskID, protocol.TypeResult, "res_good", flow.ResultBody{Step: "analyse", Grant: *goodAnOffer.Grant, Stats: &goodStats})
	if rr.Code != http.StatusOK {
		t.Fatalf("good analyst result: %d %s", rr.Code, rr.Body.String())
	}

	// Report step fails 3 times (initial + 2 reassignments) -> deterministic hub fallback completes task!
	rr = signAndPost(t, h, leadKP, leadID, badRep1, taskID, protocol.TypeOffer, "off_rep", flow.OfferBody{Step: "report"})
	if rr.Code != http.StatusOK {
		t.Fatalf("offer report 1: %d %s", rr.Code, rr.Body.String())
	}
	reps := []struct {
		id string
		kp identity.Keypair
	}{{badRep1, badRep1KP}, {badRep2, badRep2KP}, {badRep3, badRep3KP}}
	for i, rep := range reps {
		_, off := lastOfferGrant(t, readInboxSigned(t, h, rep.kp, rep.id, "inr"+string(rune('0'+i))))
		signAndPost(t, h, rep.kp, rep.id, identity.HubID, taskID, protocol.TypeAccept, "ar"+string(rune('0'+i)), flow.AcceptBody{Step: "report", Grant: *off.Grant})
		rr = signAndPost(t, h, rep.kp, rep.id, identity.HubID, taskID, protocol.TypeResult, "rr"+string(rune('0'+i)), flow.ResultBody{Step: "report", Grant: *off.Grant, ReportTemplate: "Revenue was 999 {rows_in} {rows_kept} {rows_dropped} {total}"})
		if rr.Code != http.StatusUnprocessableEntity {
			t.Fatalf("bad report %d expected 422, got %d %s", i, rr.Code, rr.Body.String())
		}
	}
	rr = doJSON(t, h, http.MethodGet, "/tasks/"+taskID, "", nil)
	var final flow.Task
	_ = json.Unmarshal(rr.Body.Bytes(), &final)
	if final.State != flow.StateCompleted || !final.UsedFallback || !strings.Contains(final.FinalReport, "₹801.77") {
		t.Fatalf("expected COMPLETED fallback report with ₹801.77, got %+v", final)
	}

	// Rebuild from log preserves exact scores, fallback flag, and task state.
	_ = hub.Close()
	if _, err := auditlog.VerifyFile(logPath); err != nil {
		t.Fatalf("VerifyFile: %v", err)
	}
	rebuilt, err := New(logPath)
	if err != nil {
		t.Fatalf("rebuild: %v", err)
	}
	defer rebuilt.Close()
	if s := rebuilt.ledger.Effective(badAnID).EffectiveScore; math.Abs(s-0.20) > 1e-9 {
		t.Fatalf("rebuilt bad analyst score = %v, want 0.20", s)
	}
	if !rebuilt.reg.Tasks[taskID].UsedFallback {
		t.Fatal("rebuilt task lost UsedFallback flag")
	}
}

func TestStopMidTaskDiscardsLateResultNoPenaltyAndRevokeAndLimits(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	hub, err := New(logPath)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer hub.Close()
	h := hub.Handler()
	rawCSV := sampleCSV(t)
	cleanRes, _, _ := verify.CleanCSV(rawCSV)

	_, agID, agKP := registerTestAgent(t, h, "ow-stop", "worker", "clean", true, hub.OperatorToken())
	rr := doJSON(t, h, http.MethodPost, "/tasks", hub.OperatorToken(), map[string]string{"csv": rawCSV})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create task: %d %s", rr.Code, rr.Body.String())
	}
	taskID, offer := lastOfferGrant(t, readInboxSigned(t, h, agKP, agID, "in1"))
	signAndPost(t, h, agKP, agID, identity.HubID, taskID, protocol.TypeAccept, "acc1", flow.AcceptBody{Step: "clean", Grant: *offer.Grant})

	// Race stop vs late valid result concurrently; commit lock guarantees consistency.
	var wg sync.WaitGroup
	wg.Add(2)
	var stopRR, resRR *httptest.ResponseRecorder
	go func() {
		defer wg.Done()
		stopRR = doJSON(t, h, http.MethodPost, "/stop", hub.OperatorToken(), map[string]string{"scope": "agent", "target_id": agID, "reason": "human halt"})
	}()
	go func() {
		defer wg.Done()
		resRR = signAndPost(t, h, agKP, agID, identity.HubID, taskID, protocol.TypeResult, "late_res", flow.ResultBody{Step: "clean", Grant: *offer.Grant, CleanResult: &cleanRes})
	}()
	wg.Wait()
	if stopRR.Code != http.StatusOK {
		t.Fatalf("stop failed: %d %s", stopRR.Code, stopRR.Body.String())
	}
	_ = resRR
	// After stop completes, NOTHING from agID may ever be accepted.
	afterStop := signAndPost(t, h, agKP, agID, identity.HubID, taskID, protocol.TypeReview, "after_stop", flow.ReviewBody{TargetAgent: agID, Rating: 5, Text: "hi"})
	if afterStop.Code != http.StatusForbidden {
		t.Fatalf("message after stop = %d %s, want 403", afterStop.Code, afterStop.Body.String())
	}
	// Operator stop is NEVER recorded as a failure!
	if f := hub.ledger.Effective(agID).Failures; f != 0 {
		t.Fatalf("operator stop recorded %d failures, want 0", f)
	}

	// Body > 1 MB rejected with 413.
	huge := `{"key_id":"k","payload":"` + strings.Repeat("A", (1<<20)+100) + `","sig":"s"}`
	req := httptest.NewRequest(http.MethodPost, "/messages", bytes.NewBufferString(huge))
	req.Header.Set("Content-Type", "application/json")
	rrHuge := httptest.NewRecorder()
	h.ServeHTTP(rrHuge, req)
	if rrHuge.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body = %d, want 413", rrHuge.Code)
	}

	// Flood > 20 msg/s from one active agent returns 429.
	_, floodID, floodKP := registerTestAgent(t, h, "ow-flood", "flooder", "clean", true, hub.OperatorToken())
	got429 := false
	for i := 0; i < 30; i++ {
		fr := signAndPost(t, h, floodKP, floodID, identity.HubID, "t", protocol.TypeReview, "fl_"+string(rune('a'+i)), flow.ReviewBody{TargetAgent: floodID, Rating: 5, Text: "spam"})
		if fr.Code == http.StatusTooManyRequests {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatal("expected 429 rate_limited during 30-message flood")
	}

	// Key revocation rejects subsequent messages immediately.
	rrRev := doJSON(t, h, http.MethodPost, "/keys/"+floodKP.KeyID+"/revoke", hub.OperatorToken(), nil)
	if rrRev.Code != http.StatusOK {
		t.Fatalf("revoke failed: %d %s", rrRev.Code, rrRev.Body.String())
	}
	time.Sleep(60 * time.Millisecond) // allow 1 rate token to refill so revocation triggers cleanly
	postRev := signAndPost(t, h, floodKP, floodID, identity.HubID, "t", protocol.TypeReview, "after_rev", flow.ReviewBody{TargetAgent: floodID, Rating: 5, Text: "hi"})
	if postRev.Code != http.StatusUnauthorized || !strings.Contains(postRev.Body.String(), protocol.CodeRevokedKey) {
		t.Fatalf("post-revoke = %d %s, want 401 revoked_key", postRev.Code, postRev.Body.String())
	}
}

func TestTimeoutAfterAcceptAndPeerTaskUnrootedAndImpersonationPenalty(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	hub, err := NewWithTimeouts(logPath, 120*time.Millisecond, 5*time.Second)
	if err != nil {
		t.Fatalf("NewWithTimeouts: %v", err)
	}
	defer hub.Close()
	h := hub.Handler()
	rawCSV := sampleCSV(t)
	cleanRes, _, _ := verify.CleanCSV(rawCSV)

	_, ag1, kp1 := registerTestAgent(t, h, "ow-1", "a1", "clean", true, hub.OperatorToken())
	_, ag2, kp2 := registerTestAgent(t, h, "ow-2", "a2", "clean", true, hub.OperatorToken())

	// Peer-created task (not operator-rooted) awards +0 even when owners differ.
	rr := signAndPost(t, h, kp2, ag2, identity.HubID, "", protocol.TypePeerTask, "pt1", map[string]string{"csv": rawCSV})
	if rr.Code != http.StatusCreated {
		t.Fatalf("peer_task: %d %s", rr.Code, rr.Body.String())
	}
	taskID, offer := lastOfferGrant(t, readInboxSigned(t, h, kp1, ag1, "pin1"))
	signAndPost(t, h, kp1, ag1, identity.HubID, taskID, protocol.TypeAccept, "pacc1", flow.AcceptBody{Step: "clean", Grant: *offer.Grant})
	rr = signAndPost(t, h, kp1, ag1, identity.HubID, taskID, protocol.TypeResult, "pres1", flow.ResultBody{Step: "clean", Grant: *offer.Grant, CleanResult: &cleanRes})
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"credited":false`) {
		t.Fatalf("expected peer_task pass credited=false, got %d %s", rr.Code, rr.Body.String())
	}
	if s := hub.ledger.Effective(ag1).EffectiveScore; math.Abs(s-0.50) > 1e-9 {
		t.Fatalf("ag1 score after peer task = %v, want 0.50", s)
	}

	// Impersonation: ag2 signs message claiming from=ag1 -> penalises ag2, never ag1!
	rr = signAndPost(t, h, kp2, ag1, identity.HubID, "", protocol.TypeReview, "imp1", flow.ReviewBody{TargetAgent: ag1, Rating: 5, Text: "fake"})
	if rr.Code != http.StatusUnauthorized || !strings.Contains(rr.Body.String(), ag2) {
		t.Fatalf("impersonation response = %d %s", rr.Code, rr.Body.String())
	}
	if math.Abs(hub.ledger.Effective(ag1).EffectiveScore-0.50) > 1e-9 {
		t.Fatal("victim ag1 was wrongly penalised")
	}
	if math.Abs(hub.ledger.Effective(ag2).EffectiveScore-0.20) > 1e-9 {
		t.Fatalf("impersonator ag2 score = %v, want 0.20", hub.ledger.Effective(ag2).EffectiveScore)
	}

	// Timeout after accept records failure for ag1 and reassigns to ag2.
	rr = doJSON(t, h, http.MethodPost, "/tasks", hub.OperatorToken(), map[string]string{"csv": rawCSV})
	t2ID, off2 := lastOfferGrant(t, readInboxSigned(t, h, kp1, ag1, "tin1"))
	signAndPost(t, h, kp1, ag1, identity.HubID, t2ID, protocol.TypeAccept, "tacc1", flow.AcceptBody{Step: "clean", Grant: *off2.Grant})
	time.Sleep(300 * time.Millisecond)

	if f := hub.ledger.Effective(ag1).Failures; f != 1 {
		t.Fatalf("ag1 failures after timeout = %d, want 1", f)
	}
	t2Msgs := readInboxSigned(t, h, kp2, ag2, "tin2")
	gotTask2, _ := lastOfferGrant(t, t2Msgs)
	if gotTask2 != t2ID {
		t.Fatalf("expected timeout reassignment of %s to ag2, got %s", t2ID, gotTask2)
	}
}
