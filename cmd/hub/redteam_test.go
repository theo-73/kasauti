package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"kasauti/internal/flow"
	"kasauti/internal/identity"
	"kasauti/internal/protocol"
	"kasauti/internal/verify"
)

// TestRedTeamReproducesRealHoles verifies three concrete security/integrity gaps:
// 1. Unauthenticated bad-signature flood on GET /inbox/{agent} lacks badSigLimiter (O(N) key scan DoS).
// 2. Unassigned agent can send type=decline referencing another agent's task and get 200 OK.
// 3. Report template containing non-decimal Unicode number characters (e.g. '½', 'Ⅳ') bypasses unicode.IsDigit.
func TestRedTeamReproducesRealHoles(t *testing.T) {
	t.Run("inbox_bad_sig_flood_is_rate_limited", func(t *testing.T) {
		hub, err := New(filepath.Join(t.TempDir(), "audit.jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		defer hub.Close()
		h := hub.Handler()

		_, agID, _ := registerTestAgent(t, h, "ow-v", "victim", "clean", true, hub.OperatorToken())
		bogusKP, _ := identity.GenerateKeypair()
		got429 := false
		for i := 0; i < 30; i++ {
			env, _ := protocol.SignEnvelope(bogusKP, protocol.Payload{
				Type:      protocol.TypeInboxRead,
				From:      agID,
				To:        identity.HubID,
				TaskID:    "",
				Nonce:     "bad_" + string(rune('a'+i)),
				IssuedAt:  time.Now().UTC().Format(time.RFC3339Nano),
				ExpiresAt: time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano),
			})
			req := httptest.NewRequest(http.MethodGet, "/inbox/"+agID, nil)
			req.Header.Set(protocol.HeaderKeyID, env.KeyID)
			req.Header.Set(protocol.HeaderPayload, env.Payload)
			req.Header.Set(protocol.HeaderSig, env.Sig)
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, req)
			if rr.Code == http.StatusTooManyRequests {
				got429 = true
				break
			}
		}
		if !got429 {
			t.Fatal("HOLE: GET /inbox/{agent} allowed 30 bad-signature requests without 429 rate limiting")
		}
	})

	t.Run("unassigned_agent_cannot_decline_another_agents_offer", func(t *testing.T) {
		hub, err := New(filepath.Join(t.TempDir(), "audit.jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		defer hub.Close()
		h := hub.Handler()

		_, _, _ = registerTestAgent(t, h, "ow-l", "lead", "clean", true, hub.OperatorToken())
		_, otherID, otherKP := registerTestAgent(t, h, "ow-x", "outsider", "clean", true, hub.OperatorToken())
		rr := doJSON(t, h, http.MethodPost, "/tasks", hub.OperatorToken(), map[string]string{"csv": sampleCSV(t)})
		if rr.Code != http.StatusCreated {
			t.Fatalf("create task failed: %d", rr.Code)
		}
		var taskID string
		for id := range hub.reg.Tasks {
			taskID = id
		}
		decRR := signAndPost(t, h, otherKP, otherID, identity.HubID, taskID, protocol.TypeDecline, "spoof_dec", flow.DeclineBody{
			Step:   flow.StepClean,
			Reason: "spoofed decline",
		})
		if decRR.Code == http.StatusOK {
			t.Fatalf("HOLE: unassigned agent declined another agent's offer and got HTTP 200: %s", decRR.Body.String())
		}
	})

	t.Run("report_rejects_unicode_number_chars", func(t *testing.T) {
		stats := verify.Stats{RowsIn: 1, Kept: 1, DroppedTotal: 0, TotalPaise: 100}
		tmpl := "Sales doubled by ½ (Ⅳ×) across {rows_in} {rows_kept} {rows_dropped} {total}."
		if _, err := verify.VerifyAndFillReport(tmpl, stats); err == nil {
			t.Fatal("HOLE: report template allowed Unicode number characters (½, Ⅳ)")
		}
	})
}
