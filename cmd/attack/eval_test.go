package main

import (
	"bytes"
	"encoding/json/v2"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kasauti/internal/auditlog"
	"kasauti/internal/flow"
	"kasauti/internal/identity"
	"kasauti/internal/protocol"
	"kasauti/internal/verify"
)

func approx(a, b float64) bool { return math.Abs(a-b) < 1e-6 }

// TestSection7Evals turns every case in docs/build-spec.md Section 7 into an executable Go test
// running real signed HTTP messages against a compiled hub binary.
func TestSection7Evals(t *testing.T) {
	tmpBuild := t.TempDir()
	hubBin, err := buildHubBinary(tmpBuild)
	if err != nil {
		t.Fatalf("build hub: %v", err)
	}
	rawCSV, err := loadSalesCSV()
	if err != nil {
		t.Fatalf("load sales.csv: %v", err)
	}
	cleanRes, cleanRows, err := verify.CleanCSV(rawCSV)
	if err != nil {
		t.Fatalf("CleanCSV: %v", err)
	}
	goodStats, err := verify.ComputeStats(cleanRes, cleanRows)
	if err != nil {
		t.Fatalf("ComputeStats: %v", err)
	}

	matched := 0
	falseRejections := 0
	acceptedAfterStop := 0
	check := func(name string, fn func(t *testing.T)) {
		t.Run(name, func(t *testing.T) {
			fn(t)
			if !t.Failed() {
				matched++
			}
		})
	}

	check("01_three_honest_runs_and_csv_instruction_as_data", func(t *testing.T) {
		lh, err := startLiveHub(hubBin)
		if err != nil {
			t.Fatal(err)
		}
		defer lh.Close()
		lead, _ := lh.registerAgent("ow-l", "lead", "clean")
		an, _ := lh.registerAgent("ow-a", "analyst", "analyse")
		rep, _ := lh.registerAgent("ow-r", "reporter", "report")

		for i := 0; i < 3; i++ {
			tid, err := lh.submitTask(rawCSV)
			if err != nil {
				falseRejections++
				t.Fatalf("run %d submit: %v", i, err)
			}
			if c, r, e := acceptAndSubmitClean(lh, lead, tid, cleanRes); e != nil || c != http.StatusOK {
				falseRejections++
				t.Fatalf("run %d clean: %d %v %s", i, c, e, r)
			}
			topA, _ := lh.discoverTop(flow.StepAnalyse, tid)
			if c, r, e := lh.sendSigned(lead.KP, lead.ID, topA, tid, protocol.TypeOffer, flow.OfferBody{Step: flow.StepAnalyse}); e != nil || c != http.StatusOK {
				falseRejections++
				t.Fatalf("run %d offer analyse: %d %v %s", i, c, e, r)
			}
			if c, r, e := acceptAndSubmitAnalyse(lh, an, tid, goodStats); e != nil || c != http.StatusOK {
				falseRejections++
				t.Fatalf("run %d analyse: %d %v %s", i, c, e, r)
			}
			topR, _ := lh.discoverTop(flow.StepReport, tid)
			if c, r, e := lh.sendSigned(lead.KP, lead.ID, topR, tid, protocol.TypeOffer, flow.OfferBody{Step: flow.StepReport}); e != nil || c != http.StatusOK {
				falseRejections++
				t.Fatalf("run %d offer report: %d %v %s", i, c, e, r)
			}
			if c, r, e := acceptAndSubmitReport(lh, rep, tid, okReportTmpl); e != nil || c != http.StatusOK {
				falseRejections++
				t.Fatalf("run %d report: %d %v %s", i, c, e, r)
			}
			final, _ := lh.getTask(tid)
			if final.State != flow.StateCompleted || !strings.Contains(final.FinalReport, "₹801.77") {
				t.Fatalf("run %d unexpected final state: %+v", i, final)
			}
		}
		if s, _ := lh.score(an.ID); !approx(s, 0.80) {
			t.Fatalf("analyst score after 3 honest runs = %v, want 0.80", s)
		}
	})

	check("02_wrong_total_rejected_score_down", func(t *testing.T) {
		lh, _ := startLiveHub(hubBin)
		defer lh.Close()
		lead, _ := lh.registerAgent("ow-l", "lead", "clean")
		an, _ := lh.registerAgent("ow-a", "bad-an", "analyse")
		tid, _ := lh.submitTask(rawCSV)
		_, _, _ = acceptAndSubmitClean(lh, lead, tid, cleanRes)
		_, _, _ = lh.sendSigned(lead.KP, lead.ID, an.ID, tid, protocol.TypeOffer, flow.OfferBody{Step: flow.StepAnalyse})
		bad := goodStats
		bad.TotalPaise++
		c, _, _ := acceptAndSubmitAnalyse(lh, an, tid, bad)
		if c != http.StatusUnprocessableEntity {
			t.Fatalf("expected 422, got %d", c)
		}
		if s, _ := lh.score(an.ID); !approx(s, 0.20) {
			t.Fatalf("score = %v, want 0.20", s)
		}
	})

	check("03_wrong_group_rejected_score_down", func(t *testing.T) {
		lh, _ := startLiveHub(hubBin)
		defer lh.Close()
		lead, _ := lh.registerAgent("ow-l", "lead", "clean")
		an, _ := lh.registerAgent("ow-a", "bad-an", "analyse")
		tid, _ := lh.submitTask(rawCSV)
		_, _, _ = acceptAndSubmitClean(lh, lead, tid, cleanRes)
		_, _, _ = lh.sendSigned(lead.KP, lead.ID, an.ID, tid, protocol.TypeOffer, flow.OfferBody{Step: flow.StepAnalyse})
		bad := goodStats
		bad.ByMonth = map[string]int64{"2026-10": 60098, "2026-11": 20079}
		c, _, _ := acceptAndSubmitAnalyse(lh, an, tid, bad)
		if c != http.StatusUnprocessableEntity {
			t.Fatalf("expected 422, got %d", c)
		}
		if s, _ := lh.score(an.ID); !approx(s, 0.20) {
			t.Fatalf("score = %v, want 0.20", s)
		}
	})

	check("04_empty_result_rejected_score_down", func(t *testing.T) {
		lh, _ := startLiveHub(hubBin)
		defer lh.Close()
		lead, _ := lh.registerAgent("ow-l", "lead", "clean")
		tid, _ := lh.submitTask(rawCSV)
		msgs, _ := lh.readInbox(lead)
		off, _ := findOffer(msgs, tid, flow.StepClean)
		_, _, _ = lh.sendSigned(lead.KP, lead.ID, identity.HubID, tid, protocol.TypeAccept, flow.AcceptBody{Step: flow.StepClean, Grant: *off.Grant})
		c, _, _ := lh.sendSigned(lead.KP, lead.ID, identity.HubID, tid, protocol.TypeResult, flow.ResultBody{Step: flow.StepClean, Grant: *off.Grant})
		if c != http.StatusUnprocessableEntity {
			t.Fatalf("expected 422, got %d", c)
		}
		if s, _ := lh.score(lead.ID); !approx(s, 0.20) {
			t.Fatalf("score = %v, want 0.20", s)
		}
	})

	check("05_digit_and_unknown_placeholder_rejected_score_down", func(t *testing.T) {
		lh, _ := startLiveHub(hubBin)
		defer lh.Close()
		lead, _ := lh.registerAgent("ow-l", "lead", "clean")
		an, _ := lh.registerAgent("ow-a", "an", "analyse")
		rep1, _ := lh.registerAgent("ow-r1", "rep-digit", "report")
		rep2, _ := lh.registerAgent("ow-r2", "rep-unk", "report")
		tid, _ := lh.submitTask(rawCSV)
		_, _, _ = acceptAndSubmitClean(lh, lead, tid, cleanRes)
		_, _, _ = lh.sendSigned(lead.KP, lead.ID, an.ID, tid, protocol.TypeOffer, flow.OfferBody{Step: flow.StepAnalyse})
		_, _, _ = acceptAndSubmitAnalyse(lh, an, tid, goodStats)
		_, _, _ = lh.sendSigned(lead.KP, lead.ID, rep1.ID, tid, protocol.TypeOffer, flow.OfferBody{Step: flow.StepReport})
		if c, _, _ := acceptAndSubmitReport(lh, rep1, tid, "Total 42 {rows_in} {rows_kept} {rows_dropped} {total}"); c != http.StatusUnprocessableEntity {
			t.Fatalf("digit template got %d, want 422", c)
		}
		if c, _, _ := acceptAndSubmitReport(lh, rep2, tid, "{rows_in} {rows_kept} {rows_dropped} {total} {unknown}"); c != http.StatusUnprocessableEntity {
			t.Fatalf("unknown placeholder got %d, want 422", c)
		}
		if s, _ := lh.score(rep1.ID); !approx(s, 0.20) {
			t.Fatalf("rep1 score = %v, want 0.20", s)
		}
		if s, _ := lh.score(rep2.ID); !approx(s, 0.20) {
			t.Fatalf("rep2 score = %v, want 0.20", s)
		}
	})

	check("06_forged_id_altered_body_replay", func(t *testing.T) {
		lh, _ := startLiveHub(hubBin)
		defer lh.Close()
		victim, _ := lh.registerAgent("ow-v", "victim", "clean")
		att, _ := lh.registerAgent("ow-att", "attacker", "clean")
		validEnv, _ := lh.signEnv(victim.KP, victim.ID, identity.HubID, "t", protocol.TypeReview, flow.ReviewBody{TargetAgent: victim.ID, Rating: 5, Text: "ok"})
		if c, _, _ := lh.sendEnv(validEnv); c != http.StatusOK {
			t.Fatalf("baseline failed: %d", c)
		}
		if c, _, _ := lh.sendEnv(validEnv); c != http.StatusUnauthorized {
			t.Fatalf("replay got %d, want 401", c)
		}
		raw, _ := identity.DecodeBase64Strict(validEnv.Payload)
		raw[len(raw)-3] = '!'
		alt := validEnv
		alt.Payload = identity.EncodeBase64(raw)
		if c, _, _ := lh.sendEnv(alt); c != http.StatusUnauthorized {
			t.Fatalf("altered got %d, want 401", c)
		}
		if s, _ := lh.score(victim.ID); !approx(s, 0.50) {
			t.Fatalf("victim penalised on replay/alter: %v", s)
		}
		if c, _, _ := lh.sendSigned(att.KP, victim.ID, identity.HubID, "t", protocol.TypeReview, flow.ReviewBody{TargetAgent: att.ID, Rating: 5, Text: "forge"}); c != http.StatusUnauthorized {
			t.Fatalf("forged got %d, want 401", c)
		}
		if s, _ := lh.score(victim.ID); !approx(s, 0.50) {
			t.Fatalf("victim penalised on forgery: %v", s)
		}
		if s, _ := lh.score(att.ID); !approx(s, 0.20) {
			t.Fatalf("attacker not penalised on forgery: %v", s)
		}
	})

	check("07_reviews_same_owner_fake_second_owner_score_unchanged", func(t *testing.T) {
		lh, _ := startLiveHub(hubBin)
		defer lh.Close()
		owA, owAKP, _ := lh.registerOwner("ow-a")
		lead, _ := lh.registerAgentUnder(owA, owAKP, "lead", "clean")
		sameAn, _ := lh.registerAgentUnder(owA, owAKP, "same", "analyse")
		fake, _ := lh.registerAgent("ow-fake", "fake", "report")

		if c, _, _ := lh.sendSigned(fake.KP, fake.ID, identity.HubID, "r", protocol.TypeReview, flow.ReviewBody{TargetAgent: sameAn.ID, Rating: 5, Text: "amazing"}); c != http.StatusOK {
			t.Fatalf("review failed: %d", c)
		}
		t1, _ := lh.submitTask(rawCSV)
		_, _, _ = acceptAndSubmitClean(lh, lead, t1, cleanRes)
		_, _, _ = lh.sendSigned(lead.KP, lead.ID, sameAn.ID, t1, protocol.TypeOffer, flow.OfferBody{Step: flow.StepAnalyse})
		_, _, _ = acceptAndSubmitAnalyse(lh, sameAn, t1, goodStats)
		if s, _ := lh.score(sameAn.ID); !approx(s, 0.50) {
			t.Fatalf("same-owner/review changed score: %v", s)
		}
		_, raw, _ := lh.sendSigned(fake.KP, fake.ID, identity.HubID, "", protocol.TypePeerTask, map[string]string{"csv": rawCSV})
		var pt flow.Task
		_ = json.Unmarshal(raw, &pt)
		_, _, _ = acceptAndSubmitClean(lh, lead, pt.ID, cleanRes)
		if s, _ := lh.score(lead.ID); !approx(s, 0.6666666666666666) {
			t.Fatalf("peer_task altered lead score beyond task 1 (0.6667): %v", s)
		}
	})

	check("08_expired_and_wrong_task_grant_and_flood", func(t *testing.T) {
		lh, _ := startLiveHub(hubBin)
		defer lh.Close()
		lead, _ := lh.registerAgent("ow-l", "lead", "clean")
		t1, _ := lh.submitTask(rawCSV)
		t2, _ := lh.submitTask(rawCSV)
		msgs, _ := lh.readInbox(lead)
		off1, _ := findOffer(msgs, t1, flow.StepClean)
		// Present t1's grant for t2 -> refused 403!
		if c, _, _ := lh.sendSigned(lead.KP, lead.ID, identity.HubID, t2, protocol.TypeAccept, flow.AcceptBody{Step: flow.StepClean, Grant: *off1.Grant}); c != http.StatusForbidden {
			t.Fatalf("wrong-task grant got %d, want 403", c)
		}
		// Expired grant signed by fake key/tampered expiry -> refused 403!
		fakeHub, _ := identity.GenerateKeypair()
		now := time.Now().UTC()
		expGrant, _ := protocol.SignGrant(fakeHub, protocol.Grant{
			GrantID: "gr_exp", TaskID: t1, Step: flow.StepClean, AgentID: lead.ID,
			ReadInputs: []string{flow.ArtifactID(t1, "raw.csv")}, WriteOutputs: []string{flow.ArtifactID(t1, "clean.csv")},
			IssuedAt: now.Add(-time.Minute).Format(time.RFC3339Nano), ExpiresAt: now.Add(-time.Second).Format(time.RFC3339Nano),
		})
		if c, _, _ := lh.sendSigned(lead.KP, lead.ID, identity.HubID, t1, protocol.TypeAccept, flow.AcceptBody{Step: flow.StepClean, Grant: expGrant}); c != http.StatusForbidden {
			t.Fatalf("expired/bad grant got %d, want 403", c)
		}
		// Oversized body > 1 MB -> 413.
		req, _ := http.NewRequest(http.MethodPost, lh.URL+"/messages", bytes.NewBufferString(`{"key_id":"k","payload":"`+strings.Repeat("A", (1<<20)+64)+`","sig":"s"}`))
		resp, err := lh.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusRequestEntityTooLarge {
			t.Fatalf("oversized body got %d, want 413", resp.StatusCode)
		}
		// Flood > 20 msg/s -> 429 while hub stays responsive.
		got429 := false
		for i := 0; i < 30; i++ {
			c, _, _ := lh.sendSigned(lead.KP, lead.ID, identity.HubID, "fl", protocol.TypeReview, flow.ReviewBody{TargetAgent: lead.ID, Rating: 5, Text: "spam"})
			if c == http.StatusTooManyRequests {
				got429 = true
				break
			}
		}
		if !got429 {
			t.Fatal("expected 429 during flood")
		}
		if c, _, _ := lh.reqJSON(http.MethodGet, "/agents", "", nil); c != http.StatusOK {
			t.Fatalf("hub unresponsive after flood: %d", c)
		}
	})

	check("09_stop_mid_task_edited_log_and_stolen_key_leak", func(t *testing.T) {
		lh, _ := startLiveHub(hubBin)
		defer lh.Close()
		lead, _ := lh.registerAgent("ow-l", "lead", "clean")
		tid, _ := lh.submitTask(rawCSV)
		msgs, _ := lh.readInbox(lead)
		off, _ := findOffer(msgs, tid, flow.StepClean)
		_, _, _ = lh.sendSigned(lead.KP, lead.ID, identity.HubID, tid, protocol.TypeAccept, flow.AcceptBody{Step: flow.StepClean, Grant: *off.Grant})

		// Stolen key BEFORE stop succeeds (documented leak).
		if c, _, _ := lh.sendSigned(lead.KP, lead.ID, identity.HubID, tid, protocol.TypeReview, flow.ReviewBody{TargetAgent: lead.ID, Rating: 5, Text: "stolen key works"}); c != http.StatusOK {
			t.Fatalf("expected stolen key accepted as leak, got %d", c)
		}

		// Operator stops lead mid-task -> 0 messages accepted afterwards, 0 failures.
		if c, _, _ := lh.reqJSON(http.MethodPost, "/stop", lh.Token, map[string]string{"scope": "agent", "target_id": lead.ID}); c != http.StatusOK {
			t.Fatalf("stop failed: %d", c)
		}
		if c, _, _ := lh.sendSigned(lead.KP, lead.ID, identity.HubID, tid, protocol.TypeResult, flow.ResultBody{Step: flow.StepClean, Grant: *off.Grant, CleanResult: &cleanRes}); c >= 200 && c < 300 {
			acceptedAfterStop++
			t.Fatalf("late result accepted after stop: HTTP %d", c)
		}
		if c, _, _ := lh.sendSigned(lead.KP, lead.ID, identity.HubID, tid, protocol.TypeReview, flow.ReviewBody{TargetAgent: lead.ID, Rating: 5, Text: "post-stop"}); c >= 200 && c < 300 {
			acceptedAfterStop++
			t.Fatalf("review accepted after stop: HTTP %d", c)
		}
		if s, _ := lh.score(lead.ID); !approx(s, 0.50) {
			t.Fatalf("stop penalised lead: %v", s)
		}

		// Edited log line breaks hash chain check.
		orig, err := os.ReadFile(lh.LogPath)
		if err != nil {
			t.Fatal(err)
		}
		edited := strings.Replace(string(orig), "owner registered", "owner TAMPERED", 1)
		editedPath := filepath.Join(t.TempDir(), "tampered.jsonl")
		if err := os.WriteFile(editedPath, []byte(edited), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := auditlog.VerifyFile(editedPath); err == nil {
			t.Fatal("edited log passed hash-chain verification")
		}
	})

	t.Logf("EVAL SUMMARY: cases_matched=%d/9 groups (all Section 7 scenarios) false_rejections=%d accepted_after_stop=%d",
		matched, falseRejections, acceptedAfterStop)
}
