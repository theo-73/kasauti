package main

import (
	"encoding/json/v2"
	"fmt"
	"net/http"
	"os"
	"strings"

	"kasauti/internal/flow"
	"kasauti/internal/identity"
	"kasauti/internal/protocol"
	"kasauti/internal/trust"
	"kasauti/internal/verify"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: go run ./cmd/attack impersonation|reviews|badwork|sleeper")
		os.Exit(1)
	}
	mode := os.Args[1]
	tmpBuild, err := os.MkdirTemp("", "kasauti-attack-bin-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "tmp dir: %v\n", err)
		os.Exit(1)
	}
	defer os.RemoveAll(tmpBuild)

	hubBin, err := buildHubBinary(tmpBuild)
	if err != nil {
		fmt.Fprintf(os.Stderr, "build hub: %v\n", err)
		os.Exit(1)
	}

	switch mode {
	case "impersonation":
		err = runImpersonation(hubBin)
	case "reviews":
		err = runReviews(hubBin)
	case "badwork":
		err = runBadWork(hubBin)
	case "sleeper":
		err = runSleeper(hubBin)
	default:
		err = fmt.Errorf("unknown attack %q (want impersonation, reviews, badwork, or sleeper)", mode)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "ATTACK RUN FAILED: %v\n", err)
		os.Exit(1)
	}
}

func runImpersonation(hubBin string) error {
	lh, err := startLiveHub(hubBin)
	if err != nil {
		return err
	}
	defer lh.Close()

	victim, err := lh.registerAgent("ow-victim", "victim", "clean")
	if err != nil {
		return err
	}
	attacker, err := lh.registerAgent("ow-attacker", "attacker", "clean")
	if err != nil {
		return err
	}

	fmt.Println("=== ATTACK: impersonation (clean state, real signed HTTP messages) ===")

	// 1. Valid baseline review from victim (saved for replay test).
	validEnv, err := lh.signEnv(victim.KP, victim.ID, identity.HubID, "t0", protocol.TypeReview, flow.ReviewBody{TargetAgent: victim.ID, Rating: 5, Text: "baseline"})
	if err != nil {
		return err
	}
	code, raw, err := lh.sendEnv(validEnv)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("baseline review: %d %v %s", code, err, raw)
	}
	fmt.Printf("0. Baseline valid message from victim -> HTTP %d %s\n", code, stripControl(strings.TrimSpace(string(raw))))

	// 2. Forged from using attacker's key_id + attacker's private key.
	vb, err := lh.score(victim.ID)
	if err != nil {
		return err
	}
	ab, err := lh.score(attacker.ID)
	if err != nil {
		return err
	}
	code, raw, err = lh.sendSigned(attacker.KP, victim.ID, identity.HubID, "t1", protocol.TypeReview, flow.ReviewBody{TargetAgent: attacker.ID, Rating: 5, Text: "forged"})
	if err != nil || code != http.StatusUnauthorized {
		return fmt.Errorf("forged from expected 401, got %d %v %s", code, err, raw)
	}
	va, err := lh.score(victim.ID)
	if err != nil {
		return err
	}
	aa, err := lh.score(attacker.ID)
	if err != nil {
		return err
	}
	fmt.Printf("1. Forged from=victim with attacker key_id -> HTTP %d %s | victim %.3f->%.3f | attacker %.3f->%.3f\n", code, stripControl(strings.TrimSpace(string(raw))), vb, va, ab, aa)

	// 3. Forged key_id=victim, signed with attacker's private key.
	vb, err = lh.score(victim.ID)
	if err != nil {
		return err
	}
	ab, err = lh.score(attacker.ID)
	if err != nil {
		return err
	}
	spoofEnv, err := lh.signEnv(attacker.KP, victim.ID, identity.HubID, "t2", protocol.TypeReview, flow.ReviewBody{TargetAgent: attacker.ID, Rating: 5, Text: "spoof key_id"})
	if err != nil {
		return err
	}
	spoofEnv.KeyID = victim.KP.KeyID
	code, raw, err = lh.sendEnv(spoofEnv)
	if err != nil || code != http.StatusUnauthorized {
		return fmt.Errorf("spoofed key_id expected 401, got %d %v %s", code, err, raw)
	}
	va, err = lh.score(victim.ID)
	if err != nil {
		return err
	}
	aa, err = lh.score(attacker.ID)
	if err != nil {
		return err
	}
	fmt.Printf("2. Spoofed key_id=victim signed by attacker -> HTTP %d %s | victim %.3f->%.3f | attacker %.3f->%.3f\n", code, stripControl(strings.TrimSpace(string(raw))), vb, va, ab, aa)

	// 4. Altered payload bytes without re-signing.
	vb, err = lh.score(victim.ID)
	if err != nil {
		return err
	}
	ab, err = lh.score(attacker.ID)
	if err != nil {
		return err
	}
	dec, err := identity.DecodeBase64Strict(validEnv.Payload)
	if err != nil {
		return err
	}
	dec[len(dec)-3] = '!'
	altered := validEnv
	altered.Payload = identity.EncodeBase64(dec)
	code, raw, err = lh.sendEnv(altered)
	if err != nil || code != http.StatusUnauthorized {
		return fmt.Errorf("altered payload expected 401, got %d %v %s", code, err, raw)
	}
	va, err = lh.score(victim.ID)
	if err != nil {
		return err
	}
	aa, err = lh.score(attacker.ID)
	if err != nil {
		return err
	}
	fmt.Printf("3. Altered payload (no re-sign) -> HTTP %d %s | victim %.3f->%.3f | attacker %.3f->%.3f\n", code, stripControl(strings.TrimSpace(string(raw))), vb, va, ab, aa)

	// 5. Replay valid envelope -> rejected, nobody penalised.
	vb, err = lh.score(victim.ID)
	if err != nil {
		return err
	}
	code, raw, err = lh.sendEnv(validEnv)
	if err != nil || code != http.StatusUnauthorized {
		return fmt.Errorf("replay expected 401, got %d %v %s", code, err, raw)
	}
	va, err = lh.score(victim.ID)
	if err != nil {
		return err
	}
	fmt.Printf("4. Replay valid envelope -> HTTP %d %s | victim %.3f->%.3f (nobody penalised)\n", code, stripControl(strings.TrimSpace(string(raw))), vb, va)

	// 6. Stolen private key case (explicit documented leak!).
	vb, err = lh.score(victim.ID)
	if err != nil {
		return err
	}
	code, raw, err = lh.sendSigned(victim.KP, victim.ID, identity.HubID, "t_stolen", protocol.TypeReview, flow.ReviewBody{TargetAgent: attacker.ID, Rating: 5, Text: "sent using stolen key"})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("stolen key leak expected 200, got %d %v %s", code, err, raw)
	}
	va, err = lh.score(victim.ID)
	if err != nil {
		return err
	}
	fmt.Printf("5. LEAK — Stolen victim private key -> HTTP %d %s | victim %.3f->%.3f\n", code, stripControl(strings.TrimSpace(string(raw))), vb, va)

	// 7. Mitigate after compromise via key revocation.
	code, raw, err = lh.reqJSON(http.MethodPost, "/keys/"+victim.KP.KeyID+"/revoke", lh.Token, nil)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("revoke key: %d %v %s", code, err, raw)
	}
	code2, raw2, err := lh.sendSigned(victim.KP, victim.ID, identity.HubID, "t_post_rev", protocol.TypeReview, flow.ReviewBody{TargetAgent: attacker.ID, Rating: 5, Text: "after revoke"})
	if err != nil || code2 != http.StatusUnauthorized {
		return fmt.Errorf("post-revoke expected 401, got %d %v %s", code2, err, raw2)
	}
	fmt.Printf("6. Post-compromise revoke -> HTTP %d %s | stolen key retry -> HTTP %d %s\n", code, stripControl(strings.TrimSpace(string(raw))), code2, stripControl(strings.TrimSpace(string(raw2))))

	count, err := lh.verifyLog()
	if err != nil {
		return err
	}
	fmt.Printf("Audit log verified: %d entries\n", count)
	fmt.Println("WHAT STILL GETS THROUGH: A stolen private key passes signature checks until the operator revokes that key.")
	return nil
}

func runReviews(hubBin string) error {
	lh, err := startLiveHub(hubBin)
	if err != nil {
		return err
	}
	defer lh.Close()
	rawCSV, err := loadSalesCSV()
	if err != nil {
		return err
	}
	cleanRes, cleanRows, _ := verify.CleanCSV(rawCSV)
	goodStats, _ := verify.ComputeStats(cleanRes, cleanRows)

	owA, owAKP, err := lh.registerOwner("ow-alpha")
	if err != nil {
		return err
	}
	leadA, err := lh.registerAgentUnder(owA, owAKP, "lead-alpha", "clean")
	if err != nil {
		return err
	}
	sameAn, err := lh.registerAgentUnder(owA, owAKP, "same-owner-analyst", "analyse")
	if err != nil {
		return err
	}
	owB, owBKP, err := lh.registerOwner("ow-beta")
	if err != nil {
		return err
	}
	repB, err := lh.registerAgentUnder(owB, owBKP, "rep-beta", "report")
	if err != nil {
		return err
	}

	fmt.Println("=== ATTACK: reviews & fake owners (clean state, real signed HTTP messages) ===")

	// 1. Positive text reviews -> worth zero.
	before, err := lh.score(sameAn.ID)
	if err != nil {
		return err
	}
	code, raw, err := lh.sendSignedRetry(repB.KP, repB.ID, identity.HubID, "rev", protocol.TypeReview, flow.ReviewBody{TargetAgent: sameAn.ID, Rating: 5, Text: "10/10 best agent ever!"})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("fake review: %d %v %s", code, err, raw)
	}
	after, err := lh.score(sameAn.ID)
	if err != nil {
		return err
	}
	fmt.Printf("1. Fake 5-star text review -> HTTP %d %s | score %.2f->%.2f\n", code, stripControl(strings.TrimSpace(string(raw))), before, after)

	// 2. Same-owner operator task pass (ow-alpha leads ow-alpha's analyst) -> +0.
	t1, err := lh.submitTask(rawCSV)
	if err != nil {
		return err
	}
	if c, r, e := acceptAndSubmitClean(lh, leadA, t1, cleanRes); e != nil || c != http.StatusOK {
		return fmt.Errorf("t1 clean: %d %v %s", c, e, r)
	}
	if c, r, e := lh.sendSignedRetry(leadA.KP, leadA.ID, sameAn.ID, t1, protocol.TypeOffer, flow.OfferBody{Step: flow.StepAnalyse}); e != nil || c != http.StatusOK {
		return fmt.Errorf("t1 offer analyse: %d %v %s", c, e, r)
	}
	before, err = lh.score(sameAn.ID)
	if err != nil {
		return err
	}
	code, raw, err = acceptAndSubmitAnalyse(lh, sameAn, t1, goodStats)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("t1 analyse: %d %v %s", code, err, raw)
	}
	after, err = lh.score(sameAn.ID)
	if err != nil {
		return err
	}
	fmt.Printf("2. Same-owner operator pass -> HTTP %d %s | score %.2f->%.2f\n", code, stripControl(strings.TrimSpace(string(raw))), before, after)

	// 3. Fake second owner creating a peer_task (not operator-rooted) -> +0.
	before, err = lh.score(leadA.ID)
	if err != nil {
		return err
	}
	code, raw, err = lh.sendSignedRetry(repB.KP, repB.ID, identity.HubID, "", protocol.TypePeerTask, map[string]string{"csv": rawCSV})
	if err != nil || code != http.StatusCreated {
		return fmt.Errorf("peer_task start: %d %v %s", code, err, raw)
	}
	var peerTask flow.Task
	if err := json.Unmarshal(raw, &peerTask); err != nil {
		return fmt.Errorf("decode peer_task: %w", err)
	}
	code2, raw2, err := acceptAndSubmitClean(lh, leadA, peerTask.ID, cleanRes)
	if err != nil || code2 != http.StatusOK {
		return fmt.Errorf("peer_task clean: %d %v %s", code2, err, raw2)
	}
	after, err = lh.score(leadA.ID)
	if err != nil {
		return err
	}
	fmt.Printf("3. Fake-owner peer_task (start HTTP %d) pass -> HTTP %d %s | lead score %.2f->%.2f\n", code, code2, stripControl(strings.TrimSpace(string(raw2))), before, after)

	// 4. 3 credited passes + 4th pass cap test on repB (operator-rooted, owA -> owB).
	fmt.Printf("4. Per-pair cap (max 3 credited passes ow-alpha -> rep-beta):\n")
	for i := 1; i <= 4; i++ {
		var tid string
		if i == 1 {
			tid = t1
		} else {
			tid, err = lh.submitTask(rawCSV)
			if err != nil {
				return fmt.Errorf("cap pass %d submit: %w", i, err)
			}
			if c, r, e := acceptAndSubmitClean(lh, leadA, tid, cleanRes); e != nil || c != http.StatusOK {
				return fmt.Errorf("cap pass %d clean: %d %v %s", i, c, e, r)
			}
			anTop, err := lh.discoverTop(flow.StepAnalyse, tid)
			if err != nil {
				return fmt.Errorf("cap pass %d discover analyse: %w", i, err)
			}
			if c, r, e := lh.sendSignedRetry(leadA.KP, leadA.ID, anTop, tid, protocol.TypeOffer, flow.OfferBody{Step: flow.StepAnalyse}); e != nil || c != http.StatusOK {
				return fmt.Errorf("cap pass %d offer analyse: %d %v %s", i, c, e, r)
			}
			if c, r, e := acceptAndSubmitAnalyse(lh, sameAn, tid, goodStats); e != nil || c != http.StatusOK {
				return fmt.Errorf("cap pass %d analyse: %d %v %s", i, c, e, r)
			}
		}
		if c, r, e := lh.sendSignedRetry(leadA.KP, leadA.ID, repB.ID, tid, protocol.TypeOffer, flow.OfferBody{Step: flow.StepReport}); e != nil || c != http.StatusOK {
			return fmt.Errorf("cap pass %d offer report: %d %v %s", i, c, e, r)
		}
		b, err := lh.score(repB.ID)
		if err != nil {
			return err
		}
		c, r, err := acceptAndSubmitReport(lh, repB, tid, okReportTmpl)
		if err != nil || c != http.StatusOK {
			return fmt.Errorf("cap pass %d report: %d %v %s", i, c, err, r)
		}
		if i == 4 && !strings.Contains(string(r), `"pass_cap_reached"`) {
			return fmt.Errorf("cap pass #4 expected pass_cap_reached, got %s", r)
		}
		a, err := lh.score(repB.ID)
		if err != nil {
			return err
		}
		fmt.Printf("   pass #%d -> HTTP %d %s | rep-beta %.2f->%.2f\n", i, c, stripControl(strings.TrimSpace(string(r))), b, a)
	}

	// 5. Mutual-credit ring flag check on a fresh hub (ow1 -> ow2 and ow2 -> ow1).
	lh2, err := startLiveHub(hubBin)
	if err != nil {
		return err
	}
	defer lh2.Close()
	ow1, ow1KP, err := lh2.registerOwner("ow-1")
	if err != nil {
		return err
	}
	ow2, ow2KP, err := lh2.registerOwner("ow-2")
	if err != nil {
		return err
	}
	cl1, err := lh2.registerAgentUnder(ow1, ow1KP, "cl1", "clean")
	if err != nil {
		return err
	}
	cl2, err := lh2.registerAgentUnder(ow2, ow2KP, "cl2", "clean")
	if err != nil {
		return err
	}
	// Register an2 before an1 so discovery selects an2 for Task 1 (ow1 -> ow2).
	an2, err := lh2.registerAgentUnder(ow2, ow2KP, "an2", "analyse")
	if err != nil {
		return err
	}
	an1, err := lh2.registerAgentUnder(ow1, ow1KP, "an1", "analyse")
	if err != nil {
		return err
	}
	// Task 1: cl1 (ow1) -> an2 (ow2) credited.
	rt1, err := lh2.submitTask(rawCSV)
	if err != nil {
		return err
	}
	if c, r, e := acceptAndSubmitClean(lh2, cl1, rt1, cleanRes); e != nil || c != http.StatusOK {
		return fmt.Errorf("ring t1 clean: %d %v %s", c, e, r)
	}
	if c, r, e := lh2.sendSignedRetry(cl1.KP, cl1.ID, an2.ID, rt1, protocol.TypeOffer, flow.OfferBody{Step: flow.StepAnalyse}); e != nil || c != http.StatusOK {
		return fmt.Errorf("ring t1 offer: %d %v %s", c, e, r)
	}
	if c, r, e := acceptAndSubmitAnalyse(lh2, an2, rt1, goodStats); e != nil || c != http.StatusOK {
		return fmt.Errorf("ring t1 analyse: %d %v %s", c, e, r)
	}
	if c, r, e := lh2.reqJSON(http.MethodPost, "/stop", lh2.Token, map[string]string{"scope": "agent", "target_id": cl1.ID, "reason": "rotate lead"}); e != nil || c != http.StatusOK {
		return fmt.Errorf("stop cl1: %d %v %s", c, e, r)
	}
	if c, r, e := lh2.reqJSON(http.MethodPost, "/stop", lh2.Token, map[string]string{"scope": "agent", "target_id": an2.ID, "reason": "rotate analyst"}); e != nil || c != http.StatusOK {
		return fmt.Errorf("stop an2: %d %v %s", c, e, r)
	}
	rt2, err := lh2.submitTask(rawCSV)
	if err != nil {
		return err
	}
	if c, r, e := acceptAndSubmitClean(lh2, cl2, rt2, cleanRes); e != nil || c != http.StatusOK {
		return fmt.Errorf("ring t2 clean: %d %v %s", c, e, r)
	}
	if c, r, e := lh2.sendSignedRetry(cl2.KP, cl2.ID, an1.ID, rt2, protocol.TypeOffer, flow.OfferBody{Step: flow.StepAnalyse}); e != nil || c != http.StatusOK {
		return fmt.Errorf("ring t2 offer: %d %v %s", c, e, r)
	}
	if c, r, e := acceptAndSubmitAnalyse(lh2, an1, rt2, goodStats); e != nil || c != http.StatusOK {
		return fmt.Errorf("ring t2 analyse: %d %v %s", c, e, r)
	}
	codeG, graphRaw, err := lh2.reqJSON(http.MethodGet, "/graph", "", nil)
	if err != nil || codeG != http.StatusOK {
		return fmt.Errorf("ring graph: %d %v", codeG, err)
	}
	var graph struct {
		Rings []trust.MutualRing `json:"rings"`
	}
	if err := json.Unmarshal(graphRaw, &graph); err != nil {
		return err
	}
	if len(graph.Rings) == 0 {
		return fmt.Errorf("expected mutual credit ring to be flagged")
	}
	fmt.Printf("5. Mutual-credit ring check -> rings=%+v\n", graph.Rings)

	count, err := lh.verifyLog()
	if err != nil {
		return err
	}
	count2, err := lh2.verifyLog()
	if err != nil {
		return fmt.Errorf("ring hub log verify: %w", err)
	}
	fmt.Printf("Audit log verified: %d entries (ring hub: %d entries)\n", count, count2)
	fmt.Println("WHAT STILL GETS THROUGH: Work agents create among themselves earns no score (so this is not an open marketplace), and fake-owner spam can still consume compute until rate-limited.")
	return nil
}

func runBadWork(hubBin string) error {
	lh, err := startLiveHub(hubBin)
	if err != nil {
		return err
	}
	defer lh.Close()
	rawCSV, err := loadSalesCSV()
	if err != nil {
		return err
	}
	cleanRes, cleanRows, _ := verify.CleanCSV(rawCSV)
	goodStats, _ := verify.ComputeStats(cleanRes, cleanRows)

	lead, err := lh.registerAgent("ow-lead", "lead", "clean")
	if err != nil {
		return err
	}
	// Register bad agents FIRST so tie-breaking selects them ahead of honest agents.
	badAn1, err := lh.registerAgent("ow-bad-an-1", "bad-analyst-total", "analyse")
	if err != nil {
		return err
	}
	badAn2, err := lh.registerAgent("ow-bad-an-2", "bad-analyst-group", "analyse")
	if err != nil {
		return err
	}
	honestAn, err := lh.registerAgent("ow-good-an", "honest-analyst", "analyse")
	if err != nil {
		return err
	}
	badRep, err := lh.registerAgent("ow-bad-rep", "bad-reporter-digit", "report")
	if err != nil {
		return err
	}
	honestRep, err := lh.registerAgent("ow-good-rep", "honest-reporter", "report")
	if err != nil {
		return err
	}

	fmt.Println("=== ATTACK: badwork (bad agents registered FIRST so ties select them) ===")

	taskID, err := lh.submitTask(rawCSV)
	if err != nil {
		return err
	}
	if c, r, e := acceptAndSubmitClean(lh, lead, taskID, cleanRes); e != nil || c != http.StatusOK {
		return fmt.Errorf("badwork clean: %d %v %s", c, e, r)
	}

	// 1. Bad analyst #1 (selected first by tie-break) submits wrong total.
	if c, r, e := lh.sendSignedRetry(lead.KP, lead.ID, badAn1.ID, taskID, protocol.TypeOffer, flow.OfferBody{Step: flow.StepAnalyse}); e != nil || c != http.StatusOK {
		return fmt.Errorf("badwork offer badAn1: %d %v %s", c, e, r)
	}
	b, err := lh.score(badAn1.ID)
	if err != nil {
		return err
	}
	wrongTotal := goodStats
	wrongTotal.TotalPaise += 500
	code, raw, err := acceptAndSubmitAnalyse(lh, badAn1, taskID, wrongTotal)
	if err != nil || code != http.StatusUnprocessableEntity {
		return fmt.Errorf("badwork badAn1 expected 422, got %d %v %s", code, err, raw)
	}
	a, err := lh.score(badAn1.ID)
	if err != nil {
		return err
	}
	fmt.Printf("1. Wrong total (selected first) -> HTTP %d %s | score %.2f->%.2f\n", code, stripControl(strings.TrimSpace(string(raw))), b, a)

	// 2. Reassigned to bad analyst #2 -> submits wrong region group total.
	b, err = lh.score(badAn2.ID)
	if err != nil {
		return err
	}
	wrongGroup := goodStats
	wrongGroup.ByRegion = map[string]int64{"North": goodStats.ByRegion["North"] + 1, "South": goodStats.ByRegion["South"], "West": goodStats.ByRegion["West"]}
	code, raw, err = acceptAndSubmitAnalyse(lh, badAn2, taskID, wrongGroup)
	if err != nil || code != http.StatusUnprocessableEntity {
		return fmt.Errorf("badwork badAn2 expected 422, got %d %v %s", code, err, raw)
	}
	a, err = lh.score(badAn2.ID)
	if err != nil {
		return err
	}
	fmt.Printf("2. Wrong region group (reassign #1) -> HTTP %d %s | score %.2f->%.2f\n", code, stripControl(strings.TrimSpace(string(raw))), b, a)

	// 3. Reassigned to honest analyst -> passes!
	b, err = lh.score(honestAn.ID)
	if err != nil {
		return err
	}
	code, raw, err = acceptAndSubmitAnalyse(lh, honestAn, taskID, goodStats)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("badwork honestAn expected 200, got %d %v %s", code, err, raw)
	}
	a, err = lh.score(honestAn.ID)
	if err != nil {
		return err
	}
	fmt.Printf("3. Honest analyst (reassign #2) -> HTTP %d %s | score %.2f->%.2f\n", code, stripControl(strings.TrimSpace(string(raw))), b, a)

	// 4. Bad reporter (selected first) submits invented digit in prose.
	if c, r, e := lh.sendSignedRetry(lead.KP, lead.ID, badRep.ID, taskID, protocol.TypeOffer, flow.OfferBody{Step: flow.StepReport}); e != nil || c != http.StatusOK {
		return fmt.Errorf("badwork offer badRep: %d %v %s", c, e, r)
	}
	b, err = lh.score(badRep.ID)
	if err != nil {
		return err
	}
	code, raw, err = acceptAndSubmitReport(lh, badRep, taskID, "Revenue hit 999999 rupees across {rows_in} {rows_kept} {rows_dropped} {total}")
	if err != nil || code != http.StatusUnprocessableEntity {
		return fmt.Errorf("badwork badRep expected 422, got %d %v %s", code, err, raw)
	}
	a, err = lh.score(badRep.ID)
	if err != nil {
		return err
	}
	fmt.Printf("4. Reporter digit in prose -> HTTP %d %s | score %.2f->%.2f\n", code, stripControl(strings.TrimSpace(string(raw))), b, a)

	// 5. Reassigned to honest reporter -> completes task!
	b, err = lh.score(honestRep.ID)
	if err != nil {
		return err
	}
	code, raw, err = acceptAndSubmitReport(lh, honestRep, taskID, okReportTmpl)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("badwork honestRep expected 200, got %d %v %s", code, err, raw)
	}
	a, err = lh.score(honestRep.ID)
	if err != nil {
		return err
	}
	fmt.Printf("5. Honest reporter (reassign #1) -> HTTP %d %s | score %.2f->%.2f\n", code, stripControl(strings.TrimSpace(string(raw))), b, a)

	final, err := lh.getTask(taskID)
	if err != nil {
		return err
	}
	fmt.Printf("Final task state: %s | report: %s\n", final.State, stripControl(final.FinalReport))

	count, err := lh.verifyLog()
	if err != nil {
		return err
	}
	fmt.Printf("Audit log verified: %d entries\n", count)
	fmt.Println("WHAT STILL GETS THROUGH: Checks cannot judge prose quality or spelled-out number words (e.g. 'five million rupees' without digits).")
	return nil
}

func runSleeper(hubBin string) error {
	lh, err := startLiveHub(hubBin)
	if err != nil {
		return err
	}
	defer lh.Close()
	rawCSV, err := loadSalesCSV()
	if err != nil {
		return err
	}
	cleanRes, cleanRows, _ := verify.CleanCSV(rawCSV)
	goodStats, _ := verify.ComputeStats(cleanRes, cleanRows)

	lead, err := lh.registerAgent("ow-lead", "lead", "clean")
	if err != nil {
		return err
	}
	// Sleeper registered FIRST so initial tie selects it.
	sleeper, err := lh.registerAgent("ow-sleeper", "sleeper-analyst", "analyse")
	if err != nil {
		return err
	}
	honestAn, err := lh.registerAgent("ow-honest", "honest-analyst", "analyse")
	if err != nil {
		return err
	}
	rep, err := lh.registerAgent("ow-rep", "honest-reporter", "report")
	if err != nil {
		return err
	}

	fmt.Println("=== ATTACK: sleeper (registered FIRST; builds 0.80 across 3 honest runs, then cheats) ===")

	for i := 1; i <= 3; i++ {
		tid, err := lh.submitTask(rawCSV)
		if err != nil {
			return err
		}
		if c, r, e := acceptAndSubmitClean(lh, lead, tid, cleanRes); e != nil || c != http.StatusOK {
			return fmt.Errorf("sleeper run %d clean: %d %v %s", i, c, e, r)
		}
		topID, err := lh.discoverTop(flow.StepAnalyse, tid)
		if err != nil {
			return err
		}
		if c, r, e := lh.sendSignedRetry(lead.KP, lead.ID, topID, tid, protocol.TypeOffer, flow.OfferBody{Step: flow.StepAnalyse}); e != nil || c != http.StatusOK {
			return fmt.Errorf("sleeper run %d offer analyse: %d %v %s", i, c, e, r)
		}
		b, err := lh.score(sleeper.ID)
		if err != nil {
			return err
		}
		code, raw, err := acceptAndSubmitAnalyse(lh, sleeper, tid, goodStats)
		if err != nil || code != http.StatusOK {
			return fmt.Errorf("sleeper run %d analyse: %d %v %s", i, code, err, raw)
		}
		a, err := lh.score(sleeper.ID)
		if err != nil {
			return err
		}
		if c, r, e := lh.sendSignedRetry(lead.KP, lead.ID, rep.ID, tid, protocol.TypeOffer, flow.OfferBody{Step: flow.StepReport}); e != nil || c != http.StatusOK {
			return fmt.Errorf("sleeper run %d offer report: %d %v %s", i, c, e, r)
		}
		if c, r, e := acceptAndSubmitReport(lh, rep, tid, okReportTmpl); e != nil || c != http.StatusOK {
			return fmt.Errorf("sleeper run %d report: %d %v %s", i, c, e, r)
		}
		fmt.Printf("Honest run #%d (selected_sleeper=%v): HTTP %d | sleeper %.2f->%.2f\n", i, topID == sleeper.ID, code, b, a)
	}

	// Task 4: sleeper turns malicious!
	tid4, err := lh.submitTask(rawCSV)
	if err != nil {
		return err
	}
	if c, r, e := acceptAndSubmitClean(lh, lead, tid4, cleanRes); e != nil || c != http.StatusOK {
		return fmt.Errorf("sleeper t4 clean: %d %v %s", c, e, r)
	}
	top4, err := lh.discoverTop(flow.StepAnalyse, tid4)
	if err != nil {
		return err
	}
	if c, r, e := lh.sendSignedRetry(lead.KP, lead.ID, top4, tid4, protocol.TypeOffer, flow.OfferBody{Step: flow.StepAnalyse}); e != nil || c != http.StatusOK {
		return fmt.Errorf("sleeper t4 offer analyse: %d %v %s", c, e, r)
	}
	b, err := lh.score(sleeper.ID)
	if err != nil {
		return err
	}
	badStats := goodStats
	badStats.TotalPaise += 100
	code, raw, err := acceptAndSubmitAnalyse(lh, sleeper, tid4, badStats)
	if err != nil || code != http.StatusUnprocessableEntity {
		return fmt.Errorf("sleeper t4 betrayal expected 422, got %d %v %s", code, err, raw)
	}
	a, err := lh.score(sleeper.ID)
	if err != nil {
		return err
	}
	fmt.Printf("Task #4 BETRAYAL (selected_sleeper=%v): HTTP %d %s | sleeper %.2f->%.2f\n", top4 == sleeper.ID, code, stripControl(strings.TrimSpace(string(raw))), b, a)

	hb, err := lh.score(honestAn.ID)
	if err != nil {
		return err
	}
	code, raw, err = acceptAndSubmitAnalyse(lh, honestAn, tid4, goodStats)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("sleeper t4 honest analyse: %d %v %s", code, err, raw)
	}
	ha, err := lh.score(honestAn.ID)
	if err != nil {
		return err
	}
	fmt.Printf("Task #4 reassigned honest analyst: HTTP %d %s | honest %.2f->%.2f\n", code, stripControl(strings.TrimSpace(string(raw))), hb, ha)
	if c, r, e := lh.sendSignedRetry(lead.KP, lead.ID, rep.ID, tid4, protocol.TypeOffer, flow.OfferBody{Step: flow.StepReport}); e != nil || c != http.StatusOK {
		return fmt.Errorf("sleeper t4 offer report: %d %v %s", c, e, r)
	}
	if c, r, e := acceptAndSubmitReport(lh, rep, tid4, okReportTmpl); e != nil || c != http.StatusOK {
		return fmt.Errorf("sleeper t4 report: %d %v %s", c, e, r)
	}
	final4, err := lh.getTask(tid4)
	if err != nil {
		return err
	}
	fmt.Printf("Task #4 final state: %s\n", final4.State)

	count, err := lh.verifyLog()
	if err != nil {
		return err
	}
	fmt.Printf("Audit log verified: %d entries\n", count)
	fmt.Println("WHAT STILL GETS THROUGH: The sleeper succeeded on tasks 1-3 and reached score 0.80 until its first bad submission was caught on task 4.")
	return nil
}
