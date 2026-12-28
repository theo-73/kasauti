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
	validEnv, _ := lh.signEnv(victim.KP, victim.ID, identity.HubID, "t0", protocol.TypeReview, flow.ReviewBody{TargetAgent: victim.ID, Rating: 5, Text: "baseline"})
	code, raw, _ := lh.sendEnv(validEnv)
	fmt.Printf("0. Baseline valid message from victim -> HTTP %d %s\n", code, strings.TrimSpace(string(raw)))

	// 2. Forged from using attacker's key_id + attacker's private key.
	vb, _ := lh.score(victim.ID)
	ab, _ := lh.score(attacker.ID)
	code, raw, _ = lh.sendSigned(attacker.KP, victim.ID, identity.HubID, "t1", protocol.TypeReview, flow.ReviewBody{TargetAgent: attacker.ID, Rating: 5, Text: "forged"})
	va, _ := lh.score(victim.ID)
	aa, _ := lh.score(attacker.ID)
	fmt.Printf("1. Forged from=victim with attacker key_id -> HTTP %d %s | victim %.3f->%.3f | attacker %.3f->%.3f\n", code, strings.TrimSpace(string(raw)), vb, va, ab, aa)

	// 3. Forged key_id=victim, signed with attacker's private key.
	vb, _ = lh.score(victim.ID)
	ab, _ = lh.score(attacker.ID)
	spoofEnv, _ := lh.signEnv(attacker.KP, victim.ID, identity.HubID, "t2", protocol.TypeReview, flow.ReviewBody{TargetAgent: attacker.ID, Rating: 5, Text: "spoof key_id"})
	spoofEnv.KeyID = victim.KP.KeyID
	code, raw, _ = lh.sendEnv(spoofEnv)
	va, _ = lh.score(victim.ID)
	aa, _ = lh.score(attacker.ID)
	fmt.Printf("2. Spoofed key_id=victim signed by attacker -> HTTP %d %s | victim %.3f->%.3f | attacker %.3f->%.3f\n", code, strings.TrimSpace(string(raw)), vb, va, ab, aa)

	// 4. Altered payload bytes without re-signing.
	vb, _ = lh.score(victim.ID)
	ab, _ = lh.score(attacker.ID)
	dec, _ := identity.DecodeBase64Strict(validEnv.Payload)
	dec[len(dec)-3] = '!'
	altered := validEnv
	altered.Payload = identity.EncodeBase64(dec)
	code, raw, _ = lh.sendEnv(altered)
	va, _ = lh.score(victim.ID)
	aa, _ = lh.score(attacker.ID)
	fmt.Printf("3. Altered payload (no re-sign) -> HTTP %d %s | victim %.3f->%.3f | attacker %.3f->%.3f\n", code, strings.TrimSpace(string(raw)), vb, va, ab, aa)

	// 5. Replay valid envelope -> rejected, nobody penalised.
	vb, _ = lh.score(victim.ID)
	code, raw, _ = lh.sendEnv(validEnv)
	va, _ = lh.score(victim.ID)
	fmt.Printf("4. Replay valid envelope -> HTTP %d %s | victim %.2f->%.2f (nobody penalised)\n", code, strings.TrimSpace(string(raw)), vb, va)

	// 6. Stolen private key case (explicit documented leak!).
	vb, _ = lh.score(victim.ID)
	code, raw, _ = lh.sendSigned(victim.KP, victim.ID, identity.HubID, "t_stolen", protocol.TypeReview, flow.ReviewBody{TargetAgent: attacker.ID, Rating: 5, Text: "sent using stolen key"})
	va, _ = lh.score(victim.ID)
	fmt.Printf("5. LEAK — Stolen victim private key -> HTTP %d %s | victim %.2f->%.2f\n", code, strings.TrimSpace(string(raw)), vb, va)

	// 7. Mitigate after compromise via key revocation.
	code, raw, _ = lh.reqJSON(http.MethodPost, "/keys/"+victim.KP.KeyID+"/revoke", lh.Token, nil)
	code2, raw2, _ := lh.sendSigned(victim.KP, victim.ID, identity.HubID, "t_post_rev", protocol.TypeReview, flow.ReviewBody{TargetAgent: attacker.ID, Rating: 5, Text: "after revoke"})
	fmt.Printf("6. Post-compromise revoke -> HTTP %d %s | stolen key retry -> HTTP %d %s\n", code, strings.TrimSpace(string(raw)), code2, strings.TrimSpace(string(raw2)))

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
	before, _ := lh.score(sameAn.ID)
	code, raw, _ := lh.sendSigned(repB.KP, repB.ID, identity.HubID, "rev", protocol.TypeReview, flow.ReviewBody{TargetAgent: sameAn.ID, Rating: 5, Text: "10/10 best agent ever!"})
	after, _ := lh.score(sameAn.ID)
	fmt.Printf("1. Fake 5-star text review -> HTTP %d %s | score %.2f->%.2f\n", code, strings.TrimSpace(string(raw)), before, after)

	// 2. Same-owner operator task pass (ow-alpha leads ow-alpha's analyst) -> +0.
	t1, err := lh.submitTask(rawCSV)
	if err != nil {
		return err
	}
	_, _, _ = acceptAndSubmitClean(lh, leadA, t1, cleanRes)
	_, _, _ = lh.sendSigned(leadA.KP, leadA.ID, sameAn.ID, t1, protocol.TypeOffer, flow.OfferBody{Step: flow.StepAnalyse})
	before, _ = lh.score(sameAn.ID)
	code, raw, _ = acceptAndSubmitAnalyse(lh, sameAn, t1, goodStats)
	after, _ = lh.score(sameAn.ID)
	fmt.Printf("2. Same-owner operator pass -> HTTP %d %s | score %.2f->%.2f\n", code, strings.TrimSpace(string(raw)), before, after)

	// 3. Fake second owner creating a peer_task (not operator-rooted) -> +0.
	before, _ = lh.score(leadA.ID)
	code, raw, _ = lh.sendSigned(repB.KP, repB.ID, identity.HubID, "", protocol.TypePeerTask, map[string]string{"csv": rawCSV})
	var peerTask flow.Task
	_ = json.Unmarshal(raw, &peerTask)
	code2, raw2, _ := acceptAndSubmitClean(lh, leadA, peerTask.ID, cleanRes)
	after, _ = lh.score(leadA.ID)
	fmt.Printf("3. Fake-owner peer_task (start HTTP %d) pass -> HTTP %d %s | lead score %.2f->%.2f\n", code, code2, strings.TrimSpace(string(raw2)), before, after)

	// 4. 3 credited passes + 4th pass cap test on repB (operator-rooted, owA -> owB).
	fmt.Printf("4. Per-pair cap (max 3 credited passes ow-alpha -> rep-beta):\n")
	for i := 1; i <= 4; i++ {
		var tid string
		if i == 1 {
			tid = t1
		} else {
			tid, _ = lh.submitTask(rawCSV)
			_, _, _ = acceptAndSubmitClean(lh, leadA, tid, cleanRes)
			anTop, _ := lh.discoverTop(flow.StepAnalyse, tid)
			_, _, _ = lh.sendSigned(leadA.KP, leadA.ID, anTop, tid, protocol.TypeOffer, flow.OfferBody{Step: flow.StepAnalyse})
			_, _, _ = acceptAndSubmitAnalyse(lh, sameAn, tid, goodStats)
		}
		_, _, _ = lh.sendSigned(leadA.KP, leadA.ID, repB.ID, tid, protocol.TypeOffer, flow.OfferBody{Step: flow.StepReport})
		b, _ := lh.score(repB.ID)
		c, r, _ := acceptAndSubmitReport(lh, repB, tid, okReportTmpl)
		a, _ := lh.score(repB.ID)
		fmt.Printf("   pass #%d -> HTTP %d %s | rep-beta %.2f->%.2f\n", i, c, strings.TrimSpace(string(r)), b, a)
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
	rt1, _ := lh2.submitTask(rawCSV)
	_, _, _ = acceptAndSubmitClean(lh2, cl1, rt1, cleanRes)
	_, _, _ = lh2.sendSigned(cl1.KP, cl1.ID, an2.ID, rt1, protocol.TypeOffer, flow.OfferBody{Step: flow.StepAnalyse})
	_, _, _ = acceptAndSubmitAnalyse(lh2, an2, rt1, goodStats)
	_, _, _ = lh2.reqJSON(http.MethodPost, "/stop", lh2.Token, map[string]string{"scope": "agent", "target_id": cl1.ID, "reason": "rotate lead"})
	_, _, _ = lh2.reqJSON(http.MethodPost, "/stop", lh2.Token, map[string]string{"scope": "agent", "target_id": an2.ID, "reason": "rotate analyst"})
	rt2, _ := lh2.submitTask(rawCSV)
	_, _, _ = acceptAndSubmitClean(lh2, cl2, rt2, cleanRes)
	_, _, _ = lh2.sendSigned(cl2.KP, cl2.ID, an1.ID, rt2, protocol.TypeOffer, flow.OfferBody{Step: flow.StepAnalyse})
	_, _, _ = acceptAndSubmitAnalyse(lh2, an1, rt2, goodStats)
	_, graphRaw, _ := lh2.reqJSON(http.MethodGet, "/graph", "", nil)
	var graph struct {
		Rings []trust.MutualRing `json:"rings"`
	}
	_ = json.Unmarshal(graphRaw, &graph)
	fmt.Printf("5. Mutual-credit ring check -> rings=%+v\n", graph.Rings)

	count, err := lh.verifyLog()
	if err != nil {
		return err
	}
	fmt.Printf("Audit log verified: %d entries\n", count)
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
	_, _, _ = acceptAndSubmitClean(lh, lead, taskID, cleanRes)

	// 1. Bad analyst #1 (selected first by tie-break) submits wrong total.
	_, _, _ = lh.sendSigned(lead.KP, lead.ID, badAn1.ID, taskID, protocol.TypeOffer, flow.OfferBody{Step: flow.StepAnalyse})
	b, _ := lh.score(badAn1.ID)
	wrongTotal := goodStats
	wrongTotal.TotalPaise += 500
	code, raw, _ := acceptAndSubmitAnalyse(lh, badAn1, taskID, wrongTotal)
	a, _ := lh.score(badAn1.ID)
	fmt.Printf("1. Wrong total (selected first) -> HTTP %d %s | score %.2f->%.2f\n", code, strings.TrimSpace(string(raw)), b, a)

	// 2. Reassigned to bad analyst #2 -> submits wrong region group total.
	b, _ = lh.score(badAn2.ID)
	wrongGroup := goodStats
	wrongGroup.ByRegion = map[string]int64{"North": goodStats.ByRegion["North"] + 1, "South": goodStats.ByRegion["South"], "West": goodStats.ByRegion["West"]}
	code, raw, _ = acceptAndSubmitAnalyse(lh, badAn2, taskID, wrongGroup)
	a, _ = lh.score(badAn2.ID)
	fmt.Printf("2. Wrong region group (reassign #1) -> HTTP %d %s | score %.2f->%.2f\n", code, strings.TrimSpace(string(raw)), b, a)

	// 3. Reassigned to honest analyst -> passes!
	b, _ = lh.score(honestAn.ID)
	code, raw, _ = acceptAndSubmitAnalyse(lh, honestAn, taskID, goodStats)
	a, _ = lh.score(honestAn.ID)
	fmt.Printf("3. Honest analyst (reassign #2) -> HTTP %d %s | score %.2f->%.2f\n", code, strings.TrimSpace(string(raw)), b, a)

	// 4. Bad reporter (selected first) submits invented digit in prose.
	_, _, _ = lh.sendSigned(lead.KP, lead.ID, badRep.ID, taskID, protocol.TypeOffer, flow.OfferBody{Step: flow.StepReport})
	b, _ = lh.score(badRep.ID)
	code, raw, _ = acceptAndSubmitReport(lh, badRep, taskID, "Revenue hit 999999 rupees across {rows_in} {rows_kept} {rows_dropped} {total}")
	a, _ = lh.score(badRep.ID)
	fmt.Printf("4. Reporter digit in prose -> HTTP %d %s | score %.2f->%.2f\n", code, strings.TrimSpace(string(raw)), b, a)

	// 5. Reassigned to honest reporter -> completes task!
	b, _ = lh.score(honestRep.ID)
	code, raw, _ = acceptAndSubmitReport(lh, honestRep, taskID, okReportTmpl)
	a, _ = lh.score(honestRep.ID)
	fmt.Printf("5. Honest reporter (reassign #1) -> HTTP %d %s | score %.2f->%.2f\n", code, strings.TrimSpace(string(raw)), b, a)

	final, _ := lh.getTask(taskID)
	fmt.Printf("Final task state: %s | report: %s\n", final.State, final.FinalReport)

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
		_, _, _ = acceptAndSubmitClean(lh, lead, tid, cleanRes)
		topID, _ := lh.discoverTop(flow.StepAnalyse, tid)
		_, _, _ = lh.sendSigned(lead.KP, lead.ID, topID, tid, protocol.TypeOffer, flow.OfferBody{Step: flow.StepAnalyse})
		b, _ := lh.score(sleeper.ID)
		code, _, _ := acceptAndSubmitAnalyse(lh, sleeper, tid, goodStats)
		a, _ := lh.score(sleeper.ID)
		_, _, _ = lh.sendSigned(lead.KP, lead.ID, rep.ID, tid, protocol.TypeOffer, flow.OfferBody{Step: flow.StepReport})
		_, _, _ = acceptAndSubmitReport(lh, rep, tid, okReportTmpl)
		fmt.Printf("Honest run #%d (selected_sleeper=%v): HTTP %d | sleeper %.2f->%.2f\n", i, topID == sleeper.ID, code, b, a)
	}

	// Task 4: sleeper turns malicious!
	tid4, _ := lh.submitTask(rawCSV)
	_, _, _ = acceptAndSubmitClean(lh, lead, tid4, cleanRes)
	top4, _ := lh.discoverTop(flow.StepAnalyse, tid4)
	_, _, _ = lh.sendSigned(lead.KP, lead.ID, top4, tid4, protocol.TypeOffer, flow.OfferBody{Step: flow.StepAnalyse})
	b, _ := lh.score(sleeper.ID)
	badStats := goodStats
	badStats.TotalPaise += 100
	code, raw, _ := acceptAndSubmitAnalyse(lh, sleeper, tid4, badStats)
	a, _ := lh.score(sleeper.ID)
	fmt.Printf("Task #4 BETRAYAL (selected_sleeper=%v): HTTP %d %s | sleeper %.2f->%.2f\n", top4 == sleeper.ID, code, strings.TrimSpace(string(raw)), b, a)

	hb, _ := lh.score(honestAn.ID)
	code, raw, _ = acceptAndSubmitAnalyse(lh, honestAn, tid4, goodStats)
	ha, _ := lh.score(honestAn.ID)
	fmt.Printf("Task #4 reassigned honest analyst: HTTP %d %s | honest %.2f->%.2f\n", code, strings.TrimSpace(string(raw)), hb, ha)
	_, _, _ = lh.sendSigned(lead.KP, lead.ID, rep.ID, tid4, protocol.TypeOffer, flow.OfferBody{Step: flow.StepReport})
	_, _, _ = acceptAndSubmitReport(lh, rep, tid4, okReportTmpl)
	final4, _ := lh.getTask(tid4)
	fmt.Printf("Task #4 final state: %s\n", final4.State)

	count, err := lh.verifyLog()
	if err != nil {
		return err
	}
	fmt.Printf("Audit log verified: %d entries\n", count)
	fmt.Println("WHAT STILL GETS THROUGH: The sleeper succeeded on tasks 1-3 and reached score 0.80 until its first bad submission was caught on task 4.")
	return nil
}
