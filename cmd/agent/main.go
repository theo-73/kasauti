package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"time"

	"kasauti/internal/flow"
	"kasauti/internal/identity"
	"kasauti/internal/protocol"
	"kasauti/internal/registry"
	"kasauti/internal/verify"
)

const honestReportTemplate = "Sales audit processed {rows_in} input rows, kept {rows_kept}, and dropped {rows_dropped}. Total verified revenue reached {total}. Breakdown by region: {by_region}. Breakdown by month: {by_month}."

func nonce() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func postJSON(client *http.Client, targetURL string, body any, out any) (int, []byte, error) {
	raw, err := identity.MarshalStrict(body)
	if err != nil {
		return 0, nil, err
	}
	resp, err := client.Post(targetURL, "application/json", bytes.NewReader(raw))
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, nil, err
	}
	if out != nil && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if err := json.Unmarshal(respBody, out); err != nil {
			return resp.StatusCode, respBody, err
		}
	}
	return resp.StatusCode, respBody, nil
}

func sendSigned(client *http.Client, hubURL string, kp identity.Keypair, from, to, taskID, msgType string, body any) (int, []byte, error) {
	bodyBytes, err := identity.MarshalStrict(body)
	if err != nil {
		return 0, nil, err
	}
	now := time.Now().UTC()
	p := protocol.Payload{
		Type:      msgType,
		From:      from,
		To:        to,
		TaskID:    taskID,
		Nonce:     nonce(),
		IssuedAt:  now.Format(time.RFC3339Nano),
		ExpiresAt: now.Add(60 * time.Second).Format(time.RFC3339Nano),
		Body:      jsontext.Value(bodyBytes),
	}
	env, err := protocol.SignEnvelope(kp, p)
	if err != nil {
		return 0, nil, err
	}
	return postJSON(client, hubURL+"/messages", env, nil)
}

func pollInbox(client *http.Client, hubURL string, kp identity.Keypair, agentID string) ([]registry.InboxMessage, int, error) {
	bodyBytes, err := identity.MarshalStrict(protocol.InboxReadBody{AgentID: agentID})
	if err != nil {
		return nil, 0, err
	}
	now := time.Now().UTC()
	env, err := protocol.SignEnvelope(kp, protocol.Payload{
		Type:      protocol.TypeInboxRead,
		From:      agentID,
		To:        identity.HubID,
		TaskID:    "",
		Nonce:     nonce(),
		IssuedAt:  now.Format(time.RFC3339Nano),
		ExpiresAt: now.Add(60 * time.Second).Format(time.RFC3339Nano),
		Body:      jsontext.Value(bodyBytes),
	})
	if err != nil {
		return nil, 0, err
	}
	req, err := http.NewRequest(http.MethodGet, hubURL+"/inbox/"+agentID, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set(protocol.HeaderKeyID, env.KeyID)
	req.Header.Set(protocol.HeaderPayload, env.Payload)
	req.Header.Set(protocol.HeaderSig, env.Sig)

	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, fmt.Errorf("inbox HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var out struct {
		Messages []registry.InboxMessage `json:"messages"`
	}
	if err := identity.UnmarshalStrict(raw, &out); err != nil {
		return nil, resp.StatusCode, err
	}
	return out.Messages, resp.StatusCode, nil
}

func discoverTop(client *http.Client, hubURL, skill, taskID string) (string, error) {
	u := fmt.Sprintf("%s/discover?skill=%s&permission=%s&task_id=%s",
		hubURL, url.QueryEscape(skill), url.QueryEscape(flow.StepPermission(skill)), url.QueryEscape(taskID))
	resp, err := client.Get(u)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("discover HTTP %d: %s", resp.StatusCode, string(raw))
	}
	var out struct {
		Candidates []struct {
			AgentID  string `json:"agent_id"`
			Eligible bool   `json:"eligible"`
		} `json:"candidates"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", err
	}
	for _, c := range out.Candidates {
		if c.Eligible {
			return c.AgentID, nil
		}
	}
	return "", fmt.Errorf("no eligible agent found for %s", skill)
}

func main() {
	hubURL := flag.String("hub", "", "hub base URL (e.g. http://127.0.0.1:8080)")
	role := flag.String("role", "", "agent role: clean, analyse, or report")
	name := flag.String("name", "", "display name label")
	ownerName := flag.String("owner-name", "", "owner display name")
	pollInterval := flag.Duration("poll", 250*time.Millisecond, "inbox poll interval")
	flag.Parse()

	if *hubURL == "" || (*role != flow.StepClean && *role != flow.StepAnalyse && *role != flow.StepReport) {
		fmt.Fprintln(os.Stderr, "usage: agent -hub <url> -role clean|analyse|report [-name <label>] [-owner-name <label>]")
		os.Exit(1)
	}
	*hubURL = strings.TrimRight(*hubURL, "/")
	if *name == "" {
		*name = *role + "-agent"
	}
	if *ownerName == "" {
		*ownerName = *role + "-owner"
	}

	client := &http.Client{Timeout: 10 * time.Second}

	// Generate fresh runtime keys (never persisted or logged).
	ownerKP, err := identity.GenerateKeypair()
	if err != nil {
		fmt.Fprintf(os.Stderr, "owner keygen: %v\n", err)
		os.Exit(1)
	}
	agentKP, err := identity.GenerateKeypair()
	if err != nil {
		fmt.Fprintf(os.Stderr, "agent keygen: %v\n", err)
		os.Exit(1)
	}

	// Register owner (pending operator approval).
	var ownerResp struct {
		OwnerID string `json:"owner_id"`
	}
	status, raw, err := postJSON(client, *hubURL+"/owners", map[string]string{
		"name":       *ownerName,
		"public_key": identity.EncodeBase64(ownerKP.PublicKey),
	}, &ownerResp)
	if err != nil || status != http.StatusCreated {
		fmt.Fprintf(os.Stderr, "register owner failed (%d): %v %s\n", status, err, string(raw))
		os.Exit(1)
	}

	profile := identity.Profile{
		Name:        *name,
		OwnerID:     ownerResp.OwnerID,
		Skills:      []string{*role},
		Permissions: []string{flow.StepPermission(*role)},
		PublicKey:   identity.EncodeBase64(agentKP.PublicKey),
		KeyID:       agentKP.KeyID,
	}
	sp, err := identity.SignProfile(ownerKP.PrivateKey, profile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "sign profile: %v\n", err)
		os.Exit(1)
	}

	var agentResp struct {
		Agent struct {
			AgentID string `json:"agent_id"`
		} `json:"agent"`
		HubPublicKey string `json:"hub_public_key"`
	}
	status, raw, err = postJSON(client, *hubURL+"/agents", map[string]any{
		"owner_id":       ownerResp.OwnerID,
		"signed_profile": sp,
	}, &agentResp)
	if err != nil || status != http.StatusCreated {
		fmt.Fprintf(os.Stderr, "register agent failed (%d): %v %s\n", status, err, string(raw))
		os.Exit(1)
	}
	hubPub, err := identity.DecodePublicKey(agentResp.HubPublicKey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "decode hub pubkey: %v\n", err)
		os.Exit(1)
	}
	agentID := agentResp.Agent.AgentID

	fmt.Printf("REGISTERED %s %s\n", ownerResp.OwnerID, agentID)
	_ = os.Stdout.Sync()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt)

	ticker := time.NewTicker(*pollInterval)
	defer ticker.Stop()

	pollErrs := 0
	waitingApproval := false
	for {
		select {
		case <-sigCh:
			return
		case <-ticker.C:
			msgs, code, err := pollInbox(client, *hubURL, agentKP, agentID)
			if err != nil {
				if code == http.StatusForbidden && strings.Contains(err.Error(), "owner_not_approved") {
					if !waitingApproval {
						fmt.Fprintf(os.Stderr, "agent %s waiting for operator owner approval\n", agentID)
						waitingApproval = true
					}
					time.Sleep(250 * time.Millisecond)
					continue
				}
				if code == http.StatusForbidden || code == http.StatusUnauthorized {
					fmt.Fprintf(os.Stderr, "agent %s halted: %v\n", agentID, err)
					return
				}
				pollErrs++
				if pollErrs == 1 || pollErrs%10 == 0 {
					fmt.Fprintf(os.Stderr, "agent %s poll error (%d): %v\n", agentID, pollErrs, err)
				}
				backoff := time.Duration(min(pollErrs, 8)) * 250 * time.Millisecond
				if code == http.StatusTooManyRequests || backoff > *pollInterval {
					time.Sleep(backoff)
				}
				continue
			}
			pollErrs = 0
			waitingApproval = false
			for _, msg := range msgs {
				if handleInboxMessage(client, *hubURL, *role, agentKP, agentID, hubPub, msg) {
					return
				}
			}
		}
	}
}

func handleInboxMessage(client *http.Client, hubURL, role string, kp identity.Keypair, agentID string, hubPub ed25519.PublicKey, msg registry.InboxMessage) bool {
	switch msg.Type {
	case protocol.TypeOffer:
		var offer flow.OfferBody
		if err := identity.UnmarshalStrict(msg.Body, &offer); err != nil || offer.Grant == nil {
			fmt.Fprintf(os.Stderr, "agent %s: invalid offer body\n", agentID)
			return false
		}
		readIn, writeOut := flow.StepArtifacts(msg.TaskID, offer.Step)
		if _, err := protocol.VerifyGrant(*offer.Grant, hubPub, msg.TaskID, offer.Step, agentID, readIn, writeOut, time.Now().UTC()); err != nil {
			fmt.Fprintf(os.Stderr, "agent %s: rejected invalid grant: %v\n", agentID, err)
			_, _, _ = sendSigned(client, hubURL, kp, agentID, identity.HubID, msg.TaskID, protocol.TypeDecline, flow.DeclineBody{
				Step:   offer.Step,
				Reason: "invalid grant: " + err.Error(),
			})
			return false
		}
		status, raw, err := sendSigned(client, hubURL, kp, agentID, identity.HubID, msg.TaskID, protocol.TypeAccept, flow.AcceptBody{
			Step:  offer.Step,
			Grant: *offer.Grant,
		})
		if err != nil || status != http.StatusOK {
			fmt.Fprintf(os.Stderr, "agent %s: accept failed (%d): %v %s\n", agentID, status, err, string(raw))
			return status == http.StatusUnauthorized || status == http.StatusForbidden
		}

		res := flow.ResultBody{Step: offer.Step, Grant: *offer.Grant}
		switch role {
		case flow.StepClean:
			clean, _, err := verify.CleanCSV(offer.Input)
			if err != nil {
				fmt.Fprintf(os.Stderr, "agent %s: clean failed, declining: %v\n", agentID, err)
				dStatus, _, _ := sendSigned(client, hubURL, kp, agentID, identity.HubID, msg.TaskID, protocol.TypeDecline, flow.DeclineBody{
					Step:   offer.Step,
					Reason: "cannot parse raw CSV: " + err.Error(),
				})
				return dStatus == http.StatusUnauthorized || dStatus == http.StatusForbidden
			}
			res.CleanResult = &clean
		case flow.StepAnalyse:
			if offer.CleanSummary == nil {
				fmt.Fprintf(os.Stderr, "agent %s: missing clean_summary, declining\n", agentID)
				dStatus, _, _ := sendSigned(client, hubURL, kp, agentID, identity.HubID, msg.TaskID, protocol.TypeDecline, flow.DeclineBody{
					Step:   offer.Step,
					Reason: "missing clean_summary on analyse offer",
				})
				return dStatus == http.StatusUnauthorized || dStatus == http.StatusForbidden
			}
			clean, rows, err := verify.CleanCSV(offer.Input)
			if err != nil {
				fmt.Fprintf(os.Stderr, "agent %s: parse clean CSV failed, declining: %v\n", agentID, err)
				dStatus, _, _ := sendSigned(client, hubURL, kp, agentID, identity.HubID, msg.TaskID, protocol.TypeDecline, flow.DeclineBody{
					Step:   offer.Step,
					Reason: "cannot parse clean CSV: " + err.Error(),
				})
				return dStatus == http.StatusUnauthorized || dStatus == http.StatusForbidden
			}
			clean.RowsIn = offer.CleanSummary.RowsIn
			clean.Kept = offer.CleanSummary.Kept
			clean.DroppedTotal = offer.CleanSummary.DroppedTotal
			clean.DroppedByReason = offer.CleanSummary.DroppedByReason
			stats, err := verify.ComputeStats(clean, rows)
			if err != nil {
				fmt.Fprintf(os.Stderr, "agent %s: compute stats failed, declining: %v\n", agentID, err)
				dStatus, _, _ := sendSigned(client, hubURL, kp, agentID, identity.HubID, msg.TaskID, protocol.TypeDecline, flow.DeclineBody{
					Step:   offer.Step,
					Reason: "compute stats failed: " + err.Error(),
				})
				return dStatus == http.StatusUnauthorized || dStatus == http.StatusForbidden
			}
			res.Stats = &stats
		case flow.StepReport:
			res.ReportTemplate = honestReportTemplate
		}

		status, raw, err = sendSigned(client, hubURL, kp, agentID, identity.HubID, msg.TaskID, protocol.TypeResult, res)
		if err != nil || status != http.StatusOK {
			fmt.Fprintf(os.Stderr, "agent %s: result failed (%d): %v %s\n", agentID, status, err, string(raw))
			if status == http.StatusUnauthorized || status == http.StatusForbidden {
				return true
			}
		}

	case "notice":
		var notice flow.StepVerifiedNotice
		if err := identity.UnmarshalStrict(msg.Body, &notice); err != nil {
			return false
		}
		if notice.Kind == "step_verified" && notice.NextStep != "" {
			topID, err := discoverTop(client, hubURL, notice.NextStep, notice.TaskID)
			if err != nil {
				fmt.Fprintf(os.Stderr, "lead %s: discover %s failed: %v\n", agentID, notice.NextStep, err)
				return false
			}
			status, raw, err := sendSigned(client, hubURL, kp, agentID, topID, notice.TaskID, protocol.TypeOffer, flow.OfferBody{
				Step: notice.NextStep,
			})
			if err != nil || status != http.StatusOK {
				fmt.Fprintf(os.Stderr, "lead %s: offer %s to %s failed (%d): %v %s\n", agentID, notice.NextStep, topID, status, err, string(raw))
				if status == http.StatusUnauthorized || status == http.StatusForbidden {
					return true
				}
			}
		}
	}
	return false
}
