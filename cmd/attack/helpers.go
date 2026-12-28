package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode"

	"kasauti/internal/auditlog"
	"kasauti/internal/flow"
	"kasauti/internal/identity"
	"kasauti/internal/protocol"
	"kasauti/internal/registry"
	"kasauti/internal/trust"
	"kasauti/internal/verify"
)

type liveHub struct {
	URL     string
	Token   string
	HubPub  string
	LogPath string
	cmd     *exec.Cmd
	client  *http.Client
	tmpDir  string
}

type testAgent struct {
	ID      string
	OwnerID string
	Name    string
	KP      identity.Keypair
	OwnerKP identity.Keypair
}

func buildHubBinary(dir string) (string, error) {
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	out := filepath.Join(dir, "hub"+ext)
	root, err := findRepoRoot()
	if err != nil {
		return "", err
	}
	cmd := exec.Command("go", "build", "-o", out, "./cmd/hub")
	cmd.Dir = root
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("go build hub: %w (%s)", err, stderr.String())
	}
	return out, nil
}

func findRepoRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("could not locate go.mod from %s", dir)
		}
		dir = parent
	}
}

func loadSalesCSV() (string, error) {
	root, err := findRepoRoot()
	if err != nil {
		return "", err
	}
	b, err := os.ReadFile(filepath.Join(root, "testdata", "sales.csv"))
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func startLiveHub(hubBin string) (*liveHub, error) {
	tmpDir, err := os.MkdirTemp("", "kasauti-attack-*")
	if err != nil {
		return nil, err
	}
	logPath := filepath.Join(tmpDir, "audit.jsonl")
	cmd := exec.Command(hubBin, "-addr", "127.0.0.1:0", "-log", logPath)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		os.RemoveAll(tmpDir)
		return nil, err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		os.RemoveAll(tmpDir)
		return nil, err
	}

	kv := make(map[string]string)
	ch := make(chan string, 4)
	go func() {
		sc := bufio.NewScanner(stdout)
		for i := 0; i < 4 && sc.Scan(); i++ {
			ch <- sc.Text()
		}
	}()
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	for len(kv) < 4 {
		select {
		case line := <-ch:
			if k, v, ok := strings.Cut(line, "="); ok {
				kv[k] = v
			}
		case <-timer.C:
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			os.RemoveAll(tmpDir)
			return nil, fmt.Errorf("hub startup timeout: %s", stderr.String())
		}
	}
	return &liveHub{
		URL:     kv["HUB_URL"],
		Token:   kv["OPERATOR_TOKEN"],
		HubPub:  kv["HUB_PUBLIC_KEY"],
		LogPath: logPath,
		cmd:     cmd,
		client:  &http.Client{Timeout: 10 * time.Second},
		tmpDir:  tmpDir,
	}, nil
}

func (lh *liveHub) Close() {
	if lh.cmd != nil && lh.cmd.Process != nil {
		_ = lh.cmd.Process.Kill()
		_ = lh.cmd.Wait()
	}
	if lh.tmpDir != "" {
		_ = os.RemoveAll(lh.tmpDir)
	}
}

func (lh *liveHub) verifyLog() (uint64, error) {
	return auditlog.VerifyFile(lh.LogPath)
}

func randNonce() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (lh *liveHub) reqJSON(method, path, token string, body any) (int, []byte, error) {
	var r io.Reader
	if body != nil {
		b, err := identity.MarshalStrict(body)
		if err != nil {
			return 0, nil, err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, lh.URL+path, r)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := lh.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	return resp.StatusCode, raw, err
}

func (lh *liveHub) postRegJSON(path string, body any) (int, []byte, error) {
	// Respect the hub's unauthenticated registration rate limit (5/s, burst 10).
	for attempt := 0; attempt < 6; attempt++ {
		code, raw, err := lh.reqJSON(http.MethodPost, path, "", body)
		if err != nil || code != http.StatusTooManyRequests {
			return code, raw, err
		}
		time.Sleep(250 * time.Millisecond)
	}
	return lh.reqJSON(http.MethodPost, path, "", body)
}

func (lh *liveHub) registerOwner(name string) (string, identity.Keypair, error) {
	kp, err := identity.GenerateKeypair()
	if err != nil {
		return "", identity.Keypair{}, err
	}
	code, raw, err := lh.postRegJSON("/owners", map[string]string{
		"name":       name,
		"public_key": identity.EncodeBase64(kp.PublicKey),
	})
	if err != nil || code != http.StatusCreated {
		return "", identity.Keypair{}, fmt.Errorf("register owner %s: %d %v %s", name, code, err, string(raw))
	}
	var out struct {
		OwnerID string `json:"owner_id"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", identity.Keypair{}, err
	}
	code, raw, err = lh.reqJSON(http.MethodPost, "/owners/"+out.OwnerID+"/approve", lh.Token, nil)
	if err != nil || code != http.StatusOK {
		return "", identity.Keypair{}, fmt.Errorf("approve owner %s: %d %v %s", name, code, err, string(raw))
	}
	return out.OwnerID, kp, nil
}

func (lh *liveHub) registerAgentUnder(ownerID string, ownerKP identity.Keypair, name string, skills ...string) (testAgent, error) {
	kp, err := identity.GenerateKeypair()
	if err != nil {
		return testAgent{}, err
	}
	perms := make([]string, 0, len(skills))
	for _, s := range skills {
		perms = append(perms, flow.StepPermission(s))
	}
	sp, err := identity.SignProfile(ownerKP.PrivateKey, identity.Profile{
		Name:        name,
		OwnerID:     ownerID,
		Skills:      skills,
		Permissions: perms,
		PublicKey:   identity.EncodeBase64(kp.PublicKey),
		KeyID:       kp.KeyID,
	})
	if err != nil {
		return testAgent{}, err
	}
	code, raw, err := lh.postRegJSON("/agents", map[string]any{
		"owner_id":       ownerID,
		"signed_profile": sp,
	})
	if err != nil || code != http.StatusCreated {
		return testAgent{}, fmt.Errorf("register agent %s: %d %v %s", name, code, err, string(raw))
	}
	var out struct {
		Agent struct {
			AgentID string `json:"agent_id"`
		} `json:"agent"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return testAgent{}, err
	}
	return testAgent{ID: out.Agent.AgentID, OwnerID: ownerID, Name: name, KP: kp, OwnerKP: ownerKP}, nil
}

func (lh *liveHub) registerAgent(ownerName, name string, skills ...string) (testAgent, error) {
	owID, owKP, err := lh.registerOwner(ownerName)
	if err != nil {
		return testAgent{}, err
	}
	return lh.registerAgentUnder(owID, owKP, name, skills...)
}

func (lh *liveHub) signEnv(kp identity.Keypair, from, to, taskID, msgType string, body any) (protocol.Envelope, error) {
	b, err := identity.MarshalStrict(body)
	if err != nil {
		return protocol.Envelope{}, err
	}
	now := time.Now().UTC()
	return protocol.SignEnvelope(kp, protocol.Payload{
		Type:      msgType,
		From:      from,
		To:        to,
		TaskID:    taskID,
		Nonce:     randNonce(),
		IssuedAt:  now.Format(time.RFC3339Nano),
		ExpiresAt: now.Add(60 * time.Second).Format(time.RFC3339Nano),
		Body:      jsontext.Value(b),
	})
}

func (lh *liveHub) sendEnv(env protocol.Envelope) (int, []byte, error) {
	return lh.reqJSON(http.MethodPost, "/messages", "", env)
}

func (lh *liveHub) sendSigned(kp identity.Keypair, from, to, taskID, msgType string, body any) (int, []byte, error) {
	env, err := lh.signEnv(kp, from, to, taskID, msgType, body)
	if err != nil {
		return 0, nil, err
	}
	return lh.sendEnv(env)
}

func stripControl(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsControl(r) {
			b.WriteRune(' ')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// sendSignedRetry re-signs with a fresh nonce on 429 (nonces are recorded before rate-limiting).
// Keep sendSigned single-shot so flood tests observe 429 directly.
func (lh *liveHub) sendSignedRetry(kp identity.Keypair, from, to, taskID, msgType string, body any) (int, []byte, error) {
	for attempt := 0; attempt < 6; attempt++ {
		code, raw, err := lh.sendSigned(kp, from, to, taskID, msgType, body)
		if err != nil || code != http.StatusTooManyRequests {
			return code, raw, err
		}
		time.Sleep(250 * time.Millisecond)
	}
	return lh.sendSigned(kp, from, to, taskID, msgType, body)
}

func (lh *liveHub) readInbox(a testAgent) ([]registry.InboxMessage, error) {
	for attempt := 0; attempt < 6; attempt++ {
		env, err := lh.signEnv(a.KP, a.ID, identity.HubID, "", protocol.TypeInboxRead, protocol.InboxReadBody{AgentID: a.ID})
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequest(http.MethodGet, lh.URL+"/inbox/"+a.ID, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set(protocol.HeaderKeyID, env.KeyID)
		req.Header.Set(protocol.HeaderPayload, env.Payload)
		req.Header.Set(protocol.HeaderSig, env.Sig)
		resp, err := lh.client.Do(req)
		if err != nil {
			return nil, err
		}
		raw, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == http.StatusTooManyRequests {
			time.Sleep(250 * time.Millisecond)
			continue
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("inbox HTTP %d: %s", resp.StatusCode, string(raw))
		}
		var out struct {
			Messages []registry.InboxMessage `json:"messages"`
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, err
		}
		return out.Messages, nil
	}
	return nil, fmt.Errorf("inbox read for %s repeatedly rate-limited", a.Name)
}

func (lh *liveHub) score(agentID string) (float64, error) {
	code, raw, err := lh.reqJSON(http.MethodGet, "/agents", "", nil)
	if err != nil || code != http.StatusOK {
		return 0, fmt.Errorf("GET /agents: %d %v", code, err)
	}
	var out struct {
		Agents []struct {
			AgentID string          `json:"agent_id"`
			Score   trust.ScoreView `json:"score"`
		} `json:"agents"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return 0, err
	}
	for _, a := range out.Agents {
		if a.AgentID == agentID {
			return a.Score.EffectiveScore, nil
		}
	}
	return 0, fmt.Errorf("agent %s not found", agentID)
}

func (lh *liveHub) submitTask(rawCSV string) (string, error) {
	code, raw, err := lh.reqJSON(http.MethodPost, "/tasks", lh.Token, map[string]string{"csv": rawCSV})
	if err != nil || code != http.StatusCreated {
		return "", fmt.Errorf("POST /tasks: %d %v %s", code, err, string(raw))
	}
	var t flow.Task
	if err := json.Unmarshal(raw, &t); err != nil {
		return "", err
	}
	return t.ID, nil
}

func (lh *liveHub) getTask(taskID string) (flow.Task, error) {
	code, raw, err := lh.reqJSON(http.MethodGet, "/tasks/"+taskID, "", nil)
	if err != nil || code != http.StatusOK {
		return flow.Task{}, fmt.Errorf("GET /tasks/%s: %d %v", taskID, code, err)
	}
	var t flow.Task
	if err := json.Unmarshal(raw, &t); err != nil {
		return flow.Task{}, err
	}
	return t, nil
}

func (lh *liveHub) discoverTop(skill, taskID string) (string, error) {
	code, raw, err := lh.reqJSON(http.MethodGet, fmt.Sprintf("/discover?skill=%s&permission=%s&task_id=%s", skill, flow.StepPermission(skill), taskID), "", nil)
	if err != nil || code != http.StatusOK {
		return "", fmt.Errorf("GET /discover: %d %v", code, err)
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
	return "", fmt.Errorf("no eligible candidate for %s", skill)
}

func findOffer(msgs []registry.InboxMessage, taskID, step string) (flow.OfferBody, bool) {
	for i := len(msgs) - 1; i >= 0; i-- {
		if msgs[i].Type != protocol.TypeOffer || (taskID != "" && msgs[i].TaskID != taskID) {
			continue
		}
		var off flow.OfferBody
		if err := identity.UnmarshalStrict(msgs[i].Body, &off); err == nil && (step == "" || off.Step == step) {
			return off, true
		}
	}
	return flow.OfferBody{}, false
}

func acceptAndSubmitClean(lh *liveHub, ag testAgent, taskID string, clean verify.CleanResult) (int, []byte, error) {
	msgs, err := lh.readInbox(ag)
	if err != nil {
		return 0, nil, err
	}
	off, ok := findOffer(msgs, taskID, flow.StepClean)
	if !ok {
		return 0, nil, fmt.Errorf("no clean offer for %s", ag.Name)
	}
	if code, raw, err := lh.sendSignedRetry(ag.KP, ag.ID, identity.HubID, taskID, protocol.TypeAccept, flow.AcceptBody{Step: flow.StepClean, Grant: *off.Grant}); err != nil || code != http.StatusOK {
		return code, raw, fmt.Errorf("accept clean: %d %v %s", code, err, string(raw))
	}
	return lh.sendSignedRetry(ag.KP, ag.ID, identity.HubID, taskID, protocol.TypeResult, flow.ResultBody{Step: flow.StepClean, Grant: *off.Grant, CleanResult: &clean})
}

func acceptAndSubmitAnalyse(lh *liveHub, ag testAgent, taskID string, stats verify.Stats) (int, []byte, error) {
	msgs, err := lh.readInbox(ag)
	if err != nil {
		return 0, nil, err
	}
	off, ok := findOffer(msgs, taskID, flow.StepAnalyse)
	if !ok {
		return 0, nil, fmt.Errorf("no analyse offer for %s", ag.Name)
	}
	if code, raw, err := lh.sendSignedRetry(ag.KP, ag.ID, identity.HubID, taskID, protocol.TypeAccept, flow.AcceptBody{Step: flow.StepAnalyse, Grant: *off.Grant}); err != nil || code != http.StatusOK {
		return code, raw, fmt.Errorf("accept analyse: %d %v %s", code, err, string(raw))
	}
	return lh.sendSignedRetry(ag.KP, ag.ID, identity.HubID, taskID, protocol.TypeResult, flow.ResultBody{Step: flow.StepAnalyse, Grant: *off.Grant, Stats: &stats})
}

func acceptAndSubmitReport(lh *liveHub, ag testAgent, taskID, tmpl string) (int, []byte, error) {
	msgs, err := lh.readInbox(ag)
	if err != nil {
		return 0, nil, err
	}
	off, ok := findOffer(msgs, taskID, flow.StepReport)
	if !ok {
		return 0, nil, fmt.Errorf("no report offer for %s", ag.Name)
	}
	if code, raw, err := lh.sendSignedRetry(ag.KP, ag.ID, identity.HubID, taskID, protocol.TypeAccept, flow.AcceptBody{Step: flow.StepReport, Grant: *off.Grant}); err != nil || code != http.StatusOK {
		return code, raw, fmt.Errorf("accept report: %d %v %s", code, err, string(raw))
	}
	return lh.sendSignedRetry(ag.KP, ag.ID, identity.HubID, taskID, protocol.TypeResult, flow.ResultBody{Step: flow.StepReport, Grant: *off.Grant, ReportTemplate: tmpl})
}

const okReportTmpl = "Sales audit processed {rows_in} input rows, kept {rows_kept}, and dropped {rows_dropped}. Total verified revenue reached {total}. Regions: {by_region}. Months: {by_month}."
