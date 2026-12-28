package main

import (
	"bufio"
	"bytes"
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
	"kasauti/internal/verify"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "DEMO FAILED: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	start := time.Now()
	tmpDir, err := os.MkdirTemp("", "kasauti-demo-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)

	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	hubBin := filepath.Join(tmpDir, "hub"+ext)
	agentBin := filepath.Join(tmpDir, "agent"+ext)
	if err := buildBinary("./cmd/hub", hubBin); err != nil {
		return fmt.Errorf("build hub: %w", err)
	}
	if err := buildBinary("./cmd/agent", agentBin); err != nil {
		return fmt.Errorf("build agent: %w", err)
	}

	logPath := filepath.Join(tmpDir, "audit.jsonl")
	hubCmd := exec.Command(hubBin, "-addr", "127.0.0.1:0", "-log", logPath)
	hubStdout, err := hubCmd.StdoutPipe()
	if err != nil {
		return err
	}
	hubCmd.Stderr = os.Stderr
	if err := hubCmd.Start(); err != nil {
		return fmt.Errorf("start hub: %w", err)
	}
	defer killAndWait(hubCmd)

	kv, err := readStartupKV(hubStdout, 4, 10*time.Second)
	if err != nil {
		return fmt.Errorf("read hub startup: %w", err)
	}
	hubURL := kv["HUB_URL"]
	token := kv["OPERATOR_TOKEN"]
	if hubURL == "" || token == "" {
		return fmt.Errorf("missing HUB_URL or OPERATOR_TOKEN in hub output: %v", kv)
	}
	fmt.Printf("Hub started at %s (key %s)\n", hubURL, kv["HUB_KEY_ID"])

	client := &http.Client{Timeout: 10 * time.Second}
	roles := []struct {
		role, name, owner string
	}{
		{flow.StepClean, "lead-cleaner", "owner-lead"},
		{flow.StepAnalyse, "honest-analyst", "owner-analyst"},
		{flow.StepReport, "honest-reporter", "owner-reporter"},
	}

	var agentCmds []*exec.Cmd
	defer func() {
		for _, c := range agentCmds {
			killAndWait(c)
		}
	}()

	for _, r := range roles {
		cmd := exec.Command(agentBin, "-hub", hubURL, "-role", r.role, "-name", r.name, "-owner-name", r.owner)
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			return err
		}
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			return fmt.Errorf("start %s agent: %w", r.role, err)
		}
		agentCmds = append(agentCmds, cmd)

		line, err := readLineWithTimeout(stdout, 10*time.Second)
		if err != nil {
			return fmt.Errorf("wait %s registration: %w", r.role, err)
		}
		parts := strings.Fields(line)
		if len(parts) != 3 || parts[0] != "REGISTERED" {
			return fmt.Errorf("unexpected %s registration line: %q", r.role, line)
		}
		ownerID, agentID := parts[1], parts[2]
		if err := approveOwner(client, hubURL, token, ownerID); err != nil {
			return fmt.Errorf("approve %s (%s): %w", r.owner, ownerID, err)
		}
		fmt.Printf("Registered & approved %s (%s, owner %s)\n", r.name, agentID, ownerID)
	}

	root, err := findRepoRoot()
	if err != nil {
		return err
	}
	csvBytes, err := os.ReadFile(filepath.Join(root, "testdata", "sales.csv"))
	if err != nil {
		return fmt.Errorf("read testdata/sales.csv: %w", err)
	}
	taskID, err := submitTask(client, hubURL, token, string(csvBytes))
	if err != nil {
		return fmt.Errorf("submit task: %w", err)
	}
	fmt.Printf("Submitted task %s\n", taskID)

	task, err := waitForTask(client, hubURL, taskID, 20*time.Second)
	if err != nil {
		return err
	}

	fmt.Printf("\nTask %s state: %s\n", task.ID, task.State)
	for _, step := range flow.StepOrder {
		sr := task.Steps[step]
		fmt.Printf("  step %-7s  agent=%s  verdict=%s  reason=%s  log_seq=%d\n",
			step, sr.AssignedAgent, sr.Verdict, stripControl(sr.Reason), sr.LogSeq)
	}
	if task.Stats != nil {
		fmt.Printf("\nStats: rows_in=%d kept=%d dropped=%d total=%s (%d paise)\n",
			task.Stats.RowsIn, task.Stats.Kept, task.Stats.DroppedTotal,
			verify.FormatPaise(task.Stats.TotalPaise), task.Stats.TotalPaise)
		fmt.Printf("Dropped by reason: %v\n", task.Stats.DroppedByReason)
		fmt.Printf("By region: %v\n", task.Stats.ByRegion)
		fmt.Printf("By month: %v\n", task.Stats.ByMonth)
	}
	fmt.Printf("\nFinal report:\n  %s\n", stripControl(task.FinalReport))

	count, err := auditlog.VerifyFile(logPath)
	if err != nil {
		return fmt.Errorf("audit log verify failed: %w", err)
	}
	fmt.Printf("\nAudit log verified: %d hash-chained entries\n", count)
	fmt.Printf("Elapsed: %s\n", time.Since(start).Round(time.Millisecond))
	if task.State != flow.StateCompleted {
		return fmt.Errorf("expected COMPLETED, got %s (%s)", task.State, task.Reason)
	}
	return nil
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
			return "", fmt.Errorf("could not find go.mod above %s", dir)
		}
		dir = parent
	}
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

func buildBinary(pkg, out string) error {
	cmd := exec.Command("go", "build", "-o", out, pkg)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func killAndWait(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	if runtime.GOOS == "windows" {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return
	}
	_ = cmd.Process.Signal(os.Interrupt)
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(1 * time.Second):
		_ = cmd.Process.Kill()
		<-done
	}
}

func readStartupKV(r io.Reader, want int, timeout time.Duration) (map[string]string, error) {
	out := make(map[string]string, want)
	sc := bufio.NewScanner(r)
	ch := make(chan string, want)
	errCh := make(chan error, 1)
	go func() {
		for i := 0; i < want && sc.Scan(); i++ {
			ch <- sc.Text()
		}
		if err := sc.Err(); err != nil {
			errCh <- err
		}
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for len(out) < want {
		select {
		case line := <-ch:
			if k, v, ok := strings.Cut(line, "="); ok {
				out[k] = v
			}
		case err := <-errCh:
			return nil, err
		case <-timer.C:
			return nil, fmt.Errorf("timed out waiting for hub startup (%d/%d lines)", len(out), want)
		}
	}
	return out, nil
}

func readLineWithTimeout(r io.Reader, timeout time.Duration) (string, error) {
	ch := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		sc := bufio.NewScanner(r)
		if sc.Scan() {
			ch <- sc.Text()
			return
		}
		if err := sc.Err(); err != nil {
			errCh <- err
			return
		}
		errCh <- io.EOF
	}()
	select {
	case s := <-ch:
		return s, nil
	case err := <-errCh:
		return "", err
	case <-time.After(timeout):
		return "", fmt.Errorf("timeout waiting for agent output")
	}
}

func approveOwner(client *http.Client, hubURL, token, ownerID string) error {
	req, err := http.NewRequest(http.MethodPost, hubURL+"/owners/"+ownerID+"/approve", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(b))
	}
	return nil
}

func submitTask(client *http.Client, hubURL, token, rawCSV string) (string, error) {
	raw, err := identity.MarshalStrict(map[string]string{"csv": rawCSV})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequest(http.MethodPost, hubURL+"/tasks", bytes.NewReader(raw))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusCreated {
		return "", fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(b))
	}
	var t flow.Task
	if err := identity.UnmarshalStrict(b, &t); err != nil {
		return "", err
	}
	return t.ID, nil
}

func waitForTask(client *http.Client, hubURL, taskID string, timeout time.Duration) (flow.Task, error) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		resp, err := client.Get(hubURL + "/tasks/" + taskID)
		if err != nil {
			return flow.Task{}, err
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return flow.Task{}, fmt.Errorf("GET task HTTP %d: %s", resp.StatusCode, string(b))
		}
		var t flow.Task
		if err := identity.UnmarshalStrict(b, &t); err != nil {
			return flow.Task{}, err
		}
		if flow.IsTerminal(t.State) {
			return t, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return flow.Task{}, fmt.Errorf("timed out waiting for task %s", taskID)
}
