package auditlog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditLogChainAndTamperDetection(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")

	l, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	e1, err := l.Append("hub", "start", "boot", map[string]any{"port": 8080})
	if err != nil {
		t.Fatalf("Append 1: %v", err)
	}
	if e1.Seq != 1 || e1.PrevHash != GenesisPrevHash {
		t.Fatalf("unexpected genesis entry: %+v", e1)
	}
	// Large line (>64 KB) verifies scanner limit does not break chain verification.
	big := strings.Repeat("x", 100*1024)
	e2, err := l.Append("ag_1", "task_submit", "sales", map[string]any{"csv": big})
	if err != nil {
		t.Fatalf("Append 2: %v", err)
	}
	if e2.PrevHash != e1.Hash {
		t.Fatal("seq 2 prev_hash does not link to seq 1 hash")
	}
	if _, err := l.Append("hub", "verify", "ok", map[string]any{"passed": true}); err != nil {
		t.Fatalf("Append 3: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Reopening valid log continues sequence and hash chain seamlessly.
	l2, err := Open(path)
	if err != nil {
		t.Fatalf("Reopen: %v", err)
	}
	e4, err := l2.Append("hub", "done", "ok", nil)
	if err != nil {
		t.Fatalf("Append 4: %v", err)
	}
	if e4.Seq != 4 {
		t.Fatalf("seq after reopen = %d, want 4", e4.Seq)
	}
	if err := l2.Close(); err != nil {
		t.Fatalf("Close 2: %v", err)
	}

	count, err := VerifyFile(path)
	if err != nil || count != 4 {
		t.Fatalf("VerifyFile = (%d, %v), want (4, nil)", count, err)
	}

	// Editing one byte in line 1 must fail verification.
	orig, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	edited := strings.Replace(string(orig), `"boot"`, `"b00t"`, 1)
	editedPath := filepath.Join(dir, "edited.jsonl")
	if err := os.WriteFile(editedPath, []byte(edited), 0o600); err != nil {
		t.Fatalf("WriteFile edited: %v", err)
	}
	if _, err := VerifyFile(editedPath); err == nil {
		t.Fatal("expected edited log line to fail verification")
	}
	// Open refuses to append to a tampered log.
	if _, err := Open(editedPath); err == nil {
		t.Fatal("expected Open to refuse tampered log")
	}

	// Deleting a middle line breaks seq/prev_hash chain.
	lines := strings.Split(strings.TrimSuffix(string(orig), "\n"), "\n")
	deleted := strings.Join([]string{lines[0], lines[2], lines[3]}, "\n") + "\n"
	delPath := filepath.Join(dir, "deleted.jsonl")
	if err := os.WriteFile(delPath, []byte(deleted), 0o600); err != nil {
		t.Fatalf("WriteFile deleted: %v", err)
	}
	if _, err := VerifyFile(delPath); err == nil {
		t.Fatal("expected deleted log line to fail verification")
	}

	// Truncating last line fails verification.
	truncPath := filepath.Join(dir, "trunc.jsonl")
	if err := os.WriteFile(truncPath, orig[:len(orig)-10], 0o600); err != nil {
		t.Fatalf("WriteFile trunc: %v", err)
	}
	if _, err := VerifyFile(truncPath); err == nil {
		t.Fatal("expected truncated log to fail verification")
	}
}
