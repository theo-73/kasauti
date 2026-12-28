package control

import (
	"testing"
	"time"
)

func TestLimiterAllows20PerSecondAndRefills(t *testing.T) {
	lim := NewLimiter(MaxMessagesPerSec, MaxMessagesPerSec)
	base := time.Date(2026, 12, 28, 6, 0, 0, 0, time.UTC)

	for i := 0; i < 20; i++ {
		if !lim.Allow("ag_1", base) {
			t.Fatalf("message %d should be allowed within burst", i+1)
		}
	}
	if lim.Allow("ag_1", base) {
		t.Fatal("21st message in same instant should be rate-limited")
	}
	// Separate agent bucket unaffected.
	if !lim.Allow("ag_2", base) {
		t.Fatal("second agent should not share bucket")
	}
	// After 100ms, 2 tokens refill.
	if !lim.Allow("ag_1", base.Add(100*time.Millisecond)) {
		t.Fatal("token should refill after 100ms")
	}
}

func TestStopState(t *testing.T) {
	s := NewStopState()
	s.StopAgent("ag_1")
	s.StopTask("task_1")
	if !s.IsAgentStopped("ag_1") || s.IsAgentStopped("ag_2") {
		t.Fatal("agent stop state mismatch")
	}
	if !s.IsTaskStopped("task_1") || s.IsTaskStopped("task_2") {
		t.Fatal("task stop state mismatch")
	}
	s.StopAll()
	if !s.IsAgentStopped("ag_2") || !s.IsTaskStopped("task_2") {
		t.Fatal("stop all did not cover every agent and task")
	}
}
