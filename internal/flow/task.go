package flow

import (
	"fmt"
	"slices"

	"kasauti/internal/protocol"
	"kasauti/internal/verify"
)

// Task states required by AGENTS.md.
const (
	StateSubmitted = "SUBMITTED"
	StateWorking   = "WORKING"
	StateVerifying = "VERIFYING" // Retained per AGENTS.md; synchronous checks jump from WORKING straight to verdict.
	StateCompleted = "COMPLETED"
	StateFailed    = "FAILED"
	StateRejected  = "REJECTED"
	StateCanceled  = "CANCELED"
)

// Pipeline steps and matching skills.
const (
	StepClean   = "clean"
	StepAnalyse = "analyse"
	StepReport  = "report"
)

// Profile permissions matching step capabilities.
const (
	PermClean   = "task:clean"
	PermAnalyse = "task:analyse"
	PermReport  = "task:report"
)

// StepOrder defines the fixed DAG execution order.
var StepOrder = []string{StepClean, StepAnalyse, StepReport}

// StepPermission maps a step name to its required agent permission.
func StepPermission(step string) string {
	switch step {
	case StepClean:
		return PermClean
	case StepAnalyse:
		return PermAnalyse
	case StepReport:
		return PermReport
	default:
		return ""
	}
}

// NextStep returns the step following step, or "" if step is final.
func NextStep(step string) string {
	switch step {
	case StepClean:
		return StepAnalyse
	case StepAnalyse:
		return StepReport
	default:
		return ""
	}
}

// ArtifactID constructs a validated logical hub artifact ID.
func ArtifactID(taskID, name string) string {
	return fmt.Sprintf("task/%s/%s", taskID, name)
}

// StepArtifacts returns the readable input and writable output artifact IDs for step.
func StepArtifacts(taskID, step string) (readInput, writeOutput string) {
	switch step {
	case StepClean:
		return ArtifactID(taskID, "raw.csv"), ArtifactID(taskID, "clean.csv")
	case StepAnalyse:
		return ArtifactID(taskID, "clean.csv"), ArtifactID(taskID, "stats.json")
	case StepReport:
		return ArtifactID(taskID, "stats.json"), ArtifactID(taskID, "report.txt")
	default:
		return "", ""
	}
}

// StepRecord tracks execution, attempts, exclusions, and verification verdict for one step.
type StepRecord struct {
	Step           string   `json:"step"`
	Status         string   `json:"status"` // pending, offered, accepted, passed, failed, canceled
	AssignedAgent  string   `json:"assigned_agent,omitempty"`
	RequesterOwner string   `json:"requester_owner,omitempty"`
	GrantID        string   `json:"grant_id,omitempty"`
	OfferSeq       uint64   `json:"offer_seq,omitempty"`
	Attempts       int      `json:"attempts"`
	Reassignments  int      `json:"reassignments"`
	ExcludedAgents []string `json:"excluded_agents,omitempty"`
	AcceptedAt     string   `json:"accepted_at,omitempty"`
	OfferedAt      string   `json:"offered_at,omitempty"`
	Verdict        string   `json:"verdict,omitempty"` // pass, fail, fallback
	Reason         string   `json:"reason,omitempty"`
	LogSeq         uint64   `json:"log_seq,omitempty"`
}

// CleanSummary carries hub-verified drop accounting from clean to analyse without exposing raw CSV rows.
type CleanSummary struct {
	RowsIn          int            `json:"rows_in"`
	Kept            int            `json:"kept"`
	DroppedTotal    int            `json:"dropped_total"`
	DroppedByReason map[string]int `json:"dropped_by_reason"`
}

// Task holds the full state of one sales-report task.
type Task struct {
	ID                string                 `json:"id"`
	State             string                 `json:"state"`
	StartedByOperator bool                   `json:"started_by_operator"`
	RequesterOwner    string                 `json:"requester_owner"`
	LeadAgentID       string                 `json:"lead_agent_id,omitempty"`
	CreatedAt         string                 `json:"created_at"`
	UpdatedAt         string                 `json:"updated_at"`
	Reason            string                 `json:"reason,omitempty"`
	Steps             map[string]*StepRecord `json:"steps"`
	CleanSummary      *CleanSummary          `json:"clean_summary,omitempty"`
	ReportTemplate    string                 `json:"report_template,omitempty"`
	FinalReport       string                 `json:"final_report,omitempty"`
	UsedFallback      bool                   `json:"used_fallback,omitempty"`
	Stats             *verify.Stats          `json:"stats,omitempty"`
}

// NewTask initializes a task with pending records for clean, analyse, and report.
func NewTask(id, requesterOwner, now string, startedByOperator bool) *Task {
	return &Task{
		ID:                id,
		State:             StateSubmitted,
		StartedByOperator: startedByOperator,
		RequesterOwner:    requesterOwner,
		CreatedAt:         now,
		UpdatedAt:         now,
		Steps: map[string]*StepRecord{
			StepClean:   {Step: StepClean, Status: "pending"},
			StepAnalyse: {Step: StepAnalyse, Status: "pending"},
			StepReport:  {Step: StepReport, Status: "pending"},
		},
	}
}

// IsTerminal reports whether a task state can no longer transition.
func IsTerminal(state string) bool {
	return slices.Contains([]string{StateCompleted, StateFailed, StateRejected, StateCanceled}, state)
}

// Message body shapes exchanged between hub and agents.

// OfferBody is posted by the Lead to initiate a downstream step (or placed in inbox by hub with Grant).
type OfferBody struct {
	Step  string                `json:"step"`
	Grant *protocol.SignedGrant `json:"grant,omitempty"`
	// Input carries the grant-scoped artifact content for the worker (raw CSV for clean,
	// clean CSV for analyse, placeholder schema labels only for report).
	Input        string        `json:"input,omitempty"`
	CleanSummary *CleanSummary `json:"clean_summary,omitempty"`
}

// AcceptBody is posted by a worker accepting an offered step.
type AcceptBody struct {
	Step  string               `json:"step"`
	Grant protocol.SignedGrant `json:"grant"`
}

// DeclineBody is posted by a worker declining an offered step.
type DeclineBody struct {
	Step   string `json:"step"`
	Reason string `json:"reason,omitempty"`
}

// ResultBody is posted by a worker submitting its output for hub verification.
type ResultBody struct {
	Step           string                `json:"step"`
	Grant          protocol.SignedGrant  `json:"grant"`
	CleanResult    *verify.CleanResult   `json:"clean_result,omitempty"`
	Stats          *verify.Stats         `json:"stats,omitempty"`
	ReportTemplate string                `json:"report_template,omitempty"`
}

// ReviewBody stores a free-text review worth zero reputation.
type ReviewBody struct {
	TargetAgent string `json:"target_agent"`
	Rating      int    `json:"rating"`
	Text        string `json:"text"`
}

// StepVerifiedNotice is placed by the hub into the Lead agent's inbox so Lead discovers the next step.
type StepVerifiedNotice struct {
	Kind     string `json:"kind"` // "step_verified" or "stop"
	TaskID   string `json:"task_id"`
	Step     string `json:"step"`
	NextStep string `json:"next_step,omitempty"`
	Reason   string `json:"reason,omitempty"`
}
