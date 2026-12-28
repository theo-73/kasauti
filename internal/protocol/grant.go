package protocol

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"kasauti/internal/identity"
)

// Grant is a hub-issued, task-scoped least-privilege capability attached to an offer.
type Grant struct {
	GrantID      string   `json:"grant_id"`
	TaskID       string   `json:"task_id"`
	Step         string   `json:"step"`
	AgentID      string   `json:"agent_id"`
	ReadInputs   []string `json:"read_inputs"`
	WriteOutputs []string `json:"write_outputs"`
	IssuedAt     string   `json:"issued_at"`
	ExpiresAt    string   `json:"expires_at"`
	HubKeyID     string   `json:"hub_key_id"`
}

// SignedGrant carries the exact hub-signed grant bytes.
// HubPublicKey is included for audit-log history only; verifiers must always check
// against the pinned trusted hub public key.
type SignedGrant struct {
	Grant        string `json:"grant"`
	HubPublicKey string `json:"hub_public_key"`
	HubSig       string `json:"hub_sig"`
}

// ValidateArtifactID ensures logical hub artifact IDs cannot traverse paths.
func ValidateArtifactID(id string) error {
	if strings.TrimSpace(id) == "" {
		return errors.New("empty artifact id")
	}
	if strings.Contains(id, "..") || strings.Contains(id, `\`) || strings.HasPrefix(id, "/") {
		return fmt.Errorf("invalid artifact id %q", id)
	}
	if !strings.HasPrefix(id, "task/") {
		return fmt.Errorf("artifact id %q must start with task/", id)
	}
	return nil
}

// SignGrant marshals g deterministically and signs those exact bytes with hubKP.
func SignGrant(hubKP identity.Keypair, g Grant) (SignedGrant, error) {
	if g.GrantID == "" || g.TaskID == "" || g.Step == "" || g.AgentID == "" {
		return SignedGrant{}, errors.New("grant requires grant_id, task_id, step, and agent_id")
	}
	for _, id := range g.ReadInputs {
		if err := ValidateArtifactID(id); err != nil {
			return SignedGrant{}, fmt.Errorf("read_inputs: %w", err)
		}
	}
	for _, id := range g.WriteOutputs {
		if err := ValidateArtifactID(id); err != nil {
			return SignedGrant{}, fmt.Errorf("write_outputs: %w", err)
		}
	}
	g.HubKeyID = hubKP.KeyID
	raw, err := identity.MarshalStrict(g)
	if err != nil {
		return SignedGrant{}, fmt.Errorf("marshal grant: %w", err)
	}
	sig, err := identity.SignBytes(hubKP.PrivateKey, raw)
	if err != nil {
		return SignedGrant{}, fmt.Errorf("sign grant: %w", err)
	}
	return SignedGrant{
		Grant:        identity.EncodeBase64(raw),
		HubPublicKey: identity.EncodeBase64(hubKP.PublicKey),
		HubSig:       sig,
	}, nil
}

// VerifyGrant validates a hub-signed grant against the trusted hub public key and
// required task, step, agent, artifact, and expiry constraints.
func VerifyGrant(sg SignedGrant, trustedHubPub ed25519.PublicKey, taskID, step, agentID, needRead, needWrite string, now time.Time) (Grant, error) {
	expectedHubKeyID, err := identity.KeyIDFromPublicKey(trustedHubPub)
	if err != nil {
		return Grant{}, fmt.Errorf("trusted hub key: %w", err)
	}
	raw, err := identity.DecodeBase64Strict(sg.Grant)
	if err != nil {
		return Grant{}, fmt.Errorf("decode grant: %w", err)
	}
	if err := identity.VerifyBytes(trustedHubPub, raw, sg.HubSig); err != nil {
		return Grant{}, fmt.Errorf("hub grant signature invalid: %w", err)
	}
	var g Grant
	if err := identity.UnmarshalStrict(raw, &g); err != nil {
		return Grant{}, fmt.Errorf("parse grant: %w", err)
	}
	if g.HubKeyID != expectedHubKeyID {
		return Grant{}, fmt.Errorf("grant hub_key_id %q does not match trusted key %q", g.HubKeyID, expectedHubKeyID)
	}
	if g.TaskID != taskID {
		return Grant{}, fmt.Errorf("grant task_id %q does not match %q", g.TaskID, taskID)
	}
	if g.Step != step {
		return Grant{}, fmt.Errorf("grant step %q does not match %q", g.Step, step)
	}
	if g.AgentID != agentID {
		return Grant{}, fmt.Errorf("grant agent_id %q does not match %q", g.AgentID, agentID)
	}
	issuedAt, err := time.Parse(time.RFC3339Nano, g.IssuedAt)
	if err != nil {
		return Grant{}, errors.New("grant has invalid issued_at")
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, g.ExpiresAt)
	if err != nil {
		return Grant{}, errors.New("grant has invalid expires_at")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if now.Before(issuedAt) {
		return Grant{}, errors.New("grant is not yet valid")
	}
	if now.After(expiresAt) {
		return Grant{}, errors.New("grant has expired")
	}
	for _, id := range g.ReadInputs {
		if err := ValidateArtifactID(id); err != nil {
			return Grant{}, err
		}
	}
	for _, id := range g.WriteOutputs {
		if err := ValidateArtifactID(id); err != nil {
			return Grant{}, err
		}
	}
	if needRead != "" && !slices.Contains(g.ReadInputs, needRead) {
		return Grant{}, fmt.Errorf("grant does not permit reading %q", needRead)
	}
	if needWrite != "" && !slices.Contains(g.WriteOutputs, needWrite) {
		return Grant{}, fmt.Errorf("grant does not permit writing %q", needWrite)
	}
	return g, nil
}
