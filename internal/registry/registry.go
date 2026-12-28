package registry

import (
	"crypto/ed25519"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"slices"
	"strings"

	"kasauti/internal/flow"
	"kasauti/internal/identity"
	"kasauti/internal/protocol"
)

// Owner holds a registered owner key and operator approval state.
type Owner struct {
	OwnerID   string            `json:"owner_id"`
	Name      string            `json:"name"`
	PublicKey ed25519.PublicKey `json:"-"`
	PubKeyB64 string            `json:"public_key"`
	Approved  bool              `json:"approved"`
	RegSeq    uint64            `json:"reg_seq"`
}

// InboxMessage is a hub-delivered message waiting for a signed GET /inbox/{agent} read.
type InboxMessage struct {
	ID        string         `json:"id"`
	Type      string         `json:"type"`
	From      string         `json:"from"`
	To        string         `json:"to"`
	TaskID    string         `json:"task_id"`
	CreatedAt string         `json:"created_at"`
	Body      jsontext.Value `json:"body"`
}

// Review is stored strictly for human inspection and always carries zero trust weight.
type Review struct {
	From        string `json:"from"`
	TargetAgent string `json:"target_agent"`
	TaskID      string `json:"task_id"`
	Rating      int    `json:"rating"`
	Text        string `json:"text"`
	LogSeq      uint64 `json:"log_seq"`
}

// Agent holds a registered agent's verified identity, profile, status, and pending inbox.
type Agent struct {
	AgentID     string            `json:"agent_id"`
	KeyID       string            `json:"key_id"`
	Name        string            `json:"name"`
	OwnerID     string            `json:"owner_id"`
	Skills      []string          `json:"skills"`
	Permissions []string          `json:"permissions"`
	PublicKey   ed25519.PublicKey `json:"-"`
	PubKeyB64   string            `json:"public_key"`
	Revoked     bool              `json:"revoked"`
	Stopped     bool              `json:"stopped"`
	RegSeq      uint64            `json:"reg_seq"`
	TaskCount   int               `json:"task_count"`
	Inbox       []InboxMessage    `json:"-"`
}

// HasSkill reports whether the agent declared skill in its owner-signed profile.
func (a *Agent) HasSkill(skill string) bool {
	return slices.Contains(a.Skills, skill)
}

// HasPermission reports whether the agent declared perm in its owner-signed profile.
func (a *Agent) HasPermission(perm string) bool {
	return slices.Contains(a.Permissions, perm)
}

// KeySnapshot is an immutable snapshot implementing protocol.KeyDirectory so envelope
// verification can run without holding the hub mutex.
type KeySnapshot struct {
	ByKeyID map[string]protocol.KeyInfo
	All     []protocol.KeyInfo
}

func (s KeySnapshot) LookupByKeyID(keyID string) (protocol.KeyInfo, bool) {
	info, ok := s.ByKeyID[keyID]
	return info, ok
}

func (s KeySnapshot) AllKeys() []protocol.KeyInfo {
	return s.All
}

// Registry stores Kasauti's in-memory state. Callers must synchronize access with their own mutex.
type Registry struct {
	Owners     map[string]*Owner
	Agents     map[string]*Agent
	KeyToAgent map[string]string
	Artifacts  map[string]string
	Tasks      map[string]*flow.Task
	Reviews    []Review
	NextRegSeq uint64
}

// New creates an empty Registry.
func New() *Registry {
	return &Registry{
		Owners:     make(map[string]*Owner),
		Agents:     make(map[string]*Agent),
		KeyToAgent: make(map[string]string),
		Artifacts:  make(map[string]string),
		Tasks:      make(map[string]*flow.Task),
	}
}

// RegisterOwner adds a new unapproved owner derived from its Ed25519 public key.
func (r *Registry) RegisterOwner(name, pubB64 string) (*Owner, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return nil, errors.New("owner name is required")
	}
	if len(trimmed) > 80 {
		return nil, errors.New("owner name exceeds 80 bytes")
	}
	if identity.HasControlChar(name) {
		return nil, errors.New("owner name contains control characters")
	}
	pub, err := identity.DecodePublicKey(pubB64)
	if err != nil {
		return nil, err
	}
	ownerID, err := identity.OwnerIDFromPublicKey(pub)
	if err != nil {
		return nil, err
	}
	if ownerID == identity.OperatorOwnerID {
		return nil, errors.New("reserved owner_id")
	}
	if existing, ok := r.Owners[ownerID]; ok {
		return existing, errors.New("owner already registered")
	}
	r.NextRegSeq++
	o := &Owner{
		OwnerID:   ownerID,
		Name:      trimmed,
		PublicKey: pub,
		PubKeyB64: pubB64,
		Approved:  false,
		RegSeq:    r.NextRegSeq,
	}
	r.Owners[ownerID] = o
	return o, nil
}

// ApproveOwner marks ownerID as approved by the operator.
func (r *Registry) ApproveOwner(ownerID string) (*Owner, error) {
	o, ok := r.Owners[ownerID]
	if !ok {
		return nil, fmt.Errorf("unknown owner %q", ownerID)
	}
	o.Approved = true
	return o, nil
}

// RegisterAgent verifies an owner-signed profile against the registered owner key and stores the agent.
// Unapproved owners may register agents; discovery excludes them until approved.
func (r *Registry) RegisterAgent(ownerID string, sp identity.SignedProfile) (*Agent, error) {
	owner, ok := r.Owners[ownerID]
	if !ok {
		return nil, fmt.Errorf("unknown owner %q", ownerID)
	}
	profile, agentID, err := identity.VerifySignedProfile(sp, owner.PublicKey)
	if err != nil {
		return nil, err
	}
	if _, exists := r.Agents[agentID]; exists {
		return nil, fmt.Errorf("agent %s already registered", agentID)
	}
	pub, err := identity.DecodePublicKey(profile.PublicKey)
	if err != nil {
		return nil, err
	}
	r.NextRegSeq++
	skills := make([]string, len(profile.Skills))
	for i, s := range profile.Skills {
		skills[i] = strings.TrimSpace(s)
	}
	perms := make([]string, len(profile.Permissions))
	for i, p := range profile.Permissions {
		perms[i] = strings.TrimSpace(p)
	}
	a := &Agent{
		AgentID:     agentID,
		KeyID:       profile.KeyID,
		Name:        strings.TrimSpace(profile.Name),
		OwnerID:     ownerID,
		Skills:      skills,
		Permissions: perms,
		PublicKey:   pub,
		PubKeyB64:   profile.PublicKey,
		RegSeq:      r.NextRegSeq,
	}
	r.Agents[agentID] = a
	r.KeyToAgent[profile.KeyID] = agentID
	return a, nil
}

// PutArtifact stores content under a validated logical task artifact ID.
func (r *Registry) PutArtifact(id, content string) error {
	if err := protocol.ValidateArtifactID(id); err != nil {
		return err
	}
	r.Artifacts[id] = content
	return nil
}

// SnapshotKeys returns an immutable KeySnapshot for lock-free signature verification.
func (r *Registry) SnapshotKeys() KeySnapshot {
	byKey := make(map[string]protocol.KeyInfo, len(r.Agents))
	all := make([]protocol.KeyInfo, 0, len(r.Agents))
	for _, a := range r.Agents {
		info := protocol.KeyInfo{
			AgentID:   a.AgentID,
			KeyID:     a.KeyID,
			PublicKey: a.PublicKey,
			Revoked:   a.Revoked,
			Stopped:   a.Stopped,
		}
		byKey[a.KeyID] = info
		all = append(all, info)
	}
	return KeySnapshot{ByKeyID: byKey, All: all}
}

// Enqueue appends msg to agentID's inbox.
func (r *Registry) Enqueue(agentID string, msg InboxMessage) error {
	a, ok := r.Agents[agentID]
	if !ok {
		return fmt.Errorf("unknown agent %s", agentID)
	}
	a.Inbox = append(a.Inbox, msg)
	return nil
}

// DrainInbox pops and returns all pending messages for agentID.
func (r *Registry) DrainInbox(agentID string) ([]InboxMessage, error) {
	a, ok := r.Agents[agentID]
	if !ok {
		return nil, fmt.Errorf("unknown agent %s", agentID)
	}
	out := slices.Clone(a.Inbox)
	a.Inbox = nil
	return out, nil
}
