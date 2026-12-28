package protocol

import (
	"crypto/ed25519"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"kasauti/internal/identity"
)

const (
	TypeOffer     = "offer"
	TypeAccept    = "accept"
	TypeDecline   = "decline"
	TypeResult    = "result"
	TypeReview    = "review"
	TypeInboxRead = "inbox_read"
	TypePeerTask  = "peer_task"

	DefaultMaxTTL    = 5 * time.Minute
	DefaultClockSkew = 30 * time.Second
	MaxPayloadBytes  = 1 << 20 // 1 MB
	MaxNonceLen      = 128

	HeaderKeyID   = "X-Kasauti-Key-Id"
	HeaderPayload = "X-Kasauti-Payload"
	HeaderSig     = "X-Kasauti-Sig"
)

var validMessageTypes = map[string]bool{
	TypeOffer:     true,
	TypeAccept:    true,
	TypeDecline:   true,
	TypeResult:    true,
	TypeReview:    true,
	TypeInboxRead: true,
	TypePeerTask:  true,
}

// Error codes returned by VerifyEnvelope.
const (
	CodeSchemaError    = "schema_error"
	CodeUnknownKey     = "unknown_key"
	CodeBadSignature   = "bad_signature"
	CodeImpersonation  = "impersonation_detected"
	CodeWrongRecipient = "wrong_recipient"
	CodeExpired        = "expired"
	CodeNotYetValid    = "not_yet_valid"
	CodeTTLTooLong     = "ttl_too_long"
	CodeReplayedNonce  = "replayed_nonce"
	CodeRevokedKey     = "revoked_key"
	CodeStoppedSender  = "stopped_sender"
)

// Envelope carries the exact signed payload bytes as base64.
// Verification signs/checks the exact decoded bytes of Payload without re-marshaling.
type Envelope struct {
	KeyID   string `json:"key_id"`
	Payload string `json:"payload"`
	Sig     string `json:"sig"`
}

// Payload is the signed JSON structure inside Envelope.Payload.
type Payload struct {
	Type      string         `json:"type"`
	From      string         `json:"from"`
	To        string         `json:"to"`
	TaskID    string         `json:"task_id"`
	Nonce     string         `json:"nonce"`
	IssuedAt  string         `json:"issued_at"`
	ExpiresAt string         `json:"expires_at"`
	Body      jsontext.Value `json:"body,omitzero"`
}

// VerifyError carries a machine-readable rejection code and, only when a signature
// actually verifies under another registered non-revoked key, the agent ID to penalise.
// Replays, expiries, wrong-recipient errors, and unattributed bad signatures never set PenalizeAgentID.
type VerifyError struct {
	Code            string
	Message         string
	PenalizeAgentID string
	ClaimedFrom     string
}

func (e *VerifyError) Error() string {
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// KeyInfo describes a registered agent key known to the hub.
type KeyInfo struct {
	AgentID   string
	KeyID     string
	PublicKey ed25519.PublicKey
	Revoked   bool
	Stopped   bool
}

// KeyDirectory resolves registered agent keys for verification and attribution.
type KeyDirectory interface {
	LookupByKeyID(keyID string) (KeyInfo, bool)
	AllKeys() []KeyInfo
}

// NonceStore prevents replay attacks across an envelope's validity window.
// Entries are scoped by (sender, nonce) so another agent cannot pre-consume someone else's nonce.
type NonceStore struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

func NewNonceStore() *NonceStore {
	return &NonceStore{
		seen: make(map[string]time.Time),
	}
}

// Use records (scope, nonce) until retainUntil if unseen; returns false on replay or invalid input.
func (n *NonceStore) Use(scope, nonce string, retainUntil, now time.Time) bool {
	if scope == "" || nonce == "" || len(nonce) > MaxNonceLen {
		return false
	}
	n.mu.Lock()
	defer n.mu.Unlock()

	for k, exp := range n.seen {
		if now.After(exp) {
			delete(n.seen, k)
		}
	}
	key := scope + "\x00" + nonce
	if _, exists := n.seen[key]; exists {
		return false
	}
	n.seen[key] = retainUntil
	return true
}

// Len returns the number of currently tracked nonces (useful for tests).
func (n *NonceStore) Len() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.seen)
}

// SignEnvelope marshals p deterministically and signs those exact bytes with kp.
func SignEnvelope(kp identity.Keypair, p Payload) (Envelope, error) {
	if !validMessageTypes[p.Type] {
		return Envelope{}, fmt.Errorf("unknown message type %q", p.Type)
	}
	raw, err := identity.MarshalStrict(p)
	if err != nil {
		return Envelope{}, fmt.Errorf("marshal payload: %w", err)
	}
	if len(raw) > MaxPayloadBytes {
		return Envelope{}, fmt.Errorf("payload exceeds %d bytes", MaxPayloadBytes)
	}
	sig, err := identity.SignBytes(kp.PrivateKey, raw)
	if err != nil {
		return Envelope{}, fmt.Errorf("sign payload: %w", err)
	}
	return Envelope{
		KeyID:   kp.KeyID,
		Payload: identity.EncodeBase64(raw),
		Sig:     sig,
	}, nil
}

// VerifyOptions configures VerifyEnvelope.
type VerifyOptions struct {
	ExpectedTo string
	Now        time.Time
	MaxTTL     time.Duration
	ClockSkew  time.Duration
	Dir        KeyDirectory
	Nonces     *NonceStore
}

// VerifyEnvelope validates an Envelope in strict security order and returns the parsed
// Payload and exact decoded raw bytes on success.
func VerifyEnvelope(env Envelope, opts VerifyOptions) (Payload, []byte, error) {
	if opts.Dir == nil || opts.Nonces == nil {
		return Payload{}, nil, errors.New("verify options require Dir and Nonces")
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	maxTTL := opts.MaxTTL
	if maxTTL <= 0 {
		maxTTL = DefaultMaxTTL
	}
	skew := opts.ClockSkew
	if skew < 0 {
		skew = DefaultClockSkew
	}

	if strings.TrimSpace(env.KeyID) == "" || env.Payload == "" || env.Sig == "" {
		return Payload{}, nil, &VerifyError{Code: CodeSchemaError, Message: "missing key_id, payload, or sig"}
	}
	raw, err := identity.DecodeBase64Strict(env.Payload)
	if err != nil {
		return Payload{}, nil, &VerifyError{Code: CodeSchemaError, Message: "invalid base64 payload"}
	}
	if len(raw) == 0 || len(raw) > MaxPayloadBytes {
		return Payload{}, nil, &VerifyError{Code: CodeSchemaError, Message: "payload size out of bounds"}
	}
	if _, err := identity.DecodeSignature(env.Sig); err != nil {
		return Payload{}, nil, &VerifyError{Code: CodeSchemaError, Message: "invalid signature encoding"}
	}

	// Step 1: Verify signature against key_id, falling back to scan all registered keys
	// so impersonators who sign with their own key while claiming another key_id are attributed.
	// Policy: stopped agents remain penalised if they actively impersonate another key or agent
	// (distinct from honest stopped-sender traffic, which returns 403 with zero penalty).
	info, known := opts.Dir.LookupByKeyID(env.KeyID)
	var verified KeyInfo
	verifiedOK := false

	if known {
		if info.Revoked {
			return Payload{}, nil, &VerifyError{Code: CodeRevokedKey, Message: "key has been revoked"}
		}
		if identity.VerifyBytes(info.PublicKey, raw, env.Sig) == nil {
			verified = info
			verifiedOK = true
		}
	}

	if !verifiedOK {
		for _, cand := range opts.Dir.AllKeys() {
			if known && cand.KeyID == info.KeyID {
				continue
			}
			if identity.VerifyBytes(cand.PublicKey, raw, env.Sig) == nil {
				if cand.Revoked {
					return Payload{}, nil, &VerifyError{Code: CodeRevokedKey, Message: "signature matches a revoked key"}
				}
				var claimed Payload
				_ = identity.UnmarshalStrict(raw, &claimed)
				return Payload{}, nil, &VerifyError{
					Code:            CodeImpersonation,
					Message:         fmt.Sprintf("signature failed under key_id %q but verified under agent %s", env.KeyID, cand.AgentID),
					PenalizeAgentID: cand.AgentID,
					ClaimedFrom:     claimed.From,
				}
			}
		}
		if !known {
			return Payload{}, nil, &VerifyError{Code: CodeUnknownKey, Message: "unknown key_id"}
		}
		return Payload{}, nil, &VerifyError{Code: CodeBadSignature, Message: "signature verification failed"}
	}

	// Step 2: Strictly parse payload bytes (no duplicates, no unknown fields, exact case).
	var p Payload
	if err := identity.UnmarshalStrict(raw, &p); err != nil {
		return Payload{}, nil, &VerifyError{Code: CodeSchemaError, Message: fmt.Sprintf("invalid payload JSON: %v", err)}
	}
	if !validMessageTypes[p.Type] {
		return Payload{}, nil, &VerifyError{Code: CodeSchemaError, Message: fmt.Sprintf("unknown message type %q", p.Type)}
	}
	if strings.TrimSpace(p.From) == "" || strings.TrimSpace(p.To) == "" || strings.TrimSpace(p.Nonce) == "" {
		return Payload{}, nil, &VerifyError{Code: CodeSchemaError, Message: "missing from, to, or nonce"}
	}
	if len(p.Nonce) > MaxNonceLen {
		return Payload{}, nil, &VerifyError{Code: CodeSchemaError, Message: "nonce exceeds maximum length"}
	}

	// Step 3: Sender must match the verified key's owner agent_id.
	// If key_id=B with valid sig by B claims from=A, penalise B (never A).
	if p.From != verified.AgentID {
		return Payload{}, nil, &VerifyError{
			Code:            CodeImpersonation,
			Message:         fmt.Sprintf("payload from %q does not match verified signer %s", p.From, verified.AgentID),
			PenalizeAgentID: verified.AgentID,
			ClaimedFrom:     p.From,
		}
	}

	// Step 4: Reject stopped sender (never recorded as a failure).
	if verified.Stopped {
		return Payload{}, nil, &VerifyError{Code: CodeStoppedSender, Message: "sender agent is stopped"}
	}

	// Step 5: Verify recipient matches expected destination.
	if opts.ExpectedTo != "" && p.To != opts.ExpectedTo {
		return Payload{}, nil, &VerifyError{
			Code:    CodeWrongRecipient,
			Message: fmt.Sprintf("recipient %q does not match expected %q", p.To, opts.ExpectedTo),
		}
	}

	// Step 6: Validate timestamps and TTL before recording nonce.
	issuedAt, err := time.Parse(time.RFC3339Nano, p.IssuedAt)
	if err != nil {
		return Payload{}, nil, &VerifyError{Code: CodeSchemaError, Message: "invalid issued_at timestamp"}
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, p.ExpiresAt)
	if err != nil {
		return Payload{}, nil, &VerifyError{Code: CodeSchemaError, Message: "invalid expires_at timestamp"}
	}
	if expiresAt.Before(issuedAt) || expiresAt.Equal(issuedAt) {
		return Payload{}, nil, &VerifyError{Code: CodeTTLTooLong, Message: "expires_at must be after issued_at"}
	}
	if expiresAt.Sub(issuedAt) > maxTTL {
		return Payload{}, nil, &VerifyError{Code: CodeTTLTooLong, Message: "envelope TTL exceeds maximum"}
	}
	if issuedAt.After(now.Add(skew)) {
		return Payload{}, nil, &VerifyError{Code: CodeNotYetValid, Message: "envelope issued_at is in the future"}
	}
	if now.After(expiresAt.Add(skew)) {
		return Payload{}, nil, &VerifyError{Code: CodeExpired, Message: "envelope has expired"}
	}

	// Step 7: Atomic nonce replay check (replays penalise nobody).
	if !opts.Nonces.Use(p.From, p.Nonce, expiresAt.Add(skew), now) {
		return Payload{}, nil, &VerifyError{Code: CodeReplayedNonce, Message: "nonce already used"}
	}

	return p, raw, nil
}

// InboxReadBody is the payload body required for signed GET /inbox/{agent} requests.
type InboxReadBody struct {
	AgentID string `json:"agent_id"`
}

// VerifyInboxReadHeaders verifies a signed inbox read carried in HTTP headers.
func VerifyInboxReadHeaders(h http.Header, expectedAgentID string, opts VerifyOptions) (Payload, error) {
	env := Envelope{
		KeyID:   h.Get(HeaderKeyID),
		Payload: h.Get(HeaderPayload),
		Sig:     h.Get(HeaderSig),
	}
	opts.ExpectedTo = identity.HubID
	p, _, err := VerifyEnvelope(env, opts)
	if err != nil {
		return Payload{}, err
	}
	if p.Type != TypeInboxRead {
		return Payload{}, &VerifyError{Code: CodeSchemaError, Message: "inbox read must use type inbox_read"}
	}
	if p.From != expectedAgentID {
		return Payload{}, &VerifyError{
			Code:    CodeWrongRecipient,
			Message: fmt.Sprintf("agent %s cannot read inbox for %s", p.From, expectedAgentID),
		}
	}
	var body InboxReadBody
	if err := identity.UnmarshalStrict(p.Body, &body); err != nil {
		return Payload{}, &VerifyError{Code: CodeSchemaError, Message: "invalid inbox_read body"}
	}
	if body.AgentID != expectedAgentID {
		return Payload{}, &VerifyError{Code: CodeWrongRecipient, Message: "inbox_read body agent_id mismatch"}
	}
	return p, nil
}
