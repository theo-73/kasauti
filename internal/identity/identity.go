package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"strings"
	"unicode"
)

const (
	AgentIDPrefix   = "ag_"
	OwnerIDPrefix   = "ow_"
	KeyIDPrefix     = "key_"
	OperatorOwnerID = "ow_operator"
	HubID           = "hub"
)

// Keypair holds an Ed25519 key pair created at runtime.
// PrivateKey is excluded from JSON and redacted in formatting so it is never logged.
type Keypair struct {
	PublicKey  ed25519.PublicKey  `json:"public_key"`
	PrivateKey ed25519.PrivateKey `json:"-"`
	KeyID      string             `json:"key_id"`
}

func (k Keypair) String() string {
	return fmt.Sprintf("Keypair{KeyID:%q, PrivateKey:[REDACTED]}", k.KeyID)
}

func (k Keypair) GoString() string {
	return k.String()
}

// GenerateKeypair creates a fresh Ed25519 keypair using crypto/rand.
func GenerateKeypair() (Keypair, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return Keypair{}, fmt.Errorf("generate ed25519 key: %w", err)
	}
	keyID, err := KeyIDFromPublicKey(pub)
	if err != nil {
		return Keypair{}, err
	}
	return Keypair{
		PublicKey:  pub,
		PrivateKey: priv,
		KeyID:      keyID,
	}, nil
}

func shortHash(pub ed25519.PublicKey) (string, error) {
	if len(pub) != ed25519.PublicKeySize {
		return "", fmt.Errorf("invalid public key length %d (want %d)", len(pub), ed25519.PublicKeySize)
	}
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:16]), nil
}

// AgentIDFromPublicKey returns "ag_" + hex(SHA-256(pub)[:16]).
func AgentIDFromPublicKey(pub ed25519.PublicKey) (string, error) {
	h, err := shortHash(pub)
	if err != nil {
		return "", err
	}
	return AgentIDPrefix + h, nil
}

// OwnerIDFromPublicKey returns "ow_" + hex(SHA-256(pub)[:16]).
func OwnerIDFromPublicKey(pub ed25519.PublicKey) (string, error) {
	h, err := shortHash(pub)
	if err != nil {
		return "", err
	}
	return OwnerIDPrefix + h, nil
}

// KeyIDFromPublicKey returns "key_" + hex(SHA-256(pub)[:16]).
func KeyIDFromPublicKey(pub ed25519.PublicKey) (string, error) {
	h, err := shortHash(pub)
	if err != nil {
		return "", err
	}
	return KeyIDPrefix + h, nil
}

// EncodeBase64 encodes bytes with standard RFC 4648 base64.
func EncodeBase64(b []byte) string {
	return base64.StdEncoding.EncodeToString(b)
}

// DecodeBase64Strict decodes standard base64 rejecting non-canonical padding bits.
func DecodeBase64Strict(s string) ([]byte, error) {
	if s == "" {
		return nil, errors.New("empty base64 string")
	}
	return base64.StdEncoding.Strict().DecodeString(s)
}

// DecodePublicKey decodes a strict base64 Ed25519 public key (exactly 32 bytes).
func DecodePublicKey(b64 string) (ed25519.PublicKey, error) {
	raw, err := DecodeBase64Strict(b64)
	if err != nil {
		return nil, fmt.Errorf("decode public key: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid public key length %d (want %d)", len(raw), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(raw), nil
}

// DecodeSignature decodes a strict base64 Ed25519 signature (exactly 64 bytes).
func DecodeSignature(b64 string) ([]byte, error) {
	raw, err := DecodeBase64Strict(b64)
	if err != nil {
		return nil, fmt.Errorf("decode signature: %w", err)
	}
	if len(raw) != ed25519.SignatureSize {
		return nil, fmt.Errorf("invalid signature length %d (want %d)", len(raw), ed25519.SignatureSize)
	}
	return raw, nil
}

// SignBytes signs raw bytes with an Ed25519 private key and returns base64.
func SignBytes(priv ed25519.PrivateKey, data []byte) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", fmt.Errorf("invalid private key length %d (want %d)", len(priv), ed25519.PrivateKeySize)
	}
	return EncodeBase64(ed25519.Sign(priv, data)), nil
}

// VerifyBytes verifies a strict base64 Ed25519 signature over exact raw bytes.
func VerifyBytes(pub ed25519.PublicKey, data []byte, sigB64 string) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid public key length %d (want %d)", len(pub), ed25519.PublicKeySize)
	}
	sig, err := DecodeSignature(sigB64)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, data, sig) {
		return errors.New("signature verification failed")
	}
	return nil
}

// MarshalStrict serializes v deterministically using encoding/json/v2.
func MarshalStrict(v any) ([]byte, error) {
	return json.Marshal(v, json.Deterministic(true))
}

// UnmarshalStrict parses JSON strictly: no duplicate keys, no unknown members,
// exact case-sensitive field matching, valid UTF-8, and no trailing data.
func UnmarshalStrict(data []byte, dst any) error {
	return json.Unmarshal(
		data,
		dst,
		json.RejectUnknownMembers(true),
		json.MatchCaseInsensitiveNames(false),
		jsontext.AllowDuplicateNames(false),
	)
}

// Profile describes an agent's capabilities, owner, permissions, and public key.
// Name is a human-readable label only; identity comes solely from PublicKey.
type Profile struct {
	Name        string   `json:"name"`
	OwnerID     string   `json:"owner_id"`
	Skills      []string `json:"skills"`
	Permissions []string `json:"permissions"`
	PublicKey   string   `json:"public_key"`
	KeyID       string   `json:"key_id"`
}

// SignedProfile wraps the exact JSON bytes signed by the agent's owner key.
type SignedProfile struct {
	Profile  string `json:"profile"`
	OwnerSig string `json:"owner_sig"`
}

// SignProfile marshals p deterministically and signs those exact bytes with ownerPriv.
func SignProfile(ownerPriv ed25519.PrivateKey, p Profile) (SignedProfile, error) {
	raw, err := MarshalStrict(p)
	if err != nil {
		return SignedProfile{}, fmt.Errorf("marshal profile: %w", err)
	}
	sig, err := SignBytes(ownerPriv, raw)
	if err != nil {
		return SignedProfile{}, fmt.Errorf("sign profile: %w", err)
	}
	return SignedProfile{
		Profile:  EncodeBase64(raw),
		OwnerSig: sig,
	}, nil
}

func HasControlChar(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

// VerifySignedProfile checks the owner's signature over the exact profile bytes,
// validates all required fields, and returns the decoded Profile and derived agent_id.
func VerifySignedProfile(sp SignedProfile, ownerPub ed25519.PublicKey) (Profile, string, error) {
	ownerID, err := OwnerIDFromPublicKey(ownerPub)
	if err != nil {
		return Profile{}, "", fmt.Errorf("owner key: %w", err)
	}
	raw, err := DecodeBase64Strict(sp.Profile)
	if err != nil {
		return Profile{}, "", fmt.Errorf("decode profile bytes: %w", err)
	}
	if err := VerifyBytes(ownerPub, raw, sp.OwnerSig); err != nil {
		return Profile{}, "", fmt.Errorf("owner signature invalid: %w", err)
	}
	var p Profile
	if err := UnmarshalStrict(raw, &p); err != nil {
		return Profile{}, "", fmt.Errorf("parse profile: %w", err)
	}
	name := strings.TrimSpace(p.Name)
	if name == "" {
		return Profile{}, "", errors.New("profile name is required")
	}
	if len(p.Name) > 80 {
		return Profile{}, "", errors.New("profile name exceeds 80 bytes")
	}
	if HasControlChar(p.Name) {
		return Profile{}, "", errors.New("profile name contains control characters")
	}
	if p.OwnerID != ownerID {
		return Profile{}, "", fmt.Errorf("profile owner_id %q does not match owner key %q", p.OwnerID, ownerID)
	}
	if p.OwnerID == OperatorOwnerID {
		return Profile{}, "", errors.New("reserved operator owner_id cannot own agents")
	}
	if len(p.Skills) == 0 {
		return Profile{}, "", errors.New("profile must declare at least one skill")
	}
	if len(p.Skills) > 16 {
		return Profile{}, "", errors.New("profile declares too many skills (max 16)")
	}
	for _, s := range p.Skills {
		ts := strings.TrimSpace(s)
		if ts == "" {
			return Profile{}, "", errors.New("profile contains empty skill")
		}
		if len(s) > 32 {
			return Profile{}, "", errors.New("profile skill exceeds 32 bytes")
		}
		if HasControlChar(s) {
			return Profile{}, "", errors.New("profile skill contains control characters")
		}
	}
	if len(p.Permissions) > 16 {
		return Profile{}, "", errors.New("profile declares too many permissions (max 16)")
	}
	for _, perm := range p.Permissions {
		tp := strings.TrimSpace(perm)
		if tp == "" {
			return Profile{}, "", errors.New("profile contains empty permission")
		}
		if len(perm) > 64 {
			return Profile{}, "", errors.New("profile permission exceeds 64 bytes")
		}
		if HasControlChar(perm) {
			return Profile{}, "", errors.New("profile permission contains control characters")
		}
	}
	agentPub, err := DecodePublicKey(p.PublicKey)
	if err != nil {
		return Profile{}, "", fmt.Errorf("profile public_key: %w", err)
	}
	expectedKeyID, err := KeyIDFromPublicKey(agentPub)
	if err != nil {
		return Profile{}, "", err
	}
	if p.KeyID != expectedKeyID {
		return Profile{}, "", fmt.Errorf("profile key_id %q does not match public key %q", p.KeyID, expectedKeyID)
	}
	agentID, err := AgentIDFromPublicKey(agentPub)
	if err != nil {
		return Profile{}, "", err
	}
	return p, agentID, nil
}
