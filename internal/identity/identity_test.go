package identity

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func TestAgentIDDerivationAndDuplicateNames(t *testing.T) {
	kp1, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair 1: %v", err)
	}
	kp2, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair 2: %v", err)
	}

	id1, err := AgentIDFromPublicKey(kp1.PublicKey)
	if err != nil {
		t.Fatalf("AgentIDFromPublicKey 1: %v", err)
	}
	id2, err := AgentIDFromPublicKey(kp2.PublicKey)
	if err != nil {
		t.Fatalf("AgentIDFromPublicKey 2: %v", err)
	}

	sum := sha256.Sum256(kp1.PublicKey)
	want := "ag_" + hex.EncodeToString(sum[:16])
	if id1 != want {
		t.Fatalf("agent_id = %q, want %q", id1, want)
	}
	if id1 == id2 {
		t.Fatalf("distinct keys produced identical agent_id %q", id1)
	}

	// Private key must never appear in String / GoString / JSON output.
	privB64 := EncodeBase64(kp1.PrivateKey)
	if strings.Contains(kp1.String(), privB64) || strings.Contains(kp1.GoString(), privB64) {
		t.Fatal("Keypair String/GoString leaked private key")
	}
	marshaled, err := MarshalStrict(kp1)
	if err != nil {
		t.Fatalf("MarshalStrict: %v", err)
	}
	if strings.Contains(string(marshaled), privB64) || strings.Contains(string(marshaled), "private") {
		t.Fatalf("MarshalStrict leaked private key: %s", marshaled)
	}
}

func TestOwnerSignedProfile(t *testing.T) {
	owner, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("owner key: %v", err)
	}
	otherOwner, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("other owner key: %v", err)
	}
	agent, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("agent key: %v", err)
	}
	ownerID, err := OwnerIDFromPublicKey(owner.PublicKey)
	if err != nil {
		t.Fatalf("OwnerIDFromPublicKey: %v", err)
	}
	wantAgentID, err := AgentIDFromPublicKey(agent.PublicKey)
	if err != nil {
		t.Fatalf("AgentIDFromPublicKey: %v", err)
	}

	profile := Profile{
		Name:        "analyst",
		OwnerID:     ownerID,
		Skills:      []string{"analyse"},
		Permissions: []string{"task:analyse"},
		PublicKey:   EncodeBase64(agent.PublicKey),
		KeyID:       agent.KeyID,
	}
	sp, err := SignProfile(owner.PrivateKey, profile)
	if err != nil {
		t.Fatalf("SignProfile: %v", err)
	}

	got, gotID, err := VerifySignedProfile(sp, owner.PublicKey)
	if err != nil {
		t.Fatalf("VerifySignedProfile valid: %v", err)
	}
	if gotID != wantAgentID || got.Name != "analyst" {
		t.Fatalf("got (%+v, %q), want agent %q", got, gotID, wantAgentID)
	}

	// Same display name with a different key produces a separate agent ID.
	agent2, _ := GenerateKeypair()
	p2 := profile
	p2.PublicKey = EncodeBase64(agent2.PublicKey)
	p2.KeyID = agent2.KeyID
	sp2, err := SignProfile(owner.PrivateKey, p2)
	if err != nil {
		t.Fatalf("SignProfile 2: %v", err)
	}
	_, gotID2, err := VerifySignedProfile(sp2, owner.PublicKey)
	if err != nil {
		t.Fatalf("VerifySignedProfile 2: %v", err)
	}
	if gotID2 == gotID {
		t.Fatal("two agents sharing a name collided on agent_id")
	}

	// Unsigned profile rejected.
	unsigned := sp
	unsigned.OwnerSig = ""
	if _, _, err := VerifySignedProfile(unsigned, owner.PublicKey); err == nil {
		t.Fatal("expected unsigned profile to be rejected")
	}

	// Altered profile bytes (changed skill/permission) rejected.
	raw, _ := DecodeBase64Strict(sp.Profile)
	tampered := strings.Replace(string(raw), `"analyse"`, `"report"`, 1)
	altered := sp
	altered.Profile = EncodeBase64([]byte(tampered))
	if _, _, err := VerifySignedProfile(altered, owner.PublicKey); err == nil {
		t.Fatal("expected altered profile to be rejected")
	}

	// Wrong owner public key rejected.
	if _, _, err := VerifySignedProfile(sp, otherOwner.PublicKey); err == nil {
		t.Fatal("expected wrong owner key to be rejected")
	}

	// Reserved operator owner ID rejected even if signed.
	reserved := profile
	reserved.OwnerID = OperatorOwnerID
	spReserved, _ := SignProfile(owner.PrivateKey, reserved)
	if _, _, err := VerifySignedProfile(spReserved, owner.PublicKey); err == nil {
		t.Fatal("expected reserved operator owner_id to be rejected")
	}

	// Mismatched key_id rejected even if owner signed it.
	badKeyID := profile
	badKeyID.KeyID = "key_00000000000000000000000000000000"
	spBadKeyID, _ := SignProfile(owner.PrivateKey, badKeyID)
	if _, _, err := VerifySignedProfile(spBadKeyID, owner.PublicKey); err == nil {
		t.Fatal("expected mismatched key_id to be rejected")
	}
}

func TestStrictJSONAndKeyLengths(t *testing.T) {
	type sample struct {
		Role string `json:"role"`
	}
	var s sample
	if err := UnmarshalStrict([]byte(`{"role":"a","role":"b"}`), &s); err == nil {
		t.Fatal("expected duplicate key JSON to be rejected")
	}
	if err := UnmarshalStrict([]byte(`{"ROLE":"a"}`), &s); err == nil {
		t.Fatal("expected case-mismatched JSON key to be rejected")
	}
	if err := UnmarshalStrict([]byte(`{"role":"a","extra":1}`), &s); err == nil {
		t.Fatal("expected unknown JSON field to be rejected")
	}
	if err := UnmarshalStrict([]byte(`{"role":"a"} {}`), &s); err == nil {
		t.Fatal("expected trailing JSON value to be rejected")
	}

	// Wrong-length pubkey/sig never panic.
	if err := VerifyBytes(ed25519.PublicKey([]byte("short")), []byte("x"), EncodeBase64(make([]byte, 64))); err == nil {
		t.Fatal("expected short public key error")
	}
	kp, _ := GenerateKeypair()
	if err := VerifyBytes(kp.PublicKey, []byte("x"), EncodeBase64([]byte("short"))); err == nil {
		t.Fatal("expected short signature error")
	}
}
