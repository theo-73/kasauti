package registry

import (
	"testing"

	"kasauti/internal/identity"
)

func TestRegistryOwnerBoundsInboxAndArtifactValidation(t *testing.T) {
	r := New()
	kp, _ := identity.GenerateKeypair()
	pubB64 := identity.EncodeBase64(kp.PublicKey)

	if _, err := r.RegisterOwner("   ", pubB64); err == nil {
		t.Fatal("expected whitespace-only owner name rejected")
	}
	o, err := r.RegisterOwner("  alice  ", pubB64)
	if err != nil || o.Name != "alice" {
		t.Fatalf("RegisterOwner = (%+v, %v)", o, err)
	}
	if _, err := r.RegisterOwner("alice2", pubB64); err == nil {
		t.Fatal("expected duplicate owner rejected")
	}
	if err := r.PutArtifact("task/../escape", "x"); err == nil {
		t.Fatal("expected path traversal artifact rejected")
	}
	if err := r.PutArtifact("task/t1/raw.csv", "ok"); err != nil {
		t.Fatalf("valid artifact failed: %v", err)
	}

	agKP, _ := identity.GenerateKeypair()
	sp, _ := identity.SignProfile(kp.PrivateKey, identity.Profile{
		Name: "a", OwnerID: o.OwnerID, Skills: []string{"clean"}, Permissions: []string{"task:clean"},
		PublicKey: identity.EncodeBase64(agKP.PublicKey), KeyID: agKP.KeyID,
	})
	ag, err := r.RegisterAgent(o.OwnerID, sp)
	if err != nil {
		t.Fatalf("RegisterAgent: %v", err)
	}
	if _, err := r.RegisterAgent(o.OwnerID, sp); err == nil {
		t.Fatal("expected duplicate agent rejected")
	}
	if err := r.Enqueue(ag.AgentID, InboxMessage{ID: "m1"}); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	msgs, err := r.DrainInbox(ag.AgentID)
	if err != nil || len(msgs) != 1 || msgs[0].ID != "m1" {
		t.Fatalf("DrainInbox 1 = (%+v, %v)", msgs, err)
	}
	msgs2, err := r.DrainInbox(ag.AgentID)
	if err != nil || len(msgs2) != 0 {
		t.Fatalf("DrainInbox 2 = (%+v, %v)", msgs2, err)
	}
}
