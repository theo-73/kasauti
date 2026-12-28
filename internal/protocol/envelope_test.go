package protocol

import (
	"crypto/ed25519"
	"encoding/json/jsontext"
	"errors"
	"net/http"
	"testing"
	"time"

	"kasauti/internal/identity"
)

type fakeDir struct {
	keys map[string]KeyInfo
}

func newFakeDir() *fakeDir {
	return &fakeDir{keys: make(map[string]KeyInfo)}
}

func (d *fakeDir) add(kp identity.Keypair, revoked, stopped bool) string {
	id, err := identity.AgentIDFromPublicKey(kp.PublicKey)
	if err != nil {
		panic(err)
	}
	d.keys[kp.KeyID] = KeyInfo{
		AgentID:   id,
		KeyID:     kp.KeyID,
		PublicKey: kp.PublicKey,
		Revoked:   revoked,
		Stopped:   stopped,
	}
	return id
}

func (d *fakeDir) LookupByKeyID(keyID string) (KeyInfo, bool) {
	info, ok := d.keys[keyID]
	return info, ok
}

func (d *fakeDir) AllKeys() []KeyInfo {
	out := make([]KeyInfo, 0, len(d.keys))
	for _, k := range d.keys {
		out = append(out, k)
	}
	return out
}

func basePayload(from, to, nonce string, now time.Time) Payload {
	return Payload{
		Type:      TypeReview,
		From:      from,
		To:        to,
		TaskID:    "task_1",
		Nonce:     nonce,
		IssuedAt:  now.Format(time.RFC3339Nano),
		ExpiresAt: now.Add(60 * time.Second).Format(time.RFC3339Nano),
		Body:      jsontext.Value(`{"text":"looks good"}`),
	}
}

func requireVerifyCode(t *testing.T, err error, wantCode, wantPenalize string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %q, got nil", wantCode)
	}
	var ve *VerifyError
	if !errors.As(err, &ve) {
		t.Fatalf("expected *VerifyError, got %T: %v", err, err)
	}
	if ve.Code != wantCode {
		t.Fatalf("code = %q, want %q (msg: %s)", ve.Code, wantCode, ve.Message)
	}
	if ve.PenalizeAgentID != wantPenalize {
		t.Fatalf("PenalizeAgentID = %q, want %q", ve.PenalizeAgentID, wantPenalize)
	}
}

func TestEnvelopeValidAndSecurityRules(t *testing.T) {
	now := time.Date(2026, 12, 28, 6, 0, 0, 0, time.UTC)
	dir := newFakeDir()
	nonces := NewNonceStore()

	kpA, _ := identity.GenerateKeypair()
	kpB, _ := identity.GenerateKeypair()
	kpRevoked, _ := identity.GenerateKeypair()
	kpStopped, _ := identity.GenerateKeypair()

	idA := dir.add(kpA, false, false)
	idB := dir.add(kpB, false, false)
	idRevoked := dir.add(kpRevoked, true, false)
	idStopped := dir.add(kpStopped, false, true)

	opts := VerifyOptions{ExpectedTo: identity.HubID, Now: now, Dir: dir, Nonces: nonces}

	// Valid envelope accepted.
	env, err := SignEnvelope(kpA, basePayload(idA, identity.HubID, "n1", now))
	if err != nil {
		t.Fatalf("SignEnvelope: %v", err)
	}
	got, _, err := VerifyEnvelope(env, opts)
	if err != nil {
		t.Fatalf("VerifyEnvelope valid: %v", err)
	}
	if got.From != idA {
		t.Fatalf("got.From = %q, want %q", got.From, idA)
	}

	// Replay rejected and penalises nobody.
	requireVerifyCode(t, func() error { _, _, e := VerifyEnvelope(env, opts); return e }(), CodeReplayedNonce, "")

	// Forged ID case 1: B puts key_id=B, from=A, signs with B's key -> penalise B, never A.
	forged1, _ := SignEnvelope(kpB, basePayload(idA, identity.HubID, "n2", now))
	_, _, err = VerifyEnvelope(forged1, opts)
	requireVerifyCode(t, err, CodeImpersonation, idB)

	// Forged ID case 2: B puts key_id=A, from=A, signs exact payload with B's key -> scan finds B, penalise B, never A.
	forged2 := forged1
	forged2.KeyID = kpA.KeyID
	_, _, err = VerifyEnvelope(forged2, opts)
	requireVerifyCode(t, err, CodeImpersonation, idB)

	// Altered payload (1 byte changed, not re-signed) -> bad_signature, penalise nobody.
	raw, _ := identity.DecodeBase64Strict(env.Payload)
	raw[len(raw)-3] = '!'
	altered := env
	altered.Payload = identity.EncodeBase64(raw)
	_, _, err = VerifyEnvelope(altered, opts)
	requireVerifyCode(t, err, CodeBadSignature, "")

	// Wrong recipient -> wrong_recipient, penalise nobody.
	wrongTo, _ := SignEnvelope(kpA, basePayload(idA, idB, "n3", now))
	_, _, err = VerifyEnvelope(wrongTo, opts)
	requireVerifyCode(t, err, CodeWrongRecipient, "")

	// Expired -> expired, penalise nobody, and does not pollute nonce store.
	beforeNonces := nonces.Len()
	expiredP := basePayload(idA, identity.HubID, "n_exp", now.Add(-120*time.Second))
	expiredEnv, _ := SignEnvelope(kpA, expiredP)
	_, _, err = VerifyEnvelope(expiredEnv, opts)
	requireVerifyCode(t, err, CodeExpired, "")
	if nonces.Len() != beforeNonces {
		t.Fatal("expired envelope polluted nonce store")
	}

	// Future issued_at -> not_yet_valid.
	futureEnv, _ := SignEnvelope(kpA, basePayload(idA, identity.HubID, "n_fut", now.Add(2*time.Minute)))
	_, _, err = VerifyEnvelope(futureEnv, opts)
	requireVerifyCode(t, err, CodeNotYetValid, "")

	// Excessive TTL -> ttl_too_long.
	longP := basePayload(idA, identity.HubID, "n_long", now)
	longP.ExpiresAt = now.Add(24 * time.Hour).Format(time.RFC3339Nano)
	longEnv, _ := SignEnvelope(kpA, longP)
	_, _, err = VerifyEnvelope(longEnv, opts)
	requireVerifyCode(t, err, CodeTTLTooLong, "")

	// Revoked key (direct key_id).
	revEnv, _ := SignEnvelope(kpRevoked, basePayload(idRevoked, identity.HubID, "n_rev", now))
	_, _, err = VerifyEnvelope(revEnv, opts)
	requireVerifyCode(t, err, CodeRevokedKey, "")

	// Revoked key disguised under A's key_id -> still rejected as revoked, A never penalised.
	revSpoof := revEnv
	revSpoof.KeyID = kpA.KeyID
	_, _, err = VerifyEnvelope(revSpoof, opts)
	requireVerifyCode(t, err, CodeRevokedKey, "")

	// Stopped sender -> stopped_sender, penalise nobody.
	stopEnv, _ := SignEnvelope(kpStopped, basePayload(idStopped, identity.HubID, "n_stop", now))
	_, _, err = VerifyEnvelope(stopEnv, opts)
	requireVerifyCode(t, err, CodeStoppedSender, "")

	// Duplicate keys inside signed payload body rejected strictly.
	dupRaw := []byte(`{"type":"review","from":"` + idA + `","to":"hub","task_id":"t","nonce":"n_dup","issued_at":"` + now.Format(time.RFC3339Nano) + `","expires_at":"` + now.Add(time.Minute).Format(time.RFC3339Nano) + `","body":{"a":1,"a":2}}`)
	dupSig, _ := identity.SignBytes(kpA.PrivateKey, dupRaw)
	dupEnv := Envelope{KeyID: kpA.KeyID, Payload: identity.EncodeBase64(dupRaw), Sig: dupSig}
	_, _, err = VerifyEnvelope(dupEnv, opts)
	requireVerifyCode(t, err, CodeSchemaError, "")

	// Ed25519 malleability check: flipping S >= L is rejected by crypto/ed25519.
	sigBytes, _ := identity.DecodeSignature(env.Sig)
	sigBytes[63] ^= 0x80
	malleated := env
	malleated.Sig = identity.EncodeBase64(sigBytes)
	_, _, err = VerifyEnvelope(malleated, opts)
	requireVerifyCode(t, err, CodeBadSignature, "")

	// Unknown key (unregistered attacker).
	kpUnknown, _ := identity.GenerateKeypair()
	unknownID, _ := identity.AgentIDFromPublicKey(kpUnknown.PublicKey)
	unkEnv, _ := SignEnvelope(kpUnknown, basePayload(unknownID, identity.HubID, "n_unk", now))
	_, _, err = VerifyEnvelope(unkEnv, opts)
	requireVerifyCode(t, err, CodeUnknownKey, "")
}

func TestNoncePruningAndCrossAgentScope(t *testing.T) {
	now := time.Date(2026, 12, 28, 6, 0, 0, 0, time.UTC)
	ns := NewNonceStore()

	if !ns.Use("ag_a", "same-nonce", now.Add(time.Minute), now) {
		t.Fatal("first use failed")
	}
	if ns.Use("ag_a", "same-nonce", now.Add(time.Minute), now) {
		t.Fatal("replay should fail")
	}
	// Agent B using the same nonce string must not collide with Agent A.
	if !ns.Use("ag_b", "same-nonce", now.Add(time.Minute), now) {
		t.Fatal("distinct agent nonce should be independent")
	}
	// Expired nonces are pruned automatically on next Use.
	if !ns.Use("ag_a", "new-nonce", now.Add(3*time.Minute), now.Add(2*time.Minute)) {
		t.Fatal("new nonce after expiry failed")
	}
	if ns.Len() != 1 {
		t.Fatalf("expected 1 retained nonce after pruning, got %d", ns.Len())
	}
}

func TestSignedInboxReadHeaders(t *testing.T) {
	now := time.Date(2026, 12, 28, 6, 0, 0, 0, time.UTC)
	dir := newFakeDir()
	nonces := NewNonceStore()
	kpA, _ := identity.GenerateKeypair()
	kpB, _ := identity.GenerateKeypair()
	idA := dir.add(kpA, false, false)
	idB := dir.add(kpB, false, false)

	makeHeaders := func(kp identity.Keypair, from, target, nonce string) http.Header {
		body, _ := identity.MarshalStrict(InboxReadBody{AgentID: target})
		p := Payload{
			Type:      TypeInboxRead,
			From:      from,
			To:        identity.HubID,
			TaskID:    "",
			Nonce:     nonce,
			IssuedAt:  now.Format(time.RFC3339Nano),
			ExpiresAt: now.Add(time.Minute).Format(time.RFC3339Nano),
			Body:      jsontext.Value(body),
		}
		env, err := SignEnvelope(kp, p)
		if err != nil {
			t.Fatalf("SignEnvelope: %v", err)
		}
		h := http.Header{}
		h.Set(HeaderKeyID, env.KeyID)
		h.Set(HeaderPayload, env.Payload)
		h.Set(HeaderSig, env.Sig)
		return h
	}

	opts := VerifyOptions{Now: now, Dir: dir, Nonces: nonces}
	h := makeHeaders(kpA, idA, idA, "inbox-1")
	if _, err := VerifyInboxReadHeaders(h, idA, opts); err != nil {
		t.Fatalf("valid inbox read failed: %v", err)
	}
	// Replay of same inbox read rejected.
	requireVerifyCode(t, func() error { _, e := VerifyInboxReadHeaders(h, idA, opts); return e }(), CodeReplayedNonce, "")
	// Agent B trying to read Agent A's inbox rejected.
	hB := makeHeaders(kpB, idB, idA, "inbox-2")
	requireVerifyCode(t, func() error { _, e := VerifyInboxReadHeaders(hB, idA, opts); return e }(), CodeWrongRecipient, "")
}

func TestGrantVerification(t *testing.T) {
	now := time.Date(2026, 12, 28, 6, 0, 0, 0, time.UTC)
	hubKP, _ := identity.GenerateKeypair()
	fakeHubKP, _ := identity.GenerateKeypair()

	g := Grant{
		GrantID:      "gr_1",
		TaskID:       "task_1",
		Step:         "analyse",
		AgentID:      "ag_1",
		ReadInputs:   []string{"task/task_1/clean.csv"},
		WriteOutputs: []string{"task/task_1/stats.json"},
		IssuedAt:     now.Add(-time.Second).Format(time.RFC3339Nano),
		ExpiresAt:    now.Add(30 * time.Second).Format(time.RFC3339Nano),
	}
	sg, err := SignGrant(hubKP, g)
	if err != nil {
		t.Fatalf("SignGrant: %v", err)
	}

	if _, err := VerifyGrant(sg, hubKP.PublicKey, "task_1", "analyse", "ag_1", "task/task_1/clean.csv", "task/task_1/stats.json", now); err != nil {
		t.Fatalf("valid grant rejected: %v", err)
	}
	if _, err := VerifyGrant(sg, hubKP.PublicKey, "task_2", "analyse", "ag_1", "task/task_1/clean.csv", "task/task_1/stats.json", now); err == nil {
		t.Fatal("expected wrong task grant to be rejected")
	}
	if _, err := VerifyGrant(sg, hubKP.PublicKey, "task_1", "analyse", "ag_2", "task/task_1/clean.csv", "task/task_1/stats.json", now); err == nil {
		t.Fatal("expected wrong agent grant to be rejected")
	}
	if _, err := VerifyGrant(sg, hubKP.PublicKey, "task_1", "report", "ag_1", "task/task_1/clean.csv", "task/task_1/stats.json", now); err == nil {
		t.Fatal("expected wrong step grant to be rejected")
	}
	if _, err := VerifyGrant(sg, hubKP.PublicKey, "task_1", "analyse", "ag_1", "task/task_1/raw.csv", "task/task_1/stats.json", now); err == nil {
		t.Fatal("expected disallowed read input to be rejected")
	}
	if _, err := VerifyGrant(sg, hubKP.PublicKey, "task_1", "analyse", "ag_1", "task/task_1/clean.csv", "task/task_1/stats.json", now.Add(time.Minute)); err == nil {
		t.Fatal("expected expired grant to be rejected")
	}
	// Grant signed by untrusted fake hub rejected even though HubPublicKey inside sg matches fakeHubKP.
	fakeSG, _ := SignGrant(fakeHubKP, g)
	if _, err := VerifyGrant(fakeSG, hubKP.PublicKey, "task_1", "analyse", "ag_1", "task/task_1/clean.csv", "task/task_1/stats.json", now); err == nil {
		t.Fatal("expected fake hub grant to be rejected")
	}
	// Path traversal rejected on signing.
	badG := g
	badG.ReadInputs = []string{"task/../secret"}
	if _, err := SignGrant(hubKP, badG); err == nil {
		t.Fatal("expected path traversal artifact ID to be rejected")
	}
	// Wrong key length never panics.
	if _, err := VerifyGrant(sg, ed25519.PublicKey([]byte("bad")), "task_1", "analyse", "ag_1", "", "", now); err == nil {
		t.Fatal("expected bad hub pubkey length error")
	}
}
