package identity

import (
	"path/filepath"
	"testing"
	"time"
)

func TestKeyGenSaveLoadAndCanonicalSigning(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "node.key")

	kp, created, err := LoadOrGenerateKey(keyPath)
	if err != nil {
		t.Fatalf("LoadOrGenerateKey: %v", err)
	}
	if !created {
		t.Fatalf("expected created=true on first call")
	}

	kp2, created2, err := LoadOrGenerateKey(keyPath)
	if err != nil {
		t.Fatalf("LoadOrGenerateKey reload: %v", err)
	}
	if created2 {
		t.Fatalf("expected created=false on reload")
	}
	if kp.PublicHex() != kp2.PublicHex() {
		t.Fatalf("reloaded pubkey mismatch: got %s, want %s", kp2.PublicHex(), kp.PublicHex())
	}

	parsed, err := ParsePublicKey(kp.PolicyPublicKey())
	if err != nil {
		t.Fatalf("ParsePublicKey(prefixed): %v", err)
	}
	if !parsed.Equal(kp.PublicKey) {
		t.Fatalf("parsed prefixed pubkey mismatch")
	}

	parsedBare, err := ParsePublicKey(kp.PublicHex())
	if err != nil {
		t.Fatalf("ParsePublicKey(bare): %v", err)
	}
	if !parsedBare.Equal(kp.PublicKey) {
		t.Fatalf("parsed bare pubkey mismatch")
	}

	type testMsg struct {
		Action string `json:"action"`
		Count  int    `json:"count"`
	}
	payload := testMsg{Action: "mint", Count: 42}
	sigHex, err := SignCanonicalHex(kp.PrivateKey, "oikos-test/v1", payload)
	if err != nil {
		t.Fatalf("SignCanonicalHex: %v", err)
	}
	if err := VerifyCanonicalHex(kp.PublicKey, "oikos-test/v1", payload, sigHex); err != nil {
		t.Fatalf("VerifyCanonicalHex failed: %v", err)
	}
	// Wrong domain must fail
	if err := VerifyCanonicalHex(kp.PublicKey, "oikos-other/v1", payload, sigHex); err == nil {
		t.Fatalf("expected domain mismatch verification failure")
	}
	// Tampered payload must fail
	if err := VerifyCanonicalHex(kp.PublicKey, "oikos-test/v1", testMsg{Action: "mint", Count: 43}, sigHex); err == nil {
		t.Fatalf("expected tampered payload verification failure")
	}
}

func TestSteppedAuthorityResolution(t *testing.T) {
	k1, _ := GenerateKeyPair()
	k2, _ := GenerateKeyPair()
	k3, _ := GenerateKeyPair()

	baseTime := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	resolver, err := NewAuthorityResolver(168, []AuthorityMember{
		{Rank: 3, Role: "fallback_adult", MemberID: "adult3", PublicKey: k3.PublicKey},
		{Rank: 1, Role: "primary", MemberID: "adult1", PublicKey: k1.PublicKey, AwayMode: false},
		{Rank: 2, Role: "co_custodian", MemberID: "adult2", PublicKey: k2.PublicKey},
	}, baseTime)
	if err != nil {
		t.Fatalf("NewAuthorityResolver: %v", err)
	}

	// 1. Default: Rank 1 is active primary authority.
	active, err := resolver.ResolveActive(baseTime.Add(24 * time.Hour))
	if err != nil {
		t.Fatalf("ResolveActive default: %v", err)
	}
	if active.Member.MemberID != "adult1" || active.IsActing {
		t.Fatalf("expected adult1 as non-acting primary, got %+v", active)
	}

	// 2. Toggle away_mode on Rank 1 -> Rank 2 becomes acting authority immediately.
	if err := resolver.SetAwayMode("adult1", true); err != nil {
		t.Fatalf("SetAwayMode: %v", err)
	}
	active, err = resolver.ResolveActive(baseTime.Add(25 * time.Hour))
	if err != nil {
		t.Fatalf("ResolveActive away: %v", err)
	}
	if active.Member.MemberID != "adult2" || !active.IsActing || active.Reason != "rank_1_away" {
		t.Fatalf("expected adult2 as acting authority (rank_1_away), got %+v", active)
	}

	// 3. Return from away_mode -> Rank 1 resumes primary authority.
	if err := resolver.SetAwayMode("adult1", false); err != nil {
		t.Fatalf("SetAwayMode false: %v", err)
	}
	active, err = resolver.ResolveActive(baseTime.Add(26 * time.Hour))
	if err != nil {
		t.Fatalf("ResolveActive return: %v", err)
	}
	if active.Member.MemberID != "adult1" || active.IsActing {
		t.Fatalf("expected adult1 resumed, got %+v", active)
	}

	// 4. Dead-man failover: Rank 1 misses 168h check-in, Rank 2 checked in at +100h -> Rank 2 acting authority.
	if err := resolver.RecordCheckIn("adult2", baseTime.Add(100*time.Hour)); err != nil {
		t.Fatalf("RecordCheckIn adult2: %v", err)
	}
	active, err = resolver.ResolveActive(baseTime.Add(170 * time.Hour))
	if err != nil {
		t.Fatalf("ResolveActive rank 1 timeout: %v", err)
	}
	if active.Member.MemberID != "adult2" || !active.IsActing || active.Reason != "rank_1_failover_timeout" {
		t.Fatalf("expected adult2 acting on rank 1 timeout, got %+v", active)
	}

	// 5. Both Rank 1 and Rank 2 miss failover_hours, Rank 3 checked in -> Rank 3 emergency acting authority.
	if err := resolver.RecordCheckIn("adult3", baseTime.Add(250*time.Hour)); err != nil {
		t.Fatalf("RecordCheckIn adult3: %v", err)
	}
	active, err = resolver.ResolveActive(baseTime.Add(300 * time.Hour))
	if err != nil {
		t.Fatalf("ResolveActive rank 1+2 timeout: %v", err)
	}
	if active.Member.MemberID != "adult3" || !active.IsActing {
		t.Fatalf("expected adult3 acting authority, got %+v", active)
	}

	// 6. All three timed out -> fail-closed ErrNoActiveAuthority.
	if _, err := resolver.ResolveActive(baseTime.Add(500 * time.Hour)); err == nil {
		t.Fatalf("expected ErrNoActiveAuthority when all ranks exceed failover_hours")
	}
}
