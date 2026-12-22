package policy

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/hartroja/oikos-proto/internal/identity"
)

func TestLoadRepoPolicyTOML(t *testing.T) {
	p, err := Load(filepath.Join("..", "..", "policy.toml"))
	if err != nil {
		t.Fatalf("Load repo policy.toml: %v", err)
	}
	if p.House.Name != "Oikos Home" {
		t.Fatalf("house.name = %q, want Oikos Home", p.House.Name)
	}
	if p.House.ALPN != "oikos-proto/0.1" {
		t.Fatalf("house.alpn = %q", p.House.ALPN)
	}
	if p.Authority.FailoverHours != 168 {
		t.Fatalf("failover_hours = %d, want 168", p.Authority.FailoverHours)
	}
	if !p.IsChild("kid_1") {
		t.Fatalf("expected kid_1 to be recognized as child")
	}
	if p.IsChild("adult1") || p.IsChild("adult2") {
		t.Fatalf("adults should not be recognized as children")
	}
	if !p.IsCustodian("adult1", "kid_1") || !p.IsCustodian("adult2", "kid_1") {
		t.Fatalf("expected adult1 and adult2 to be custodians of kid_1")
	}
	if !p.CanReadAccountability("adult2", "adult1") || !p.CanReadAccountability("adult1", "adult2") {
		t.Fatalf("expected mutual adult co-custodian accountability read access")
	}
	if p.CanReadAccountability("kid_1", "adult1") || p.CanReadAccountability("kid_1", "adult2") {
		t.Fatalf("child must NOT have accountability read access to parents")
	}
}

func TestDeviceLeaseAndPathValidation(t *testing.T) {
	issuer, _ := identity.GenerateKeyPair()
	kidDev, _ := identity.GenerateKeyPair()

	dev := DeviceConfig{
		Name:            "kid1-handheld",
		Owner:           "kid_1",
		PublicKey:       kidDev.PolicyPublicKey(),
		LeaseTTLHours:   24,
		AllowedPrefixes: []string{"kid_1/saves/", "kid_1/drawings/"},
		CanExport:       false,
	}
	now := time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)

	lease, err := IssueDeviceLease(dev, "adult1", issuer.PrivateKey, now)
	if err != nil {
		t.Fatalf("IssueDeviceLease: %v", err)
	}
	if err := VerifyDeviceLease(lease, issuer.PublicKey, now.Add(time.Hour)); err != nil {
		t.Fatalf("VerifyDeviceLease valid: %v", err)
	}
	if err := VerifyDeviceLease(lease, issuer.PublicKey, now.Add(25*time.Hour)); err == nil {
		t.Fatalf("expected expired lease error")
	}

	if err := ValidatePathAccess(lease, "kid_1/saves/zelda.sav", false, now.Add(time.Hour)); err != nil {
		t.Fatalf("expected allowed path: %v", err)
	}
	if err := ValidatePathAccess(lease, "kid_1/saves/zelda.sav", true, now.Add(time.Hour)); err == nil {
		t.Fatalf("expected export disallowed for kid device")
	}
	if err := ValidatePathAccess(lease, "adult1/private.txt", false, now.Add(time.Hour)); err == nil {
		t.Fatalf("expected cross-member path disallowed")
	}
	if err := ValidatePathAccess(lease, "kid_1/saves/../../adult1/secret", false, now.Add(time.Hour)); err == nil {
		t.Fatalf("expected path traversal disallowed")
	}
}

func TestMailboxTokenMintEncodeVerify(t *testing.T) {
	head, _ := identity.GenerateKeyPair()
	outsider, _ := identity.GenerateKeyPair()
	chain := []identity.AuthorityMember{
		{Rank: 1, Role: "primary", MemberID: "adult1", PublicKey: head.PublicKey, PublicKeyStr: head.PolicyPublicKey()},
	}
	now := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)

	tok, err := MintMailboxToken(MintMailboxTokenParams{
		HouseName:         "Oikos Home",
		SenderLabel:       "Alex",
		AllowedRecipients: []string{"adult1", "kid_1"},
		IssuerMemberID:    "adult1",
		TTL:               48 * time.Hour,
		MaxBytes:          1024 * 1024,
	}, head.PrivateKey, now)
	if err != nil {
		t.Fatalf("MintMailboxToken: %v", err)
	}

	encoded, err := tok.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	decoded, err := DecodeMailboxToken(encoded)
	if err != nil {
		t.Fatalf("DecodeMailboxToken: %v", err)
	}

	if err := VerifyMailboxToken(decoded, chain, now.Add(time.Hour)); err != nil {
		t.Fatalf("VerifyMailboxToken valid: %v", err)
	}
	if err := decoded.AllowsRecipient("kid_1"); err != nil {
		t.Fatalf("expected kid_1 allowed: %v", err)
	}
	if err := decoded.AllowsRecipient("adult2"); err == nil {
		t.Fatalf("expected adult2 disallowed by scoped token")
	}
	if err := VerifyMailboxToken(decoded, chain, now.Add(49*time.Hour)); err == nil {
		t.Fatalf("expected expired token failure")
	}

	// Token forged by non-authority outsider must fail
	forged, err := MintMailboxToken(MintMailboxTokenParams{
		HouseName:      "Oikos Home",
		SenderLabel:    "Attacker",
		IssuerMemberID: "adult1",
		TTL:            time.Hour,
	}, outsider.PrivateKey, now)
	if err != nil {
		t.Fatalf("MintMailboxToken forged: %v", err)
	}
	if err := VerifyMailboxToken(forged, chain, now.Add(time.Minute)); err == nil {
		t.Fatalf("expected forged token verification failure")
	}
}
