package mail

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/hartroja/oikos-proto/internal/identity"
	"github.com/hartroja/oikos-proto/internal/policy"
)

func TestPorchHeldForParentAndInMemoryRevocation(t *testing.T) {
	ctx := context.Background()
	pol, err := policy.Load(filepath.Join("..", "..", "policy.toml"))
	if err != nil {
		t.Fatalf("load policy.toml: %v", err)
	}

	adult1Key, _ := identity.GenerateKeyPair()
	adult2Key, _ := identity.GenerateKeyPair()
	adult3Key, _ := identity.GenerateKeyPair()
	pol.Authority.Chain[0].PublicKey = adult1Key.PolicyPublicKey()
	pol.Authority.Chain[1].PublicKey = adult2Key.PolicyPublicKey()
	pol.Authority.Chain[2].PublicKey = adult3Key.PolicyPublicKey()

	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	resolver, err := pol.BuildAuthorityResolver(now)
	if err != nil {
		t.Fatalf("BuildAuthorityResolver: %v", err)
	}

	porchPath := filepath.Join(t.TempDir(), "porch_inbox.db")
	porch, err := OpenPorch(pol, resolver, porchPath)
	if err != nil {
		t.Fatalf("OpenPorch: %v", err)
	}
	defer porch.Close()

	tok, err := policy.MintMailboxToken(policy.MintMailboxTokenParams{
		HouseName:      pol.House.Name,
		SenderLabel:    "Alex",
		IssuerMemberID: "adult1",
		TTL:            24 * time.Hour,
	}, adult1Key.PrivateKey, now)
	if err != nil {
		t.Fatalf("MintMailboxToken: %v", err)
	}

	// 1. Child recipient -> automatically held_for_parent.
	kidEnv, err := porch.ReceiveEnvelope(ctx, tok, "external-peer-1", IncomingEnvelope{
		Recipient: "kid_1",
		Subject:   "Happy Birthday!",
		Body:      []byte("Have a great birthday!"),
	}, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("ReceiveEnvelope kid_1: %v", err)
	}
	if kidEnv.Status != StatusHeldForParent {
		t.Fatalf("kid_1 envelope status = %q, want %q", kidEnv.Status, StatusHeldForParent)
	}

	// 2. Child cannot self-approve held_for_parent mail; custodian (adult2) can!
	if _, err := porch.TriageEnvelope(ctx, kidEnv.EnvelopeID, "kid_1", StatusApproved, "let me in", now.Add(2*time.Minute)); !errors.Is(err, ErrTriageUnauthorized) {
		t.Fatalf("expected ErrTriageUnauthorized for child self-triage, got %v", err)
	}
	approved, err := porch.TriageEnvelope(ctx, kidEnv.EnvelopeID, "adult2", StatusApproved, "Verified from Alex", now.Add(3*time.Minute))
	if err != nil {
		t.Fatalf("custodian triage failed: %v", err)
	}
	if approved.Status != StatusApproved || approved.TriagedBy != "adult2" {
		t.Fatalf("unexpected approved envelope: %+v", approved)
	}

	// 3. Adult recipient -> pending (not held_for_parent).
	adultEnv, err := porch.ReceiveEnvelope(ctx, tok, "external-peer-1", IncomingEnvelope{
		Recipient: "adult1",
		Subject:   "Weekend Dinner",
		Body:      []byte("Bringing bread."),
	}, now.Add(4*time.Minute))
	if err != nil {
		t.Fatalf("ReceiveEnvelope adult1: %v", err)
	}
	if adultEnv.Status != StatusPending {
		t.Fatalf("adult envelope status = %q, want %q", adultEnv.Status, StatusPending)
	}

	// 4. Revoke token -> subsequent drops rejected in memory with zero persistence!
	if _, err := porch.RevokeToken(ctx, tok.TokenID, "adult1", "compromised", now.Add(5*time.Minute)); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	if _, err := porch.ReceiveEnvelope(ctx, tok, "external-peer-1", IncomingEnvelope{
		Recipient: "adult1",
		Subject:   "After revocation",
		Body:      []byte("must not persist"),
	}, now.Add(6*time.Minute)); !errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("expected ErrTokenRevoked, got %v", err)
	}

	// Confirm only the 2 valid envelopes were persisted (revoked drop wrote 0 bytes).
	all, err := porch.ListEnvelopes(ctx, ListFilter{})
	if err != nil {
		t.Fatalf("ListEnvelopes: %v", err)
	}
	if len(all) != 2 {
		t.Fatalf("expected exactly 2 persisted envelopes, got %d", len(all))
	}

	// 5. Reopen porch_inbox.db and confirm revocation persisted across restarts into memory.
	if err := porch.Close(); err != nil {
		t.Fatalf("Close porch: %v", err)
	}
	porch2, err := OpenPorch(pol, resolver, porchPath)
	if err != nil {
		t.Fatalf("reopen Porch: %v", err)
	}
	defer porch2.Close()
	if !porch2.IsTokenRevoked(tok.TokenID) {
		t.Fatalf("expected revoked token to reload into memory on restart")
	}
}
