//go:build !js

package mail

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/hartroja/oikos-proto/internal/identity"
	"github.com/hartroja/oikos-proto/internal/policy"
)

func TestOutboundRSSBridgeQuarantineAndDedup(t *testing.T) {
	ctx := context.Background()
	pol, err := policy.Load(filepath.Join("..", "..", "policy.toml"))
	if err != nil {
		t.Fatalf("load policy.toml: %v", err)
	}
	adult1Key, _ := identity.GenerateKeyPair()
	pol.Authority.Chain[0].PublicKey = adult1Key.PolicyPublicKey()

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	resolver, err := pol.BuildAuthorityResolver(now)
	if err != nil {
		t.Fatalf("BuildAuthorityResolver: %v", err)
	}
	porch, err := OpenPorch(pol, resolver, filepath.Join(t.TempDir(), "porch_inbox.db"))
	if err != nil {
		t.Fatalf("OpenPorch: %v", err)
	}
	defer porch.Close()

	tok, err := policy.MintMailboxToken(policy.MintMailboxTokenParams{
		HouseName:      pol.House.Name,
		SenderLabel:    "RSS Bridge",
		IssuerMemberID: "adult1",
		TTL:            24 * time.Hour,
	}, adult1Key.PrivateKey, now)
	if err != nil {
		t.Fatalf("MintMailboxToken: %v", err)
	}

	const sampleRSS = `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>Local News</title>
  <item><guid>item-1</guid><title>Library Hours</title><link>https://example.org/1</link><description>Open Saturday 9-5.</description></item>
  <item><guid>item-2</guid><title>Park Cleanup</title><link>https://example.org/2</link><description>Meet at 10am.</description></item>
</channel></rss>`

	feedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/rss+xml")
		_, _ = w.Write([]byte(sampleRSS))
	}))
	defer feedSrv.Close()

	bridge := NewOutboundFeedBridge(porch, feedSrv.Client())
	n, err := bridge.PollFeed(ctx, feedSrv.URL, "kid_1", tok, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("PollFeed first pass: %v", err)
	}
	if n != 2 {
		t.Fatalf("expected 2 delivered items, got %d", n)
	}

	// Second poll must deduplicate and deliver 0 new items.
	n2, err := bridge.PollFeed(ctx, feedSrv.URL, "kid_1", tok, now.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("PollFeed second pass: %v", err)
	}
	if n2 != 0 {
		t.Fatalf("expected 0 duplicate items on second poll, got %d", n2)
	}

	// Every item addressed to kid_1 must be held_for_parent.
	envs, err := porch.ListEnvelopes(ctx, ListFilter{Recipient: "kid_1"})
	if err != nil {
		t.Fatalf("ListEnvelopes: %v", err)
	}
	if len(envs) != 2 {
		t.Fatalf("expected 2 envelopes for kid_1, got %d", len(envs))
	}
	for _, e := range envs {
		if e.Status != StatusHeldForParent {
			t.Fatalf("expected held_for_parent for bridged child item, got %q", e.Status)
		}
	}
}
