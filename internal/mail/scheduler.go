//go:build !js

package mail

import (
	"context"
	"crypto/ed25519"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/hartroja/oikos-proto/internal/identity"
	"github.com/hartroja/oikos-proto/internal/policy"
)

// StartBridgeScheduler launches outbound-only background pollers for every enabled [[bridges]]
// entry in policy.toml. All pulled items pass through Porch's normal MailboxToken and
// held_for_parent quarantine gate (zero inbound ports opened).
func StartBridgeScheduler(
	ctx context.Context,
	pol *policy.Policy,
	resolver *identity.AuthorityResolver,
	porch *Porch,
	authoritySigner ed25519.PrivateKey,
	httpClient *http.Client,
) {
	if pol == nil || porch == nil || len(pol.Bridges) == 0 {
		return
	}
	if len(authoritySigner) != ed25519.PrivateKeySize {
		return
	}
	signerPub := authoritySigner.Public().(ed25519.PublicKey)
	signerMember, ok := resolver.FindByPublicKey(signerPub)
	if !ok {
		return
	}

	bridge := NewOutboundFeedBridge(porch, httpClient)
	for _, cfg := range pol.Bridges {
		if !cfg.Enabled || !strings.EqualFold(strings.TrimSpace(cfg.Kind), "rss") {
			continue
		}
		interval := time.Duration(cfg.PollIntervalMinutes) * time.Minute
		if interval <= 0 {
			interval = 60 * time.Minute
		}
		bcfg := cfg
		go func() {
			pollOnce := func() {
				now := time.Now().UTC()
				tok, err := policy.MintMailboxToken(policy.MintMailboxTokenParams{
					HouseName:         pol.House.Name,
					SenderLabel:       "Bridge: " + bcfg.Name,
					AllowedRecipients: []string{bcfg.Recipient},
					IssuerMemberID:    signerMember.MemberID,
					TTL:               interval + 15*time.Minute,
				}, authoritySigner, now)
				if err != nil {
					log.Printf("bridge %q mint token failed: %v", bcfg.Name, err)
					return
				}
				pollCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
				defer cancel()
				n, err := bridge.PollFeed(pollCtx, bcfg.URL, bcfg.Recipient, tok, now)
				if err != nil {
					log.Printf("bridge %q poll %s failed: %v", bcfg.Name, bcfg.URL, err)
					return
				}
				if n > 0 {
					log.Printf("bridge %q delivered %d new items to porch_inbox.db (recipient=%s)", bcfg.Name, n, bcfg.Recipient)
				}
			}

			pollOnce()
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					pollOnce()
				}
			}
		}()
	}
}
