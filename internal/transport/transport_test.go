//go:build !js

package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hartroja/oikos-proto/internal/identity"
	"github.com/hartroja/oikos-proto/internal/mail"
	"github.com/hartroja/oikos-proto/internal/policy"
	"github.com/hartroja/oikos-proto/internal/vault"
)

type testHarness struct {
	server       *Server
	pol          *policy.Policy
	resolver     *identity.AuthorityResolver
	vaultMgr     *vault.Manager
	porch        *mail.Porch
	nodeKey      *identity.KeyPair
	adult1Key    *identity.KeyPair
	adult2Key    *identity.KeyPair
	adult3Key    *identity.KeyPair
	adult1DevKey *identity.KeyPair
	adult2DevKey *identity.KeyPair
	kidDevKey    *identity.KeyPair
	outsiderKey  *identity.KeyPair

	clockMu sync.Mutex
	now     time.Time
}

func newTestHarness(t *testing.T) *testHarness {
	t.Helper()
	pol, err := policy.Load(filepath.Join("..", "..", "policy.toml"))
	if err != nil {
		t.Fatalf("load policy.toml: %v", err)
	}

	h := &testHarness{
		pol:          pol,
		nodeKey:      mustKey(t),
		adult1Key:    mustKey(t),
		adult2Key:    mustKey(t),
		adult3Key:    mustKey(t),
		adult1DevKey: mustKey(t),
		adult2DevKey: mustKey(t),
		kidDevKey:    mustKey(t),
		outsiderKey:  mustKey(t),
		now:          time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC),
	}

	pol.House.Relays = nil // Pure loopback UDP for offline tests
	pol.Authority.Chain[0].PublicKey = h.adult1Key.PolicyPublicKey()
	pol.Authority.Chain[1].PublicKey = h.adult2Key.PolicyPublicKey()
	pol.Authority.Chain[2].PublicKey = h.adult3Key.PolicyPublicKey()
	pol.Devices[0].PublicKey = h.adult1DevKey.PolicyPublicKey()
	pol.Devices[1].PublicKey = h.adult2DevKey.PolicyPublicKey()
	pol.Devices[2].PublicKey = h.kidDevKey.PolicyPublicKey()

	dataDir := t.TempDir()
	pol.House.DataDir = dataDir

	resolver, err := pol.BuildAuthorityResolver(h.getNow())
	if err != nil {
		t.Fatalf("BuildAuthorityResolver: %v", err)
	}
	h.resolver = resolver

	vaultMgr, err := vault.OpenManager(pol, dataDir, h.nodeKey.PrivateKey)
	if err != nil {
		t.Fatalf("OpenManager: %v", err)
	}
	h.vaultMgr = vaultMgr
	t.Cleanup(func() { _ = vaultMgr.Close() })

	porch, err := mail.OpenPorch(pol, resolver, filepath.Join(dataDir, "porch_inbox.db"))
	if err != nil {
		t.Fatalf("OpenPorch: %v", err)
	}
	h.porch = porch
	t.Cleanup(func() { _ = porch.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	srv, err := StartServer(ctx, ServerConfig{
		Policy:          pol,
		NodeKey:         h.nodeKey.PrivateKey,
		AuthoritySigner: h.adult1Key.PrivateKey,
		Resolver:        resolver,
		Vault:           vaultMgr,
		Porch:           porch,
		BindAddr:        "127.0.0.1:0",
		DisableRelay:    true,
		Now:             h.getNow,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	h.server = srv
	t.Cleanup(func() {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutCancel()
		_ = srv.Shutdown(shutCtx)
	})

	return h
}

func (h *testHarness) getNow() time.Time {
	h.clockMu.Lock()
	defer h.clockMu.Unlock()
	return h.now
}

func (h *testHarness) advance(d time.Duration) {
	h.clockMu.Lock()
	defer h.clockMu.Unlock()
	h.now = h.now.Add(d)
}

func (h *testHarness) dial(t *testing.T, kp *identity.KeyPair) *Client {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	c, err := Dial(ctx, ClientConfig{
		PrivateKey:   kp.PrivateKey,
		PeerTarget:   h.server.EndpointID(),
		ALPN:         h.server.ALPN(),
		DirectAddrs:  []string{h.server.LocalUDPAddr()},
		BindAddr:     "127.0.0.1:0",
		DisableRelay: true,
	})
	if err != nil {
		t.Fatalf("Dial server: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func mustKey(t *testing.T) *identity.KeyPair {
	t.Helper()
	kp, err := identity.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	return kp
}

func TestLoopbackStreams01Through04AndSecurityGates(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()

	adult1Client := h.dial(t, h.adult1DevKey)
	adult2Client := h.dial(t, h.adult2DevKey)
	kidClient := h.dial(t, h.kidDevKey)
	outsiderClient := h.dial(t, h.outsiderKey)

	// =========================================================================
	// 1. Stream 0x01 (HandshakeLease): Allowlisted vs Unknown Fail-Closed
	// =========================================================================
	t.Run("Stream0x01_HandshakeLease", func(t *testing.T) {
		lease, err := adult1Client.RequestLease(ctx, "test-cli/0.1")
		if err != nil {
			t.Fatalf("adult1 RequestLease failed: %v", err)
		}
		if lease.Owner != "adult1" || !lease.CanExport {
			t.Fatalf("unexpected adult1 lease: %+v", lease)
		}
		if err := policy.VerifyDeviceLease(lease, h.nodeKey.PublicKey, h.getNow().Add(time.Minute)); err != nil {
			t.Fatalf("VerifyDeviceLease adult1: %v", err)
		}

		kidLease, err := kidClient.RequestLease(ctx, "handheld/0.1")
		if err != nil {
			t.Fatalf("kid RequestLease failed: %v", err)
		}
		if kidLease.Owner != "kid_1" || kidLease.CanExport {
			t.Fatalf("expected kid lease with can_export=false, got %+v", kidLease)
		}
		if err := policy.ValidatePathAccess(kidLease, "kid_1/saves/slot1.bin", false, h.getNow().Add(time.Minute)); err != nil {
			t.Fatalf("expected kid allowed prefix: %v", err)
		}
		if err := policy.ValidatePathAccess(kidLease, "kid_1/saves/slot1.bin", true, h.getNow().Add(time.Minute)); err == nil {
			t.Fatalf("expected kid export denied")
		}

		// Unknown EndpointID MUST be rejected immediately (fail-closed)
		if _, err := outsiderClient.RequestLease(ctx, "intruder/0.1"); err == nil {
			t.Fatalf("expected unknown EndpointID to be rejected on Stream 0x01")
		}
	})

	// =========================================================================
	// 2. Stream 0x02 (DashboardAndSync) + Local Tunnel + Stepped away_mode Failover
	// =========================================================================
	t.Run("Stream0x02_DashboardAndAwayModeFailover", func(t *testing.T) {
		// Unknown EndpointID MUST be rejected on Stream 0x02
		badReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://oikos.internal/api/status", nil)
		if resp, err := outsiderClient.DoHTTP(ctx, badReq); err == nil {
			_ = resp.Body.Close()
			t.Fatalf("expected unknown EndpointID to be rejected on Stream 0x02, got status %d", resp.StatusCode)
		}

		// Allowlisted device loads embedded ui/index.html
		uiReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://oikos.internal/", nil)
		uiResp, err := adult1Client.DoHTTP(ctx, uiReq)
		if err != nil {
			t.Fatalf("GET / over Stream 0x02: %v", err)
		}
		uiBody, _ := io.ReadAll(uiResp.Body)
		_ = uiResp.Body.Close()
		if uiResp.StatusCode != http.StatusOK ||
			!strings.Contains(string(uiBody), "Oikos Home") ||
			!strings.Contains(string(uiBody), "family_archive") ||
			!strings.Contains(string(uiBody), "Household Settings") {
			t.Fatalf("unexpected embedded UI response: status=%d len=%d", uiResp.StatusCode, len(uiBody))
		}

		// Toggle Rank 1 away_mode = true via API -> Rank 2 (adult2) assumes acting authority!
		awayPayload := []byte(`{"member_id":"adult1","away_mode":true}`)
		awayReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://oikos.internal/api/authority/away", bytes.NewReader(awayPayload))
		awayReq.Header.Set("Content-Type", "application/json")
		awayResp, err := adult1Client.DoHTTP(ctx, awayReq)
		if err != nil {
			t.Fatalf("POST /api/authority/away: %v", err)
		}
		var awayOut struct {
			OK        bool                       `json:"ok"`
			Authority identity.AuthoritySnapshot `json:"authority"`
		}
		if err := json.NewDecoder(awayResp.Body).Decode(&awayOut); err != nil {
			t.Fatalf("decode away response: %v", err)
		}
		_ = awayResp.Body.Close()
		if !awayOut.OK || awayOut.Authority.Active.Member.MemberID != "adult2" || !awayOut.Authority.Active.IsActing {
			t.Fatalf("expected adult2 as acting authority after away_mode=true, got %+v", awayOut)
		}

		// Verify ServeLocalTunnel over real localhost TCP -> QUIC Stream 0x02
		tunnelCtx, tunnelCancel := context.WithCancel(ctx)
		defer tunnelCancel()
		addrCh := make(chan string, 1)
		tunnelDone := make(chan error, 1)
		go func() {
			tunnelDone <- adult2Client.ServeLocalTunnel(tunnelCtx, "127.0.0.1:0", func(addr string) {
				addrCh <- addr
			})
		}()
		listenAddr := <-addrCh
		httpResp, err := http.Get("http://" + listenAddr + "/api/health")
		if err != nil {
			t.Fatalf("HTTP GET via local tunnel: %v", err)
		}
		healthBytes, _ := io.ReadAll(httpResp.Body)
		_ = httpResp.Body.Close()
		if httpResp.StatusCode != http.StatusOK || !strings.Contains(string(healthBytes), "oikos-proto/0.1") {
			t.Fatalf("unexpected tunnel health response: status=%d body=%s", httpResp.StatusCode, string(healthBytes))
		}
		tunnelCancel()
		<-tunnelDone

		// Disable Rank 1 away_mode so Rank 1 resumes primary authority
		resumeReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://oikos.internal/api/authority/away", bytes.NewReader([]byte(`{"member_id":"adult1","away_mode":false}`)))
		resumeReq.Header.Set("Content-Type", "application/json")
		resumeResp, err := adult1Client.DoHTTP(ctx, resumeReq)
		if err != nil {
			t.Fatalf("resume away_mode: %v", err)
		}
		_ = resumeResp.Body.Close()
	})

	// =========================================================================
	// 3. Stream 0x03 (AccountabilityLens): Co-Custodian Read-Only Visibility Without Merging
	// =========================================================================
	t.Run("Stream0x03_AccountabilityLensIsolation", func(t *testing.T) {
		// adult2 inspects adult1's accountability_log over Stream 0x03 (read-only)
		lens, err := adult2Client.QueryLens(ctx, LensQueryRequest{
			TargetMember: "adult1",
			Limit:        50,
		})
		if err != nil {
			t.Fatalf("adult2 QueryLens(adult1): %v", err)
		}
		if !lens.ReadOnly || !lens.ChainValid || lens.ChainLength < 2 {
			t.Fatalf("expected valid read-only chain with >=2 entries, got %+v", lens)
		}

		// Kid MUST be denied AccountabilityLens access to adults
		if _, err := kidClient.QueryLens(ctx, LensQueryRequest{TargetMember: "adult1"}); err == nil {
			t.Fatalf("expected kid_1 to be denied AccountabilityLens on adult1")
		}

		// Unknown EndpointID MUST be rejected immediately
		if _, err := outsiderClient.QueryLens(ctx, LensQueryRequest{TargetMember: "adult1"}); err == nil {
			t.Fatalf("expected unknown EndpointID to be rejected on Stream 0x03")
		}
	})

	// =========================================================================
	// 4. Stream 0x04 (PorchMailDrop): External Drop, held_for_parent, & Revoked Token Rejection
	// =========================================================================
	t.Run("Stream0x04_PorchMailDropAndRevocation", func(t *testing.T) {
		// Mint MailboxToken signed by active primary authority (adult1)
		tok, err := policy.MintMailboxToken(policy.MintMailboxTokenParams{
			HouseName:      h.pol.House.Name,
			SenderLabel:    "Coach Sam",
			IssuerMemberID: "adult1",
			TTL:            24 * time.Hour,
		}, h.adult1Key.PrivateKey, h.getNow())
		if err != nil {
			t.Fatalf("MintMailboxToken: %v", err)
		}
		encodedTok, err := tok.Encode()
		if err != nil {
			t.Fatalf("Encode token: %v", err)
		}

		// Unknown external sender CAN drop mail on Stream 0x04 with a valid MailboxToken!
		dropResp, err := outsiderClient.DropPorchMail(ctx, PorchMailRequest{
			Token:     encodedTok,
			Recipient: "kid_1",
			Subject:   "Soccer Schedule",
			Body:      []byte("Practice starts at 9am!"),
		})
		if err != nil {
			t.Fatalf("outsider DropPorchMail(kid_1) failed: %v", err)
		}
		if dropResp.Status != mail.StatusHeldForParent {
			t.Fatalf("expected child mail status=%q, got %q", mail.StatusHeldForParent, dropResp.Status)
		}

		// Child tries to self-approve via Stream 0x02 API -> 403 Forbidden
		triageBody, _ := json.Marshal(map[string]string{
			"envelope_id": dropResp.EnvelopeID,
			"decision":    mail.StatusApproved,
		})
		kidTriageReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://oikos.internal/api/mail/triage", bytes.NewReader(triageBody))
		kidTriageResp, err := kidClient.DoHTTP(ctx, kidTriageReq)
		if err != nil {
			t.Fatalf("kid triage request error: %v", err)
		}
		_ = kidTriageResp.Body.Close()
		if kidTriageResp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for child self-triage, got %d", kidTriageResp.StatusCode)
		}

		// Custodian (adult2) approves held_for_parent mail -> 200 OK
		adult2TriageReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://oikos.internal/api/mail/triage", bytes.NewReader(triageBody))
		adult2TriageResp, err := adult2Client.DoHTTP(ctx, adult2TriageReq)
		if err != nil {
			t.Fatalf("adult2 triage request error: %v", err)
		}
		_ = adult2TriageResp.Body.Close()
		if adult2TriageResp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 for custodian triage, got %d", adult2TriageResp.StatusCode)
		}

		// Revoke MailboxToken via Stream 0x02 API -> immediately cached in memory
		revBody, _ := json.Marshal(map[string]string{
			"token_id": tok.TokenID,
			"reason":   "test revocation",
		})
		revReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://oikos.internal/api/mail/tokens/revoke", bytes.NewReader(revBody))
		revResp, err := adult1Client.DoHTTP(ctx, revReq)
		if err != nil {
			t.Fatalf("revoke token API error: %v", err)
		}
		_ = revResp.Body.Close()
		if revResp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 for token revocation, got %d", revResp.StatusCode)
		}

		// External sender attempts drop with revoked MailboxToken -> rejected in memory, 0 bytes persisted
		if _, err := outsiderClient.DropPorchMail(ctx, PorchMailRequest{
			Token:     encodedTok,
			Recipient: "adult1",
			Subject:   "Should fail",
			Body:      []byte("revoked payload"),
		}); err == nil {
			t.Fatalf("expected revoked MailboxToken drop to be rejected on Stream 0x04")
		}

		envelopes, err := h.porch.ListEnvelopes(ctx, mail.ListFilter{})
		if err != nil {
			t.Fatalf("ListEnvelopes: %v", err)
		}
		if len(envelopes) != 1 {
			t.Fatalf("expected exactly 1 persisted envelope (revoked drop must write 0 bytes), got %d", len(envelopes))
		}

		// Forged token signed by outsider -> rejected in memory
		forged, _ := policy.MintMailboxToken(policy.MintMailboxTokenParams{
			HouseName:      h.pol.House.Name,
			SenderLabel:    "Forger",
			IssuerMemberID: "adult1",
			TTL:            time.Hour,
		}, h.outsiderKey.PrivateKey, h.getNow())
		forgedStr, _ := forged.Encode()
		if _, err := outsiderClient.DropPorchMail(ctx, PorchMailRequest{
			Token:     forgedStr,
			Recipient: "adult1",
			Subject:   "Forged",
			Body:      []byte("nope"),
		}); err == nil {
			t.Fatalf("expected forged MailboxToken to be rejected on Stream 0x04")
		}
	})

	// =========================================================================
	// 5. Strict Hierarchy, Dormant Rank 3 Gate, Vault Sync, & Mail Delivery
	// =========================================================================
	t.Run("StrictHierarchy_VaultSync_And_ApprovedMailDelivery", func(t *testing.T) {
		adult3Client := h.dial(t, h.adult3Key)

		// 5a. Dormant Rank 3 (adult3) MUST be rejected on Streams 0x02 & 0x03 while Rank 1/2 are active.
		req3, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://oikos.internal/api/status", nil)
		if resp, err := adult3Client.DoHTTP(ctx, req3); err == nil {
			_ = resp.Body.Close()
			t.Fatalf("expected dormant Rank 3 to be rejected on Stream 0x02, got status %d", resp.StatusCode)
		}
		if _, err := adult3Client.QueryLens(ctx, LensQueryRequest{TargetMember: "adult1"}); err == nil {
			t.Fatalf("expected dormant Rank 3 to be rejected on Stream 0x03")
		}

		// 5b. Subordinate Rank 2 (adult2) CANNOT force Rank 1 (adult1) into away_mode -> 403 Forbidden.
		coupReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://oikos.internal/api/authority/away", bytes.NewReader([]byte(`{"member_id":"adult1","away_mode":true}`)))
		coupResp, err := adult2Client.DoHTTP(ctx, coupReq)
		if err != nil {
			t.Fatalf("adult2 coup request error: %v", err)
		}
		_ = coupResp.Body.Close()
		if coupResp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 when Rank 2 tries to force Rank 1 into away_mode, got %d", coupResp.StatusCode)
		}

		// 5c. Subordinate Rank 2 CANNOT revoke tokens while Rank 1 is active -> 403 Forbidden.
		subRevReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://oikos.internal/api/mail/tokens/revoke", bytes.NewReader([]byte(`{"token_id":"mbx_dummy","reason":"unauthorized"}`)))
		subRevResp, err := adult2Client.DoHTTP(ctx, subRevReq)
		if err != nil {
			t.Fatalf("subordinate revoke request error: %v", err)
		}
		_ = subRevResp.Body.Close()
		if subRevResp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 when non-active Rank 2 attempts token revocation, got %d", subRevResp.StatusCode)
		}

		// 5d. Approved held_for_parent mail from test 4 was automatically delivered into kid_1's vault DB!
		listKidReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://oikos.internal/api/vault/records?member=kid_1&prefix=mail/", nil)
		listKidResp, err := adult2Client.DoHTTP(ctx, listKidReq)
		if err != nil {
			t.Fatalf("custodian list kid_1 mail records: %v", err)
		}
		var listOut struct {
			OK      bool               `json:"ok"`
			Records []vault.RecordMeta `json:"records"`
		}
		_ = json.NewDecoder(listKidResp.Body).Decode(&listOut)
		_ = listKidResp.Body.Close()
		if !listOut.OK || len(listOut.Records) != 1 || !strings.HasPrefix(listOut.Records[0].Path, "mail/env_") {
			t.Fatalf("expected 1 delivered approved mail record in kid_1 vault, got %+v", listOut)
		}

		// 5e. Lease-enforced vault sync: kid1-handheld CAN write saves/, CANNOT write outside prefix, CANNOT export!
		putOkReq, _ := http.NewRequestWithContext(ctx, http.MethodPut, "http://oikos.internal/api/vault/record", bytes.NewReader([]byte(`{"member":"kid_1","path":"saves/slot1.txt","text":"level 5"}`)))
		putOkResp, err := kidClient.DoHTTP(ctx, putOkReq)
		if err != nil {
			t.Fatalf("kid allowed put error: %v", err)
		}
		_ = putOkResp.Body.Close()
		if putOkResp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 for kid write under saves/, got %d", putOkResp.StatusCode)
		}

		putDeniedReq, _ := http.NewRequestWithContext(ctx, http.MethodPut, "http://oikos.internal/api/vault/record", bytes.NewReader([]byte(`{"member":"kid_1","path":"private/secret.txt","text":"nope"}`)))
		putDeniedResp, err := kidClient.DoHTTP(ctx, putDeniedReq)
		if err != nil {
			t.Fatalf("kid disallowed put error: %v", err)
		}
		_ = putDeniedResp.Body.Close()
		if putDeniedResp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for kid write outside allowed_prefixes, got %d", putDeniedResp.StatusCode)
		}

		expDeniedReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://oikos.internal/api/vault/record?member=kid_1&path=saves/slot1.txt&export=true", nil)
		expDeniedResp, err := kidClient.DoHTTP(ctx, expDeniedReq)
		if err != nil {
			t.Fatalf("kid export check error: %v", err)
		}
		_ = expDeniedResp.Body.Close()
		if expDeniedResp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 when kid device with can_export=false requests export, got %d", expDeniedResp.StatusCode)
		}

		// 5f. Shared vault (family_archive): adult1 can write, kid_1 cannot write, local_only blocks export!
		sharedPut, _ := http.NewRequestWithContext(ctx, http.MethodPut, "http://oikos.internal/api/vault/shared", bytes.NewReader([]byte(`{"vault":"family_archive","path":"recipes/bread.txt","text":"flour water salt"}`)))
		sharedPutResp, err := adult1Client.DoHTTP(ctx, sharedPut)
		if err != nil {
			t.Fatalf("adult1 shared put error: %v", err)
		}
		_ = sharedPutResp.Body.Close()
		if sharedPutResp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 for adult1 writing family_archive, got %d", sharedPutResp.StatusCode)
		}

		sharedExp, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://oikos.internal/api/vault/shared?vault=family_archive&path=recipes/bread.txt&export=true", nil)
		sharedExpResp, err := adult1Client.DoHTTP(ctx, sharedExp)
		if err != nil {
			t.Fatalf("shared export check error: %v", err)
		}
		_ = sharedExpResp.Body.Close()
		if sharedExpResp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 exporting from local_only=true family_archive, got %d", sharedExpResp.StatusCode)
		}

		// 5g. Signed policy mutation by active Rank 1 (add & remove temporary device).
		tempDevKey := mustKey(t)
		sigMut, err := policy.SignPolicyMutation(h.adult1Key.PrivateKey, "upsert_device", "adult1", "temp-tablet", h.getNow())
		if err != nil {
			t.Fatalf("SignPolicyMutation: %v", err)
		}
		upsertPayload, _ := json.Marshal(map[string]any{
			"device": policy.DeviceConfig{
				Name:            "temp-tablet",
				Owner:           "adult1",
				PublicKey:       tempDevKey.PolicyPublicKey(),
				LeaseTTLHours:   12,
				AllowedPrefixes: []string{"adult1/"},
				CanExport:       false,
			},
			"signed_mutation": sigMut,
		})
		upReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://oikos.internal/api/policy/devices", bytes.NewReader(upsertPayload))
		upResp, err := adult1Client.DoHTTP(ctx, upReq)
		if err != nil {
			t.Fatalf("upsert device error: %v", err)
		}
		_ = upResp.Body.Close()
		if upResp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 for active Rank 1 signed device upsert, got %d", upResp.StatusCode)
		}

		// 5h. Both Rank 1 and Rank 2 enter away_mode -> Rank 3 (adult3) activates!
		r1Away, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://oikos.internal/api/authority/away", bytes.NewReader([]byte(`{"member_id":"adult1","away_mode":true}`)))
		r1Resp, _ := adult1Client.DoHTTP(ctx, r1Away)
		_ = r1Resp.Body.Close()
		r2Away, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://oikos.internal/api/authority/away", bytes.NewReader([]byte(`{"member_id":"adult2","away_mode":true}`)))
		r2Resp, _ := adult2Client.DoHTTP(ctx, r2Away)
		_ = r2Resp.Body.Close()

		req3Active, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://oikos.internal/api/authority", nil)
		resp3Active, err := adult3Client.DoHTTP(ctx, req3Active)
		if err != nil {
			t.Fatalf("expected Rank 3 (adult3) to activate when Rank 1 & Rank 2 are away: %v", err)
		}
		var auth3 struct {
			OK        bool                       `json:"ok"`
			Authority identity.AuthoritySnapshot `json:"authority"`
		}
		_ = json.NewDecoder(resp3Active.Body).Decode(&auth3)
		_ = resp3Active.Body.Close()
		if !auth3.OK || auth3.Authority.Active.Member.MemberID != "adult3" || !auth3.Authority.Active.IsActing {
			t.Fatalf("expected adult3 as active acting authority, got %+v", auth3)
		}
	})

	// =========================================================================
	// 6. Self-Hosted Pure-Go Relay Handler Smoke Test
	// =========================================================================
	t.Run("SelfHostedRelayHandler", func(t *testing.T) {
		handler, err := NewRelayHandler(RelayServerConfig{
			AllowedEndpoints:      []string{h.nodeKey.PolicyPublicKey(), h.adult1DevKey.PolicyPublicKey()},
			ClientRateBytesPerSec: 1024 * 1024,
		})
		if err != nil {
			t.Fatalf("NewRelayHandler: %v", err)
		}
		if handler == nil {
			t.Fatalf("expected non-nil relay http.Handler")
		}
	})

	// =========================================================================
	// 7. Encrypted Blob Store API + P2P Pairwise Community Delivery
	// =========================================================================
	t.Run("EncryptedBlobAPI_And_PairwiseCommunityP2P", func(t *testing.T) {
		// Restore Rank 1 active before testing adult1 endpoints.
		r1Back, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://oikos.internal/api/authority/away", bytes.NewReader([]byte(`{"member_id":"adult1","away_mode":false}`)))
		respBack, err := adult1Client.DoHTTP(ctx, r1Back)
		if err != nil {
			t.Fatalf("restore adult1 active: %v", err)
		}
		_ = respBack.Body.Close()

		// 7a. Upload & download encrypted blob over Stream 0x02; verify kid export/prefix enforcement.
		blobData := []byte("binary-encrypted-save-blob-v02")
		putBlobReq, _ := http.NewRequestWithContext(ctx, http.MethodPut, "http://oikos.internal/api/blobs/data?member=kid_1&path=saves/level2.bin", bytes.NewReader(blobData))
		putBlobReq.Header.Set("Content-Type", "application/octet-stream")
		putBlobResp, err := kidClient.DoHTTP(ctx, putBlobReq)
		if err != nil {
			t.Fatalf("kid PUT blob: %v", err)
		}
		_ = putBlobResp.Body.Close()
		if putBlobResp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 for kid PUT blob under saves/, got %d", putBlobResp.StatusCode)
		}

		// Kid can read back without export=true, blocked with export=true
		getBlobReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://oikos.internal/api/blobs/data?member=kid_1&path=saves/level2.bin", nil)
		getBlobResp, err := kidClient.DoHTTP(ctx, getBlobReq)
		if err != nil {
			t.Fatalf("kid GET blob: %v", err)
		}
		gotBlob, _ := io.ReadAll(getBlobResp.Body)
		_ = getBlobResp.Body.Close()
		if getBlobResp.StatusCode != http.StatusOK || !bytes.Equal(gotBlob, blobData) {
			t.Fatalf("kid GET blob mismatch: status=%d got=%q", getBlobResp.StatusCode, string(gotBlob))
		}

		expBlobReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://oikos.internal/api/blobs/data?member=kid_1&path=saves/level2.bin&export=true", nil)
		expBlobResp, err := kidClient.DoHTTP(ctx, expBlobReq)
		if err != nil {
			t.Fatalf("kid export blob req: %v", err)
		}
		_ = expBlobResp.Body.Close()
		if expBlobResp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for kid blob export, got %d", expBlobResp.StatusCode)
		}

		// 7b. Spin up a second oikosd acting as an allowlisted external community node,
		//     and verify adult1 delivers a P2P message over QUIC using a pairwise identity!
		commNode := newTestHarness(t)
		commTok, err := policy.MintMailboxToken(policy.MintMailboxTokenParams{
			HouseName:      commNode.pol.House.Name,
			SenderLabel:    "Oikos Neighbor",
			IssuerMemberID: "adult1",
			TTL:            24 * time.Hour,
		}, commNode.adult1Key.PrivateKey, commNode.getNow())
		if err != nil {
			t.Fatalf("mint community token: %v", err)
		}
		commTokStr, _ := commTok.Encode()

		// Allowlist commNode in primary harness policy for adult1.
		h.server.policyMu.Lock()
		_ = h.pol.AddOrUpdateCommunity(policy.CommunityConfig{
			Name:           "Neighbor Community",
			EndpointID:     commNode.nodeKey.PolicyPublicKey(),
			AllowedMembers: []string{"adult1"},
		})
		h.server.policyMu.Unlock()

		sendPayload, _ := json.Marshal(map[string]any{
			"community_endpoint_id": commNode.nodeKey.PolicyPublicKey(),
			"recipient":             "adult1",
			"mailbox_token":         commTokStr,
			"direct_addr":           commNode.server.LocalUDPAddr(),
			"disable_relay":         true,
			"subject":               "Neighborhood Potluck",
			"body":                  "Bringing sourdough!",
		})
		sendReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://oikos.internal/api/communities/send", bytes.NewReader(sendPayload))
		sendResp, err := adult1Client.DoHTTP(ctx, sendReq)
		if err != nil {
			t.Fatalf("community P2P send: %v", err)
		}
		var sendOut struct {
			OK                 bool               `json:"ok"`
			PairwiseEndpointID string             `json:"pairwise_endpoint_id"`
			RemoteDelivery     *PorchMailResponse `json:"remote_delivery"`
		}
		_ = json.NewDecoder(sendResp.Body).Decode(&sendOut)
		_ = sendResp.Body.Close()
		if sendResp.StatusCode != http.StatusOK || !sendOut.OK || sendOut.RemoteDelivery == nil || !sendOut.RemoteDelivery.OK {
			t.Fatalf("unexpected community P2P send response: status=%d out=%+v", sendResp.StatusCode, sendOut)
		}
		if sendOut.PairwiseEndpointID == h.server.EndpointID() || sendOut.PairwiseEndpointID == h.adult1Key.PublicHex() {
			t.Fatalf("pairwise community identity must be distinct from node and personal keys")
		}

		// Verify community node actually received the envelope from that exact pairwise EndpointID!
		commEnvs, err := commNode.porch.ListEnvelopes(ctx, mail.ListFilter{Recipient: "adult1"})
		if err != nil || len(commEnvs) != 1 || commEnvs[0].SenderEndpointID != sendOut.PairwiseEndpointID {
			t.Fatalf("expected community porch to hold 1 envelope from pairwise id %s, got %+v (err=%v)",
				sendOut.PairwiseEndpointID, commEnvs, err)
		}
	})

	// =========================================================================
	// 8. Full Web Settings & Live Policy Configuration (Active Authority Key ONLY)
	// =========================================================================
	t.Run("FullWebSettingsConfiguration", func(t *testing.T) {
		adult1AuthClient := h.dial(t, h.adult1Key)
		adult2AuthClient := h.dial(t, h.adult2Key)

		// Verify adult1.key (authority key) can obtain a Stream 0x01 session lease for oikosctl tunnel!
		authLease, err := adult1AuthClient.RequestLease(ctx, "oikosctl-admin/0.2")
		if err != nil || authLease.Owner != "adult1" || authLease.DeviceName != "authority:adult1" {
			t.Fatalf("expected authority:adult1 lease, got lease=%+v err=%v", authLease, err)
		}

		// Device key (adult1-android) CANNOT mutate house settings even though owner is adult1 -> 403!
		devHouseReq, _ := http.NewRequestWithContext(ctx, http.MethodPut, "http://oikos.internal/api/policy/house", bytes.NewReader([]byte(`{"name":"FromPhone","failover_hours":1}`)))
		devHouseResp, err := adult1Client.DoHTTP(ctx, devHouseReq)
		if err != nil {
			t.Fatalf("device house update error: %v", err)
		}
		_ = devHouseResp.Body.Close()
		if devHouseResp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 when device key (adult1-android) tries to mutate settings, got %d", devHouseResp.StatusCode)
		}

		// Subordinate Rank 2 authority key CANNOT mutate house settings while Rank 1 is active -> 403!
		subHouseReq, _ := http.NewRequestWithContext(ctx, http.MethodPut, "http://oikos.internal/api/policy/house", bytes.NewReader([]byte(`{"name":"Hijacked","failover_hours":1}`)))
		subHouseResp, err := adult2AuthClient.DoHTTP(ctx, subHouseReq)
		if err != nil {
			t.Fatalf("subordinate house update error: %v", err)
		}
		_ = subHouseResp.Body.Close()
		if subHouseResp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for subordinate Rank 2 authority key house update, got %d", subHouseResp.StatusCode)
		}

		// Active Rank 1 authority key (adult1.key) updates house name, failover_hours, and relays -> 200 OK.
		houseReq, _ := http.NewRequestWithContext(ctx, http.MethodPut, "http://oikos.internal/api/policy/house", bytes.NewReader([]byte(`{"name":"Hartley Home","failover_hours":96,"relays":["default"]}`)))
		houseResp, err := adult1AuthClient.DoHTTP(ctx, houseReq)
		if err != nil {
			t.Fatalf("active house update error: %v", err)
		}
		_ = houseResp.Body.Close()
		if houseResp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 for active adult1.key house update, got %d", houseResp.StatusCode)
		}

		// Active Rank 1 authority key adds a new member (kid_2) live -> isolated kid_2.db immediately usable!
		memReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://oikos.internal/api/policy/members", bytes.NewReader([]byte(`{"member_id":"kid_2","config":{"custodians":["adult1","adult2"],"accountability_readers":["adult1","adult2"]}}`)))
		memResp, err := adult1AuthClient.DoHTTP(ctx, memReq)
		if err != nil {
			t.Fatalf("add member kid_2 error: %v", err)
		}
		_ = memResp.Body.Close()
		if memResp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 adding kid_2 with adult1.key, got %d", memResp.StatusCode)
		}

		// Custodian (adult2) can immediately write into newly created kid_2's isolated vault!
		putKid2, _ := http.NewRequestWithContext(ctx, http.MethodPut, "http://oikos.internal/api/vault/record", bytes.NewReader([]byte(`{"member":"kid_2","path":"drawings/sun.txt","text":"yellow sun"}`)))
		putKid2Resp, err := adult2Client.DoHTTP(ctx, putKid2)
		if err != nil {
			t.Fatalf("custodian write kid_2 error: %v", err)
		}
		_ = putKid2Resp.Body.Close()
		if putKid2Resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 writing to newly created kid_2 vault, got %d", putKid2Resp.StatusCode)
		}

		// Active Rank 1 authority key adds a shared vault & an RSS bridge live -> 200 OK.
		svReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://oikos.internal/api/policy/vaults", bytes.NewReader([]byte(`{"vault_id":"photos_archive","config":{"local_only":true,"readers":["adult1","adult2"],"writers":["adult1","adult2"]}}`)))
		svResp, _ := adult1AuthClient.DoHTTP(ctx, svReq)
		_ = svResp.Body.Close()
		if svResp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 adding photos_archive, got %d", svResp.StatusCode)
		}

		brReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://oikos.internal/api/policy/bridges", bytes.NewReader([]byte(`{"bridge":{"name":"Local News","kind":"rss","url":"https://news.example.org/rss.xml","recipient":"kid_2","poll_interval_minutes":30,"enabled":true}}`)))
		brResp, _ := adult1AuthClient.DoHTTP(ctx, brReq)
		_ = brResp.Body.Close()
		if brResp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 adding RSS bridge, got %d", brResp.StatusCode)
		}

		getPolReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://oikos.internal/api/policy", nil)
		getPolResp, err := adult1AuthClient.DoHTTP(ctx, getPolReq)
		if err != nil {
			t.Fatalf("GET /api/policy error: %v", err)
		}
		var polOut struct {
			OK     bool          `json:"ok"`
			Policy policy.Policy `json:"policy"`
		}
		_ = json.NewDecoder(getPolResp.Body).Decode(&polOut)
		_ = getPolResp.Body.Close()
		if !polOut.OK || polOut.Policy.House.Name != "Hartley Home" || polOut.Policy.Authority.FailoverHours != 96 || len(polOut.Policy.Bridges) != 1 {
			t.Fatalf("unexpected GET /api/policy output: %+v", polOut)
		}
	})

	// =========================================================================
	// 9. Permanent Succession ("Kill Switch"): Quorum+Veto, Dead-Man+Finalize, & Instant Recovery Key
	// =========================================================================
	t.Run("PermanentSuccessionKillSwitch_AllPaths", func(t *testing.T) {
		// Fresh harness with offline recovery.key configured.
		kh := newTestHarness(t)
		recKey := mustKey(t)
		kh.pol.Authority.RecoveryPublicKey = recKey.PolicyPublicKey()

		// Save a private record in adult1.db to verify estate custody transfer upon succession.
		if err := kh.vaultMgr.PutRecord(ctx, "adult1", "adult1", "estate/will.txt", "text/plain", []byte("important family docs")); err != nil {
			t.Fatalf("PutRecord adult1 estate doc: %v", err)
		}

		a1Dev := kh.dial(t, kh.adult1DevKey)
		a2Auth := kh.dial(t, kh.adult2Key)
		a3Auth := kh.dial(t, kh.adult3Key)

		// 9a. Path A1 (Coup prevention + Veto): adult1 is alive, adult2.key initiates -> awaiting_cosign.
		initReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://oikos.internal/api/authority/succession/initiate", bytes.NewReader([]byte(`{"reason":"test quorum"}`)))
		initResp, err := a2Auth.DoHTTP(ctx, initReq)
		if err != nil {
			t.Fatalf("initiate quorum: %v", err)
		}
		var initOut struct {
			OK         bool                     `json:"ok"`
			Succession identity.SuccessionState `json:"succession"`
		}
		_ = json.NewDecoder(initResp.Body).Decode(&initOut)
		_ = initResp.Body.Close()
		if !initOut.OK || initOut.Succession.Status != identity.SuccessionStatusAwaitingCosign {
			t.Fatalf("expected awaiting_cosign, got %+v", initOut)
		}

		// Dormant adult3.key is STILL blocked on /api/status (403) while awaiting cosign...
		blockedReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://oikos.internal/api/status", nil)
		blockedResp, err := a3Auth.DoHTTP(ctx, blockedReq)
		if err != nil {
			t.Fatalf("dormant adult3 status check error: %v", err)
		}
		_ = blockedResp.Body.Close()
		if blockedResp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for dormant adult3 on /api/status, got %d", blockedResp.StatusCode)
		}

		// ...but adult3.key CAN co-sign to start the mandatory 72h veto window!
		cosignReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://oikos.internal/api/authority/succession/cosign", nil)
		cosignResp, err := a3Auth.DoHTTP(ctx, cosignReq)
		if err != nil {
			t.Fatalf("adult3 cosign: %v", err)
		}
		_ = cosignResp.Body.Close()
		if cosignResp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 for adult3 cosign, got %d", cosignResp.StatusCode)
		}

		// Finalizing early during 72h veto window MUST fail (412)!
		earlyFinReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://oikos.internal/api/authority/succession/finalize", nil)
		earlyFinResp, err := a2Auth.DoHTTP(ctx, earlyFinReq)
		if err != nil {
			t.Fatalf("early finalize error: %v", err)
		}
		_ = earlyFinResp.Body.Close()
		if earlyFinResp.StatusCode != http.StatusPreconditionFailed {
			t.Fatalf("expected 412 during active veto window, got %d", earlyFinResp.StatusCode)
		}

		// adult1 vetoes immediately using adult1-android -> cancels succession!
		vetoReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://oikos.internal/api/authority/succession/veto", nil)
		vetoResp, err := a1Dev.DoHTTP(ctx, vetoReq)
		if err != nil {
			t.Fatalf("adult1 veto error: %v", err)
		}
		_ = vetoResp.Body.Close()
		if vetoResp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 for adult1 veto, got %d", vetoResp.StatusCode)
		}

		// 9b. Path A2 (Dead-man timeout + 72h veto window -> permanent takeover):
		// Advance 100h and refresh adult2; then advance another 70h (170h > 168h failover_hours for adult1).
		kh.advance(100 * time.Hour)
		_ = kh.resolver.RecordCheckIn("adult2", kh.getNow())
		kh.advance(70 * time.Hour)

		dmInitReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://oikos.internal/api/authority/succession/initiate", bytes.NewReader([]byte(`{"reason":"adult1 passed away"}`)))
		dmInitResp, err := a2Auth.DoHTTP(ctx, dmInitReq)
		if err != nil {
			t.Fatalf("dead-man initiate: %v", err)
		}
		var dmOut struct {
			OK         bool                     `json:"ok"`
			Succession identity.SuccessionState `json:"succession"`
		}
		_ = json.NewDecoder(dmInitResp.Body).Decode(&dmOut)
		_ = dmInitResp.Body.Close()
		if !dmOut.OK || dmOut.Succession.Status != identity.SuccessionStatusPendingVeto {
			t.Fatalf("expected pending_veto directly after dead-man timeout, got %+v", dmOut)
		}

		// Advance past 72h veto window and finalize!
		kh.advance(73 * time.Hour)
		finReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://oikos.internal/api/authority/succession/finalize", nil)
		finResp, err := a2Auth.DoHTTP(ctx, finReq)
		if err != nil {
			t.Fatalf("finalize succession: %v", err)
		}
		var finOut struct {
			OK             bool                       `json:"ok"`
			Authority      identity.AuthoritySnapshot `json:"authority"`
			RevokedDevices []string                   `json:"revoked_devices"`
		}
		_ = json.NewDecoder(finResp.Body).Decode(&finOut)
		_ = finResp.Body.Close()
		if finResp.StatusCode != http.StatusOK || !finOut.OK || finOut.Authority.Active.Member.MemberID != "adult2" || finOut.Authority.Active.IsActing {
			t.Fatalf("expected adult2 permanently promoted to Rank 1 primary, got status=%d out=%+v", finResp.StatusCode, finOut)
		}
		if len(finOut.RevokedDevices) != 1 || finOut.RevokedDevices[0] != "adult1-android" {
			t.Fatalf("expected adult1-android revoked, got %+v", finOut.RevokedDevices)
		}
		// Revoked adult1-android device MUST now be rejected fail-closed on Stream 0x01!
		if _, err := a1Dev.RequestLease(ctx, "stolen-phone/0.1"); err == nil {
			t.Fatalf("expected revoked adult1-android device to be rejected after permanent succession")
		}
		// New primary adult2 now holds estate custody of adult1.db and can read family estate docs!
		estateReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://oikos.internal/api/vault/record?member=adult1&path=estate/will.txt", nil)
		estateResp, err := a2Auth.DoHTTP(ctx, estateReq)
		if err != nil {
			t.Fatalf("estate read error: %v", err)
		}
		_ = estateResp.Body.Close()
		if estateResp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 for new primary adult2 reading estate doc in adult1.db, got %d", estateResp.StatusCode)
		}

		// 9c. Path B (Instant offline recovery.key kill switch — 0h wait):
		rh := newTestHarness(t)
		offRecKey := mustKey(t)
		rh.pol.Authority.RecoveryPublicKey = offRecKey.PolicyPublicKey()
		ra2 := rh.dial(t, rh.adult2Key)

		// Forged recovery cert MUST fail (403)
		forgedCert, _ := identity.SignRecoveryCertificate(rh.outsiderKey.PrivateKey, "adult1", "adult2", "forged", rh.getNow())
		forgedBody, _ := json.Marshal(map[string]any{"certificate": forgedCert})
		forgedReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://oikos.internal/api/authority/succession/recover", bytes.NewReader(forgedBody))
		forgedResp, _ := ra2.DoHTTP(ctx, forgedReq)
		_ = forgedResp.Body.Close()
		if forgedResp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for forged recovery cert, got %d", forgedResp.StatusCode)
		}

		// Genuine recovery.key cert succeeds immediately (0h wait)!
		validCert, _ := identity.SignRecoveryCertificate(offRecKey.PrivateKey, "adult1", "adult2", "safe deposit box recovery", rh.getNow())
		validBody, _ := json.Marshal(map[string]any{"certificate": validCert})
		validReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://oikos.internal/api/authority/succession/recover", bytes.NewReader(validBody))
		validResp, err := ra2.DoHTTP(ctx, validReq)
		if err != nil {
			t.Fatalf("instant recovery error: %v", err)
		}
		var recOut struct {
			OK        bool                       `json:"ok"`
			Authority identity.AuthoritySnapshot `json:"authority"`
		}
		_ = json.NewDecoder(validResp.Body).Decode(&recOut)
		_ = validResp.Body.Close()
		if validResp.StatusCode != http.StatusOK || !recOut.OK || recOut.Authority.Active.Member.MemberID != "adult2" || recOut.Authority.Active.IsActing {
			t.Fatalf("expected instant promotion of adult2 to Rank 1 via recovery.key, got status=%d out=%+v", validResp.StatusCode, recOut)
		}
	})

	// =========================================================================
	// 10. Stream 0x05 One-Time Device Pairing (Zero-Terminal QR / Invite Code)
	// =========================================================================
	t.Run("Stream0x05_OneTimeDevicePairing", func(t *testing.T) {
		ph := newTestHarness(t)
		a1Auth := ph.dial(t, ph.adult1Key)
		a1Dev := ph.dial(t, ph.adult1DevKey)

		// Device key CANNOT create pairing codes (strict authority-key enforcement -> 403).
		devPairReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://oikos.internal/api/pairing/create", bytes.NewReader([]byte(`{"owner":"adult2","device_name":"sneaky-phone"}`)))
		devPairResp, err := a1Dev.DoHTTP(ctx, devPairReq)
		if err != nil {
			t.Fatalf("device pairing create request error: %v", err)
		}
		_ = devPairResp.Body.Close()
		if devPairResp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for device key creating pairing invite, got %d", devPairResp.StatusCode)
		}

		// Active authority key creates a one-time pairing invite for adult2's new phone.
		pairReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://oikos.internal/api/pairing/create", bytes.NewReader([]byte(`{"owner":"adult2","device_name":"adult2-iphone"}`)))
		pairResp, err := a1Auth.DoHTTP(ctx, pairReq)
		if err != nil {
			t.Fatalf("authority pairing create error: %v", err)
		}
		var pairOut struct {
			OK        bool          `json:"ok"`
			Invite    PairingInvite `json:"invite"`
			InviteURL string        `json:"invite_url"`
			QRSVG     string        `json:"qr_svg"`
		}
		_ = json.NewDecoder(pairResp.Body).Decode(&pairOut)
		_ = pairResp.Body.Close()
		if pairResp.StatusCode != http.StatusOK || !pairOut.OK || !strings.HasPrefix(pairOut.Invite.Code, "OIKOS-") || !strings.Contains(pairOut.QRSVG, "<svg") {
			t.Fatalf("unexpected pairing create response: status=%d out=%+v", pairResp.StatusCode, pairOut)
		}

		// Brand-new unknown phone connects: rejected on Stream 0x01 and bogus Stream 0x05 codes.
		newPhoneKey := mustKey(t)
		newPhoneClient := ph.dial(t, newPhoneKey)
		if _, err := newPhoneClient.RequestLease(ctx, "new-phone/0.3"); err == nil {
			t.Fatalf("expected unpaired phone to be rejected on Stream 0x01")
		}
		if _, err := newPhoneClient.PairDevice(ctx, "OIKOS-XXXX-YYYY", "adult2-iphone"); err == nil {
			t.Fatalf("expected bogus pairing code to be rejected on Stream 0x05")
		}

		// Redeem the genuine one-time pairing code over Stream 0x05!
		pairedDev, err := newPhoneClient.PairDevice(ctx, pairOut.Invite.Code, "adult2-iphone")
		if err != nil || pairedDev == nil || pairedDev.Owner != "adult2" || pairedDev.Name != "adult2-iphone" {
			t.Fatalf("expected Stream 0x05 pairing to succeed, got dev=%+v err=%v", pairedDev, err)
		}

		// On the EXACT SAME connection, Stream 0x01 Lease and Stream 0x02 /api/status now succeed immediately!
		lease, err := newPhoneClient.RequestLease(ctx, "oikos-web/0.3.0")
		if err != nil || lease.Owner != "adult2" || lease.DeviceName != "adult2-iphone" {
			t.Fatalf("expected Stream 0x01 lease immediately after pairing, got lease=%+v err=%v", lease, err)
		}
		stReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://oikos.internal/api/status", nil)
		stResp, err := newPhoneClient.DoHTTP(ctx, stReq)
		if err != nil {
			t.Fatalf("newly paired phone /api/status error: %v", err)
		}
		_ = stResp.Body.Close()
		if stResp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 on /api/status for newly paired phone, got %d", stResp.StatusCode)
		}

		// Replaying the same single-use code from a second unknown phone MUST fail!
		attackerPhone := ph.dial(t, mustKey(t))
		if _, err := attackerPhone.PairDevice(ctx, pairOut.Invite.Code, "attacker-phone"); err == nil {
			t.Fatalf("expected replayed single-use pairing code to be rejected")
		}
	})
}
