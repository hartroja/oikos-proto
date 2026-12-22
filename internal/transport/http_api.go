//go:build !js

package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/hartroja/oikos-proto/internal/identity"
	"github.com/hartroja/oikos-proto/internal/mail"
	"github.com/hartroja/oikos-proto/internal/policy"
	"github.com/hartroja/oikos-proto/internal/vault"
)

//go:embed ui/*
var embeddedUIFS embed.FS

func (s *Server) httpHandler() http.Handler {
	mux := http.NewServeMux()

	uiSub, _ := fs.Sub(embeddedUIFS, "ui")
	fileServer := http.FileServer(http.FS(uiSub))

	mux.HandleFunc("GET /api/health", s.handleAPIHealth)
	mux.HandleFunc("GET /api/status", s.handleAPIStatus)
	mux.HandleFunc("GET /api/authority", s.handleAPIAuthority)
	mux.HandleFunc("POST /api/authority/away", s.handleAPIToggleAway)
	mux.HandleFunc("POST /api/authority/checkin", s.handleAPICheckIn)
	mux.HandleFunc("GET /api/authority/succession", s.handleAPIGetSuccession)
	mux.HandleFunc("POST /api/authority/succession/initiate", s.handleAPIInitiateSuccession)
	mux.HandleFunc("POST /api/authority/succession/cosign", s.handleAPICoSignSuccession)
	mux.HandleFunc("POST /api/authority/succession/veto", s.handleAPIVetoSuccession)
	mux.HandleFunc("POST /api/authority/succession/finalize", s.handleAPIFinalizeSuccession)
	mux.HandleFunc("POST /api/authority/succession/recover", s.handleAPIRecoverySuccession)

	mux.HandleFunc("GET /api/mail", s.handleAPIListMail)
	mux.HandleFunc("POST /api/mail/triage", s.handleAPITriageMail)
	mux.HandleFunc("POST /api/mail/tokens/mint", s.handleAPIMintToken)
	mux.HandleFunc("GET /api/mail/tokens/revoked", s.handleAPIListRevoked)
	mux.HandleFunc("POST /api/mail/tokens/revoke", s.handleAPIRevokeToken)

	mux.HandleFunc("GET /api/lens", s.handleAPILens)

	mux.HandleFunc("GET /api/vault/records", s.handleAPIListVaultRecords)
	mux.HandleFunc("GET /api/vault/record", s.handleAPIGetVaultRecord)
	mux.HandleFunc("PUT /api/vault/record", s.handleAPIPutVaultRecord)
	mux.HandleFunc("GET /api/vault/shared", s.handleAPIGetSharedRecord)
	mux.HandleFunc("PUT /api/vault/shared", s.handleAPIPutSharedRecord)

	mux.HandleFunc("GET /api/blobs", s.handleAPIListBlobs)
	mux.HandleFunc("PUT /api/blobs/data", s.handleAPIPutBlob)
	mux.HandleFunc("GET /api/blobs/data", s.handleAPIGetBlob)
	mux.HandleFunc("DELETE /api/blobs/data", s.handleAPIDeleteBlob)

	mux.HandleFunc("GET /api/policy", s.handleAPIGetPolicy)
	mux.HandleFunc("PUT /api/policy/house", s.handleAPIUpdateHouse)
	mux.HandleFunc("PUT /api/policy/authority", s.handleAPIUpdateAuthority)
	mux.HandleFunc("POST /api/policy/members", s.handleAPIUpsertMember)
	mux.HandleFunc("DELETE /api/policy/members", s.handleAPIRemoveMember)
	mux.HandleFunc("POST /api/policy/vaults", s.handleAPIUpsertVault)
	mux.HandleFunc("DELETE /api/policy/vaults", s.handleAPIRemoveVault)
	mux.HandleFunc("POST /api/policy/devices", s.handleAPIUpsertDevice)
	mux.HandleFunc("DELETE /api/policy/devices", s.handleAPIRemoveDevice)
	mux.HandleFunc("GET /api/pairing", s.handleAPIListPairing)
	mux.HandleFunc("POST /api/pairing/create", s.handleAPICreatePairing)
	mux.HandleFunc("POST /api/policy/communities", s.handleAPIUpsertCommunity)
	mux.HandleFunc("DELETE /api/policy/communities", s.handleAPIRemoveCommunity)
	mux.HandleFunc("POST /api/policy/bridges", s.handleAPIUpsertBridge)
	mux.HandleFunc("DELETE /api/policy/bridges", s.handleAPIRemoveBridge)
	mux.HandleFunc("POST /api/communities/send", s.handleAPICommunitySend)

	mux.Handle("/", fileServer)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if peer, ok := peerFromContext(r.Context()); ok && peer.DormantCosign {
			if r.URL.Path != "/api/authority/succession" && r.URL.Path != "/api/authority/succession/cosign" {
				writeAPIError(w, http.StatusForbidden, "dormant fallback rank may only inspect or co-sign a pending succession petition")
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeAPIError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"ok": false, "error": msg})
}

func (s *Server) validatePeerPathLease(peer peerIdentity, fullPath string, wantExport bool) error {
	if !peer.HasDevice {
		return nil
	}
	syntheticLease := &policy.DeviceLease{
		DeviceName:      peer.DeviceName,
		Owner:           peer.MemberID,
		AllowedPrefixes: peer.AllowedPrefixes,
		CanExport:       peer.CanExport,
		ExpiresAt:       s.nowFn().Add(time.Hour),
	}
	return policy.ValidatePathAccess(syntheticLease, fullPath, wantExport, s.nowFn())
}

func (s *Server) handleAPIHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"alpn":        s.alpn,
		"endpoint_id": s.EndpointID(),
	})
}

func (s *Server) handleAPIStatus(w http.ResponseWriter, r *http.Request) {
	peer, _ := peerFromContext(r.Context())
	now := s.nowFn()
	snap, err := s.resolver.Snapshot(now)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.policyMu.RLock()
	house := s.pol.House
	members := s.pol.MemberIDs()
	devices := make([]policy.DeviceConfig, len(s.pol.Devices))
	copy(devices, s.pol.Devices)
	communities := make([]policy.CommunityConfig, len(s.pol.Communities))
	copy(communities, s.pol.Communities)
	s.policyMu.RUnlock()

	envelopes, _ := s.porch.ListEnvelopes(r.Context(), mail.ListFilter{Limit: 200})
	heldCount := 0
	pendingCount := 0
	for _, e := range envelopes {
		switch e.Status {
		case mail.StatusHeldForParent:
			heldCount++
		case mail.StatusPending:
			pendingCount++
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"house":          house,
		"endpoint_id":    s.EndpointID(),
		"peer":           peer,
		"authority":      snap,
		"succession":     s.resolver.GetSuccessionState(),
		"members":        members,
		"devices":        devices,
		"communities":    communities,
		"porch_summary":  map[string]int{"total": len(envelopes), "pending": pendingCount, "held_for_parent": heldCount},
		"revoked_tokens": len(s.porch.ListRevokedTokens()),
	})
}

func (s *Server) handleAPIAuthority(w http.ResponseWriter, r *http.Request) {
	snap, err := s.resolver.Snapshot(s.nowFn())
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "authority": snap})
}

func (s *Server) handleAPIToggleAway(w http.ResponseWriter, r *http.Request) {
	peer, ok := peerFromContext(r.Context())
	if !ok {
		writeAPIError(w, http.StatusForbidden, "missing authenticated peer identity")
		return
	}

	var req struct {
		MemberID string `json:"member_id"`
		AwayMode bool   `json:"away_mode"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, fmt.Sprintf("invalid json: %v", err))
		return
	}

	target := strings.TrimSpace(req.MemberID)
	if target == "" {
		chain := s.resolver.Chain()
		if len(chain) > 0 {
			target = chain[0].MemberID
		}
	}

	// Strict hierarchical enforcement: lower ranks can NEVER force a higher rank into away_mode;
	// Rank 1 can always toggle itself to step aside or reclaim headship immediately.
	now := s.nowFn()
	if err := s.resolver.CanControlAwayMode(peer.MemberID, target, now); err != nil {
		writeAPIError(w, http.StatusForbidden, err.Error())
		return
	}

	if err := s.resolver.SetAwayModeBy(target, req.AwayMode, peer.MemberID); err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}

	s.policyMu.Lock()
	_ = s.pol.SetAwayMode(target, req.AwayMode)
	if s.policyPath != "" {
		_ = policy.Save(s.policyPath, s.pol)
	}
	s.policyMu.Unlock()

	snap, err := s.resolver.Snapshot(now)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, err.Error())
		return
	}

	_, _ = s.vault.AppendLog(r.Context(), target, peer.MemberID, "policy_away_mode_toggled", target, map[string]any{
		"away_mode":     req.AwayMode,
		"active_head":   snap.Active.Member.MemberID,
		"is_acting":     snap.Active.IsActing,
		"active_reason": snap.Active.Reason,
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"authority": snap,
	})
}

func (s *Server) handleAPICheckIn(w http.ResponseWriter, r *http.Request) {
	peer, ok := peerFromContext(r.Context())
	if !ok {
		writeAPIError(w, http.StatusForbidden, "missing authenticated peer identity")
		return
	}
	now := s.nowFn()
	if err := s.resolver.RecordCheckIn(peer.MemberID, now); err != nil {
		writeAPIError(w, http.StatusForbidden, err.Error())
		return
	}
	snap, err := s.resolver.Snapshot(now)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_, _ = s.vault.AppendLog(r.Context(), peer.MemberID, peer.MemberID, "authority_checkin", peer.MemberID, map[string]any{
		"checked_in_at": now.Format(time.RFC3339),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "authority": snap})
}

// --- Permanent Succession ("Kill Switch") Endpoints ---

func (s *Server) handleAPIGetSuccession(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"succession": s.resolver.GetSuccessionState(),
	})
}

func (s *Server) handleAPIInitiateSuccession(w http.ResponseWriter, r *http.Request) {
	peer, ok := peerFromContext(r.Context())
	if !ok || !peer.IsAuthorityKey {
		writeAPIError(w, http.StatusForbidden, "initiating permanent succession requires a subordinate authority key (e.g. adult2.key)")
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&req)

	s.policyMu.RLock()
	vetoHours := s.pol.EffectiveSuccessionVetoHours()
	s.policyMu.RUnlock()

	now := s.nowFn()
	st, err := s.resolver.InitiateSuccession(peer.MemberID, req.Reason, vetoHours, now)
	if err != nil {
		writeAPIError(w, http.StatusForbidden, err.Error())
		return
	}

	details := map[string]any{
		"status":           st.Status,
		"departed_member":  st.DepartedMember,
		"new_primary":      st.NewPrimary,
		"reason":           st.Reason,
		"executable_after": st.ExecutableAfter.UTC().Format(time.RFC3339),
	}
	_, _ = s.vault.AppendLog(r.Context(), peer.MemberID, peer.MemberID, "authority_succession_initiated", st.DepartedMember, details)
	_, _ = s.vault.AppendLog(r.Context(), st.DepartedMember, peer.MemberID, "authority_succession_initiated", st.DepartedMember, details)

	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "succession": st})
}

func (s *Server) handleAPICoSignSuccession(w http.ResponseWriter, r *http.Request) {
	peer, ok := peerFromContext(r.Context())
	if !ok || !peer.IsAuthorityKey {
		writeAPIError(w, http.StatusForbidden, "co-signing permanent succession requires a subordinate authority key (e.g. adult3.key)")
		return
	}
	s.policyMu.RLock()
	vetoHours := s.pol.EffectiveSuccessionVetoHours()
	s.policyMu.RUnlock()

	now := s.nowFn()
	st, err := s.resolver.CoSignSuccession(peer.MemberID, vetoHours, now)
	if err != nil {
		writeAPIError(w, http.StatusForbidden, err.Error())
		return
	}
	_, _ = s.vault.AppendLog(r.Context(), st.DepartedMember, peer.MemberID, "authority_succession_cosigned", st.DepartedMember, map[string]any{
		"cosigned_by":      peer.MemberID,
		"executable_after": st.ExecutableAfter.UTC().Format(time.RFC3339),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "succession": st})
}

func (s *Server) handleAPIVetoSuccession(w http.ResponseWriter, r *http.Request) {
	peer, ok := peerFromContext(r.Context())
	if !ok {
		writeAPIError(w, http.StatusForbidden, "missing authenticated peer identity")
		return
	}
	// Rank 1 can veto immediately using EITHER adult1.key OR any of adult1's allowlisted devices!
	now := s.nowFn()
	st, err := s.resolver.VetoSuccession(peer.MemberID, now)
	if err != nil {
		writeAPIError(w, http.StatusForbidden, err.Error())
		return
	}
	_, _ = s.vault.AppendLog(r.Context(), peer.MemberID, peer.MemberID, "authority_succession_vetoed", peer.MemberID, map[string]any{
		"vetoed_at": now.Format(time.RFC3339),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "succession": st})
}

func (s *Server) handleAPIFinalizeSuccession(w http.ResponseWriter, r *http.Request) {
	peer, ok := peerFromContext(r.Context())
	if !ok || !peer.IsAuthorityKey {
		writeAPIError(w, http.StatusForbidden, "finalizing permanent succession requires the successor authority key")
		return
	}
	now := s.nowFn()
	st, err := s.resolver.ReadyToFinalizeSuccession(peer.MemberID, now)
	if err != nil {
		status := http.StatusForbidden
		if errors.Is(err, identity.ErrSuccessionVetoActive) {
			status = http.StatusPreconditionFailed
		}
		writeAPIError(w, status, err.Error())
		return
	}

	revokedDevices, snap, err := s.applyPermanentSuccession(r.Context(), st.DepartedMember, st.NewPrimary, peer.MemberID, st.Reason, "veto_window_elapsed", now)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"authority":       snap,
		"succession":      s.resolver.GetSuccessionState(),
		"revoked_devices": revokedDevices,
	})
}

func (s *Server) handleAPIRecoverySuccession(w http.ResponseWriter, r *http.Request) {
	peer, ok := peerFromContext(r.Context())
	if !ok {
		writeAPIError(w, http.StatusForbidden, "missing authenticated peer identity")
		return
	}
	var req struct {
		Certificate *identity.RecoveryCertificate `json:"certificate"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, fmt.Sprintf("invalid json: %v", err))
		return
	}

	s.policyMu.RLock()
	recPubStr := s.pol.Authority.RecoveryPublicKey
	s.policyMu.RUnlock()
	recPub, err := identity.ParsePublicKey(recPubStr)
	if err != nil {
		writeAPIError(w, http.StatusPreconditionFailed, identity.ErrRecoveryKeyNotSet.Error())
		return
	}
	if err := identity.VerifyRecoveryCertificate(req.Certificate, recPub); err != nil {
		writeAPIError(w, http.StatusForbidden, err.Error())
		return
	}

	now := s.nowFn()
	revokedDevices, snap, err := s.applyPermanentSuccession(
		r.Context(),
		req.Certificate.DepartedMember,
		req.Certificate.NewPrimary,
		peer.MemberID,
		req.Certificate.Reason,
		"offline_recovery_key",
		now,
	)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"authority":       snap,
		"succession":      s.resolver.GetSuccessionState(),
		"revoked_devices": revokedDevices,
	})
}

func (s *Server) applyPermanentSuccession(
	ctx context.Context,
	departed, newPrimary, actor, reason, mechanism string,
	now time.Time,
) ([]string, identity.AuthoritySnapshot, error) {
	s.policyMu.Lock()
	revokedDevices, err := s.pol.ApplyPermanentSuccession(departed, newPrimary)
	if err != nil {
		s.policyMu.Unlock()
		return nil, identity.AuthoritySnapshot{}, err
	}
	newMembers := s.pol.AuthorityMembers()
	failoverHours := s.pol.Authority.FailoverHours
	if s.policyPath != "" {
		_ = policy.Save(s.policyPath, s.pol)
	}
	s.policyMu.Unlock()

	if err := s.resolver.UpdateChain(failoverHours, newMembers, now); err != nil {
		return nil, identity.AuthoritySnapshot{}, err
	}
	_ = s.resolver.MarkSuccessionFinalized(departed, newPrimary, actor, reason, now)

	details := map[string]any{
		"departed_member": departed,
		"new_primary":     newPrimary,
		"mechanism":       mechanism,
		"reason":          reason,
		"revoked_devices": revokedDevices,
		"estate_custody":  newPrimary,
	}
	_, _ = s.vault.AppendLog(ctx, newPrimary, actor, "authority_succession_finalized", departed, details)
	_, _ = s.vault.AppendLog(ctx, departed, actor, "authority_succession_finalized", departed, details)

	snap, err := s.resolver.Snapshot(now)
	return revokedDevices, snap, err
}

func (s *Server) handleAPIListMail(w http.ResponseWriter, r *http.Request) {
	filter := mail.ListFilter{
		Recipient: r.URL.Query().Get("recipient"),
		Status:    r.URL.Query().Get("status"),
	}
	if l := r.URL.Query().Get("limit"); l != "" {
		if n, err := strconv.Atoi(l); err == nil {
			filter.Limit = n
		}
	}
	envelopes, err := s.porch.ListEnvelopes(r.Context(), filter)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "envelopes": envelopes})
}

func (s *Server) handleAPITriageMail(w http.ResponseWriter, r *http.Request) {
	peer, ok := peerFromContext(r.Context())
	if !ok {
		writeAPIError(w, http.StatusForbidden, "missing authenticated peer identity")
		return
	}
	var req struct {
		EnvelopeID string `json:"envelope_id"`
		Decision   string `json:"decision"`
		Note       string `json:"note"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, fmt.Sprintf("invalid json: %v", err))
		return
	}
	env, err := s.porch.TriageEnvelope(r.Context(), req.EnvelopeID, peer.MemberID, req.Decision, req.Note, s.nowFn())
	if err != nil {
		status := http.StatusInternalServerError
		switch {
		case errors.Is(err, mail.ErrTriageUnauthorized):
			status = http.StatusForbidden
		case errors.Is(err, mail.ErrEnvelopeNotFound):
			status = http.StatusNotFound
		case errors.Is(err, mail.ErrInvalidDecision):
			status = http.StatusBadRequest
		}
		writeAPIError(w, status, err.Error())
		return
	}

	var deliveredPath string
	if env.Status == mail.StatusApproved {
		if rawEnv, merr := json.Marshal(env); merr == nil {
			deliveredPath, _ = s.vault.DeliverApprovedMail(r.Context(), peer.MemberID, env.Recipient, env.EnvelopeID, rawEnv)
		}
	}

	details := map[string]any{
		"envelope_id":    env.EnvelopeID,
		"recipient":      env.Recipient,
		"decision":       env.Status,
		"note":           env.TriageNote,
		"sender":         env.SenderLabel,
		"delivered_path": deliveredPath,
	}
	_, _ = s.vault.AppendLog(r.Context(), peer.MemberID, peer.MemberID, "porch_mail_triaged", env.EnvelopeID, details)
	if env.Recipient != peer.MemberID {
		_, _ = s.vault.AppendLog(r.Context(), env.Recipient, peer.MemberID, "porch_mail_triaged", env.EnvelopeID, details)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"envelope":       env,
		"delivered_path": deliveredPath,
	})
}

func (s *Server) handleAPIMintToken(w http.ResponseWriter, r *http.Request) {
	peer, ok := peerFromContext(r.Context())
	if !ok {
		writeAPIError(w, http.StatusForbidden, "missing authenticated peer identity")
		return
	}

	now := s.nowFn()
	if _, err := s.resolver.CanPerformAuthorityAction(peer.MemberID, now); err != nil {
		writeAPIError(w, http.StatusForbidden, err.Error())
		return
	}

	signer := s.authoritySigner
	if len(signer) != ed25519.PrivateKeySize {
		nodePub := s.nodeKey.Public().(ed25519.PublicKey)
		if _, found := s.resolver.FindByPublicKey(nodePub); found {
			signer = s.nodeKey
		}
	}
	if len(signer) != ed25519.PrivateKeySize {
		writeAPIError(w, http.StatusPreconditionFailed, "daemon has no authority signing key loaded; mint offline with `oikosctl mint-mail --key <authority.key>`")
		return
	}

	signerPub := signer.Public().(ed25519.PublicKey)
	signerMember, found := s.resolver.FindByPublicKey(signerPub)
	if !found {
		writeAPIError(w, http.StatusPreconditionFailed, "configured authority signer key is not in authority.chain")
		return
	}

	var req struct {
		SenderLabel       string   `json:"sender_label"`
		AllowedRecipients []string `json:"allowed_recipients"`
		TTLHours          int      `json:"ttl_hours"`
		MaxBytes          int64    `json:"max_bytes"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, fmt.Sprintf("invalid json: %v", err))
		return
	}
	ttl := 30 * 24 * time.Hour
	if req.TTLHours > 0 {
		ttl = time.Duration(req.TTLHours) * time.Hour
	}

	s.policyMu.RLock()
	houseName := s.pol.House.Name
	s.policyMu.RUnlock()

	tok, err := policy.MintMailboxToken(policy.MintMailboxTokenParams{
		HouseName:         houseName,
		SenderLabel:       req.SenderLabel,
		AllowedRecipients: req.AllowedRecipients,
		IssuerMemberID:    signerMember.MemberID,
		TTL:               ttl,
		MaxBytes:          req.MaxBytes,
	}, signer, now)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	encoded, err := tok.Encode()
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, err.Error())
		return
	}

	_, _ = s.vault.AppendLog(r.Context(), peer.MemberID, peer.MemberID, "mailbox_token_minted", tok.TokenID, map[string]any{
		"sender_label":       tok.SenderLabel,
		"allowed_recipients": tok.AllowedRecipients,
		"expires_at":         tok.ExpiresAt.UTC().Format(time.RFC3339),
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"token":         tok,
		"encoded_token": encoded,
	})
}

func (s *Server) handleAPIListRevoked(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"revoked": s.porch.ListRevokedTokens(),
	})
}

func (s *Server) handleAPIRevokeToken(w http.ResponseWriter, r *http.Request) {
	peer, ok := peerFromContext(r.Context())
	if !ok {
		writeAPIError(w, http.StatusForbidden, "missing authenticated peer identity")
		return
	}
	now := s.nowFn()
	// Strict hierarchical enforcement: ONLY the currently active authority rank may revoke tokens.
	if _, err := s.resolver.CanPerformAuthorityAction(peer.MemberID, now); err != nil {
		writeAPIError(w, http.StatusForbidden, err.Error())
		return
	}

	var req struct {
		TokenID string `json:"token_id"`
		Reason  string `json:"reason"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, fmt.Sprintf("invalid json: %v", err))
		return
	}
	rec, err := s.porch.RevokeToken(r.Context(), req.TokenID, peer.MemberID, req.Reason, now)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}

	_, _ = s.vault.AppendLog(r.Context(), peer.MemberID, peer.MemberID, "mailbox_token_revoked", rec.TokenID, map[string]any{
		"reason": rec.Reason,
	})

	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "revocation": rec})
}

func (s *Server) handleAPILens(w http.ResponseWriter, r *http.Request) {
	peer, ok := peerFromContext(r.Context())
	if !ok {
		writeAPIError(w, http.StatusForbidden, "missing authenticated peer identity")
		return
	}
	target := strings.TrimSpace(r.URL.Query().Get("target"))
	if target == "" {
		target = peer.MemberID
	}
	limit := 100
	if l := r.URL.Query().Get("limit"); l != "" {
		if n, err := strconv.Atoi(l); err == nil {
			limit = n
		}
	}

	res, err := s.vault.QueryAccountabilityLens(r.Context(), peer.MemberID, target, vault.LensQueryOptions{
		Action: r.URL.Query().Get("action"),
		Since:  r.URL.Query().Get("since"),
		Limit:  limit,
	})
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, policy.ErrAccessDenied) {
			status = http.StatusForbidden
		} else if errors.Is(err, vault.ErrVaultNotFound) {
			status = http.StatusNotFound
		}
		writeAPIError(w, status, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "lens": res})
}

// --- Lease-Enforced Vault Sync Endpoints ---

func (s *Server) handleAPIListVaultRecords(w http.ResponseWriter, r *http.Request) {
	peer, ok := peerFromContext(r.Context())
	if !ok {
		writeAPIError(w, http.StatusForbidden, "missing authenticated peer identity")
		return
	}
	member := strings.TrimSpace(r.URL.Query().Get("member"))
	if member == "" {
		member = peer.MemberID
	}
	prefix := strings.TrimSpace(r.URL.Query().Get("prefix"))

	records, err := s.vault.ListRecords(r.Context(), peer.MemberID, member, prefix)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, policy.ErrAccessDenied) {
			status = http.StatusForbidden
		} else if errors.Is(err, vault.ErrVaultNotFound) {
			status = http.StatusNotFound
		}
		writeAPIError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "member": member, "records": records})
}

func (s *Server) handleAPIGetVaultRecord(w http.ResponseWriter, r *http.Request) {
	peer, ok := peerFromContext(r.Context())
	if !ok {
		writeAPIError(w, http.StatusForbidden, "missing authenticated peer identity")
		return
	}
	member := strings.TrimSpace(r.URL.Query().Get("member"))
	if member == "" {
		member = peer.MemberID
	}
	recPath := strings.TrimSpace(r.URL.Query().Get("path"))
	if recPath == "" {
		writeAPIError(w, http.StatusBadRequest, "path query parameter is required")
		return
	}
	wantExport := r.URL.Query().Get("export") == "true"

	// Custodians inspecting a child's vault are not restricted by their own device's personal prefixes.
	isCustodianAccess := member != peer.MemberID && s.pol.IsCustodian(peer.MemberID, member)
	if !isCustodianAccess {
		if err := s.validatePeerPathLease(peer, member+"/"+recPath, wantExport); err != nil {
			writeAPIError(w, http.StatusForbidden, err.Error())
			return
		}
	} else if wantExport && !peer.CanExport {
		writeAPIError(w, http.StatusForbidden, policy.ErrExportDisallowed.Error())
		return
	}

	rec, err := s.vault.GetRecord(r.Context(), peer.MemberID, member, recPath)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, policy.ErrAccessDenied) {
			status = http.StatusForbidden
		} else if errors.Is(err, vault.ErrRecordNotFound) || errors.Is(err, vault.ErrVaultNotFound) {
			status = http.StatusNotFound
		}
		writeAPIError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "record": rec})
}

func (s *Server) handleAPIPutVaultRecord(w http.ResponseWriter, r *http.Request) {
	peer, ok := peerFromContext(r.Context())
	if !ok {
		writeAPIError(w, http.StatusForbidden, "missing authenticated peer identity")
		return
	}
	var req struct {
		Member      string `json:"member"`
		Path        string `json:"path"`
		ContentType string `json:"content_type"`
		PayloadB64  string `json:"payload_b64"`
		Text        string `json:"text"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, policy.MaxPorchPayloadSize+64*1024)).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, fmt.Sprintf("invalid json: %v", err))
		return
	}
	member := strings.TrimSpace(req.Member)
	if member == "" {
		member = peer.MemberID
	}
	recPath := strings.TrimSpace(req.Path)
	if recPath == "" {
		writeAPIError(w, http.StatusBadRequest, "path is required")
		return
	}

	isCustodianAccess := member != peer.MemberID && s.pol.IsCustodian(peer.MemberID, member)
	if !isCustodianAccess {
		if err := s.validatePeerPathLease(peer, member+"/"+recPath, false); err != nil {
			writeAPIError(w, http.StatusForbidden, err.Error())
			return
		}
	}

	var payload []byte
	if req.PayloadB64 != "" {
		var err error
		payload, err = base64.StdEncoding.DecodeString(req.PayloadB64)
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, fmt.Sprintf("invalid base64 payload: %v", err))
			return
		}
	} else {
		payload = []byte(req.Text)
		if req.ContentType == "" {
			req.ContentType = "text/plain; charset=utf-8"
		}
	}

	if err := s.vault.PutRecord(r.Context(), peer.MemberID, member, recPath, req.ContentType, payload); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, policy.ErrAccessDenied) {
			status = http.StatusForbidden
		}
		writeAPIError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "member": member, "path": recPath, "size_bytes": len(payload)})
}

func (s *Server) handleAPIGetSharedRecord(w http.ResponseWriter, r *http.Request) {
	peer, ok := peerFromContext(r.Context())
	if !ok {
		writeAPIError(w, http.StatusForbidden, "missing authenticated peer identity")
		return
	}
	vaultID := strings.TrimSpace(r.URL.Query().Get("vault"))
	if vaultID == "" {
		vaultID = "family_archive"
	}
	recPath := strings.TrimSpace(r.URL.Query().Get("path"))
	wantExport := r.URL.Query().Get("export") == "true"

	s.policyMu.RLock()
	vcfg, exists := s.pol.GetSharedVault(vaultID)
	s.policyMu.RUnlock()
	if !exists {
		writeAPIError(w, http.StatusNotFound, "shared vault not found")
		return
	}
	if wantExport && (vcfg.LocalOnly || !peer.CanExport) {
		writeAPIError(w, http.StatusForbidden, "export prohibited for local_only shared vault or device lease")
		return
	}

	if recPath == "" {
		records, err := s.vault.ListSharedRecords(r.Context(), peer.MemberID, vaultID, r.URL.Query().Get("prefix"))
		if err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, policy.ErrAccessDenied) {
				status = http.StatusForbidden
			}
			writeAPIError(w, status, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "vault": vaultID, "local_only": vcfg.LocalOnly, "records": records})
		return
	}

	if err := s.validatePeerPathLease(peer, vaultID+"/"+recPath, wantExport); err != nil {
		writeAPIError(w, http.StatusForbidden, err.Error())
		return
	}

	rec, err := s.vault.GetSharedRecord(r.Context(), peer.MemberID, vaultID, recPath)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, policy.ErrAccessDenied) {
			status = http.StatusForbidden
		} else if errors.Is(err, vault.ErrRecordNotFound) {
			status = http.StatusNotFound
		}
		writeAPIError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "vault": vaultID, "local_only": vcfg.LocalOnly, "record": rec})
}

func (s *Server) handleAPIPutSharedRecord(w http.ResponseWriter, r *http.Request) {
	peer, ok := peerFromContext(r.Context())
	if !ok {
		writeAPIError(w, http.StatusForbidden, "missing authenticated peer identity")
		return
	}
	var req struct {
		Vault       string `json:"vault"`
		Path        string `json:"path"`
		ContentType string `json:"content_type"`
		PayloadB64  string `json:"payload_b64"`
		Text        string `json:"text"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, policy.MaxPorchPayloadSize+64*1024)).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, fmt.Sprintf("invalid json: %v", err))
		return
	}
	vaultID := strings.TrimSpace(req.Vault)
	if vaultID == "" {
		vaultID = "family_archive"
	}
	recPath := strings.TrimSpace(req.Path)
	if recPath == "" {
		writeAPIError(w, http.StatusBadRequest, "path is required")
		return
	}
	if err := s.validatePeerPathLease(peer, vaultID+"/"+recPath, false); err != nil {
		writeAPIError(w, http.StatusForbidden, err.Error())
		return
	}

	var payload []byte
	if req.PayloadB64 != "" {
		var err error
		payload, err = base64.StdEncoding.DecodeString(req.PayloadB64)
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, fmt.Sprintf("invalid base64 payload: %v", err))
			return
		}
	} else {
		payload = []byte(req.Text)
		if req.ContentType == "" {
			req.ContentType = "text/plain; charset=utf-8"
		}
	}

	if err := s.vault.PutSharedRecord(r.Context(), peer.MemberID, vaultID, recPath, req.ContentType, payload); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, policy.ErrAccessDenied) {
			status = http.StatusForbidden
		}
		writeAPIError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "vault": vaultID, "path": recPath, "size_bytes": len(payload)})
}

// --- Per-Member Encrypted Blob Store Endpoints ---

func (s *Server) handleAPIListBlobs(w http.ResponseWriter, r *http.Request) {
	peer, ok := peerFromContext(r.Context())
	if !ok {
		writeAPIError(w, http.StatusForbidden, "missing authenticated peer identity")
		return
	}
	member := strings.TrimSpace(r.URL.Query().Get("member"))
	if member == "" {
		member = peer.MemberID
	}
	prefix := strings.TrimSpace(r.URL.Query().Get("prefix"))

	blobs, err := s.vault.ListBlobs(r.Context(), peer.MemberID, member, prefix)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, policy.ErrAccessDenied) {
			status = http.StatusForbidden
		} else if errors.Is(err, vault.ErrVaultNotFound) {
			status = http.StatusNotFound
		}
		writeAPIError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "member": member, "blobs": blobs})
}

func (s *Server) handleAPIPutBlob(w http.ResponseWriter, r *http.Request) {
	peer, ok := peerFromContext(r.Context())
	if !ok {
		writeAPIError(w, http.StatusForbidden, "missing authenticated peer identity")
		return
	}
	member := strings.TrimSpace(r.URL.Query().Get("member"))
	if member == "" {
		member = peer.MemberID
	}
	blobPath := strings.TrimSpace(r.URL.Query().Get("path"))
	if blobPath == "" {
		writeAPIError(w, http.StatusBadRequest, "path query parameter is required")
		return
	}

	isCustodianAccess := member != peer.MemberID && s.pol.IsCustodian(peer.MemberID, member)
	if !isCustodianAccess {
		if err := s.validatePeerPathLease(peer, member+"/"+blobPath, false); err != nil {
			writeAPIError(w, http.StatusForbidden, err.Error())
			return
		}
	}

	raw, err := io.ReadAll(io.LimitReader(r.Body, vault.MaxBlobSize+1))
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, fmt.Sprintf("read blob body: %v", err))
		return
	}
	if int64(len(raw)) > vault.MaxBlobSize {
		writeAPIError(w, http.StatusRequestEntityTooLarge, vault.ErrBlobTooLarge.Error())
		return
	}

	meta, err := s.vault.PutBlob(r.Context(), peer.MemberID, member, blobPath, r.Header.Get("Content-Type"), raw)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, policy.ErrAccessDenied) {
			status = http.StatusForbidden
		}
		writeAPIError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "blob": meta})
}

func (s *Server) handleAPIGetBlob(w http.ResponseWriter, r *http.Request) {
	peer, ok := peerFromContext(r.Context())
	if !ok {
		writeAPIError(w, http.StatusForbidden, "missing authenticated peer identity")
		return
	}
	member := strings.TrimSpace(r.URL.Query().Get("member"))
	if member == "" {
		member = peer.MemberID
	}
	blobPath := strings.TrimSpace(r.URL.Query().Get("path"))
	if blobPath == "" {
		writeAPIError(w, http.StatusBadRequest, "path query parameter is required")
		return
	}
	wantExport := r.URL.Query().Get("export") == "true"

	isCustodianAccess := member != peer.MemberID && s.pol.IsCustodian(peer.MemberID, member)
	if !isCustodianAccess {
		if err := s.validatePeerPathLease(peer, member+"/"+blobPath, wantExport); err != nil {
			writeAPIError(w, http.StatusForbidden, err.Error())
			return
		}
	} else if wantExport && !peer.CanExport {
		writeAPIError(w, http.StatusForbidden, policy.ErrExportDisallowed.Error())
		return
	}

	meta, plain, err := s.vault.GetBlob(r.Context(), peer.MemberID, member, blobPath)
	if err != nil {
		status := http.StatusInternalServerError
		switch {
		case errors.Is(err, policy.ErrAccessDenied):
			status = http.StatusForbidden
		case errors.Is(err, vault.ErrBlobNotFound), errors.Is(err, vault.ErrVaultNotFound):
			status = http.StatusNotFound
		}
		writeAPIError(w, status, err.Error())
		return
	}
	w.Header().Set("Content-Type", meta.ContentType)
	w.Header().Set("X-Oikos-Blob-Hash", meta.BlobHash)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(plain)
}

func (s *Server) handleAPIDeleteBlob(w http.ResponseWriter, r *http.Request) {
	peer, ok := peerFromContext(r.Context())
	if !ok {
		writeAPIError(w, http.StatusForbidden, "missing authenticated peer identity")
		return
	}
	member := strings.TrimSpace(r.URL.Query().Get("member"))
	if member == "" {
		member = peer.MemberID
	}
	blobPath := strings.TrimSpace(r.URL.Query().Get("path"))
	if blobPath == "" {
		writeAPIError(w, http.StatusBadRequest, "path query parameter is required")
		return
	}

	isCustodianAccess := member != peer.MemberID && s.pol.IsCustodian(peer.MemberID, member)
	if !isCustodianAccess {
		if err := s.validatePeerPathLease(peer, member+"/"+blobPath, false); err != nil {
			writeAPIError(w, http.StatusForbidden, err.Error())
			return
		}
	}

	if err := s.vault.DeleteBlob(r.Context(), peer.MemberID, member, blobPath); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, policy.ErrAccessDenied) {
			status = http.StatusForbidden
		} else if errors.Is(err, vault.ErrBlobNotFound) {
			status = http.StatusNotFound
		}
		writeAPIError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": member + "/" + blobPath})
}

// --- Hierarchical Active-Authority Full Settings & Policy Endpoints ---

// requireActiveAuthorityKey enforces that household policy mutations are performed ONLY by
// the currently active authority's Ed25519 key (e.g. adult1.key — or acting Rank 2/3 key during
// failover), never by a phone/PWA device key unless carrying a valid SignedPolicyMutation signed
// by the active authority's key.
func (s *Server) requireActiveAuthorityKey(peer peerIdentity, signedMut *policy.SignedPolicyMutation) (identity.ActiveAuthority, error) {
	active, err := s.resolver.CanPerformAuthorityAction(peer.MemberID, s.nowFn())
	if err != nil {
		return active, err
	}
	if peer.IsAuthorityKey {
		return active, nil
	}
	if signedMut != nil {
		if err := policy.VerifyPolicyMutation(signedMut, active.Member.PublicKey); err == nil {
			return active, nil
		}
		return active, fmt.Errorf("invalid authority signature for %s", active.Member.MemberID)
	}
	return active, fmt.Errorf("policy settings require the active authority key (%s.key), not a device key", active.Member.MemberID)
}

func (s *Server) handleAPIGetPolicy(w http.ResponseWriter, r *http.Request) {
	s.policyMu.RLock()
	polCopy := *s.pol
	s.policyMu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"policy": polCopy,
	})
}

func (s *Server) handleAPIUpdateHouse(w http.ResponseWriter, r *http.Request) {
	peer, ok := peerFromContext(r.Context())
	if !ok {
		writeAPIError(w, http.StatusForbidden, "missing authenticated peer identity")
		return
	}
	if _, err := s.requireActiveAuthorityKey(peer, nil); err != nil {
		writeAPIError(w, http.StatusForbidden, err.Error())
		return
	}

	var req struct {
		Name          string   `json:"name"`
		ALPN          string   `json:"alpn"`
		Relays        []string `json:"relays"`
		FailoverHours int      `json:"failover_hours"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, fmt.Sprintf("invalid json: %v", err))
		return
	}

	var cleanRelays []string
	for _, raw := range req.Relays {
		if v := strings.TrimSpace(raw); v != "" {
			cleanRelays = append(cleanRelays, v)
		}
	}

	s.policyMu.Lock()
	if strings.TrimSpace(req.Name) != "" {
		s.pol.House.Name = strings.TrimSpace(req.Name)
	}
	if strings.TrimSpace(req.ALPN) != "" {
		s.pol.House.ALPN = strings.TrimSpace(req.ALPN)
	}
	s.pol.House.Relays = cleanRelays
	if req.FailoverHours >= 0 {
		s.pol.Authority.FailoverHours = req.FailoverHours
		s.resolver.SetFailoverHours(req.FailoverHours)
	}
	if s.policyPath != "" {
		_ = policy.Save(s.policyPath, s.pol)
	}
	house := s.pol.House
	failover := s.pol.Authority.FailoverHours
	s.policyMu.Unlock()

	_, _ = s.vault.AppendLog(r.Context(), peer.MemberID, peer.MemberID, "policy_house_updated", house.Name, map[string]any{
		"name":           house.Name,
		"alpn":           house.ALPN,
		"relays":         house.Relays,
		"failover_hours": failover,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"house":          house,
		"failover_hours": failover,
		"note":           "House settings persisted; relay/ALPN changes take full effect on next restart.",
	})
}

func (s *Server) handleAPIUpdateAuthority(w http.ResponseWriter, r *http.Request) {
	peer, ok := peerFromContext(r.Context())
	if !ok {
		writeAPIError(w, http.StatusForbidden, "missing authenticated peer identity")
		return
	}
	now := s.nowFn()
	if _, err := s.requireActiveAuthorityKey(peer, nil); err != nil {
		writeAPIError(w, http.StatusForbidden, err.Error())
		return
	}

	var req struct {
		FailoverHours int                           `json:"failover_hours"`
		Chain         []policy.AuthorityChainConfig `json:"chain"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, fmt.Sprintf("invalid json: %v", err))
		return
	}
	if len(req.Chain) == 0 {
		writeAPIError(w, http.StatusBadRequest, "authority chain must contain at least one rank")
		return
	}

	members := make([]identity.AuthorityMember, 0, len(req.Chain))
	for _, c := range req.Chain {
		pub, _ := identity.ParsePublicKey(c.PublicKey)
		members = append(members, identity.AuthorityMember{
			Rank:         c.Rank,
			Role:         strings.TrimSpace(c.Role),
			MemberID:     strings.TrimSpace(c.MemberID),
			PublicKey:    pub,
			PublicKeyStr: strings.TrimSpace(c.PublicKey),
			AwayMode:     c.AwayMode,
		})
	}
	if err := s.resolver.UpdateChain(req.FailoverHours, members, now); err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}

	s.policyMu.Lock()
	s.pol.Authority.FailoverHours = req.FailoverHours
	s.pol.Authority.Chain = req.Chain
	if s.policyPath != "" {
		_ = policy.Save(s.policyPath, s.pol)
	}
	s.policyMu.Unlock()

	_, _ = s.vault.AppendLog(r.Context(), peer.MemberID, peer.MemberID, "policy_authority_updated", "authority.chain", map[string]any{
		"failover_hours": req.FailoverHours,
		"ranks":          len(req.Chain),
	})
	snap, _ := s.resolver.Snapshot(now)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "authority": snap})
}

func (s *Server) handleAPIUpsertMember(w http.ResponseWriter, r *http.Request) {
	peer, ok := peerFromContext(r.Context())
	if !ok {
		writeAPIError(w, http.StatusForbidden, "missing authenticated peer identity")
		return
	}
	if _, err := s.requireActiveAuthorityKey(peer, nil); err != nil {
		writeAPIError(w, http.StatusForbidden, err.Error())
		return
	}

	var req struct {
		MemberID string              `json:"member_id"`
		Config   policy.MemberConfig `json:"config"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, fmt.Sprintf("invalid json: %v", err))
		return
	}
	memberID := strings.TrimSpace(req.MemberID)
	if strings.TrimSpace(req.Config.DBFile) == "" && memberID != "" {
		req.Config.DBFile = fmt.Sprintf("vaults/%s.db", memberID)
	}

	s.policyMu.Lock()
	err := s.pol.UpsertMember(memberID, req.Config)
	if err == nil && s.policyPath != "" {
		_ = policy.Save(s.policyPath, s.pol)
	}
	s.policyMu.Unlock()
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := s.vault.EnsureMemberVault(memberID, req.Config.DBFile); err != nil {
		writeAPIError(w, http.StatusInternalServerError, err.Error())
		return
	}

	_, _ = s.vault.AppendLog(r.Context(), peer.MemberID, peer.MemberID, "policy_member_updated", memberID, map[string]any{
		"db_file":                req.Config.DBFile,
		"custodians":             req.Config.Custodians,
		"accountability_readers": req.Config.AccountabilityReaders,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "member_id": memberID, "config": req.Config})
}

func (s *Server) handleAPIRemoveMember(w http.ResponseWriter, r *http.Request) {
	peer, ok := peerFromContext(r.Context())
	if !ok {
		writeAPIError(w, http.StatusForbidden, "missing authenticated peer identity")
		return
	}
	if _, err := s.requireActiveAuthorityKey(peer, nil); err != nil {
		writeAPIError(w, http.StatusForbidden, err.Error())
		return
	}
	memberID := strings.TrimSpace(r.URL.Query().Get("id"))
	if memberID == "" {
		writeAPIError(w, http.StatusBadRequest, "id query parameter is required")
		return
	}

	s.policyMu.Lock()
	err := s.pol.RemoveMember(memberID)
	if err == nil && s.policyPath != "" {
		_ = policy.Save(s.policyPath, s.pol)
	}
	s.policyMu.Unlock()
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	_, _ = s.vault.AppendLog(r.Context(), peer.MemberID, peer.MemberID, "policy_member_removed", memberID, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "removed": memberID})
}

func (s *Server) handleAPIUpsertVault(w http.ResponseWriter, r *http.Request) {
	peer, ok := peerFromContext(r.Context())
	if !ok {
		writeAPIError(w, http.StatusForbidden, "missing authenticated peer identity")
		return
	}
	if _, err := s.requireActiveAuthorityKey(peer, nil); err != nil {
		writeAPIError(w, http.StatusForbidden, err.Error())
		return
	}

	var req struct {
		VaultID string             `json:"vault_id"`
		Config  policy.VaultConfig `json:"config"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, fmt.Sprintf("invalid json: %v", err))
		return
	}
	vaultID := strings.TrimSpace(req.VaultID)
	if strings.TrimSpace(req.Config.DBFile) == "" && vaultID != "" {
		req.Config.DBFile = fmt.Sprintf("vaults/%s.db", vaultID)
	}

	s.policyMu.Lock()
	err := s.pol.UpsertSharedVault(vaultID, req.Config)
	if err == nil && s.policyPath != "" {
		_ = policy.Save(s.policyPath, s.pol)
	}
	s.policyMu.Unlock()
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := s.vault.EnsureSharedVault(vaultID, req.Config.DBFile); err != nil {
		writeAPIError(w, http.StatusInternalServerError, err.Error())
		return
	}

	_, _ = s.vault.AppendLog(r.Context(), peer.MemberID, peer.MemberID, "policy_vault_updated", vaultID, map[string]any{
		"db_file":    req.Config.DBFile,
		"local_only": req.Config.LocalOnly,
		"readers":    req.Config.Readers,
		"writers":    req.Config.Writers,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "vault_id": vaultID, "config": req.Config})
}

func (s *Server) handleAPIRemoveVault(w http.ResponseWriter, r *http.Request) {
	peer, ok := peerFromContext(r.Context())
	if !ok {
		writeAPIError(w, http.StatusForbidden, "missing authenticated peer identity")
		return
	}
	if _, err := s.requireActiveAuthorityKey(peer, nil); err != nil {
		writeAPIError(w, http.StatusForbidden, err.Error())
		return
	}
	vaultID := strings.TrimSpace(r.URL.Query().Get("id"))
	if vaultID == "" {
		writeAPIError(w, http.StatusBadRequest, "id query parameter is required")
		return
	}
	s.policyMu.Lock()
	removed := s.pol.RemoveSharedVault(vaultID)
	if removed && s.policyPath != "" {
		_ = policy.Save(s.policyPath, s.pol)
	}
	s.policyMu.Unlock()
	if !removed {
		writeAPIError(w, http.StatusNotFound, "shared vault not found")
		return
	}
	_, _ = s.vault.AppendLog(r.Context(), peer.MemberID, peer.MemberID, "policy_vault_removed", vaultID, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "removed": vaultID})
}

func (s *Server) handleAPIUpsertCommunity(w http.ResponseWriter, r *http.Request) {
	peer, ok := peerFromContext(r.Context())
	if !ok {
		writeAPIError(w, http.StatusForbidden, "missing authenticated peer identity")
		return
	}
	if _, err := s.requireActiveAuthorityKey(peer, nil); err != nil {
		writeAPIError(w, http.StatusForbidden, err.Error())
		return
	}
	var req struct {
		Community policy.CommunityConfig `json:"community"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, fmt.Sprintf("invalid json: %v", err))
		return
	}
	s.policyMu.Lock()
	err := s.pol.AddOrUpdateCommunity(req.Community)
	if err == nil && s.policyPath != "" {
		_ = policy.Save(s.policyPath, s.pol)
	}
	s.policyMu.Unlock()
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	_, _ = s.vault.AppendLog(r.Context(), peer.MemberID, peer.MemberID, "policy_community_updated", req.Community.Name, map[string]any{
		"endpoint_id":     req.Community.EndpointID,
		"relay_url":       req.Community.RelayURL,
		"allowed_members": req.Community.AllowedMembers,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "community": req.Community})
}

func (s *Server) handleAPIRemoveCommunity(w http.ResponseWriter, r *http.Request) {
	peer, ok := peerFromContext(r.Context())
	if !ok {
		writeAPIError(w, http.StatusForbidden, "missing authenticated peer identity")
		return
	}
	if _, err := s.requireActiveAuthorityKey(peer, nil); err != nil {
		writeAPIError(w, http.StatusForbidden, err.Error())
		return
	}
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if name == "" {
		writeAPIError(w, http.StatusBadRequest, "name query parameter is required")
		return
	}
	s.policyMu.Lock()
	removed := s.pol.RemoveCommunity(name)
	if removed && s.policyPath != "" {
		_ = policy.Save(s.policyPath, s.pol)
	}
	s.policyMu.Unlock()
	if !removed {
		writeAPIError(w, http.StatusNotFound, "community not found")
		return
	}
	_, _ = s.vault.AppendLog(r.Context(), peer.MemberID, peer.MemberID, "policy_community_removed", name, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "removed": name})
}

func (s *Server) handleAPIUpsertBridge(w http.ResponseWriter, r *http.Request) {
	peer, ok := peerFromContext(r.Context())
	if !ok {
		writeAPIError(w, http.StatusForbidden, "missing authenticated peer identity")
		return
	}
	if _, err := s.requireActiveAuthorityKey(peer, nil); err != nil {
		writeAPIError(w, http.StatusForbidden, err.Error())
		return
	}
	var req struct {
		Bridge policy.BridgeConfig `json:"bridge"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, fmt.Sprintf("invalid json: %v", err))
		return
	}
	s.policyMu.Lock()
	err := s.pol.AddOrUpdateBridge(req.Bridge)
	if err == nil && s.policyPath != "" {
		_ = policy.Save(s.policyPath, s.pol)
	}
	s.policyMu.Unlock()
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	_, _ = s.vault.AppendLog(r.Context(), peer.MemberID, peer.MemberID, "policy_bridge_updated", req.Bridge.Name, map[string]any{
		"kind":      req.Bridge.Kind,
		"url":       req.Bridge.URL,
		"recipient": req.Bridge.Recipient,
		"enabled":   req.Bridge.Enabled,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "bridge": req.Bridge})
}

func (s *Server) handleAPIRemoveBridge(w http.ResponseWriter, r *http.Request) {
	peer, ok := peerFromContext(r.Context())
	if !ok {
		writeAPIError(w, http.StatusForbidden, "missing authenticated peer identity")
		return
	}
	if _, err := s.requireActiveAuthorityKey(peer, nil); err != nil {
		writeAPIError(w, http.StatusForbidden, err.Error())
		return
	}
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if name == "" {
		writeAPIError(w, http.StatusBadRequest, "name query parameter is required")
		return
	}
	s.policyMu.Lock()
	removed := s.pol.RemoveBridge(name)
	if removed && s.policyPath != "" {
		_ = policy.Save(s.policyPath, s.pol)
	}
	s.policyMu.Unlock()
	if !removed {
		writeAPIError(w, http.StatusNotFound, "bridge not found")
		return
	}
	_, _ = s.vault.AppendLog(r.Context(), peer.MemberID, peer.MemberID, "policy_bridge_removed", name, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "removed": name})
}

func (s *Server) handleAPIUpsertDevice(w http.ResponseWriter, r *http.Request) {
	peer, ok := peerFromContext(r.Context())
	if !ok {
		writeAPIError(w, http.StatusForbidden, "missing authenticated peer identity")
		return
	}
	var req struct {
		Device         policy.DeviceConfig          `json:"device"`
		SignedMutation *policy.SignedPolicyMutation `json:"signed_mutation,omitempty"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, fmt.Sprintf("invalid json: %v", err))
		return
	}
	if _, err := s.requireActiveAuthorityKey(peer, req.SignedMutation); err != nil {
		writeAPIError(w, http.StatusForbidden, err.Error())
		return
	}

	s.policyMu.Lock()
	err := s.pol.AddOrUpdateDevice(req.Device)
	if err == nil && s.policyPath != "" {
		_ = policy.Save(s.policyPath, s.pol)
	}
	s.policyMu.Unlock()
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}

	_, _ = s.vault.AppendLog(r.Context(), peer.MemberID, peer.MemberID, "policy_device_updated", req.Device.Name, map[string]any{
		"owner":            req.Device.Owner,
		"lease_ttl_hours":  req.Device.LeaseTTLHours,
		"allowed_prefixes": req.Device.AllowedPrefixes,
		"can_export":       req.Device.CanExport,
		"signed_mutation":  req.SignedMutation != nil,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "device": req.Device})
}

func (s *Server) handleAPIRemoveDevice(w http.ResponseWriter, r *http.Request) {
	peer, ok := peerFromContext(r.Context())
	if !ok {
		writeAPIError(w, http.StatusForbidden, "missing authenticated peer identity")
		return
	}
	if _, err := s.requireActiveAuthorityKey(peer, nil); err != nil {
		writeAPIError(w, http.StatusForbidden, err.Error())
		return
	}

	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if name == "" {
		writeAPIError(w, http.StatusBadRequest, "name query parameter is required")
		return
	}

	s.policyMu.Lock()
	removed := s.pol.RemoveDevice(name)
	if removed && s.policyPath != "" {
		_ = policy.Save(s.policyPath, s.pol)
	}
	s.policyMu.Unlock()
	if !removed {
		writeAPIError(w, http.StatusNotFound, "device not found")
		return
	}

	_, _ = s.vault.AppendLog(r.Context(), peer.MemberID, peer.MemberID, "policy_device_revoked", name, map[string]any{
		"revoked_by": peer.MemberID,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "removed": name})
}

func (s *Server) handleAPIListPairing(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"invites": s.pairing.ListActive(s.nowFn()),
	})
}

func (s *Server) handleAPICreatePairing(w http.ResponseWriter, r *http.Request) {
	peer, ok := peerFromContext(r.Context())
	if !ok {
		writeAPIError(w, http.StatusForbidden, "missing authenticated peer identity")
		return
	}
	if _, err := s.requireActiveAuthorityKey(peer, nil); err != nil {
		writeAPIError(w, http.StatusForbidden, err.Error())
		return
	}

	var req struct {
		DeviceName      string   `json:"device_name"`
		Owner           string   `json:"owner"`
		LeaseTTLHours   int      `json:"lease_ttl_hours"`
		AllowedPrefixes []string `json:"allowed_prefixes"`
		CanExport       *bool    `json:"can_export"`
		TTLMinutes      int      `json:"ttl_minutes"`
		PWABaseURL      string   `json:"pwa_base_url"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, fmt.Sprintf("invalid json: %v", err))
		return
	}

	owner := strings.TrimSpace(req.Owner)
	s.policyMu.RLock()
	validOwner := s.pol.HasMember(owner)
	isChild := s.pol.IsChild(owner)
	relays := append([]string(nil), s.pol.House.Relays...)
	s.policyMu.RUnlock()
	if !validOwner {
		writeAPIError(w, http.StatusBadRequest, fmt.Sprintf("unknown household member %q", owner))
		return
	}

	canExport := !isChild
	if req.CanExport != nil {
		canExport = *req.CanExport
	}
	ttlHours := req.LeaseTTLHours
	if ttlHours <= 0 {
		if isChild {
			ttlHours = 24
		} else {
			ttlHours = 72
		}
	}
	prefixes := req.AllowedPrefixes
	if len(prefixes) == 0 {
		if isChild {
			prefixes = []string{owner + "/saves/", owner + "/drawings/"}
		} else {
			prefixes = []string{owner + "/", "family_archive/"}
		}
	}
	ttl := 15 * time.Minute
	if req.TTLMinutes > 0 && req.TTLMinutes <= 120 {
		ttl = time.Duration(req.TTLMinutes) * time.Minute
	}

	inv, err := s.pairing.Create(PairingInvite{
		DeviceName:      strings.TrimSpace(req.DeviceName),
		Owner:           owner,
		LeaseTTLHours:   ttlHours,
		AllowedPrefixes: prefixes,
		CanExport:       canExport,
		CreatedBy:       peer.MemberID,
	}, ttl, s.nowFn())
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, err.Error())
		return
	}

	relayHint := "default"
	if len(relays) > 0 && relays[0] != "" {
		relayHint = relays[0]
	}

	baseURL := strings.TrimSpace(req.PWABaseURL)
	if baseURL == "" {
		baseURL = "https://hartroja.github.io/oikos-proto/"
	}
	if !strings.HasSuffix(baseURL, "/") && !strings.Contains(baseURL, "?") {
		baseURL += "/"
	}
	q := url.Values{}
	q.Set("pair", inv.Code)
	q.Set("peer", s.EndpointID())
	if relayHint != "" {
		q.Set("relay", relayHint)
	}
	inviteURL := baseURL + "?" + q.Encode()
	qrSVG, _ := EncodeQRSVG(inviteURL)

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"invite":      inv,
		"ticket":      s.Ticket(),
		"endpoint_id": s.EndpointID(),
		"relay_hint":  relayHint,
		"invite_url":  inviteURL,
		"qr_svg":      qrSVG,
	})
}

func (s *Server) derivePairwiseCommunityKey(memberID string, communityPub ed25519.PublicKey) *identity.KeyPair {
	h := sha256.New()
	h.Write([]byte("oikos-pairwise-community/v0.1"))
	h.Write([]byte{0x00})
	h.Write(s.nodeKey.Seed())
	h.Write([]byte{0x00})
	h.Write([]byte(memberID))
	h.Write([]byte{0x00})
	h.Write(communityPub)
	seed := h.Sum(nil)
	kp, _ := identity.KeyPairFromSeed(seed[:ed25519.SeedSize])
	return kp
}

func (s *Server) handleAPICommunitySend(w http.ResponseWriter, r *http.Request) {
	peer, ok := peerFromContext(r.Context())
	if !ok {
		writeAPIError(w, http.StatusForbidden, "missing authenticated peer identity")
		return
	}
	var req struct {
		CommunityEndpointID string `json:"community_endpoint_id"`
		Recipient           string `json:"recipient,omitempty"`
		MailboxToken        string `json:"mailbox_token,omitempty"`
		DirectAddr          string `json:"direct_addr,omitempty"`
		DisableRelay        bool   `json:"disable_relay,omitempty"`
		Subject             string `json:"subject"`
		Body                string `json:"body"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024)).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, fmt.Sprintf("invalid json: %v", err))
		return
	}
	pub, err := identity.ParsePublicKey(req.CommunityEndpointID)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, fmt.Sprintf("invalid community_endpoint_id: %v", err))
		return
	}

	s.policyMu.RLock()
	comm, allowed := s.pol.IsCommunityAllowed(peer.MemberID, pub)
	s.policyMu.RUnlock()
	if !allowed {
		writeAPIError(w, http.StatusForbidden, "fail-closed: community endpoint is not allowlisted for this member")
		return
	}

	// Derive a pairwise revocable Ed25519 identity isolated to (member, community) so external
	// communities cannot correlate household members across separate communities.
	pairwiseKP := s.derivePairwiseCommunityKey(peer.MemberID, pub)

	var remoteResp *PorchMailResponse
	if strings.TrimSpace(req.MailboxToken) != "" {
		recipient := strings.TrimSpace(req.Recipient)
		if recipient == "" {
			recipient = "inbox"
		}
		var relays, directAddrs []string
		if !req.DisableRelay && strings.TrimSpace(comm.RelayURL) != "" {
			relays = []string{strings.TrimSpace(comm.RelayURL)}
		}
		if strings.TrimSpace(req.DirectAddr) != "" {
			directAddrs = []string{strings.TrimSpace(req.DirectAddr)}
		}

		dialCtx, dialCancel := context.WithTimeout(r.Context(), 20*time.Second)
		client, derr := Dial(dialCtx, ClientConfig{
			PrivateKey:   pairwiseKP.PrivateKey,
			PeerTarget:   hex.EncodeToString(pub),
			ALPN:         s.alpn,
			RelayURLs:    relays,
			DirectAddrs:  directAddrs,
			DisableRelay: req.DisableRelay,
		})
		if derr != nil {
			dialCancel()
			writeAPIError(w, http.StatusBadGateway, fmt.Sprintf("dial community %s failed: %v", comm.Name, derr))
			return
		}
		remoteResp, err = client.DropPorchMail(dialCtx, PorchMailRequest{
			Token:     strings.TrimSpace(req.MailboxToken),
			Recipient: recipient,
			Subject:   strings.TrimSpace(req.Subject),
			Body:      []byte(req.Body),
		})
		_ = client.Close()
		dialCancel()
		if err != nil {
			writeAPIError(w, http.StatusBadGateway, fmt.Sprintf("community drop failed: %v", err))
			return
		}
	}

	details := map[string]any{
		"community_endpoint_id": comm.EndpointID,
		"pairwise_endpoint_id":  pairwiseKP.PublicHex(),
		"relay_url":             comm.RelayURL,
		"subject":               strings.TrimSpace(req.Subject),
		"size_bytes":            len(req.Body),
		"delivered_remote":      remoteResp != nil,
	}
	if remoteResp != nil {
		details["remote_envelope_id"] = remoteResp.EnvelopeID
		details["remote_status"] = remoteResp.Status
	}

	entry, err := s.vault.AppendLog(r.Context(), peer.MemberID, peer.MemberID, "community_message_sent", comm.Name, details)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                   true,
		"community":            comm.Name,
		"pairwise_endpoint_id": pairwiseKP.PublicHex(),
		"remote_delivery":      remoteResp,
		"log_seq":              entry.Seq,
		"log_hash":             entry.EntryHash,
	})
}
