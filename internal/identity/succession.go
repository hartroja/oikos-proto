package identity

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	RecoverySuccessionDomain   = "oikos-recovery-succession/v0.1"
	DefaultSuccessionVetoHours = 72

	SuccessionStatusNone           = "none"
	SuccessionStatusAwaitingCosign = "awaiting_cosign"
	SuccessionStatusPendingVeto    = "pending_veto"
	SuccessionStatusFinalized      = "finalized"
	SuccessionStatusVetoed         = "vetoed"
)

var (
	ErrSuccessionNotAllowed  = errors.New("identity: permanent succession not permitted in current authority state")
	ErrSuccessionNotPending  = errors.New("identity: no pending permanent succession")
	ErrSuccessionVetoActive  = errors.New("identity: succession veto window has not elapsed yet")
	ErrRecoveryKeyNotSet     = errors.New("identity: no offline recovery_public_key configured")
	ErrRecoverySignatureBad  = errors.New("identity: invalid offline recovery key signature")
)

// SuccessionState tracks an active or completed permanent succession ("kill switch") workflow.
// Persisted in authority_state.db so the veto countdown survives server/container reboots.
type SuccessionState struct {
	Status          string    `json:"status"`
	DepartedMember  string    `json:"departed_member,omitempty"`
	NewPrimary      string    `json:"new_primary,omitempty"`
	InitiatedBy     string    `json:"initiated_by,omitempty"`
	CoSignedBy      string    `json:"co_signed_by,omitempty"`
	Reason          string    `json:"reason,omitempty"`
	InitiatedAt     time.Time `json:"initiated_at,omitempty"`
	ExecutableAfter time.Time `json:"executable_after,omitempty"`
	UpdatedAt       time.Time `json:"updated_at,omitempty"`
}

// SuccessionStateStore is optionally implemented by AuthorityStateStore to persist kill-switch state.
type SuccessionStateStore interface {
	LoadSuccession() (*SuccessionState, error)
	SaveSuccession(st SuccessionState) error
}

// RecoveryCertificate is signed offline by the household's recovery.key (kept in a physical safe/estate binder)
// to execute immediate permanent succession (0-hour wait) if Rank 1 passes away.
type RecoveryCertificate struct {
	DepartedMember string `json:"departed_member"`
	NewPrimary     string `json:"new_primary"`
	Reason         string `json:"reason"`
	IssuedAt       string `json:"issued_at"`
	Signature      string `json:"signature"`
}

type recoveryCertPayload struct {
	DepartedMember string `json:"departed_member"`
	NewPrimary     string `json:"new_primary"`
	Reason         string `json:"reason"`
	IssuedAt       string `json:"issued_at"`
}

// SignRecoveryCertificate signs an immediate permanent succession certificate using the offline recovery.key.
func SignRecoveryCertificate(recoveryPriv ed25519.PrivateKey, departedMember, newPrimary, reason string, now time.Time) (*RecoveryCertificate, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	cert := &RecoveryCertificate{
		DepartedMember: strings.TrimSpace(departedMember),
		NewPrimary:     strings.TrimSpace(newPrimary),
		Reason:         strings.TrimSpace(reason),
		IssuedAt:       now.UTC().Format(time.RFC3339Nano),
	}
	sig, err := SignCanonicalHex(recoveryPriv, RecoverySuccessionDomain, recoveryCertPayload{
		DepartedMember: cert.DepartedMember,
		NewPrimary:     cert.NewPrimary,
		Reason:         cert.Reason,
		IssuedAt:       cert.IssuedAt,
	})
	if err != nil {
		return nil, err
	}
	cert.Signature = sig
	return cert, nil
}

// VerifyRecoveryCertificate verifies a RecoveryCertificate against the policy's recovery_public_key.
func VerifyRecoveryCertificate(cert *RecoveryCertificate, recoveryPub ed25519.PublicKey) error {
	if len(recoveryPub) != ed25519.PublicKeySize {
		return ErrRecoveryKeyNotSet
	}
	if cert == nil || cert.DepartedMember == "" || cert.NewPrimary == "" || cert.Signature == "" {
		return ErrRecoverySignatureBad
	}
	if err := VerifyCanonicalHex(recoveryPub, RecoverySuccessionDomain, recoveryCertPayload{
		DepartedMember: cert.DepartedMember,
		NewPrimary:     cert.NewPrimary,
		Reason:         cert.Reason,
		IssuedAt:       cert.IssuedAt,
	}, cert.Signature); err != nil {
		return fmt.Errorf("%w: %v", ErrRecoverySignatureBad, err)
	}
	return nil
}

// GetSuccessionState returns the current kill-switch / permanent succession state.
func (r *AuthorityResolver) GetSuccessionState() SuccessionState {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.succession.Status == "" {
		return SuccessionState{Status: SuccessionStatusNone}
	}
	return r.succession
}

func (r *AuthorityResolver) persistSuccessionLocked() error {
	if r.store == nil {
		return nil
	}
	if ss, ok := r.store.(SuccessionStateStore); ok {
		return ss.SaveSuccession(r.succession)
	}
	return nil
}

// InitiateSuccession starts the permanent succession ("kill switch") workflow to permanently
// replace Rank 1 (e.g. if adult1 has passed away).
//
// Two safe paths are enforced:
//  1. If Rank 1 has already exceeded failover_hours (dead-man timeout), the currently active
//     acting authority (Rank 2, or Rank 3 if Rank 2 is also unavailable) starts the veto
//     countdown immediately (Status = "pending_veto").
//  2. If Rank 1 has NOT yet timed out, Rank 2 may still file an emergency petition, which
//     enters Status = "awaiting_cosign" and REQUIRES Rank 3's authority key to co-sign before
//     the veto countdown even begins (preventing a unilateral coup by Rank 2).
func (r *AuthorityResolver) InitiateSuccession(actorMemberID, reason string, vetoHours int, now time.Time) (SuccessionState, error) {
	if vetoHours <= 0 {
		vetoHours = DefaultSuccessionVetoHours
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if len(r.chain) < 2 {
		return SuccessionState{}, fmt.Errorf("%w: authority chain needs at least 2 ranks", ErrSuccessionNotAllowed)
	}
	rank1 := r.chain[0]
	actor, ok := r.getMemberLocked(actorMemberID)
	if !ok || actor.Rank < 2 {
		return SuccessionState{}, fmt.Errorf("%w: only a subordinate authority rank (Rank 2 or 3) may initiate succession", ErrSuccessionNotAllowed)
	}

	// Determine next primary candidate (first non-Rank-1 rank that is available, or actor).
	newPrimary := actor.MemberID
	for _, m := range r.chain[1:] {
		if !m.AwayMode && !r.isTimedOutLocked(m.MemberID, now) {
			newPrimary = m.MemberID
			break
		}
	}

	rank1TimedOut := r.isTimedOutLocked(rank1.MemberID, now)
	if rank1TimedOut {
		// Dead-man failover already triggered: acting authority can start veto countdown directly.
		active, err := r.resolveLocked(now)
		if err != nil || active.Member.MemberID != actor.MemberID {
			return SuccessionState{}, fmt.Errorf("%w: actor %s is not the active acting authority", ErrSuccessionNotAllowed, actorMemberID)
		}
		r.succession = SuccessionState{
			Status:          SuccessionStatusPendingVeto,
			DepartedMember:  rank1.MemberID,
			NewPrimary:      newPrimary,
			InitiatedBy:     actor.MemberID,
			Reason:          strings.TrimSpace(reason),
			InitiatedAt:     now,
			ExecutableAfter: now.Add(time.Duration(vetoHours) * time.Hour),
			UpdatedAt:       now,
		}
	} else {
		// Rank 1 has NOT timed out: require 2-of-2 quorum (Rank 2 + Rank 3 co-sign) before starting veto window!
		if len(r.chain) < 3 {
			return SuccessionState{}, fmt.Errorf("%w: Rank 1 (%s) has not exceeded failover_hours and no Rank 3 exists for quorum; wait for dead-man timeout or use offline recovery.key", ErrSuccessionNotAllowed, rank1.MemberID)
		}
		if actor.Rank != 2 {
			return SuccessionState{}, fmt.Errorf("%w: Rank 2 must initiate emergency quorum petition before Rank 3 co-signs", ErrSuccessionNotAllowed)
		}
		r.succession = SuccessionState{
			Status:         SuccessionStatusAwaitingCosign,
			DepartedMember: rank1.MemberID,
			NewPrimary:     newPrimary,
			InitiatedBy:    actor.MemberID,
			Reason:         strings.TrimSpace(reason),
			InitiatedAt:    now,
			UpdatedAt:      now,
		}
	}

	if err := r.persistSuccessionLocked(); err != nil {
		return SuccessionState{}, err
	}
	return r.succession, nil
}

// CoSignSuccession allows Rank 3 (or another distinct subordinate rank) to co-sign a pending
// emergency quorum succession petition, transitioning it to "pending_veto" and starting the
// mandatory veto countdown so Rank 1 can still cancel if alive.
func (r *AuthorityResolver) CoSignSuccession(cosignerMemberID string, vetoHours int, now time.Time) (SuccessionState, error) {
	if vetoHours <= 0 {
		vetoHours = DefaultSuccessionVetoHours
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if r.succession.Status != SuccessionStatusAwaitingCosign {
		return SuccessionState{}, ErrSuccessionNotPending
	}
	cosigner, ok := r.getMemberLocked(cosignerMemberID)
	if !ok || cosigner.Rank < 2 || cosigner.MemberID == r.succession.InitiatedBy || cosigner.MemberID == r.succession.DepartedMember {
		return SuccessionState{}, fmt.Errorf("%w: %s cannot co-sign this succession petition", ErrSuccessionNotAllowed, cosignerMemberID)
	}

	r.succession.Status = SuccessionStatusPendingVeto
	r.succession.CoSignedBy = cosigner.MemberID
	r.succession.ExecutableAfter = now.Add(time.Duration(vetoHours) * time.Hour)
	r.succession.UpdatedAt = now

	if err := r.persistSuccessionLocked(); err != nil {
		return SuccessionState{}, err
	}
	return r.succession, nil
}

// VetoSuccession allows Rank 1 (the departed target) to immediately abort any pending
// kill-switch petition, proving they are alive and resetting their check-in timer.
func (r *AuthorityResolver) VetoSuccession(actorMemberID string, now time.Time) (SuccessionState, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if r.succession.Status != SuccessionStatusAwaitingCosign && r.succession.Status != SuccessionStatusPendingVeto {
		return SuccessionState{}, ErrSuccessionNotPending
	}
	if actorMemberID != r.succession.DepartedMember {
		return SuccessionState{}, fmt.Errorf("%w: only %s may veto this succession", ErrSuccessionNotAllowed, r.succession.DepartedMember)
	}

	r.succession.Status = SuccessionStatusVetoed
	r.succession.UpdatedAt = now
	r.lastCheckIn[actorMemberID] = now
	if r.store != nil {
		for _, m := range r.chain {
			if m.MemberID == actorMemberID {
				_ = r.store.SaveMember(actorMemberID, m.AwayMode, now, actorMemberID)
				break
			}
		}
	}
	if err := r.persistSuccessionLocked(); err != nil {
		return SuccessionState{}, err
	}
	return r.succession, nil
}

// ReadyToFinalizeSuccession validates that a pending kill-switch has cleared its veto window
// and returns the SuccessionState ready to be applied permanently to policy.toml.
func (r *AuthorityResolver) ReadyToFinalizeSuccession(actorMemberID string, now time.Time) (SuccessionState, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	r.mu.RLock()
	defer r.mu.RUnlock()

	if r.succession.Status != SuccessionStatusPendingVeto {
		return SuccessionState{}, ErrSuccessionNotPending
	}
	if actorMemberID != r.succession.NewPrimary && actorMemberID != r.succession.InitiatedBy {
		return SuccessionState{}, fmt.Errorf("%w: only %s may finalize this succession", ErrSuccessionNotAllowed, r.succession.NewPrimary)
	}
	if now.Before(r.succession.ExecutableAfter) {
		remaining := r.succession.ExecutableAfter.Sub(now).Round(time.Minute)
		return r.succession, fmt.Errorf("%w: %s remaining in veto window", ErrSuccessionVetoActive, remaining)
	}
	return r.succession, nil
}

// MarkSuccessionFinalized records permanent succession completion in authority_state.db.
func (r *AuthorityResolver) MarkSuccessionFinalized(departed, newPrimary, actor, reason string, now time.Time) error {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.succession = SuccessionState{
		Status:         SuccessionStatusFinalized,
		DepartedMember: departed,
		NewPrimary:     newPrimary,
		InitiatedBy:    actor,
		Reason:         strings.TrimSpace(reason),
		UpdatedAt:      now,
	}
	return r.persistSuccessionLocked()
}
