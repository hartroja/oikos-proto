package identity

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"
)

var (
	ErrNoActiveAuthority   = errors.New("identity: no active authority available in succession chain")
	ErrUnknownAuthority    = errors.New("identity: member is not in authority chain")
	ErrInsufficientRank    = errors.New("identity: insufficient authority rank for this action")
	ErrDormantFallbackRank = errors.New("identity: emergency fallback rank is dormant while higher ranks are active")
)

// AuthorityStateStore persists runtime away_mode and last_check_in timestamps across node restarts
// so dead-man failover_hours timers survive Raspberry Pi or container reboots.
type AuthorityStateStore interface {
	LoadAll() (map[string]PersistedMemberState, error)
	SaveMember(memberID string, awayMode bool, lastCheckIn time.Time, updatedBy string) error
}

// PersistedMemberState stores durable liveness state for one rank in authority.chain.
type PersistedMemberState struct {
	MemberID    string
	AwayMode    bool
	LastCheckIn time.Time
}

// AuthorityMember represents one rank in the stepped household succession chain
// (Rank 1 primary -> Rank 2 co_custodian -> Rank 3 fallback_adult).
type AuthorityMember struct {
	Rank         int               `json:"rank"`
	Role         string            `json:"role"`
	MemberID     string            `json:"member_id"`
	PublicKey    ed25519.PublicKey `json:"-"`
	PublicKeyStr string            `json:"public_key"`
	AwayMode     bool              `json:"away_mode"`
}

// ActiveAuthority describes the currently resolved operational household authority.
type ActiveAuthority struct {
	Member      AuthorityMember `json:"member"`
	IsActing    bool            `json:"is_acting"`
	Reason      string          `json:"reason"`
	EvaluatedAt time.Time       `json:"evaluated_at"`
}

// AuthoritySnapshot is a thread-safe snapshot of the authority chain state for UI/API inspection.
type AuthoritySnapshot struct {
	FailoverHours int                     `json:"failover_hours"`
	Active        ActiveAuthority         `json:"active"`
	Chain         []AuthorityMemberStatus `json:"chain"`
}

// AuthorityMemberStatus adds runtime liveness details to an AuthorityMember.
type AuthorityMemberStatus struct {
	Rank          int       `json:"rank"`
	Role          string    `json:"role"`
	MemberID      string    `json:"member_id"`
	PublicKey     string    `json:"public_key"`
	AwayMode      bool      `json:"away_mode"`
	LastCheckIn   time.Time `json:"last_check_in"`
	TimedOut      bool      `json:"timed_out"`
	CurrentlyHead bool      `json:"currently_head"`
	Dormant       bool      `json:"dormant"`
}

// AuthorityResolver evaluates stepped authority succession (Rank 1 -> Rank 2 -> Rank 3)
// taking into account explicit away_mode and dead-man failover_hours check-in timers.
type AuthorityResolver struct {
	mu            sync.RWMutex
	failoverHours int
	chain         []AuthorityMember
	lastCheckIn   map[string]time.Time
	store         AuthorityStateStore
	succession    SuccessionState
}

// NewAuthorityResolver creates a resolver sorted by ascending Rank.
// initialNow initializes baseline check-in timestamps so dead-man failover counts from startup.
func NewAuthorityResolver(failoverHours int, chain []AuthorityMember, initialNow time.Time) (*AuthorityResolver, error) {
	if len(chain) == 0 {
		return nil, ErrNoActiveAuthority
	}
	if initialNow.IsZero() {
		initialNow = time.Now().UTC()
	}
	copied := make([]AuthorityMember, len(chain))
	copy(copied, chain)
	sort.Slice(copied, func(i, j int) bool {
		return copied[i].Rank < copied[j].Rank
	})

	seenRank := make(map[int]bool, len(copied))
	seenMember := make(map[string]bool, len(copied))
	checkIns := make(map[string]time.Time, len(copied))
	for i := range copied {
		m := &copied[i]
		if m.Rank <= 0 {
			return nil, fmt.Errorf("identity: invalid authority rank %d for %q", m.Rank, m.MemberID)
		}
		if seenRank[m.Rank] {
			return nil, fmt.Errorf("identity: duplicate authority rank %d", m.Rank)
		}
		seenRank[m.Rank] = true
		if m.MemberID == "" {
			return nil, fmt.Errorf("identity: empty member_id at rank %d", m.Rank)
		}
		if seenMember[m.MemberID] {
			return nil, fmt.Errorf("identity: duplicate authority member_id %q", m.MemberID)
		}
		seenMember[m.MemberID] = true
		if len(m.PublicKey) == 0 && m.PublicKeyStr != "" {
			if pub, err := ParsePublicKey(m.PublicKeyStr); err == nil {
				m.PublicKey = pub
			}
		}
		if len(m.PublicKey) == ed25519.PublicKeySize && m.PublicKeyStr == "" {
			m.PublicKeyStr = FormatPublicKey(m.PublicKey)
		}
		checkIns[m.MemberID] = initialNow.UTC()
	}

	return &AuthorityResolver{
		failoverHours: failoverHours,
		chain:         copied,
		lastCheckIn:   checkIns,
	}, nil
}

// AttachStore attaches a durable AuthorityStateStore, restoring any previously saved
// away_mode flags and last_check_in timestamps (and persisting initial baselines for new ranks).
func (r *AuthorityResolver) AttachStore(store AuthorityStateStore) error {
	if store == nil {
		return nil
	}
	saved, err := store.LoadAll()
	if err != nil {
		return err
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	r.store = store
	if ss, ok := store.(SuccessionStateStore); ok {
		if st, err := ss.LoadSuccession(); err == nil && st != nil {
			r.succession = *st
		}
	}
	for i := range r.chain {
		m := &r.chain[i]
		if st, ok := saved[m.MemberID]; ok {
			m.AwayMode = st.AwayMode
			if !st.LastCheckIn.IsZero() {
				r.lastCheckIn[m.MemberID] = st.LastCheckIn.UTC()
			}
		} else {
			if err := store.SaveMember(m.MemberID, m.AwayMode, r.lastCheckIn[m.MemberID], "bootstrap"); err != nil {
				return err
			}
		}
	}
	return nil
}

// SetAwayMode toggles away_mode for a specific member in the authority chain.
func (r *AuthorityResolver) SetAwayMode(memberID string, away bool) error {
	return r.SetAwayModeBy(memberID, away, memberID)
}

// SetAwayModeBy toggles away_mode for targetMemberID and records updatedBy in persistent state.
func (r *AuthorityResolver) SetAwayModeBy(targetMemberID string, away bool, updatedBy string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range r.chain {
		if r.chain[i].MemberID == targetMemberID {
			if r.store != nil {
				if err := r.store.SaveMember(targetMemberID, away, r.lastCheckIn[targetMemberID], updatedBy); err != nil {
					return err
				}
			}
			r.chain[i].AwayMode = away
			return nil
		}
	}
	return fmt.Errorf("%w: %s", ErrUnknownAuthority, targetMemberID)
}

// RecordCheckIn updates a member's last check-in timestamp for dead-man failover tracking.
func (r *AuthorityResolver) RecordCheckIn(memberID string, at time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	at = at.UTC()
	for i := range r.chain {
		if r.chain[i].MemberID == memberID {
			if r.store != nil {
				if err := r.store.SaveMember(memberID, r.chain[i].AwayMode, at, memberID); err != nil {
					return err
				}
			}
			r.lastCheckIn[memberID] = at
			return nil
		}
	}
	return fmt.Errorf("%w: %s", ErrUnknownAuthority, memberID)
}

// GetMember looks up a member in the authority chain by member_id.
func (r *AuthorityResolver) GetMember(memberID string) (AuthorityMember, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, m := range r.chain {
		if m.MemberID == memberID {
			return m, true
		}
	}
	return AuthorityMember{}, false
}

// FindByPublicKey looks up a member in the authority chain by Ed25519 public key.
func (r *AuthorityResolver) FindByPublicKey(pub ed25519.PublicKey) (AuthorityMember, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, m := range r.chain {
		if len(m.PublicKey) == ed25519.PublicKeySize && m.PublicKey.Equal(pub) {
			return m, true
		}
	}
	return AuthorityMember{}, false
}

// Chain returns a copy of the authority chain sorted by rank.
func (r *AuthorityResolver) Chain() []AuthorityMember {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]AuthorityMember, len(r.chain))
	copy(out, r.chain)
	return out
}

// SetFailoverHours updates dead-man failover_hours at runtime.
func (r *AuthorityResolver) SetFailoverHours(hours int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failoverHours = hours
}

// UpdateChain hot-reloads the authority chain and failover_hours while preserving
// existing last_check_in timestamps for retained members.
func (r *AuthorityResolver) UpdateChain(failoverHours int, chain []AuthorityMember, now time.Time) error {
	if len(chain) == 0 {
		return ErrNoActiveAuthority
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	copied := make([]AuthorityMember, len(chain))
	copy(copied, chain)
	sort.Slice(copied, func(i, j int) bool {
		return copied[i].Rank < copied[j].Rank
	})
	seenRank := make(map[int]bool, len(copied))
	seenMember := make(map[string]bool, len(copied))
	for i := range copied {
		m := &copied[i]
		if m.Rank <= 0 {
			return fmt.Errorf("identity: invalid authority rank %d for %q", m.Rank, m.MemberID)
		}
		if seenRank[m.Rank] {
			return fmt.Errorf("identity: duplicate authority rank %d", m.Rank)
		}
		seenRank[m.Rank] = true
		if m.MemberID == "" {
			return fmt.Errorf("identity: empty member_id at rank %d", m.Rank)
		}
		if seenMember[m.MemberID] {
			return fmt.Errorf("identity: duplicate authority member_id %q", m.MemberID)
		}
		seenMember[m.MemberID] = true
		if len(m.PublicKey) == 0 && m.PublicKeyStr != "" {
			if pub, err := ParsePublicKey(m.PublicKeyStr); err == nil {
				m.PublicKey = pub
			}
		}
		if len(m.PublicKey) == ed25519.PublicKeySize && m.PublicKeyStr == "" {
			m.PublicKeyStr = FormatPublicKey(m.PublicKey)
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	r.failoverHours = failoverHours
	r.chain = copied
	for _, m := range copied {
		if _, exists := r.lastCheckIn[m.MemberID]; !exists {
			r.lastCheckIn[m.MemberID] = now.UTC()
		}
		if r.store != nil {
			_ = r.store.SaveMember(m.MemberID, m.AwayMode, r.lastCheckIn[m.MemberID], "policy_update")
		}
	}
	return nil
}

// CanPerformAuthorityAction enforces strict hierarchical governance:
// ONLY the currently resolved active rank (Rank 1, or acting Rank 2/3 during failover)
// is permitted to execute authority-level mutations (mint/revoke tokens, device/policy changes).
func (r *AuthorityResolver) CanPerformAuthorityAction(actorMemberID string, now time.Time) (ActiveAuthority, error) {
	active, err := r.ResolveActive(now)
	if err != nil {
		return ActiveAuthority{}, err
	}
	if actorMemberID != active.Member.MemberID {
		return active, fmt.Errorf("%w: actor %q is not the active authority (%s, rank %d)",
			ErrInsufficientRank, actorMemberID, active.Member.MemberID, active.Member.Rank)
	}
	return active, nil
}

// CanControlAwayMode enforces hierarchical away_mode rules:
//   - A member may always toggle their OWN away_mode (so Rank 1 can step aside or immediately
//     reclaim authority by setting away_mode=false; and Rank 2 can step aside to Rank 3).
//   - A HIGHER rank (lower rank number) that is currently active may toggle a LOWER rank's away_mode.
//   - A LOWER rank (higher rank number) may NEVER force a HIGHER rank into away_mode (prevents
//     subordinate takeover; failover from a higher rank happens only via self away_mode or failover_hours).
func (r *AuthorityResolver) CanControlAwayMode(actorMemberID, targetMemberID string, now time.Time) error {
	r.mu.RLock()
	defer r.mu.RUnlock()

	actor, okActor := r.getMemberLocked(actorMemberID)
	if !okActor {
		return fmt.Errorf("%w: actor %q", ErrUnknownAuthority, actorMemberID)
	}
	target, okTarget := r.getMemberLocked(targetMemberID)
	if !okTarget {
		return fmt.Errorf("%w: target %q", ErrUnknownAuthority, targetMemberID)
	}

	// Self-toggle is always allowed for Rank 1 and Rank 2; Rank 3 can toggle itself only if active.
	if actor.MemberID == target.MemberID {
		if actor.Rank >= 3 {
			active, err := r.resolveLocked(now.UTC())
			if err != nil || active.Member.MemberID != actor.MemberID {
				return fmt.Errorf("%w: %s", ErrDormantFallbackRank, actor.MemberID)
			}
		}
		return nil
	}

	// A currently active strictly higher rank (smaller rank number) may manage lower ranks.
	active, err := r.resolveLocked(now.UTC())
	if err != nil {
		return err
	}
	if active.Member.MemberID == actor.MemberID && actor.Rank < target.Rank {
		return nil
	}
	return fmt.Errorf("%w: rank %d (%s) cannot alter away_mode for rank %d (%s)",
		ErrInsufficientRank, actor.Rank, actor.MemberID, target.Rank, target.MemberID)
}

// IsDormantFallback returns true if memberID is an emergency fallback rank (Rank >= 3)
// while a higher rank (Rank 1 or Rank 2) is currently active. Dormant fallbacks have
// zero operational access until all higher ranks are unavailable.
func (r *AuthorityResolver) IsDormantFallback(memberID string, now time.Time) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	m, ok := r.getMemberLocked(memberID)
	if !ok || m.Rank < 3 {
		return false
	}
	active, err := r.resolveLocked(now.UTC())
	if err != nil {
		return false
	}
	return active.Member.Rank < m.Rank
}

func (r *AuthorityResolver) getMemberLocked(memberID string) (AuthorityMember, bool) {
	for _, m := range r.chain {
		if m.MemberID == memberID {
			return m, true
		}
	}
	return AuthorityMember{}, false
}

// ResolveActive evaluates the stepped succession chain at time `now`.
// Rank 1 is active unless away_mode == true or (now - lastCheckIn) >= failover_hours.
// When Rank 1 is unavailable, Rank 2 assumes acting authority; if both Rank 1 and Rank 2
// are unavailable, Rank 3 assumes emergency acting authority.
func (r *AuthorityResolver) ResolveActive(now time.Time) (ActiveAuthority, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.resolveLocked(now.UTC())
}

func (r *AuthorityResolver) isTimedOutLocked(memberID string, now time.Time) bool {
	if r.failoverHours <= 0 {
		return false
	}
	last, ok := r.lastCheckIn[memberID]
	if !ok || last.IsZero() {
		return false
	}
	return now.Sub(last) >= time.Duration(r.failoverHours)*time.Hour
}

func (r *AuthorityResolver) resolveLocked(now time.Time) (ActiveAuthority, error) {
	var skippedReasons []string
	for _, m := range r.chain {
		if m.AwayMode {
			skippedReasons = append(skippedReasons, fmt.Sprintf("rank_%d_away", m.Rank))
			continue
		}
		if r.isTimedOutLocked(m.MemberID, now) {
			skippedReasons = append(skippedReasons, fmt.Sprintf("rank_%d_failover_timeout", m.Rank))
			continue
		}
		reason := "primary_authority"
		isActing := m.Rank > 1
		if isActing && len(skippedReasons) > 0 {
			reason = skippedReasons[0]
			for _, sr := range skippedReasons[1:] {
				reason += "+" + sr
			}
		}
		return ActiveAuthority{
			Member:      m,
			IsActing:    isActing,
			Reason:      reason,
			EvaluatedAt: now,
		}, nil
	}
	return ActiveAuthority{}, ErrNoActiveAuthority
}

// Snapshot returns the full authority chain state evaluated at `now`.
func (r *AuthorityResolver) Snapshot(now time.Time) (AuthoritySnapshot, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	now = now.UTC()
	active, err := r.resolveLocked(now)
	if err != nil {
		return AuthoritySnapshot{}, err
	}
	statuses := make([]AuthorityMemberStatus, 0, len(r.chain))
	for _, m := range r.chain {
		statuses = append(statuses, AuthorityMemberStatus{
			Rank:          m.Rank,
			Role:          m.Role,
			MemberID:      m.MemberID,
			PublicKey:     m.PublicKeyStr,
			AwayMode:      m.AwayMode,
			LastCheckIn:   r.lastCheckIn[m.MemberID],
			TimedOut:      r.isTimedOutLocked(m.MemberID, now),
			CurrentlyHead: m.MemberID == active.Member.MemberID,
			Dormant:       m.Rank >= 3 && active.Member.Rank < m.Rank,
		})
	}
	return AuthoritySnapshot{
		FailoverHours: r.failoverHours,
		Active:        active,
		Chain:         statuses,
	}, nil
}
