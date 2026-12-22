//go:build !js

package identity

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestHierarchicalRulesAndPersistentFailoverAcrossRestarts(t *testing.T) {
	k1, _ := GenerateKeyPair()
	k2, _ := GenerateKeyPair()
	k3, _ := GenerateKeyPair()

	chain := []AuthorityMember{
		{Rank: 1, Role: "primary", MemberID: "adult1", PublicKey: k1.PublicKey},
		{Rank: 2, Role: "co_custodian", MemberID: "adult2", PublicKey: k2.PublicKey},
		{Rank: 3, Role: "fallback_adult", MemberID: "adult3", PublicKey: k3.PublicKey},
	}

	baseTime := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	dbPath := filepath.Join(t.TempDir(), "authority_state.db")

	store1, err := OpenSQLiteAuthorityStore(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLiteAuthorityStore: %v", err)
	}
	res1, err := NewAuthorityResolver(168, chain, baseTime)
	if err != nil {
		t.Fatalf("NewAuthorityResolver: %v", err)
	}
	if err := res1.AttachStore(store1); err != nil {
		t.Fatalf("AttachStore: %v", err)
	}

	// 1. Strict hierarchy: Rank 2 CANNOT force Rank 1 into away_mode.
	if err := res1.CanControlAwayMode("adult2", "adult1", baseTime.Add(time.Hour)); !errors.Is(err, ErrInsufficientRank) {
		t.Fatalf("expected ErrInsufficientRank when Rank 2 attempts to set Rank 1 away_mode, got %v", err)
	}
	// Rank 1 CAN set Rank 2's away_mode while active, and CAN toggle its own.
	if err := res1.CanControlAwayMode("adult1", "adult2", baseTime.Add(time.Hour)); err != nil {
		t.Fatalf("Rank 1 should be able to manage Rank 2 away_mode: %v", err)
	}
	// Rank 2 CANNOT perform authority actions while Rank 1 is active.
	if _, err := res1.CanPerformAuthorityAction("adult2", baseTime.Add(time.Hour)); !errors.Is(err, ErrInsufficientRank) {
		t.Fatalf("expected ErrInsufficientRank for dormant Rank 2 authority action, got %v", err)
	}
	// Rank 3 is dormant while Rank 1 is active.
	if !res1.IsDormantFallback("adult3", baseTime.Add(time.Hour)) {
		t.Fatalf("expected adult3 to be dormant while adult1 is active")
	}

	// 2. Rank 1 records check-in at baseTime, Rank 2 checks in at +100h, then daemon REBOOTS!
	if err := res1.RecordCheckIn("adult2", baseTime.Add(100*time.Hour)); err != nil {
		t.Fatalf("RecordCheckIn adult2: %v", err)
	}
	if err := store1.Close(); err != nil {
		t.Fatalf("Close store1: %v", err)
	}

	// Simulate reboot at +170h: new resolver with startup time +170h attaches existing store.
	// Dead-man failover MUST remember adult1's last check-in was baseTime (170h ago > 168h)!
	store2, err := OpenSQLiteAuthorityStore(dbPath)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer store2.Close()

	rebootTime := baseTime.Add(170 * time.Hour)
	res2, err := NewAuthorityResolver(168, chain, rebootTime)
	if err != nil {
		t.Fatalf("NewAuthorityResolver after reboot: %v", err)
	}
	if err := res2.AttachStore(store2); err != nil {
		t.Fatalf("AttachStore after reboot: %v", err)
	}

	active, err := res2.ResolveActive(rebootTime)
	if err != nil {
		t.Fatalf("ResolveActive after reboot: %v", err)
	}
	if active.Member.MemberID != "adult2" || !active.IsActing || active.Reason != "rank_1_failover_timeout" {
		t.Fatalf("expected adult2 acting after persisted 168h failover across reboot, got %+v", active)
	}
	// Now Rank 2 CAN perform authority actions, while Rank 3 is STILL dormant.
	if _, err := res2.CanPerformAuthorityAction("adult2", rebootTime); err != nil {
		t.Fatalf("expected acting Rank 2 to perform authority action: %v", err)
	}
	if !res2.IsDormantFallback("adult3", rebootTime) {
		t.Fatalf("expected Rank 3 still dormant while Rank 2 is active")
	}

	// 3. When adult1 checks back in, Rank 1 immediately reclaims primary authority!
	if err := res2.RecordCheckIn("adult1", rebootTime.Add(time.Minute)); err != nil {
		t.Fatalf("RecordCheckIn adult1 return: %v", err)
	}
	active, err = res2.ResolveActive(rebootTime.Add(2 * time.Minute))
	if err != nil {
		t.Fatalf("ResolveActive after adult1 check-in: %v", err)
	}
	if active.Member.MemberID != "adult1" || active.IsActing {
		t.Fatalf("expected adult1 to reclaim primary authority on check-in, got %+v", active)
	}

	// 4. Verify pending succession kill-switch countdown persists across restarts!
	st, err := res2.InitiateSuccession("adult2", "emergency", 72, rebootTime.Add(3*time.Minute))
	if err != nil || st.Status != SuccessionStatusAwaitingCosign {
		t.Fatalf("expected awaiting_cosign when Rank 1 active, got st=%+v err=%v", st, err)
	}
	st, err = res2.CoSignSuccession("adult3", 72, rebootTime.Add(4*time.Minute))
	if err != nil || st.Status != SuccessionStatusPendingVeto {
		t.Fatalf("expected pending_veto after Rank 3 cosign, got st=%+v err=%v", st, err)
	}
	_ = store2.Close()

	store3, err := OpenSQLiteAuthorityStore(dbPath)
	if err != nil {
		t.Fatalf("reopen store3: %v", err)
	}
	defer store3.Close()
	res3, _ := NewAuthorityResolver(168, chain, rebootTime.Add(10*time.Minute))
	if err := res3.AttachStore(store3); err != nil {
		t.Fatalf("AttachStore3: %v", err)
	}
	restoredSucc := res3.GetSuccessionState()
	if restoredSucc.Status != SuccessionStatusPendingVeto || restoredSucc.CoSignedBy != "adult3" {
		t.Fatalf("expected persisted pending_veto across reboot, got %+v", restoredSucc)
	}
}
