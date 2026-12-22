package vault

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"

	"github.com/hartroja/oikos-proto/internal/identity"
	"github.com/hartroja/oikos-proto/internal/policy"
)

func testPolicy(t *testing.T) *policy.Policy {
	t.Helper()
	p, err := policy.Load(filepath.Join("..", "..", "policy.toml"))
	if err != nil {
		t.Fatalf("load policy.toml: %v", err)
	}
	return p
}

func TestVaultIsolationWALHashChainAndAccountabilityLens(t *testing.T) {
	ctx := context.Background()
	pol := testPolicy(t)
	signer, err := identity.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	dataDir := t.TempDir()

	mgr, err := OpenManager(pol, dataDir, signer.PrivateKey)
	if err != nil {
		t.Fatalf("OpenManager: %v", err)
	}
	defer mgr.Close()

	// 1. Verify isolated WAL-mode DBs exist per member.
	adult1Path, err := mgr.DBPath("adult1")
	if err != nil {
		t.Fatalf("DBPath adult1: %v", err)
	}
	adult2Path, err := mgr.DBPath("adult2")
	if err != nil {
		t.Fatalf("DBPath adult2: %v", err)
	}
	if adult1Path == adult2Path {
		t.Fatalf("adult1 and adult2 vaults must be isolated files")
	}
	mode, err := mgr.JournalMode(ctx, "adult1")
	if err != nil {
		t.Fatalf("JournalMode: %v", err)
	}
	if mode != "wal" {
		t.Fatalf("expected WAL journal_mode, got %q", mode)
	}

	// 2. adult1 writes personal record -> appends hash-chained signed log entry.
	if err := mgr.PutRecord(ctx, "adult1", "adult1", "journal/day1.txt", "text/plain", []byte("private note")); err != nil {
		t.Fatalf("PutRecord adult1: %v", err)
	}
	if _, err := mgr.AppendLog(ctx, "adult1", "adult1", "community_message_sent", "Local Community", map[string]any{"subject": "Weekend Plans"}); err != nil {
		t.Fatalf("AppendLog adult1: %v", err)
	}

	// 3. Visibility without merging: adult2 CANNOT read or write adult1's personal records,
	//    but CAN read adult1's accountability_log via read-only lens!
	if _, err := mgr.GetRecord(ctx, "adult2", "adult1", "journal/day1.txt"); !errors.Is(err, policy.ErrAccessDenied) {
		t.Fatalf("expected adult2 personal record read to be denied, got %v", err)
	}
	if err := mgr.PutRecord(ctx, "adult2", "adult1", "journal/hack.txt", "text/plain", []byte("nope")); !errors.Is(err, policy.ErrAccessDenied) {
		t.Fatalf("expected adult2 personal record write to be denied, got %v", err)
	}

	lens, err := mgr.QueryAccountabilityLens(ctx, "adult2", "adult1", LensQueryOptions{Limit: 10})
	if err != nil {
		t.Fatalf("QueryAccountabilityLens(adult2->adult1): %v", err)
	}
	if !lens.ReadOnly || !lens.ChainValid || lens.ChainLength != 2 || len(lens.Entries) != 2 {
		t.Fatalf("unexpected lens result: %+v", lens)
	}

	// 4. Child cannot inspect parents' accountability logs, but custodians have custody over kid_1.
	if _, err := mgr.QueryAccountabilityLens(ctx, "kid_1", "adult1", LensQueryOptions{}); !errors.Is(err, policy.ErrAccessDenied) {
		t.Fatalf("expected kid_1 lens query on adult1 to be denied, got %v", err)
	}
	if err := mgr.PutRecord(ctx, "adult2", "kid_1", "kid_1/drawings/house.txt", "text/plain", []byte("crayon")); err != nil {
		t.Fatalf("custodian write to kid_1 failed: %v", err)
	}

	// 5. Tamper detection: mutate a row directly in SQLite and verify VerifyChain catches it!
	rawDB, err := sql.Open("sqlite", adult1Path)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer rawDB.Close()
	if _, err := rawDB.Exec("UPDATE accountability_log SET action = 'tampered_action' WHERE seq = 1"); err != nil {
		t.Fatalf("tamper row: %v", err)
	}

	ver, err := mgr.VerifyChain(ctx, "adult1")
	if !errors.Is(err, ErrChainTampered) || ver.Valid || ver.BrokenAtSeq != 1 {
		t.Fatalf("expected ErrChainTampered at seq 1, got ver=%+v err=%v", ver, err)
	}
}
