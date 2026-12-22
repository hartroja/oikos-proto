//go:build !js

package vault

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"

	"github.com/hartroja/oikos-proto/internal/identity"
)

func TestEncryptedWALBackupAndRestoreRoundTrip(t *testing.T) {
	ctx := context.Background()
	pol := testPolicy(t)
	nodeKey, _ := identity.GenerateKeyPair()
	backupKey, _ := identity.GenerateKeyPair()
	wrongKey, _ := identity.GenerateKeyPair()

	srcDir := t.TempDir()
	mgr, err := OpenManager(pol, srcDir, nodeKey.PrivateKey)
	if err != nil {
		t.Fatalf("OpenManager: %v", err)
	}
	defer mgr.Close()

	// Write both SQLite records and an encrypted blob while WAL DBs are live/open.
	if err := mgr.PutRecord(ctx, "adult1", "adult1", "notes/plan.txt", "text/plain", []byte("backup me")); err != nil {
		t.Fatalf("PutRecord: %v", err)
	}
	blobPayload := []byte("encrypted-backup-binary-payload-xyz")
	if _, err := mgr.PutBlob(ctx, "adult1", "adult1", "photos/a.bin", "application/octet-stream", blobPayload); err != nil {
		t.Fatalf("PutBlob: %v", err)
	}

	backupPath := filepath.Join(t.TempDir(), "oikos-backup.enc")
	summary, err := CreateEncryptedBackup(srcDir, backupPath, backupKey.PrivateKey)
	if err != nil {
		t.Fatalf("CreateEncryptedBackup: %v", err)
	}
	if summary.DBCount < 3 || summary.BlobCount != 1 {
		t.Fatalf("unexpected backup summary: %+v", summary)
	}

	// Wrong key MUST fail AEAD decryption.
	if _, err := RestoreEncryptedBackup(backupPath, t.TempDir(), wrongKey.PrivateKey); err == nil {
		t.Fatalf("expected restore with wrong key to fail")
	}

	// Restore into a brand-new directory and verify hash chain + encrypted blob survive intact.
	restoreDir := t.TempDir()
	count, err := RestoreEncryptedBackup(backupPath, restoreDir, backupKey.PrivateKey)
	if err != nil {
		t.Fatalf("RestoreEncryptedBackup: %v", err)
	}
	if count < 4 {
		t.Fatalf("expected at least 4 restored files, got %d", count)
	}

	mgr2, err := OpenManager(pol, restoreDir, nodeKey.PrivateKey)
	if err != nil {
		t.Fatalf("reopen restored vault manager: %v", err)
	}
	defer mgr2.Close()

	ver, err := mgr2.VerifyChain(ctx, "adult1")
	if err != nil || !ver.Valid || ver.Length != 2 {
		t.Fatalf("restored accountability_log chain invalid: ver=%+v err=%v", ver, err)
	}
	rec, err := mgr2.GetRecord(ctx, "adult1", "adult1", "notes/plan.txt")
	if err != nil || string(rec.Payload) != "backup me" {
		t.Fatalf("restored record mismatch: %+v err=%v", rec, err)
	}
	_, restoredBlob, err := mgr2.GetBlob(ctx, "adult1", "adult1", "photos/a.bin")
	if err != nil || !bytes.Equal(restoredBlob, blobPayload) {
		t.Fatalf("restored encrypted blob mismatch: err=%v", err)
	}
}
