//go:build !js

package vault

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"

	"github.com/hartroja/oikos-proto/internal/identity"
	"github.com/hartroja/oikos-proto/internal/policy"
)

func TestPerMemberEncryptedBlobStoreAndTamperDetection(t *testing.T) {
	ctx := context.Background()
	pol := testPolicy(t)
	signer, _ := identity.GenerateKeyPair()
	dataDir := t.TempDir()

	mgr, err := OpenManager(pol, dataDir, signer.PrivateKey)
	if err != nil {
		t.Fatalf("OpenManager: %v", err)
	}
	defer mgr.Close()

	secret := []byte("top-secret-family-photo-raw-bytes-1234567890")
	meta, err := mgr.PutBlob(ctx, "adult1", "adult1", "photos/2026/beach.jpg", "image/jpeg", secret)
	if err != nil {
		t.Fatalf("PutBlob adult1: %v", err)
	}

	// 1. Verify ciphertext on disk does NOT contain plaintext bytes.
	encPath := mgr.blobFilePath("adult1", meta.BlobHash)
	rawDisk, err := os.ReadFile(encPath)
	if err != nil {
		t.Fatalf("read ciphertext file: %v", err)
	}
	if bytes.Contains(rawDisk, secret) {
		t.Fatalf("plaintext leaked into on-disk blob file!")
	}

	// 2. Owner can decrypt cleanly; adult2 CANNOT access adult1's blobs.
	gotMeta, gotPlain, err := mgr.GetBlob(ctx, "adult1", "adult1", "photos/2026/beach.jpg")
	if err != nil {
		t.Fatalf("GetBlob adult1: %v", err)
	}
	if !bytes.Equal(gotPlain, secret) || gotMeta.BlobHash != meta.BlobHash {
		t.Fatalf("decrypted blob mismatch")
	}
	if _, _, err := mgr.GetBlob(ctx, "adult2", "adult1", "photos/2026/beach.jpg"); !errors.Is(err, policy.ErrAccessDenied) {
		t.Fatalf("expected ErrAccessDenied for adult2 reading adult1 blob, got %v", err)
	}

	// 3. Custodians CAN store & read kid_1's encrypted blobs.
	kidMeta, err := mgr.PutBlob(ctx, "adult2", "kid_1", "saves/world1.dat", "application/octet-stream", []byte("save-data"))
	if err != nil {
		t.Fatalf("custodian PutBlob kid_1: %v", err)
	}
	if _, kidPlain, err := mgr.GetBlob(ctx, "kid_1", "kid_1", "saves/world1.dat"); err != nil || string(kidPlain) != "save-data" {
		t.Fatalf("kid_1 GetBlob failed: %v (%q)", err, string(kidPlain))
	}
	if kidMeta.BlobHash == "" {
		t.Fatalf("empty blob hash")
	}

	// 4. Tampering ciphertext bytes on disk MUST fail AEAD decryption!
	tampered := append([]byte(nil), rawDisk...)
	tampered[len(tampered)-1] ^= 0xff
	if err := os.WriteFile(encPath, tampered, 0o600); err != nil {
		t.Fatalf("write tampered blob: %v", err)
	}
	if _, _, err := mgr.GetBlob(ctx, "adult1", "adult1", "photos/2026/beach.jpg"); !errors.Is(err, ErrBlobDecryptFailed) {
		t.Fatalf("expected ErrBlobDecryptFailed on tampered ciphertext, got %v", err)
	}

	// 5. Delete blob removes ciphertext and logs deletion to accountability_log.
	if err := mgr.DeleteBlob(ctx, "adult1", "adult1", "photos/2026/beach.jpg"); err != nil {
		t.Fatalf("DeleteBlob: %v", err)
	}
	if _, err := os.Stat(encPath); !os.IsNotExist(err) {
		t.Fatalf("expected unreferenced ciphertext file to be deleted")
	}
	if ver, err := mgr.VerifyChain(ctx, "adult1"); err != nil || !ver.Valid || ver.Length != 2 {
		t.Fatalf("expected valid 2-entry chain after PutBlob+DeleteBlob, got ver=%+v err=%v", ver, err)
	}
}
