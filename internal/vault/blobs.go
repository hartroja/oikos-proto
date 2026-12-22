//go:build !js

package vault

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hartroja/oikos-proto/internal/policy"
)

const (
	blobKeyDomain = "oikos-blob-key/v0.1"
	blobMagic     = "OKB1" // 4-byte header + 12-byte GCM nonce + ciphertext+tag
	MaxBlobSize   = 64 * 1024 * 1024 // 64 MiB per encrypted blob
)

var (
	ErrBlobNotFound      = errors.New("vault: blob not found")
	ErrBlobTooLarge      = errors.New("vault: blob exceeds maximum size")
	ErrBlobDecryptFailed = errors.New("vault: encrypted blob authentication failed")
)

// BlobMeta describes an encrypted-at-rest blob owned by a household member.
type BlobMeta struct {
	Path          string    `json:"path"`
	BlobHash      string    `json:"blob_hash"`
	ContentType   string    `json:"content_type"`
	PlaintextSize int64     `json:"plaintext_size"`
	CipherSize    int64     `json:"cipher_size"`
	UpdatedAt     time.Time `json:"updated_at"`
	UpdatedBy     string    `json:"updated_by"`
}

func (m *Manager) deriveMemberBlobKey(memberID string) [32]byte {
	h := sha256.New()
	h.Write([]byte(blobKeyDomain))
	h.Write([]byte{0x00})
	h.Write(m.signer.Seed())
	h.Write([]byte{0x00})
	h.Write([]byte(memberID))
	var key [32]byte
	copy(key[:], h.Sum(nil))
	return key
}

func (m *Manager) blobFilePath(memberID, blobHash string) string {
	return filepath.Join(m.dataDir, "blobs", memberID, blobHash+".enc")
}

func encryptBlobBytes(key [32]byte, memberID, recPath string, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	aad := []byte(memberID + "\x00" + recPath)
	sealed := gcm.Seal(nil, nonce, plaintext, aad)

	out := make([]byte, 0, len(blobMagic)+len(nonce)+len(sealed))
	out = append(out, blobMagic...)
	out = append(out, nonce...)
	out = append(out, sealed...)
	return out, nil
}

func decryptBlobBytes(key [32]byte, memberID, recPath string, raw []byte) ([]byte, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	headerLen := len(blobMagic) + gcm.NonceSize()
	if len(raw) < headerLen || string(raw[:len(blobMagic)]) != blobMagic {
		return nil, ErrBlobDecryptFailed
	}
	nonce := raw[len(blobMagic):headerLen]
	ciphertext := raw[headerLen:]
	aad := []byte(memberID + "\x00" + recPath)
	plain, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBlobDecryptFailed, err)
	}
	return plain, nil
}

// PutBlob encrypts plaintext with memberID's isolated AES-256-GCM key, writes ciphertext to
// <data_dir>/blobs/<memberID>/<sha256>.enc, indexes metadata in memberID's SQLite DB, and
// appends a hash-chained accountability_log entry.
func (m *Manager) PutBlob(ctx context.Context, actorID, memberID, blobPath, contentType string, plaintext []byte) (*BlobMeta, error) {
	if actorID != memberID && !m.pol.IsCustodian(actorID, memberID) {
		return nil, fmt.Errorf("%w: %s cannot write encrypted blobs into %s's vault", policy.ErrAccessDenied, actorID, memberID)
	}
	if int64(len(plaintext)) > MaxBlobSize {
		return nil, ErrBlobTooLarge
	}
	blobPath = strings.TrimSpace(blobPath)
	if blobPath == "" {
		return nil, errors.New("vault: blob path is required")
	}
	if contentType == "" {
		contentType = "application/octet-stream"
	}

	db, err := m.getMemberDB(memberID)
	if err != nil {
		return nil, err
	}

	sum := sha256.Sum256(plaintext)
	blobHash := hex.EncodeToString(sum[:])

	key := m.deriveMemberBlobKey(memberID)
	sealed, err := encryptBlobBytes(key, memberID, blobPath, plaintext)
	if err != nil {
		return nil, fmt.Errorf("vault: encrypt blob: %w", err)
	}

	encPath := m.blobFilePath(memberID, blobHash)
	if err := os.MkdirAll(filepath.Dir(encPath), 0o700); err != nil {
		return nil, fmt.Errorf("vault: mkdir blobs dir: %w", err)
	}
	tmpPath := encPath + ".tmp"
	if err := os.WriteFile(tmpPath, sealed, 0o600); err != nil {
		return nil, fmt.Errorf("vault: write encrypted blob: %w", err)
	}
	if err := os.Rename(tmpPath, encPath); err != nil {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("vault: commit encrypted blob: %w", err)
	}

	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339Nano)

	db.writeMu.Lock()
	_, err = db.rw.ExecContext(ctx, `
		INSERT INTO blobs (path, blob_hash, content_type, plaintext_size, cipher_size, updated_at, updated_by)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(path) DO UPDATE SET
			blob_hash = excluded.blob_hash,
			content_type = excluded.content_type,
			plaintext_size = excluded.plaintext_size,
			cipher_size = excluded.cipher_size,
			updated_at = excluded.updated_at,
			updated_by = excluded.updated_by`,
		blobPath, blobHash, contentType, int64(len(plaintext)), int64(len(sealed)), nowStr, actorID,
	)
	db.writeMu.Unlock()
	if err != nil {
		return nil, fmt.Errorf("vault: index blob metadata: %w", err)
	}

	_, err = m.AppendLog(ctx, memberID, actorID, "blob_stored", blobPath, map[string]any{
		"blob_hash":      blobHash,
		"content_type":   contentType,
		"plaintext_size": len(plaintext),
		"cipher_size":    len(sealed),
	})
	if err != nil {
		return nil, err
	}

	return &BlobMeta{
		Path:          blobPath,
		BlobHash:      blobHash,
		ContentType:   contentType,
		PlaintextSize: int64(len(plaintext)),
		CipherSize:    int64(len(sealed)),
		UpdatedAt:     now,
		UpdatedBy:     actorID,
	}, nil
}

// GetBlob verifies custody, reads ciphertext from memberID's isolated blob directory,
// authenticates & decrypts using memberID's AES-256-GCM key + path AAD, and returns plaintext + metadata.
func (m *Manager) GetBlob(ctx context.Context, actorID, memberID, blobPath string) (*BlobMeta, []byte, error) {
	if actorID != memberID && !m.pol.IsCustodian(actorID, memberID) {
		return nil, nil, fmt.Errorf("%w: %s cannot read encrypted blobs in %s's vault", policy.ErrAccessDenied, actorID, memberID)
	}
	db, err := m.getMemberDB(memberID)
	if err != nil {
		return nil, nil, err
	}

	var meta BlobMeta
	var tsStr string
	err = db.ro.QueryRowContext(ctx, `
		SELECT path, blob_hash, content_type, plaintext_size, cipher_size, updated_at, updated_by
		FROM blobs WHERE path = ?`, blobPath,
	).Scan(&meta.Path, &meta.BlobHash, &meta.ContentType, &meta.PlaintextSize, &meta.CipherSize, &tsStr, &meta.UpdatedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrBlobNotFound
	}
	if err != nil {
		return nil, nil, fmt.Errorf("vault: query blob metadata: %w", err)
	}
	meta.UpdatedAt, _ = time.Parse(time.RFC3339Nano, tsStr)

	sealed, err := os.ReadFile(m.blobFilePath(memberID, meta.BlobHash))
	if err != nil {
		return nil, nil, fmt.Errorf("vault: read ciphertext %s: %w", meta.BlobHash, err)
	}
	plain, err := decryptBlobBytes(m.deriveMemberBlobKey(memberID), memberID, meta.Path, sealed)
	if err != nil {
		return nil, nil, err
	}
	return &meta, plain, nil
}

// ListBlobs lists encrypted blob metadata inside memberID's isolated vault.
func (m *Manager) ListBlobs(ctx context.Context, actorID, memberID, prefix string) ([]BlobMeta, error) {
	if actorID != memberID && !m.pol.IsCustodian(actorID, memberID) {
		return nil, fmt.Errorf("%w: %s cannot list blobs in %s's vault", policy.ErrAccessDenied, actorID, memberID)
	}
	db, err := m.getMemberDB(memberID)
	if err != nil {
		return nil, err
	}

	var rows *sql.Rows
	if strings.TrimSpace(prefix) != "" {
		rows, err = db.ro.QueryContext(ctx, `
			SELECT path, blob_hash, content_type, plaintext_size, cipher_size, updated_at, updated_by
			FROM blobs WHERE path LIKE ? ORDER BY path ASC LIMIT 1000`, prefix+"%")
	} else {
		rows, err = db.ro.QueryContext(ctx, `
			SELECT path, blob_hash, content_type, plaintext_size, cipher_size, updated_at, updated_by
			FROM blobs ORDER BY path ASC LIMIT 1000`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]BlobMeta, 0)
	for rows.Next() {
		var bm BlobMeta
		var tsStr string
		if err := rows.Scan(&bm.Path, &bm.BlobHash, &bm.ContentType, &bm.PlaintextSize, &bm.CipherSize, &tsStr, &bm.UpdatedBy); err != nil {
			return nil, err
		}
		bm.UpdatedAt, _ = time.Parse(time.RFC3339Nano, tsStr)
		out = append(out, bm)
	}
	return out, rows.Err()
}

// DeleteBlob removes a blob entry from memberID's vault DB, cleans up unreferenced ciphertext on disk,
// and appends a hash-chained accountability_log entry.
func (m *Manager) DeleteBlob(ctx context.Context, actorID, memberID, blobPath string) error {
	if actorID != memberID && !m.pol.IsCustodian(actorID, memberID) {
		return fmt.Errorf("%w: %s cannot delete blobs in %s's vault", policy.ErrAccessDenied, actorID, memberID)
	}
	db, err := m.getMemberDB(memberID)
	if err != nil {
		return err
	}

	db.writeMu.Lock()
	var blobHash string
	err = db.rw.QueryRowContext(ctx, "SELECT blob_hash FROM blobs WHERE path = ?", blobPath).Scan(&blobHash)
	if errors.Is(err, sql.ErrNoRows) {
		db.writeMu.Unlock()
		return ErrBlobNotFound
	}
	if err != nil {
		db.writeMu.Unlock()
		return err
	}
	if _, err := db.rw.ExecContext(ctx, "DELETE FROM blobs WHERE path = ?", blobPath); err != nil {
		db.writeMu.Unlock()
		return err
	}
	var refs int
	_ = db.rw.QueryRowContext(ctx, "SELECT COUNT(*) FROM blobs WHERE blob_hash = ?", blobHash).Scan(&refs)
	db.writeMu.Unlock()

	if refs == 0 {
		_ = os.Remove(m.blobFilePath(memberID, blobHash))
	}

	_, err = m.AppendLog(ctx, memberID, actorID, "blob_deleted", blobPath, map[string]any{
		"blob_hash": blobHash,
	})
	return err
}
