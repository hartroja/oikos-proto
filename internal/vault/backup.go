//go:build !js

package vault

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite"

	"github.com/hartroja/oikos-proto/internal/identity"
)

const (
	backupKeyDomain = "oikos-backup-key/v0.1"
	backupMagic     = "OKBK1"
)

// BackupSummary summarizes an encrypted offline backup archive.
type BackupSummary struct {
	DBCount     int   `json:"db_count"`
	BlobCount   int   `json:"blob_count"`
	CipherBytes int64 `json:"cipher_bytes"`
}

func deriveBackupKey(priv ed25519.PrivateKey) ([32]byte, error) {
	var key [32]byte
	if len(priv) != ed25519.PrivateKeySize {
		return key, identity.ErrInvalidPrivateKey
	}
	h := sha256.New()
	h.Write([]byte(backupKeyDomain))
	h.Write([]byte{0x00})
	h.Write(priv.Seed())
	copy(key[:], h.Sum(nil))
	return key, nil
}

// CreateEncryptedBackup creates a WAL-consistent hot snapshot (using SQLite VACUUM INTO) of all
// isolated .db files (vaults/*.db, porch_inbox.db, authority_state.db) plus all encrypted blobs/,
// packages them into a gzip tar stream, and encrypts the archive with AES-256-GCM.
func CreateEncryptedBackup(dataDir, outFile string, priv ed25519.PrivateKey) (*BackupSummary, error) {
	encKey, err := deriveBackupKey(priv)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(dataDir); err != nil {
		return nil, fmt.Errorf("vault: stat data dir %s: %w", dataDir, err)
	}

	stageDir, err := os.MkdirTemp("", "oikos-backup-stage-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(stageDir)

	var tarBuf bytes.Buffer
	gzw := gzip.NewWriter(&tarBuf)
	tw := tar.NewWriter(gzw)

	summary := &BackupSummary{}

	err = filepath.WalkDir(dataDir, func(path string, d os.DirEntry, werr error) error {
		if werr != nil || d.IsDir() {
			return werr
		}
		rel, err := filepath.Rel(dataDir, path)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(rel)

		// Skip WAL/SHM sidecars (VACUUM INTO produces clean self-contained SQLite snapshots)
		// and skip private node keys unless explicitly backed up separately.
		if strings.HasSuffix(relSlash, "-wal") || strings.HasSuffix(relSlash, "-shm") || strings.HasSuffix(relSlash, ".tmp") {
			return nil
		}

		var srcPath string
		switch {
		case strings.HasSuffix(relSlash, ".db"):
			snapPath := filepath.Join(stageDir, rel)
			if err := os.MkdirAll(filepath.Dir(snapPath), 0o700); err != nil {
				return err
			}
			if err := vacuumIntoSnapshot(path, snapPath); err != nil {
				return fmt.Errorf("vault: snapshot %s: %w", relSlash, err)
			}
			srcPath = snapPath
			summary.DBCount++
		case strings.HasPrefix(relSlash, "blobs/"):
			srcPath = path
			summary.BlobCount++
		default:
			return nil
		}

		info, err := os.Stat(srcPath)
		if err != nil {
			return err
		}
		hdr := &tar.Header{
			Name: relSlash,
			Mode: 0o600,
			Size: info.Size(),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		f, err := os.Open(srcPath)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(tw, f)
		_ = f.Close()
		return copyErr
	})
	if err != nil {
		return nil, err
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gzw.Close(); err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(encKey[:])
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
	sealed := gcm.Seal(nil, nonce, tarBuf.Bytes(), []byte(backupMagic))

	outBytes := make([]byte, 0, len(backupMagic)+len(nonce)+len(sealed))
	outBytes = append(outBytes, backupMagic...)
	outBytes = append(outBytes, nonce...)
	outBytes = append(outBytes, sealed...)

	if dir := filepath.Dir(outFile); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}
	tmpOut := outFile + ".tmp"
	if err := os.WriteFile(tmpOut, outBytes, 0o600); err != nil {
		return nil, err
	}
	if err := os.Rename(tmpOut, outFile); err != nil {
		_ = os.Remove(tmpOut)
		return nil, err
	}

	summary.CipherBytes = int64(len(outBytes))
	return summary, nil
}

func vacuumIntoSnapshot(srcDB, dstDB string) error {
	db, err := sql.Open("sqlite", srcDB)
	if err != nil {
		return err
	}
	defer db.Close()
	_, _ = db.Exec("PRAGMA busy_timeout=5000;")
	escaped := strings.ReplaceAll(filepath.ToSlash(dstDB), "'", "''")
	if _, err := db.Exec(fmt.Sprintf("VACUUM INTO '%s';", escaped)); err != nil {
		return err
	}
	return nil
}

// RestoreEncryptedBackup authenticates, decrypts, and extracts an encrypted backup archive into outDir.
func RestoreEncryptedBackup(inFile, outDir string, priv ed25519.PrivateKey) (int, error) {
	encKey, err := deriveBackupKey(priv)
	if err != nil {
		return 0, err
	}
	raw, err := os.ReadFile(inFile)
	if err != nil {
		return 0, fmt.Errorf("vault: read backup %s: %w", inFile, err)
	}

	block, err := aes.NewCipher(encKey[:])
	if err != nil {
		return 0, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return 0, err
	}
	headerLen := len(backupMagic) + gcm.NonceSize()
	if len(raw) < headerLen || string(raw[:len(backupMagic)]) != backupMagic {
		return 0, errors.New("vault: invalid backup archive header")
	}
	nonce := raw[len(backupMagic):headerLen]
	plaintext, err := gcm.Open(nil, nonce, raw[headerLen:], []byte(backupMagic))
	if err != nil {
		return 0, fmt.Errorf("vault: decrypt backup failed (wrong key or tampered archive): %w", err)
	}

	gzr, err := gzip.NewReader(bytes.NewReader(plaintext))
	if err != nil {
		return 0, fmt.Errorf("vault: gunzip backup: %w", err)
	}
	defer gzr.Close()

	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return 0, err
	}
	cleanOut := filepath.Clean(outDir)

	tr := tar.NewReader(gzr)
	restored := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return restored, fmt.Errorf("vault: read tar header: %w", err)
		}
		// Reject zip-slip / path traversal attempts.
		if strings.Contains(hdr.Name, "..") || strings.HasPrefix(hdr.Name, "/") {
			return restored, fmt.Errorf("vault: unsafe archive path %q", hdr.Name)
		}
		dst := filepath.Join(cleanOut, filepath.FromSlash(hdr.Name))
		if !strings.HasPrefix(dst, cleanOut+string(os.PathSeparator)) {
			return restored, fmt.Errorf("vault: archive path escapes outDir: %q", hdr.Name)
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return restored, err
		}
		f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return restored, err
		}
		_, copyErr := io.Copy(f, tr)
		closeErr := f.Close()
		if copyErr != nil {
			return restored, copyErr
		}
		if closeErr != nil {
			return restored, closeErr
		}
		restored++
	}
	return restored, nil
}
