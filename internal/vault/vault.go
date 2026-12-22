package vault

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"github.com/hartroja/oikos-proto/internal/identity"
	"github.com/hartroja/oikos-proto/internal/policy"
)

const (
	AccountabilityLogDomain = "oikos-accountability-log/v0.1"
	GenesisPrevHash         = "0000000000000000000000000000000000000000000000000000000000000000"
)

var (
	ErrVaultNotFound  = errors.New("vault: member vault not found")
	ErrRecordNotFound = errors.New("vault: record not found")
	ErrChainTampered  = errors.New("vault: accountability hash chain verification failed")
)

// LogEntry represents one tamper-evident row in a member's accountability_log.
type LogEntry struct {
	Seq          int64     `json:"seq"`
	EntryID      string    `json:"entry_id"`
	Timestamp    time.Time `json:"timestamp"`
	MemberID     string    `json:"member_id"`
	ActorID      string    `json:"actor_id"`
	Action       string    `json:"action"`
	Target       string    `json:"target"`
	DetailsJSON  string    `json:"details_json"`
	PrevHash     string    `json:"prev_hash"`
	EntryHash    string    `json:"entry_hash"`
	SignerPubKey string    `json:"signer_pubkey"`
	Signature    string    `json:"signature"`
}

// Record represents a personal sovereign document stored in a member's isolated vault DB.
type Record struct {
	Path        string    `json:"path"`
	ContentType string    `json:"content_type"`
	Payload     []byte    `json:"payload"`
	UpdatedAt   time.Time `json:"updated_at"`
	UpdatedBy   string    `json:"updated_by"`
}

// LensQueryOptions filters read-only accountability lens queries.
type LensQueryOptions struct {
	Action string `json:"action,omitempty"`
	Since  string `json:"since,omitempty"`
	Limit  int    `json:"limit,omitempty"`
}

// LensResult is the response of a read-only AccountabilityLens query.
type LensResult struct {
	ReaderMemberID string     `json:"reader_member_id"`
	TargetMemberID string     `json:"target_member_id"`
	ReadOnly       bool       `json:"read_only"`
	ChainValid     bool       `json:"chain_valid"`
	ChainError     string     `json:"chain_error,omitempty"`
	ChainLength    int64      `json:"chain_length"`
	HeadHash       string     `json:"head_hash"`
	VerifiedAt     time.Time  `json:"verified_at"`
	Entries        []LogEntry `json:"entries"`
}

// ChainVerification summarizes integrity verification of a member's accountability_log.
type ChainVerification struct {
	MemberID    string    `json:"member_id"`
	Valid       bool      `json:"valid"`
	Length      int64     `json:"length"`
	HeadHash    string    `json:"head_hash"`
	VerifiedAt  time.Time `json:"verified_at"`
	BrokenAtSeq int64     `json:"broken_at_seq,omitempty"`
	Reason      string    `json:"reason,omitempty"`
}

type memberDB struct {
	memberID string
	path     string
	rw       *sql.DB
	ro       *sql.DB
	writeMu  sync.Mutex
}

// Manager owns isolated per-member SQLite vaults (and optional shared archive vaults).
// Member databases are never merged; cross-member visibility exists exclusively via
// read-only AccountabilityLens queries enforced against policy.toml.
type Manager struct {
	pol     *policy.Policy
	dataDir string
	signer  ed25519.PrivateKey

	mu      sync.RWMutex
	members map[string]*memberDB
	shared  map[string]*memberDB
}

// OpenManager initializes isolated WAL-mode SQLite databases for every member and shared vault
// declared in policy.toml.
func OpenManager(pol *policy.Policy, dataDir string, signer ed25519.PrivateKey) (*Manager, error) {
	if pol == nil {
		return nil, errors.New("vault: nil policy")
	}
	if len(signer) != ed25519.PrivateKeySize {
		return nil, identity.ErrInvalidPrivateKey
	}
	if dataDir == "" {
		dataDir = pol.House.DataDir
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("vault: create data dir: %w", err)
	}

	m := &Manager{
		pol:     pol,
		dataDir: dataDir,
		signer:  signer,
		members: make(map[string]*memberDB, len(pol.Members)),
		shared:  make(map[string]*memberDB, len(pol.Vaults)),
	}

	for memberID, cfg := range pol.Members {
		dbPath := policy.ResolveDBPath(dataDir, cfg.DBFile)
		mdb, err := openIsolatedDB(memberID, dbPath)
		if err != nil {
			_ = m.Close()
			return nil, fmt.Errorf("vault: open member %s: %w", memberID, err)
		}
		m.members[memberID] = mdb
	}

	for vaultID, cfg := range pol.Vaults {
		dbPath := policy.ResolveDBPath(dataDir, cfg.DBFile)
		sdb, err := openIsolatedDB(vaultID, dbPath)
		if err != nil {
			_ = m.Close()
			return nil, fmt.Errorf("vault: open shared vault %s: %w", vaultID, err)
		}
		m.shared[vaultID] = sdb
	}

	return m, nil
}

func openIsolatedDB(id, dbPath string) (*memberDB, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		return nil, fmt.Errorf("mkdir %s: %w", filepath.Dir(dbPath), err)
	}

	rw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open rw sqlite %s: %w", dbPath, err)
	}
	rw.SetMaxOpenConns(1)

	pragmas := []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA synchronous=FULL;",
		"PRAGMA foreign_keys=ON;",
		"PRAGMA busy_timeout=5000;",
	}
	for _, p := range pragmas {
		if _, err := rw.Exec(p); err != nil {
			_ = rw.Close()
			return nil, fmt.Errorf("exec %s on %s: %w", p, dbPath, err)
		}
	}

	schema := `
CREATE TABLE IF NOT EXISTS accountability_log (
	seq           INTEGER PRIMARY KEY,
	entry_id      TEXT NOT NULL UNIQUE,
	timestamp     TEXT NOT NULL,
	member_id     TEXT NOT NULL,
	actor_id      TEXT NOT NULL,
	action        TEXT NOT NULL,
	target        TEXT NOT NULL,
	details_json  TEXT NOT NULL,
	prev_hash     TEXT NOT NULL,
	entry_hash    TEXT NOT NULL,
	signer_pubkey TEXT NOT NULL,
	signature     TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_accountability_timestamp ON accountability_log(timestamp);
CREATE INDEX IF NOT EXISTS idx_accountability_action ON accountability_log(action);

CREATE TABLE IF NOT EXISTS records (
	path         TEXT PRIMARY KEY,
	content_type TEXT NOT NULL,
	payload      BLOB NOT NULL,
	updated_at   TEXT NOT NULL,
	updated_by   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS blobs (
	path           TEXT PRIMARY KEY,
	blob_hash      TEXT NOT NULL,
	content_type   TEXT NOT NULL,
	plaintext_size INTEGER NOT NULL,
	cipher_size    INTEGER NOT NULL,
	updated_at     TEXT NOT NULL,
	updated_by     TEXT NOT NULL
);
`
	if _, err := rw.Exec(schema); err != nil {
		_ = rw.Close()
		return nil, fmt.Errorf("init schema on %s: %w", dbPath, err)
	}

	// Dedicated strictly read-only connection for co-custodian AccountabilityLens queries.
	roDSN := fmt.Sprintf("file:%s?mode=ro&_pragma=query_only(1)&_pragma=busy_timeout(5000)", filepath.ToSlash(dbPath))
	ro, err := sql.Open("sqlite", roDSN)
	if err != nil {
		_ = rw.Close()
		return nil, fmt.Errorf("open ro sqlite %s: %w", dbPath, err)
	}
	ro.SetMaxOpenConns(4)
	if _, err := ro.Exec("PRAGMA query_only = ON;"); err != nil {
		_ = ro.Close()
		_ = rw.Close()
		return nil, fmt.Errorf("set query_only on %s: %w", dbPath, err)
	}

	return &memberDB{
		memberID: id,
		path:     dbPath,
		rw:       rw,
		ro:       ro,
	}, nil
}

// Close closes all open SQLite handles cleanly.
func (m *Manager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	var firstErr error
	for _, db := range m.members {
		if err := db.ro.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		if err := db.rw.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	for _, db := range m.shared {
		if err := db.ro.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		if err := db.rw.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// EnsureMemberVault opens and registers an isolated WAL SQLite database for a newly added member at runtime.
func (m *Manager) EnsureMemberVault(memberID, dbFile string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.members[memberID]; exists {
		return nil
	}
	dbPath := policy.ResolveDBPath(m.dataDir, dbFile)
	mdb, err := openIsolatedDB(memberID, dbPath)
	if err != nil {
		return fmt.Errorf("vault: open member %s: %w", memberID, err)
	}
	m.members[memberID] = mdb
	return nil
}

// EnsureSharedVault opens and registers a WAL SQLite database for a newly added shared vault at runtime.
func (m *Manager) EnsureSharedVault(vaultID, dbFile string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.shared[vaultID]; exists {
		return nil
	}
	dbPath := policy.ResolveDBPath(m.dataDir, dbFile)
	sdb, err := openIsolatedDB(vaultID, dbPath)
	if err != nil {
		return fmt.Errorf("vault: open shared vault %s: %w", vaultID, err)
	}
	m.shared[vaultID] = sdb
	return nil
}

// DBPath returns the filesystem path of a member's isolated SQLite database.
func (m *Manager) DBPath(memberID string) (string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	db, ok := m.members[memberID]
	if !ok {
		return "", fmt.Errorf("%w: %s", ErrVaultNotFound, memberID)
	}
	return db.path, nil
}

// JournalMode returns the active SQLite journal_mode for memberID's database.
func (m *Manager) JournalMode(ctx context.Context, memberID string) (string, error) {
	db, err := m.getMemberDB(memberID)
	if err != nil {
		return "", err
	}
	var mode string
	if err := db.ro.QueryRowContext(ctx, "PRAGMA journal_mode;").Scan(&mode); err != nil {
		return "", err
	}
	return strings.ToLower(mode), nil
}

func (m *Manager) getMemberDB(memberID string) (*memberDB, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	db, ok := m.members[memberID]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrVaultNotFound, memberID)
	}
	return db, nil
}

type hashInput struct {
	Seq         int64  `json:"seq"`
	EntryID     string `json:"entry_id"`
	Timestamp   string `json:"timestamp"`
	MemberID    string `json:"member_id"`
	ActorID     string `json:"actor_id"`
	Action      string `json:"action"`
	Target      string `json:"target"`
	DetailsJSON string `json:"details_json"`
	PrevHash    string `json:"prev_hash"`
}

// ComputeEntryHash calculates the deterministic SHA-256 hex digest for an accountability_log entry.
func ComputeEntryHash(seq int64, entryID, ts, memberID, actorID, action, target, detailsJSON, prevHash string) string {
	raw, _ := json.Marshal(hashInput{
		Seq:         seq,
		EntryID:     entryID,
		Timestamp:   ts,
		MemberID:    memberID,
		ActorID:     actorID,
		Action:      action,
		Target:      target,
		DetailsJSON: detailsJSON,
		PrevHash:    prevHash,
	})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// AppendLog appends a SHA-256 hash-chained, Ed25519-signed entry to memberID's accountability_log.
func (m *Manager) AppendLog(ctx context.Context, memberID, actorID, action, target string, details any) (*LogEntry, error) {
	db, err := m.getMemberDB(memberID)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(actorID) == "" {
		actorID = memberID
	}
	detailsBytes := []byte("{}")
	if details != nil {
		detailsBytes, err = json.Marshal(details)
		if err != nil {
			return nil, fmt.Errorf("vault: marshal log details: %w", err)
		}
	}

	idBytes := make([]byte, 12)
	if _, err := rand.Read(idBytes); err != nil {
		return nil, fmt.Errorf("vault: generate entry id: %w", err)
	}
	entryID := "log_" + hex.EncodeToString(idBytes)
	now := time.Now().UTC()
	tsStr := now.Format(time.RFC3339Nano)
	signerPubStr := identity.FormatPublicKey(m.signer.Public().(ed25519.PublicKey))

	db.writeMu.Lock()
	defer db.writeMu.Unlock()

	tx, err := db.rw.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("vault: begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var lastSeq int64
	var prevHash string
	row := tx.QueryRowContext(ctx, "SELECT seq, entry_hash FROM accountability_log ORDER BY seq DESC LIMIT 1")
	switch err := row.Scan(&lastSeq, &prevHash); {
	case errors.Is(err, sql.ErrNoRows):
		lastSeq = 0
		prevHash = GenesisPrevHash
	case err != nil:
		return nil, fmt.Errorf("vault: read chain tip: %w", err)
	}

	nextSeq := lastSeq + 1
	entryHash := ComputeEntryHash(nextSeq, entryID, tsStr, memberID, actorID, action, target, string(detailsBytes), prevHash)
	sigHex, err := identity.SignRawHex(m.signer, AccountabilityLogDomain, []byte(entryHash))
	if err != nil {
		return nil, fmt.Errorf("vault: sign log entry: %w", err)
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO accountability_log (
			seq, entry_id, timestamp, member_id, actor_id, action, target,
			details_json, prev_hash, entry_hash, signer_pubkey, signature
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		nextSeq, entryID, tsStr, memberID, actorID, action, target,
		string(detailsBytes), prevHash, entryHash, signerPubStr, sigHex,
	)
	if err != nil {
		return nil, fmt.Errorf("vault: insert accountability_log: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("vault: commit accountability_log: %w", err)
	}

	return &LogEntry{
		Seq:          nextSeq,
		EntryID:      entryID,
		Timestamp:    now,
		MemberID:     memberID,
		ActorID:      actorID,
		Action:       action,
		Target:       target,
		DetailsJSON:  string(detailsBytes),
		PrevHash:     prevHash,
		EntryHash:    entryHash,
		SignerPubKey: signerPubStr,
		Signature:    sigHex,
	}, nil
}

// VerifyChain walks memberID's entire accountability_log via the read-only handle and verifies:
// 1. Contiguous sequence numbering starting at 1
// 2. prev_hash continuity from GenesisPrevHash
// 3. Recomputed SHA-256 entry_hash integrity
// 4. Ed25519 signature authenticity on every row
func (m *Manager) VerifyChain(ctx context.Context, memberID string) (ChainVerification, error) {
	db, err := m.getMemberDB(memberID)
	if err != nil {
		return ChainVerification{}, err
	}
	return verifyChainOnDB(ctx, db.ro, memberID)
}

func verifyChainOnDB(ctx context.Context, ro *sql.DB, memberID string) (ChainVerification, error) {
	now := time.Now().UTC()
	rows, err := ro.QueryContext(ctx, `
		SELECT seq, entry_id, timestamp, member_id, actor_id, action, target,
		       details_json, prev_hash, entry_hash, signer_pubkey, signature
		FROM accountability_log
		ORDER BY seq ASC`)
	if err != nil {
		return ChainVerification{}, fmt.Errorf("vault: query chain for %s: %w", memberID, err)
	}
	defer rows.Close()

	expectedSeq := int64(1)
	expectedPrev := GenesisPrevHash
	headHash := GenesisPrevHash
	var count int64

	for rows.Next() {
		var (
			seq                                                        int64
			entryID, tsStr, rowMember, actorID, action, target         string
			detailsJSON, prevHash, entryHash, signerPubStr, sigHex     string
		)
		if err := rows.Scan(
			&seq, &entryID, &tsStr, &rowMember, &actorID, &action, &target,
			&detailsJSON, &prevHash, &entryHash, &signerPubStr, &sigHex,
		); err != nil {
			return ChainVerification{}, fmt.Errorf("vault: scan chain row: %w", err)
		}

		fail := func(reason string) (ChainVerification, error) {
			v := ChainVerification{
				MemberID:    memberID,
				Valid:       false,
				Length:      count,
				HeadHash:    headHash,
				VerifiedAt:  now,
				BrokenAtSeq: seq,
				Reason:      reason,
			}
			return v, fmt.Errorf("%w: member=%s seq=%d: %s", ErrChainTampered, memberID, seq, reason)
		}

		if seq != expectedSeq {
			return fail(fmt.Sprintf("sequence gap: got %d, want %d", seq, expectedSeq))
		}
		if rowMember != memberID {
			return fail(fmt.Sprintf("member_id mismatch: got %q, want %q", rowMember, memberID))
		}
		if prevHash != expectedPrev {
			return fail(fmt.Sprintf("prev_hash broken: got %s, want %s", prevHash, expectedPrev))
		}
		recomputed := ComputeEntryHash(seq, entryID, tsStr, rowMember, actorID, action, target, detailsJSON, prevHash)
		if recomputed != entryHash {
			return fail(fmt.Sprintf("entry_hash mismatch: stored %s != computed %s", entryHash, recomputed))
		}
		pub, err := identity.ParsePublicKey(signerPubStr)
		if err != nil {
			return fail(fmt.Sprintf("invalid signer_pubkey: %v", err))
		}
		if err := identity.VerifyRawHex(pub, AccountabilityLogDomain, []byte(entryHash), sigHex); err != nil {
			return fail(fmt.Sprintf("invalid ed25519 signature: %v", err))
		}

		expectedPrev = entryHash
		headHash = entryHash
		expectedSeq++
		count++
	}
	if err := rows.Err(); err != nil {
		return ChainVerification{}, err
	}

	return ChainVerification{
		MemberID:   memberID,
		Valid:      true,
		Length:     count,
		HeadHash:   headHash,
		VerifiedAt: now,
	}, nil
}

// QueryAccountabilityLens executes a strictly read-only lens query over
// targetMemberID's isolated SQLite database without mutating or merging databases.
func (m *Manager) QueryAccountabilityLens(ctx context.Context, readerMemberID, targetMemberID string, opts LensQueryOptions) (*LensResult, error) {
	if !m.pol.CanReadAccountability(readerMemberID, targetMemberID) {
		return nil, fmt.Errorf("%w: %s may not inspect %s's accountability log", policy.ErrAccessDenied, readerMemberID, targetMemberID)
	}
	db, err := m.getMemberDB(targetMemberID)
	if err != nil {
		return nil, err
	}

	verification, verifyErr := verifyChainOnDB(ctx, db.ro, targetMemberID)

	limit := opts.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}

	var args []any
	var where []string
	if strings.TrimSpace(opts.Action) != "" {
		where = append(where, "action = ?")
		args = append(args, strings.TrimSpace(opts.Action))
	}
	if strings.TrimSpace(opts.Since) != "" {
		where = append(where, "timestamp >= ?")
		args = append(args, strings.TrimSpace(opts.Since))
	}
	query := `
		SELECT seq, entry_id, timestamp, member_id, actor_id, action, target,
		       details_json, prev_hash, entry_hash, signer_pubkey, signature
		FROM accountability_log`
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	query += " ORDER BY seq DESC LIMIT ?"
	args = append(args, limit)

	rows, err := db.ro.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("vault: query lens %s: %w", targetMemberID, err)
	}
	defer rows.Close()

	entries := make([]LogEntry, 0)
	for rows.Next() {
		var e LogEntry
		var tsStr string
		if err := rows.Scan(
			&e.Seq, &e.EntryID, &tsStr, &e.MemberID, &e.ActorID, &e.Action, &e.Target,
			&e.DetailsJSON, &e.PrevHash, &e.EntryHash, &e.SignerPubKey, &e.Signature,
		); err != nil {
			return nil, fmt.Errorf("vault: scan lens row: %w", err)
		}
		e.Timestamp, _ = time.Parse(time.RFC3339Nano, tsStr)
		entries = append(entries, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	res := &LensResult{
		ReaderMemberID: readerMemberID,
		TargetMemberID: targetMemberID,
		ReadOnly:       true,
		ChainValid:     verifyErr == nil && verification.Valid,
		ChainLength:    verification.Length,
		HeadHash:       verification.HeadHash,
		VerifiedAt:     verification.VerifiedAt,
		Entries:        entries,
	}
	if verifyErr != nil {
		res.ChainError = verifyErr.Error()
	}
	return res, nil
}

// PutRecord writes a personal record strictly inside memberID's own isolated vault
// and appends a hash-chained accountability log entry.
// Co-custodians cannot write into each other's personal vaults.
func (m *Manager) PutRecord(ctx context.Context, actorID, memberID, recPath, contentType string, payload []byte) error {
	if actorID != memberID && !m.pol.IsCustodian(actorID, memberID) {
		return fmt.Errorf("%w: %s does not have write custody over %s's vault", policy.ErrAccessDenied, actorID, memberID)
	}
	db, err := m.getMemberDB(memberID)
	if err != nil {
		return err
	}
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)

	db.writeMu.Lock()
	_, err = db.rw.ExecContext(ctx, `
		INSERT INTO records (path, content_type, payload, updated_at, updated_by)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(path) DO UPDATE SET
			content_type = excluded.content_type,
			payload = excluded.payload,
			updated_at = excluded.updated_at,
			updated_by = excluded.updated_by`,
		recPath, contentType, payload, nowStr, actorID,
	)
	db.writeMu.Unlock()
	if err != nil {
		return fmt.Errorf("vault: put record %s/%s: %w", memberID, recPath, err)
	}

	sum := sha256.Sum256(payload)
	_, err = m.AppendLog(ctx, memberID, actorID, "vault_record_written", recPath, map[string]any{
		"content_type": contentType,
		"size_bytes":   len(payload),
		"sha256":       hex.EncodeToString(sum[:]),
	})
	return err
}

// GetRecord reads a personal record from memberID's isolated vault.
// AccountabilityLens grants log visibility ONLY, never personal vault record reads.
func (m *Manager) GetRecord(ctx context.Context, actorID, memberID, recPath string) (*Record, error) {
	if actorID != memberID && !m.pol.IsCustodian(actorID, memberID) {
		return nil, fmt.Errorf("%w: %s cannot read personal records in %s's vault", policy.ErrAccessDenied, actorID, memberID)
	}
	db, err := m.getMemberDB(memberID)
	if err != nil {
		return nil, err
	}
	return getRecordFromDB(ctx, db.ro, memberID, recPath)
}

// RecordMeta summarizes a stored record without loading its payload bytes.
type RecordMeta struct {
	Path        string    `json:"path"`
	ContentType string    `json:"content_type"`
	SizeBytes   int64     `json:"size_bytes"`
	UpdatedAt   time.Time `json:"updated_at"`
	UpdatedBy   string    `json:"updated_by"`
}

// ListRecords returns record metadata in memberID's isolated vault matching optional prefix.
func (m *Manager) ListRecords(ctx context.Context, actorID, memberID, prefix string) ([]RecordMeta, error) {
	if actorID != memberID && !m.pol.IsCustodian(actorID, memberID) {
		return nil, fmt.Errorf("%w: %s cannot list personal records in %s's vault", policy.ErrAccessDenied, actorID, memberID)
	}
	db, err := m.getMemberDB(memberID)
	if err != nil {
		return nil, err
	}
	return listRecordsFromDB(ctx, db.ro, prefix)
}

// DeliverApprovedMail copies an approved porch envelope into the recipient's isolated vault DB
// at "mail/<envelopeID>.json" and records a tamper-evident accountability log entry.
func (m *Manager) DeliverApprovedMail(ctx context.Context, actorID, recipient, envelopeID string, envelopeJSON []byte) (string, error) {
	db, err := m.getMemberDB(recipient)
	if err != nil {
		return "", err
	}
	recPath := fmt.Sprintf("mail/%s.json", envelopeID)
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)

	db.writeMu.Lock()
	_, err = db.rw.ExecContext(ctx, `
		INSERT INTO records (path, content_type, payload, updated_at, updated_by)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(path) DO UPDATE SET
			content_type = excluded.content_type,
			payload = excluded.payload,
			updated_at = excluded.updated_at,
			updated_by = excluded.updated_by`,
		recPath, "application/json", envelopeJSON, nowStr, actorID,
	)
	db.writeMu.Unlock()
	if err != nil {
		return "", fmt.Errorf("vault: deliver approved mail %s to %s: %w", envelopeID, recipient, err)
	}

	sum := sha256.Sum256(envelopeJSON)
	_, err = m.AppendLog(ctx, recipient, actorID, "porch_mail_delivered", recPath, map[string]any{
		"envelope_id": envelopeID,
		"size_bytes":  len(envelopeJSON),
		"sha256":      hex.EncodeToString(sum[:]),
	})
	return recPath, err
}

func (m *Manager) getSharedDB(vaultID string) (*memberDB, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	db, ok := m.shared[vaultID]
	if !ok {
		return nil, fmt.Errorf("%w: shared vault %s", ErrVaultNotFound, vaultID)
	}
	return db, nil
}

// PutSharedRecord writes a record into a configured shared vault (e.g., family_archive)
// enforcing policy writers and appending a hash-chained log entry to actorID's log.
func (m *Manager) PutSharedRecord(ctx context.Context, actorID, vaultID, recPath, contentType string, payload []byte) error {
	if !m.pol.CanWriteSharedVault(actorID, vaultID) {
		return fmt.Errorf("%w: %s is not a writer of shared vault %s", policy.ErrAccessDenied, actorID, vaultID)
	}
	db, err := m.getSharedDB(vaultID)
	if err != nil {
		return err
	}
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)

	db.writeMu.Lock()
	_, err = db.rw.ExecContext(ctx, `
		INSERT INTO records (path, content_type, payload, updated_at, updated_by)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(path) DO UPDATE SET
			content_type = excluded.content_type,
			payload = excluded.payload,
			updated_at = excluded.updated_at,
			updated_by = excluded.updated_by`,
		recPath, contentType, payload, nowStr, actorID,
	)
	db.writeMu.Unlock()
	if err != nil {
		return fmt.Errorf("vault: put shared record %s/%s: %w", vaultID, recPath, err)
	}

	sum := sha256.Sum256(payload)
	_, _ = m.AppendLog(ctx, actorID, actorID, "shared_vault_written", vaultID+"/"+recPath, map[string]any{
		"vault":        vaultID,
		"content_type": contentType,
		"size_bytes":   len(payload),
		"sha256":       hex.EncodeToString(sum[:]),
	})
	return nil
}

// GetSharedRecord reads a record from a shared vault enforcing policy readers.
func (m *Manager) GetSharedRecord(ctx context.Context, actorID, vaultID, recPath string) (*Record, error) {
	if !m.pol.CanReadSharedVault(actorID, vaultID) {
		return nil, fmt.Errorf("%w: %s is not a reader of shared vault %s", policy.ErrAccessDenied, actorID, vaultID)
	}
	db, err := m.getSharedDB(vaultID)
	if err != nil {
		return nil, err
	}
	return getRecordFromDB(ctx, db.ro, vaultID, recPath)
}

// ListSharedRecords lists record metadata in a shared vault enforcing policy readers.
func (m *Manager) ListSharedRecords(ctx context.Context, actorID, vaultID, prefix string) ([]RecordMeta, error) {
	if !m.pol.CanReadSharedVault(actorID, vaultID) {
		return nil, fmt.Errorf("%w: %s is not a reader of shared vault %s", policy.ErrAccessDenied, actorID, vaultID)
	}
	db, err := m.getSharedDB(vaultID)
	if err != nil {
		return nil, err
	}
	return listRecordsFromDB(ctx, db.ro, prefix)
}

func getRecordFromDB(ctx context.Context, ro *sql.DB, scope, recPath string) (*Record, error) {
	var rec Record
	var tsStr string
	err := ro.QueryRowContext(ctx, `
		SELECT path, content_type, payload, updated_at, updated_by
		FROM records WHERE path = ?`, recPath,
	).Scan(&rec.Path, &rec.ContentType, &rec.Payload, &tsStr, &rec.UpdatedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrRecordNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("vault: get record %s/%s: %w", scope, recPath, err)
	}
	rec.UpdatedAt, _ = time.Parse(time.RFC3339Nano, tsStr)
	return &rec, nil
}

func listRecordsFromDB(ctx context.Context, ro *sql.DB, prefix string) ([]RecordMeta, error) {
	var rows *sql.Rows
	var err error
	if strings.TrimSpace(prefix) != "" {
		rows, err = ro.QueryContext(ctx, `
			SELECT path, content_type, length(payload), updated_at, updated_by
			FROM records WHERE path LIKE ? ORDER BY path ASC LIMIT 500`, prefix+"%")
	} else {
		rows, err = ro.QueryContext(ctx, `
			SELECT path, content_type, length(payload), updated_at, updated_by
			FROM records ORDER BY path ASC LIMIT 500`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]RecordMeta, 0)
	for rows.Next() {
		var meta RecordMeta
		var tsStr string
		if err := rows.Scan(&meta.Path, &meta.ContentType, &meta.SizeBytes, &tsStr, &meta.UpdatedBy); err != nil {
			return nil, err
		}
		meta.UpdatedAt, _ = time.Parse(time.RFC3339Nano, tsStr)
		out = append(out, meta)
	}
	return out, rows.Err()
}
