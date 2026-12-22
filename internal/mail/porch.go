package mail

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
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
	StatusPending       = "pending"
	StatusHeldForParent = "held_for_parent"
	StatusApproved      = "approved"
	StatusRejected      = "rejected"
)

var (
	ErrTokenRevoked       = errors.New("mail: mailbox token has been revoked")
	ErrEnvelopeNotFound   = errors.New("mail: envelope not found")
	ErrInvalidDecision    = errors.New("mail: invalid triage decision (want approved or rejected)")
	ErrTriageUnauthorized = errors.New("mail: actor is not authorized to triage this envelope")
)

// IncomingEnvelope is submitted by an external sender on Stream 0x04.
type IncomingEnvelope struct {
	Recipient   string `json:"recipient"`
	Subject     string `json:"subject"`
	ContentType string `json:"content_type,omitempty"`
	Body        []byte `json:"body"`
}

// Envelope represents a quarantined message persisted in porch_inbox.db.
type Envelope struct {
	EnvelopeID       string    `json:"envelope_id"`
	TokenID          string    `json:"token_id"`
	SenderLabel      string    `json:"sender_label"`
	SenderEndpointID string    `json:"sender_endpoint_id"`
	Recipient        string    `json:"recipient"`
	Subject          string    `json:"subject"`
	ContentType      string    `json:"content_type"`
	Body             []byte    `json:"body"`
	SizeBytes        int64     `json:"size_bytes"`
	Status           string    `json:"status"`
	ReceivedAt       time.Time `json:"received_at"`
	TriagedBy        string    `json:"triaged_by,omitempty"`
	TriagedAt        string    `json:"triaged_at,omitempty"`
	TriageNote       string    `json:"triage_note,omitempty"`
}

// RevocationRecord captures a revoked MailboxToken cached in memory and persisted in porch_inbox.db.
type RevocationRecord struct {
	TokenID   string    `json:"token_id"`
	RevokedBy string    `json:"revoked_by"`
	RevokedAt time.Time `json:"revoked_at"`
	Reason    string    `json:"reason"`
}

// ListFilter filters porch inbox listing queries.
type ListFilter struct {
	Recipient string
	Status    string
	Limit     int
}

// Porch manages the quarantined porch_inbox.db ingress queue and in-memory MailboxToken gate.
type Porch struct {
	pol      *policy.Policy
	resolver *identity.AuthorityResolver
	dbPath   string
	db       *sql.DB

	writeMu sync.Mutex

	revMu   sync.RWMutex
	revoked map[string]RevocationRecord
}

// OpenPorch opens (or initializes) the quarantined porch_inbox.db in WAL mode and loads all
// revoked_tokens into memory so Stream 0x04 performs zero disk I/O for rejected drops.
func OpenPorch(pol *policy.Policy, resolver *identity.AuthorityResolver, dbPath string) (*Porch, error) {
	if pol == nil {
		return nil, errors.New("mail: nil policy")
	}
	if resolver == nil {
		return nil, errors.New("mail: nil authority resolver")
	}
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		return nil, fmt.Errorf("mail: mkdir %s: %w", filepath.Dir(dbPath), err)
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("mail: open porch_inbox.db: %w", err)
	}
	db.SetMaxOpenConns(1)

	for _, pragma := range []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA synchronous=FULL;",
		"PRAGMA foreign_keys=ON;",
		"PRAGMA busy_timeout=5000;",
	} {
		if _, err := db.Exec(pragma); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("mail: %s: %w", pragma, err)
		}
	}

	schema := `
CREATE TABLE IF NOT EXISTS porch_envelopes (
	envelope_id        TEXT PRIMARY KEY,
	token_id           TEXT NOT NULL,
	sender_label       TEXT NOT NULL,
	sender_endpoint_id TEXT NOT NULL,
	recipient          TEXT NOT NULL,
	subject            TEXT NOT NULL,
	content_type       TEXT NOT NULL,
	body               BLOB NOT NULL,
	size_bytes         INTEGER NOT NULL,
	status             TEXT NOT NULL,
	received_at        TEXT NOT NULL,
	triaged_by         TEXT NOT NULL DEFAULT '',
	triaged_at         TEXT NOT NULL DEFAULT '',
	triage_note        TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_porch_status ON porch_envelopes(status);
CREATE INDEX IF NOT EXISTS idx_porch_recipient ON porch_envelopes(recipient);

CREATE TABLE IF NOT EXISTS revoked_tokens (
	token_id   TEXT PRIMARY KEY,
	revoked_by TEXT NOT NULL,
	revoked_at TEXT NOT NULL,
	reason     TEXT NOT NULL
);
`
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("mail: init porch schema: %w", err)
	}

	p := &Porch{
		pol:      pol,
		resolver: resolver,
		dbPath:   dbPath,
		db:       db,
		revoked:  make(map[string]RevocationRecord),
	}
	if err := p.loadRevocationsIntoMemory(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return p, nil
}

func (p *Porch) loadRevocationsIntoMemory() error {
	rows, err := p.db.Query("SELECT token_id, revoked_by, revoked_at, reason FROM revoked_tokens")
	if err != nil {
		return fmt.Errorf("mail: load revoked_tokens: %w", err)
	}
	defer rows.Close()

	p.revMu.Lock()
	defer p.revMu.Unlock()
	for rows.Next() {
		var rec RevocationRecord
		var tsStr string
		if err := rows.Scan(&rec.TokenID, &rec.RevokedBy, &tsStr, &rec.Reason); err != nil {
			return fmt.Errorf("mail: scan revoked_tokens: %w", err)
		}
		rec.RevokedAt, _ = time.Parse(time.RFC3339Nano, tsStr)
		p.revoked[rec.TokenID] = rec
	}
	return rows.Err()
}

// Close closes porch_inbox.db cleanly.
func (p *Porch) Close() error {
	return p.db.Close()
}

// IsTokenRevoked performs an O(1) in-memory check against revoked_tokens.
func (p *Porch) IsTokenRevoked(tokenID string) bool {
	p.revMu.RLock()
	defer p.revMu.RUnlock()
	_, ok := p.revoked[tokenID]
	return ok
}

// RevokeToken adds tokenID to the in-memory revocation set immediately and persists it to disk.
func (p *Porch) RevokeToken(ctx context.Context, tokenID, revokedBy, reason string, now time.Time) (*RevocationRecord, error) {
	tokenID = strings.TrimSpace(tokenID)
	if tokenID == "" {
		return nil, errors.New("mail: token_id is required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	rec := RevocationRecord{
		TokenID:   tokenID,
		RevokedBy: revokedBy,
		RevokedAt: now,
		Reason:    strings.TrimSpace(reason),
	}

	p.writeMu.Lock()
	_, err := p.db.ExecContext(ctx, `
		INSERT INTO revoked_tokens (token_id, revoked_by, revoked_at, reason)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(token_id) DO UPDATE SET
			revoked_by = excluded.revoked_by,
			revoked_at = excluded.revoked_at,
			reason = excluded.reason`,
		rec.TokenID, rec.RevokedBy, rec.RevokedAt.Format(time.RFC3339Nano), rec.Reason,
	)
	p.writeMu.Unlock()
	if err != nil {
		return nil, fmt.Errorf("mail: persist revoked token: %w", err)
	}

	p.revMu.Lock()
	p.revoked[rec.TokenID] = rec
	p.revMu.Unlock()

	return &rec, nil
}

// ListRevokedTokens returns all revoked tokens currently in memory.
func (p *Porch) ListRevokedTokens() []RevocationRecord {
	p.revMu.RLock()
	defer p.revMu.RUnlock()
	out := make([]RevocationRecord, 0, len(p.revoked))
	for _, r := range p.revoked {
		out = append(out, r)
	}
	return out
}

// VerifyTokenInMemory executes the fail-closed in-memory gate BEFORE any payload bytes
// are written to porch_inbox.db.
func (p *Porch) VerifyTokenInMemory(tok *policy.MailboxToken, recipient string, payloadSize int64, now time.Time) error {
	if tok == nil {
		return policy.ErrInvalidMailboxToken
	}
	if payloadSize < 0 || payloadSize > policy.MaxPorchPayloadSize {
		return policy.ErrPayloadTooLarge
	}
	// 1. In-memory revocation check (zero disk I/O)
	if p.IsTokenRevoked(tok.TokenID) {
		return fmt.Errorf("%w: %s", ErrTokenRevoked, tok.TokenID)
	}
	// 2. In-memory Ed25519 signature & authority chain verification
	if err := policy.VerifyMailboxToken(tok, p.resolver.Chain(), now); err != nil {
		return err
	}
	// 3. Enforce per-token max payload ceiling
	if payloadSize > tok.MaxBytes {
		return policy.ErrPayloadTooLarge
	}
	// 4. Enforce token recipient scope and household membership
	if err := tok.AllowsRecipient(recipient); err != nil {
		return err
	}
	if !p.pol.HasMember(recipient) {
		return fmt.Errorf("%w: %s", policy.ErrUnknownMember, recipient)
	}
	return nil
}

// ReceiveEnvelope verifies the MailboxToken and revocation status strictly in memory first,
// then persists the quarantined envelope into porch_inbox.db.
// Mail addressed to any child recipient is automatically tagged status = "held_for_parent".
func (p *Porch) ReceiveEnvelope(ctx context.Context, tok *policy.MailboxToken, senderEndpointID string, env IncomingEnvelope, now time.Time) (*Envelope, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	sizeBytes := int64(len(env.Body))
	if err := p.VerifyTokenInMemory(tok, env.Recipient, sizeBytes, now); err != nil {
		return nil, err
	}

	status := StatusPending
	if p.pol.IsChild(env.Recipient) {
		status = StatusHeldForParent
	}

	contentType := strings.TrimSpace(env.ContentType)
	if contentType == "" {
		contentType = "text/plain; charset=utf-8"
	}

	idBytes := make([]byte, 12)
	if _, err := rand.Read(idBytes); err != nil {
		return nil, fmt.Errorf("mail: generate envelope id: %w", err)
	}

	stored := &Envelope{
		EnvelopeID:       "env_" + hex.EncodeToString(idBytes),
		TokenID:          tok.TokenID,
		SenderLabel:      tok.SenderLabel,
		SenderEndpointID: senderEndpointID,
		Recipient:        env.Recipient,
		Subject:          strings.TrimSpace(env.Subject),
		ContentType:      contentType,
		Body:             env.Body,
		SizeBytes:        sizeBytes,
		Status:           status,
		ReceivedAt:       now,
	}

	p.writeMu.Lock()
	_, err := p.db.ExecContext(ctx, `
		INSERT INTO porch_envelopes (
			envelope_id, token_id, sender_label, sender_endpoint_id,
			recipient, subject, content_type, body, size_bytes, status, received_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		stored.EnvelopeID, stored.TokenID, stored.SenderLabel, stored.SenderEndpointID,
		stored.Recipient, stored.Subject, stored.ContentType, stored.Body, stored.SizeBytes,
		stored.Status, stored.ReceivedAt.Format(time.RFC3339Nano),
	)
	p.writeMu.Unlock()
	if err != nil {
		return nil, fmt.Errorf("mail: persist envelope: %w", err)
	}
	return stored, nil
}

// GetEnvelope retrieves a single quarantined envelope by ID.
func (p *Porch) GetEnvelope(ctx context.Context, envelopeID string) (*Envelope, error) {
	var e Envelope
	var tsStr string
	err := p.db.QueryRowContext(ctx, `
		SELECT envelope_id, token_id, sender_label, sender_endpoint_id,
		       recipient, subject, content_type, body, size_bytes, status,
		       received_at, triaged_by, triaged_at, triage_note
		FROM porch_envelopes WHERE envelope_id = ?`, envelopeID,
	).Scan(
		&e.EnvelopeID, &e.TokenID, &e.SenderLabel, &e.SenderEndpointID,
		&e.Recipient, &e.Subject, &e.ContentType, &e.Body, &e.SizeBytes, &e.Status,
		&tsStr, &e.TriagedBy, &e.TriagedAt, &e.TriageNote,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrEnvelopeNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("mail: get envelope: %w", err)
	}
	e.ReceivedAt, _ = time.Parse(time.RFC3339Nano, tsStr)
	return &e, nil
}

// ListEnvelopes returns envelopes from porch_inbox.db matching filter, newest first.
func (p *Porch) ListEnvelopes(ctx context.Context, filter ListFilter) ([]Envelope, error) {
	limit := filter.Limit
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	var where []string
	var args []any
	if strings.TrimSpace(filter.Recipient) != "" {
		where = append(where, "recipient = ?")
		args = append(args, strings.TrimSpace(filter.Recipient))
	}
	if strings.TrimSpace(filter.Status) != "" {
		where = append(where, "status = ?")
		args = append(args, strings.TrimSpace(filter.Status))
	}

	query := `
		SELECT envelope_id, token_id, sender_label, sender_endpoint_id,
		       recipient, subject, content_type, body, size_bytes, status,
		       received_at, triaged_by, triaged_at, triage_note
		FROM porch_envelopes`
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	query += " ORDER BY received_at DESC LIMIT ?"
	args = append(args, limit)

	rows, err := p.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("mail: list envelopes: %w", err)
	}
	defer rows.Close()

	out := make([]Envelope, 0)
	for rows.Next() {
		var e Envelope
		var tsStr string
		if err := rows.Scan(
			&e.EnvelopeID, &e.TokenID, &e.SenderLabel, &e.SenderEndpointID,
			&e.Recipient, &e.Subject, &e.ContentType, &e.Body, &e.SizeBytes, &e.Status,
			&tsStr, &e.TriagedBy, &e.TriagedAt, &e.TriageNote,
		); err != nil {
			return nil, fmt.Errorf("mail: scan envelope: %w", err)
		}
		e.ReceivedAt, _ = time.Parse(time.RFC3339Nano, tsStr)
		out = append(out, e)
	}
	return out, rows.Err()
}

// TriageEnvelope approves or rejects a quarantined porch envelope.
// Envelopes held_for_parent (or addressed to a child) may only be triaged by a designated
// custodian or the currently active Household Authority.
func (p *Porch) TriageEnvelope(ctx context.Context, envelopeID, actorMemberID, decision, note string, now time.Time) (*Envelope, error) {
	if decision != StatusApproved && decision != StatusRejected {
		return nil, ErrInvalidDecision
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	env, err := p.GetEnvelope(ctx, envelopeID)
	if err != nil {
		return nil, err
	}

	active, authErr := p.resolver.ResolveActive(now)
	isActiveAuth := authErr == nil && active.Member.MemberID == actorMemberID

	if env.Status == StatusHeldForParent || p.pol.IsChild(env.Recipient) {
		if !p.pol.IsCustodian(actorMemberID, env.Recipient) && !isActiveAuth {
			return nil, fmt.Errorf("%w: %s is not a custodian of %s", ErrTriageUnauthorized, actorMemberID, env.Recipient)
		}
	} else {
		if actorMemberID != env.Recipient && !isActiveAuth {
			return nil, fmt.Errorf("%w: %s cannot triage %s's mail", ErrTriageUnauthorized, actorMemberID, env.Recipient)
		}
	}

	triagedAt := now.Format(time.RFC3339Nano)
	p.writeMu.Lock()
	_, err = p.db.ExecContext(ctx, `
		UPDATE porch_envelopes
		SET status = ?, triaged_by = ?, triaged_at = ?, triage_note = ?
		WHERE envelope_id = ?`,
		decision, actorMemberID, triagedAt, strings.TrimSpace(note), envelopeID,
	)
	p.writeMu.Unlock()
	if err != nil {
		return nil, fmt.Errorf("mail: triage envelope: %w", err)
	}

	env.Status = decision
	env.TriagedBy = actorMemberID
	env.TriagedAt = triagedAt
	env.TriageNote = strings.TrimSpace(note)
	return env, nil
}
