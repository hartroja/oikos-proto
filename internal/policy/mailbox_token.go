package policy

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/hartroja/oikos-proto/internal/identity"
)

const (
	MailboxTokenDomain  = "oikos-mailbox-token/v0.1"
	MaxPorchPayloadSize = 10 * 1024 * 1024 // 10 MiB hard ceiling (SPEC.md §4)
)

var (
	ErrInvalidMailboxToken    = errors.New("policy: invalid mailbox token")
	ErrExpiredMailboxToken    = errors.New("policy: mailbox token expired")
	ErrUnauthorizedIssuer     = errors.New("policy: mailbox token issuer is not in authority chain")
	ErrRecipientNotAllowed    = errors.New("policy: recipient not allowed by mailbox token")
	ErrPayloadTooLarge        = errors.New("policy: payload exceeds mailbox token limit")
)

// MailboxToken authorizes an external sender to make write-only drops on Stream 0x04.
type MailboxToken struct {
	TokenID           string    `json:"token_id"`
	HouseName         string    `json:"house_name"`
	SenderLabel       string    `json:"sender_label"`
	AllowedRecipients []string  `json:"allowed_recipients,omitempty"`
	IssuerMemberID    string    `json:"issuer_member_id"`
	IssuerPubKey      string    `json:"issuer_pubkey"`
	IssuedAt          time.Time `json:"issued_at"`
	ExpiresAt         time.Time `json:"expires_at"`
	MaxBytes          int64     `json:"max_bytes"`
	Signature         string    `json:"signature"`
}

type mailboxTokenSigningPayload struct {
	TokenID           string   `json:"token_id"`
	HouseName         string   `json:"house_name"`
	SenderLabel       string   `json:"sender_label"`
	AllowedRecipients []string `json:"allowed_recipients,omitempty"`
	IssuerMemberID    string   `json:"issuer_member_id"`
	IssuerPubKey      string   `json:"issuer_pubkey"`
	IssuedAt          string   `json:"issued_at"`
	ExpiresAt         string   `json:"expires_at"`
	MaxBytes          int64    `json:"max_bytes"`
}

func (t *MailboxToken) signingPayload() mailboxTokenSigningPayload {
	return mailboxTokenSigningPayload{
		TokenID:           t.TokenID,
		HouseName:         t.HouseName,
		SenderLabel:       t.SenderLabel,
		AllowedRecipients: t.AllowedRecipients,
		IssuerMemberID:    t.IssuerMemberID,
		IssuerPubKey:      t.IssuerPubKey,
		IssuedAt:          t.IssuedAt.UTC().Format(time.RFC3339Nano),
		ExpiresAt:         t.ExpiresAt.UTC().Format(time.RFC3339Nano),
		MaxBytes:          t.MaxBytes,
	}
}

// MintMailboxTokenParams configures a newly minted MailboxToken.
type MintMailboxTokenParams struct {
	HouseName         string
	SenderLabel       string
	AllowedRecipients []string
	IssuerMemberID    string
	TTL               time.Duration
	MaxBytes          int64
}

// MintMailboxToken creates and Ed25519-signs a MailboxToken.
func MintMailboxToken(params MintMailboxTokenParams, signer ed25519.PrivateKey, now time.Time) (*MailboxToken, error) {
	if len(signer) != ed25519.PrivateKeySize {
		return nil, identity.ErrInvalidPrivateKey
	}
	if strings.TrimSpace(params.SenderLabel) == "" {
		return nil, fmt.Errorf("%w: sender_label required", ErrInvalidMailboxToken)
	}
	if strings.TrimSpace(params.IssuerMemberID) == "" {
		return nil, fmt.Errorf("%w: issuer_member_id required", ErrInvalidMailboxToken)
	}
	if params.TTL <= 0 {
		params.TTL = 30 * 24 * time.Hour
	}
	maxBytes := params.MaxBytes
	if maxBytes <= 0 || maxBytes > MaxPorchPayloadSize {
		maxBytes = MaxPorchPayloadSize
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		return nil, fmt.Errorf("policy: generate token id: %w", err)
	}

	var recipients []string
	if len(params.AllowedRecipients) > 0 {
		recipients = make([]string, len(params.AllowedRecipients))
		copy(recipients, params.AllowedRecipients)
	}

	issuerPub := signer.Public().(ed25519.PublicKey)
	tok := &MailboxToken{
		TokenID:           "mbx_" + hex.EncodeToString(idBytes),
		HouseName:         params.HouseName,
		SenderLabel:       strings.TrimSpace(params.SenderLabel),
		AllowedRecipients: recipients,
		IssuerMemberID:    params.IssuerMemberID,
		IssuerPubKey:      identity.FormatPublicKey(issuerPub),
		IssuedAt:          now,
		ExpiresAt:         now.Add(params.TTL),
		MaxBytes:          maxBytes,
	}
	sigHex, err := identity.SignCanonicalHex(signer, MailboxTokenDomain, tok.signingPayload())
	if err != nil {
		return nil, err
	}
	tok.Signature = sigHex
	return tok, nil
}

// VerifyMailboxToken cryptographically verifies a MailboxToken against the household's authority chain
// entirely in memory (zero disk I/O).
func VerifyMailboxToken(tok *MailboxToken, authChain []identity.AuthorityMember, now time.Time) error {
	if tok == nil || tok.TokenID == "" || tok.Signature == "" || tok.IssuerMemberID == "" {
		return ErrInvalidMailboxToken
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	if !now.Before(tok.ExpiresAt) {
		return ErrExpiredMailboxToken
	}
	if tok.MaxBytes <= 0 || tok.MaxBytes > MaxPorchPayloadSize {
		return ErrPayloadTooLarge
	}

	var issuerKey ed25519.PublicKey
	for _, m := range authChain {
		if m.MemberID == tok.IssuerMemberID && len(m.PublicKey) == ed25519.PublicKeySize {
			issuerKey = m.PublicKey
			break
		}
	}
	if len(issuerKey) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: %s", ErrUnauthorizedIssuer, tok.IssuerMemberID)
	}
	if identity.FormatPublicKey(issuerKey) != tok.IssuerPubKey {
		return fmt.Errorf("%w: key mismatch for %s", ErrUnauthorizedIssuer, tok.IssuerMemberID)
	}
	if err := identity.VerifyCanonicalHex(issuerKey, MailboxTokenDomain, tok.signingPayload(), tok.Signature); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidMailboxToken, err)
	}
	return nil
}

// AllowsRecipient returns nil if recipient is permitted by the token scope.
func (t *MailboxToken) AllowsRecipient(recipient string) error {
	if len(t.AllowedRecipients) == 0 {
		return nil
	}
	for _, r := range t.AllowedRecipients {
		if r == recipient {
			return nil
		}
	}
	return fmt.Errorf("%w: %s", ErrRecipientNotAllowed, recipient)
}

// Encode serializes the MailboxToken into a compact URL-safe base64 string prefixed with "oikos_mbx1.".
func (t *MailboxToken) Encode() (string, error) {
	raw, err := json.Marshal(t)
	if err != nil {
		return "", fmt.Errorf("policy: marshal mailbox token: %w", err)
	}
	return "oikos_mbx1." + base64.RawURLEncoding.EncodeToString(raw), nil
}

// DecodeMailboxToken parses either a compact "oikos_mbx1.<b64>" string or raw JSON.
func DecodeMailboxToken(s string) (*MailboxToken, error) {
	trimmed := strings.TrimSpace(s)
	var raw []byte
	if strings.HasPrefix(trimmed, "{") {
		raw = []byte(trimmed)
	} else {
		trimmed = strings.TrimPrefix(trimmed, "oikos_mbx1.")
		var err error
		raw, err = base64.RawURLEncoding.DecodeString(trimmed)
		if err != nil {
			return nil, fmt.Errorf("%w: base64 decode: %v", ErrInvalidMailboxToken, err)
		}
	}
	var tok MailboxToken
	if err := json.Unmarshal(raw, &tok); err != nil {
		return nil, fmt.Errorf("%w: json decode: %v", ErrInvalidMailboxToken, err)
	}
	return &tok, nil
}
