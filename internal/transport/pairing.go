//go:build !js

package transport

import (
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/hartroja/oikos-proto/internal/policy"
)

const pairingAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789" // unambiguous characters (no 0/O, 1/I)

var (
	ErrPairingCodeInvalid = errors.New("transport: invalid or expired pairing code")
)

// PairingInvite represents a single-use, short-lived invite code created by the active authority
// so a family member can pair their phone in one tap with zero hex copy-paste.
type PairingInvite struct {
	Code            string    `json:"code"`
	DeviceName      string    `json:"device_name"`
	Owner           string    `json:"owner"`
	LeaseTTLHours   int       `json:"lease_ttl_hours"`
	AllowedPrefixes []string  `json:"allowed_prefixes"`
	CanExport       bool      `json:"can_export"`
	CreatedBy       string    `json:"created_by"`
	CreatedAt       time.Time `json:"created_at"`
	ExpiresAt       time.Time `json:"expires_at"`
}

type pairingStore struct {
	mu      sync.Mutex
	invites map[string]*PairingInvite
}

func newPairingStore() *pairingStore {
	return &pairingStore{invites: make(map[string]*PairingInvite)}
}

func generatePairingCode() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	chars := make([]byte, 8)
	for i := range b {
		chars[i] = pairingAlphabet[int(b[i])%len(pairingAlphabet)]
	}
	return fmt.Sprintf("OIKOS-%s-%s", string(chars[:4]), string(chars[4:])), nil
}

func normalizePairingCode(code string) string {
	return strings.ToUpper(strings.TrimSpace(code))
}

// Create generates a new single-use pairing code valid for ttl (default 15 minutes).
func (ps *pairingStore) Create(inv PairingInvite, ttl time.Duration, now time.Time) (*PairingInvite, error) {
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	code, err := generatePairingCode()
	if err != nil {
		return nil, err
	}
	inv.Code = code
	inv.CreatedAt = now.UTC()
	inv.ExpiresAt = now.UTC().Add(ttl)

	ps.mu.Lock()
	defer ps.mu.Unlock()
	// Prune expired invites opportunistically.
	for k, existing := range ps.invites {
		if !now.Before(existing.ExpiresAt) {
			delete(ps.invites, k)
		}
	}
	cp := inv
	ps.invites[code] = &cp
	return &cp, nil
}

// Consume atomically validates and deletes a single-use pairing code so it cannot be replayed.
func (ps *pairingStore) Consume(code string, now time.Time) (*PairingInvite, error) {
	norm := normalizePairingCode(code)
	if norm == "" {
		return nil, ErrPairingCodeInvalid
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	ps.mu.Lock()
	defer ps.mu.Unlock()
	inv, ok := ps.invites[norm]
	if !ok {
		return nil, ErrPairingCodeInvalid
	}
	delete(ps.invites, norm)
	if !now.Before(inv.ExpiresAt) {
		return nil, ErrPairingCodeInvalid
	}
	return inv, nil
}

// ListActive returns all unexpired pending pairing invites.
func (ps *pairingStore) ListActive(now time.Time) []PairingInvite {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	ps.mu.Lock()
	defer ps.mu.Unlock()
	out := make([]PairingInvite, 0, len(ps.invites))
	for k, inv := range ps.invites {
		if !now.Before(inv.ExpiresAt) {
			delete(ps.invites, k)
			continue
		}
		out = append(out, *inv)
	}
	return out
}

// BuildDeviceConfig converts a consumed PairingInvite + authenticated remote public key into a DeviceConfig.
func (inv *PairingInvite) BuildDeviceConfig(remotePubKeyStr, overrideName string) policy.DeviceConfig {
	name := strings.TrimSpace(inv.DeviceName)
	if name == "" {
		name = strings.TrimSpace(overrideName)
	}
	if name == "" {
		name = inv.Owner + "-device"
	}
	ttl := inv.LeaseTTLHours
	if ttl <= 0 {
		ttl = 72
	}
	prefixes := append([]string(nil), inv.AllowedPrefixes...)
	if len(prefixes) == 0 {
		prefixes = []string{inv.Owner + "/", "family_archive/"}
	}
	return policy.DeviceConfig{
		Name:            name,
		Owner:           inv.Owner,
		PublicKey:       remotePubKeyStr,
		LeaseTTLHours:   ttl,
		AllowedPrefixes: prefixes,
		CanExport:       inv.CanExport,
	}
}
