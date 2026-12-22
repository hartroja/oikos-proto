package policy

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/hartroja/oikos-proto/internal/identity"
)

const DeviceLeaseDomain = "oikos-device-lease/v0.1"

var (
	ErrLeaseExpired     = errors.New("policy: device capability lease expired")
	ErrLeaseInvalid     = errors.New("policy: invalid device capability lease")
	ErrPrefixDisallowed = errors.New("policy: path prefix not permitted by device lease")
	ErrExportDisallowed = errors.New("policy: device lease prohibits export")
)

// DeviceLease is a signed, time-bounded capability token issued on Stream 0x01.
type DeviceLease struct {
	LeaseID         string    `json:"lease_id"`
	DeviceName      string    `json:"device_name"`
	Owner           string    `json:"owner"`
	DevicePubKey    string    `json:"device_pubkey"`
	IssuedAt        time.Time `json:"issued_at"`
	ExpiresAt       time.Time `json:"expires_at"`
	AllowedPrefixes []string  `json:"allowed_prefixes"`
	CanExport       bool      `json:"can_export"`
	IssuerMemberID  string    `json:"issuer_member_id"`
	IssuerPubKey    string    `json:"issuer_pubkey"`
	Signature       string    `json:"signature"`
}

type leaseSigningPayload struct {
	LeaseID         string   `json:"lease_id"`
	DeviceName      string   `json:"device_name"`
	Owner           string   `json:"owner"`
	DevicePubKey    string   `json:"device_pubkey"`
	IssuedAt        string   `json:"issued_at"`
	ExpiresAt       string   `json:"expires_at"`
	AllowedPrefixes []string `json:"allowed_prefixes"`
	CanExport       bool     `json:"can_export"`
	IssuerMemberID  string   `json:"issuer_member_id"`
	IssuerPubKey    string   `json:"issuer_pubkey"`
}

func (l *DeviceLease) signingPayload() leaseSigningPayload {
	return leaseSigningPayload{
		LeaseID:         l.LeaseID,
		DeviceName:      l.DeviceName,
		Owner:           l.Owner,
		DevicePubKey:    l.DevicePubKey,
		IssuedAt:        l.IssuedAt.UTC().Format(time.RFC3339Nano),
		ExpiresAt:       l.ExpiresAt.UTC().Format(time.RFC3339Nano),
		AllowedPrefixes: l.AllowedPrefixes,
		CanExport:       l.CanExport,
		IssuerMemberID:  l.IssuerMemberID,
		IssuerPubKey:    l.IssuerPubKey,
	}
}

// IssueDeviceLease creates and Ed25519-signs a capability lease for an allowlisted device.
func IssueDeviceLease(device DeviceConfig, issuerMemberID string, signer ed25519.PrivateKey, now time.Time) (*DeviceLease, error) {
	if len(signer) != ed25519.PrivateKeySize {
		return nil, identity.ErrInvalidPrivateKey
	}
	if device.LeaseTTLHours <= 0 {
		return nil, fmt.Errorf("%w: non-positive lease_ttl_hours", ErrLeaseInvalid)
	}
	devPub, err := identity.ParsePublicKey(device.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("%w: device key: %v", ErrLeaseInvalid, err)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		return nil, fmt.Errorf("policy: generate lease id: %w", err)
	}

	prefixes := make([]string, len(device.AllowedPrefixes))
	copy(prefixes, device.AllowedPrefixes)

	issuerPub := signer.Public().(ed25519.PublicKey)
	lease := &DeviceLease{
		LeaseID:         hex.EncodeToString(idBytes),
		DeviceName:      device.Name,
		Owner:           device.Owner,
		DevicePubKey:    identity.FormatPublicKey(devPub),
		IssuedAt:        now,
		ExpiresAt:       now.Add(time.Duration(device.LeaseTTLHours) * time.Hour),
		AllowedPrefixes: prefixes,
		CanExport:       device.CanExport,
		IssuerMemberID:  issuerMemberID,
		IssuerPubKey:    identity.FormatPublicKey(issuerPub),
	}
	sigHex, err := identity.SignCanonicalHex(signer, DeviceLeaseDomain, lease.signingPayload())
	if err != nil {
		return nil, err
	}
	lease.Signature = sigHex
	return lease, nil
}

// VerifyDeviceLease validates the Ed25519 signature and expiration time of a DeviceLease.
func VerifyDeviceLease(lease *DeviceLease, expectedIssuerPub ed25519.PublicKey, now time.Time) error {
	if lease == nil || lease.LeaseID == "" || lease.Signature == "" {
		return ErrLeaseInvalid
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	if !now.Before(lease.ExpiresAt) {
		return ErrLeaseExpired
	}
	if len(expectedIssuerPub) != ed25519.PublicKeySize {
		return identity.ErrInvalidPublicKey
	}
	if identity.FormatPublicKey(expectedIssuerPub) != lease.IssuerPubKey {
		return fmt.Errorf("%w: issuer public key mismatch", ErrLeaseInvalid)
	}
	if err := identity.VerifyCanonicalHex(expectedIssuerPub, DeviceLeaseDomain, lease.signingPayload(), lease.Signature); err != nil {
		return fmt.Errorf("%w: %v", ErrLeaseInvalid, err)
	}
	return nil
}

// ValidatePathAccess checks whether a path operation (and optional export) is permitted under lease.
func ValidatePathAccess(lease *DeviceLease, targetPath string, wantExport bool, now time.Time) error {
	if lease == nil {
		return ErrLeaseInvalid
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if !now.Before(lease.ExpiresAt) {
		return ErrLeaseExpired
	}
	if wantExport && !lease.CanExport {
		return ErrExportDisallowed
	}
	// Reject path traversal attempts.
	if strings.Contains(targetPath, "..") || strings.HasPrefix(targetPath, "/") || strings.Contains(targetPath, "\\") {
		return ErrPrefixDisallowed
	}
	cleaned := path.Clean(targetPath)
	if cleaned == "." || strings.HasPrefix(cleaned, "../") {
		return ErrPrefixDisallowed
	}
	for _, prefix := range lease.AllowedPrefixes {
		if strings.HasPrefix(cleaned, prefix) {
			return nil
		}
	}
	return fmt.Errorf("%w: %q", ErrPrefixDisallowed, targetPath)
}
