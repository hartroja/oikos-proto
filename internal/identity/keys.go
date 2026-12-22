package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	// PublicKeyPrefix is the canonical policy.toml prefix for Ed25519 public keys.
	PublicKeyPrefix = "ed25519:"
	// SeedPrefix is the canonical on-disk prefix for saved 32-byte Ed25519 seeds.
	SeedPrefix = "ed25519-seed:"
)

var (
	ErrInvalidPublicKey  = errors.New("identity: invalid ed25519 public key")
	ErrInvalidPrivateKey = errors.New("identity: invalid ed25519 private key")
	ErrInvalidSignature  = errors.New("identity: invalid ed25519 signature")
)

// KeyPair holds an Ed25519 key pair.
type KeyPair struct {
	PublicKey  ed25519.PublicKey
	PrivateKey ed25519.PrivateKey
}

// GenerateKeyPair creates a fresh cryptographically random Ed25519 key pair.
func GenerateKeyPair() (*KeyPair, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("identity: generate key: %w", err)
	}
	return &KeyPair{PublicKey: pub, PrivateKey: priv}, nil
}

// KeyPairFromSeed constructs a deterministic Ed25519 key pair from a 32-byte seed.
func KeyPairFromSeed(seed []byte) (*KeyPair, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%w: seed length %d, want %d", ErrInvalidPrivateKey, len(seed), ed25519.SeedSize)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	return &KeyPair{PublicKey: pub, PrivateKey: priv}, nil
}

// SeedHex returns the lowercase hex representation of the 32-byte private seed.
func (kp *KeyPair) SeedHex() string {
	return hex.EncodeToString(kp.PrivateKey.Seed())
}

// PublicHex returns the lowercase 64-char hex representation of the 32-byte public key.
// This matches the canonical go-iroh EndpointID hex representation.
func (kp *KeyPair) PublicHex() string {
	return PublicKeyHex(kp.PublicKey)
}

// PolicyPublicKey returns the public key formatted for policy.toml ("ed25519:<hex>").
func (kp *KeyPair) PolicyPublicKey() string {
	return FormatPublicKey(kp.PublicKey)
}

// FormatPublicKey formats an Ed25519 public key as "ed25519:<64-hex>".
func FormatPublicKey(pub ed25519.PublicKey) string {
	return PublicKeyPrefix + hex.EncodeToString(pub)
}

// PublicKeyHex returns the bare 64-character lowercase hex string for an Ed25519 public key.
func PublicKeyHex(pub ed25519.PublicKey) string {
	return hex.EncodeToString(pub)
}

// ParsePublicKey parses an Ed25519 public key from either "ed25519:<hex>" or bare 64-char hex.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	trimmed := strings.TrimSpace(s)
	trimmed = strings.TrimPrefix(trimmed, PublicKeyPrefix)
	if len(trimmed) != ed25519.PublicKeySize*2 {
		return nil, fmt.Errorf("%w: got %d hex chars, want %d", ErrInvalidPublicKey, len(trimmed), ed25519.PublicKeySize*2)
	}
	raw, err := hex.DecodeString(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidPublicKey, err)
	}
	return ed25519.PublicKey(raw), nil
}

// ParseSeed parses a 32-byte Ed25519 seed (or 64-byte full private key) from hex,
// optionally prefixed with "ed25519-seed:".
func ParseSeed(s string) (*KeyPair, error) {
	trimmed := strings.TrimSpace(s)
	trimmed = strings.TrimPrefix(trimmed, SeedPrefix)
	raw, err := hex.DecodeString(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidPrivateKey, err)
	}
	switch len(raw) {
	case ed25519.SeedSize:
		return KeyPairFromSeed(raw)
	case ed25519.PrivateKeySize:
		priv := ed25519.PrivateKey(raw)
		pub := priv.Public().(ed25519.PublicKey)
		return &KeyPair{PublicKey: pub, PrivateKey: priv}, nil
	default:
		return nil, fmt.Errorf("%w: decoded length %d", ErrInvalidPrivateKey, len(raw))
	}
}

// SavePrivateKey writes the 32-byte Ed25519 seed to path with 0600 permissions.
func SavePrivateKey(path string, priv ed25519.PrivateKey) error {
	if len(priv) != ed25519.PrivateKeySize {
		return ErrInvalidPrivateKey
	}
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("identity: create key dir: %w", err)
		}
	}
	content := SeedPrefix + hex.EncodeToString(priv.Seed()) + "\n"
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
		return fmt.Errorf("identity: write temp key: %w", err)
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("identity: chmod key: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("identity: rename key: %w", err)
	}
	return nil
}

// LoadPrivateKey reads an Ed25519 private key from path.
func LoadPrivateKey(path string) (*KeyPair, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("identity: read key %s: %w", path, err)
	}
	return ParseSeed(string(data))
}

// LoadOrGenerateKey loads a key from path if it exists, or generates and saves a new one.
func LoadOrGenerateKey(path string) (*KeyPair, bool, error) {
	if _, err := os.Stat(path); err == nil {
		kp, err := LoadPrivateKey(path)
		return kp, false, err
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, false, fmt.Errorf("identity: stat key %s: %w", path, err)
	}
	kp, err := GenerateKeyPair()
	if err != nil {
		return nil, false, err
	}
	if err := SavePrivateKey(path, kp.PrivateKey); err != nil {
		return nil, false, err
	}
	return kp, true, nil
}

// CanonicalBytes produces deterministic, domain-separated signing input:
// "<domain>\x00<canonical-json>".
// Go's encoding/json deterministically sorts map keys and preserves struct field order.
func CanonicalBytes(domain string, payload any) ([]byte, error) {
	if domain == "" {
		return nil, errors.New("identity: signing domain must not be empty")
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("identity: canonical marshal: %w", err)
	}
	out := make([]byte, 0, len(domain)+1+len(encoded))
	out = append(out, domain...)
	out = append(out, 0x00)
	out = append(out, encoded...)
	return out, nil
}

// SignCanonical signs payload under the specified domain using Ed25519 and returns raw signature bytes.
func SignCanonical(priv ed25519.PrivateKey, domain string, payload any) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, ErrInvalidPrivateKey
	}
	msg, err := CanonicalBytes(domain, payload)
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(priv, msg), nil
}

// SignCanonicalHex signs payload under domain and returns the lowercase hex signature.
func SignCanonicalHex(priv ed25519.PrivateKey, domain string, payload any) (string, error) {
	sig, err := SignCanonical(priv, domain, payload)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(sig), nil
}

// VerifyCanonical verifies a raw Ed25519 signature over domain-separated canonical JSON.
func VerifyCanonical(pub ed25519.PublicKey, domain string, payload any, sig []byte) error {
	if len(pub) != ed25519.PublicKeySize {
		return ErrInvalidPublicKey
	}
	if len(sig) != ed25519.SignatureSize {
		return ErrInvalidSignature
	}
	msg, err := CanonicalBytes(domain, payload)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, msg, sig) {
		return ErrInvalidSignature
	}
	return nil
}

// VerifyCanonicalHex verifies a hex-encoded Ed25519 signature over domain-separated canonical JSON.
func VerifyCanonicalHex(pub ed25519.PublicKey, domain string, payload any, sigHex string) error {
	sig, err := hex.DecodeString(strings.TrimSpace(sigHex))
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidSignature, err)
	}
	return VerifyCanonical(pub, domain, payload, sig)
}

// SignRawHex signs a raw message under domain ("<domain>\x00<msg>") and returns lowercase hex.
func SignRawHex(priv ed25519.PrivateKey, domain string, msg []byte) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", ErrInvalidPrivateKey
	}
	if domain == "" {
		return "", errors.New("identity: signing domain must not be empty")
	}
	buf := make([]byte, 0, len(domain)+1+len(msg))
	buf = append(buf, domain...)
	buf = append(buf, 0x00)
	buf = append(buf, msg...)
	return hex.EncodeToString(ed25519.Sign(priv, buf)), nil
}

// VerifyRawHex verifies a hex-encoded signature created by SignRawHex.
func VerifyRawHex(pub ed25519.PublicKey, domain string, msg []byte, sigHex string) error {
	if len(pub) != ed25519.PublicKeySize {
		return ErrInvalidPublicKey
	}
	sig, err := hex.DecodeString(strings.TrimSpace(sigHex))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return ErrInvalidSignature
	}
	buf := make([]byte, 0, len(domain)+1+len(msg))
	buf = append(buf, domain...)
	buf = append(buf, 0x00)
	buf = append(buf, msg...)
	if !ed25519.Verify(pub, buf, sig) {
		return ErrInvalidSignature
	}
	return nil
}
