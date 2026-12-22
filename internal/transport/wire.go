package transport

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/hartroja/oikos-proto/internal/policy"
)

// Stream type discriminators (1-byte prefix on every opened QUIC bidirectional stream, SPEC.md §4).
const (
	StreamHandshakeLease     byte = 0x01
	StreamDashboardAndSync   byte = 0x02
	StreamAccountabilityLens byte = 0x03
	StreamPorchMailDrop      byte = 0x04
	StreamDevicePairing      byte = 0x05
)

const (
	// MaxControlFrameSize limits control frames on Streams 0x01 and 0x03 to 2 MiB.
	MaxControlFrameSize uint32 = 2 * 1024 * 1024
	// MaxMailFrameSize limits Stream 0x04 frames (10 MiB payload + base64 JSON envelope overhead).
	MaxMailFrameSize uint32 = 15 * 1024 * 1024
)

var (
	ErrFrameTooLarge  = errors.New("transport: frame exceeds maximum allowed size")
	ErrUnknownStream  = errors.New("transport: unknown stream discriminator")
	ErrPeerRejected   = errors.New("transport: peer rejected by fail-closed border")
	ErrRemoteError    = errors.New("transport: remote error")
)

// WriteFrame writes a length-prefixed (uint32 big-endian) frame to w.
func WriteFrame(w io.Writer, payload []byte) error {
	if uint64(len(payload)) > uint64(MaxMailFrameSize) {
		return ErrFrameTooLarge
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) == 0 {
		return nil
	}
	_, err := w.Write(payload)
	return err
}

// ReadFrame reads a length-prefixed (uint32 big-endian) frame from r, enforcing maxSize before allocating.
func ReadFrame(r io.Reader, maxSize uint32) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > maxSize {
		return nil, fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, n, maxSize)
	}
	buf := make([]byte, n)
	if n > 0 {
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
	}
	return buf, nil
}

// WriteJSONFrame marshals v as JSON and writes it as a length-prefixed frame.
func WriteJSONFrame(w io.Writer, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("transport: marshal frame: %w", err)
	}
	return WriteFrame(w, raw)
}

// ReadJSONFrame reads a length-prefixed frame (bounded by maxSize) and unmarshals JSON into dst.
func ReadJSONFrame(r io.Reader, maxSize uint32, dst any) error {
	raw, err := ReadFrame(r, maxSize)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return fmt.Errorf("transport: unmarshal frame: %w", err)
	}
	return nil
}

// HandshakeLeaseRequest is sent on Stream 0x01.
type HandshakeLeaseRequest struct {
	ClientVersion string `json:"client_version,omitempty"`
}

// HandshakeLeaseResponse is returned on Stream 0x01.
type HandshakeLeaseResponse struct {
	OK    bool                `json:"ok"`
	Error string              `json:"error,omitempty"`
	Lease *policy.DeviceLease `json:"lease,omitempty"`
}

// LensQueryRequest is sent on Stream 0x03.
type LensQueryRequest struct {
	TargetMember string `json:"target_member"`
	Action       string `json:"action,omitempty"`
	Since        string `json:"since,omitempty"`
	Limit        int    `json:"limit,omitempty"`
}

// LensLogEntry mirrors vault.LogEntry without pulling SQLite into WASM builds.
type LensLogEntry struct {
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

// LensQueryResponse is returned on Stream 0x03.
type LensQueryResponse struct {
	OK             bool           `json:"ok"`
	Error          string         `json:"error,omitempty"`
	ReaderMemberID string         `json:"reader_member_id,omitempty"`
	TargetMemberID string         `json:"target_member_id,omitempty"`
	ReadOnly       bool           `json:"read_only"`
	ChainValid     bool           `json:"chain_valid"`
	ChainError     string         `json:"chain_error,omitempty"`
	ChainLength    int64          `json:"chain_length"`
	HeadHash       string         `json:"head_hash,omitempty"`
	VerifiedAt     time.Time      `json:"verified_at,omitempty"`
	Entries        []LensLogEntry `json:"entries,omitempty"`
}

// PorchMailRequest is sent on Stream 0x04.
type PorchMailRequest struct {
	Token       string `json:"token"`
	Recipient   string `json:"recipient"`
	Subject     string `json:"subject"`
	ContentType string `json:"content_type,omitempty"`
	Body        []byte `json:"body"`
}

// PorchMailResponse is returned on Stream 0x04 (write-only confirmation; zero read visibility).
type PorchMailResponse struct {
	OK         bool   `json:"ok"`
	Error      string `json:"error,omitempty"`
	EnvelopeID string `json:"envelope_id,omitempty"`
	Status     string `json:"status,omitempty"`
}

// DevicePairingRequest is sent on Stream 0x05 by a new device redeeming a single-use pairing code.
type DevicePairingRequest struct {
	Code       string `json:"code"`
	DeviceName string `json:"device_name,omitempty"`
}

// DevicePairingResponse is returned on Stream 0x05 after the device's TLS 1.3 RPK EndpointID
// has been verified and added to [[devices]] in policy.toml.
type DevicePairingResponse struct {
	OK     bool                 `json:"ok"`
	Error  string               `json:"error,omitempty"`
	Device *policy.DeviceConfig `json:"device,omitempty"`
}
