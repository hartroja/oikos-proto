//go:build !js

package transport

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/relayserver"

	"github.com/hartroja/oikos-proto/internal/identity"
)

// RelayServerConfig configures a self-hosted pure-Go iroh WebSocket relay server.
type RelayServerConfig struct {
	// AllowedEndpoints optionally restricts relay connections to specific Ed25519 EndpointIDs.
	// If empty, any valid iroh endpoint may connect.
	AllowedEndpoints []string
	// ClientRateBytesPerSec optionally caps per-client relay throughput (0 = unlimited).
	ClientRateBytesPerSec int64
}

// NewRelayHandler builds an http.Handler implementing the iroh WebSocket relay protocol.
// All direct github.com/tmc/go-iroh imports remain strictly isolated in internal/transport/.
func NewRelayHandler(cfg RelayServerConfig) (http.Handler, error) {
	var opts []relayserver.Option

	if len(cfg.AllowedEndpoints) > 0 {
		allowSet := make(map[key.EndpointID]bool, len(cfg.AllowedEndpoints))
		for _, raw := range cfg.AllowedEndpoints {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				continue
			}
			pub, err := identity.ParsePublicKey(raw)
			if err != nil {
				return nil, fmt.Errorf("transport: invalid allowed relay endpoint %q: %w", raw, err)
			}
			id, err := key.EndpointIDFromSlice(pub)
			if err != nil {
				return nil, fmt.Errorf("transport: endpoint id %q: %w", raw, err)
			}
			allowSet[id] = true
		}
		opts = append(opts, relayserver.WithAccessControl(func(ctx context.Context, id key.EndpointID) error {
			if !allowSet[id] {
				return fmt.Errorf("endpoint %s is not allowlisted on this relay", id.Short())
			}
			return nil
		}))
	}

	if cfg.ClientRateBytesPerSec > 0 {
		opts = append(opts, relayserver.WithClientRate(cfg.ClientRateBytesPerSec))
	}

	srv := relayserver.NewWithOptions(opts...)
	return srv, nil
}
