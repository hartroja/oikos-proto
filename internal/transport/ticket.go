package transport

import (
	"crypto/ed25519"
	"fmt"
	"net/netip"
	"strings"

	"github.com/tmc/go-iroh/endpointticket"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"

	"github.com/hartroja/oikos-proto/internal/identity"
)

// SecretKeyFromEd25519 converts a standard Go Ed25519 private key into a go-iroh SecretKey.
func secretKeyFromEd25519(priv ed25519.PrivateKey) (key.SecretKey, error) {
	return key.SecretKeyFromEd25519(priv)
}

// endpointIDToEd25519 converts a go-iroh EndpointID into a standard Go ed25519.PublicKey.
func endpointIDToEd25519(id key.EndpointID) ed25519.PublicKey {
	b := id.Bytes()
	out := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(out, b[:])
	return out
}

// EndpointIDFromPublicKey returns the lowercase hex iroh EndpointID string matching pub.
func EndpointIDFromPublicKey(pub ed25519.PublicKey) (string, error) {
	id, err := key.EndpointIDFromSlice(pub)
	if err != nil {
		return "", err
	}
	return id.String(), nil
}

// ParsePeerTarget resolves either an iroh endpoint ticket ("endpoint...") or an Ed25519/hex
// EndpointID combined with optional relay URLs and direct UDP IP:port addresses.
func parsePeerTarget(target string, relayURLs []string, directAddrs []string) (netaddr.EndpointAddr, error) {
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return netaddr.EndpointAddr{}, fmt.Errorf("transport: empty peer target")
	}

	var addr netaddr.EndpointAddr
	if strings.HasPrefix(trimmed, endpointticket.Kind) {
		decoded, err := endpointticket.Decode(trimmed)
		if err != nil {
			return netaddr.EndpointAddr{}, fmt.Errorf("transport: decode endpoint ticket: %w", err)
		}
		addr = decoded
	} else {
		pub, err := identity.ParsePublicKey(trimmed)
		if err != nil {
			return netaddr.EndpointAddr{}, fmt.Errorf("transport: parse peer endpoint id: %w", err)
		}
		id, err := key.EndpointIDFromSlice(pub)
		if err != nil {
			return netaddr.EndpointAddr{}, fmt.Errorf("transport: endpoint id: %w", err)
		}
		addr = netaddr.NewEndpointAddr(id)
	}

	for _, rawRelay := range relayURLs {
		rawRelay = strings.TrimSpace(rawRelay)
		if rawRelay == "" || strings.EqualFold(rawRelay, "default") {
			continue
		}
		u, err := netaddr.ParseRelayURL(rawRelay)
		if err != nil {
			return netaddr.EndpointAddr{}, fmt.Errorf("transport: parse relay url %q: %w", rawRelay, err)
		}
		addr = addr.WithRelayURL(u)
	}

	for _, rawIP := range directAddrs {
		rawIP = strings.TrimSpace(rawIP)
		if rawIP == "" {
			continue
		}
		ap, err := netip.ParseAddrPort(rawIP)
		if err != nil {
			return netaddr.EndpointAddr{}, fmt.Errorf("transport: parse direct addr %q: %w", rawIP, err)
		}
		addr = addr.WithIP(ap)
	}

	return addr, nil
}

// EncodeTicket encodes an EndpointAddr into a shareable iroh endpoint ticket string.
func encodeTicket(addr netaddr.EndpointAddr) string {
	return endpointticket.Encode(addr)
}
