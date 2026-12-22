package transport

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/netaddr"
	"github.com/tmc/go-iroh/relay"

	"github.com/hartroja/oikos-proto/internal/policy"
)

// ClientConfig configures a pure-Go go-iroh QUIC client (native UDP or WASM relay-only).
type ClientConfig struct {
	PrivateKey   ed25519.PrivateKey
	PeerTarget   string   // endpoint ticket ("endpoint...") or hex / "ed25519:<hex>" EndpointID
	ALPN         string   // defaults to policy.DefaultALPN ("oikos-proto/0.1")
	RelayURLs    []string // optional custom relay URLs
	DirectAddrs  []string // optional direct UDP IP:port addresses (e.g., loopback tests)
	BindAddr     string   // optional local UDP bind addr (e.g., "127.0.0.1:0")
	DisableRelay bool     // disables relays completely (ideal for isolated loopback tests)
	RelayOnly    bool     // disables IP UDP sockets (required for browser GOOS=js GOARCH=wasm)
}

// Client manages an authenticated QUIC connection to an oikosd node.
type Client struct {
	ep   *iroh.Endpoint
	conn *iroh.Conn
	alpn string
}

// Dial binds a pure-Go go-iroh Endpoint and establishes a TLS 1.3 RPK QUIC connection to oikosd.
func Dial(ctx context.Context, cfg ClientConfig) (*Client, error) {
	if len(cfg.PrivateKey) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("transport: client requires a valid ed25519 private key")
	}
	sk, err := secretKeyFromEd25519(cfg.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("transport: client secret key: %w", err)
	}
	alpn := strings.TrimSpace(cfg.ALPN)
	if alpn == "" {
		alpn = policy.DefaultALPN
	}

	peerAddr, err := parsePeerTarget(cfg.PeerTarget, cfg.RelayURLs, cfg.DirectAddrs)
	if err != nil {
		return nil, err
	}

	opts := []iroh.Option{
		iroh.WithSecretKey(sk),
		iroh.WithoutNetReport(),
	}

	if cfg.RelayOnly {
		opts = append(opts, iroh.WithoutIPTransports())
	} else if cfg.BindAddr != "" {
		ap, err := netip.ParseAddrPort(cfg.BindAddr)
		if err != nil {
			return nil, fmt.Errorf("transport: parse bind addr %q: %w", cfg.BindAddr, err)
		}
		opts = append(opts, iroh.WithBindAddr(ap))
	}

	useDefaultRelay := false
	var customRelayURLs []netaddr.RelayURL
	for _, raw := range cfg.RelayURLs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if strings.EqualFold(raw, "default") {
			useDefaultRelay = true
			continue
		}
		u, err := netaddr.ParseRelayURL(raw)
		if err != nil {
			return nil, fmt.Errorf("transport: parse relay url %q: %w", raw, err)
		}
		customRelayURLs = append(customRelayURLs, u)
	}

	switch {
	case cfg.DisableRelay:
		opts = append(opts, iroh.WithRelayMode(relay.ModeDisabled()), iroh.WithoutInitialRelayProbe())
	case len(customRelayURLs) > 0:
		opts = append(opts, iroh.WithRelayMode(relay.ModeCustom(relay.MapFromURLs(customRelayURLs...))))
	case useDefaultRelay:
		opts = append(opts, iroh.WithRelayMode(relay.ModeDefault()))
	case len(peerAddr.RelayURLs()) > 0:
		// If peer ticket embeds relay URLs, connect through those relays.
		opts = append(opts, iroh.WithRelayMode(relay.ModeCustom(relay.MapFromURLs(peerAddr.RelayURLs()...))))
	case cfg.RelayOnly:
		opts = append(opts, iroh.WithRelayMode(relay.ModeDefault()))
	}

	if cfg.RelayOnly {
		opts = append(opts, iroh.WithTransportConfig(&iroh.QUICTransportConfig{
			KeepAlivePeriod: 5 * time.Second,
			MaxIdleTimeout:  30 * time.Second,
		}))
	}

	ep, err := iroh.Bind(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("transport: bind client endpoint: %w", err)
	}

	if cfg.RelayOnly {
		if err := ep.Online(ctx); err != nil {
			_ = ep.Shutdown(context.Background())
			return nil, fmt.Errorf("transport: relay-only endpoint online: %w", err)
		}
	}

	conn, err := ep.Connect(ctx, peerAddr, alpn)
	if err != nil {
		_ = ep.Shutdown(context.Background())
		return nil, fmt.Errorf("transport: connect to %s: %w", peerAddr.ID.Short(), err)
	}

	return &Client{
		ep:   ep,
		conn: conn,
		alpn: alpn,
	}, nil
}

// LocalEndpointID returns the client's lowercase hex EndpointID.
func (c *Client) LocalEndpointID() string {
	return c.ep.ID().String()
}

// RemoteEndpointID returns the authenticated server's lowercase hex EndpointID.
func (c *Client) RemoteEndpointID() string {
	return c.conn.RemoteID().String()
}

// Close closes the QUIC connection and shuts down the underlying Endpoint.
func (c *Client) Close() error {
	if c == nil {
		return nil
	}
	var firstErr error
	if c.conn != nil {
		if err := c.conn.CloseWithError(0, "client closing"); err != nil {
			firstErr = err
		}
	}
	if c.ep != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := c.ep.Shutdown(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (c *Client) openTypedStream(ctx context.Context, streamType byte) (*iroh.Stream, error) {
	s, err := c.conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, fmt.Errorf("transport: open stream 0x%02x: %w", streamType, err)
	}
	if _, err := s.Write([]byte{streamType}); err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("transport: write discriminator 0x%02x: %w", streamType, err)
	}
	return s, nil
}

// RequestLease executes Stream 0x01 (HandshakeLease) and returns the signed DeviceLease.
func (c *Client) RequestLease(ctx context.Context, clientVersion string) (*policy.DeviceLease, error) {
	s, err := c.openTypedStream(ctx, StreamHandshakeLease)
	if err != nil {
		return nil, err
	}
	defer s.Close()

	if err := WriteJSONFrame(s, HandshakeLeaseRequest{ClientVersion: clientVersion}); err != nil {
		return nil, err
	}
	_ = s.CloseWrite()

	var resp HandshakeLeaseResponse
	if err := ReadJSONFrame(s, MaxControlFrameSize, &resp); err != nil {
		return nil, err
	}
	if !resp.OK {
		return nil, fmt.Errorf("%w: %s", ErrPeerRejected, resp.Error)
	}
	if resp.Lease == nil {
		return nil, errors.New("transport: empty lease in handshake response")
	}
	return resp.Lease, nil
}

// OpenDashboardStream opens Stream 0x02 (DashboardAndSync) carrying raw HTTP/1.1 traffic.
func (c *Client) OpenDashboardStream(ctx context.Context) (net.Conn, error) {
	s, err := c.openTypedStream(ctx, StreamDashboardAndSync)
	if err != nil {
		return nil, err
	}
	return &clientStreamConn{
		Stream: s,
		local:  c.conn.LocalAddr(),
		remote: c.conn.RemoteAddr(),
	}, nil
}

// DoHTTP sends a single HTTP/1.1 request directly over Stream 0x02 and returns the parsed response.
// This works identically on native platforms AND in browser GOOS=js GOARCH=wasm (bypassing js/fetch).
func (c *Client) DoHTTP(ctx context.Context, req *http.Request) (*http.Response, error) {
	conn, err := c.OpenDashboardStream(ctx)
	if err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	reqClone := req.Clone(ctx)
	if reqClone.Host == "" {
		reqClone.Host = "oikos.internal"
	}
	reqClone.Close = true
	if err := reqClone.Write(conn); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("transport: write http over stream 0x02: %w", err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, reqClone)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("transport: read http over stream 0x02: %w", err)
	}
	origBody := resp.Body
	resp.Body = &closingReadCloser{ReadCloser: origBody, conn: conn}
	return resp, nil
}

// QueryLens executes Stream 0x03 (AccountabilityLens) for read-only inspection of targetMember's log.
func (c *Client) QueryLens(ctx context.Context, req LensQueryRequest) (*LensQueryResponse, error) {
	s, err := c.openTypedStream(ctx, StreamAccountabilityLens)
	if err != nil {
		return nil, err
	}
	defer s.Close()

	if err := WriteJSONFrame(s, req); err != nil {
		return nil, err
	}
	_ = s.CloseWrite()

	var resp LensQueryResponse
	if err := ReadJSONFrame(s, MaxControlFrameSize, &resp); err != nil {
		return nil, err
	}
	if !resp.OK {
		return nil, fmt.Errorf("%w: %s", ErrPeerRejected, resp.Error)
	}
	return &resp, nil
}

// DropPorchMail executes Stream 0x04 (PorchMailDrop) for a write-only drop into porch_inbox.db.
func (c *Client) DropPorchMail(ctx context.Context, req PorchMailRequest) (*PorchMailResponse, error) {
	if int64(len(req.Body)) > policy.MaxPorchPayloadSize {
		return nil, policy.ErrPayloadTooLarge
	}
	s, err := c.openTypedStream(ctx, StreamPorchMailDrop)
	if err != nil {
		return nil, err
	}
	defer s.Close()

	if err := WriteJSONFrame(s, req); err != nil {
		return nil, err
	}
	_ = s.CloseWrite()

	var resp PorchMailResponse
	if err := ReadJSONFrame(s, MaxControlFrameSize, &resp); err != nil {
		return nil, err
	}
	if !resp.OK {
		return nil, fmt.Errorf("%w: %s", ErrRemoteError, resp.Error)
	}
	return &resp, nil
}

// PairDevice executes Stream 0x05 (DevicePairing) to redeem a single-use pairing code and
// automatically register this client's Ed25519 EndpointID in oikosd's allowlist.
func (c *Client) PairDevice(ctx context.Context, code, deviceName string) (*policy.DeviceConfig, error) {
	s, err := c.openTypedStream(ctx, StreamDevicePairing)
	if err != nil {
		return nil, err
	}
	defer s.Close()

	if err := WriteJSONFrame(s, DevicePairingRequest{
		Code:       strings.TrimSpace(code),
		DeviceName: strings.TrimSpace(deviceName),
	}); err != nil {
		return nil, err
	}
	_ = s.CloseWrite()

	var resp DevicePairingResponse
	if err := ReadJSONFrame(s, MaxControlFrameSize, &resp); err != nil {
		return nil, err
	}
	if !resp.OK {
		return nil, fmt.Errorf("%w: %s", ErrPeerRejected, resp.Error)
	}
	if resp.Device == nil {
		return nil, errors.New("transport: empty device in pairing response")
	}
	return resp.Device, nil
}

type clientStreamConn struct {
	*iroh.Stream
	local  net.Addr
	remote net.Addr
}

func (s *clientStreamConn) LocalAddr() net.Addr  { return s.local }
func (s *clientStreamConn) RemoteAddr() net.Addr { return s.remote }

type closingReadCloser struct {
	io.ReadCloser
	conn net.Conn
}

func (c *closingReadCloser) Close() error {
	err1 := c.ReadCloser.Close()
	err2 := c.conn.Close()
	if err1 != nil {
		return err1
	}
	return err2
}
