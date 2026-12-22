//go:build !js

package transport

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
	"github.com/tmc/go-iroh/relay"

	"github.com/hartroja/oikos-proto/internal/identity"
	"github.com/hartroja/oikos-proto/internal/mail"
	"github.com/hartroja/oikos-proto/internal/policy"
	"github.com/hartroja/oikos-proto/internal/vault"
)

// ServerConfig configures an oikosd pure-Go go-iroh QUIC server.
type ServerConfig struct {
	Policy          *policy.Policy
	PolicyPath      string // optional path to persist policy mutations (e.g., away_mode)
	NodeKey         ed25519.PrivateKey
	AuthoritySigner ed25519.PrivateKey // optional authority key for dashboard MailboxToken minting
	Resolver        *identity.AuthorityResolver
	Vault           *vault.Manager
	Porch           *mail.Porch
	BindAddr        string   // e.g. "0.0.0.0:0" or "127.0.0.1:0"
	DisableRelay    bool     // disable relays (ideal for LAN-only / loopback tests)
	Now             func() time.Time
}

// Server multiplexes Streams 0x01-0x04 under ALPN oikos-proto/0.1 over pure-Go go-iroh QUIC.
type Server struct {
	policyMu        sync.RWMutex
	pol             *policy.Policy
	policyPath      string
	nodeKey         ed25519.PrivateKey
	authoritySigner ed25519.PrivateKey
	resolver        *identity.AuthorityResolver
	vault           *vault.Manager
	porch           *mail.Porch
	pairing         *pairingStore
	nowFn           func() time.Time

	ep       *iroh.Endpoint
	alpn     string
	httpLn   *streamListener
	httpSrv  *http.Server
	cancel   context.CancelFunc
	wg       sync.WaitGroup
}

// StartServer binds the go-iroh Endpoint and begins serving Streams 0x01-0x04 and the embedded UI.
func StartServer(ctx context.Context, cfg ServerConfig) (*Server, error) {
	if cfg.Policy == nil {
		return nil, errors.New("transport: nil policy")
	}
	if len(cfg.NodeKey) != ed25519.PrivateKeySize {
		return nil, identity.ErrInvalidPrivateKey
	}
	if cfg.Resolver == nil {
		return nil, errors.New("transport: nil authority resolver")
	}
	if cfg.Vault == nil {
		return nil, errors.New("transport: nil vault manager")
	}
	if cfg.Porch == nil {
		return nil, errors.New("transport: nil porch mail inbox")
	}

	sk, err := secretKeyFromEd25519(cfg.NodeKey)
	if err != nil {
		return nil, fmt.Errorf("transport: server secret key: %w", err)
	}

	alpn := strings.TrimSpace(cfg.Policy.House.ALPN)
	if alpn == "" {
		alpn = policy.DefaultALPN
	}

	opts := []iroh.Option{
		iroh.WithSecretKey(sk),
		iroh.WithALPNs(alpn),
		iroh.WithoutNetReport(),
	}

	if cfg.BindAddr != "" {
		ap, err := netip.ParseAddrPort(cfg.BindAddr)
		if err != nil {
			return nil, fmt.Errorf("transport: parse bind addr %q: %w", cfg.BindAddr, err)
		}
		opts = append(opts, iroh.WithBindAddr(ap))
	}

	useRelay := false
	if cfg.DisableRelay || len(cfg.Policy.House.Relays) == 0 {
		opts = append(opts, iroh.WithRelayMode(relay.ModeDisabled()), iroh.WithoutInitialRelayProbe())
	} else {
		useDefault := false
		var urls []netaddr.RelayURL
		for _, raw := range cfg.Policy.House.Relays {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				continue
			}
			if strings.EqualFold(raw, "default") {
				useDefault = true
				continue
			}
			u, err := netaddr.ParseRelayURL(raw)
			if err != nil {
				return nil, fmt.Errorf("transport: parse policy relay %q: %w", raw, err)
			}
			urls = append(urls, u)
		}
		switch {
		case len(urls) > 0:
			opts = append(opts, iroh.WithRelayMode(relay.ModeCustom(relay.MapFromURLs(urls...))))
			useRelay = true
		case useDefault:
			opts = append(opts, iroh.WithRelayMode(relay.ModeDefault()))
			useRelay = true
		default:
			opts = append(opts, iroh.WithRelayMode(relay.ModeDisabled()), iroh.WithoutInitialRelayProbe())
		}
	}

	ep, err := iroh.Bind(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("transport: bind server endpoint: %w", err)
	}
	if useRelay {
		// Wait briefly for home relay registration so Ticket() embeds the live relay URL.
		onlineCtx, onlineCancel := context.WithTimeout(ctx, 5*time.Second)
		_ = ep.Online(onlineCtx)
		onlineCancel()
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	runCtx, cancel := context.WithCancel(context.Background())
	ln := newStreamListener(ep.LocalAddr())

	s := &Server{
		pol:             cfg.Policy,
		policyPath:      cfg.PolicyPath,
		nodeKey:         cfg.NodeKey,
		authoritySigner: cfg.AuthoritySigner,
		resolver:        cfg.Resolver,
		vault:           cfg.Vault,
		porch:           cfg.Porch,
		pairing:         newPairingStore(),
		nowFn:           nowFn,
		ep:              ep,
		alpn:            alpn,
		httpLn:          ln,
		cancel:          cancel,
	}

	s.httpSrv = &http.Server{
		Handler:           s.httpHandler(),
		ReadHeaderTimeout: 10 * time.Second,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if pc, ok := c.(*peerStreamConn); ok {
				return withPeerContext(ctx, pc.peer)
			}
			return ctx
		},
	}

	s.wg.Add(2)
	go func() {
		defer s.wg.Done()
		_ = s.httpSrv.Serve(s.httpLn)
	}()
	go func() {
		defer s.wg.Done()
		s.acceptLoop(runCtx)
	}()

	return s, nil
}

// EndpointID returns the server's lowercase hex go-iroh EndpointID.
func (s *Server) EndpointID() string {
	return s.ep.ID().String()
}

// LocalUDPAddr returns the bound local UDP IP:port string.
func (s *Server) LocalUDPAddr() string {
	return s.ep.LocalAddr().String()
}

// Ticket returns a shareable iroh endpoint ticket containing the server's EndpointID,
// direct UDP address, and configured relay URLs (when enabled).
func (s *Server) Ticket() string {
	addr := s.ep.Addr()
	if len(addr.IPAddrs()) == 0 {
		if la := s.ep.LocalAddr(); la.IsValid() {
			addr = addr.WithIP(la)
		}
	}
	return encodeTicket(addr)
}

// ALPN returns the active ALPN protocol string (default "oikos-proto/0.1").
func (s *Server) ALPN() string {
	return s.alpn
}

// Shutdown gracefully stops the HTTP server, QUIC accept loop, and go-iroh Endpoint.
func (s *Server) Shutdown(ctx context.Context) error {
	s.cancel()
	_ = s.httpLn.Close()
	_ = s.httpSrv.Shutdown(ctx)
	epErr := s.ep.Shutdown(ctx)
	s.wg.Wait()
	return epErr
}

func (s *Server) acceptLoop(ctx context.Context) {
	for {
		conn, err := s.ep.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		s.wg.Add(1)
		go func(c *iroh.Conn) {
			defer s.wg.Done()
			s.handleConn(ctx, c)
		}(conn)
	}
}

func (s *Server) handleConn(ctx context.Context, conn *iroh.Conn) {
	defer conn.Close()
	remoteID := conn.RemoteID()
	remotePub := endpointIDToEd25519(remoteID)

	for {
		stream, err := conn.AcceptStream(ctx)
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func(st *iroh.Stream) {
			defer s.wg.Done()
			s.dispatchStream(ctx, conn, remoteID, remotePub, st)
		}(stream)
	}
}

func (s *Server) dispatchStream(ctx context.Context, conn *iroh.Conn, remoteID key.EndpointID, remotePub ed25519.PublicKey, stream *iroh.Stream) {
	var disc [1]byte
	if _, err := io.ReadFull(stream, disc[:]); err != nil {
		_ = stream.Close()
		return
	}

	switch disc[0] {
	case StreamHandshakeLease:
		s.handleHandshakeLease(ctx, remoteID, remotePub, stream)
	case StreamDashboardAndSync:
		s.handleDashboardAndSync(conn, remoteID, remotePub, stream)
	case StreamAccountabilityLens:
		s.handleAccountabilityLens(ctx, remoteID, remotePub, stream)
	case StreamPorchMailDrop:
		s.handlePorchMailDrop(ctx, remoteID, stream)
	case StreamDevicePairing:
		s.handleDevicePairing(ctx, remoteID, remotePub, stream)
	default:
		stream.CancelRead(400)
		stream.CancelWrite(400)
		_ = stream.Close()
	}
}

// Stream 0x01: HandshakeLease — fail-closed for non-allowlisted devices and dormant fallbacks.
// Both allowlisted [[devices]] and non-dormant [[authority.chain]] keys (e.g. adult1.key for admin
// dashboard sessions) may obtain a signed session lease.
func (s *Server) handleHandshakeLease(ctx context.Context, remoteID key.EndpointID, remotePub ed25519.PublicKey, stream *iroh.Stream) {
	defer stream.Close()

	now := s.nowFn()
	s.policyMu.RLock()
	dev, allowed := s.pol.FindDeviceByPublicKey(remotePub)
	s.policyMu.RUnlock()

	if !allowed {
		// Check if peer is connecting directly with a non-dormant authority key (e.g. adult1.key).
		authMember, isAuth := s.resolver.FindByPublicKey(remotePub)
		dormant := isAuth && s.resolver.IsDormantFallback(authMember.MemberID, now)
		allowCosignOnly := dormant && s.resolver.GetSuccessionState().Status == identity.SuccessionStatusAwaitingCosign
		if !isAuth || (dormant && !allowCosignOnly) {
			_ = WriteJSONFrame(stream, HandshakeLeaseResponse{
				OK:    false,
				Error: "fail-closed: EndpointID is not an allowlisted device or active authority key",
			})
			stream.CancelRead(403)
			return
		}
		dev = policy.DeviceConfig{
			Name:            "authority:" + authMember.MemberID,
			Owner:           authMember.MemberID,
			PublicKey:       identity.FormatPublicKey(remotePub),
			LeaseTTLHours:   24,
			AllowedPrefixes: []string{authMember.MemberID + "/", "family_archive/"},
			CanExport:       true,
		}
	}

	// Automatically refresh check-in timer for authority chain members on active use (unless away_mode=true).
	if m, inChain := s.resolver.GetMember(dev.Owner); inChain && !m.AwayMode && !s.resolver.IsDormantFallback(m.MemberID, now) {
		_ = s.resolver.RecordCheckIn(m.MemberID, now)
	}

	var req HandshakeLeaseRequest
	if err := ReadJSONFrame(stream, MaxControlFrameSize, &req); err != nil {
		_ = WriteJSONFrame(stream, HandshakeLeaseResponse{OK: false, Error: fmt.Sprintf("invalid handshake request: %v", err)})
		return
	}

	issuerID := "oikosd"
	if active, err := s.resolver.ResolveActive(now); err == nil {
		issuerID = active.Member.MemberID
	}

	lease, err := policy.IssueDeviceLease(dev, issuerID, s.nodeKey, now)
	if err != nil {
		_ = WriteJSONFrame(stream, HandshakeLeaseResponse{OK: false, Error: fmt.Sprintf("issue lease failed: %v", err)})
		return
	}

	// Tamper-evident audit entry on device lease issuance.
	_, _ = s.vault.AppendLog(ctx, dev.Owner, dev.Owner, "device_lease_issued", dev.Name, map[string]any{
		"lease_id":         lease.LeaseID,
		"device_endpoint":  remoteID.String(),
		"expires_at":       lease.ExpiresAt.UTC().Format(time.RFC3339),
		"allowed_prefixes": lease.AllowedPrefixes,
		"can_export":       lease.CanExport,
		"client_version":   req.ClientVersion,
	})

	_ = WriteJSONFrame(stream, HandshakeLeaseResponse{
		OK:    true,
		Lease: lease,
	})
}

// Stream 0x02: DashboardAndSync — fail-closed for unknown EndpointIDs and dormant Rank 3 fallbacks;
// pipes raw HTTP/1.1 into http.Server.
func (s *Server) handleDashboardAndSync(conn *iroh.Conn, remoteID key.EndpointID, remotePub ed25519.PublicKey, stream *iroh.Stream) {
	now := s.nowFn()
	s.policyMu.RLock()
	memberID, dev, allowed := s.pol.ResolvePeerIdentity(remotePub)
	s.policyMu.RUnlock()

	_, isAuthKey := s.resolver.FindByPublicKey(remotePub)
	dormant := allowed && s.resolver.IsDormantFallback(memberID, now)
	cosignPending := s.resolver.GetSuccessionState().Status == identity.SuccessionStatusAwaitingCosign
	// Dormant Rank 3 is blocked at the border unless connecting with its authority key solely to co-sign a pending succession petition.
	if !allowed || (dormant && !(isAuthKey && cosignPending)) {
		stream.CancelRead(403)
		stream.CancelWrite(403)
		_ = stream.Close()
		return
	}

	// Automatically refresh dead-man check-in on authenticated use (unless away_mode=true or dormant).
	if !dormant {
		if m, inChain := s.resolver.GetMember(memberID); inChain && !m.AwayMode {
			_ = s.resolver.RecordCheckIn(memberID, now)
		}
	}

	peer := peerIdentity{
		EndpointID:     remoteID.String(),
		MemberID:       memberID,
		IsAuthorityKey: isAuthKey,
		DormantCosign:  dormant && isAuthKey && cosignPending,
		CanExport:      true,
	}
	if dev != nil && !isAuthKey {
		peer.DeviceName = dev.Name
		peer.HasDevice = true
		peer.AllowedPrefixes = append([]string(nil), dev.AllowedPrefixes...)
		peer.CanExport = dev.CanExport
	}
	pc := &peerStreamConn{
		Stream: stream,
		local:  conn.LocalAddr(),
		remote: peerAddr{id: remoteID.String(), memberID: memberID, deviceName: peer.DeviceName},
		peer:   peer,
	}
	if err := s.httpLn.enqueue(pc); err != nil {
		_ = stream.Close()
	}
}

// Stream 0x03: AccountabilityLens — fail-closed for unknown EndpointIDs, dormant fallbacks, and unauthorized readers.
func (s *Server) handleAccountabilityLens(ctx context.Context, remoteID key.EndpointID, remotePub ed25519.PublicKey, stream *iroh.Stream) {
	defer stream.Close()

	s.policyMu.RLock()
	readerMemberID, _, allowed := s.pol.ResolvePeerIdentity(remotePub)
	s.policyMu.RUnlock()

	if !allowed {
		_ = WriteJSONFrame(stream, LensQueryResponse{
			OK:    false,
			Error: "fail-closed: unknown EndpointID rejected on AccountabilityLens",
		})
		stream.CancelRead(403)
		return
	}
	if s.resolver.IsDormantFallback(readerMemberID, s.nowFn()) {
		_ = WriteJSONFrame(stream, LensQueryResponse{
			OK:    false,
			Error: "fail-closed: emergency fallback rank is dormant while higher ranks are active",
		})
		stream.CancelRead(403)
		return
	}

	var req LensQueryRequest
	if err := ReadJSONFrame(stream, MaxControlFrameSize, &req); err != nil {
		_ = WriteJSONFrame(stream, LensQueryResponse{OK: false, Error: fmt.Sprintf("invalid lens request: %v", err)})
		return
	}
	if strings.TrimSpace(req.TargetMember) == "" {
		req.TargetMember = readerMemberID
	}

	res, err := s.vault.QueryAccountabilityLens(ctx, readerMemberID, req.TargetMember, vault.LensQueryOptions{
		Action: req.Action,
		Since:  req.Since,
		Limit:  req.Limit,
	})
	if err != nil {
		_ = WriteJSONFrame(stream, LensQueryResponse{OK: false, Error: err.Error()})
		return
	}

	entries := make([]LensLogEntry, 0, len(res.Entries))
	for _, e := range res.Entries {
		entries = append(entries, LensLogEntry{
			Seq:          e.Seq,
			EntryID:      e.EntryID,
			Timestamp:    e.Timestamp,
			MemberID:     e.MemberID,
			ActorID:      e.ActorID,
			Action:       e.Action,
			Target:       e.Target,
			DetailsJSON:  e.DetailsJSON,
			PrevHash:     e.PrevHash,
			EntryHash:    e.EntryHash,
			SignerPubKey: e.SignerPubKey,
			Signature:    e.Signature,
		})
	}

	_ = WriteJSONFrame(stream, LensQueryResponse{
		OK:             true,
		ReaderMemberID: res.ReaderMemberID,
		TargetMemberID: res.TargetMemberID,
		ReadOnly:       res.ReadOnly,
		ChainValid:     res.ChainValid,
		ChainError:     res.ChainError,
		ChainLength:    res.ChainLength,
		HeadHash:       res.HeadHash,
		VerifiedAt:     res.VerifiedAt,
		Entries:        entries,
	})
}

// Stream 0x04: PorchMailDrop — open to any peer holding a valid, non-revoked MailboxToken.
// Verifies Ed25519 signature and in-memory revoked_tokens BEFORE writing any payload bytes to disk.
func (s *Server) handlePorchMailDrop(ctx context.Context, remoteID key.EndpointID, stream *iroh.Stream) {
	defer stream.Close()

	var req PorchMailRequest
	if err := ReadJSONFrame(stream, MaxMailFrameSize, &req); err != nil {
		_ = WriteJSONFrame(stream, PorchMailResponse{OK: false, Error: fmt.Sprintf("invalid porch drop frame: %v", err)})
		return
	}

	tok, err := policy.DecodeMailboxToken(req.Token)
	if err != nil {
		_ = WriteJSONFrame(stream, PorchMailResponse{OK: false, Error: fmt.Sprintf("invalid mailbox token: %v", err)})
		return
	}

	now := s.nowFn()
	env, err := s.porch.ReceiveEnvelope(ctx, tok, remoteID.String(), mail.IncomingEnvelope{
		Recipient:   req.Recipient,
		Subject:     req.Subject,
		ContentType: req.ContentType,
		Body:        req.Body,
	}, now)
	if err != nil {
		_ = WriteJSONFrame(stream, PorchMailResponse{OK: false, Error: err.Error()})
		return
	}

	// Log quarantined external ingress to recipient's tamper-evident accountability_log.
	_, _ = s.vault.AppendLog(ctx, env.Recipient, "porch_ingress", "porch_mail_received", env.EnvelopeID, map[string]any{
		"token_id":     env.TokenID,
		"sender_label": env.SenderLabel,
		"status":       env.Status,
		"size_bytes":   env.SizeBytes,
	})

	_ = WriteJSONFrame(stream, PorchMailResponse{
		OK:         true,
		EnvelopeID: env.EnvelopeID,
		Status:     env.Status,
	})
}

// Stream 0x05: DevicePairing — allows a new phone/tablet to redeem a single-use, 15-minute
// pairing code created by the active authority, binding the device's TLS 1.3 RPK EndpointID
// directly into [[devices]] with zero manual hex copy-paste.
func (s *Server) handleDevicePairing(ctx context.Context, remoteID key.EndpointID, remotePub ed25519.PublicKey, stream *iroh.Stream) {
	defer stream.Close()

	var req DevicePairingRequest
	if err := ReadJSONFrame(stream, MaxControlFrameSize, &req); err != nil {
		_ = WriteJSONFrame(stream, DevicePairingResponse{OK: false, Error: fmt.Sprintf("invalid pairing frame: %v", err)})
		return
	}

	now := s.nowFn()
	inv, err := s.pairing.Consume(req.Code, now)
	if err != nil {
		_ = WriteJSONFrame(stream, DevicePairingResponse{OK: false, Error: err.Error()})
		stream.CancelRead(403)
		return
	}

	dev := inv.BuildDeviceConfig(identity.FormatPublicKey(remotePub), req.DeviceName)
	s.policyMu.Lock()
	err = s.pol.AddOrUpdateDevice(dev)
	if err == nil && s.policyPath != "" {
		_ = policy.Save(s.policyPath, s.pol)
	}
	s.policyMu.Unlock()
	if err != nil {
		_ = WriteJSONFrame(stream, DevicePairingResponse{OK: false, Error: err.Error()})
		return
	}

	_, _ = s.vault.AppendLog(ctx, dev.Owner, inv.CreatedBy, "device_paired", dev.Name, map[string]any{
		"device_endpoint":  remoteID.String(),
		"allowed_prefixes": dev.AllowedPrefixes,
		"can_export":       dev.CanExport,
		"lease_ttl_hours":  dev.LeaseTTLHours,
	})

	_ = WriteJSONFrame(stream, DevicePairingResponse{
		OK:     true,
		Device: &dev,
	})
}

// --- Internal net.Listener adapter for piping Stream 0x02 into http.Server ---

type peerIdentity struct {
	EndpointID      string   `json:"endpoint_id"`
	MemberID        string   `json:"member_id"`
	DeviceName      string   `json:"device_name,omitempty"`
	IsAuthorityKey  bool     `json:"is_authority_key"`
	DormantCosign   bool     `json:"-"`
	HasDevice       bool     `json:"-"`
	AllowedPrefixes []string `json:"allowed_prefixes,omitempty"`
	CanExport       bool     `json:"can_export"`
}

type peerContextKey struct{}

func withPeerContext(ctx context.Context, p peerIdentity) context.Context {
	return context.WithValue(ctx, peerContextKey{}, p)
}

func peerFromContext(ctx context.Context) (peerIdentity, bool) {
	p, ok := ctx.Value(peerContextKey{}).(peerIdentity)
	return p, ok
}

type peerAddr struct {
	id         string
	memberID   string
	deviceName string
}

func (a peerAddr) Network() string { return "oikos-quic" }
func (a peerAddr) String() string  { return fmt.Sprintf("%s@%s", a.memberID, a.id) }

type peerStreamConn struct {
	*iroh.Stream
	local  net.Addr
	remote net.Addr
	peer   peerIdentity
}

func (c *peerStreamConn) LocalAddr() net.Addr  { return c.local }
func (c *peerStreamConn) RemoteAddr() net.Addr { return c.remote }

type streamListener struct {
	addr   net.Addr
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newStreamListener(local netip.AddrPort) *streamListener {
	return &streamListener{
		addr:   &net.UDPAddr{IP: local.Addr().AsSlice(), Port: int(local.Port())},
		conns:  make(chan net.Conn, 64),
		closed: make(chan struct{}),
	}
}

func (l *streamListener) enqueue(c net.Conn) error {
	select {
	case <-l.closed:
		return net.ErrClosed
	case l.conns <- c:
		return nil
	}
}

func (l *streamListener) Accept() (net.Conn, error) {
	select {
	case <-l.closed:
		return nil, net.ErrClosed
	case c := <-l.conns:
		return c, nil
	}
}

func (l *streamListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *streamListener) Addr() net.Addr { return l.addr }
