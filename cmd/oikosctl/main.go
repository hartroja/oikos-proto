package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hartroja/oikos-proto/internal/identity"
	"github.com/hartroja/oikos-proto/internal/mail"
	"github.com/hartroja/oikos-proto/internal/policy"
	"github.com/hartroja/oikos-proto/internal/transport"
	"github.com/hartroja/oikos-proto/internal/vault"
)

var version = "v0.1.0-dev"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "init":
		err = cmdInit(os.Args[2:])
	case "keygen":
		err = cmdKeygen(os.Args[2:])
	case "mint-mail":
		err = cmdMintMail(os.Args[2:])
	case "revoke-mail":
		err = cmdRevokeMail(os.Args[2:])
	case "away":
		err = cmdAway(os.Args[2:])
	case "succession":
		err = cmdSuccession(os.Args[2:])
	case "tunnel":
		err = cmdTunnel(os.Args[2:])
	case "lease":
		err = cmdLease(os.Args[2:])
	case "lens":
		err = cmdLens(os.Args[2:])
	case "drop-mail":
		err = cmdDropMail(os.Args[2:])
	case "sync":
		err = cmdSync(os.Args[2:])
	case "backup":
		err = cmdBackup(os.Args[2:])
	case "restore":
		err = cmdRestore(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Printf("oikosctl %s\n", version)
		return
	case "help", "-h", "--help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `oikosctl %s — Oikos Protocol CLI & local QUIC tunnel

Usage:
  oikosctl <command> [flags]

Commands:
  init         Bootstrap a new household directory with generated Ed25519 keys & policy.toml
  keygen       Generate an Ed25519 keypair for a household member, device, or node
  mint-mail    Mint a signed MailboxToken (offline with authority key or remotely over QUIC)
  revoke-mail  Revoke a MailboxToken (remotely over QUIC or locally in porch_inbox.db)
  away         Toggle away_mode for stepped authority failover (remote QUIC or local policy.toml)
  succession   Permanent succession / kill switch (status, initiate, cosign, veto, finalize, recover)
  tunnel       Dial oikosd over pure-Go QUIC and expose Stream 0x02 on --listen 127.0.0.1:8080
  lease        Request and verify a signed DeviceLease on Stream 0x01
  lens         Inspect a member's read-only hash-chained accountability_log on Stream 0x03
  drop-mail    Drop a sealed envelope onto Stream 0x04 using a MailboxToken
  sync         Synchronize a local folder with encrypted member blobs over QUIC Stream 0x02
  backup       Create an encrypted WAL-consistent offline backup of all vaults & state
  restore      Decrypt and restore an encrypted Oikos backup archive
  version      Print oikosctl version
`, version)
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	outDir := fs.String("dir", "./oikos-config", "Output directory for generated policy.toml and keys/")
	houseName := fs.String("house", "Oikos Home", "Household name")
	dataDir := fs.String("data-dir", "/data", "Runtime data_dir written into policy.toml (/data for containers, /var/lib/oikosd for bare metal)")
	relayURL := fs.String("relay", "default", `Relay URL written into policy.toml ("default" for public Iroh relays, "" for LAN-only, or your own https://relay.yourdomain.com)`)
	failoverHours := fs.Int("failover-hours", 168, "Dead-man failover hours")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		return err
	}
	keysDir := filepath.Join(*outDir, "keys")
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		return err
	}

	gen := func(name string) (*identity.KeyPair, error) {
		kp, err := identity.GenerateKeyPair()
		if err != nil {
			return nil, err
		}
		if err := identity.SavePrivateKey(filepath.Join(keysDir, name+".key"), kp.PrivateKey); err != nil {
			return nil, err
		}
		return kp, nil
	}

	nodeKey, err := gen("oikosd")
	if err != nil {
		return err
	}
	adult1Key, err := gen("adult1")
	if err != nil {
		return err
	}
	adult2Key, err := gen("adult2")
	if err != nil {
		return err
	}
	adult3Key, err := gen("adult3")
	if err != nil {
		return err
	}
	adult1Dev, err := gen("adult1-android")
	if err != nil {
		return err
	}
	adult2Dev, err := gen("adult2-iphone")
	if err != nil {
		return err
	}
	kid1Dev, err := gen("kid1-handheld")
	if err != nil {
		return err
	}
	recoveryKey, err := gen("recovery")
	if err != nil {
		return err
	}

	var relays []string
	if strings.TrimSpace(*relayURL) != "" {
		relays = []string{strings.TrimSpace(*relayURL)}
	}

	pol := &policy.Policy{
		House: policy.HouseConfig{
			Name:    *houseName,
			DataDir: *dataDir,
			ALPN:    policy.DefaultALPN,
			Relays:  relays,
		},
		Authority: policy.AuthorityConfig{
			FailoverHours:       *failoverHours,
			SuccessionVetoHours: identity.DefaultSuccessionVetoHours,
			RecoveryPublicKey:   recoveryKey.PolicyPublicKey(),
			Chain: []policy.AuthorityChainConfig{
				{Rank: 1, Role: "primary", MemberID: "adult1", PublicKey: adult1Key.PolicyPublicKey(), AwayMode: false},
				{Rank: 2, Role: "co_custodian", MemberID: "adult2", PublicKey: adult2Key.PolicyPublicKey()},
				{Rank: 3, Role: "fallback_adult", MemberID: "adult3", PublicKey: adult3Key.PolicyPublicKey()},
			},
		},
		Members: map[string]policy.MemberConfig{
			"adult1": {DBFile: "vaults/adult1.db", AccountabilityReaders: []string{"adult2"}},
			"adult2": {DBFile: "vaults/adult2.db", AccountabilityReaders: []string{"adult1"}},
			"kid_1":  {DBFile: "vaults/kid_1.db", Custodians: []string{"adult1", "adult2"}, AccountabilityReaders: []string{"adult1", "adult2"}},
		},
		Vaults: map[string]policy.VaultConfig{
			"family_archive": {
				DBFile:    "vaults/family_archive.db",
				LocalOnly: true,
				Readers:   []string{"adult1", "adult2", "kid_1"},
				Writers:   []string{"adult1", "adult2"},
			},
		},
		Devices: []policy.DeviceConfig{
			{Name: "adult1-android", Owner: "adult1", PublicKey: adult1Dev.PolicyPublicKey(), LeaseTTLHours: 72, AllowedPrefixes: []string{"adult1/", "family_archive/"}, CanExport: true},
			{Name: "adult2-iphone", Owner: "adult2", PublicKey: adult2Dev.PolicyPublicKey(), LeaseTTLHours: 72, AllowedPrefixes: []string{"adult2/", "family_archive/"}, CanExport: true},
			{Name: "kid1-handheld", Owner: "kid_1", PublicKey: kid1Dev.PolicyPublicKey(), LeaseTTLHours: 24, AllowedPrefixes: []string{"kid_1/saves/", "kid_1/drawings/"}, CanExport: false},
		},
	}

	polFile := filepath.Join(*outDir, "policy.toml")
	if err := policy.Save(polFile, pol); err != nil {
		return err
	}

	fmt.Printf("Bootstrapped Oikos Home in %s\n", *outDir)
	fmt.Printf("  Policy:           %s\n", polFile)
	fmt.Printf("  Server Key:       %s (EndpointID: %s)\n", filepath.Join(keysDir, "oikosd.key"), nodeKey.PublicHex())
	fmt.Printf("  Authority Keys:   adult1.key, adult2.key, adult3.key (mode 0600 — keep offline/secure!)\n")
	fmt.Printf("  Recovery Key:     recovery.key (mode 0600 — store offline in a safe for instant kill-switch succession!)\n")
	fmt.Printf("  Device Keys:      adult1-android.key, adult2-iphone.key, kid1-handheld.key\n")
	return nil
}

func cmdKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	outPath := fs.String("out", "", "Write Ed25519 private seed to file (0600 permissions)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	kp, err := identity.GenerateKeyPair()
	if err != nil {
		return err
	}
	if *outPath != "" {
		if err := identity.SavePrivateKey(*outPath, kp.PrivateKey); err != nil {
			return err
		}
		fmt.Printf("Saved private key: %s (mode 0600)\n", *outPath)
	} else {
		fmt.Printf("seed       = %q\n", identity.SeedPrefix+kp.SeedHex())
	}
	fmt.Printf("public_key = %q\n", kp.PolicyPublicKey())
	fmt.Printf("endpoint_id = %q\n", kp.PublicHex())
	return nil
}

func cmdMintMail(args []string) error {
	fs := flag.NewFlagSet("mint-mail", flag.ExitOnError)
	policyPath := fs.String("policy", "policy.toml", "Path to policy.toml (offline minting)")
	keyPath := fs.String("key", "", "Path to Ed25519 private key (authority key offline, or device key with --peer)")
	sender := fs.String("sender", "", "Human-readable sender label (e.g. 'Alex')")
	recipients := fs.String("recipients", "", "Optional comma-separated allowed recipients (empty = any household member)")
	ttl := fs.Duration("ttl", 30*24*time.Hour, "Token lifetime (e.g. 720h)")
	maxBytes := fs.Int64("max-bytes", policy.MaxPorchPayloadSize, "Maximum payload bytes (capped at 10 MiB)")
	peer := fs.String("peer", "", "Optional oikosd ticket/EndpointID to mint remotely over Stream 0x02")
	relayURL := fs.String("relay", "", "Optional relay URL")
	directAddr := fs.String("addr", "", "Optional direct UDP IP:port")
	noRelay := fs.Bool("no-relay", false, "Disable relays (direct UDP only)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if strings.TrimSpace(*sender) == "" {
		return fmt.Errorf("--sender is required")
	}
	if *keyPath == "" {
		return fmt.Errorf("--key is required")
	}

	var recList []string
	for _, r := range strings.Split(*recipients, ",") {
		if r = strings.TrimSpace(r); r != "" {
			recList = append(recList, r)
		}
	}

	// Remote mint over QUIC Stream 0x02
	if *peer != "" {
		client, err := dialCLI(*keyPath, *peer, *relayURL, *directAddr, policy.DefaultALPN, *noRelay)
		if err != nil {
			return err
		}
		defer client.Close()

		body, _ := json.Marshal(map[string]any{
			"sender_label":       *sender,
			"allowed_recipients": recList,
			"ttl_hours":          int(ttl.Hours()),
			"max_bytes":          *maxBytes,
		})
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://oikos.internal/api/mail/tokens/mint", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.DoHTTP(ctx, req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("remote mint failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
		}
		fmt.Println(string(raw))
		return nil
	}

	// Offline mint signed directly by authority key
	pol, err := policy.Load(*policyPath)
	if err != nil {
		return err
	}
	kp, err := identity.LoadPrivateKey(*keyPath)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	resolver, err := pol.BuildAuthorityResolver(now)
	if err != nil {
		return err
	}
	member, found := resolver.FindByPublicKey(kp.PublicKey)
	if !found {
		return fmt.Errorf("key %s does not match any member in authority.chain", kp.PolicyPublicKey())
	}

	tok, err := policy.MintMailboxToken(policy.MintMailboxTokenParams{
		HouseName:         pol.House.Name,
		SenderLabel:       *sender,
		AllowedRecipients: recList,
		IssuerMemberID:    member.MemberID,
		TTL:               *ttl,
		MaxBytes:          *maxBytes,
	}, kp.PrivateKey, now)
	if err != nil {
		return err
	}
	encoded, err := tok.Encode()
	if err != nil {
		return err
	}

	fmt.Printf("token_id   = %s\n", tok.TokenID)
	fmt.Printf("issuer     = %s (rank %d)\n", member.MemberID, member.Rank)
	fmt.Printf("sender     = %s\n", tok.SenderLabel)
	fmt.Printf("expires_at = %s\n", tok.ExpiresAt.Format(time.RFC3339))
	fmt.Printf("token      = %s\n", encoded)
	return nil
}

func cmdRevokeMail(args []string) error {
	fs := flag.NewFlagSet("revoke-mail", flag.ExitOnError)
	tokenID := fs.String("token-id", "", "MailboxToken ID (mbx_...) to revoke")
	reason := fs.String("reason", "revoked via oikosctl", "Revocation reason")
	peer := fs.String("peer", "", "Optional oikosd ticket/EndpointID to revoke remotely over Stream 0x02")
	keyPath := fs.String("key", "", "Path to device/authority Ed25519 key (required with --peer)")
	relayURL := fs.String("relay", "", "Optional relay URL")
	directAddr := fs.String("addr", "", "Optional direct UDP IP:port")
	noRelay := fs.Bool("no-relay", false, "Disable relays")
	policyPath := fs.String("policy", "policy.toml", "Path to policy.toml (local mode)")
	dataDir := fs.String("data-dir", "", "Override house.data_dir (local mode)")
	actor := fs.String("actor", "adult1", "Actor member_id recorded in local revocation")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*tokenID) == "" {
		return fmt.Errorf("--token-id is required")
	}

	if *peer != "" {
		if *keyPath == "" {
			return fmt.Errorf("--key is required when using --peer")
		}
		client, err := dialCLI(*keyPath, *peer, *relayURL, *directAddr, policy.DefaultALPN, *noRelay)
		if err != nil {
			return err
		}
		defer client.Close()

		body, _ := json.Marshal(map[string]string{
			"token_id": *tokenID,
			"reason":   *reason,
		})
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://oikos.internal/api/mail/tokens/revoke", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.DoHTTP(ctx, req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("remote revoke failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
		}
		fmt.Println(string(raw))
		return nil
	}

	// Local direct revocation in porch_inbox.db
	pol, err := policy.Load(*policyPath)
	if err != nil {
		return err
	}
	dir := pol.House.DataDir
	if *dataDir != "" {
		dir = *dataDir
	}
	resolver, err := pol.BuildAuthorityResolver(time.Now().UTC())
	if err != nil {
		return err
	}
	porch, err := mail.OpenPorch(pol, resolver, filepath.Join(dir, "porch_inbox.db"))
	if err != nil {
		return err
	}
	defer porch.Close()

	rec, err := porch.RevokeToken(context.Background(), *tokenID, *actor, *reason, time.Now().UTC())
	if err != nil {
		return err
	}
	fmt.Printf("Revoked token %s at %s (reason: %s)\n", rec.TokenID, rec.RevokedAt.Format(time.RFC3339), rec.Reason)
	return nil
}

func cmdAway(args []string) error {
	fs := flag.NewFlagSet("away", flag.ExitOnError)
	on := fs.Bool("on", false, "Enable away_mode (steps authority to next rank)")
	off := fs.Bool("off", false, "Disable away_mode (resumes authority)")
	member := fs.String("member", "", "Authority member_id (defaults to Rank 1)")
	peer := fs.String("peer", "", "Optional oikosd ticket/EndpointID to toggle live over Stream 0x02")
	keyPath := fs.String("key", "", "Path to device/authority Ed25519 key (required with --peer)")
	relayURL := fs.String("relay", "", "Optional relay URL")
	directAddr := fs.String("addr", "", "Optional direct UDP IP:port")
	noRelay := fs.Bool("no-relay", false, "Disable relays")
	policyPath := fs.String("policy", "policy.toml", "Path to policy.toml (local mode)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *on == *off {
		return fmt.Errorf("specify exactly one of --on or --off")
	}
	awayVal := *on

	if *peer != "" {
		if *keyPath == "" {
			return fmt.Errorf("--key is required when using --peer")
		}
		client, err := dialCLI(*keyPath, *peer, *relayURL, *directAddr, policy.DefaultALPN, *noRelay)
		if err != nil {
			return err
		}
		defer client.Close()

		body, _ := json.Marshal(map[string]any{
			"member_id": *member,
			"away_mode": awayVal,
		})
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://oikos.internal/api/authority/away", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.DoHTTP(ctx, req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("remote away toggle failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
		}
		fmt.Println(string(raw))
		return nil
	}

	pol, err := policy.Load(*policyPath)
	if err != nil {
		return err
	}
	target := *member
	if target == "" && len(pol.Authority.Chain) > 0 {
		target = pol.Authority.Chain[0].MemberID
	}
	if err := pol.SetAwayMode(target, awayVal); err != nil {
		return err
	}
	if err := policy.Save(*policyPath, pol); err != nil {
		return err
	}
	resolver, err := pol.BuildAuthorityResolver(time.Now().UTC())
	if err != nil {
		return err
	}
	active, err := resolver.ResolveActive(time.Now().UTC())
	if err != nil {
		return err
	}
	fmt.Printf("Updated %s: %s away_mode=%v -> active authority is %s (acting=%v, reason=%s)\n",
		*policyPath, target, awayVal, active.Member.MemberID, active.IsActing, active.Reason)
	return nil
}

func cmdSuccession(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: oikosctl succession <status|initiate|cosign|veto|finalize|recover> [flags]")
	}
	action := args[0]
	fs := flag.NewFlagSet("succession "+action, flag.ExitOnError)
	peer := fs.String("peer", "", "oikosd endpoint ticket or EndpointID")
	keyPath := fs.String("key", "", "Path to authority/device Ed25519 key")
	recoveryKeyPath := fs.String("recovery-key", "", "Path to offline recovery.key (required for 'recover')")
	departed := fs.String("departed", "adult1", "Departed Rank 1 member_id (for 'recover')")
	newPrimary := fs.String("new-primary", "adult2", "Successor promoted to Rank 1 (for 'recover')")
	reason := fs.String("reason", "permanent succession", "Audit reason")
	relayURL := fs.String("relay", "", "Optional relay URL")
	directAddr := fs.String("addr", "", "Optional direct UDP IP:port")
	noRelay := fs.Bool("no-relay", false, "Disable relays")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *peer == "" || *keyPath == "" {
		return fmt.Errorf("--peer and --key are required")
	}

	client, err := dialCLI(*keyPath, *peer, *relayURL, *directAddr, policy.DefaultALPN, *noRelay)
	if err != nil {
		return err
	}
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var method, path string
	var payload []byte
	switch action {
	case "status":
		method, path = http.MethodGet, "/api/authority/succession"
	case "initiate":
		method, path = http.MethodPost, "/api/authority/succession/initiate"
		payload, _ = json.Marshal(map[string]string{"reason": *reason})
	case "cosign":
		method, path = http.MethodPost, "/api/authority/succession/cosign"
	case "veto":
		method, path = http.MethodPost, "/api/authority/succession/veto"
	case "finalize":
		method, path = http.MethodPost, "/api/authority/succession/finalize"
	case "recover":
		if *recoveryKeyPath == "" {
			return fmt.Errorf("--recovery-key is required for instant recovery succession")
		}
		recKP, err := identity.LoadPrivateKey(*recoveryKeyPath)
		if err != nil {
			return err
		}
		cert, err := identity.SignRecoveryCertificate(recKP.PrivateKey, *departed, *newPrimary, *reason, time.Now().UTC())
		if err != nil {
			return err
		}
		method, path = http.MethodPost, "/api/authority/succession/recover"
		payload, _ = json.Marshal(map[string]any{"certificate": cert})
	default:
		return fmt.Errorf("unknown succession action %q (want status, initiate, cosign, veto, finalize, recover)", action)
	}

	var body io.Reader
	if len(payload) > 0 {
		body = bytes.NewReader(payload)
	}
	req, _ := http.NewRequestWithContext(ctx, method, "http://oikos.internal"+path, body)
	if len(payload) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.DoHTTP(ctx, req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("succession %s failed (%d): %s", action, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	fmt.Println(string(raw))
	return nil
}

func cmdTunnel(args []string) error {
	fs := flag.NewFlagSet("tunnel", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:8080", "Local TCP address to expose oikosd dashboard")
	peer := fs.String("peer", "", "oikosd endpoint ticket or EndpointID")
	keyPath := fs.String("key", "", "Path to allowlisted device Ed25519 private key")
	relayURL := fs.String("relay", "", "Optional relay URL")
	directAddr := fs.String("addr", "", "Optional direct UDP IP:port")
	alpn := fs.String("alpn", policy.DefaultALPN, "QUIC ALPN protocol")
	noRelay := fs.Bool("no-relay", false, "Disable relays (direct UDP only)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *peer == "" || *keyPath == "" {
		return fmt.Errorf("--peer and --key are required")
	}

	client, err := dialCLI(*keyPath, *peer, *relayURL, *directAddr, *alpn, *noRelay)
	if err != nil {
		return err
	}
	defer client.Close()

	// Verify device allowlist & obtain capability lease on Stream 0x01 before opening tunnel.
	leaseCtx, leaseCancel := context.WithTimeout(context.Background(), 15*time.Second)
	lease, err := client.RequestLease(leaseCtx, "oikosctl/"+version)
	leaseCancel()
	if err != nil {
		return fmt.Errorf("Stream 0x01 HandshakeLease rejected: %w", err)
	}
	fmt.Printf("Authenticated device %q (owner=%s, can_export=%v, lease expires %s)\n",
		lease.DeviceName, lease.Owner, lease.CanExport, lease.ExpiresAt.Format(time.RFC3339))

	return client.ServeLocalTunnel(context.Background(), *listen, func(addr string) {
		fmt.Printf("Oikos tunnel active -> open http://%s in your browser (Ctrl+C to stop)\n", addr)
	})
}

func cmdLease(args []string) error {
	fs := flag.NewFlagSet("lease", flag.ExitOnError)
	peer := fs.String("peer", "", "oikosd endpoint ticket or EndpointID")
	keyPath := fs.String("key", "", "Path to allowlisted device Ed25519 private key")
	relayURL := fs.String("relay", "", "Optional relay URL")
	directAddr := fs.String("addr", "", "Optional direct UDP IP:port")
	alpn := fs.String("alpn", policy.DefaultALPN, "QUIC ALPN protocol")
	noRelay := fs.Bool("no-relay", false, "Disable relays")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *peer == "" || *keyPath == "" {
		return fmt.Errorf("--peer and --key are required")
	}
	client, err := dialCLI(*keyPath, *peer, *relayURL, *directAddr, *alpn, *noRelay)
	if err != nil {
		return err
	}
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	lease, err := client.RequestLease(ctx, "oikosctl/"+version)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(lease)
}

func cmdLens(args []string) error {
	fs := flag.NewFlagSet("lens", flag.ExitOnError)
	peer := fs.String("peer", "", "oikosd endpoint ticket or EndpointID")
	keyPath := fs.String("key", "", "Path to household member/device Ed25519 private key")
	target := fs.String("target", "", "Target member_id to inspect (read-only)")
	action := fs.String("action", "", "Optional action filter")
	limit := fs.Int("limit", 50, "Maximum entries to return")
	relayURL := fs.String("relay", "", "Optional relay URL")
	directAddr := fs.String("addr", "", "Optional direct UDP IP:port")
	alpn := fs.String("alpn", policy.DefaultALPN, "QUIC ALPN protocol")
	noRelay := fs.Bool("no-relay", false, "Disable relays")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *peer == "" || *keyPath == "" {
		return fmt.Errorf("--peer and --key are required")
	}
	client, err := dialCLI(*keyPath, *peer, *relayURL, *directAddr, *alpn, *noRelay)
	if err != nil {
		return err
	}
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	res, err := client.QueryLens(ctx, transport.LensQueryRequest{
		TargetMember: *target,
		Action:       *action,
		Limit:        *limit,
	})
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(res)
}

func cmdDropMail(args []string) error {
	fs := flag.NewFlagSet("drop-mail", flag.ExitOnError)
	peer := fs.String("peer", "", "oikosd endpoint ticket or EndpointID")
	token := fs.String("token", "", "Signed MailboxToken (oikos_mbx1....)")
	to := fs.String("to", "", "Recipient household member_id")
	subject := fs.String("subject", "", "Envelope subject")
	body := fs.String("body", "", "Envelope text body")
	keyPath := fs.String("key", "", "Optional sender Ed25519 key (ephemeral key generated if omitted)")
	relayURL := fs.String("relay", "", "Optional relay URL")
	directAddr := fs.String("addr", "", "Optional direct UDP IP:port")
	alpn := fs.String("alpn", policy.DefaultALPN, "QUIC ALPN protocol")
	noRelay := fs.Bool("no-relay", false, "Disable relays")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *peer == "" || *token == "" || *to == "" {
		return fmt.Errorf("--peer, --token, and --to are required")
	}

	var kp *identity.KeyPair
	var err error
	if *keyPath != "" {
		kp, err = identity.LoadPrivateKey(*keyPath)
	} else {
		kp, err = identity.GenerateKeyPair()
	}
	if err != nil {
		return err
	}

	var relays, addrs []string
	if *relayURL != "" {
		relays = []string{*relayURL}
	}
	if *directAddr != "" {
		addrs = []string{*directAddr}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	client, err := transport.Dial(ctx, transport.ClientConfig{
		PrivateKey:   kp.PrivateKey,
		PeerTarget:   *peer,
		ALPN:         *alpn,
		RelayURLs:    relays,
		DirectAddrs:  addrs,
		DisableRelay: *noRelay,
	})
	if err != nil {
		return err
	}
	defer client.Close()

	resp, err := client.DropPorchMail(ctx, transport.PorchMailRequest{
		Token:     *token,
		Recipient: *to,
		Subject:   *subject,
		Body:      []byte(*body),
	})
	if err != nil {
		return err
	}
	fmt.Printf("Delivered to porch_inbox.db: envelope_id=%s status=%s\n", resp.EnvelopeID, resp.Status)
	return nil
}

func cmdSync(args []string) error {
	fs := flag.NewFlagSet("sync", flag.ExitOnError)
	peer := fs.String("peer", "", "oikosd endpoint ticket or EndpointID")
	keyPath := fs.String("key", "", "Path to allowlisted device Ed25519 private key")
	dir := fs.String("dir", "", "Local directory to sync")
	member := fs.String("member", "", "Target member vault (defaults to authenticated device owner)")
	prefix := fs.String("prefix", "", "Vault path prefix (e.g. 'saves/' or 'photos/')")
	direction := fs.String("direction", "both", "Sync direction: push, pull, or both")
	wantExport := fs.Bool("export", false, "Request export flag on pull (requires device can_export=true)")
	relayURL := fs.String("relay", "", "Optional relay URL")
	directAddr := fs.String("addr", "", "Optional direct UDP IP:port")
	alpn := fs.String("alpn", policy.DefaultALPN, "QUIC ALPN protocol")
	noRelay := fs.Bool("no-relay", false, "Disable relays")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *peer == "" || *keyPath == "" || *dir == "" {
		return fmt.Errorf("--peer, --key, and --dir are required")
	}
	if err := os.MkdirAll(*dir, 0o755); err != nil {
		return err
	}

	client, err := dialCLI(*keyPath, *peer, *relayURL, *directAddr, *alpn, *noRelay)
	if err != nil {
		return err
	}
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	// Verify lease first so we know owner + prefixes.
	lease, err := client.RequestLease(ctx, "oikosctl-sync/"+version)
	if err != nil {
		return fmt.Errorf("Stream 0x01 lease rejected: %w", err)
	}
	targetMember := strings.TrimSpace(*member)
	if targetMember == "" {
		targetMember = lease.Owner
	}
	pfx := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(*prefix)), "/")
	if pfx != "" && !strings.HasSuffix(pfx, "/") {
		pfx += "/"
	}

	// Fetch remote blob index.
	listURL := fmt.Sprintf("http://oikos.internal/api/blobs?member=%s&prefix=%s",
		url.QueryEscape(targetMember), url.QueryEscape(pfx))
	listReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, listURL, nil)
	listResp, err := client.DoHTTP(ctx, listReq)
	if err != nil {
		return err
	}
	var indexOut struct {
		OK    bool             `json:"ok"`
		Error string           `json:"error"`
		Blobs []vault.BlobMeta `json:"blobs"`
	}
	_ = json.NewDecoder(listResp.Body).Decode(&indexOut)
	_ = listResp.Body.Close()
	if listResp.StatusCode != http.StatusOK || !indexOut.OK {
		return fmt.Errorf("list remote blobs failed (%d): %s", listResp.StatusCode, indexOut.Error)
	}

	remoteMap := make(map[string]vault.BlobMeta, len(indexOut.Blobs))
	for _, b := range indexOut.Blobs {
		remoteMap[b.Path] = b
	}

	pushed, pulled := 0, 0
	if *direction == "push" || *direction == "both" {
		err := filepath.WalkDir(*dir, func(localPath string, d os.DirEntry, werr error) error {
			if werr != nil || d.IsDir() {
				return werr
			}
			rel, err := filepath.Rel(*dir, localPath)
			if err != nil {
				return err
			}
			remotePath := pfx + filepath.ToSlash(rel)
			raw, err := os.ReadFile(localPath)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(raw)
			localHash := hex.EncodeToString(sum[:])
			if existing, ok := remoteMap[remotePath]; ok && existing.BlobHash == localHash {
				return nil
			}
			ct := mime.TypeByExtension(filepath.Ext(localPath))
			if ct == "" {
				ct = "application/octet-stream"
			}
			putURL := fmt.Sprintf("http://oikos.internal/api/blobs/data?member=%s&path=%s",
				url.QueryEscape(targetMember), url.QueryEscape(remotePath))
			req, _ := http.NewRequestWithContext(ctx, http.MethodPut, putURL, bytes.NewReader(raw))
			req.Header.Set("Content-Type", ct)
			resp, err := client.DoHTTP(ctx, req)
			if err != nil {
				return err
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("push %s failed (%d): %s", remotePath, resp.StatusCode, strings.TrimSpace(string(body)))
			}
			fmt.Printf("  [PUSH] %s (%d bytes)\n", remotePath, len(raw))
			pushed++
			return nil
		})
		if err != nil {
			return err
		}
	}

	if *direction == "pull" || *direction == "both" {
		for remotePath, meta := range remoteMap {
			rel := strings.TrimPrefix(remotePath, pfx)
			if rel == "" || strings.Contains(rel, "..") {
				continue
			}
			localPath := filepath.Join(*dir, filepath.FromSlash(rel))
			if raw, err := os.ReadFile(localPath); err == nil {
				sum := sha256.Sum256(raw)
				if hex.EncodeToString(sum[:]) == meta.BlobHash {
					continue
				}
			}
			getURL := fmt.Sprintf("http://oikos.internal/api/blobs/data?member=%s&path=%s&export=%v",
				url.QueryEscape(targetMember), url.QueryEscape(remotePath), *wantExport)
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, getURL, nil)
			resp, err := client.DoHTTP(ctx, req)
			if err != nil {
				return err
			}
			data, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("pull %s failed (%d): %s", remotePath, resp.StatusCode, strings.TrimSpace(string(data)))
			}
			if err := os.MkdirAll(filepath.Dir(localPath), 0o755); err != nil {
				return err
			}
			if err := os.WriteFile(localPath, data, 0o600); err != nil {
				return err
			}
			fmt.Printf("  [PULL] %s (%d bytes)\n", remotePath, len(data))
			pulled++
		}
	}

	fmt.Printf("Sync complete for %s/%s: pushed=%d pulled=%d\n", targetMember, pfx, pushed, pulled)
	return nil
}

func cmdBackup(args []string) error {
	fs := flag.NewFlagSet("backup", flag.ExitOnError)
	dataDir := fs.String("data-dir", "/var/lib/oikosd", "Path to oikosd data directory")
	keyPath := fs.String("key", "", "Path to Ed25519 key used to derive AES-256-GCM backup encryption key")
	outFile := fs.String("out", "oikos-backup.enc", "Output encrypted backup file path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *keyPath == "" {
		return fmt.Errorf("--key is required")
	}
	kp, err := identity.LoadPrivateKey(*keyPath)
	if err != nil {
		return err
	}
	summary, err := vault.CreateEncryptedBackup(*dataDir, *outFile, kp.PrivateKey)
	if err != nil {
		return err
	}
	fmt.Printf("Encrypted backup written to %s\n", *outFile)
	fmt.Printf("  SQLite DBs snapshotted (VACUUM INTO): %d\n", summary.DBCount)
	fmt.Printf("  Encrypted blobs archived:             %d\n", summary.BlobCount)
	fmt.Printf("  Archive size:                         %d bytes\n", summary.CipherBytes)
	return nil
}

func cmdRestore(args []string) error {
	fs := flag.NewFlagSet("restore", flag.ExitOnError)
	inFile := fs.String("in", "", "Path to encrypted backup archive")
	keyPath := fs.String("key", "", "Path to Ed25519 key used to decrypt backup")
	outDir := fs.String("out-dir", "", "Target directory to restore into (must be empty or new)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *inFile == "" || *keyPath == "" || *outDir == "" {
		return fmt.Errorf("--in, --key, and --out-dir are required")
	}
	kp, err := identity.LoadPrivateKey(*keyPath)
	if err != nil {
		return err
	}
	count, err := vault.RestoreEncryptedBackup(*inFile, *outDir, kp.PrivateKey)
	if err != nil {
		return err
	}
	fmt.Printf("Restored %d files into %s\n", count, *outDir)
	return nil
}

func dialCLI(keyPath, peer, relayURL, directAddr, alpn string, noRelay bool) (*transport.Client, error) {
	kp, err := identity.LoadPrivateKey(keyPath)
	if err != nil {
		return nil, err
	}
	var relays, addrs []string
	if relayURL != "" {
		relays = []string{relayURL}
	}
	if directAddr != "" {
		addrs = []string{directAddr}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return transport.Dial(ctx, transport.ClientConfig{
		PrivateKey:   kp.PrivateKey,
		PeerTarget:   peer,
		ALPN:         alpn,
		RelayURLs:    relays,
		DirectAddrs:  addrs,
		DisableRelay: noRelay,
	})
}
