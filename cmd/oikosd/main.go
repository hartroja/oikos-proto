package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/hartroja/oikos-proto/internal/identity"
	"github.com/hartroja/oikos-proto/internal/mail"
	"github.com/hartroja/oikos-proto/internal/policy"
	"github.com/hartroja/oikos-proto/internal/transport"
	"github.com/hartroja/oikos-proto/internal/vault"
)

var version = "v0.1.0-dev"

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	if v := os.Getenv(key); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			return b
		}
	}
	return fallback
}

func main() {
	var (
		policyPath       = flag.String("policy", envOr("OIKOS_POLICY", "policy.toml"), "Path to household policy.toml")
		keyPath          = flag.String("key", envOr("OIKOS_KEY", ""), "Path to oikosd Ed25519 node key (defaults to <data_dir>/oikosd.key)")
		authorityKeyPath = flag.String("authority-key", envOr("OIKOS_AUTHORITY_KEY", ""), "Optional authority Ed25519 key for dashboard MailboxToken minting")
		dataDirOverride  = flag.String("data-dir", envOr("OIKOS_DATA_DIR", ""), "Override house.data_dir from policy.toml")
		bindAddr         = flag.String("bind", envOr("OIKOS_BIND", "0.0.0.0:41641"), "UDP bind address for go-iroh QUIC (use 0.0.0.0:0 for ephemeral)")
		disableRelay     = flag.Bool("no-relay", envBool("OIKOS_NO_RELAY", false), "Disable external relays (LAN / direct UDP only)")
		pwaListen        = flag.String("pwa-listen", envOr("OIKOS_PWA_LISTEN", ""), "Optional HTTP listen address to serve static PWA client files on LAN (e.g. :8088)")
		pwaDir           = flag.String("pwa-dir", envOr("OIKOS_PWA_DIR", ""), "Directory containing static PWA files (index.html, oikos-web.wasm, wasm_exec.js)")
		showVersion      = flag.Bool("version", false, "Print version and exit")
	)
	flag.Parse()

	if *showVersion {
		fmt.Printf("oikosd %s\n", version)
		return
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	// Zero-terminal First-Run Setup Wizard: if policy.toml does not exist yet and --pwa-listen
	// is configured, serve the browser setup wizard until the user creates their household.
	if _, statErr := os.Stat(*policyPath); os.IsNotExist(statErr) && strings.TrimSpace(*pwaListen) != "" {
		setupDataDir := *dataDirOverride
		if setupDataDir == "" {
			setupDataDir = filepath.Dir(*policyPath)
			if setupDataDir == "." || setupDataDir == "" {
				setupDataDir = "./data"
			}
		}
		if err := transport.RunFirstRunSetup(ctx, transport.FirstRunConfig{
			ListenAddr:  *pwaListen,
			PolicyPath:  *policyPath,
			DataDir:     setupDataDir,
			NodeKeyPath: *keyPath,
			Version:     version,
		}); err != nil {
			log.Fatalf("first-run setup wizard: %v", err)
		}
	}

	pol, err := policy.Load(*policyPath)
	if err != nil {
		log.Fatalf("load policy %s: %v", *policyPath, err)
	}

	dataDir := pol.House.DataDir
	if *dataDirOverride != "" {
		dataDir = *dataDirOverride
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		log.Fatalf("create data dir %s: %v", dataDir, err)
	}

	nodeKeyFile := *keyPath
	if nodeKeyFile == "" {
		nodeKeyFile = filepath.Join(dataDir, "oikosd.key")
	}
	nodeKP, created, err := identity.LoadOrGenerateKey(nodeKeyFile)
	if err != nil {
		log.Fatalf("load/generate node key %s: %v", nodeKeyFile, err)
	}
	if created {
		log.Printf("generated new node key at %s (EndpointID: %s)", nodeKeyFile, nodeKP.PublicHex())
	}

	var authSigner ed25519.PrivateKey
	if *authorityKeyPath != "" {
		akp, err := identity.LoadPrivateKey(*authorityKeyPath)
		if err != nil {
			log.Fatalf("load authority key %s: %v", *authorityKeyPath, err)
		}
		authSigner = akp.PrivateKey
	}

	now := time.Now().UTC()
	resolver, err := pol.BuildAuthorityResolver(now)
	if err != nil {
		log.Fatalf("initialize authority resolver: %v", err)
	}

	// Persist runtime away_mode & last_check_in across Raspberry Pi / container restarts.
	stateStore, err := identity.OpenSQLiteAuthorityStore(filepath.Join(dataDir, "authority_state.db"))
	if err != nil {
		log.Fatalf("open authority_state.db: %v", err)
	}
	defer func() { _ = stateStore.Close() }()
	if err := resolver.AttachStore(stateStore); err != nil {
		log.Fatalf("restore persisted authority state: %v", err)
	}

	vaultMgr, err := vault.OpenManager(pol, dataDir, nodeKP.PrivateKey)
	if err != nil {
		log.Fatalf("open member vaults: %v", err)
	}
	defer func() { _ = vaultMgr.Close() }()

	porchPath := filepath.Join(dataDir, "porch_inbox.db")
	porch, err := mail.OpenPorch(pol, resolver, porchPath)
	if err != nil {
		log.Fatalf("open porch inbox: %v", err)
	}
	defer func() { _ = porch.Close() }()

	// Start outbound-only [[bridges]] pollers if enabled in policy.toml.
	mail.StartBridgeScheduler(ctx, pol, resolver, porch, authSigner, nil)

	srv, err := transport.StartServer(ctx, transport.ServerConfig{
		Policy:          pol,
		PolicyPath:      *policyPath,
		NodeKey:         nodeKP.PrivateKey,
		AuthoritySigner: authSigner,
		Resolver:        resolver,
		Vault:           vaultMgr,
		Porch:           porch,
		BindAddr:        *bindAddr,
		DisableRelay:    *disableRelay,
	})
	if err != nil {
		log.Fatalf("start transport server: %v", err)
	}

	active, _ := resolver.ResolveActive(time.Now().UTC())
	log.Printf("oikosd %s listening for %q", version, pol.House.Name)
	log.Printf("  ALPN:             %s", srv.ALPN())
	log.Printf("  EndpointID:       %s", srv.EndpointID())
	log.Printf("  UDP Socket:       %s", srv.LocalUDPAddr())
	log.Printf("  Data Directory:   %s", dataDir)
	log.Printf("  Active Authority: %s (rank %d, acting=%v)", active.Member.MemberID, active.Member.Rank, active.IsActing)
	log.Printf("  Endpoint Ticket:  %s", srv.Ticket())

	var pwaSrv *http.Server
	if strings.TrimSpace(*pwaListen) != "" && strings.TrimSpace(*pwaDir) != "" {
		if info, statErr := os.Stat(*pwaDir); statErr == nil && info.IsDir() {
			fsHandler := http.FileServer(http.Dir(*pwaDir))
			relayHint := "default"
			if len(pol.House.Relays) > 0 && strings.TrimSpace(pol.House.Relays[0]) != "" {
				relayHint = strings.TrimSpace(pol.House.Relays[0])
			} else if *disableRelay || len(pol.House.Relays) == 0 {
				relayHint = ""
			}
			pwaSrv = &http.Server{
				Addr:              *pwaListen,
				ReadHeaderTimeout: 10 * time.Second,
				Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/node-info.json" {
						w.Header().Set("Content-Type", "application/json; charset=utf-8")
						w.Header().Set("Cache-Control", "no-store")
						_ = json.NewEncoder(w).Encode(map[string]any{
							"ok":          true,
							"house_name":  pol.House.Name,
							"endpoint_id": srv.EndpointID(),
							"ticket":      srv.Ticket(),
							"alpn":        srv.ALPN(),
							"relay_hint":  relayHint,
						})
						return
					}
					if strings.HasSuffix(r.URL.Path, ".wasm") {
						w.Header().Set("Content-Type", "application/wasm")
					}
					fsHandler.ServeHTTP(w, r)
				}),
			}
			go func() {
				log.Printf("  Local Static PWA: http://%s (serving %s; zero household data exposed)", *pwaListen, *pwaDir)
				if err := pwaSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
					log.Printf("static PWA server error: %v", err)
				}
			}()
		} else {
			log.Printf("warning: --pwa-dir %q not found; local static PWA server disabled", *pwaDir)
		}
	}

	<-ctx.Done()
	log.Printf("shutting down oikosd...")
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutCancel()
	if pwaSrv != nil {
		_ = pwaSrv.Shutdown(shutCtx)
	}
	if err := srv.Shutdown(shutCtx); err != nil {
		log.Printf("shutdown error: %v", err)
	}
}
