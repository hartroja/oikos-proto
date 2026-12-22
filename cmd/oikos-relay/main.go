package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/hartroja/oikos-proto/internal/transport"
)

var version = "v0.1.0-dev"

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envInt64(key string, fallback int64) int64 {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			return n
		}
	}
	return fallback
}

func main() {
	var (
		listenAddr  = flag.String("listen", envOr("OIKOS_RELAY_LISTEN", ":3340"), "HTTP listen address for WebSocket relay (place behind TLS reverse proxy)")
		allowList   = flag.String("allow", envOr("OIKOS_RELAY_ALLOW", ""), "Optional comma-separated allowlist of EndpointIDs (empty = open to valid iroh endpoints)")
		rateLimit   = flag.Int64("rate-limit", envInt64("OIKOS_RELAY_RATE_BPS", 0), "Optional per-client throughput cap in bytes/sec (0 = unlimited)")
		pwaDir      = flag.String("pwa-dir", envOr("OIKOS_RELAY_PWA_DIR", ""), "Optional directory of static PWA files to serve at / alongside /relay")
		showVersion = flag.Bool("version", false, "Print version and exit")
	)
	flag.Parse()

	if *showVersion {
		fmt.Printf("oikos-relay %s\n", version)
		return
	}

	var allowed []string
	for _, raw := range strings.Split(*allowList, ",") {
		if s := strings.TrimSpace(raw); s != "" {
			allowed = append(allowed, s)
		}
	}

	relayHandler, err := transport.NewRelayHandler(transport.RelayServerConfig{
		AllowedEndpoints:      allowed,
		ClientRateBytesPerSec: *rateLimit,
	})
	if err != nil {
		log.Fatalf("configure relay handler: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	// Route go-iroh relay protocol endpoints explicitly to relayHandler.
	mux.Handle("/relay", relayHandler)
	mux.Handle("/ping", relayHandler)
	mux.Handle("/generate_204", relayHandler)

	// Optionally co-host the zero-secret static WASM PWA at / on the same port & domain.
	pwaActive := false
	if dir := strings.TrimSpace(*pwaDir); dir != "" {
		if info, statErr := os.Stat(dir); statErr == nil && info.IsDir() {
			fsHandler := http.FileServer(http.Dir(dir))
			mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, ".wasm") {
					w.Header().Set("Content-Type", "application/wasm")
				}
				fsHandler.ServeHTTP(w, r)
			})
			pwaActive = true
		}
	}
	if !pwaActive {
		mux.Handle("/", relayHandler)
	}

	srv := &http.Server{
		Addr:              *listenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	go func() {
		log.Printf("oikos-relay %s listening on %s (allowlist=%d endpoints, rate_bps=%d, static_pwa=%v)",
			version, *listenAddr, len(allowed), *rateLimit, pwaActive)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("relay server error: %v", err)
		}
	}()

	<-ctx.Done()
	log.Printf("shutting down oikos-relay...")
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutCancel()
	_ = srv.Shutdown(shutCtx)
}
