//go:build !js

package transport

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hartroja/oikos-proto/internal/identity"
	"github.com/hartroja/oikos-proto/internal/policy"
)

func TestFirstRunSetupWizard_EndToEnd(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.toml")
	dataDir := filepath.Join(dir, "data")

	st, handler := newSetupWizardHandler(FirstRunConfig{
		ListenAddr: "127.0.0.1:0",
		PolicyPath: policyPath,
		DataDir:    dataDir,
		Version:    "v0.3.0-test",
	})

	// 1. GET / serves self-contained HTML setup wizard (no external CDNs).
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Welcome to Oikos Home") {
		t.Fatalf("GET / failed: code=%d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "<script src=") || strings.Contains(rec.Body.String(), "cdn.") {
		t.Fatalf("setup wizard HTML must not reference external scripts/CDNs")
	}

	// 2. POST /setup/launch before completion must fail (412).
	recLaunchEarly := httptest.NewRecorder()
	handler.ServeHTTP(recLaunchEarly, httptest.NewRequest(http.MethodPost, "/setup/launch", nil))
	if recLaunchEarly.Code != http.StatusPreconditionFailed {
		t.Fatalf("expected 412 launching before setup completion, got %d", recLaunchEarly.Code)
	}

	// 3. POST /setup/complete creates valid policy.toml and returns Safe Kit keys ONCE.
	body := `{"house_name":"Maple Home","adult1_id":"adult1","adult2_id":"adult2","adult3_id":"adult3","kids":["kid_1"],"relay_mode":"default","failover_hours":168,"succession_veto_hours":72}`
	recDone := httptest.NewRecorder()
	handler.ServeHTTP(recDone, httptest.NewRequest(http.MethodPost, "/setup/complete", bytes.NewBufferString(body)))
	if recDone.Code != http.StatusOK {
		t.Fatalf("POST /setup/complete failed: code=%d body=%s", recDone.Code, recDone.Body.String())
	}
	var out struct {
		OK             bool                `json:"ok"`
		HouseName      string              `json:"house_name"`
		NodeEndpointID string              `json:"node_endpoint_id"`
		Keys           []setupGeneratedKey `json:"keys"`
	}
	if err := json.Unmarshal(recDone.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode setup response: %v", err)
	}
	if !out.OK || out.HouseName != "Maple Home" || len(out.Keys) != 4 {
		t.Fatalf("unexpected setup output: %+v", out)
	}
	for _, k := range out.Keys {
		if _, err := identity.ParseSeed(k.SeedText); err != nil {
			t.Fatalf("returned key %s seed invalid: %v", k.Filename, err)
		}
		// Ensure private keys were NEVER written to disk in dir or dataDir!
		if _, err := os.Stat(filepath.Join(dir, k.Filename)); err == nil {
			t.Fatalf("private key %s must not be persisted on server disk", k.Filename)
		}
		if _, err := os.Stat(filepath.Join(dataDir, k.Filename)); err == nil {
			t.Fatalf("private key %s must not be persisted in dataDir", k.Filename)
		}
	}

	// 4. Verify policy.toml loads cleanly and matches all configured fields.
	pol, err := policy.Load(policyPath)
	if err != nil {
		t.Fatalf("load generated policy.toml: %v", err)
	}
	if pol.House.Name != "Maple Home" || len(pol.Authority.Chain) != 3 || pol.Authority.RecoveryPublicKey == "" {
		t.Fatalf("unexpected generated policy: %+v", pol)
	}
	if len(pol.House.Relays) != 1 || pol.House.Relays[0] != "default" {
		t.Fatalf("expected default relay, got %+v", pol.House.Relays)
	}
	if !pol.IsChild("kid_1") || !pol.IsCustodian("adult1", "kid_1") || !pol.IsCustodian("adult2", "kid_1") {
		t.Fatalf("expected kid_1 custodian config")
	}

	// 5. Re-running POST /setup/complete MUST be locked (409 Conflict).
	recDup := httptest.NewRecorder()
	handler.ServeHTTP(recDup, httptest.NewRequest(http.MethodPost, "/setup/complete", bytes.NewBufferString(body)))
	if recDup.Code != http.StatusConflict {
		t.Fatalf("expected 409 on duplicate setup attempt, got %d", recDup.Code)
	}

	// 6. POST /setup/launch closes launchCh cleanly.
	recLaunch := httptest.NewRecorder()
	handler.ServeHTTP(recLaunch, httptest.NewRequest(http.MethodPost, "/setup/launch", nil))
	if recLaunch.Code != http.StatusOK {
		t.Fatalf("expected 200 on /setup/launch, got %d", recLaunch.Code)
	}
	select {
	case <-st.launchCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected launchCh to close after /setup/launch")
	}
}

func TestEncodeQRSVG_Versions1To10(t *testing.T) {
	samples := []string{
		"OIKOS-ABCD-EFGH",
		"https://hartroja.github.io/oikos-proto/?pair=OIKOS-ABCD-EFGH&peer=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef&relay=default",
		strings.Repeat("A", 260),
	}
	for _, s := range samples {
		svg, err := EncodeQRSVG(s)
		if err != nil {
			t.Fatalf("EncodeQRSVG(len=%d) failed: %v", len(s), err)
		}
		if !strings.HasPrefix(svg, "<svg ") || !strings.HasSuffix(svg, "</svg>") || !strings.Contains(svg, "<path ") {
			t.Fatalf("unexpected SVG output for len=%d", len(s))
		}
		mat, err := buildQRMatrix(s)
		if err != nil {
			t.Fatalf("buildQRMatrix(len=%d) failed: %v", len(s), err)
		}
		n := len(mat)
		// Verify top-left, top-right, and bottom-left finder centers are dark.
		if !mat[3][3] || !mat[3][n-4] || !mat[n-4][3] {
			t.Fatalf("finder pattern centers missing for len=%d (size=%d)", len(s), n)
		}
		// Verify fixed dark module at (8, n-8).
		if !mat[n-8][8] {
			t.Fatalf("fixed dark module missing for len=%d (size=%d)", len(s), n)
		}
	}

	if _, err := EncodeQRSVG(strings.Repeat("X", 280)); err == nil {
		t.Fatalf("expected error for oversized QR payload > 271 bytes")
	}
}
