//go:build !js

package transport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/hartroja/oikos-proto/internal/identity"
	"github.com/hartroja/oikos-proto/internal/policy"
)

var validMemberIDRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}$`)

// FirstRunConfig configures the browser-based zero-terminal setup wizard that runs
// when oikosd boots without an existing policy.toml.
type FirstRunConfig struct {
	ListenAddr  string
	PolicyPath  string
	DataDir     string
	NodeKeyPath string
	Version     string
}

type setupCompleteRequest struct {
	HouseName           string   `json:"house_name"`
	Adult1ID            string   `json:"adult1_id"`
	Adult2ID            string   `json:"adult2_id"`
	Adult3ID            string   `json:"adult3_id"`
	Kids                []string `json:"kids"`
	RelayMode           string   `json:"relay_mode"`
	CustomRelayURL      string   `json:"custom_relay_url"`
	FailoverHours       int      `json:"failover_hours"`
	SuccessionVetoHours int      `json:"succession_veto_hours"`
}

type setupGeneratedKey struct {
	ID           string `json:"id"`
	Filename     string `json:"filename"`
	Role         string `json:"role"`
	Label        string `json:"label"`
	SeedText     string `json:"seed_text"`
	PublicKey    string `json:"public_key"`
	Instructions string `json:"instructions"`
}

type setupWizardState struct {
	cfg       FirstRunConfig
	mu        sync.Mutex
	completed bool
	launchCh  chan struct{}
	once      sync.Once
}

func newSetupWizardHandler(cfg FirstRunConfig) (*setupWizardState, http.Handler) {
	st := &setupWizardState{
		cfg:      cfg,
		launchCh: make(chan struct{}),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", st.handleIndex)
	mux.HandleFunc("GET /setup/status", st.handleStatus)
	mux.HandleFunc("POST /setup/complete", st.handleComplete)
	mux.HandleFunc("POST /setup/launch", st.handleLaunch)
	return st, mux
}

// RunFirstRunSetup serves the self-contained browser Setup Wizard on cfg.ListenAddr
// until the user finishes creating policy.toml and clicks Launch (or ctx is cancelled).
func RunFirstRunSetup(ctx context.Context, cfg FirstRunConfig) error {
	if strings.TrimSpace(cfg.ListenAddr) == "" {
		return errors.New("setup wizard: listen address is required")
	}
	if strings.TrimSpace(cfg.PolicyPath) == "" {
		return errors.New("setup wizard: policy path is required")
	}
	if strings.TrimSpace(cfg.DataDir) == "" {
		cfg.DataDir = "./data"
	}

	st, handler := newSetupWizardHandler(cfg)
	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("setup wizard listen %s: %w", cfg.ListenAddr, err)
	}

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("========================================================================")
		log.Printf("Oikos Home First-Run Setup Wizard is ready!")
		log.Printf("Open http://%s in your browser to set up your household (zero terminal).", cfg.ListenAddr)
		log.Printf("========================================================================")
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		return ctx.Err()
	case err := <-errCh:
		return err
	case <-st.launchCh:
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		return nil
	}
}

func (st *setupWizardState) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && r.URL.Path != "/index.html" {
		http.Redirect(w, r, "/", http.StatusTemporaryRedirect)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(setupWizardHTML))
}

func (st *setupWizardState) handleStatus(w http.ResponseWriter, r *http.Request) {
	st.mu.Lock()
	done := st.completed
	st.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"completed": done,
		"version":   st.cfg.Version,
	})
}

func sanitizeMemberID(raw, fallback string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		s = fallback
	}
	if s == "" {
		return "", nil
	}
	if !validMemberIDRe.MatchString(s) {
		return "", fmt.Errorf("invalid member name %q (use letters, numbers, underscores, or hyphens)", s)
	}
	return s, nil
}

func (st *setupWizardState) handleComplete(w http.ResponseWriter, r *http.Request) {
	st.mu.Lock()
	defer st.mu.Unlock()

	if st.completed {
		writeAPIError(w, http.StatusConflict, "setup has already been completed")
		return
	}
	if _, err := os.Stat(st.cfg.PolicyPath); err == nil {
		st.completed = true
		writeAPIError(w, http.StatusConflict, "policy.toml already exists; setup wizard is locked")
		return
	}

	var req setupCompleteRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, fmt.Sprintf("invalid setup payload: %v", err))
		return
	}

	houseName := strings.TrimSpace(req.HouseName)
	if houseName == "" {
		houseName = "Oikos Home"
	}

	adult1ID, err := sanitizeMemberID(req.Adult1ID, "adult1")
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	adult2ID, err := sanitizeMemberID(req.Adult2ID, "adult2")
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	if adult1ID == adult2ID {
		writeAPIError(w, http.StatusBadRequest, "Primary Adult and Co-Custodian must have different IDs")
		return
	}

	adult3ID, err := sanitizeMemberID(req.Adult3ID, "")
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	if adult3ID != "" && (adult3ID == adult1ID || adult3ID == adult2ID) {
		writeAPIError(w, http.StatusBadRequest, "Backup Adult must have a unique ID")
		return
	}

	seen := map[string]bool{adult1ID: true, adult2ID: true}
	if adult3ID != "" {
		seen[adult3ID] = true
	}
	var kids []string
	for _, rawKid := range req.Kids {
		kidID, err := sanitizeMemberID(rawKid, "")
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, err.Error())
			return
		}
		if kidID == "" || seen[kidID] {
			continue
		}
		seen[kidID] = true
		kids = append(kids, kidID)
	}

	var relays []string
	switch strings.ToLower(strings.TrimSpace(req.RelayMode)) {
	case "", "default":
		relays = []string{"default"}
	case "custom":
		u := strings.TrimSpace(req.CustomRelayURL)
		if u == "" {
			writeAPIError(w, http.StatusBadRequest, "please enter your custom relay URL or choose Easy Mode")
			return
		}
		relays = []string{u}
	case "lan", "none":
		relays = nil
	default:
		writeAPIError(w, http.StatusBadRequest, "unknown relay mode")
		return
	}

	failoverHours := req.FailoverHours
	if failoverHours <= 0 {
		failoverHours = 168
	}
	vetoHours := req.SuccessionVetoHours
	if vetoHours <= 0 {
		vetoHours = identity.DefaultSuccessionVetoHours
	}

	if err := os.MkdirAll(st.cfg.DataDir, 0o700); err != nil {
		writeAPIError(w, http.StatusInternalServerError, fmt.Sprintf("create data dir: %v", err))
		return
	}
	nodeKeyPath := st.cfg.NodeKeyPath
	if nodeKeyPath == "" {
		nodeKeyPath = filepath.Join(st.cfg.DataDir, "oikosd.key")
	}
	nodeKP, _, err := identity.LoadOrGenerateKey(nodeKeyPath)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, fmt.Sprintf("generate node key: %v", err))
		return
	}

	adult1KP, err := identity.GenerateKeyPair()
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, err.Error())
		return
	}
	adult2KP, err := identity.GenerateKeyPair()
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, err.Error())
		return
	}
	var adult3KP *identity.KeyPair
	if adult3ID != "" {
		adult3KP, err = identity.GenerateKeyPair()
		if err != nil {
			writeAPIError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	recoveryKP, err := identity.GenerateKeyPair()
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, err.Error())
		return
	}

	chain := []policy.AuthorityChainConfig{
		{Rank: 1, Role: "primary", MemberID: adult1ID, PublicKey: adult1KP.PolicyPublicKey(), AwayMode: false},
		{Rank: 2, Role: "co_custodian", MemberID: adult2ID, PublicKey: adult2KP.PolicyPublicKey(), AwayMode: false},
	}
	if adult3ID != "" && adult3KP != nil {
		chain = append(chain, policy.AuthorityChainConfig{
			Rank: 3, Role: "fallback_adult", MemberID: adult3ID, PublicKey: adult3KP.PolicyPublicKey(), AwayMode: false,
		})
	}

	members := map[string]policy.MemberConfig{
		adult1ID: {
			DBFile:                fmt.Sprintf("vaults/%s.db", adult1ID),
			AccountabilityReaders: []string{adult2ID},
		},
		adult2ID: {
			DBFile:                fmt.Sprintf("vaults/%s.db", adult2ID),
			AccountabilityReaders: []string{adult1ID},
		},
	}
	allReaders := []string{adult1ID, adult2ID}
	if adult3ID != "" {
		members[adult3ID] = policy.MemberConfig{
			DBFile:                fmt.Sprintf("vaults/%s.db", adult3ID),
			AccountabilityReaders: []string{adult1ID, adult2ID},
		}
		allReaders = append(allReaders, adult3ID)
	}
	for _, kid := range kids {
		members[kid] = policy.MemberConfig{
			DBFile:                fmt.Sprintf("vaults/%s.db", kid),
			Custodians:            []string{adult1ID, adult2ID},
			AccountabilityReaders: []string{adult1ID, adult2ID},
		}
		allReaders = append(allReaders, kid)
	}

	pol := &policy.Policy{
		House: policy.HouseConfig{
			Name:    houseName,
			DataDir: st.cfg.DataDir,
			ALPN:    policy.DefaultALPN,
			Relays:  relays,
		},
		Authority: policy.AuthorityConfig{
			FailoverHours:       failoverHours,
			SuccessionVetoHours: vetoHours,
			RecoveryPublicKey:   recoveryKP.PolicyPublicKey(),
			Chain:               chain,
		},
		Members: members,
		Vaults: map[string]policy.VaultConfig{
			"family_archive": {
				DBFile:    "vaults/family_archive.db",
				LocalOnly: true,
				Readers:   allReaders,
				Writers:   []string{adult1ID, adult2ID},
			},
		},
	}

	if err := pol.Validate(); err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := policy.Save(st.cfg.PolicyPath, pol); err != nil {
		writeAPIError(w, http.StatusInternalServerError, fmt.Sprintf("save policy.toml: %v", err))
		return
	}

	st.completed = true

	keys := []setupGeneratedKey{
		{
			ID:           adult1ID,
			Filename:     adult1ID + ".key",
			Role:         "Primary Homeowner Key (Rank 1)",
			Label:        adult1ID,
			SeedText:     identity.SeedPrefix + adult1KP.SeedHex() + "\n",
			PublicKey:    adult1KP.PolicyPublicKey(),
			Instructions: "Keep this key safe (e.g. in your password manager or USB drive). Upload it in your browser whenever you want to invite a new phone or manage household rules.",
		},
		{
			ID:           adult2ID,
			Filename:     adult2ID + ".key",
			Role:         "Co-Custodian Key (Rank 2)",
			Label:        adult2ID,
			SeedText:     identity.SeedPrefix + adult2KP.SeedHex() + "\n",
			PublicKey:    adult2KP.PolicyPublicKey(),
			Instructions: "Give this file to the second adult. It unlocks acting authority when Rank 1 is away and can initiate an emergency takeover if needed.",
		},
	}
	if adult3ID != "" && adult3KP != nil {
		keys = append(keys, setupGeneratedKey{
			ID:           adult3ID,
			Filename:     adult3ID + ".key",
			Role:         "Emergency Backup Key (Rank 3)",
			Label:        adult3ID,
			SeedText:     identity.SeedPrefix + adult3KP.SeedHex() + "\n",
			PublicKey:    adult3KP.PolicyPublicKey(),
			Instructions: "Give to a trusted backup adult. Dormant during normal daily life; activates only if both Rank 1 and Rank 2 are unreachable or to co-sign emergency succession.",
		})
	}
	keys = append(keys, setupGeneratedKey{
		ID:           "recovery",
		Filename:     "recovery.key",
		Role:         "Offline Emergency Recovery Card (Kill Switch)",
		Label:        "Estate Safe Recovery Key",
		SeedText:     identity.SeedPrefix + recoveryKP.SeedHex() + "\n",
		PublicKey:    recoveryKP.PolicyPublicKey(),
		Instructions: "PRINT THIS PAGE and store it in your physical fireproof safe or estate binder. If the primary adult ever passes away, the surviving adult opens Oikos Home, clicks Emergency Takeover, and pastes/uploads this key for instant permanent transfer.",
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"house_name":       houseName,
		"node_endpoint_id": nodeKP.PublicHex(),
		"keys":             keys,
	})
}

func (st *setupWizardState) handleLaunch(w http.ResponseWriter, r *http.Request) {
	st.mu.Lock()
	done := st.completed
	st.mu.Unlock()
	if !done {
		writeAPIError(w, http.StatusPreconditionFailed, "please complete setup first before launching")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "launching": true})
	go func() {
		time.Sleep(250 * time.Millisecond)
		st.once.Do(func() { close(st.launchCh) })
	}()
}

const setupWizardHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Welcome to Oikos Home — Easy Setup</title>
<style>
:root { --bg:#111418; --panel:#1a1f26; --alt:#212832; --border:#2e3744; --text:#e8ecf1; --muted:#9aa7b8; --accent:#d9a05b; --ok:#3fb97c; --danger:#e05d5d; --mono:ui-monospace,SFMono-Regular,Menlo,monospace; }
* { box-sizing:border-box; }
body { margin:0; padding:24px 16px; font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); max-width:760px; margin:0 auto; line-height:1.5; }
h1 { color:var(--accent); font-size:1.55rem; margin:0 0 6px; }
h2 { font-size:1.1rem; margin:0 0 10px; }
.sub { color:var(--muted); margin:0 0 20px; font-size:0.94rem; }
.card { background:var(--panel); border:1px solid var(--border); border-radius:12px; padding:20px; margin-bottom:16px; }
label { display:block; font-size:0.86rem; color:var(--muted); margin:12px 0 4px; font-weight:600; }
input[type=text], input[type=number] { width:100%; background:var(--bg); color:var(--text); border:1px solid var(--border); border-radius:8px; padding:10px 12px; font-size:0.95rem; }
.row { display:grid; grid-template-columns:repeat(auto-fit,minmax(200px,1fr)); gap:12px; }
.radio-card { display:flex; gap:10px; align-items:flex-start; background:var(--alt); border:1px solid var(--border); border-radius:8px; padding:12px; margin-top:8px; cursor:pointer; }
.radio-card input { margin-top:4px; }
.note { background:var(--alt); border-left:3px solid var(--accent); padding:10px 12px; border-radius:6px; font-size:0.85rem; color:var(--muted); margin-top:12px; }
.btn { display:inline-block; background:var(--alt); color:var(--text); border:1px solid var(--border); border-radius:8px; padding:10px 16px; font-size:0.95rem; font-weight:600; cursor:pointer; }
.btn.primary { background:var(--accent); color:#111418; border-color:var(--accent); }
.btn.ok { background:var(--ok); color:#111418; border-color:var(--ok); }
.btn.sm { padding:6px 12px; font-size:0.84rem; }
.actions { display:flex; flex-wrap:wrap; gap:10px; margin-top:18px; align-items:center; }
.err { color:var(--danger); margin-top:10px; font-size:0.9rem; }
.key-card { background:var(--bg); border:1px solid var(--border); border-radius:10px; padding:14px; margin-top:12px; page-break-inside:avoid; }
.key-card.recovery { border-color:var(--accent); }
.key-head { display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:8px; }
.seed-box { font-family:var(--mono); font-size:0.78rem; background:var(--panel); border:1px solid var(--border); padding:8px 10px; border-radius:6px; word-break:break-all; margin:8px 0; user-select:all; }
.muted { color:var(--muted); font-size:0.85rem; }
#step2, #launching { display:none; }
@media print {
  body { background:#fff; color:#000; max-width:none; padding:12px; }
  .no-print { display:none !important; }
  .card, .key-card, .seed-box { background:#fff; color:#000; border:1px solid #333; }
  h1, h2 { color:#000; }
}
</style>
</head>
<body>
<div class="no-print">
  <h1>Welcome to Oikos Home</h1>
  <p class="sub">Let's set up your private family server in under two minutes — no commands or technical setup required.</p>
</div>

<div id="step1" class="card no-print">
  <h2>1. Name Your Household &amp; Family</h2>
  <label for="houseName">Household Name</label>
  <input id="houseName" type="text" value="Oikos Home" placeholder="e.g. The Miller Home">

  <div class="row">
    <div>
      <label for="adult1">Primary Adult (Rank 1)</label>
      <input id="adult1" type="text" value="adult1" placeholder="adult1">
    </div>
    <div>
      <label for="adult2">Co-Custodian Adult (Rank 2)</label>
      <input id="adult2" type="text" value="adult2" placeholder="adult2">
    </div>
  </div>

  <div class="row">
    <div>
      <label for="adult3">Trusted Backup Adult (Rank 3 — Optional)</label>
      <input id="adult3" type="text" value="adult3" placeholder="Leave blank if not needed">
    </div>
    <div>
      <label for="kids">Kids (Optional, comma-separated)</label>
      <input id="kids" type="text" value="kid_1" placeholder="e.g. kid_1, kid_2">
    </div>
  </div>

  <h2 style="margin-top:20px">2. How Should Phones Connect Away From Home?</h2>
  <label class="radio-card">
    <input type="radio" name="relayMode" value="default" checked onchange="toggleCustomRelay()">
    <div>
      <strong>Easy Mode — Works Anywhere (Recommended)</strong>
      <div class="muted">Uses free default relays so iPhones &amp; Androids work on cellular data with zero router setup. All files and messages stay end-to-end encrypted; the relay can only see that your home server is online (never your data).</div>
    </div>
  </label>
  <label class="radio-card">
    <input type="radio" name="relayMode" value="custom" onchange="toggleCustomRelay()">
    <div>
      <strong>My Own Private Relay Server</strong>
      <div class="muted">Enter your own self-hosted relay URL (e.g. https://relay.yourdomain.com).</div>
    </div>
  </label>
  <div id="customRelayWrap" style="display:none;margin-top:8px">
    <input id="customRelay" type="text" placeholder="https://relay.yourdomain.com">
  </div>
  <label class="radio-card">
    <input type="radio" name="relayMode" value="lan" onchange="toggleCustomRelay()">
    <div>
      <strong>Home Wi-Fi Only (No External Relay)</strong>
      <div class="muted">Strictly local network only. Phones will connect only when on your home Wi-Fi or VPN.</div>
    </div>
  </label>

  <details style="margin-top:16px">
    <summary class="muted" style="cursor:pointer">Advanced Safety Timers (Optional — defaults are great for most families)</summary>
    <div class="row" style="margin-top:8px">
      <div>
        <label for="failoverHours">Automatic Away Failover (hours)</label>
        <input id="failoverHours" type="number" value="168" min="1">
      </div>
      <div>
        <label for="vetoHours">Emergency Takeover Waiting Period (hours)</label>
        <input id="vetoHours" type="number" value="72" min="1">
      </div>
    </div>
  </details>

  <div class="actions">
    <button class="btn primary" id="createBtn" onclick="completeSetup()">Create My Family Home</button>
    <span id="err1" class="err"></span>
  </div>
</div>

<div id="step2" class="card">
  <h2>Your Family Safe Kit — Save These Keys Now!</h2>
  <p class="muted">For your privacy, these private keys are generated once and are <strong>not stored</strong> on your server. Download each key file or print this page and place the <strong>Emergency Recovery Card</strong> in your home safe or estate binder.</p>

  <div class="actions no-print" style="margin-top:10px;margin-bottom:14px">
    <button class="btn primary" onclick="window.print()">Print Family Safe Kit</button>
    <button class="btn" onclick="downloadAllKeys()">Download All .key Files</button>
  </div>

  <div id="keysList"></div>

  <div class="note no-print">
    <strong>Next step:</strong> After you save your keys, click <strong>Launch Oikos Home</strong> below. You will be taken straight to your Oikos Home app where you can sign in with your Primary Adult key and invite family phones with a single QR code.
  </div>
  <div class="actions no-print">
    <button class="btn ok" id="launchBtn" onclick="launchHome()">I Saved My Keys — Launch Oikos Home</button>
    <span id="err2" class="err"></span>
  </div>
</div>

<div id="launching" class="card no-print">
  <h2>Launching Oikos Home...</h2>
  <p class="muted">Your private household server is starting up now. This page will open your Oikos Home app automatically in a few seconds.</p>
</div>

<script>
let generatedKeys = [];

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
}

function toggleCustomRelay() {
  const mode = document.querySelector('input[name="relayMode"]:checked').value;
  document.getElementById("customRelayWrap").style.display = mode === "custom" ? "block" : "none";
}

function downloadKey(idx) {
  const k = generatedKeys[idx];
  if (!k) return;
  const blob = new Blob([k.seed_text], {type: "text/plain;charset=utf-8"});
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = k.filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function downloadAllKeys() {
  generatedKeys.forEach((_, idx) => setTimeout(() => downloadKey(idx), idx * 250));
}

async function completeSetup() {
  const btn = document.getElementById("createBtn");
  const errEl = document.getElementById("err1");
  errEl.textContent = "";
  btn.disabled = true;
  btn.textContent = "Creating your private keys...";
  try {
    const kidsRaw = document.getElementById("kids").value;
    const kids = kidsRaw.split(",").map(s => s.trim()).filter(Boolean);
    const mode = document.querySelector('input[name="relayMode"]:checked').value;
    const res = await fetch("/setup/complete", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({
        house_name: document.getElementById("houseName").value.trim(),
        adult1_id: document.getElementById("adult1").value.trim(),
        adult2_id: document.getElementById("adult2").value.trim(),
        adult3_id: document.getElementById("adult3").value.trim(),
        kids,
        relay_mode: mode,
        custom_relay_url: document.getElementById("customRelay").value.trim(),
        failover_hours: parseInt(document.getElementById("failoverHours").value, 10) || 168,
        succession_veto_hours: parseInt(document.getElementById("vetoHours").value, 10) || 72
      })
    });
    const data = await res.json();
    if (!res.ok || !data.ok) throw new Error(data.error || ("HTTP " + res.status));
    generatedKeys = data.keys || [];
    document.getElementById("keysList").innerHTML = generatedKeys.map((k, idx) =>
      '<div class="key-card ' + (k.id === "recovery" ? "recovery" : "") + '">' +
        '<div class="key-head">' +
          '<div><strong>' + esc(k.role) + '</strong> <span class="muted">(' + esc(k.filename) + ')</span></div>' +
          '<button class="btn sm no-print" onclick="downloadKey(' + idx + ')">Download ' + esc(k.filename) + '</button>' +
        '</div>' +
        '<div class="seed-box">' + esc(k.seed_text.trim()) + '</div>' +
        '<div class="muted">' + esc(k.instructions) + '</div>' +
      '</div>'
    ).join("");
    document.getElementById("step1").style.display = "none";
    document.getElementById("step2").style.display = "block";
  } catch (e) {
    errEl.textContent = e.message;
    btn.disabled = false;
    btn.textContent = "Create My Family Home";
  }
}

async function launchHome() {
  const btn = document.getElementById("launchBtn");
  const errEl = document.getElementById("err2");
  errEl.textContent = "";
  btn.disabled = true;
  try {
    const res = await fetch("/setup/launch", {method: "POST"});
    const data = await res.json();
    if (!res.ok || !data.ok) throw new Error(data.error || ("HTTP " + res.status));
    document.getElementById("step2").style.display = "none";
    document.getElementById("launching").style.display = "block";
    // Poll until the normal Oikos Home app is serving on this port, then reload.
    const check = setInterval(async () => {
      try {
        const r = await fetch("/node-info.json", {cache: "no-store"});
        if (r.ok) {
          clearInterval(check);
          window.location.href = "/";
        }
      } catch (_) {}
    }, 1000);
  } catch (e) {
    errEl.textContent = e.message;
    btn.disabled = false;
  }
}
</script>
</body>
</html>
`
