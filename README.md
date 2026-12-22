# Oikos Protocol (`oikos-proto`) v0.3

A private-first, edge-native **Home Node** and household protocol built for everyday families on low-power home hardware (Raspberry Pi 4/5) or containers (Docker / Podman / CasaOS / Portainer) — **zero terminal setup required**. Every binary compiles as 100% pure Go (`CGO_ENABLED=0`) using [`github.com/tmc/go-iroh`](https://github.com/tmc/go-iroh) for QUIC + TLS 1.3 Raw Public Keys transport and [`modernc.org/sqlite`](https://pkg.go.dev/modernc.org/sqlite) for isolated per-member databases.

## Core Architectural Pillars

### 1. Trusted Circles & Community Relays (Bounded Community, Zero Global Firehose)
A Home Node is **not** an isolated intranet — and it is **not** part of a global public firehose. Instead, your Home Node connects outward strictly to **explicitly allowlisted communities** (such as a local church, homeschool co-op, extended family group, or hobby circle) through self-hosted `iroh-relay` (`oikos-relay`) nodes:

* **Zero Global Indexing:** Your Raspberry Pi never ingests a worldwide network firehose. Bandwidth and storage scale strictly with your household and the trusted circles you choose to allowlist in `[[communities]]`.
* **Pairwise Revocable Identities:** Each member communicates with each external community using a distinct, deterministically derived Ed25519 identity. External communities cannot correlate a member across separate circles, and any community link can be revoked cleanly without disturbing the rest of the household.
* **Quarantined Front-Porch Mail Slot:** Outside contacts may drop sealed envelopes (up to 10 MiB) onto your home node's `porch_inbox.db` only if they hold a non-revoked `MailboxToken` signed by the active Household Authority. Signatures and `revoked_tokens` are checked in memory before any bytes touch disk. Mail addressed to children (`kid_*`) is automatically tagged `status = "held_for_parent"` until approved by a co-steward, after which it is delivered into the recipient's isolated vault (`mail/<envelope_id>.json`).

### 2. Outbound-Only External Bridges (Google, YouTube, Email)
Legacy cloud platforms and external services **never connect into your home server** — there are zero inbound ports to open for third-party web hooks or mail servers. Instead, your Pi runs scheduled **outbound-only collectors** (`[[bridges]]`):

* **YouTube Channel RSS Feeds & Local Media Caching:** Subscribe to specific YouTube channel RSS/Atom feeds (or local library/community feeds) and cache approved media locally without algorithmic feeds, autoplay traps, or tracking accounts.
* **IMAP Mail Fetchers & Legacy Platform Sanitization:** Scheduled outbound workers pull from external email (IMAP) or feeds, strip tracking and sanitize payloads, and drop every item into the quarantined front-porch queue (`porch_inbox.db`) where kids' items wait for adult review before entering a member's vault.

### 3. House-Bound Furniture vs. Portable Leases & Visibility Without Merging
`oikos-proto` separates **what belongs to the house** from **what travels on portable devices**, while respecting individual privacy inside the household:

* **House-Bound Furniture (`local_only = true`):** Core household archives (`family_archive.db`) and full per-member vaults live strictly on your Raspberry Pi or home server. Nothing leaves the house automatically.
* **Portable Capability Leases:** Phones, laptops, and kids' handhelds never receive blanket admin access. When a device connects, it checks out only a scoped slice of data (`allowed_prefixes`) under a short-lived, revocable `DeviceLease` (`lease_ttl_hours`). Kids' devices enforce strict folder boundaries and `can_export = false` so family data cannot be bulk-exported off a portable device.
* **Visibility Without Merging:** Co-stewards (`adult1` and `adult2`) maintain completely separate SQLite databases (`vaults/adult1.db`, `vaults/adult2.db`) and personal layouts — schemas are never merged and neither adult overwrites the other's personal vault. Instead, their shared **Accountability Lens** (`PRAGMA query_only=ON`) provides strictly read-only visibility into each other's tamper-evident, SHA-256 hash-chained, Ed25519-signed `accountability_log`.

### 4. Strict Stepped Authority & Estate Succession (`Rank 1 -> Rank 2 -> Rank 3`)
* **Rank 1 (`adult1`):** Primary steward. Can step aside (`away_mode = true`) or reclaim primary authority immediately (`away_mode = false`). Subordinate ranks can never lock out a higher rank.
* **Rank 2 (`adult2`):** Permanent co-steward of `kid_*` vaults and `held_for_parent` mail; automatically assumes acting authority when Rank 1 enables `away_mode = true` or exceeds `failover_hours` without check-in.
* **Rank 3 (`adult3`):** Dormant emergency fallback. Rejected at the border during normal daily life, activating automatically only if both Rank 1 and Rank 2 are away or past `failover_hours` (or to co-sign an emergency succession).
* **Persistent State & Permanent Succession:** Runtime `away_mode` and `last_check_in` timestamps persist in `authority_state.db` (WAL mode) across reboots. If Rank 1 passes away or is permanently unable to manage the home node, `adult2` can execute permanent takeover either instantly with the printed offline `recovery.key` card kept in a physical safe, or via a time-locked waiting period (with Rank 1 able to veto with one tap at any time).

---

## Wire Protocol (`ALPN: oikos-proto/0.1`)

Every opened bidirectional QUIC stream begins with a 1-byte stream type discriminator:

| Byte | Stream | Allowed Peers | Behavior |
| :--- | :--- | :--- | :--- |
| `0x01` | `HandshakeLease` | Allowlisted household devices | Authenticates `EndpointID` against `policy.toml` (fail-closed) and returns a signed, time-bounded `DeviceLease`. |
| `0x02` | `DashboardAndSync` | Allowlisted household devices (non-dormant) | Pipes raw HTTP/1.1 directly into `oikosd`'s internal listener serving the embedded `ui/index.html` dashboard, lease-enforced vault sync, policy management, and mail triage APIs. |
| `0x03` | `AccountabilityLens` | Non-dormant members in `accountability_readers` | Executes read-only, hash-chain-verified queries against `target_member`'s `accountability_log`. |
| `0x04` | `PorchMailDrop` | Any peer with a valid `MailboxToken` | Write-only quarantined drop into `porch_inbox.db` after in-memory signature and revocation verification. |
| `0x05` | `DevicePairing` | Any peer holding a 15-min single-use code (`OIKOS-XXXX-XXXX`) | Atomically redeems a single-use invite created by the active authority key and allowlists the phone's auto-generated Ed25519 key (zero hex copy-paste). |

---

## Quickstart (Zero-Terminal Family Setup)

### Step 1 — Start the Container (No Pre-Configuration Needed)
`oikosd` and `oikos-relay` ship with a hardened multi-stage distroless `Dockerfile` (`nonroot`, `read_only`, `cap_drop: ALL`) and `docker-compose.yml`:

```bash
# Start oikosd (binds 41641/udp for QUIC + 8088/tcp for the Setup Wizard & local PWA)
docker compose up -d --build

# Or pull prebuilt multi-arch images directly from GHCR (linux/arm64 & linux/amd64):
#   docker pull ghcr.io/hartroja/oikosd:latest
#   docker pull ghcr.io/hartroja/oikos-relay:latest

# Optional: also start your own self-hosted community relay on :3340 (put behind TLS reverse proxy)
docker compose --profile relay up -d --build
```

### Step 2 — Finish Setup in Your Browser (2 Minutes)
1. Open **`http://<your-server-ip>:8088`** in Chrome or Safari.
2. Enter your household name, adults (`adult1`, `adult2`, optional `adult3`), and optional kids (`kid_1`), then click **Create My Family Home**.
3. Click **Print Family Safe Kit** (and/or **Download All `.key` Files**) — store the printed **Emergency Recovery Card (`recovery.key`)** in your physical fireproof safe or estate binder. Private authority keys are never written to disk on the server.
4. Click **Launch Oikos Home** — the wizard locks itself permanently and opens your live Oikos Home app.

### Step 3 — Pair Family iPhones & Androids in One Tap (QR Code)
1. Sign in as the Primary Adult by clicking **Upload Key File (`.key`)** and selecting `adult1.key`.
2. In the **Invite a Family Phone or Tablet** card, pick the family member and click **Create QR & Invite Link**.
3. Scan the QR code with their iPhone or Android camera (or text them the one-tap link) and tap **Connect This Phone** — the phone generates its own Ed25519 key, pairs over Stream `0x05`, and connects automatically.
4. In iOS Safari or Android Chrome, tap **Share -> Add to Home Screen** to install as a standalone app (cached offline by `sw.js`).

> **Emergency Permanent Takeover Without a Terminal:**
> If `adult1` ever passes away or is permanently unable to manage the household, `adult2` clicks **Emergency Takeover...** in the Oikos Home web app and chooses either:
> * **Instant (0-hour wait):** Upload or paste `recovery.key` from the printed Family Safe Kit (signed completely offline inside browser WebAssembly — the key never leaves the browser).
> * **Waiting Period (no recovery card needed):** Upload `adult2.key` and click **Start Waiting-Period Takeover** (after `failover_hours`, or with `adult3.key` co-signing, followed by a 72-hour safety window where `adult1` can tap **"I'm Okay — Cancel Takeover"** at any time).

---

## Connecting Clients & Relays

### iPhone & Browser PWA (Local Container or GitHub Pages)
Choose whichever way you prefer to load the static WebAssembly PWA (zero keys or household data are stored on the host; all traffic is end-to-end encrypted QUIC + Ed25519 RPK):

* **Local Network / Self-Hosted Container (Zero GitHub dependency):** Both `oikosd` and `oikos-relay` bundle the full PWA in `/pwa`. Open `http://<pi-or-host-ip>:8088/` from `oikosd` on your LAN, or open `https://relay.yourdomain.com/` directly from your self-hosted `oikos-relay` behind [deploy/Caddyfile](deploy/Caddyfile) (serves `/` PWA + `/relay` WebSocket on one HTTPS domain).
* **Hosted Static PWA on GitHub Pages:** Open `https://hartroja.github.io/oikos-proto/` in iOS Safari or Chrome.

> **Note on Relays (`relays = ["default"]` vs. Self-Hosted `oikos-relay`):**
> Out of the box, the Setup Wizard and `oikosctl init` default to `relays = ["default"]` (the public Iroh relays) so remote Android and iPhone PWA connections work with zero VPS setup. All traffic remains **end-to-end encrypted** (QUIC + TLS 1.3 Raw Public Keys with your Ed25519 keys) — a third-party relay cannot read, tamper with, or impersonate your home node or devices.
>
> However, a third-party relay **can** see network metadata (public IPs, communicating `EndpointID`s, connection timestamps, and traffic volume) and represents an external availability dependency (especially for the iPhone Safari PWA, which cannot fall back to raw UDP). If you trust the default relays with that trade-off, you're good to go; if you want full sovereignty and zero third-party metadata exposure, self-host `oikos-relay` (`docker compose --profile relay up -d` behind [deploy/Caddyfile](deploy/Caddyfile)) with `OIKOS_RELAY_ALLOW` and set `relays = ["https://relay.yourdomain.com"]`.

### Android Native Tunnel (Termux, $0 App Store Fees)
```bash
curl -fsSL https://raw.githubusercontent.com/hartroja/oikos-proto/main/install-android.sh | bash
oikosctl tunnel --listen 127.0.0.1:8080 --peer <ENDPOINT_TICKET> --key ~/.config/oikos/device.key
```
Open `http://127.0.0.1:8080` in Chrome to triage porch mail, inspect read-only Accountability Lenses, and toggle `away_mode`.

### Outbound-Only Bridges (`[[bridges]]` in `policy.toml`)
```toml
[[bridges]]
name = "Science YouTube Channel"
kind = "rss"
url = "https://www.youtube.com/feeds/videos.xml?channel_id=UC..."
recipient = "kid_1"
poll_interval_minutes = 60
enabled = true
```
Enabled bridges poll outbound-only (zero inbound ports) and route items through `porch_inbox.db` (automatically tagged `held_for_parent` for child recipients).

---

## Container Environment Variables & Bare-Metal Setup

### Container Environment Variables
* **`oikosd`:** `OIKOS_POLICY` (default `/data/policy.toml` in compose), `OIKOS_DATA_DIR`, `OIKOS_BIND` (default `0.0.0.0:41641`), `OIKOS_PWA_LISTEN` (e.g. `:8088` — serves First-Run Setup Wizard if `policy.toml` does not exist yet, then serves the local zero-secret PWA), `OIKOS_PWA_DIR` (default `/pwa`), `OIKOS_KEY`, `OIKOS_AUTHORITY_KEY`, `OIKOS_NO_RELAY`.
* **`oikos-relay`:** `OIKOS_RELAY_LISTEN` (default `:3340`), `OIKOS_RELAY_PWA_DIR` (default `/pwa` — serves the static PWA at `/` alongside `/relay`), `OIKOS_RELAY_ALLOW` (optional comma-separated `EndpointID` allowlist), `OIKOS_RELAY_RATE_BPS`.

### Bare-Metal on Raspberry Pi 4/5 (`systemd`)
```bash
make build-pi
sudo install -m 0755 dist/oikosd-linux-arm64 /usr/local/bin/oikosd
sudo install -m 0644 deploy/oikosd.service /etc/systemd/system/oikosd.service
sudo systemctl daemon-reload && sudo systemctl enable --now oikosd
```

### Power-User / Headless CLI (`oikosctl`)
```bash
# Bootstrap keys & policy.toml from the terminal (optional alternative to the browser Setup Wizard)
make build-linux
./dist/oikosctl-linux-amd64 init --dir ./oikos-config --data-dir /data

# Mint a MailboxToken for an external sender (offline with authority key)
oikosctl mint-mail --policy ./oikos-config/policy.toml --key ./oikos-config/keys/adult1.key --sender "Alex" --ttl 720h

# Drop a sealed envelope onto Stream 0x04
oikosctl drop-mail --peer <ENDPOINT_TICKET> --token oikos_mbx1.... --to kid_1 --subject "Schedule" --body "Practice is at 10am Saturday."

# Revoke a MailboxToken immediately in memory & porch_inbox.db (active rank only)
oikosctl revoke-mail --peer <ENDPOINT_TICKET> --key ./oikos-config/keys/adult1-android.key --token-id mbx_... --reason "compromised"

# Toggle Rank 1 away_mode (steps operational authority to Rank 2 adult2)
oikosctl away --on --peer <ENDPOINT_TICKET> --key ./oikos-config/keys/adult1-android.key

# Read-only AccountabilityLens inspection over Stream 0x03
oikosctl lens --peer <ENDPOINT_TICKET> --key ./oikos-config/keys/adult2-iphone.key --target adult1

# Sync a local folder with per-member AES-256-GCM encrypted blobs over QUIC Stream 0x02
oikosctl sync --peer <ENDPOINT_TICKET> --key ./oikos-config/keys/adult1-android.key \
  --dir ./photos --prefix photos/ --direction both

# Create & restore WAL-consistent encrypted offline backups (VACUUM INTO + AES-256-GCM)
oikosctl backup --data-dir /var/lib/oikosd --key ./oikos-config/keys/adult1.key --out oikos-backup.enc
oikosctl restore --in oikos-backup.enc --key ./oikos-config/keys/adult1.key --out-dir ./restored-data

# Permanent succession (if adult1 passes away or is permanently unreachable):
# Option A — Instant takeover using offline recovery.key kept in a physical safe:
oikosctl succession recover --peer <ENDPOINT_TICKET> --key ./oikos-config/keys/adult2.key \
  --recovery-key ./oikos-config/keys/recovery.key --departed adult1 --new-primary adult2

# Option B — Time-locked succession (after failover_hours, or Rank 2 + Rank 3 co-sign, + 72h veto window):
oikosctl succession initiate --peer <ENDPOINT_TICKET> --key ./oikos-config/keys/adult2.key --reason "bereavement"
oikosctl succession cosign   --peer <ENDPOINT_TICKET> --key ./oikos-config/keys/adult3.key
oikosctl succession veto     --peer <ENDPOINT_TICKET> --key ./oikos-config/keys/adult1-android.key
oikosctl succession finalize --peer <ENDPOINT_TICKET> --key ./oikos-config/keys/adult2.key
```

---

## Build & Verification Gates

```bash
go mod tidy
CGO_ENABLED=0 go vet ./...
GOOS=js GOARCH=wasm CGO_ENABLED=0 go vet ./cmd/oikos-web
CGO_ENABLED=0 go test -v ./...
go test -race -v ./...
make dist
```

Cross-compilation targets produced in `dist/`:
* `dist/oikosd-linux-arm64` & `dist/oikosd-linux-amd64` (Raspberry Pi / x86_64 home node daemon)
* `dist/oikosctl-android-arm64` & `dist/oikosctl-linux-amd64` (Android Termux & Linux CLI + QUIC tunnel)
* `dist/oikos-relay-linux-arm64` & `dist/oikos-relay-linux-amd64` (Self-hosted community WebSocket relay)
* `dist/oikos-web.wasm`, `dist/wasm_exec.js`, `dist/index.html`, `dist/manifest.json`, `dist/sw.js` (iPhone Safari & browser WebAssembly PWA)
