# Oikos Protocol (`oikos-proto`) v0.3

A private-first, edge-native personal server and household protocol designed for everyday families on low-power home hardware (Raspberry Pi 4/5) or containers (Docker / Podman / CasaOS / Portainer) — **zero terminal setup required**. Every binary compiles as 100% pure Go (`CGO_ENABLED=0`) using [`github.com/tmc/go-iroh`](https://github.com/tmc/go-iroh) for QUIC + TLS 1.3 Raw Public Keys transport and [`modernc.org/sqlite`](https://pkg.go.dev/modernc.org/sqlite) for isolated per-member databases.

## Architectural Principles

* **Zero Global Indexing:** The home node never ingests a global network firehose. Traffic and storage scale strictly with household life and explicitly allowlisted communities.
* **Data Locality & Custody:** Each household member owns an isolated WAL-mode SQLite database (`vaults/adult1.db`, `vaults/adult2.db`, `vaults/kid_1.db`). Member schemas are never merged.
* **Visibility Without Merging:** Co-custodians (`adult1`, `adult2`) inspect each other's tamper-evident, SHA-256 hash-chained, Ed25519-signed `accountability_log` via strictly read-only **Accountability Lenses** (`PRAGMA query_only=ON`).
* **Strict Stepped Hierarchy (`Rank 1 -> Rank 2 -> Rank 3`):**
  * **Rank 1 (`adult1`):** Primary administrator. Always able to step aside (`away_mode = true`) or reclaim primary authority immediately (`away_mode = false`). Subordinate ranks can never lock out a higher rank.
  * **Rank 2 (`adult2`):** Permanent co-custodian of `kid_*` vaults and `held_for_parent` mail; assumes acting authority automatically when Rank 1 enables `away_mode = true` or exceeds `failover_hours` without check-in.
  * **Rank 3 (`adult3`):** Dormant emergency fallback. Rejected at the border while Rank 1 or Rank 2 is active, activating automatically only if both Rank 1 and Rank 2 are away or past `failover_hours`.
  * Runtime `away_mode` and `last_check_in` timestamps persist in `authority_state.db` (WAL mode) so dead-man failover timers survive Raspberry Pi and container reboots.
* **Quarantined Front-Porch Mail Slot:** External senders may drop sealed envelopes (up to 10 MiB) into `porch_inbox.db` only with a valid, non-revoked `MailboxToken` signed by the Household Authority. Signature and `revoked_tokens` are checked in memory before writing any bytes to disk. Mail addressed to children (`kid_*`) is automatically tagged `status = "held_for_parent"`, and once approved by a custodian is delivered into the recipient's isolated vault (`mail/<envelope_id>.json`).

## Wire Protocol (`ALPN: oikos-proto/0.1`)

Every opened bidirectional QUIC stream begins with a 1-byte stream type discriminator:

| Byte | Stream | Allowed Peers | Behavior |
| :--- | :--- | :--- | :--- |
| `0x01` | `HandshakeLease` | Allowlisted household devices | Authenticates `EndpointID` against `policy.toml` (fail-closed) and returns a signed time-bounded `DeviceLease`. |
| `0x02` | `DashboardAndSync` | Allowlisted household devices (non-dormant) | Pipes raw HTTP/1.1 directly into `oikosd`'s internal listener serving the embedded `ui/index.html` dashboard, lease-enforced vault sync, policy management, and mail triage APIs. |
| `0x03` | `AccountabilityLens` | Non-dormant members in `accountability_readers` | Executes read-only hash-chain-verified queries against `target_member`'s `accountability_log`. |
| `0x04` | `PorchMailDrop` | Any peer with a valid `MailboxToken` | Write-only quarantined drop into `porch_inbox.db` after in-memory signature & revocation verification. |
| `0x05` | `DevicePairing` | Any peer holding a 15-min single-use code (`OIKOS-XXXX-XXXX`) | Atomically redeems a single-use invite created by the active authority key and allowlists the phone's auto-generated Ed25519 key (zero hex copy-paste). |

## Quickstart (Zero-Terminal Family Setup)

### 1. Start the Container (No Pre-Configuration Needed)
`oikosd` and `oikos-relay` ship with a hardened multi-stage distroless `Dockerfile` (`nonroot`, `read_only`, `cap_drop: ALL`) and `docker-compose.yml`:
```bash
# Start oikosd (binds 41641/udp for QUIC + 8088/tcp for the Setup Wizard & local PWA)
docker compose up -d --build

# Or pull prebuilt multi-arch images directly from GHCR (linux/arm64 & linux/amd64):
#   docker pull ghcr.io/hartroja/oikosd:latest
#   docker pull ghcr.io/hartroja/oikos-relay:latest

# Optional: also start the self-hosted WebSocket relay on :3340 (put behind TLS reverse proxy)
docker compose --profile relay up -d --build
```

### 2. Finish Setup in Your Browser (2 Minutes)
1. Open **`http://<your-server-ip>:8088`** in Chrome or Safari.
2. Enter your household name, adults (`adult1`, `adult2`, optional `adult3`), and optional kids (`kid_1`), then click **Create My Family Home**.
3. Click **Print Family Safe Kit** (and/or **Download All `.key` Files**) — put the printed **Emergency Recovery Card (`recovery.key`)** in your physical fireproof safe or estate binder. Private authority keys are never saved on the server.
4. Click **Launch Oikos Home** — the wizard locks itself permanently and opens your live Oikos Home app.

### 3. Pair Family iPhones & Androids in One Tap (QR Code)
1. Sign in as the Primary Adult by clicking **Upload Key File (`.key`)** and selecting `adult1.key`.
2. In the **Invite a Family Phone or Tablet** card, pick the family member and click **Create QR & Invite Link**.
3. Scan the QR code with their iPhone or Android camera (or text them the one-tap link) and tap **Connect This Phone** — the phone generates its own Ed25519 key, pairs over Stream `0x05`, and connects automatically.
4. In iOS Safari or Android Chrome, tap **Share → Add to Home Screen** to install as a standalone app.

> **Emergency Permanent Takeover ("Kill Switch") Without a Terminal:**
> If `adult1` ever passes away or is permanently unable to manage the household, `adult2` simply clicks **Emergency Takeover...** in the Oikos Home web app and either:
> * **Instant (0-hour wait):** Uploads or pastes `recovery.key` from the printed Family Safe Kit (signed completely offline inside browser WebAssembly — the key never leaves the browser), **or**
> * **Waiting Period (no recovery card needed):** Uploads `adult2.key` and clicks **Start Waiting-Period Takeover** (after `failover_hours`, or with `adult3.key` co-signing, followed by a 72-hour safety window where `adult1` can tap **"I'm Okay — Cancel Takeover"** at any time).

Supported container environment variables:
* `oikosd`: `OIKOS_POLICY` (default `/data/policy.toml` in compose), `OIKOS_DATA_DIR`, `OIKOS_BIND` (default `0.0.0.0:41641`), `OIKOS_PWA_LISTEN` (e.g. `:8088` — serves First-Run Setup Wizard if `policy.toml` doesn't exist yet, then serves the local zero-secret PWA), `OIKOS_PWA_DIR` (default `/pwa` in container), `OIKOS_KEY`, `OIKOS_AUTHORITY_KEY`, `OIKOS_NO_RELAY`
* `oikos-relay`: `OIKOS_RELAY_LISTEN` (default `:3340`), `OIKOS_RELAY_PWA_DIR` (default `/pwa` in container — serves the static PWA at `/` alongside `/relay`), `OIKOS_RELAY_ALLOW` (optional comma-separated `EndpointID` allowlist), `OIKOS_RELAY_RATE_BPS`

### Power-User / Headless CLI Bootstrap (Optional)
If you prefer bootstrapping via terminal instead of the browser Setup Wizard:
```bash
make build-linux
./dist/oikosctl-linux-amd64 init --dir ./oikos-config --data-dir /data
```
*(Or generate individual keys manually with `oikosctl keygen --out adult1.key`.)*

### Run `oikosd` Bare-Metal on Raspberry Pi 4/5 (`systemd`)
```bash
make build-pi
sudo install -m 0755 dist/oikosd-linux-arm64 /usr/local/bin/oikosd
sudo install -m 0644 deploy/oikosd.service /etc/systemd/system/oikosd.service
sudo systemctl daemon-reload && sudo systemctl enable --now oikosd
```

### 3. Connect from Android (Termux, $0 App Store Fees)
```bash
curl -fsSL https://raw.githubusercontent.com/hartroja/oikos-proto/main/install-android.sh | bash
oikosctl tunnel --listen 127.0.0.1:8080 --peer <ENDPOINT_TICKET> --key ~/.config/oikos/device.key
```
Open `http://127.0.0.1:8080` in Chrome to triage porch mail, inspect read-only accountability lenses, and toggle `away_mode`.

### 4. Connect from iPhone (Zero-Install WebAssembly PWA — Local Container OR GitHub Pages)
Choose whichever way you prefer to load the static PWA client (zero keys or household data are stored on the host; all traffic is end-to-end encrypted QUIC + Ed25519 RPK):

* **Option A — Local Network / Self-Hosted Container (Zero GitHub dependency):**
  * Both the `oikosd` and `oikos-relay` container images bundle the full WASM PWA in `/pwa`.
  * Open `http://<pi-or-host-ip>:8088/` from `oikosd` on your LAN, **or** open `https://relay.yourdomain.com/` directly from your self-hosted `oikos-relay` behind [deploy/Caddyfile](deploy/Caddyfile) (serves `/` PWA + `/relay` WebSocket on one HTTPS domain!).
* **Option B — Hosted Static PWA on GitHub Pages:**
  * Open `https://hartroja.github.io/oikos-proto/` in **iOS Safari** (or prefill with `?peer=<ENDPOINT_TICKET>&relay=https://relay.yourdomain.com`).
* Tap **Share → Add to Home Screen** in Safari to install as a standalone app (cached offline by `sw.js`).

> **Note on Relays (`relays = ["default"]` vs. Self-Hosted `oikos-relay`):**
> Out of the box, `policy.toml` and `oikosctl init` use `relays = ["default"]` (the public Iroh relays) so remote Android and iPhone PWA connections work with zero VPS setup. All traffic remains **end-to-end encrypted** (QUIC + TLS 1.3 Raw Public Keys with your Ed25519 keys) — a third-party relay cannot read, tamper with, or impersonate your node or devices.
>
> However, a third-party relay **can** see network metadata (public IPs, communicating `EndpointID`s, connection timestamps, and traffic volume) and represents an external availability dependency (especially for the iPhone Safari PWA, which cannot fall back to raw UDP). If you trust the default relays with that metadata trade-off, you're good to go; if you want full sovereignty and zero third-party metadata exposure, self-host `oikos-relay` (`docker compose --profile relay up -d` behind [deploy/Caddyfile](deploy/Caddyfile)) with `OIKOS_RELAY_ALLOW` and set `relays = ["https://relay.yourdomain.com"]`.

### 5. Common `oikosctl` Commands
```bash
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

# Permanent succession / kill switch (if adult1 passes away or is permanently unreachable):
# Option A — Instant takeover using offline recovery.key kept in a physical safe:
oikosctl succession recover --peer <ENDPOINT_TICKET> --key ./oikos-config/keys/adult2.key \
  --recovery-key ./oikos-config/keys/recovery.key --departed adult1 --new-primary adult2

# Option B — Time-locked succession (after failover_hours, or Rank 2 + Rank 3 co-sign, + 72h veto window):
oikosctl succession initiate --peer <ENDPOINT_TICKET> --key ./oikos-config/keys/adult2.key --reason "bereavement"
oikosctl succession cosign   --peer <ENDPOINT_TICKET> --key ./oikos-config/keys/adult3.key   # only needed if before failover_hours
oikosctl succession veto     --peer <ENDPOINT_TICKET> --key ./oikos-config/keys/adult1-android.key # cancels immediately if adult1 is alive
oikosctl succession finalize --peer <ENDPOINT_TICKET> --key ./oikos-config/keys/adult2.key   # permanently promotes adult2 to Rank 1
```

### 6. Optional Outbound-Only RSS/Atom Bridges (`[[bridges]]` in `policy.toml`)
```toml
[[bridges]]
name = "Local Library"
kind = "rss"
url = "https://library.example.org/feed.xml"
recipient = "kid_1"
poll_interval_minutes = 60
enabled = true
```
Enabled bridges poll outbound-only (zero inbound ports) and route items through `porch_inbox.db` (automatically tagged `held_for_parent` for child recipients).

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
* `dist/oikosd-linux-arm64` & `dist/oikosd-linux-amd64` (Raspberry Pi / x86_64 server daemon)
* `dist/oikosctl-android-arm64` & `dist/oikosctl-linux-amd64` (Android Termux & Linux CLI + QUIC tunnel)
* `dist/oikos-relay-linux-arm64` & `dist/oikos-relay-linux-amd64` (Self-hosted WebSocket relay)
* `dist/oikos-web.wasm`, `dist/wasm_exec.js`, `dist/index.html`, `dist/manifest.json`, `dist/sw.js` (iPhone Safari WebAssembly PWA)
