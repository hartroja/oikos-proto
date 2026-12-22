# Oikos Protocol (`oikos-proto`) — Technical Specification v0.1

## 1. Core Architectural Premise
`oikos-proto` is a private-first, edge-native personal server and household protocol built for low-power home hardware (Raspberry Pi 4/5). Unlike global-firehose architectures (e.g., AT Protocol), `oikos-proto` treats the home server as a self-hosted, local-first household node:
* **Zero Global Indexing:** The home node never ingests a global network firehose. Bandwidth and storage scale strictly with household life and explicitly allowlisted communities.
* **Data Locality & Custody:** Every household member owns an isolated SQLite database and encrypted blob store. Data remains strictly inside the home boundary (`local_only = true`) unless explicitly checked out via a short-lived device capability lease or transmitted across an approved boundary.
* **Visibility Without Merging:** Adult co-custodians (`adult1`, `adult2`) maintain completely separate personal schemas and write authority while holding mutual, cryptographic **Accountability Lenses** (read-only queries over tamper-evident SHA-256 hash-chained logs).
* **Allowlisted Communities:** External communication occurs through allowlisted community relays/servers using pairwise revocable identities, or through quarantined outbound-only ingress bridges (RSS/IMAP).
* **Front-Porch Mail Slot:** External senders can drop sealed envelopes onto a quarantined ingress queue only if they hold a non-revoked `MailboxToken` signed by the active Household Authority. Senders have zero read visibility into the home node.

---

## 2. Repository Layout & Binaries
Module path: `github.com/hartroja/oikos-proto`

```text
oikos-proto/
├── SPEC.md
├── Makefile
├── README.md
├── go.mod
├── policy.toml                   # Household policy configuration
├── cmd/
│   ├── oikosd/                   # Raspberry Pi daemon (linux/arm64)
│   ├── oikosctl/                 # CLI & local QUIC tunnel (linux/amd64, android/arm64)
│   └── oikos-web/                # Zero-install PWA client (GOOS=js GOARCH=wasm)
└── internal/
    ├── identity/                 # Ed25519 keys, signed payloads, stepped authority chain
    ├── policy/                   # policy.toml parser, device leases, community allowlist
    ├── vault/                    # Isolated SQLite DBs + hash-chained accountability logs
    ├── mail/                     # Porch inbox, MailboxToken verification & parental triage
    └── transport/                # Pure-Go tmc/go-iroh QUIC router + embedded web UI
        └── ui/
            └── index.html        # Single-file responsive dashboard (embed.FS)
```

---

## 3. Authority & Custody Model
1. **Stepped Succession (`Rank 1 -> Rank 2 -> Rank 3`):**
   * `Rank 1 (primary)`: Primary household administrator (`adult1`).
   * `Rank 2 (co_custodian)`: Co-custodian of children's vaults (`adult2`); automatically assumes operational acting authority when `Rank 1` enables `away_mode = true` or exceeds `failover_hours` without check-in.
   * `Rank 3 (fallback_adult)`: Emergency fallback authority (`adult3`) if both `Rank 1` and `Rank 2` are unreachable past `failover_hours`.
2. **Parental Custody Over Children (`kid_*`):**
   * Children hold separate identities and isolated vaults (`kid_1.db`), governed by custodians (`["adult1", "adult2"]`).
   * Incoming mail addressed to any child recipient is automatically tagged `status = "held_for_parent"` until approved by a custodian.
   * Portable child devices (handhelds, tablets) receive short-lived capability leases (`24h`), scoped path prefixes, and `can_export = false`.

---

## 4. Wire Protocol (`oikos-proto/0.1` over `tmc/go-iroh`)
Transport uses pure-Go `github.com/tmc/go-iroh` (QUIC + TLS 1.3 Raw Public Keys + hole-punching + configured relays) with zero accounts or central directories. Every opened bidirectional QUIC stream starts with a 1-byte stream type discriminator, followed by length-prefixed (`uint32` big-endian) JSON/binary frames (except `0x02`, which carries raw HTTP/1.1 traffic):

| Byte | Stream Name | Allowed Peers | Behavior |
| :--- | :--- | :--- | :--- |
| `0x01` | `HandshakeLease` | Allowlisted household devices | Authenticates `key.EndpointID` against `policy.toml` and returns a signed time-bounded capability lease (`expires_at`, `allowed_prefixes`, `can_export`). |
| `0x02` | `DashboardAndSync` | Allowlisted household devices | Pipes raw HTTP/1.1 directly into `oikosd`'s internal `net.Listener` (`embed.FS` web UI + REST API). |
| `0x03` | `AccountabilityLens` | Household members in `accountability_readers` | Executes read-only queries against `target_member`'s `accountability_log` without mutating or merging databases. |
| `0x04` | `PorchMailDrop` | Any peer holding a valid `MailboxToken` | Write-only drop into `porch_inbox.db` (max 10 MB). Validates authority signature and revocation list in memory before writing to disk. |

---

## 5. Multi-Platform Client Strategy ($0 App Store Fees)
* **Raspberry Pi 4/5 (`oikosd`):** Runs `linux/arm64` static binary with embedded HTML/CSS/JS UI (`//go:embed ui/*`).
* **Android (`oikosctl`):** Runs natively via Termux (`android/arm64`) using `oikosctl tunnel --listen 127.0.0.1:8080`, dialing the Pi's `EndpointID` over full UDP QUIC and exposing the dashboard in Chrome. Includes an `install-android.sh` one-command bootstrapper.
* **iPhone (`oikos-web`):** Compiled via `GOOS=js GOARCH=wasm` using `tmc/go-iroh`'s browser WebSocket relay dialer so iOS Safari connects via the configured relay and installs as a Home Screen PWA with zero Apple Developer fees.
