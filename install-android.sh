#!/usr/bin/env bash
# Oikos Protocol — Android Termux One-Command Bootstrapper ($0 App Store Fees)
# Installs static android/arm64 oikosctl, generates a device Ed25519 key, and prints
# the ready-to-paste policy.toml [[devices]] stanza and tunnel command.

set -euo pipefail

REPO="${OIKOS_REPO:-hartroja/oikos-proto}"
VERSION="${OIKOS_VERSION:-latest}"
BIN_DIR="${PREFIX:-$HOME/.local}/bin"
CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/oikos"
KEY_FILE="${CONFIG_DIR}/device.key"
BIN_PATH="${BIN_DIR}/oikosctl"

echo "=== Oikos Protocol — Android Termux Installer ==="
mkdir -p "${BIN_DIR}" "${CONFIG_DIR}"
chmod 700 "${CONFIG_DIR}"

if command -v pkg >/dev/null 2>&1; then
  pkg install -y curl coreutils >/dev/null 2>&1 || true
fi

if ! command -v curl >/dev/null 2>&1; then
  echo "error: curl is required (in Termux run: pkg install curl)" >&2
  exit 1
fi

if [ "${VERSION}" = "latest" ]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
  BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

echo "Downloading oikosctl-android-arm64 from ${BASE_URL}..."
curl -fsSL "${BASE_URL}/oikosctl-android-arm64" -o "${TMP_DIR}/oikosctl-android-arm64"

if curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt" 2>/dev/null; then
  echo "Verifying SHA-256 checksum..."
  (cd "${TMP_DIR}" && grep "oikosctl-android-arm64" SHA256SUMS.txt | sha256sum -c -)
else
  echo "Warning: SHA256SUMS.txt not found for this release; skipping checksum verification."
fi

install -m 0755 "${TMP_DIR}/oikosctl-android-arm64" "${BIN_PATH}"
echo "Installed: ${BIN_PATH}"

if [ ! -f "${KEY_FILE}" ]; then
  echo ""
  echo "Generating new Android device Ed25519 key at ${KEY_FILE}..."
  "${BIN_PATH}" keygen --out "${KEY_FILE}"
else
  echo ""
  echo "Existing device key found at ${KEY_FILE} (preserved)."
fi

cat <<EOF

Next steps:
  1. Add the printed public_key ("ed25519:...") to [[devices]] in your Raspberry Pi's policy.toml.
  2. Start the pure-Go QUIC tunnel to your home node:
       oikosctl tunnel --listen 127.0.0.1:8080 --peer <PI_ENDPOINT_TICKET> --key "${KEY_FILE}"
  3. Open http://127.0.0.1:8080 in Chrome on Android.
EOF
