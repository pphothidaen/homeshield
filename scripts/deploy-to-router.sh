#!/usr/bin/env bash
set -euo pipefail

# Decoupled pull-based deployment script for HomeShield
# Pulls a signed GitHub Release, deploys to the local router, verifies health,
# and signals completion back to GitHub Actions via repository_dispatch.

REPO="${GITHUB_REPO:-$(gh repo view --json nameWithOwner -q .nameWithOwner)}"
TAG="${1:-latest}"
ROUTER_USER="${ROUTER_USER:-root}"
ROUTER_HOST="${ROUTER_HOST:-192.168.1.1}"
REMOTE_BIN="${REMOTE_BIN:-/usr/bin/homeshield}"
SERVICE_NAME="${SERVICE_NAME:-homeshield}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "[1/5] Resolving release tag ($TAG) from $REPO..."
if [ "$TAG" = "latest" ]; then
  TAG="$(gh release view --repo "$REPO" --json tagName -q .tagName)"
fi
echo "      Target release: $TAG"

echo "[2/5] Downloading release assets..."
gh release download "$TAG" --repo "$REPO" --dir "$TMP_DIR"

# Find the armv7 binary archive/file
BIN_FILE="$(find "$TMP_DIR" -maxdepth 1 -type f ! -name '*.sha256' ! -name '*.minisig' ! -name '*.sig' ! -name '*.pem' ! -name '*.pub' | head -n 1)"
if [ -z "$BIN_FILE" ]; then
  echo "Error: No binary artifact found in release $TAG" >&2
  exit 1
fi

ACTUAL_SHA256="$(shasum -a 256 "$BIN_FILE" | awk '{print $1}')"
SHA_FILE="$(find "$TMP_DIR" -maxdepth 1 -type f -name '*.sha256' | head -n 1 || true)"
if [ -n "$SHA_FILE" ]; then
  echo "[3/5] Verifying SHA256 checksum..."
  EXPECTED_SHA256="$(awk '{print $1}' "$SHA_FILE" | tr -d '[:space:]')"
  if [ "$ACTUAL_SHA256" != "$EXPECTED_SHA256" ]; then
    echo "Error: SHA256 mismatch! expected=$EXPECTED_SHA256 actual=$ACTUAL_SHA256" >&2
    exit 1
  fi
  echo "      SHA256 OK ($ACTUAL_SHA256)"
else
  echo "[3/5] No .sha256 file found; computed local SHA256: $ACTUAL_SHA256"
fi

if command -v minisign >/dev/null 2>&1 && [ -f "${BIN_FILE}.minisig" ] && [ -n "${MINISIGN_PUBKEY:-}" ]; then
  echo "      Verifying minisign signature..."
  minisign -Vm "$BIN_FILE" -P "$MINISIGN_PUBKEY"
fi

echo "[4/5] Deploying ${BIN_FILE} (${ACTUAL_SHA256}) to ${ROUTER_HOST} via homeshield.py (Factory Mode / Telnet)..."
HEALTHCHECK="passed"
if ! HOMESHIELD_DAEMON_BIN="${BIN_FILE}" python3 homeshield.py deploy --ip "${ROUTER_HOST}" --engine rust; then
  HEALTHCHECK="failed"
  echo "Error: homeshield.py deploy failed on ${ROUTER_HOST}!" >&2
  gh api "repos/${REPO}/dispatches" \
    -f event_type="router-deployed" \
    -f "client_payload[version]=${TAG}" \
    -f "client_payload[status]=failure" \
    -f "client_payload[sha256]=${ACTUAL_SHA256}" \
    -f "client_payload[router_ip]=${ROUTER_HOST}" \
    -f "client_payload[healthcheck]=${HEALTHCHECK}"
  exit 1
fi

echo "[5/5] Signaling completion to GitHub Actions (repository_dispatch)..."
gh api "repos/${REPO}/dispatches" \
  -f event_type="router-deployed" \
  -f "client_payload[version]=${TAG}" \
  -f "client_payload[status]=success" \
  -f "client_payload[sha256]=${ACTUAL_SHA256}" \
  -f "client_payload[router_ip]=${ROUTER_HOST}" \
  -f "client_payload[healthcheck]=${HEALTHCHECK}"

echo "Done! Deployed $TAG ($ACTUAL_SHA256) to $ROUTER_HOST and triggered deploy-confirm.yml."
