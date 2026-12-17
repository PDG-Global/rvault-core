#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# rvault-server systemd installer.
# Installs rvault-server as a hardened systemd service on Linux.
#
# Usage: sudo ./deploy/install-systemd.sh
#
# Idempotent: safe to re-run. Re-running updates the installed binary and
# unit file but never overwrites an existing /etc/rvault-server/server.toml.

set -euo pipefail

# Colors for output.
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

SERVICE_NAME="rvault-server"
SERVICE_USER="rvault-server"
SERVICE_GROUP="rvault-server"
CONFIG_DIR="/etc/rvault-server"
DATA_DIR="/var/lib/rvault-server"
BIN_DEST="/usr/local/bin/rvault-server"
UNIT_DEST="/etc/systemd/system/${SERVICE_NAME}.service"

# Resolve paths relative to this script's location so it can be run from
# anywhere (e.g. `sudo deploy/install-systemd.sh` from the repo root).
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(dirname "$SCRIPT_DIR")"
UNIT_SRC="${SCRIPT_DIR}/systemd/${SERVICE_NAME}.service"
CONFIG_EXAMPLE="${SCRIPT_DIR}/server.toml.example"
BINARY_SRC="${REPO_ROOT}/rvault/target/release/rvault-server"

# Check if running as root.
if [ "${EUID}" -ne 0 ]; then
    echo -e "${YELLOW}This script needs to run as root for systemd installation.${NC}"
    echo "Please run: sudo $0"
    exit 1
fi

# Locate the release binary.
if [ ! -f "${BINARY_SRC}" ]; then
    echo -e "${RED}Error: could not find the rvault-server release binary.${NC}"
    echo "Looked for: ${BINARY_SRC}"
    echo ""
    echo "Build it first from the repo root:"
    echo "  cargo build --release -p rvault-server"
    exit 1
fi
echo -e "${GREEN}Found binary: ${BINARY_SRC}${NC}"

if [ ! -f "${UNIT_SRC}" ]; then
    echo -e "${RED}Error: systemd unit not found at ${UNIT_SRC}${NC}"
    exit 1
fi

if [ ! -f "${CONFIG_EXAMPLE}" ]; then
    echo -e "${RED}Error: example config not found at ${CONFIG_EXAMPLE}${NC}"
    exit 1
fi

# Create the system group first (some distros don't auto-create a
# user-private-group on useradd), then the system user, if they don't
# already exist.
if ! getent group "${SERVICE_GROUP}" >/dev/null; then
    echo "Creating system group: ${SERVICE_GROUP}"
    groupadd --system "${SERVICE_GROUP}"
else
    echo "System group ${SERVICE_GROUP} already exists, skipping creation."
fi

if ! id "${SERVICE_USER}" &>/dev/null; then
    echo "Creating system user: ${SERVICE_USER}"
    useradd --system --no-create-home --shell /usr/sbin/nologin \
        --gid "${SERVICE_GROUP}" "${SERVICE_USER}"
else
    echo "System user ${SERVICE_USER} already exists, skipping creation."
fi

# Create directories.
echo "Creating directories..."
mkdir -p "${CONFIG_DIR}"
mkdir -p "${DATA_DIR}"

# Install the binary.
echo "Installing binary to ${BIN_DEST}..."
cp "${BINARY_SRC}" "${BIN_DEST}"
chmod 755 "${BIN_DEST}"

# Install the default config only if one isn't already present, so re-runs
# never clobber an operator's edited server.toml.
if [ ! -f "${CONFIG_DIR}/server.toml" ]; then
    echo "Installing default configuration to ${CONFIG_DIR}/server.toml..."
    cp "${CONFIG_EXAMPLE}" "${CONFIG_DIR}/server.toml"
else
    echo "${CONFIG_DIR}/server.toml already exists, leaving it untouched."
fi

# Install the systemd unit.
echo "Installing systemd unit to ${UNIT_DEST}..."
cp "${UNIT_SRC}" "${UNIT_DEST}"

# Ownership and permissions: the service user owns its data dir and config
# dir (config may hold a TLS private key); nothing here needs to be
# world-readable.
chown -R "${SERVICE_USER}:${SERVICE_GROUP}" "${DATA_DIR}"
chown -R "${SERVICE_USER}:${SERVICE_GROUP}" "${CONFIG_DIR}"
# The data dir holds the SQLite DB and, in acme mode, the ACME account key
# and issued TLS private key — owner-only, no group/world access.
chmod 700 "${DATA_DIR}"
chmod 750 "${CONFIG_DIR}"
chmod 640 "${CONFIG_DIR}/server.toml"

# Reload systemd so it picks up the new/updated unit.
echo "Reloading systemd..."
systemctl daemon-reload

echo ""
echo -e "${GREEN}============================================${NC}"
echo -e "${GREEN}rvault-server installed successfully!${NC}"
echo -e "${GREEN}============================================${NC}"
echo ""
echo "Configuration: ${CONFIG_DIR}/server.toml"
echo "Binary:        ${BIN_DEST}"
echo "Data:          ${DATA_DIR}"
echo "Logs:          journalctl -u ${SERVICE_NAME} -f"
echo ""
echo -e "${YELLOW}Next steps:${NC}"
echo "1. Edit configuration: sudo \${EDITOR:-nano} ${CONFIG_DIR}/server.toml"
echo "2. Enable and start:   sudo systemctl enable --now ${SERVICE_NAME}"
echo "3. Check status:       sudo systemctl status ${SERVICE_NAME}"
echo ""
echo -e "${YELLOW}Commands:${NC}"
echo "  Start:   sudo systemctl start ${SERVICE_NAME}"
echo "  Stop:    sudo systemctl stop ${SERVICE_NAME}"
echo "  Restart: sudo systemctl restart ${SERVICE_NAME}"
echo "  Status:  sudo systemctl status ${SERVICE_NAME}"
echo "  Logs:    sudo journalctl -u ${SERVICE_NAME} -f"
