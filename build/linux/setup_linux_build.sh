#!/bin/bash
# Setup script for building PacketReporter Pro on Ubuntu/Debian Linux
# Installs dependencies and downloads Wireshark source if needed.

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo "============================================"
echo "PacketReporter Pro — Linux Build Setup"
echo "============================================"
echo ""

WIRESHARK_DIR="$HOME/wireshark-4.6.3"
WIRESHARK_TAG="v4.6.3"

# ── Install build dependencies ───────────────────────────────────

echo "Installing build dependencies (requires sudo)..."
sudo apt-get update
sudo apt-get install -y \
    build-essential cmake ninja-build git pkg-config \
    python3 python3-pip flex bison \
    libglib2.0-dev libgcrypt20-dev libpcap-dev \
    libspeexdsp-dev libc-ares-dev libpcre2-dev \
    libxml2-dev libnghttp2-dev liblz4-dev \
    libsnappy-dev libzstd-dev libbrotli-dev \
    libminizip-dev libgnutls28-dev libxxhash-dev \
    qt6-base-dev qt6-base-dev-tools \
    qt6-tools-dev qt6-tools-dev-tools \
    qt6-l10n-tools qt6-multimedia-dev \
    qt6-5compat-dev libqt6core5compat6-dev \
    libgl1-mesa-dev libcairo2-dev

echo -e "${GREEN}✓${NC} Build dependencies installed"

# ── Wireshark source ─────────────────────────────────────────────

echo ""
if [ -d "$WIRESHARK_DIR" ] && [ -f "$WIRESHARK_DIR/CMakeLists.txt" ]; then
    echo -e "${GREEN}✓${NC} Wireshark source found at $WIRESHARK_DIR"
else
    echo "Cloning Wireshark $WIRESHARK_TAG..."
    git clone --depth 1 --branch "$WIRESHARK_TAG" \
        https://gitlab.com/wireshark/wireshark.git "$WIRESHARK_DIR"
    echo -e "${GREEN}✓${NC} Wireshark source cloned"
fi

# ── Summary ──────────────────────────────────────────────────────

echo ""
echo "============================================"
echo "Setup Complete!"
echo "============================================"
echo ""
echo "  Wireshark source: $WIRESHARK_DIR"
echo ""
echo "Next: run ./build_plugin.sh to compile the plugin."
echo ""
