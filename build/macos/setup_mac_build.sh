#!/bin/bash
# Setup script for building PacketReporter Pro native plugin on macOS
# Installs dependencies and downloads Wireshark source if needed.

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo "============================================"
echo "PacketReporter Pro — macOS Build Setup"
echo "============================================"
echo ""

WIRESHARK_DIR="$HOME/Desktop/wireshark-4.6.3"
WIRESHARK_TAG="v4.6.3"

# ── Check prerequisites ──────────────────────────────────────────

if ! command -v brew &>/dev/null; then
    echo -e "${RED}Error: Homebrew is not installed${NC}"
    echo "Install from https://brew.sh"
    exit 1
fi
echo -e "${GREEN}✓${NC} Homebrew found"

if ! xcode-select -p &>/dev/null; then
    echo -e "${YELLOW}Installing Xcode Command Line Tools...${NC}"
    xcode-select --install
    echo "Re-run this script after installation completes."
    exit 1
fi
echo -e "${GREEN}✓${NC} Xcode Command Line Tools"

# ── Install dependencies ─────────────────────────────────────────

echo ""
echo "Installing dependencies..."

for pkg in cmake qt@6 glib pkg-config cairo; do
    if brew list "$pkg" &>/dev/null; then
        echo -e "${GREEN}✓${NC} $pkg already installed"
    else
        echo "Installing $pkg..."
        brew install "$pkg"
    fi
done

# ── Wireshark source ─────────────────────────────────────────────

echo ""
if [ -d "$WIRESHARK_DIR" ] && [ -f "$WIRESHARK_DIR/CMakeLists.txt" ]; then
    echo -e "${GREEN}✓${NC} Wireshark source found at $WIRESHARK_DIR"
else
    echo "Wireshark source not found at $WIRESHARK_DIR"
    echo "Cloning Wireshark $WIRESHARK_TAG (this may take a while)..."
    git clone --depth 1 --branch "$WIRESHARK_TAG" \
        https://gitlab.com/wireshark/wireshark.git "$WIRESHARK_DIR"
    echo -e "${GREEN}✓${NC} Wireshark source cloned"
fi

# ── Summary ──────────────────────────────────────────────────────

QT6_PATH=$(brew --prefix qt@6 2>/dev/null || echo "not found")
CAIRO_PREFIX=$(brew --prefix cairo 2>/dev/null || echo "not found")

echo ""
echo "============================================"
echo "Setup Complete!"
echo "============================================"
echo ""
echo "  Wireshark source:  $WIRESHARK_DIR"
echo "  Qt6 path:          $QT6_PATH"
echo "  Cairo path:        $CAIRO_PREFIX"
echo ""
echo "Next: run ./build_plugin.sh to compile the plugin."
echo ""
