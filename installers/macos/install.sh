#!/usr/bin/env bash
#
# PacketReporter Pro — macOS Installer
# Installs a pre-built universal binary or builds from source.
#

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
SAMPLE_DIR="$PROJECT_DIR/sample-data"

echo -e "${BLUE}============================================${NC}"
echo -e "${BLUE}PacketReporter Pro — macOS Installation${NC}"
echo -e "${BLUE}============================================${NC}"
echo ""

# ── Detect Wireshark ─────────────────────────────────────────────

WS_APP="/Applications/Wireshark.app"
if [ ! -d "$WS_APP" ]; then
    echo -e "${RED}Error: Wireshark not found at $WS_APP${NC}"
    echo "Please install Wireshark first: https://www.wireshark.org/download.html"
    exit 1
fi

WS_VERSION=$("$WS_APP/Contents/MacOS/Wireshark" --version 2>/dev/null | head -1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)
if [ -z "$WS_VERSION" ]; then
    WS_VERSION=$(defaults read "$WS_APP/Contents/Info.plist" CFBundleShortVersionString 2>/dev/null || echo "unknown")
fi

echo -e "${GREEN}✓${NC} Wireshark version: $WS_VERSION"

WS_MAJOR=$(echo "$WS_VERSION" | cut -d. -f1)
WS_MINOR=$(echo "$WS_VERSION" | cut -d. -f2)

case "${WS_MAJOR}.${WS_MINOR}" in
    4.6*|5.0*)
        echo -e "${GREEN}✓${NC} Wireshark version supported"
        ;;
    *)
        echo -e "${YELLOW}Warning: Wireshark $WS_VERSION may not be supported.${NC}"
        echo "The macOS binaries are built for Wireshark 4.6.x and 5.0.x."
        ;;
esac

# ── Determine version-specific plugin path ────────────────────────

# macOS Wireshark uses "<major>-<minor>" (e.g. 4-6, 5-0) for its plugin folders.
VER_SUBDIR="${WS_MAJOR}-${WS_MINOR}"

# Wireshark 5.x loads menu plugins as UI plugins from <version>/ui; 4.x from <version>/epan.
if [ "$WS_MAJOR" -ge 5 ] 2>/dev/null; then
    PLUGIN_KIND="ui";   OTHER_KIND="epan"; BIN_NAME="packetreporterpro-ws50.so"
else
    PLUGIN_KIND="epan"; OTHER_KIND="ui";   BIN_NAME="packetreporterpro.so"
fi

# ── Find the binary (same folder as this script) ─────────────────

PLUGIN_SO=""
BUILD_SCRIPT="$PROJECT_DIR/build/macos/build_plugin.sh"

if [ -f "$SCRIPT_DIR/$BIN_NAME" ]; then
    PLUGIN_SO="$SCRIPT_DIR/$BIN_NAME"
    if ! lipo -archs "$PLUGIN_SO" 2>/dev/null | grep -qw "$(uname -m)"; then
        echo -e "${RED}Error: $BIN_NAME has no $(uname -m) slice ($(lipo -archs "$PLUGIN_SO" 2>/dev/null)).${NC}"
        echo "Build it from source instead: build/macos/build_plugin.sh"
        exit 1
    fi
    ARCH_INFO=$(lipo -info "$PLUGIN_SO" 2>/dev/null || true)
    echo -e "${GREEN}✓${NC} Found pre-built binary"
    if echo "$ARCH_INFO" | grep -q "x86_64.*arm64\|arm64.*x86_64"; then
        echo -e "${GREEN}✓${NC} Universal binary (arm64 + x86_64)"
    else
        echo -e "${YELLOW}→${NC} Architecture: $ARCH_INFO"
    fi
elif [ -f "$BUILD_SCRIPT" ]; then
    echo -e "${YELLOW}→${NC} No pre-built binary found. Building from source..."
    echo ""

    SETUP_SCRIPT="$PROJECT_DIR/build/macos/setup_mac_build.sh"
    if ! command -v cmake &>/dev/null || ! brew list cairo &>/dev/null 2>&1; then
        echo -e "${YELLOW}→${NC} Running build setup first..."
        bash "$SETUP_SCRIPT"
    fi

    bash "$BUILD_SCRIPT"
    PLUGIN_SO="ALREADY_INSTALLED"
else
    echo -e "${RED}Error: No binary and no build script found.${NC}"
    exit 1
fi

# ── Install plugin ───────────────────────────────────────────────

if [ "$PLUGIN_SO" != "ALREADY_INSTALLED" ]; then
    WS_PLUGIN_DIR="$HOME/.local/lib/wireshark/plugins"
    WS_PLUGIN_VER_DIR="$WS_PLUGIN_DIR/$VER_SUBDIR/$PLUGIN_KIND"

    mkdir -p "$WS_PLUGIN_VER_DIR"
    cp "$PLUGIN_SO" "$WS_PLUGIN_VER_DIR/packetreporterpro.so"

    echo -e "${GREEN}✓${NC} Plugin installed to:"
    echo "    $WS_PLUGIN_VER_DIR/packetreporterpro.so"

    # Copies older installers left where this Wireshark never loads them:
    # the plugins root, the "4.6" (dot) folder, and the other type folder (epan vs ui).
    for stray in "$WS_PLUGIN_DIR/packetreporterpro.so" \
                 "$WS_PLUGIN_DIR/${WS_MAJOR}.${WS_MINOR}/epan/packetreporterpro.so" \
                 "$WS_PLUGIN_DIR/$VER_SUBDIR/$OTHER_KIND/packetreporterpro.so"; do
        if [ -f "$stray" ]; then
            rm -f "$stray"
            echo -e "${GREEN}✓${NC} Removed old copy: $stray"
        fi
    done
fi

# ── Set up config directory ──────────────────────────────────────

CONFIG_DIR="$HOME/.packet_reporter"
echo -e "${YELLOW}→${NC} Setting up configuration..."

mkdir -p "$CONFIG_DIR"

if [ ! -f "$CONFIG_DIR/Logo.png" ]; then
    if [ -f "$SAMPLE_DIR/Logo.png" ]; then
        cp "$SAMPLE_DIR/Logo.png" "$CONFIG_DIR/"
        echo -e "${GREEN}✓${NC} Installed default logo"
    fi
else
    echo -e "${GREEN}✓${NC} Logo already exists"
fi

if [ ! -f "$CONFIG_DIR/packet_reporter.txt" ]; then
    if [ -f "$SAMPLE_DIR/packet_reporter.txt" ]; then
        cp "$SAMPLE_DIR/packet_reporter.txt" "$CONFIG_DIR/"
        echo -e "${GREEN}✓${NC} Installed default config"
    fi
else
    echo -e "${GREEN}✓${NC} Config already exists"
fi

# ── Summary ──────────────────────────────────────────────────────

echo ""
echo -e "${BLUE}============================================${NC}"
echo -e "${GREEN}✓ Installation Complete!${NC}"
echo -e "${BLUE}============================================${NC}"
echo ""
echo "Next steps:"
echo "  1. Restart Wireshark"
echo "  2. Go to Tools → PacketReporter Pro"
echo "  3. Reports available:"
echo "     • Network Analysis: Summary, Detailed, Annotated"
echo "     • WiFi / 802.11: Summary, Detailed, Annotated"
echo ""
echo -e "${GREEN}Reports are saved to ~/Documents/PacketReporter Reports/${NC}"
echo ""
