#!/bin/bash
# Build PacketReporter Pro native plugin on macOS
# Self-contained: sources are in ../../src/
# Wireshark source is cloned/found automatically.

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
SRC_DIR="$PROJECT_DIR/src"

# Locate Wireshark source tree
if [ -d "$HOME/Github-Projects/wireshark-4.6.3" ]; then
    WIRESHARK_DIR="$HOME/Github-Projects/wireshark-4.6.3"
elif [ -d "$HOME/Desktop/wireshark-4.6.3" ]; then
    WIRESHARK_DIR="$HOME/Desktop/wireshark-4.6.3"
elif [ -d "$HOME/Desktop/PacketCircle/wireshark-4.6.3" ]; then
    WIRESHARK_DIR="$HOME/Desktop/PacketCircle/wireshark-4.6.3"
elif [ -d "$HOME/wireshark-4.6.3" ]; then
    WIRESHARK_DIR="$HOME/wireshark-4.6.3"
else
    echo "Wireshark source not found. Run setup_mac_build.sh first."
    exit 1
fi

PLUGIN_NAME="packetreporterpro"
PLUGIN_SRC_DIR="plugins/epan/$PLUGIN_NAME"
BUILD_DIR="$WIRESHARK_DIR/build-reporter-pro"

# Use the same Qt that Wireshark was built with.
WS_BUILD_CACHE="$WIRESHARK_DIR/build-arm64/CMakeCache.txt"
if [ -f "$WS_BUILD_CACHE" ]; then
    QT6_PATH=$(grep '^CMAKE_PREFIX_PATH:' "$WS_BUILD_CACHE" | head -1 | cut -d= -f2)
fi
if [ -z "$QT6_PATH" ] || [ ! -d "$QT6_PATH" ]; then
    WS_QT_VER=$(defaults read /Applications/Wireshark.app/Contents/Frameworks/QtCore.framework/Versions/A/Resources/Info.plist CFBundleVersion 2>/dev/null)
    if [ -n "$WS_QT_VER" ] && [ -d "$HOME/Qt/$WS_QT_VER/macos" ]; then
        QT6_PATH="$HOME/Qt/$WS_QT_VER/macos"
    else
        RED='\033[0;31m'; NC='\033[0m'
        echo -e "${RED}Error: Cannot find Qt matching Wireshark's bundled version${NC}"
        echo "Wireshark bundles Qt ${WS_QT_VER:-unknown}. Install it to ~/Qt/$WS_QT_VER/macos"
        echo "or ensure the Wireshark arm64 build cache exists at $WS_BUILD_CACHE"
        exit 1
    fi
fi
echo "Using Qt from: $QT6_PATH"

CAIRO_PREFIX=$(brew --prefix cairo 2>/dev/null || echo "/opt/homebrew/opt/cairo")

RED='\033[0;31m'
GREEN='\033[0;32m'
NC='\033[0m'

# ── Copy plugin sources into Wireshark tree ──────────────────────

echo "Syncing plugin sources → $WIRESHARK_DIR/$PLUGIN_SRC_DIR/"
mkdir -p "$WIRESHARK_DIR/$PLUGIN_SRC_DIR"
cp -f "$SRC_DIR"/*.c "$SRC_DIR"/*.cpp "$SRC_DIR"/*.h "$SRC_DIR"/CMakeLists.txt \
      "$WIRESHARK_DIR/$PLUGIN_SRC_DIR/"

echo -e "${GREEN}✓${NC} Sources copied"

# ── Configure ────────────────────────────────────────────────────

mkdir -p "$BUILD_DIR"
cd "$BUILD_DIR"

echo "Configuring CMake..."
cmake \
    -DCMAKE_PREFIX_PATH="$QT6_PATH;$CAIRO_PREFIX" \
    -DCUSTOM_PLUGIN_SRC_DIR="$PLUGIN_SRC_DIR" \
    -DENABLE_WERROR=OFF \
    -DBUILD_wireshark=OFF \
    ..

# ── Build ────────────────────────────────────────────────────────

echo ""
echo "Building $PLUGIN_NAME..."
make -j$(sysctl -n hw.ncpu) "$PLUGIN_NAME"

# ── Locate output & auto-install ─────────────────────────────────

PLUGIN_SO=$(find "$BUILD_DIR" -name "$PLUGIN_NAME.so" -type f 2>/dev/null | head -1)

if [ -n "$PLUGIN_SO" ]; then
    echo ""
    echo -e "${GREEN}Build successful!${NC}"
    echo "Plugin: $PLUGIN_SO"

    WS_PLUGIN_DIR="$HOME/.local/lib/wireshark/plugins"
    WS_PLUGIN_VER_DIR="$WS_PLUGIN_DIR/4-6/epan"
    mkdir -p "$WS_PLUGIN_DIR" "$WS_PLUGIN_VER_DIR"
    cp "$PLUGIN_SO" "$WS_PLUGIN_DIR/"
    cp "$PLUGIN_SO" "$WS_PLUGIN_VER_DIR/"
    echo ""
    echo -e "${GREEN}Installed to:${NC}"
    echo "  $WS_PLUGIN_DIR/$PLUGIN_NAME.so"
    echo "  $WS_PLUGIN_VER_DIR/$PLUGIN_NAME.so"
    echo ""
    echo "Restart Wireshark to load the updated plugin."
else
    echo -e "${RED}Build may have failed — plugin .so not found${NC}"
    exit 1
fi
