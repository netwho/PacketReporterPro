#!/bin/bash
# Build PacketReporter Pro native plugin on Linux (Ubuntu/Debian)
# Self-contained: sources are in ../../src/
#
# Usage:
#   ./build_plugin.sh                        # default: Wireshark v4.6.3
#   ./build_plugin.sh v4.2.14               # specific tag
#   WS_TAG=v4.4.14 ./build_plugin.sh        # via env var
#
# Qt detection order:
#   1. Wireshark's existing CMake build cache (leverages the same Qt)
#   2. System Qt (found by CMake's default search)

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
SRC_DIR="$PROJECT_DIR/src"

# ── Version selection ─────────────────────────────────────────────
# Priority: CLI arg > WS_TAG env var > default

WIRESHARK_TAG="${1:-${WS_TAG:-v4.6.3}}"

# Derive short label (e.g. v4.6.3 → 46, v4.2.14 → 42, v4.4.14 → 44)
WS_MAJOR=$(echo "$WIRESHARK_TAG" | grep -oE '[0-9]+\.[0-9]+' | head -1 | cut -d. -f1)
WS_MINOR=$(echo "$WIRESHARK_TAG" | grep -oE '[0-9]+\.[0-9]+' | head -1 | cut -d. -f2)
WS_SHORT="${WS_MAJOR}${WS_MINOR}"          # e.g. 46
WS_DIR_TAG=$(echo "$WIRESHARK_TAG" | sed 's/^v//')  # e.g. 4.6.3

WIRESHARK_DIR="$HOME/wireshark-${WS_DIR_TAG}"
PLUGIN_NAME="packetreporterpro"
PLUGIN_SRC_DIR="plugins/epan/$PLUGIN_NAME"
BUILD_DIR="$WIRESHARK_DIR/build-reporter-pro"
OUT_LABEL="ws${WS_SHORT}"                  # e.g. ws46

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo -e "${YELLOW}════════════════════════════════════════${NC}"
echo -e "${YELLOW}Building for Wireshark ${WIRESHARK_TAG}${NC}"
echo -e "${YELLOW}════════════════════════════════════════${NC}"

# ── Ensure Wireshark source exists ───────────────────────────────

if [ ! -d "$WIRESHARK_DIR" ] || [ ! -f "$WIRESHARK_DIR/CMakeLists.txt" ]; then
    echo "Wireshark source not found at $WIRESHARK_DIR — cloning..."
    git clone --depth 1 --branch "$WIRESHARK_TAG" \
        https://gitlab.com/wireshark/wireshark.git "$WIRESHARK_DIR"
    echo -e "${GREEN}✓${NC} Cloned $WIRESHARK_TAG"
else
    echo -e "${GREEN}✓${NC} Wireshark source found at $WIRESHARK_DIR"
fi

# ── Auto-detect Qt from Wireshark build cache ────────────────────

QT6_PREFIX=""
for cache in "$WIRESHARK_DIR/build/CMakeCache.txt" \
             "$WIRESHARK_DIR/build-x64/CMakeCache.txt" \
             "$WIRESHARK_DIR/build-reporter-pro/CMakeCache.txt"; do
    [ -f "$cache" ] || continue
    cached=$(grep '^CMAKE_PREFIX_PATH:' "$cache" 2>/dev/null | head -1 | cut -d= -f2)
    if [ -n "$cached" ]; then
        IFS=';' read -ra ENTRIES <<< "$cached"
        for entry in "${ENTRIES[@]}"; do
            if [ -d "$entry" ] && echo "$entry" | grep -qi 'qt'; then
                QT6_PREFIX="$entry"
                echo -e "${GREEN}Qt6 found in build cache:${NC} $QT6_PREFIX"
                break 2
            fi
        done
    fi
done

# ── Copy plugin sources ─────────────────────────────────────────

echo "Syncing plugin sources → $WIRESHARK_DIR/$PLUGIN_SRC_DIR/"
mkdir -p "$WIRESHARK_DIR/$PLUGIN_SRC_DIR"
cp -f "$SRC_DIR"/*.c "$SRC_DIR"/*.cpp "$SRC_DIR"/*.h "$SRC_DIR"/CMakeLists.txt \
      "$WIRESHARK_DIR/$PLUGIN_SRC_DIR/"
echo -e "${GREEN}✓${NC} Sources copied"

# ── Configure ────────────────────────────────────────────────────

mkdir -p "$BUILD_DIR"
cd "$BUILD_DIR"

CMAKE_EXTRA_ARGS=""
if [ -n "$QT6_PREFIX" ]; then
    CMAKE_EXTRA_ARGS="-DCMAKE_PREFIX_PATH=$QT6_PREFIX"
fi

echo "Configuring CMake..."
cmake \
    $CMAKE_EXTRA_ARGS \
    -DCUSTOM_PLUGIN_SRC_DIR="$PLUGIN_SRC_DIR" \
    -DENABLE_WERROR=OFF \
    -DBUILD_wireshark=OFF \
    -DUSE_qt6=ON \
    -G "Unix Makefiles" \
    ..

# ── Build ────────────────────────────────────────────────────────

echo ""
echo "Building $PLUGIN_NAME..."
make -j$(nproc) "$PLUGIN_NAME"

# ── Locate output ────────────────────────────────────────────────

PLUGIN_SO=$(find "$BUILD_DIR" -name "$PLUGIN_NAME.so" -type f 2>/dev/null | head -1)

if [ -z "$PLUGIN_SO" ]; then
    echo -e "${RED}Build failed — plugin .so not found${NC}"
    exit 1
fi

echo -e "${GREEN}Build successful!${NC} → $PLUGIN_SO"

# ── Copy to installers/linux/ ─────────────────────────────────────

OUT_DIR="$PROJECT_DIR/installers/linux"
mkdir -p "$OUT_DIR"
DEST="$OUT_DIR/${PLUGIN_NAME}-${OUT_LABEL}.so"
cp "$PLUGIN_SO" "$DEST"
strip "$DEST" 2>/dev/null || true
SIZE=$(ls -lh "$DEST" | awk '{print $5}')
echo -e "${GREEN}✓${NC} Installer binary: $DEST  (${SIZE})"

# ── Install locally ───────────────────────────────────────────────

WS_PLUGIN_DIR="$HOME/.local/lib/wireshark/plugins"
WS_PLUGIN_VER_DIR="$WS_PLUGIN_DIR/${WS_MAJOR}-${WS_MINOR}/epan"
mkdir -p "$WS_PLUGIN_DIR" "$WS_PLUGIN_VER_DIR"
cp "$DEST" "$WS_PLUGIN_DIR/${PLUGIN_NAME}.so"
cp "$DEST" "$WS_PLUGIN_VER_DIR/${PLUGIN_NAME}.so"
echo -e "${GREEN}✓${NC} Installed to $WS_PLUGIN_VER_DIR/"
