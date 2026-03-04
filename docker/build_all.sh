#!/bin/bash
# Build PacketReporter Pro for Wireshark 4.2, 4.4, and 4.6 (Linux amd64)
# Uses Docker to cross-compile on any host.
#
# Output: ../installers/linux/packetreporterpro-ws{42,44,46}.so

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
OUT_DIR="$PROJECT_DIR/installers/linux"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

mkdir -p "$OUT_DIR"

build_version() {
    local ws_ver="$1"      # e.g. "42", "44", "46"
    local ws_label="$2"    # e.g. "4.2", "4.4", "4.6"
    local image_name="packetreporterpro-ws${ws_ver}"
    local container_name="prp-extract-${ws_ver}"
    local dockerfile="$SCRIPT_DIR/ws${ws_ver}/Dockerfile"

    echo ""
    echo -e "${YELLOW}════════════════════════════════════════${NC}"
    echo -e "${YELLOW}Building for Wireshark ${ws_label}${NC}"
    echo -e "${YELLOW}════════════════════════════════════════${NC}"

    docker build --platform linux/amd64 \
        -t "$image_name" \
        -f "$dockerfile" \
        "$PROJECT_DIR"

    # Extract the .so
    docker rm -f "$container_name" 2>/dev/null || true
    docker create --name "$container_name" "$image_name"
    docker cp "$container_name:/output/packetreporterpro.so" \
              "$OUT_DIR/packetreporterpro-ws${ws_ver}.so"
    docker rm "$container_name"

    echo -e "${GREEN}✓ Wireshark ${ws_label} → $OUT_DIR/packetreporterpro-ws${ws_ver}.so${NC}"
}

echo "============================================"
echo "PacketReporter Pro — Linux Multi-Version Build"
echo "============================================"
echo "Source: $PROJECT_DIR/src/"
echo "Output: $OUT_DIR/"

build_version "42" "4.2"
build_version "44" "4.4"
build_version "46" "4.6"

echo ""
echo -e "${GREEN}════════════════════════════════════════${NC}"
echo -e "${GREEN}All builds complete!${NC}"
echo -e "${GREEN}════════════════════════════════════════${NC}"
echo ""
ls -la "$OUT_DIR"/packetreporterpro-ws*.so
echo ""
