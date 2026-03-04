#!/bin/bash
# Build PacketReporter Pro for Wireshark 4.2, 4.4, and 4.6 natively on Linux.
# No Docker required — each Wireshark source tree is cloned once and reused.
#
# Usage:  ./build_all_native.sh
#         ./build_all_native.sh v4.6.3    # build only one specific version

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
OUT_DIR="$PROJECT_DIR/installers/linux"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

# Latest stable tags per supported minor series
TAGS=(
    "v4.2.14"
    "v4.4.14"
    "v4.6.3"
)

# If a specific tag was passed, build only that one
if [ -n "$1" ]; then
    TAGS=("$1")
fi

echo -e "${BLUE}════════════════════════════════════════${NC}"
echo -e "${BLUE}PacketReporter Pro — Linux Native Build${NC}"
echo -e "${BLUE}Source:  $PROJECT_DIR/src/${NC}"
echo -e "${BLUE}Output:  $OUT_DIR/${NC}"
echo -e "${BLUE}════════════════════════════════════════${NC}"
echo ""

FAILED=()

for tag in "${TAGS[@]}"; do
    echo ""
    if bash "$SCRIPT_DIR/build_plugin.sh" "$tag"; then
        echo -e "${GREEN}✓ $tag done${NC}"
    else
        echo -e "${RED}✗ $tag FAILED${NC}"
        FAILED+=("$tag")
    fi
done

echo ""
echo -e "${BLUE}════════════════════════════════════════${NC}"
if [ ${#FAILED[@]} -eq 0 ]; then
    echo -e "${GREEN}All builds successful!${NC}"
    echo -e "${BLUE}════════════════════════════════════════${NC}"
    echo ""
    ls -lh "$OUT_DIR"/packetreporterpro-ws*.so
else
    echo -e "${RED}Failed builds: ${FAILED[*]}${NC}"
    echo -e "${BLUE}════════════════════════════════════════${NC}"
    exit 1
fi
echo ""
