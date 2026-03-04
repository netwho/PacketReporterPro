#!/bin/bash
# Build PacketReporter Pro as a macOS Universal Binary (arm64 + x86_64)
#
# Strategy:
#   Phase 1 – Full arm64 cmake build (Wireshark + plugin), native Homebrew deps.
#   Phase 2 – Cross-compile ONLY the plugin sources for x86_64, link against
#             Wireshark.app's pre-built universal dylibs.  No x86_64 Wireshark
#             build required.
#   Phase 3 – lipo the two slices into one universal .so.
#
# Requirements:
#   Wireshark 4.6.x source  : /Users/walterh/wireshark
#   Qt 6.9.3 (Qt.io)        : ~/Qt/6.9.3/macos
#   arm64 Homebrew (/opt/homebrew): cairo pixman freetype libpng fontconfig gettext
#   x86_64 Homebrew (/usr/local):  cairo pixman freetype libpng fontconfig gettext
#   Wireshark.app 4.6.x     : /Applications/Wireshark.app (universal)

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
SRC_DIR="$PROJECT_DIR/src"

WS_DIR="/Users/walterh/wireshark"
BUILD_ARM64="$WS_DIR/build-arm64"
CAIRO_FAT_DIR="$BUILD_ARM64/cairo-fat"    # reused by both phases

PLUGIN_NAME="packetreporterpro"
PLUGIN_SRC_DIR="plugins/epan/$PLUGIN_NAME"

QT_PATH="$HOME/Qt/6.9.3/macos"
HB_ARM64="/opt/homebrew/opt"
HB_X86="/usr/local/opt"
WS_APP_FWKS="/Applications/Wireshark.app/Contents/Frameworks"
MACOS_MIN="12.0"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'

header() { echo ""; echo -e "${GREEN}══ $1 ══${NC}"; }
ok()     { echo -e "  ${GREEN}✓${NC}  $1"; }
warn()   { echo -e "  ${YELLOW}⚠${NC}  $1"; }
fail()   { echo -e "${RED}Error: $1${NC}"; exit 1; }

echo "======================================================"
echo " PacketReporter Pro — macOS Universal Binary Build"
echo "======================================================"

# ─────────────────────────────────────────────────────────────────
# Preflight
# ─────────────────────────────────────────────────────────────────
header "Preflight checks"

[ -d "$WS_DIR" ]              || fail "Wireshark source not found at $WS_DIR"
ok "Wireshark source ($WS_DIR)"
[ -f "$WS_DIR/CMakeLists.txt" ] || fail "No CMakeLists.txt in $WS_DIR"

[ -d "$QT_PATH" ]             || fail "Qt 6.9.3 not found at $QT_PATH"
ok "Qt 6.9.3 ($QT_PATH)"

command -v cmake >/dev/null   || fail "cmake not found"
ok "cmake $(cmake --version | head -1 | awk '{print $3}')"
command -v lipo  >/dev/null   || fail "lipo not found — install Xcode CLT"
ok "lipo"

for lib in libwireshark.19.dylib libwsutil.17.dylib libwiretap.16.dylib; do
    [ -f "$WS_APP_FWKS/$lib" ] || fail "$lib not found in Wireshark.app"
    lipo -info "$WS_APP_FWKS/$lib" 2>/dev/null | grep -q "x86_64" || \
        fail "$lib is not universal"
    ok "Wireshark.app $lib (universal)"
done

CAIRO_DEPS=("cairo:libcairo.a" "pixman:libpixman-1.a" "freetype:libfreetype.a"
            "libpng:libpng.a" "fontconfig:libfontconfig.a" "gettext:libintl.a")
for entry in "${CAIRO_DEPS[@]}"; do
    dep="${entry%%:*}"; lib="${entry##*:}"
    [ -f "$HB_ARM64/$dep/lib/$lib" ] || fail "arm64 $dep/$lib missing — brew install $dep"
    [ -f "$HB_X86/$dep/lib/$lib"   ] || fail "x86_64 $dep/$lib missing — /usr/local/bin/brew install $dep"
    ok "$dep (arm64 + x86_64 static)"
done

# ─────────────────────────────────────────────────────────────────
# Universal static Cairo libraries (fat .a)
# ─────────────────────────────────────────────────────────────────
header "Building universal (fat) Cairo static libraries"
mkdir -p "$CAIRO_FAT_DIR/opt"

for entry in "${CAIRO_DEPS[@]}"; do
    dep="${entry%%:*}"; lib="${entry##*:}"
    out="$CAIRO_FAT_DIR/opt/$dep/lib/$lib"
    mkdir -p "$(dirname "$out")"
    lipo "$HB_ARM64/$dep/lib/$lib" "$HB_X86/$dep/lib/$lib" -create -output "$out"
    arches=$(lipo -info "$out" 2>&1 | grep -o 'are:.*' | sed 's/are: //')
    ok "$dep/$lib  [$arches]"
    if [ -d "$HB_ARM64/$dep/include" ] && [ ! -e "$CAIRO_FAT_DIR/opt/$dep/include" ]; then
        ln -sf "$HB_ARM64/$dep/include" "$CAIRO_FAT_DIR/opt/$dep/include"
    fi
done

# ─────────────────────────────────────────────────────────────────
# Phase 1 — arm64 cmake build
# ─────────────────────────────────────────────────────────────────
header "Phase 1: arm64 cmake build"

echo "Syncing plugin sources → $WS_DIR/$PLUGIN_SRC_DIR/"
mkdir -p "$WS_DIR/$PLUGIN_SRC_DIR"
cp -f "$SRC_DIR"/*.c "$SRC_DIR"/*.cpp "$SRC_DIR"/*.h \
      "$SRC_DIR"/CMakeLists.txt "$WS_DIR/$PLUGIN_SRC_DIR/"
ok "Sources synced"

mkdir -p "$BUILD_ARM64"

# Skip cmake reconfigure if arm64 plugin already built (incremental re-runs)
EXISTING_ARM64_SO=$(find "$BUILD_ARM64/run" -name "$PLUGIN_NAME.so" -type f 2>/dev/null | head -1)
PLUGIN_SRC_NEWER=false
if [ -n "$EXISTING_ARM64_SO" ]; then
    for f in "$SRC_DIR"/*.c "$SRC_DIR"/*.cpp "$SRC_DIR"/*.h "$SRC_DIR/CMakeLists.txt"; do
        [ -f "$f" ] && [ "$f" -nt "$EXISTING_ARM64_SO" ] && PLUGIN_SRC_NEWER=true && break
    done
fi

if [ -n "$EXISTING_ARM64_SO" ] && [ "$PLUGIN_SRC_NEWER" = false ]; then
    ok "arm64 build cache valid — skipping cmake configure+build"
else

cd "$BUILD_ARM64"

echo "Configuring arm64..."
cmake \
    -DCMAKE_OSX_ARCHITECTURES="arm64"              \
    -DCMAKE_OSX_DEPLOYMENT_TARGET="$MACOS_MIN"     \
    -DCMAKE_PREFIX_PATH="$QT_PATH;/opt/homebrew"   \
    -DCMAKE_EXPORT_COMPILE_COMMANDS=ON              \
    -DCUSTOM_PLUGIN_SRC_DIR="$PLUGIN_SRC_DIR"      \
    -DCAIRO_STATIC=ON                              \
    -DCAIRO_STATIC_PREFIX="$CAIRO_FAT_DIR"         \
    -DENABLE_WERROR=OFF                            \
    -DBUILD_wireshark=OFF                          \
    -DBUILD_androiddump=OFF  -DBUILD_capinfos=OFF  \
    -DBUILD_captype=OFF      -DBUILD_ciscodump=OFF \
    -DBUILD_dumpcap=OFF      -DBUILD_editcap=OFF   \
    -DBUILD_mergecap=OFF     -DBUILD_randpkt=OFF   \
    -DBUILD_reordercap=OFF   -DBUILD_text2pcap=OFF \
    -DBUILD_tshark=OFF                             \
    "$WS_DIR"

echo "Building arm64 plugin ($(sysctl -n hw.ncpu) jobs)..."
cd "$BUILD_ARM64"
make -j$(sysctl -n hw.ncpu) "$PLUGIN_NAME"

fi  # end skip-if-cached block

ARM64_SO=$(find "$BUILD_ARM64/run" \
           -name "$PLUGIN_NAME.so" -type f | head -1)
[ -n "$ARM64_SO" ] || fail "arm64 .so not found after build"
lipo -info "$ARM64_SO" | grep -q "arm64" || fail "arm64 .so is not arm64"
ok "arm64 plugin: $ARM64_SO"

# Patch arm64 .so: replace absolute Homebrew glib/xxhash paths with @rpath refs
# (cmake links them absolute from /opt/homebrew; Wireshark.app provides them via @rpath)
ARM64_SO_PATCHED="$BUILD_ARM64/arm64_patched_${PLUGIN_NAME}.so"
cp "$ARM64_SO" "$ARM64_SO_PATCHED"
GLIB_PATH=$(xcrun otool -L "$ARM64_SO_PATCHED" 2>/dev/null | grep -o '/[^ ]*libglib[^ ]*dylib' | head -1)
XXHASH_PATH=$(xcrun otool -L "$ARM64_SO_PATCHED" 2>/dev/null | grep -o '/[^ ]*libxxhash[^ ]*dylib' | head -1)
if [ -n "$GLIB_PATH" ]; then
    xcrun install_name_tool -change "$GLIB_PATH" "@rpath/libglib-2.0.0.dylib" "$ARM64_SO_PATCHED"
    ok "arm64: patched glib → @rpath/libglib-2.0.0.dylib"
fi
if [ -n "$XXHASH_PATH" ]; then
    xcrun install_name_tool -change "$XXHASH_PATH" "@rpath/libxxhash.0.8.3.dylib" "$ARM64_SO_PATCHED"
    ok "arm64: patched xxhash → @rpath/libxxhash.0.8.3.dylib"
fi
ARM64_SO="$ARM64_SO_PATCHED"

# ─────────────────────────────────────────────────────────────────
# Phase 2 — x86_64 slice via cross-compile
# ─────────────────────────────────────────────────────────────────
header "Phase 2: x86_64 cross-compile"

PDIR="$BUILD_ARM64/plugins/epan/$PLUGIN_NAME/CMakeFiles/${PLUGIN_NAME}.dir"
AUTOGEN_DIR="$BUILD_ARM64/plugins/epan/$PLUGIN_NAME/${PLUGIN_NAME}_autogen"
PLUGIN_BUILD_DIR="$BUILD_ARM64/plugins/epan/$PLUGIN_NAME"
X86_OBJDIR="$BUILD_ARM64/x86_objs"
X86_LIBDIR="$BUILD_ARM64/x86_ws_libs"
X86_CAIRO_DIR="$BUILD_ARM64/x86_cairo"
X86_SO="$BUILD_ARM64/x86_${PLUGIN_NAME}.so"

mkdir -p "$X86_OBJDIR" "$X86_LIBDIR" "$X86_CAIRO_DIR"

# ── 2a. Thin Wireshark.app universal dylibs to x86_64 ────────────
# Include glib and xxhash from Wireshark.app (also universal) for self-containment
echo "Preparing x86_64 Wireshark dylibs from Wireshark.app..."
for lib in libwireshark.19.dylib libwsutil.17.dylib libwiretap.16.dylib \
           libglib-2.0.0.dylib libxxhash.0.8.3.dylib; do
    base="${lib%.dylib}"
    lipo -thin x86_64 "$WS_APP_FWKS/$lib" -output "$X86_LIBDIR/$lib"
    ok "$lib (x86_64 slice)"
done

# ── 2b. Thin Cairo static libs to x86_64 ─────────────────────────
echo "Preparing x86_64 Cairo static libs..."
for entry in "${CAIRO_DEPS[@]}"; do
    dep="${entry%%:*}"; lib="${entry##*:}"
    lipo -thin x86_64 "$CAIRO_FAT_DIR/opt/$dep/lib/$lib" -output "$X86_CAIRO_DIR/$lib"
    ok "$lib (x86_64)"
done

# ── 2c. Extract compile flags from cmake arm64 build ─────────────
FLAGS_MAKE="$PDIR/flags.make"
[ -f "$FLAGS_MAKE" ] || fail "cmake flags.make not found at $FLAGS_MAKE"

# Helper: strip arm64-only flags, replace arch
strip_arm64_flags() {
    sed 's/-arch arm64/-arch x86_64/g' | sed 's/-mbranch-protection=standard//g'
}

# flags.make uses make-escaped quotes (\" → "); strip backslashes before passing to clang directly
C_DEFINES=$(  sed -n 's/^C_DEFINES = //p'   "$FLAGS_MAKE" | sed "s/\\\\\"/\"/g")
C_FLAGS_X86=$(sed -n 's/^C_FLAGS = //p'     "$FLAGS_MAKE" | strip_arm64_flags)
C_INC=$(      sed -n 's/^C_INCLUDES = //p'  "$FLAGS_MAKE")

CXX_DEFINES=$(  sed -n 's/^CXX_DEFINES = //p'  "$FLAGS_MAKE" | sed "s/\\\\\"/\"/g")
CXX_FLAGS_X86=$(sed -n 's/^CXX_FLAGS = //p'    "$FLAGS_MAKE" | strip_arm64_flags)
CXX_INC=$(      sed -n 's/^CXX_INCLUDES = //p' "$FLAGS_MAKE")

SDK=$(xcrun --sdk macosx --show-sdk-path)
ok "Compile flags extracted (arch swapped arm64 → x86_64)"

# ── 2d. Compile C sources for x86_64 ─────────────────────────────
echo "Compiling C sources..."
C_SOURCES=(reporter_plugin.c packet_collector.c wifi_collector.c
           report_renderer.c pdf_export.c config_reader.c)
for src in "${C_SOURCES[@]}"; do
    # shellcheck disable=SC2086
    clang -arch x86_64 -isysroot "$SDK" -mmacosx-version-min=$MACOS_MIN \
        $C_DEFINES $C_FLAGS_X86 $C_INC \
        -c "$SRC_DIR/$src" -o "$X86_OBJDIR/${src%.c}.c.o"
    ok "$src"
done

# Generated plugin.c (cmake registration entry point)
GEN_PLUGIN_C="$PLUGIN_BUILD_DIR/plugin.c"
[ -f "$GEN_PLUGIN_C" ] || fail "Generated plugin.c not found at $GEN_PLUGIN_C"
# shellcheck disable=SC2086
clang -arch x86_64 -isysroot "$SDK" -mmacosx-version-min=$MACOS_MIN \
    $C_DEFINES $C_FLAGS_X86 $C_INC \
    -c "$GEN_PLUGIN_C" -o "$X86_OBJDIR/plugin.c.o"
ok "plugin.c (generated by cmake)"

# ── 2e. Compile C++ sources for x86_64 ───────────────────────────
echo "Compiling C++ sources..."
for src in pro_window.cpp ui_bridge.cpp; do
    # shellcheck disable=SC2086
    clang++ -arch x86_64 -isysroot "$SDK" -mmacosx-version-min=$MACOS_MIN \
        $CXX_DEFINES $CXX_FLAGS_X86 $CXX_INC \
        -c "$SRC_DIR/$src" -o "$X86_OBJDIR/${src%.cpp}.cpp.o"
    ok "$src"
done

# Qt automoc — mocs_compilation.cpp includes all moc_*.cpp files
MOCS_CPP="$AUTOGEN_DIR/mocs_compilation.cpp"
if [ -f "$MOCS_CPP" ]; then
    AUTOGEN_INC="$AUTOGEN_DIR/include"
    # shellcheck disable=SC2086
    clang++ -arch x86_64 -isysroot "$SDK" -mmacosx-version-min=$MACOS_MIN \
        $CXX_DEFINES $CXX_FLAGS_X86 $CXX_INC \
        -I"$AUTOGEN_INC" \
        -c "$MOCS_CPP" -o "$X86_OBJDIR/mocs_compilation.cpp.o"
    ok "mocs_compilation.cpp (Qt automoc)"
else
    warn "mocs_compilation.cpp not found — Qt signals/slots may be incomplete in x86_64"
fi

# ── 2f. Link x86_64 plugin bundle ────────────────────────────────
echo "Linking x86_64 plugin..."
ALL_X86_OBJS=("$X86_OBJDIR"/*.o)

# Link flags match cmake's generated link.txt (with arch swap):
# - Use -bundle (Wireshark plugins are loaded via dlopen as Mach-O bundles)
# - Strip -mbranch-protection=standard (arm64-only)
# - Qt frameworks linked by full path (universal, works for both arches)
clang++ \
    -arch x86_64 \
    -isysroot "$SDK" \
    -mmacosx-version-min=$MACOS_MIN \
    -bundle \
    -Wl,-headerpad_max_install_names \
    "${ALL_X86_OBJS[@]}"                        \
    "$X86_LIBDIR/libwireshark.19.dylib"         \
    "$X86_LIBDIR/libwiretap.16.dylib"           \
    "$X86_LIBDIR/libwsutil.17.dylib"            \
    "$X86_LIBDIR/libglib-2.0.0.dylib"           \
    "$X86_LIBDIR/libxxhash.0.8.3.dylib"         \
    "$X86_CAIRO_DIR/libcairo.a"                 \
    "$X86_CAIRO_DIR/libpixman-1.a"              \
    "$X86_CAIRO_DIR/libpng.a"                   \
    "$X86_CAIRO_DIR/libfreetype.a"              \
    "$X86_CAIRO_DIR/libfontconfig.a"            \
    "$X86_CAIRO_DIR/libintl.a"                  \
    "$QT_PATH/lib/QtWidgets.framework/Versions/A/QtWidgets" \
    "$QT_PATH/lib/QtGui.framework/Versions/A/QtGui"         \
    "$QT_PATH/lib/QtCore.framework/Versions/A/QtCore"       \
    -framework AppKit                            \
    -framework CoreText                          \
    -framework CoreGraphics                      \
    -framework CoreFoundation                    \
    -framework ImageIO                           \
    -framework OpenGL                            \
    -framework Metal                             \
    -framework IOKit                             \
    -framework DiskArbitration                   \
    -framework UniformTypeIdentifiers            \
    -lz -lbz2 -liconv -lexpat                   \
    -Wl,-rpath,@executable_path/../Frameworks    \
    -Wl,-rpath,@loader_path                      \
    -Wl,-rpath,@loader_path/..                   \
    -Wl,-rpath,@loader_path/../..                \
    -Wl,-rpath,@loader_path/../../../..          \
    -o "$X86_SO"

lipo -info "$X86_SO" | grep -q "x86_64" || fail "x86_64 .so not produced correctly"
ok "x86_64 plugin: $X86_SO"

# ─────────────────────────────────────────────────────────────────
# Phase 3 — lipo: merge arm64 + x86_64 → universal
# ─────────────────────────────────────────────────────────────────
header "Phase 3: lipo → universal binary"

INSTALLER_DIR="$PROJECT_DIR/installers/macos"
mkdir -p "$INSTALLER_DIR"
UNIVERSAL_SO="$INSTALLER_DIR/$PLUGIN_NAME.so"

lipo -create "$ARM64_SO" "$X86_SO" -output "$UNIVERSAL_SO"

ARCH_INFO=$(lipo -info "$UNIVERSAL_SO" 2>&1)
if echo "$ARCH_INFO" | grep -q "arm64" && echo "$ARCH_INFO" | grep -q "x86_64"; then
    ok "Universal binary verified: $ARCH_INFO"
else
    fail "Expected fat binary — got: $ARCH_INFO"
fi

# ── Verify no Homebrew paths leaked into dylib references ─────────
echo ""
echo "Dynamic library references:"
LINKED=$(otool -L "$UNIVERSAL_SO" 2>/dev/null | tail -n +2)
echo "$LINKED" | sed 's/^/  /'

if echo "$LINKED" | grep -qE "/opt/homebrew|/usr/local/opt"; then
    warn "Homebrew path found — Cairo may not be fully static, check link flags"
else
    ok "No Homebrew runtime paths (Cairo statically embedded)"
fi
if echo "$LINKED" | grep -qE "@rpath/libwireshark|@rpath/libwsutil|@rpath/libwiretap"; then
    ok "Wireshark libs via @rpath (resolved at runtime by Wireshark.app)"
fi

FILE_SIZE=$(du -sh "$UNIVERSAL_SO" | awk '{print $1}')

echo ""
echo "======================================================"
echo -e " ${GREEN}Build complete!${NC}"
echo "======================================================"
echo "  Output:  $UNIVERSAL_SO  ($FILE_SIZE)"
echo ""
echo "  Verify:  lipo -info $UNIVERSAL_SO"
echo "           otool -L   $UNIVERSAL_SO"
echo ""
echo "  Install: mkdir -p ~/.local/lib/wireshark/plugins/4-6/epan/"
echo "           cp $UNIVERSAL_SO ~/.local/lib/wireshark/plugins/4-6/epan/"
echo "           Restart Wireshark → Tools → PacketReporter Pro"
echo ""
