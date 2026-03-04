# build_plugin.ps1 — Build PacketReporter Pro on Windows
# Requires: Visual Studio 2022, CMake, Qt6, vcpkg (for Cairo + GLib), Wireshark source
#
# Usage:
#   .\build_plugin.ps1 [-WiresharkDir C:\path\to\wireshark-4.6.3]
#
# Qt detection order:
#   1. Explicit -Qt6Dir parameter
#   2. Wireshark's existing CMake build cache (leverages the same Qt)
#   3. Auto-scan C:\Qt and D:\Qt for an msvc2022_64 build
#
# vcpkg at C:\vcpkg (for cairo, glib via: vcpkg install cairo:x64-windows glib:x64-windows)

param(
    [string]$WiresharkDir = "C:\wireshark-4.6.3",
    [string]$Qt6Dir = "",
    [string]$VcpkgDir = "C:\vcpkg"
)

$ErrorActionPreference = "Stop"

$ProjectDir = (Resolve-Path "$PSScriptRoot\..\..").Path
$SrcDir = Join-Path $ProjectDir "src"
$PluginName = "packetreporterpro"
$PluginSrcDir = "plugins\epan\$PluginName"
$BuildDir = Join-Path $WiresharkDir "build-reporter-pro"

Write-Host "============================================" -ForegroundColor Cyan
Write-Host "PacketReporter Pro — Windows Build"
Write-Host "============================================"

# ── Verify Wireshark source ──────────────────────────────────────

if (-not (Test-Path (Join-Path $WiresharkDir "CMakeLists.txt"))) {
    Write-Host "ERROR: Wireshark source not found at $WiresharkDir" -ForegroundColor Red
    Write-Host "Run setup_windows_build.ps1 first, or clone manually:"
    Write-Host "  git clone --depth 1 --branch v4.6.3 https://gitlab.com/wireshark/wireshark.git $WiresharkDir"
    exit 1
}

# ── Auto-detect Qt6 ─────────────────────────────────────────────
# Priority 1: explicit -Qt6Dir parameter (already set above)

# Priority 2: read Qt from an existing Wireshark CMake cache
if (-not $Qt6Dir -or -not (Test-Path $Qt6Dir)) {
    $cacheLocations = @(
        (Join-Path $WiresharkDir "build\CMakeCache.txt"),
        (Join-Path $WiresharkDir "build-x64\CMakeCache.txt"),
        (Join-Path $WiresharkDir "build-reporter-pro\CMakeCache.txt")
    )
    foreach ($cache in $cacheLocations) {
        if (Test-Path $cache) {
            $line = Select-String -Path $cache -Pattern '^CMAKE_PREFIX_PATH:' |
                    Select-Object -First 1
            if ($line) {
                $cached = ($line.Line -split '=', 2)[1].Trim()
                # CMAKE_PREFIX_PATH may be semicolon-separated; pick the entry containing Qt
                foreach ($entry in $cached -split ';') {
                    if ((Test-Path $entry) -and ($entry -match '[Qq]t')) {
                        $Qt6Dir = $entry
                        Write-Host "Qt6 found in Wireshark build cache: $Qt6Dir" -ForegroundColor Green
                        break
                    }
                }
            }
            if ($Qt6Dir -and (Test-Path $Qt6Dir)) { break }
        }
    }
}

# Priority 3: scan well-known installation directories (C:\Qt, D:\Qt)
if (-not $Qt6Dir -or -not (Test-Path $Qt6Dir)) {
    foreach ($QtBase in @("C:\Qt", "D:\Qt")) {
        if (-not (Test-Path $QtBase)) { continue }
        $QtVer = Get-ChildItem $QtBase -Directory |
            Where-Object { $_.Name -match '^\d+\.\d+' } |
            Sort-Object Name -Descending |
            Select-Object -First 1
        if ($QtVer) {
            foreach ($compiler in @("msvc2022_64", "msvc2019_64")) {
                $msvcDir = Join-Path $QtVer.FullName $compiler
                if (Test-Path $msvcDir) {
                    $Qt6Dir = $msvcDir
                    break
                }
            }
        }
        if ($Qt6Dir -and (Test-Path $Qt6Dir)) { break }
    }
}

if (-not $Qt6Dir -or -not (Test-Path $Qt6Dir)) {
    Write-Host "ERROR: Qt6 not found." -ForegroundColor Red
    Write-Host "Options:"
    Write-Host "  1. Pass -Qt6Dir explicitly"
    Write-Host "  2. Build Wireshark once so its cache records the Qt path"
    Write-Host "  3. Install Qt to C:\Qt or D:\Qt (msvc2022_64)"
    exit 1
}
Write-Host "Using Qt6: $Qt6Dir"

# ── vcpkg toolchain ──────────────────────────────────────────────

$VcpkgToolchain = Join-Path $VcpkgDir "scripts\buildsystems\vcpkg.cmake"
if (-not (Test-Path $VcpkgToolchain)) {
    Write-Host "WARNING: vcpkg not found at $VcpkgDir - Cairo/GLib must be findable via CMAKE_PREFIX_PATH" -ForegroundColor Yellow
    $VcpkgToolchain = ""
}

# ── Copy sources ─────────────────────────────────────────────────

$DestDir = Join-Path $WiresharkDir $PluginSrcDir
Write-Host "Syncing sources -> $DestDir"
New-Item -ItemType Directory -Force -Path $DestDir | Out-Null

Copy-Item "$SrcDir\*.c"   -Destination $DestDir -Force
Copy-Item "$SrcDir\*.cpp" -Destination $DestDir -Force
Copy-Item "$SrcDir\*.h"   -Destination $DestDir -Force
Copy-Item "$SrcDir\CMakeLists.txt" -Destination $DestDir -Force

Write-Host "Sources copied" -ForegroundColor Green

# ── Configure ────────────────────────────────────────────────────

New-Item -ItemType Directory -Force -Path $BuildDir | Out-Null
Push-Location $BuildDir

$cmakeArgs = @(
    "-DCMAKE_PREFIX_PATH=$Qt6Dir",
    "-DCUSTOM_PLUGIN_SRC_DIR=$PluginSrcDir",
    "-DENABLE_WERROR=OFF",
    "-DBUILD_wireshark=OFF",
    "-DUSE_qt6=ON"
)

if ($VcpkgToolchain) {
    $cmakeArgs += "-DCMAKE_TOOLCHAIN_FILE=$VcpkgToolchain"
    $cmakeArgs += "-DVCPKG_TARGET_TRIPLET=x64-windows"
}

$cmakeArgs += ".."

Write-Host "Configuring CMake..."
cmake @cmakeArgs
if ($LASTEXITCODE -ne 0) { Pop-Location; exit 1 }

# ── Build ────────────────────────────────────────────────────────

Write-Host ""
Write-Host "Building $PluginName..."
cmake --build . --target $PluginName --config RelWithDebInfo --parallel
if ($LASTEXITCODE -ne 0) { Pop-Location; exit 1 }

Pop-Location

# ── Locate output & install ──────────────────────────────────────

$PluginDll = Get-ChildItem -Path $BuildDir -Recurse -Filter "$PluginName.dll" |
    Select-Object -First 1

if ($PluginDll) {
    Write-Host ""
    Write-Host "Build successful!" -ForegroundColor Green
    Write-Host "Plugin: $($PluginDll.FullName)"

    $WsPluginDir = Join-Path $env:APPDATA "Wireshark\plugins\4.6\epan"
    New-Item -ItemType Directory -Force -Path $WsPluginDir | Out-Null
    Copy-Item $PluginDll.FullName -Destination $WsPluginDir -Force

    Write-Host ""
    Write-Host "Installed to:" -ForegroundColor Green
    Write-Host "  $WsPluginDir\$PluginName.dll"
    Write-Host ""
    Write-Host "Restart Wireshark to load the updated plugin."
} else {
    Write-Host "Build may have failed - $PluginName.dll not found" -ForegroundColor Red
    exit 1
}
