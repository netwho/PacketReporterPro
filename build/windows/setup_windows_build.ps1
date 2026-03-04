# setup_windows_build.ps1 — One-time setup for building PacketReporter Pro on Windows
#
# Prerequisites (install manually before running this script):
#   1. Visual Studio 2022 (Community/Pro) with "Desktop development with C++" workload
#   2. Git for Windows: https://git-scm.com/download/win
#   3. CMake: https://cmake.org/download/  (or via VS installer)
#   4. Qt6 for MSVC: https://www.qt.io/download-qt-installer
#      Install to C:\Qt, select the "MSVC 2022 64-bit" component
#
# This script will:
#   - Install vcpkg and the required C libraries (cairo, glib)
#   - Clone the Wireshark 4.6.3 source

param(
    [string]$WiresharkDir = "C:\wireshark-4.6.3",
    [string]$VcpkgDir = "C:\vcpkg"
)

$ErrorActionPreference = "Stop"

Write-Host "============================================" -ForegroundColor Cyan
Write-Host "PacketReporter Pro — Windows Build Setup"
Write-Host "============================================"
Write-Host ""

# ── Check Git ────────────────────────────────────────────────────

if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    Write-Host "ERROR: git not found. Install Git for Windows first." -ForegroundColor Red
    exit 1
}
Write-Host "[OK] Git found" -ForegroundColor Green

# ── Check CMake ──────────────────────────────────────────────────

if (-not (Get-Command cmake -ErrorAction SilentlyContinue)) {
    Write-Host "ERROR: cmake not found. Install CMake or enable it in Visual Studio." -ForegroundColor Red
    exit 1
}
Write-Host "[OK] CMake found" -ForegroundColor Green

# ── vcpkg ────────────────────────────────────────────────────────

Write-Host ""
if (Test-Path (Join-Path $VcpkgDir "vcpkg.exe")) {
    Write-Host "[OK] vcpkg found at $VcpkgDir" -ForegroundColor Green
} else {
    Write-Host "Installing vcpkg to $VcpkgDir..."
    git clone https://github.com/microsoft/vcpkg.git $VcpkgDir
    Push-Location $VcpkgDir
    .\bootstrap-vcpkg.bat
    Pop-Location
    Write-Host "[OK] vcpkg installed" -ForegroundColor Green
}

Write-Host "Installing cairo and glib via vcpkg (this may take a while)..."
& "$VcpkgDir\vcpkg.exe" install cairo:x64-windows glib:x64-windows
Write-Host "[OK] cairo and glib installed" -ForegroundColor Green

# ── Wireshark source ─────────────────────────────────────────────

Write-Host ""
if (Test-Path (Join-Path $WiresharkDir "CMakeLists.txt")) {
    Write-Host "[OK] Wireshark source found at $WiresharkDir" -ForegroundColor Green
} else {
    Write-Host "Cloning Wireshark v4.6.3 (this may take a while)..."
    git clone --depth 1 --branch v4.6.3 `
        https://gitlab.com/wireshark/wireshark.git $WiresharkDir
    Write-Host "[OK] Wireshark source cloned" -ForegroundColor Green
}

# ── Summary ──────────────────────────────────────────────────────

Write-Host ""
Write-Host "============================================" -ForegroundColor Cyan
Write-Host "Setup Complete!"
Write-Host "============================================"
Write-Host ""
Write-Host "  Wireshark source: $WiresharkDir"
Write-Host "  vcpkg:            $VcpkgDir"
Write-Host ""
Write-Host "Make sure Qt6 (MSVC 2022 64-bit) is installed at C:\Qt"
Write-Host ""
Write-Host "Next: run .\build_plugin.ps1 to compile the plugin."
Write-Host ""
