# Build the CLIProxyAPI plugin (c-shared) on Windows PowerShell.
#
# Usage:
#   powershell -ExecutionPolicy Bypass -File scripts\build.ps1
#
# Requires a C toolchain on PATH (mingw-w64 gcc). In PowerShell an inline
# variable assignment cannot prefix a command the way bash does; set
# $env:CGO_ENABLED first (this script does it for you).

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

New-Item -ItemType Directory -Force -Path out | Out-Null
$env:CGO_ENABLED = "1"
if ($env:CC -eq $null -or $env:CC -eq "") { $env:CC = "gcc" }

$ext = "so"
if ($env:OS -eq "Windows_NT") { $ext = "dll" }
$target = "out/cpa-aiwork.$ext"

go build -buildmode=c-shared -o $target ./cmd/cpa-aiwork
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "built $target"
Get-ChildItem out | Format-Table Name, Length -AutoSize
