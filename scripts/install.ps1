# Install the built cpa-aiwork plugin DLL into a CLIProxyAPI / EasyCLIProxyAPI
# core directory.
#
# Usage (PowerShell):
#   powershell -ExecutionPolicy Bypass -File scripts\install.ps1 `
#       -CoreDir "C:\tools\EasyCLIProxyAPI-v0.3.161-Windows-amd64\cpa-core"
#
# The host discovers plugins as <id>-v<version>.dll under
# plugins\<os>\<arch>\ (Windows: plugins\windows\amd64\). The running core
# hot-reloads after config.yaml changes; otherwise restart the core.
#
# After copying, enable the plugin in config.yaml (or through the management
# API) under plugins.configs.cpa-aiwork:
#
#   plugins:
#     configs:
#       cpa-aiwork:
#         enabled: true
#         auto_checkin_enabled: true
#         auto_checkin_time: "09:00"
#         checkin_transport: "http"
#         max_concurrency: 3

param(
    [string]$CoreDir = "C:\tools\EasyCLIProxyAPI-v0.3.161-Windows-amd64\cpa-core",
    [string]$Dll = "",
    [switch]$NoBackup
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$version = (Get-Content (Join-Path $root "internal\aiwork\VERSION") -Raw).Trim()
if ($Dll -eq "") { $Dll = Join-Path $root "out\cpa-aiwork.dll" }

if (-not (Test-Path $Dll)) {
    Write-Error "built DLL not found at $Dll; run scripts\build.ps1 first"
    exit 1
}
if (-not (Test-Path $CoreDir)) {
    Write-Error "core directory not found: $CoreDir"
    exit 1
}

$pluginDir = Join-Path $CoreDir "plugins\windows\amd64"
New-Item -ItemType Directory -Force -Path $pluginDir | Out-Null
$target = Join-Path $pluginDir ("cpa-aiwork-v" + $version + ".dll")

if ((Test-Path $target) -and (-not $NoBackup)) {
    $stamp = Get-Date -Format "yyyyMMdd-HHmmss"
    Copy-Item $target ($target + ".bak-" + $stamp) -Force
}
Copy-Item $Dll $target -Force

Write-Host "installed $(Split-Path -Leaf $target) -> $pluginDir"
Get-Item $target | Format-List FullName, Length, LastWriteTime
Write-Host ""
Write-Host "Next: ensure plugins.configs.cpa-aiwork.enabled is true in"
Write-Host "  $CoreDir\config.yaml"
Write-Host "(or PUT /v0/management/plugins/cpa-aiwork/config), then check"
Write-Host "  GET http://127.0.0.1:8317/v0/management/plugins"
