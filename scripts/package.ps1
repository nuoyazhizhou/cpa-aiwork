# Package the built plugin DLL into the plugin-store release layout:
#   cpa-aiwork_<version>_<goos>_<goarch>.zip  (library at zip root)
#   checksums.txt                             (sha256 per zip)
#
# Usage:
#   powershell -ExecutionPolicy Bypass -File scripts\package.ps1
#
# Output goes to dist\.

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$version = (Get-Content (Join-Path $root "internal\aiwork\VERSION") -Raw).Trim()
$lib = Join-Path $root "out\cpa-aiwork.dll"
if (-not (Test-Path $lib)) {
    Write-Error "built DLL not found at $lib; run scripts\build.ps1 first"
    exit 1
}

$zipName = "cpa-aiwork_${version}_windows_amd64.zip"
New-Item -ItemType Directory -Force -Path dist, pkg | Out-Null

# Stage the library at the zip root (plugin stores require no subdirectories).
Copy-Item $lib (Join-Path $root "pkg\cpa-aiwork.dll") -Force
$zipPath = Join-Path $root $zipName
if (Test-Path $zipPath) { Remove-Item $zipPath -Force }
Compress-Archive -Path (Join-Path $root "pkg\cpa-aiwork.dll") -DestinationPath $zipPath

$hash = (Get-FileHash $zipPath -Algorithm SHA256).Hash.ToLower()
$entry = "$hash  $zipName"
$csPath = Join-Path $root "dist\checksums.txt"
$existing = @(Get-Content $csPath -ErrorAction SilentlyContinue | Where-Object { $_ -notmatch [regex]::Escape($zipName) })
($existing + $entry) | Set-Content -Path $csPath -Encoding ascii

Write-Host "packaged $zipName"
Get-Content $csPath
