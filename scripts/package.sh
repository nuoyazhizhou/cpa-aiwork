#!/usr/bin/env bash
# Package a built plugin library into the plugin-store release layout:
#   cpa-aiwork_<version>_<goos>_<goarch>.zip  (library at zip root)
#   checksums.txt                             (sha256 per zip)
#
# Usage:
#   scripts/package.sh                       # current platform, from out/
#   GOOS=linux GOARCH=arm64 scripts/package.sh out/cpa-aiwork.so
#
# Requires the library to be built first (scripts/build.sh). Output goes to
# dist/. CGO cross builds need a matching C cross toolchain in $CC.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

version="$(tr -d '[:space:]' < internal/aiwork/VERSION)"

case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) def_os="windows"; def_ext="dll" ;;
  Darwin)               def_os="darwin";  def_ext="dylib" ;;
  *)                    def_os="linux";   def_ext="so" ;;
esac
def_arch="$(uname -m)"
case "$def_arch" in
  x86_64|amd64) def_arch="amd64" ;;
  aarch64|arm64) def_arch="arm64" ;;
esac

goos="${GOOS:-$def_os}"
goarch="${GOARCH:-$def_arch}"
ext="$def_ext"

lib="${1:-out/cpa-aiwork.$ext}"
if [ ! -f "$lib" ]; then
  echo "library not found: $lib (run scripts/build.sh first)" >&2
  exit 1
fi

zip_name="cpa-aiwork_${version}_${goos}_${goarch}.zip"
mkdir -p dist pkg
cp "$lib" "pkg/cpa-aiwork.$ext"
(cd pkg && zip -q "../$zip_name" "cpa-aiwork.$ext")

# One checksums.txt may accumulate entries across invocations for the same
# version (e.g. after cross-building into out/cpa-aiwork.<ext> per platform).
hash="$(sha256sum "$zip_name" | cut -d' ' -f1)"
touch dist/checksums.txt
if ! grep -q "  $zip_name$" dist/checksums.txt; then
  echo "$hash  $zip_name" >> dist/checksums.txt
fi

echo "packaged dist/$zip_name"
cat dist/checksums.txt
