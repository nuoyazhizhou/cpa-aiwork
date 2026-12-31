#!/usr/bin/env bash
# Install the built cpa-aiwork plugin library into a CLIProxyAPI core
# directory (Linux/macOS/Git Bash equivalent of scripts/install.ps1).
#
# Usage:
#   scripts/install.sh /path/to/core            # core dir containing plugins/
#   scripts/install.sh /path/to/core out/cpa-aiwork.so
#
# The host discovers plugins as plugins/<goos>/<goarch>/cpa-aiwork.<ext>
# (extension: .dll on Windows, .dylib on macOS, .so elsewhere). Restart the
# core, or change config.yaml to trigger a hot reload, after installing.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
version="$(tr -d '[:space:]' < "$root/internal/aiwork/VERSION")"

core_dir="${1:-}"
lib="${2:-}"
if [ -z "$core_dir" ]; then
  echo "usage: scripts/install.sh <core-dir> [library]" >&2
  exit 1
fi

case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) goos="windows"; ext="dll" ;;
  Darwin)               goos="darwin";  ext="dylib" ;;
  *)                    goos="linux";   ext="so" ;;
esac
case "$(uname -m)" in
  x86_64|amd64)  goarch="amd64" ;;
  aarch64|arm64) goarch="arm64" ;;
  *) goarch="$(uname -m)" ;;
esac

if [ -z "$lib" ]; then
  lib="$root/out/cpa-aiwork.$ext"
fi
if [ ! -f "$lib" ]; then
  echo "library not found: $lib (run scripts/build.sh first)" >&2
  exit 1
fi

plugin_dir="$core_dir/plugins/$goos/$goarch"
mkdir -p "$plugin_dir"

target="$plugin_dir/cpa-aiwork-v$version.$ext"
if [ -f "$target" ]; then
  cp "$target" "$target.bak-$(date +%Y%m%d-%H%M%S)"
fi
cp "$lib" "$target"

echo "installed $(basename "$target") -> $plugin_dir"
echo
echo "Next: ensure plugins.configs.cpa-aiwork.enabled is true in"
echo "  $core_dir/config.yaml"
echo "then restart the core (or trigger a config hot reload) and check"
echo "  GET /v0/management/plugins"
