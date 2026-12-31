#!/usr/bin/env bash
# Build the CLIProxyAPI plugin (c-shared) from Git Bash / WSL / macOS.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
mkdir -p out

case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) ext="dll" ;;
  Darwin) ext="dylib" ;;
  *) ext="so" ;;
esac

CGO_ENABLED=1 go build -buildmode=c-shared -o "out/cpa-aiwork.$ext" ./cmd/cpa-aiwork
echo "built out/cpa-aiwork.$ext"
