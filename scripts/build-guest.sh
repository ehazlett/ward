#!/bin/bash
# Builds the client for Linux VMs, which needs Go: ward-linux-arm64 and ward-linux-amd64, static, in OUT (.build/guest).
#
#   scripts/build-guest.sh [OUT]
#
# WARD_VERSION is what they say they are.
set -euo pipefail
cd "$(dirname "$0")/.."
command -v go >/dev/null || { echo "build-guest: Go is needed for this: https://go.dev/dl" >&2; exit 1; }
out=${1:-.build/guest}
mkdir -p "$out"
out=$(cd "$out" && pwd)
version="built from source"
[ -z "${WARD_VERSION:-}" ] || version="$WARD_VERSION ($(git rev-parse --short HEAD))"
for arch in arm64 amd64; do
  (cd guest && CGO_ENABLED=0 GOOS=linux GOARCH=$arch GOTOOLCHAIN=local go build -trimpath -buildvcs=false -ldflags "-s -w -X 'main.version=$version'" -o "$out/ward-linux-$arch" .)
  echo "$out/ward-linux-$arch"
done
