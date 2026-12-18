#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
version="${VERSION:-dev}"
mkdir -p dist
for arch in amd64 arm64; do
  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -ldflags "-s -w -X main.version=$version" -o "dist/ngm-linux-$arch" ./cmd/ngm
done
(cd dist && sha256sum ngm-linux-amd64 ngm-linux-arm64 > SHA256SUMS)
