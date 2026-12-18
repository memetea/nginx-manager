#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
go_bin="${GO:-go}"
if ! command -v "$go_bin" >/dev/null 2>&1; then
  # sudo commonly removes /usr/local/go/bin from PATH.
  if [[ "$go_bin" == go && -x /usr/local/go/bin/go ]]; then
    go_bin=/usr/local/go/bin/go
  else
    printf '%s\n' \
      "Go compiler not found: $go_bin" \
      'Source builds require Go 1.26 or newer. Running a prebuilt ngm binary does not require Go.' \
      'If Go is installed, build without sudo or run: make build GO=/usr/local/go/bin/go' \
      'Installation instructions: https://go.dev/doc/install' >&2
    exit 1
  fi
fi
"$go_bin" version
version="${VERSION:-dev}"
mkdir -p dist
for arch in amd64 arm64; do
  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" "$go_bin" build -trimpath -ldflags "-s -w -X main.version=$version" -o "dist/ngm-linux-$arch" ./cmd/ngm
done
(cd dist && sha256sum ngm-linux-amd64 ngm-linux-arm64 > SHA256SUMS)
