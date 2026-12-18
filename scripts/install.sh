#!/usr/bin/env bash
set -euo pipefail
[[ "$(uname -s)" == Linux ]] || { echo 'Only Linux is supported.' >&2; exit 1; }
[[ "${EUID}" -eq 0 ]] || { echo 'Run this script with sudo/root.' >&2; exit 1; }
case "$(uname -m)" in
  x86_64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) echo 'Supported architectures: x86_64 / aarch64.' >&2; exit 1 ;;
esac
repo_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
binary="${1:-$repo_dir/dist/ngm-linux-$arch}"
[[ -f "$binary" ]] || { echo "Binary not found: $binary. Run scripts/build.sh or provide a binary path." >&2; exit 1; }
[[ ! -L /usr/local/bin/ngm ]] || { echo 'Refusing to overwrite a symlink: /usr/local/bin/ngm' >&2; exit 1; }
install -d -m 0755 /usr/local/bin
install -m 0755 -- "$binary" /usr/local/bin/ngm
printf '%s\n' 'Installed /usr/local/bin/ngm' 'Next: sudo ngm web' 'Use the Web console to initialize Nginx and configure DNS, or run: sudo ngm help'
