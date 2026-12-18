#!/usr/bin/env bash
set -euo pipefail
[[ "$(uname -s)" == Linux ]] || { echo 'Only Linux is supported.' >&2; exit 1; }
prefix="${PREFIX:-/usr/local}"
destdir="${DESTDIR:-}"
[[ "$prefix" == /* ]] || { echo 'PREFIX must be an absolute path.' >&2; exit 1; }
[[ -z "$destdir" || "$destdir" == /* ]] || { echo 'DESTDIR must be an absolute path.' >&2; exit 1; }
if [[ "$EUID" -ne 0 && "$prefix" == /usr/local && -z "$destdir" ]]; then
  echo 'Run make install with sudo, or set PREFIX to a writable directory.' >&2
  exit 1
fi
case "$(uname -m)" in
  x86_64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) echo 'Supported architectures: x86_64 / aarch64.' >&2; exit 1 ;;
esac
repo_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
binary="${1:-$repo_dir/dist/ngm-linux-$arch}"
[[ -f "$binary" ]] || { echo "Binary not found: $binary. Run make build or provide a binary path." >&2; exit 1; }
bindir="${destdir}${prefix%/}/bin"
target="$bindir/ngm"
[[ ! -L "$target" ]] || { echo "Refusing to overwrite a symlink: $target" >&2; exit 1; }
[[ ! -e "$target" || -f "$target" ]] || { echo "Not a regular file: $target" >&2; exit 1; }
install -d -m 0755 -- "$bindir"
install -m 0755 -- "$binary" "$target"
printf 'Installed %s\n' "$target"
if [[ -z "$destdir" ]]; then
  printf 'Next: sudo %s/bin/ngm web\n' "${prefix%/}"
fi
printf '%s\n' 'Use the Web console to initialize Nginx and configure DNS.'
