#!/usr/bin/env bash
set -u
# Read-only node checks. It never stops, restarts or reconfigures services.
fail=0
check() {
  if "$@"; then echo "✅ $*"; else echo "❌ $*"; fail=1; fi
}
echo "RMD node read-only test"
echo "Host: $(hostname) | Kernel: $(uname -srm)"
if ! command -v ss >/dev/null 2>&1; then
  echo "❌ ss not found; cannot check listening ports"
  exit 1
fi
for port in 53 80 443; do
  if ss -lntup 2>/dev/null | grep -Eq "[:.]${port}[[:space:]]"; then
    echo "✅ port ${port} is listening"
  else
    echo "❌ port ${port} is not listening"
    fail=1
  fi
done
if command -v systemctl >/dev/null 2>&1; then
  systemctl list-units --type=service --all --no-legend 2>/dev/null \
    | grep -Ei 'rmd|whiteprivate' || echo "⚠️ RMD systemd unit not found"
fi
if [ "${1:-}" != "" ]; then
  case "$1" in
    *[!0-9.]*|.*|*.|*..*)
      echo "❌ invalid node IP: $1"; fail=1 ;;
    *)
      if command -v dig >/dev/null 2>&1; then
        if dig +time=3 +tries=1 "@$1" example.com A | grep -q 'status: NOERROR'; then
          echo "✅ DNS answer from $1"
        else
          echo "❌ no valid DNS answer from $1"; fail=1
        fi
      else
        echo "⚠️ dig not found; DNS check skipped"
      fi
      ;;
  esac
fi
echo "Manual checks: panel shows node online; a gaming domain resolves to the node IP; login/lobby works; downloads stay direct; usage increases in panel."
exit "$fail"
