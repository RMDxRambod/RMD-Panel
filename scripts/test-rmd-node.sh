#!/usr/bin/env bash
set -u
# Read-only node checks. It never stops, restarts or reconfigures services.
fail=0
check() {
  if "$@"; then echo "✅ $*"; else echo "❌ $*"; fail=1; fi
}
echo "RMD node read-only test"
echo "Host: $(hostname) | Kernel: $(uname -srm)"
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
if command -v dig >/dev/null 2>&1 && [ "${1:-}" != "" ]; then
  dig +time=3 +tries=1 "@$1" example.com A
fi
echo "Manual checks: panel shows node online; a gaming domain resolves to the node IP; login/lobby works; downloads stay direct; usage increases in panel."
exit "$fail"
