#!/usr/bin/env bash
# ==============================================================================
# WhitePrivateDns SSL Certificate Issuer (Powered by ACME & Let's Encrypt / ZeroSSL)
# ==============================================================================

set -e
# Round 9: key material must never be created world-readable
# under a permissive umask and only chmod'ed at the end.
umask 077

DOMAIN="$1"
EMAIL="${2:-admin@$DOMAIN}"
DEST_DIR="${3:-/opt/whiteprivatedns/certs}"

if [ -z "$DOMAIN" ]; then
    echo "Usage: $0 <domain> [email] [dest_dir]"
    exit 1
fi
case "$DOMAIN" in
    *[!a-zA-Z0-9.-]*|.*|*.|*..*|-*|"")
        echo "Error: '$DOMAIN' is not a bare hostname." >&2; exit 1 ;;
    *.*) : ;;
    *) echo "Error: '$DOMAIN' is not a bare hostname." >&2; exit 1 ;;
esac
case "$EMAIL" in
    *[!A-Za-z0-9@._%+-]*|*@*@*|"")
        echo "Error: invalid email." >&2; exit 1 ;;
esac
case "$DEST_DIR" in
    /*) : ;;
    *) echo "Error: dest_dir must be an absolute path." >&2; exit 1 ;;
esac
[ -L "$DEST_DIR" ] && { echo "Error: dest_dir is a symlink; refusing." >&2; exit 1; }

echo "======================================================"
echo " Requesting Let's Encrypt SSL Certificate for: $DOMAIN"
echo "======================================================"

if [ ! -d "$DEST_DIR" ]; then
  mkdir -p "$DEST_DIR"
  # Only a directory we just created gets tightened
  # (round 13): an operator-supplied existing DEST_DIR
  # (e.g. /etc/ssl) must not be chmod 700'd.
  chmod 700 "$DEST_DIR" 2>/dev/null || true
elif [ "$DEST_DIR" = "/opt/whiteprivatedns/certs" ]; then
  chmod 700 "$DEST_DIR" 2>/dev/null || true
fi 2>/dev/null || true
# Pre-tighten an existing key BEFORE acme.sh overwrites it
# (round 9): --install-cert into a 0644 key.pem left the new
# private key world-readable until the final chmod. A planted
# symlink key/cert is refused outright.
for _f in "$DEST_DIR/key.pem" "$DEST_DIR/cert.pem"; do
    if [ -L "$_f" ]; then
        echo "Error: $_f is a symlink; refusing." >&2; exit 1
    fi
done
[ -f "$DEST_DIR/key.pem" ] && chmod 600 "$DEST_DIR/key.pem"

# Install dependencies if needed
if ! command -v socat &> /dev/null; then
    echo "[SSL] Installing socat and curl..."
    if command -v apt-get &> /dev/null; then
        # Two statements rather than `update && install`. Chained with &&, a single stale
        # mirror entry makes apt-get update exit non-zero and the install is skipped
        # silently — the script then fails several steps later at the ACME challenge, with
        # no socat and no hint of why.
        apt-get update -y || true
        apt-get install -y socat curl || true
    elif command -v dnf &> /dev/null; then
        dnf install -y socat curl || true
    elif command -v yum &> /dev/null; then
        yum install -y socat curl || true
    elif command -v apk &> /dev/null; then
        apk add socat curl || true
    elif command -v pacman &> /dev/null; then
        pacman -Sy --noconfirm socat curl || true
    fi
fi

# Locate or install acme.sh client
if command -v acme.sh &> /dev/null; then
    ACME="acme.sh"
elif [ -f "$HOME/.acme.sh/acme.sh" ]; then
    ACME="$HOME/.acme.sh/acme.sh"
elif [ -f "/root/.acme.sh/acme.sh" ]; then
    ACME="/root/.acme.sh/acme.sh"
else
    # No curl|sh: an unverified remote script must not run as root.
    # The daemon issues its own certificate in-process; this legacy
    # helper only runs with an acme.sh the operator installed and
    # verified themselves.
    echo "Error: acme.sh not found. Install it from a verified source first, or let the daemon issue its own certificate." >&2
    exit 1
fi

# Set default CA to Let's Encrypt
$ACME --set-default-ca --server letsencrypt || true
# Round 9: EMAIL was validated but never used. Register/update
# the ACME account with it so expiry notices reach the operator;
# failure is reported, not silently swallowed.
if ! $ACME --register-account -m "$EMAIL" --server letsencrypt; then
    echo "[SSL] Warning: could not register/update the ACME account email ($EMAIL); issuance continues." >&2
fi

echo "[SSL] Issuing certificate for $DOMAIN via standalone HTTP-01 (port 80)..."
# NOTE: Let's Encrypt always validates HTTP-01 on port 80. Ports 80/443 are
# normally occupied by the WhitePrivateDns SNI proxy, so stop the service for the
# duration of the challenge and start it again right after (post-hook).
#
# The post-hook is not enough on its own. acme.sh only runs it after a successful
# issuance, so a wrong domain, a closed port 80 or a rate limit leaves the service
# stopped — every subscriber loses DNS because a certificate request failed. With
# `set -e` the script would exit right there and never restart anything. The trap
# restarts whatever the pre-hook stopped, whichever way this script ends.
# Round 10: acme.sh PERSISTS these hooks and replays them at
# every cron renewal, so they must decide from the service state
# AT RUN TIME, not from a WAS_ACTIVE sampled once at issuance.
# Baked-in hooks started a deliberately stopped service at
# renewal (or never stopped a running one, so standalone renewal
# died on the occupied port 80). The pre-hook records "we stopped
# it" in a marker inside the root-only dest dir; the post-hook
# restarts only when that marker is present and fresh. A second
# pre-hook in the same run (standalone fails, ALPN retries) sees
# the service already stopped BY US and must keep the marker; a
# stale marker from a crashed run is dropped instead of
# resurrecting a service the operator stopped since.
HOOK_MARKER="$DEST_DIR/.ssl-hook-stopped-service"
case "$HOOK_MARKER" in
    *[!A-Za-z0-9/._-]*)
        echo "Error: dest_dir contains characters unsafe for stored ACME hooks." >&2; exit 1 ;;
esac
PRE_HOOK="if systemctl is-active --quiet whiteprivatedns 2>/dev/null; then rm -f $HOOK_MARKER; date +%s > $HOOK_MARKER; systemctl stop whiteprivatedns || true; elif [ -f $HOOK_MARKER ]; then _m=\$(cat $HOOK_MARKER 2>/dev/null); case \$_m in ''|*[!0-9]*) rm -f $HOOK_MARKER ;; *) [ \$(( \$(date +%s) - _m )) -gt 3600 ] && rm -f $HOOK_MARKER ;; esac; fi; true"
POST_HOOK="if [ -f $HOOK_MARKER ]; then _m=\$(cat $HOOK_MARKER 2>/dev/null); rm -f $HOOK_MARKER; case \$_m in ''|*[!0-9]*) : ;; *) [ \$(( \$(date +%s) - _m )) -le 3600 ] && systemctl start whiteprivatedns || true ;; esac; fi; true"
RELOAD_CMD="if systemctl is-active --quiet whiteprivatedns 2>/dev/null; then systemctl restart whiteprivatedns || true; fi; true"
restore_service() {
    # Same marker contract for THIS run's exit trap: restart
    # only a service the pre-hook actually stopped.
    if [ -f "$HOOK_MARKER" ] && command -v systemctl >/dev/null 2>&1; then
        rm -f "$HOOK_MARKER"
        systemctl start whiteprivatedns >/dev/null 2>&1 || true
    fi
}
# Round 13: Ctrl+C / SIGTERM mid-issuance must also put
# the service back; cleanup is idempotent via SERVICE_STOPPED.
trap restore_service EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# No --force on purpose. A valid, not-near-expiry certificate makes --issue a
# no-op ("Skip. So next time use --force"), which is exactly what a re-run of
# the installer or a daemon-startup retry wants; --force would burn one of
# Let's Encrypt's five duplicate-certificate slots per name per week every
# single time.
$ACME --issue -d "$DOMAIN" --standalone \
    --pre-hook "$PRE_HOOK" \
    --post-hook "$POST_HOOK" || \
$ACME --issue -d "$DOMAIN" --alpn \
    --pre-hook "$PRE_HOOK" \
    --post-hook "$POST_HOOK"

echo "[SSL] Installing certificate to $DEST_DIR..."
# cert.pem holds the full chain, and --cert-file is deliberately absent. Both used to be
# pointed at the same path, which worked only because acme.sh happens to copy the leaf
# before the chain: the last writer won. Asking for the chain alone says what is wanted
# instead of relying on that order, and Go's tls.LoadX509KeyPair reads a fullchain file
# happily. A leaf without its intermediate is the classic "works in curl, fails on
# Android" certificate.
$ACME --install-cert -d "$DOMAIN" \
    --key-file "$DEST_DIR/key.pem" \
    --fullchain-file "$DEST_DIR/cert.pem" \
    --reloadcmd "$RELOAD_CMD"

chmod 600 "$DEST_DIR/key.pem"
chmod 644 "$DEST_DIR/cert.pem"

echo "======================================================"
echo " ✓ SSL Certificate successfully installed for $DOMAIN"
echo "======================================================"
