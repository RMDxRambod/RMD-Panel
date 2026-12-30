#!/usr/bin/env bash
# ==============================================================================
# WhitePrivateDns — source or release installer
# A local build needs no artifact download; initial certificate issuance needs internet.
# Supported OS: Ubuntu 20.04+, Debian 11+, CentOS/RHEL/Alma/Rocky 8+
# ==============================================================================

set -e

# Terminal Colors & Styling
RED='\033[0;31m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
PURPLE='\033[0;35m'
BOLD='\033[1m'
NC='\033[0m'

# Keep non-interactive installs readable when TERM is unset.
clear 2>/dev/null || true
echo -e "${CYAN}${BOLD}WhitePrivateDns${NC}"
echo -e "${PURPLE}Online installer${NC}"
echo ""

if [ "$EUID" -ne 0 ]; then
    echo -e "${RED}[Error] Please run this installer as root (or use sudo).${NC}"
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_DIR="/opt/whiteprivatedns"

# fsync_archive <file> (round 18): fsync the archive file AND its
# parent directory, strictly. An archive that is only in the page
# cache is not a backup: a power cut after the source tree is
# deleted can resurrect a truncated (or missing) archive as the
# only copy of the old data. python3 when present, else GNU sync
# on the paths (syncfs); non-zero when durability cannot be
# proven, and callers must then delete nothing.
fsync_archive() {
    if command -v python3 >/dev/null 2>&1; then
        python3 -c 'import os,sys
for path in sys.argv[1:]:
    fd=os.open(path, os.O_RDONLY)
    try: os.fsync(fd)
    finally: os.close(fd)' "$1" "$(dirname "$1")" 2>/dev/null && return 0
    fi
    sync "$1" "$(dirname "$1")" 2>/dev/null
}
# pick_binary_download_dir (round 18): print a directory the
# downloaded binary can really be executed from, with room for
# it. /tmp is noexec on hardened hosts (the -version probe then
# dies as "wrong arch") and a small tmpfs on others (the download
# fills RAM / ENOSPC mid-transfer). Candidates in order: an
# explicit TMPDIR (operator's choice, accepted when usable),
# /tmp, /var/tmp, /root; a non-tmpfs directory is preferred over
# a tmpfs one. Usable = exists, writable, an exec probe really
# runs, and >=96MB free. Prints nothing and returns 1 when no
# candidate qualifies.
pick_binary_download_dir() {
    local cand probe free_kb fstype tmpfs_fallback=""
    for cand in ${TMPDIR:+"${TMPDIR}"} /tmp /var/tmp /root; do
        [ -d "${cand}" ] && [ -w "${cand}" ] || continue
        probe="$(mktemp "${cand}/.rmd-exec-probe.XXXXXX" 2>/dev/null || true)"
        [ -n "${probe}" ] || continue
        printf '#!/bin/sh\nexit 0\n' > "${probe}" 2>/dev/null || { rm -f "${probe}"; continue; }
        chmod 0700 "${probe}" 2>/dev/null || { rm -f "${probe}"; continue; }
        if ! "${probe}" >/dev/null 2>&1; then
            rm -f "${probe}"
            continue
        fi
        rm -f "${probe}"
        free_kb="$(df -Pk "${cand}" 2>/dev/null | awk 'NR==2 {print $4}')"
        case "${free_kb}" in
            ''|*[!0-9]*) : ;;
            *) [ "${free_kb}" -ge 98304 ] || continue ;;
        esac
        if [ -n "${TMPDIR:-}" ] && [ "${cand}" = "${TMPDIR}" ]; then
            printf '%s' "${cand}"
            return 0
        fi
        fstype="$(df -PT "${cand}" 2>/dev/null | awk 'NR==2 {print $2}')"
        if [ "${fstype}" = "tmpfs" ]; then
            [ -n "${tmpfs_fallback}" ] || tmpfs_fallback="${cand}"
            continue
        fi
        printf '%s' "${cand}"
        return 0
    done
    if [ -n "${tmpfs_fallback}" ]; then
        printf '%s' "${tmpfs_fallback}"
        return 0
    fi
    return 1
}
# old_binary_version <path> (round 18): the legacy binary is
# service-writable and untrusted; never execute it as root and
# never without a timeout (a hung or hostile old binary used to
# hang the migration holding the install lock, or run as root).
# Prints its first -version line, or nothing when it cannot be
# probed safely (no timeout/runuser/nobody, symlink, unreadable).
old_binary_version() {
    [ -f "$1" ] && [ ! -L "$1" ] && [ -x "$1" ] || return 0
    command -v timeout >/dev/null 2>&1 || return 0
    command -v runuser >/dev/null 2>&1 || return 0
    id nobody >/dev/null 2>&1 || return 0
    runuser -u nobody -- timeout 5 "$1" -version 2>/dev/null | head -n 1 || true
}

# secure_lock_open <fd> <path> [root|any]: open the lock file
# on <fd> without following a symlink and without truncating
# anything (round 15). The lock path is predictable in a
# world-writable /run/lock: a planted symlink used to redirect
# a root `exec 9>...` onto another file, and a swapped inode
# split the lock so two operations both believed they held it.
# `<>` never truncates; after opening, the fd must be the same
# regular-file inode the path names (not a link), owned by
# root/this user (policy root) and not group/other-writable.
# Returns non-zero on any doubt; callers must not continue
# without the lock.
secure_lock_open() {
    local _fd="$1" _path="$2" _policy="${3:-root}"
    case "${_fd}" in ''|*[!0-9]*) return 1 ;; esac
    mkdir -p "$(dirname "${_path}")" 2>/dev/null || return 1
    [ -L "${_path}" ] && return 2
    eval "exec ${_fd}<>\"\$2\"" || return 1
    local _fd_inode _path_inode _owner _mode _perm
    _fd_inode="$(stat -L -c %i "/proc/self/fd/${_fd}" 2>/dev/null || true)"
    _path_inode="$(stat -c %i "${_path}" 2>/dev/null || true)"
    _owner="$(stat -L -c %u "/proc/self/fd/${_fd}" 2>/dev/null || true)"
    _mode="$(stat -L -c %a "/proc/self/fd/${_fd}" 2>/dev/null || true)"
    if [ -L "${_path}" ] || [ ! -f "/proc/self/fd/${_fd}" ] \
        || [ -z "${_fd_inode}" ] || [ "${_fd_inode}" != "${_path_inode}" ]; then
        eval "exec ${_fd}>&-" || true
        return 2
    fi
    if [ "${_policy}" = "root" ] \
        && [ "${_owner}" != "0" ] && [ "${_owner}" != "${EUID}" ]; then
        eval "exec ${_fd}>&-" || true
        return 3
    fi
    case "${_mode}" in ''|*[!0-9]*) _perm=0 ;; *) _perm=$((8#${_mode})) ;; esac
    if [ $((_perm & 022)) -ne 0 ]; then
        if [ "${_owner}" = "${EUID}" ] && [ ! -L "${_path}" ]; then
            chmod 0644 "${_path}" 2>/dev/null || {
                eval "exec ${_fd}>&-" || true
                return 3
            }
        elif [ "${_policy}" = "root" ]; then
            eval "exec ${_fd}>&-" || true
            return 3
        fi
    fi
    return 0
}

# Shared per-install lock with update.sh/uninstall/restore/migrate:
# fragmented locks let two operations interleave stop/replace/
# rollback on this install. migrate-from-v1 holds it and passes
# RMD_LEGACY_LOCK_HELD=1 when exec'ing this installer.
if [ "${RMD_LEGACY_LOCK_HELD:-0}" != "1" ]; then
    if ! command -v flock >/dev/null 2>&1; then
        echo -e "${RED}[Error] flock is unavailable and the install lock cannot be taken; nothing was changed. Install util-linux and re-run.${NC}" >&2
        exit 1
    fi
    if ! secure_lock_open 9 /run/lock/whiteprivatedns-install.lock root; then
        echo -e "${RED}[Error] The install lock file is unsafe (symlink, wrong owner/permissions or unwritable); refusing to continue without a lock. Nothing was changed.${NC}" >&2
        exit 1
    fi
    if ! flock -n 9; then
        echo -e "${RED}[Error] Another install/update/uninstall operation is already running; nothing was changed.${NC}" >&2
        exit 1
    fi
fi

# Round 16: a symlinked install root archives as just the link
# (tar stores the symlink, verification passes on a tiny
# archive) and rm -rf removes only the link -- the target's
# data stays orphaned while success is claimed. Refuse before
# anything is archived, stopped or deleted; the target data
# is not touched.
if [ -L "${INSTALL_DIR}" ] || { [ -e "${INSTALL_DIR}" ] && [ ! -d "${INSTALL_DIR}" ]; }; then
    echo -e "${RED}[Error] ${INSTALL_DIR} is a symlink or not a real directory; refusing to continue. Its target data was NOT touched. Replace the link with the real directory (move the target to ${INSTALL_DIR}) or handle the target manually, then re-run.${NC}" >&2
    exit 1
fi

# Progress spinner. The HTTPS certificate is issued by the daemon itself at
# first start (embedded Let's Encrypt client, ~7s observed, up to 5m advertised),
# and the panel listener only binds AFTER that issuance completes. The whole
# window used to show a frozen yellow line, which read as a hung install — the
# single most reported "did it crash?" moment. This animates the wait instead.
#
# Safety: the animation is skipped when stdout is not a terminal, so it never
# pollutes logs/CI/captures with frames, and a trap makes the background loop
# die with the installer rather than outlive it.
SPINNER_PID=""
SPINNER_MSG=""
SPINNER_LAST_LEN=0
_spin_frames=('⠋' '⠙' '⠹' '⠸' '⠼' '⠴' '⠦' '⠧' '⠇' '⠏')
_spin_idx=0
_spinner_tick() {
    # Advance one frame and re-render the message line in place. Writes a CR
    # first and pads with spaces so a shorter message than the previous one
    # does not leave trailing characters on the line.
    #
    # The loop key is SPINNER_ALIVE, not SPINNER_PID: the background tick is a
    # forked subshell that copies the parent's variables AT FORK TIME, which is
    # before the parent assigns SPINNER_PID=$!. Keying the loop on the PID would
    # read a pre-assignment (stale or empty) value and exit immediately, so the
    # animation would never run. SPINNER_ALIVE is set BEFORE the fork, so the
    # copy the subshell takes is the live one.
    while [ "${SPINNER_ALIVE:-0}" = "1" ]; do
        _spin_idx=$(( (_spin_idx + 1) % ${#_spin_frames[@]} ))
        # SPINNER_MSG is read fresh each iteration so spinner_msg can change
        # the stage text while the animation keeps running.
        local line="${_spin_frames[$_spin_idx]}  ${SPINNER_MSG}"
        printf '\r\033[0;36m%s\033[0m' "$line"
        # Pad to the previous line's width to fully overwrite it.
        local pad=$(( SPINNER_LAST_LEN - ${#line} ))
        [ "$pad" -gt 0 ] && printf '%*s' "$pad" ''
        SPINNER_LAST_LEN=${#line}
        # The cadence is slow enough to read but fast enough to look alive;
        # a faster tick makes the spinner a distraction on a slow terminal.
        sleep 0.25
    done
}
spinner_start() {
    # Only animate on a real terminal — never in CI, ssh -T or a redirected log.
    if [ ! -t 1 ]; then
        # Still print the message once, so a captured log explains the wait.
        # Record it as the last-seen stage too: spinner_msg dedupes against
        # this, so the initial message is not immediately re-printed by the
        # first retry iteration of the calling loop.
        if [ -n "$1" ]; then
            echo -e "  ${CYAN}$1...${NC}"
            SPINNER_LAST_MSG="$1"
        fi
        return 0
    fi
    SPINNER_MSG="${1:-Working...}"
    SPINNER_LAST_LEN=0
    SPINNER_LAST_MSG="${1:-}"
    # Set the liveness flag BEFORE the fork so the subshell's copy is live
    # (see _spinner_tick for why the PID cannot be the loop key).
    SPINNER_ALIVE=1
    _spinner_tick &
    SPINNER_PID=$!
    # If the installer dies while a spin is live, take the spinner with it —
    # a leak would keep printing frames into the user's next prompt.
    trap 'spinner_stop; rm -f "${ONLINE_CONFIG_EXAMPLE:-}" "${ONLINE_RESTORE:-}" "${ONLINE_UNINSTALL:-}" "${ONLINE_VERSION_JSON:-}" "${ONLINE_CHECKSUMS:-}" "${DL_BIN:-}"' EXIT
}
spinner_msg() {
    # Update the message under a live spinner (e.g. "issuing certificate..."
    # -> "binding listeners...").
    if [ -z "$SPINNER_PID" ]; then
        # No spinner (non-tty): print each DISTINCT stage once on its own line
        # so a captured log still narrates the wait — but never repeat the same
        # message, which the retry loops would otherwise spam every 3 seconds.
        if [ -n "$1" ] && [ "$1" != "${SPINNER_LAST_MSG:-}" ]; then
            echo -e "  ${CYAN}$1...${NC}"
            SPINNER_LAST_MSG="$1"
        fi
        return 0
    fi
    SPINNER_MSG="${1:-$SPINNER_MSG}"
}
spinner_stop() {
    # Drop the liveness flag first so the background loop exits on its next
    # tick even if the kill below does not reach it.
    SPINNER_ALIVE=0
    if [ -n "$SPINNER_PID" ]; then
        kill "$SPINNER_PID" 2>/dev/null || true
        wait "$SPINNER_PID" 2>/dev/null || true
        SPINNER_PID=""
        # Clear the spinner line so the next output starts clean.
        printf '\r%*s\r' "$SPINNER_LAST_LEN" ''
        SPINNER_LAST_LEN=0
    fi
}
# Progress spinner functions end here.

# ==============================================================================
# PUBLIC IP DETECTION (used by the domain prompt and the closing banner)
# ==============================================================================
# Detected once, up front. It used to be fetched after the banner — which is
# why the domain prompt printed "Point an A record at  first" with an empty
# address: the prompt runs in step 4 and the variable did not exist yet.
# Round 13: the detected public IP is validated as a plain
# IPv4 before it reaches prompts, banners or comparisons;
# an endpoint answering HTML/garbage must not flow through.
valid_ipv4() {
    local ip="$1" IFS=. part
    case "${ip}" in *[!0-9.]*) return 1 ;; esac
    # shellcheck disable=SC2086
    set -- ${ip}
    [ "$#" -eq 4 ] || return 1
    for part in "$@"; do
        case "${part}" in ""|*[!0-9]*) return 1 ;; esac
        [ "${#part}" -le 3 ] || return 1
        [ "${part}" -le 255 ] || return 1
        case "${part}" in 0?*) return 1 ;; esac
    done
    case "${ip}" in 0.*|127.*|224.*|255.255.255.255) return 1 ;; esac
    return 0
}
PUBLIC_IP=""
for _ip_ep in https://api.ipify.org https://ifconfig.me/ip https://icanhazip.com https://checkip.amazonaws.com; do
    _ip_val=$(curl -fsS --connect-timeout 3 --max-time 5 "${_ip_ep}" 2>/dev/null | tr -d '[:space:]')
    if valid_ipv4 "${_ip_val}"; then
        PUBLIC_IP="${_ip_val}"
        break
    fi
done
if [ -z "${PUBLIC_IP}" ]; then
    _ip_val=$(hostname -I 2>/dev/null | awk '{print $1}')
    if valid_ipv4 "${_ip_val}"; then
        PUBLIC_IP="${_ip_val}"
    fi
fi
if [ -z "${PUBLIC_IP}" ]; then
    PUBLIC_IP="YOUR_SERVER_IP"
fi

# Domain validation. The value is fed to sed against config.json, so a name
# with a slash or ampersand in it corrupts the expression instead of failing;
# it is also what the certificate is issued for. Anything that is not
# a bare hostname is rejected before any of that happens.
normalize_domain() {
    # Trim, lowercase, strip one trailing dot.
    local d="$1"
    d="$(printf '%s' "$d" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')"
    printf '%s' "${d%.}"
}
validate_domain() {
    # Same bar as the RMD panel CLI (round 15): example/IP/
    # local/test placeholders and malformed labels are
    # rejected in preflight, before anything is wiped --
    # the old charset-only check accepted dns.example.com
    # and 1.2.3.4 and failed only at certificate issuance,
    # after the install had already replaced the old one.
    local d="$1" label
    case "$d" in
        ""|.*|*.|*..*|*[!a-z0-9.-]*) return 1 ;;
        *.*) : ;;
        *) return 1 ;;
    esac
    case "$d" in
        example.*|*.example.*|*.example|*example.com*|*example.net*|*example.org*|\
        yourdomain*|*.yourdomain*|your-domain*|*.your-domain*|mydomain*|*.mydomain*|\
        placeholder*|*.placeholder*|localhost|*.localhost|*.local|*.test|*.invalid)
            return 1 ;;
    esac
    # An IP literal is not a domain.
    case "$d" in *[!0-9.]*) : ;; *) return 1 ;; esac
    local IFS=.
    for label in $d; do
        case "$label" in ""|-*|*-) return 1 ;; esac
        [ "${#label}" -le 63 ] || return 1
    done
    # The TLD must not be all-numeric.
    case "${d##*.}" in *[!0-9]*) : ;; *) return 1 ;; esac
    [ "${#d}" -le 253 ]
}

# --- Round 9 preflight: domain/email/panel-port are collected
# and validated BEFORE the reinstall wipe and before resolver/
# firewall changes. They used to be asked in step 4, after the
# old install was deleted: an invalid domain/email or an
# occupied random port was discovered with the old install
# already gone. Email was not validated at all and went
# straight into a sed replacement (a &, / or " corrupted the
# expression/JSON).
ask_user() {
    local prompt_msg="$1"
    local default_val="$2"
    local user_var=""
    printf "%b" "${prompt_msg}" >&2
    if [ -t 0 ]; then
        read -r user_var || user_var=""
    elif (exec </dev/tty) 2>/dev/null; then
        read -r user_var </dev/tty 2>/dev/null || user_var=""
    else
        read -r user_var || user_var=""
    fi
    if [ -z "${user_var}" ]; then
        echo "${default_val}"
    else
        echo "${user_var}"
    fi
}
validate_email() {
    # Empty is allowed (optional). Whitelist only: no sed/JSON
    # metacharacters (& / " \ whitespace) can reach config.
    [ -z "$1" ] && return 0
    case "$1" in
        *[!A-Za-z0-9@._%+-]*|*@*@*|@*|*@|*..*) return 1 ;;
        *@*.*) return 0 ;;
        *) return 1 ;;
    esac
}
port_is_free() {
    case " 53 80 443 853 8080 8443 2099 5222 5223 8393 27017 3306 5432 6379 9000 10000 " in
        *" $1 "*) return 1 ;;
    esac
    if command -v ss >/dev/null 2>&1; then
        ss -tln 2>/dev/null | grep -Eq "[:.]$1[[:space:]]" && return 1
        ss -uln 2>/dev/null | grep -Eq "[:.]$1[[:space:]]" && return 1
        return 0
    fi
    if command -v python3 >/dev/null 2>&1; then
        WPDNS_PROBE_PORT="$1" python3 -c '
import os, socket, sys
sock = socket.socket()
try:
    sock.bind(("0.0.0.0", int(os.environ["WPDNS_PROBE_PORT"])))
except OSError:
    raise SystemExit(1)
sock.close()' 2>/dev/null
        return $?
    fi
    return 0
}
USER_DOMAIN=""
USER_EMAIL=""
PANEL_PORT=""
PREFLIGHT_DONE=0
preflight_domain_email_port() {
    EXISTING_DOMAIN=""
    if [ -f "${INSTALL_DIR}/config.json" ]; then
        EXISTING_DOMAIN=$(sed -n 's/.*"domain":[[:space:]]*"\([^"]*\)".*/\1/p' "${INSTALL_DIR}/config.json" | head -1)
        EXISTING_DOMAIN="$(normalize_domain "${EXISTING_DOMAIN}")"
        validate_domain "${EXISTING_DOMAIN}" || EXISTING_DOMAIN=""
    fi
    echo ""
    echo -e "${BOLD}${YELLOW}Panel domain + HTTPS is REQUIRED.${NC}"
    echo -e "${YELLOW}The dashboard will NOT be reachable as a bare IP over plain HTTP.${NC}"
    echo -e "${YELLOW}Point an A record at ${PUBLIC_IP} first, then enter the domain.${NC}"
    echo ""
    if [ -n "${WHITEPRIVATEDNS_DOMAIN:-}" ]; then
        if validate_domain "$(normalize_domain "${WHITEPRIVATEDNS_DOMAIN}")"; then
            USER_DOMAIN="$(normalize_domain "${WHITEPRIVATEDNS_DOMAIN}")"
            echo -e "  ${GREEN}✓ Using domain from WHITEPRIVATEDNS_DOMAIN: ${USER_DOMAIN}${NC}"
        else
            echo -e "${RED}[Error] WHITEPRIVATEDNS_DOMAIN='${WHITEPRIVATEDNS_DOMAIN}' is not a valid hostname. Nothing was changed.${NC}" >&2
            exit 1
        fi
    else
        _askTries=0
        while [ -z "$USER_DOMAIN" ]; do
            _askTries=$((_askTries + 1))
            if [ "$_askTries" -gt 5 ]; then
                echo -e "${RED}[Error] No panel domain provided after 5 attempts. Nothing was changed.${NC}" >&2
                exit 1
            fi
            _default=""
            [ -n "${EXISTING_DOMAIN}" ] && _default="${EXISTING_DOMAIN}"
            USER_DOMAIN=$(ask_user " ${BOLD}${CYAN}? Panel domain (A record -> ${PUBLIC_IP})${_default:+ [$_default]}: ${NC}" "${_default}")
            USER_DOMAIN="$(normalize_domain "${USER_DOMAIN}")"
            if [ -z "$USER_DOMAIN" ]; then
                echo -e "${RED}  A domain is required to continue. The panel cannot run on HTTP/IP.${NC}"
            elif ! validate_domain "$USER_DOMAIN"; then
                echo -e "${RED}  '${USER_DOMAIN}' is not a valid hostname.${NC}"
                USER_DOMAIN=""
            fi
        done
    fi
    USER_EMAIL="${WHITEPRIVATEDNS_EMAIL:-}"
    if [ -z "${USER_EMAIL}" ]; then
        USER_EMAIL=$(ask_user " ${BOLD}${CYAN}? Admin email for Let's Encrypt (optional, press Enter to skip): ${NC}" "")
    fi
    if ! validate_email "${USER_EMAIL}"; then
        echo -e "${RED}[Error] '${USER_EMAIL}' is not a valid email address. Nothing was changed.${NC}" >&2
        exit 1
    fi
    # Panel port drawn and proven free NOW, before any wipe.
    _port_tries=0
    while [ "${_port_tries}" -lt 20 ]; do
        _port_tries=$((_port_tries + 1))
        PANEL_PORT="$(shuf -i 20000-60000 -n 1 2>/dev/null || awk 'BEGIN{srand();print int(20000+rand()*40000)}')"
        if port_is_free "${PANEL_PORT}"; then
            break
        fi
        PANEL_PORT=""
    done
    if [ -z "${PANEL_PORT}" ]; then
        echo -e "${RED}[Error] Could not find a free panel port. Nothing was changed.${NC}" >&2
        exit 1
    fi
    PREFLIGHT_DONE=1
}

# ==============================================================================
# STEP 1: FETCH THE LATEST RELEASE BINARY
# ==============================================================================
echo -e "${CYAN}${BOLD}[1/6] Preparing the WhitePrivateDns binary...${NC}"

ARCH=$(uname -m)
case "${ARCH}" in
    x86_64|amd64) BIN_ARCH="amd64" ;;
    aarch64|arm64) BIN_ARCH="arm64" ;;
    *)
        echo -e "${RED}[Error] Unsupported architecture: ${ARCH}${NC}"
        exit 1
        ;;
esac
echo -e "  ${GREEN}✓ Architecture detected: ${ARCH} (${BIN_ARCH})${NC}"

# The online installer must bring the SAME inputs the offline bundle ships:
# the binary, the config template the fresh-config branch seeds from, and
# version.json for the daemon's startup drift check. All pinned to this
# installer's own release ref — never a moving branch, and never
# releases/latest: GitHub's "latest" follows the newest non-prerelease, so a
# beta installer pulling from it silently fetches the older stable binary and
# the install fails deep in the v2.2.0 flow. Both URLs derive from the single
# ref so the binary and the auxiliary files can never disagree.
WHITEPRIVATEDNS_REF="${WHITEPRIVATEDNS_REF:-}"
if [ -z "${WHITEPRIVATEDNS_BINARY:-}" ] && [[ ! "${WHITEPRIVATEDNS_REF}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9][A-Za-z0-9.-]*)?$ ]]; then
    echo -e "${RED}[Error] Set WHITEPRIVATEDNS_REF to an exact release tag (for example v1.0.47), or use WHITEPRIVATEDNS_BINARY with this checkout.${NC}"
    exit 1
fi
ONLINE_CONFIG_EXAMPLE="$(mktemp /tmp/whiteprivatedns-cfg.XXXXXX)"
ONLINE_RESTORE="$(mktemp /tmp/whiteprivatedns-restore.XXXXXX)"
ONLINE_UNINSTALL="$(mktemp /tmp/whiteprivatedns-uninstall.XXXXXX)"
ONLINE_VERSION_JSON="$(mktemp /tmp/whiteprivatedns-ver.XXXXXX)"
ONLINE_CHECKSUMS="$(mktemp /tmp/whiteprivatedns-sums.XXXXXX)"
trap 'rm -f "${ONLINE_CONFIG_EXAMPLE:-}" "${ONLINE_RESTORE:-}" "${ONLINE_UNINSTALL:-}" "${ONLINE_VERSION_JSON:-}" "${ONLINE_CHECKSUMS:-}" "${DL_BIN:-}"' EXIT
if [ -n "${WHITEPRIVATEDNS_BINARY:-}" ]; then
    # Repo layout (scripts/install.sh) or offline-bundle layout
    # (install.sh beside config.example.json + scripts/).
    if [ -f "${SCRIPT_DIR}/config.example.json" ] \
        && [ -f "${SCRIPT_DIR}/scripts/restore.sh" ]; then
        SOURCE_ROOT="${SCRIPT_DIR}"
    else
        SOURCE_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
    fi
    if [ ! -s "${WHITEPRIVATEDNS_BINARY}" ] || [ ! -s "${SOURCE_ROOT}/config.example.json" ] || [ ! -s "${SOURCE_ROOT}/scripts/restore.sh" ] || [ ! -s "${SOURCE_ROOT}/scripts/uninstall.sh" ] || [ ! -s "${SOURCE_ROOT}/version.json" ]; then
        echo -e "${RED}[Error] The local binary or required files are missing. Build from this checkout first.${NC}"
        exit 1
    fi
    SRC_BIN="${WHITEPRIVATEDNS_BINARY}"
    cp "${SOURCE_ROOT}/config.example.json" "${ONLINE_CONFIG_EXAMPLE}"
    cp "${SOURCE_ROOT}/scripts/restore.sh" "${ONLINE_RESTORE}"
    cp "${SOURCE_ROOT}/scripts/uninstall.sh" "${ONLINE_UNINSTALL}"
    cp "${SOURCE_ROOT}/version.json" "${ONLINE_VERSION_JSON}"
else
    # A renamed checkout must never silently install artifacts from the old
    # upstream release. Set the owner/repository of an actual WhitePrivateDns
    # release explicitly when using the online installer.
    WHITEPRIVATEDNS_REPOSITORY="${WHITEPRIVATEDNS_REPOSITORY:-RMDxRambod/RMD-Panel}"
    if [[ ! "${WHITEPRIVATEDNS_REPOSITORY}" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; then
        echo -e "${RED}[Error] WHITEPRIVATEDNS_REPOSITORY must be owner/repo for a WhitePrivateDns release, or use WHITEPRIVATEDNS_BINARY with this checkout.${NC}"
        exit 1
    fi
    RAW_BASE="https://raw.githubusercontent.com/${WHITEPRIVATEDNS_REPOSITORY}/${WHITEPRIVATEDNS_REF}"
    RELEASE_BASE="https://github.com/${WHITEPRIVATEDNS_REPOSITORY}/releases/download/${WHITEPRIVATEDNS_REF}"
    DL_DIR="$(pick_binary_download_dir || true)"
    if [ -z "${DL_DIR}" ]; then
        echo -e "${RED}[Error] No usable download directory: /tmp, /var/tmp and /root are all noexec, unwritable or nearly full. Free space or set TMPDIR to an executable directory with >=96MB free; nothing was installed.${NC}"
        exit 1
    fi
    DL_BIN="$(mktemp "${DL_DIR}/whiteprivatedns-bin.XXXXXX")"
    if curl -fL --proto '=https' --proto-redir '=https' --retry 3 --connect-timeout 15 --max-time 900 --max-filesize 268435456 --speed-limit 1024 --speed-time 60 "${RELEASE_BASE}/rmd-panel-linux-${BIN_ARCH}" -o "${DL_BIN}" 2>/dev/null && [ -s "${DL_BIN}" ]; then
        if ! curl -fsL --proto '=https' --proto-redir '=https' --retry 3 --connect-timeout 15 --max-time 120 --max-filesize 1048576 "${RELEASE_BASE}/SHA256SUMS.txt" -o "${ONLINE_CHECKSUMS}" || [ ! -s "${ONLINE_CHECKSUMS}" ]; then
            echo -e "${RED}[Error] Could not download release checksums.${NC}"
            exit 1
        fi
        EXPECTED_SHA="$(awk -v name="rmd-panel-linux-${BIN_ARCH}" '{ f=$2; sub(/^\*/, "", f); sub(/^\.\//, "", f); if (f == name) print $1 }' "${ONLINE_CHECKSUMS}")"
        ACTUAL_SHA="$(sha256sum "${DL_BIN}" | awk '{print $1}')"
        if [[ ! "${EXPECTED_SHA}" =~ ^[a-fA-F0-9]{64}$ ]] || [ "${EXPECTED_SHA,,}" != "${ACTUAL_SHA,,}" ]; then
            echo -e "${RED}[Error] Release binary checksum does not match SHA256SUMS.txt.${NC}"
            exit 1
        fi
        rm -f "${ONLINE_CHECKSUMS}"
        chmod +x "${DL_BIN}"
        SRC_BIN="${DL_BIN}"
        echo -e "  ${GREEN}✓ Downloaded and verified release binary (${BIN_ARCH})${NC}"
    else
        echo -e "${RED}[Error] Could not download the WhitePrivateDns binary from GitHub Releases.${NC}"
        exit 1
    fi
    if ! curl -fsL --proto '=https' --proto-redir '=https' --retry 3 --connect-timeout 15 --max-time 120 --max-filesize 1048576 "${RAW_BASE}/config.example.json" -o "${ONLINE_CONFIG_EXAMPLE}" || [ ! -s "${ONLINE_CONFIG_EXAMPLE}" ]; then
        echo -e "${RED}[Error] Could not download config.example.json from ${WHITEPRIVATEDNS_REF}.${NC}"
        exit 1
    fi
    if ! curl -fsL --proto '=https' --proto-redir '=https' --retry 3 --connect-timeout 15 --max-time 120 --max-filesize 1048576 "${RAW_BASE}/scripts/restore.sh" -o "${ONLINE_RESTORE}" || [ ! -s "${ONLINE_RESTORE}" ]; then
        echo -e "${RED}[Error] Could not download restore.sh from ${WHITEPRIVATEDNS_REF}.${NC}"
        exit 1
    fi
    if ! curl -fsL --proto '=https' --proto-redir '=https' --retry 3 --connect-timeout 15 --max-time 120 --max-filesize 1048576 "${RAW_BASE}/scripts/uninstall.sh" -o "${ONLINE_UNINSTALL}" || [ ! -s "${ONLINE_UNINSTALL}" ]; then
        echo -e "${RED}[Error] Could not download uninstall.sh from ${WHITEPRIVATEDNS_REF}.${NC}"
        exit 1
    fi
    if ! curl -fsL --proto '=https' --proto-redir '=https' --retry 3 --connect-timeout 15 --max-time 120 --max-filesize 1048576 "${RAW_BASE}/version.json" -o "${ONLINE_VERSION_JSON}" || [ ! -s "${ONLINE_VERSION_JSON}" ]; then
        echo -e "${RED}[Error] Could not download version.json from ${WHITEPRIVATEDNS_REF}.${NC}"
        exit 1
    fi
fi

# The binary must report the exact version/codename in version.json
# (codename is "RMD PANEL" — it contains a space). A mismatched pair
# would trip the daemon's startup drift check after the wipe below.
META_VERSION="$(sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "${ONLINE_VERSION_JSON}" | head -n 1)"
META_CHANNEL="$(sed -n 's/.*"channel"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "${ONLINE_VERSION_JSON}" | head -n 1)"
META_CODENAME="$(sed -n 's/.*"codename"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "${ONLINE_VERSION_JSON}" | head -n 1)"
if [[ ! "${META_VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || [[ ! "${META_CHANNEL}" =~ ^[A-Za-z0-9.-]*$ ]] || [[ ! "${META_CODENAME}" =~ ^[A-Za-z0-9][A-Za-z0-9\ _-]*$ ]]; then
    echo -e "${RED}[Error] Invalid version.json metadata; nothing was installed.${NC}"
    exit 1
fi
META_REF="v${META_VERSION}"
[ -n "${META_CHANNEL}" ] && META_REF="${META_REF}-${META_CHANNEL}"
if [ -n "${WHITEPRIVATEDNS_REF:-}" ] && [ "${META_REF}" != "${WHITEPRIVATEDNS_REF}" ]; then
    echo -e "${RED}[Error] version.json reports ${META_REF}, expected ${WHITEPRIVATEDNS_REF}; nothing was installed.${NC}"
    exit 1
fi
META_HASH="$(printf '{"channel":"%s","codename":"%s","version":"%s"}' "${META_CHANNEL}" "${META_CODENAME}" "${META_VERSION}" | sha256sum | cut -c 1-8)"
BIN_VERSION_OUT="$(timeout 5 "${SRC_BIN}" -version 2>/dev/null | head -n 1 || true)"
case "${BIN_VERSION_OUT}" in
    "WhitePrivateDns ${META_REF} (hash:${META_HASH})"*) : ;;
    *)
        echo -e "${RED}[Error] Binary reports '${BIN_VERSION_OUT}', expected WhitePrivateDns ${META_REF} (hash:${META_HASH}); nothing was installed.${NC}"
        exit 1
        ;;
esac

# ==============================================================================
# REINSTALL: an existing installation is replaced with a fresh config,
# credentials, admin path, and certificates only after explicit confirmation.
# Its complete data directory is archived and checked before deletion.
# This installer does not perform an in-place upgrade.
# ==============================================================================
PREV_VERSION=""
# Round 9: collect/validate domain, email and a free panel
# port before anything is stopped, archived or wiped.
preflight_domain_email_port

if [ -f "${INSTALL_DIR}/whiteprivatedns" ] || [ -f "${INSTALL_DIR}/config.json" ] || [ -f "${INSTALL_DIR}/data.db" ] || [ -f "${INSTALL_DIR}/master.key" ] || systemctl is-active --quiet whiteprivatedns 2>/dev/null || systemctl is-enabled --quiet whiteprivatedns 2>/dev/null; then
    if [ -x "${INSTALL_DIR}/whiteprivatedns" ]; then
        PREV_VERSION="$(old_binary_version "${INSTALL_DIR}/whiteprivatedns")"
    fi
    [ -z "${PREV_VERSION}" ] && PREV_VERSION="unknown (pre-2.2.0)"
    TARGET_VERSION="$(timeout 5 "${SRC_BIN}" -version 2>/dev/null | head -n1 || true)"
    [ -z "${TARGET_VERSION}" ] && TARGET_VERSION="${WHITEPRIVATEDNS_REF}"

    echo -e "${YELLOW}${BOLD}\u250c${NC}"
    echo -e "${YELLOW}│ REINSTALL — an existing WhitePrivateDns installation was detected${NC}"
    echo -e "${YELLOW}│ • Installed Version : ${CYAN}${PREV_VERSION}${NC}"
    echo -e "${YELLOW}│ • Target Version    : ${GREEN}${TARGET_VERSION}${NC}"
    echo -e "${YELLOW}│ • Mode              : ${GREEN}Fresh install — old data ARCHIVED, then REPLACED${NC}"
    echo -e "${YELLOW}\u2514${NC}"
    echo ""

    # Confirm before stopping the live service or touching its data.
    if [ "${WHITEPRIVATEDNS_FRESH:-0}" = "1" ]; then
        echo -e "  ${CYAN}WHITEPRIVATEDNS_FRESH=1 — wipe confirmed by environment.${NC}"
    elif [ -t 0 ]; then
        printf "%b" "${YELLOW}Type ${RED}FRESH${YELLOW} to wipe the existing install and reinstall: ${NC}"
        read -r CONFIRM
        [ "${CONFIRM}" = "FRESH" ] || { echo -e "  ${YELLOW}Cancelled — the existing install and service are untouched.${NC}"; exit 0; }
    else
        echo -e "  ${RED}✗ Non-interactive run detected and WHITEPRIVATEDNS_FRESH=1 is not set.${NC}"
        echo -e "  ${RED}  Refusing to wipe an existing install silently.${NC}"
        exit 1
    fi

    # Required disk space + the archive file itself (mktemp,
    # 0600 from the first byte) BEFORE stopping the service
    # (round 8): a full /root discovered after the stop left
    # the panel down with nothing replaced.
    NEED_KB=16384
    install_kb="$(du -sk "${INSTALL_DIR}" 2>/dev/null | awk '{print $1}')"
    case "${install_kb}" in ''|*[!0-9]*) install_kb=0 ;; esac
    NEED_KB=$((NEED_KB + install_kb))
    FREE_KB="$(df -Pk /root 2>/dev/null | awk 'NR==2 {print $4}')"
    case "${FREE_KB}" in
        ''|*[!0-9]*) : ;;
        *)
            if [ "${FREE_KB}" -lt "${NEED_KB}" ]; then
                echo -e "  ${RED}✗ Not enough free space in /root for the pre-install archive (need about ${NEED_KB} KB, have ${FREE_KB} KB). The service was not stopped and nothing was changed.${NC}"
                exit 1
            fi ;;
    esac
    if ! ARCHIVE="$(mktemp --suffix=.tar.gz "/root/whiteprivatedns-preinstall-$(date +%Y%m%d_%H%M%S).XXXXXX")"; then
        echo -e "  ${RED}✗ Could not create a backup path; the service was not stopped and no files were replaced.${NC}"
        exit 1
    fi
    chmod 600 "${ARCHIVE}"

    WAS_ACTIVE=0
    if systemctl is-active --quiet whiteprivatedns 2>/dev/null; then
        echo -e "  ${CYAN}Gracefully stopping the running service...${NC}"
        if ! systemctl stop whiteprivatedns; then
            rm -f "${ARCHIVE}"
            echo -e "  ${RED}Could not stop the existing service; no files replaced.${NC}"
            exit 1
        fi
        WAS_ACTIVE=1
    fi

    # A unique archive holds the complete installation, including the database,
    # master key, config, and certificates. Verify it before removing anything.
    if tar czf "${ARCHIVE}" -C / opt/whiteprivatedns && [ -s "${ARCHIVE}" ] && tar tzf "${ARCHIVE}" >/dev/null && fsync_archive "${ARCHIVE}"; then
        echo -e "  ${GREEN}✓ Previous install archived to: ${ARCHIVE}${NC}"
        echo -e "  ${GREEN}  archive sha256: $(sha256sum "${ARCHIVE}" | awk '{print $1}')${NC}"
        echo -e "  ${YELLOW}  This is the ONLY copy of the old data once this installer finishes.${NC}"
    else
        rm -f "${ARCHIVE}"
        if [ "${WAS_ACTIVE}" = "1" ]; then systemctl start whiteprivatedns || true; fi
        echo -e "  ${RED}✗ ARCHIVE FAILED — existing files were not replaced.${NC}"
        exit 1
    fi

    # Round 9: preserve resolver/firewall markers across the
    # wipe. Deleting them made the reinstall record the
    # already-modified resolver as "original" and forget the
    # firewall rules it opened, so uninstall could restore
    # neither. Only regular non-symlink markers are carried.
    PRESERVED_RESOLV_MARKER=""
    PRESERVED_FIREWALL_MARKER=""
    if [ -f "${INSTALL_DIR}/.resolv-backup" ] && [ ! -L "${INSTALL_DIR}/.resolv-backup" ]; then
        PRESERVED_RESOLV_MARKER="$(mktemp /tmp/whiteprivatedns-resolv-marker.XXXXXX)"
        cp -f "${INSTALL_DIR}/.resolv-backup" "${PRESERVED_RESOLV_MARKER}"
        chmod 600 "${PRESERVED_RESOLV_MARKER}"
    fi
    if [ -f "${INSTALL_DIR}/.firewall-backup" ] && [ ! -L "${INSTALL_DIR}/.firewall-backup" ]; then
        PRESERVED_FIREWALL_MARKER="$(mktemp /tmp/whiteprivatedns-firewall-marker.XXXXXX)"
        cp -f "${INSTALL_DIR}/.firewall-backup" "${PRESERVED_FIREWALL_MARKER}"
        chmod 600 "${PRESERVED_FIREWALL_MARKER}"
    fi
    rm -rf "${INSTALL_DIR}"
    echo -e "  ${GREEN}\u2713 Previous install fully removed — installing from scratch${NC}"
fi

# The wipe above may have taken the whole tree with it; the directories the
# rest of this script writes into must exist either way.
install -d -o root -g root -m 0755 "${INSTALL_DIR}"
install -d -o root -g root -m 0700 "${INSTALL_DIR}/certs"
# Restore preserved markers into the fresh tree (round 9).
if [ -n "${PRESERVED_RESOLV_MARKER:-}" ] && [ -f "${PRESERVED_RESOLV_MARKER}" ]; then
    install -o root -g root -m 0600 "${PRESERVED_RESOLV_MARKER}" \
        "${INSTALL_DIR}/.resolv-backup"
    rm -f "${PRESERVED_RESOLV_MARKER}"
fi
if [ -n "${PRESERVED_FIREWALL_MARKER:-}" ] && [ -f "${PRESERVED_FIREWALL_MARKER}" ]; then
    install -o root -g root -m 0600 "${PRESERVED_FIREWALL_MARKER}" \
        "${INSTALL_DIR}/.firewall-backup"
    rm -f "${PRESERVED_FIREWALL_MARKER}"
fi

# Copy binary atomically
cp -f "${SRC_BIN}" "${INSTALL_DIR}/whiteprivatedns.new"
chmod +x "${INSTALL_DIR}/whiteprivatedns.new"
mv -f "${INSTALL_DIR}/whiteprivatedns.new" "${INSTALL_DIR}/whiteprivatedns"
ln -sf "${INSTALL_DIR}/whiteprivatedns" /usr/local/bin/wpdns


install -d -o root -g root -m 0755 "${INSTALL_DIR}/scripts"
# v2.2.0: ssl_issue.sh no longer ships. The daemon issues its own certificate
# (embedded ACME client) at first start and renews daily — there is no
# stop-the-service issuance step for an operator to run by hand either.

install -o root -g root -m 0755 "${ONLINE_UNINSTALL}" "${INSTALL_DIR}/scripts/uninstall.sh"
rm -f "${ONLINE_UNINSTALL}"

install -o root -g root -m 0755 "${ONLINE_RESTORE}" "${INSTALL_DIR}/scripts/restore.sh"
rm -f "${ONLINE_RESTORE}"

# Ship version.json so the binary's startup drift check has a matching file
if [ -n "${ONLINE_VERSION_JSON:-}" ] && [ -s "${ONLINE_VERSION_JSON}" ]; then
    cp -f "${ONLINE_VERSION_JSON}" "${INSTALL_DIR}/version.json"
elif [ -f "${SCRIPT_DIR}/version.json" ]; then
    cp -f "${SCRIPT_DIR}/version.json" "${INSTALL_DIR}/version.json"
elif [ -f "./version.json" ]; then
    cp -f ./version.json "${INSTALL_DIR}/version.json"
fi

# Provide a starting config on a fresh install (used as defaults by -config)
FRESH_CONFIG_SOURCE=""
if [ -n "${ONLINE_CONFIG_EXAMPLE:-}" ] && [ -f "${ONLINE_CONFIG_EXAMPLE}" ]; then
    FRESH_CONFIG_SOURCE="${ONLINE_CONFIG_EXAMPLE}"
elif [ ! -f "${INSTALL_DIR}/config.json" ] && [ -f "${SCRIPT_DIR}/config.example.json" ]; then
    FRESH_CONFIG_SOURCE="${SCRIPT_DIR}/config.example.json"
elif [ ! -f "${INSTALL_DIR}/config.json" ] && [ -f "./config.example.json" ]; then
    FRESH_CONFIG_SOURCE="./config.example.json"
fi

if [ -n "${FRESH_CONFIG_SOURCE}" ]; then
    # Round 13: 0600 from the first byte -- the copy used
    # to sit at the template's 0644 through both sed
    # passes with generated credentials inside.
    install -m 600 "${FRESH_CONFIG_SOURCE}" "${INSTALL_DIR}/config.json"

    # config.example.json is a public template, so its placeholder credentials are
    # public too. Replace them with per-install random values before the daemon
    # ever reads the file. The password is printed once in the closing banner.
    # Both values are hex-only, so they are safe inside the sed replacement.
    GENERATED_ADMIN_PASSWORD="$(openssl rand -hex 12 2>/dev/null || tr -dc 'a-f0-9' < /dev/urandom | head -c 24)"
    GENERATED_API_KEY="wpdns_live_$(openssl rand -hex 16 2>/dev/null || tr -dc 'a-f0-9' < /dev/urandom | head -c 32)"
    sed -i "s|\"admin_password\": \"[^\"]*\"|\"admin_password\": \"${GENERATED_ADMIN_PASSWORD}\"|" "${INSTALL_DIR}/config.json"
    sed -i "s|\"api_key\": \"[^\"]*\"|\"api_key\": \"${GENERATED_API_KEY}\"|" "${INSTALL_DIR}/config.json"

    # v2.2.0: a random management (panel) port for fresh installs. 8080 is
    # everyone's default — panels, dev servers, proxies — and the dashboard
    # landing on it collides with whatever the operator already runs far more
    # often than chance. A random high port, drawn once here and written into
    # the fresh config, sidesteps the whole class; the standard data-plane
    # ports (53/80/443/853) stay exactly where the protocols say they are.
    # Every install takes this branch now: a safe install always generates
    # a fresh config, so every install also draws a fresh panel port.
    # Port was drawn and proven free in preflight (round 9),
    # before the wipe; do not redraw here.
    if [ -z "${PANEL_PORT:-}" ] || ! port_is_free "${PANEL_PORT}"; then
        _port_tries=0
        PANEL_PORT=""
        while [ "${_port_tries}" -lt 20 ]; do
            _port_tries=$((_port_tries + 1))
            _candidate="$(shuf -i 20000-60000 -n 1 2>/dev/null || awk 'BEGIN{srand();print int(20000+rand()*40000)}')"
            if port_is_free "${_candidate}"; then
                PANEL_PORT="${_candidate}"; break
            fi
        done
        [ -n "${PANEL_PORT}" ] || { echo -e "${RED}[Error] Could not find a free panel port.${NC}"; exit 1; }
    fi
    sed -i "s|\"web_port\": [0-9]*|\"web_port\": ${PANEL_PORT}|" "${INSTALL_DIR}/config.json"
    echo -e "  ${CYAN}Panel management port for this install: ${BOLD}${PANEL_PORT}${NC}"

    if grep -q 'CHANGE-ME-BEFORE-FIRST-RUN' "${INSTALL_DIR}/config.json" \
        || ! grep -q "\"admin_password\": \"${GENERATED_ADMIN_PASSWORD}\"" "${INSTALL_DIR}/config.json" \
        || ! grep -q "\"api_key\": \"${GENERATED_API_KEY}\"" "${INSTALL_DIR}/config.json"; then
        # sed did not take. Warn loudly rather than silently shipping the public
        # placeholder as a working login.
        GENERATED_ADMIN_PASSWORD=""
        echo -e "  ${RED}✗ Could not inject a per-install admin password.${NC}"
        echo -e "  ${YELLOW}    Set server.admin_password in ${INSTALL_DIR}/config.json before exposing the dashboard.${NC}"
    else
        echo -e "  ${GREEN}✓ Fresh config created at ${INSTALL_DIR}/config.json with per-install credentials${NC}"
    fi
fi

# config.json holds server.admin_password and server.api_key in plaintext, so it must
# not be world-readable. `cp -f` above inherits 644 from config.example.json, which is a
# public template and rightly readable, and the copy then keeps that mode through both
# sed passes. This runs outside the fresh-config branch on purpose: a box installed
# before this line still has a 644 file on disk, and an upgrade is the only run that can
# repair it. Guarded by -f because a migration that bailed out leaves the file exactly as
# it found it, and chmod on a missing path is not worth aborting for.
if [ -f "${INSTALL_DIR}/config.json" ]; then
    chmod 600 "${INSTALL_DIR}/config.json" 2>/dev/null || true
fi

echo -e "  ${GREEN}✓ Binary installed to ${INSTALL_DIR}/whiteprivatedns${NC}"
echo -e "  ${GREEN}✓ Global CLI command installed: 'wpdns'${NC}"

# ==============================================================================
# STEP 2: RESOLVE PORT 53 CONFLICTS (SYSTEMD-RESOLVED)
# ==============================================================================
echo -e "${CYAN}${BOLD}[2/6] Freeing Port 53 (systemd-resolved resolver)...${NC}"
if systemctl is-active --quiet systemd-resolved; then
    echo -e "  ${YELLOW}Configuring systemd-resolved to release port 53 listener...${NC}"
    mkdir -p /etc/systemd/resolved.conf.d/
    cat << 'EOF' > /etc/systemd/resolved.conf.d/whiteprivatedns.conf
[Resolve]
DNSStubListener=no
EOF
    # The drop-in is read by systemd-resolved, which runs as its own unprivileged
    # user — not root. The redirect above inherits the caller's umask, so an
    # installer run under a restrictive umask (077, common in hardened setups)
    # writes a file resolved cannot read at all: the drop-in is silently ignored,
    # the stub listener on 127.0.0.53:53 stays bound, and the daemon then fails
    # to bind port 53 with an error that points at a conflict the operator just
    # told the installer to resolve. Both the directory and the file are pinned
    # to world-readable explicitly, as the unit file already is below.
    chmod 755 /etc/systemd/resolved.conf.d
    chmod 644 /etc/systemd/resolved.conf.d/whiteprivatedns.conf
    systemctl restart systemd-resolved || true

    # /etc/resolv.conf is a symlink to /run/systemd/resolve/stub-resolv.conf on a stock
    # Ubuntu, and every nameserver in that file is 127.0.0.53 — the address of the stub
    # listener just disabled. It has to be repointed or the host stops resolving names.
    #
    # Redirecting into the symlink would follow it and rewrite resolved's own generated
    # file, which resolved regenerates on the next restart, so the link itself is replaced.
    # The marker records what was there beforehand; scripts/uninstall.sh reads it to put
    # the original resolver back.
    RESOLV_MARKER="${INSTALL_DIR}/.resolv-backup"
    if [ -L "${RESOLV_MARKER}" ]; then rm -f "${RESOLV_MARKER}"; fi
    if [ ! -f "${RESOLV_MARKER}" ]; then
        if [ -L /etc/resolv.conf ]; then
            printf 'symlink\n%s\n' "$(readlink /etc/resolv.conf)" > "${RESOLV_MARKER}"
        elif [ -f /etc/resolv.conf ]; then
            { printf 'file\n'; cat /etc/resolv.conf; } > "${RESOLV_MARKER}"
        else
            printf 'absent\n' > "${RESOLV_MARKER}"
        fi
        chmod 600 "${RESOLV_MARKER}" 2>/dev/null || true
    fi
    # Round 58: only a resolv.conf that is really broken once
    # the stub is off (stub-only, dangling, missing, no
    # nameserver) is touched. A healthy symlink (upstream,
    # NetworkManager, resolvconf) or operator file stays
    # byte-for-byte; a broken one is repointed at resolved's
    # upstream file first, and a public resolver is written
    # only when no usable upstream exists. Atomic via a temp
    # name in /etc + rename -- never a window with no
    # resolv.conf; file mode pinned 0644.
    _resolv_usable() {
        [ -f "$1" ] || return 1
        grep -E '^[[:space:]]*nameserver[[:space:]]+' "$1" 2>/dev/null \
            | grep -qvE 'nameserver[[:space:]]+127\.0\.0\.53([[:space:]]|$)'
    }
    if _resolv_usable /etc/resolv.conf; then
        echo -e "  ${GREEN}✓ Existing /etc/resolv.conf is healthy; left untouched.${NC}"
    elif _resolv_usable /run/systemd/resolve/resolv.conf; then
        _resolv_tmp=$(mktemp -u /etc/.resolv.conf.XXXXXX)
        ln -s /run/systemd/resolve/resolv.conf "${_resolv_tmp}"
        mv -f "${_resolv_tmp}" /etc/resolv.conf
        echo -e "  ${GREEN}✓ /etc/resolv.conf repointed to systemd-resolved upstream (no public resolver written).${NC}"
    else
        _resolv_tmp=$(mktemp /etc/.resolv.conf.XXXXXX)
        printf 'nameserver 1.1.1.1\nnameserver 8.8.8.8\noptions timeout:2 attempts:2\n' > "${_resolv_tmp}"
        chmod 644 "${_resolv_tmp}"
        mv -f "${_resolv_tmp}" /etc/resolv.conf
        echo -e "  ${YELLOW}! No usable upstream resolver; /etc/resolv.conf written with public nameservers.${NC}"
    fi
    echo -e "  ${GREEN}✓ Port 53 released successfully!${NC}"
    echo -e "  ${CYAN}  Previous resolver configuration recorded for uninstall.${NC}"
else
    echo -e "  ${GREEN}✓ Port 53 is clear.${NC}"
fi

# ==============================================================================
# STEP 3: FIREWALL RULES CONFIGURATION
# ==============================================================================
echo -e "${CYAN}${BOLD}[3/6] Configuring Firewall Rules for Gaming & DNS...${NC}"
PORTS=(53 80 443 853 2099 5222 5223 8393 8443)
# The panel's port joins the fixed set when this install chose one at random
# (v2.2.0). An upgrade with no PANEL_PORT (or the default 8080, already in the
# installed set from before) adds nothing. The rule is recorded like the
# others, so the uninstaller removes exactly what it opened.
if [ -n "${PANEL_PORT:-}" ] && [ "${PANEL_PORT}" != "8080" ]; then
    PORTS+=("${PANEL_PORT}")
fi

# Every rule this step creates is recorded, and the uninstaller removes only what it finds
# recorded. Closing all ten unconditionally on uninstall would take down whatever was
# already listening on 80, 443 or 8080 before WhitePrivateDns was installed here.
FIREWALL_MARKER="${INSTALL_DIR}/.firewall-backup"

if command -v ufw >/dev/null 2>&1; then
    # `ufw status` is the wrong question, and it fails in the state that is by far the
    # most common: on a stock Ubuntu box ufw is installed but inactive, and while it is
    # inactive `ufw status` prints "Status: inactive" and nothing else — no rules at all.
    # The guard that used to be here grepped that output, so it could never match. Every
    # port looked new on every run, each install re-recorded all ten, and — the part that
    # actually hurts — a port the operator had opened themselves was invisible to it, got
    # recorded as ours, and was then closed by the uninstaller: exactly the outcome the
    # comment above promises will not happen.
    #
    # `ufw show added` prints the rule definitions whether or not the firewall is running,
    # in the same "ufw allow <spec>" form used to create them, so one snapshot taken before
    # the loop is enough to tell someone else's rule from the ones opened here.
    UFW_ADDED="$(ufw show added 2>/dev/null || true)"
    for p in "${PORTS[@]}"; do
        # Only an exact match counts as "already allowed". ufw keeps "allow 53" and
        # "allow 53/tcp" as two separate rules, and `ufw delete allow 53` removes just the
        # bare one, so adding the bare form alongside an operator's proto-qualified rule is
        # safe — the delete on uninstall cannot reach theirs. Skipping on a partial match
        # would be the unsafe choice: a host with only 53/tcp allowed would never get
        # 53/udp, and the resolver would go deaf the moment the operator enables ufw.
        if printf '%s\n' "${UFW_ADDED}" | grep -qxF "ufw allow ${p}"; then
            continue
        fi
        if ufw allow "${p}" >/dev/null 2>&1; then
            # `ufw allow` on a rule that already exists prints "Skipping adding existing
            # rule" and still exits 0, so a repeat install must not read that as permission to
            # append a second identical line. The uninstaller would then run the same delete
            # twice and report double the rules it really removed.
            if ! grep -qxF "ufw ${p}" "${FIREWALL_MARKER}" 2>/dev/null; then
                echo "ufw ${p}" >> "${FIREWALL_MARKER}"
            fi
        fi
    done
    echo -e "  ${GREEN}✓ UFW firewall rules configured for all gaming & DNS ports.${NC}"
elif command -v firewall-cmd >/dev/null 2>&1; then
    # No equivalent fix is needed here: --query-port reads the permanent configuration
    # directly and answers correctly whether or not firewalld is running, so a port the
    # operator already opened is seen, skipped, and never recorded as ours.
    for p in "${PORTS[@]}"; do
        for proto in tcp udp; do
            if firewall-cmd --permanent --query-port="${p}/${proto}" >/dev/null 2>&1; then
                continue
            fi
            if firewall-cmd --permanent --add-port="${p}/${proto}" >/dev/null 2>&1; then
                echo "firewalld ${p}/${proto}" >> "${FIREWALL_MARKER}"
            fi
        done
    done
    firewall-cmd --reload >/dev/null 2>&1 || true
    echo -e "  ${GREEN}✓ Firewalld rules configured.${NC}"
else
    echo -e "  ${YELLOW}No active firewall detected (skipping).${NC}"
fi

# ==============================================================================
# STEP 4: DOMAIN & SSL (HTTPS) CONFIGURATION PROMPT
# ==============================================================================
echo ""
echo -e "${CYAN}${BOLD}[4/6] Domain & HTTPS Security Setup...${NC}"
echo -e "${YELLOW}┌────────────────────────────────────────────────────────────────────────┐${NC}"
echo -e "${YELLOW}│ A panel domain with HTTPS is REQUIRED (Let's Encrypt).                 │${NC}"
echo -e "${YELLOW}│ The dashboard is NOT reachable as a bare IP over plain HTTP.           │${NC}"
echo -e "${YELLOW}└────────────────────────────────────────────────────────────────────────┘${NC}"

# Domain/email were collected and validated in preflight,
# before the wipe (round 9); step 4 only writes them. The
# write goes through python3 json when available so no value
# can break out of its JSON string; the sed fallback only
# ever sees whitelist-validated domain/email values.
if [ "${PREFLIGHT_DONE:-0}" != "1" ]; then
    preflight_domain_email_port
fi
# Round 10: a failed domain/email write used to be swallowed
# (|| true on every path, missing config.json skipped) and the
# installer still announced HTTPS success -- the daemon then
# booted with no domain and fail-closed to loopback. The write
# must land and be verified, or the install stops here.
if [ ! -f "${INSTALL_DIR}/config.json" ]; then
    echo -e "${RED}[Error] ${INSTALL_DIR}/config.json is missing; domain/email cannot be configured. Install aborted.${NC}" >&2
    exit 1
fi
if command -v python3 >/dev/null 2>&1; then
    if ! WPDNS_CFG="${INSTALL_DIR}/config.json" \
    WPDNS_DOMAIN="${USER_DOMAIN}" WPDNS_EMAIL="${USER_EMAIL}" \
    python3 - <<'PYEOF'; then
import json, os, sys, tempfile
path = os.environ["WPDNS_CFG"]
with open(path, encoding="utf-8") as fh:
    cfg = json.load(fh)
def set_nested(cfg, key, value):
    for section in cfg.values():
        if isinstance(section, dict) and key in section:
            section[key] = value
            return True
    return False
missing = [key for key, value in (
    ("domain", os.environ["WPDNS_DOMAIN"]),
    ("email", os.environ["WPDNS_EMAIL"]),
    ("auto_cert", True)) if not set_nested(cfg, key, value)]
if missing:
    print("config.json has no %s setting to write" % ", ".join(missing),
          file=sys.stderr)
    raise SystemExit(1)
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".config.")
try:
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh, indent=2)
        fh.write("\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
except BaseException:
    try:
        os.unlink(tmp)
    except OSError:
        pass
    raise
with open(path, encoding="utf-8") as fh:
    landed = json.load(fh)
def get_nested(cfg, key):
    for section in cfg.values():
        if isinstance(section, dict) and key in section:
            return section[key]
    return None
if (get_nested(landed, "domain") != os.environ["WPDNS_DOMAIN"]
        or get_nested(landed, "email") != os.environ["WPDNS_EMAIL"]
        or get_nested(landed, "auto_cert") is not True):
    print("domain/email write did not land in config.json", file=sys.stderr)
    raise SystemExit(1)
PYEOF
        echo -e "${RED}[Error] Writing domain/email into ${INSTALL_DIR}/config.json failed; install aborted instead of announcing HTTPS success.${NC}" >&2
        exit 1
    fi
else
    sed -i "s/\"domain\": .*/\"domain\": \"${USER_DOMAIN}\",/" "${INSTALL_DIR}/config.json" \
        && sed -i "s/\"email\": .*/\"email\": \"${USER_EMAIL}\",/" "${INSTALL_DIR}/config.json" \
        && sed -i "s/\"auto_cert\": .*/\"auto_cert\": true,/" "${INSTALL_DIR}/config.json" \
        && grep -q "\"domain\": \"${USER_DOMAIN}\"" "${INSTALL_DIR}/config.json" \
        && grep -q "\"email\": \"${USER_EMAIL}\"" "${INSTALL_DIR}/config.json" \
        && grep -q '"auto_cert": true' "${INSTALL_DIR}/config.json" || {
        echo -e "${RED}[Error] Writing domain/email into ${INSTALL_DIR}/config.json failed; install aborted instead of announcing HTTPS success.${NC}" >&2
        exit 1
    }
fi
IS_HTTPS=true
echo -e "  ${GREEN}? Custom domain '${USER_DOMAIN}' configured with HTTPS (mandatory).${NC}"

# ==============================================================================
# STEP 4b: CERTIFICATE — ISSUED BY THE DAEMON AT FIRST START (v2.2.0)
# ==============================================================================
# The installer contract is an HTTPS-only panel, and the daemon refuses to
# serve a self-signed fallback on a configured domain. v2.1 met that contract
# by running acme.sh here, before the service started — because a standalone
# client needs port 80 free, which the daemon's own SNI proxy would take.
#
# v2.2.0 removes that whole dance: the daemon carries its own ACME client
# (embedded in the binary — nothing to install, works on an offline host the
# moment it has internet) and serves the HTTP-01 challenge out of its own
# running port-80 listener. Issuance therefore happens at first start, in
# StartACMEIfNeeded, and renews itself daily from then on. This step is now
# only the DNS propagation pre-check, so the operator learns about a missing
# A record NOW rather than from a daemon that fail-closed at boot.
echo ""
echo -e "${CYAN}${BOLD}[4b/6] Verifying DNS for ${USER_DOMAIN} (the daemon issues its certificate at first start)...${NC}"
if command -v dig >/dev/null 2>&1; then
    _resolved=$(dig +short "${USER_DOMAIN}" A 2>/dev/null | tail -1)
    if [ -n "${_resolved}" ] && [ "${_resolved}" != "${PUBLIC_IP}" ]; then
        echo -e "${YELLOW}  Note: ${USER_DOMAIN} currently resolves to ${_resolved}, not ${PUBLIC_IP}.${NC}"
        echo -e "${YELLOW}  The certificate cannot be issued until the A record points here; the daemon will keep retrying daily.${NC}"
    elif [ -z "${_resolved}" ]; then
        echo -e "${YELLOW}  Note: no A record found yet for ${USER_DOMAIN}.${NC}"
        echo -e "${YELLOW}  Point it at ${PUBLIC_IP}; the daemon issues the certificate on its next start or daily retry.${NC}"
    else
        echo -e "  ${GREEN}✓ ${USER_DOMAIN} resolves to ${PUBLIC_IP}.${NC}"
    fi
else
    echo -e "${YELLOW}  dig not available — skipping the A-record check. The daemon will verify at issuance time.${NC}"
fi

# ==============================================================================
# STEP 5: SYSTEMD SERVICE SETUP
# ==============================================================================
echo -e "${CYAN}${BOLD}[5/6] Creating & Starting Systemd Background Service...${NC}"
cat << 'EOF' > /etc/systemd/system/whiteprivatedns.service
[Unit]
Description=WhitePrivateDns — Standalone Gaming DNS Gateway
After=network.target network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=/opt/whiteprivatedns
RuntimeDirectory=whiteprivatedns
RuntimeDirectoryMode=0700

# The daemon binds its root-local control socket at /run/whiteprivatedns/control.sock.

# Every path is named explicitly. The daemon can work them out on its own — it
# probes for /opt/whiteprivatedns and otherwise falls back to the working directory — but
# a unit that states them is a unit an operator can read the state locations out
# of, and it keeps being correct if the binary is ever installed elsewhere.
ExecStart=/opt/whiteprivatedns/whiteprivatedns -daemon \
    -config /opt/whiteprivatedns/config.json \
    -db /opt/whiteprivatedns/data.db \
    -key /opt/whiteprivatedns/master.key

Restart=always
RestartSec=3s
TimeoutStopSec=15s
SyslogIdentifier=whiteprivatedns

# 65535 because connection caps are what bound this daemon's stream listeners:
# 512 on TCP, 1024 on DoT, 512 on HTTPS/DoH — 2048 sockets before UDP, the
# upstream pool or the SNI relay's two-per-session pairs are counted at all.
# Against a 1024 soft limit those caps never bind; accepts fail first.
LimitNOFILE=65535

# Issuance is in-process since v2.2.0 (no certbot child), but the daemon
# itself is the process most likely to be OOM-pressured on a 1 GB VPS, and the
# default policy stops the whole unit when any process in its cgroup dies that
# way. Ignored with a warning on systemd older than 243.
OOMPolicy=continue

# Deliberately NOT sandboxed further: the daemon binds 53/80/443/853 and now
# performs its own ACME issuance in-process (writes only under
# /opt/whiteprivatedns/certs). The full note is in scripts/whiteprivatedns.service in the
# repository.

[Install]
WantedBy=multi-user.target
EOF

# The heredoc above inherits the caller's umask, and a unit file is not a place to trust
# it: under `umask 000` the redirect creates the file 0666, and a world-writable unit means
# any local user can rewrite ExecStart and have systemd run it as root on the next boot.
chmod 644 /etc/systemd/system/whiteprivatedns.service

systemctl daemon-reload
if ! systemctl enable whiteprivatedns >/dev/null 2>&1; then
    echo "WARNING: systemctl enable whiteprivatedns failed; the service may run now but will NOT start after reboot. Run manually: systemctl enable whiteprivatedns" >&2
fi

# Mark the journal position BEFORE this start. The health step below reads the
# daemon's own log lines to find the port and admin path it actually bound,
# and the journal still carries every previous lifecycle — including a prior
# install's "Dashboard : ... :<old-port>/" line. Reading -n 120 picked that
# stale line up while the new daemon was still issuing its certificate, so the
# probes spent their whole budget hammering a port nothing was listening on
# (observed: install said 55800, probes targeted 37823 and got 000).
# The cursor is the exact monotonic position; the timestamp backs it up when a
# cursor could not be captured. Both exclude a reinstall in the same boot,
# which -b would not.
BOOT_TIME=$(date +%s)
BOOT_CURSOR="$(journalctl -u whiteprivatedns -n 0 --show-cursor 2>/dev/null | sed -n 's/^-- cursor: //p')"
export BOOT_CURSOR BOOT_TIME
# ONE shared health deadline for everything after the restart:
# unit-active wait, journal admin-path wait and every probe.
# The old shape had a separate 40s journal wait and then a fresh
# 390s probe budget (deadline bypass), and when the admin path
# never appeared the probes were skipped with HEALTH_OK still
# true — a broken install reported success.
HEALTH_DEADLINE=$(( BOOT_TIME + 390 ))

systemctl restart whiteprivatedns

# ==============================================================================
# STEP 6: VERIFICATION & COMPLETION BANNER
# ==============================================================================
echo -e "${CYAN}${BOLD}[6/6] Verifying Service Health...${NC}"

SERVICE_UP=false
while [ "$(date +%s)" -lt "${HEALTH_DEADLINE}" ]; do
    if systemctl is-active --quiet whiteprivatedns; then
        SERVICE_UP=true
        break
    fi
    if systemctl is-failed --quiet whiteprivatedns 2>/dev/null; then
        break
    fi
    sleep 1
done

if [ "${SERVICE_UP}" = true ]; then
    echo -e "  ${GREEN}✓ WhitePrivateDns core engine is ACTIVE and RUNNING!${NC}"
else
    echo -e "  ${RED}✕ Service failed to start. Run 'journalctl -u whiteprivatedns -n 50' to inspect.${NC}"
    echo -e "  ${YELLOW}If the journal says the HTTPS certificate is not usable, the domain has no${NC}"
    echo -e "  ${YELLOW}CA-signed certificate yet — see the issuance step above for the fix.${NC}"
    exit 1
fi

# Pull the hidden admin path AND the actual panel port out of the
# journal (fallbacks: admin-path.txt, control socket, config).
# The dashboard line only prints AFTER ACME issuance completes
# and the listener binds — up to 5m — so this wait shares the
# health deadline instead of its own 40s budget.
ADMIN_PATH=""
PANEL_PORT_LIVE=""
spinner_start "Starting the daemon and issuing the ${USER_DOMAIN:-panel} certificate (Let's Encrypt)..."
_journal_wait=0
while [ "$(date +%s)" -lt "${HEALTH_DEADLINE}" ]; do
    _JOURNAL=""
    if [ -n "${BOOT_CURSOR}" ]; then
        _JOURNAL=$(journalctl -u whiteprivatedns --no-pager --after-cursor="${BOOT_CURSOR}" 2>/dev/null)
    fi
    if [ -z "${_JOURNAL}" ]; then
        _JOURNAL=$(journalctl -u whiteprivatedns --no-pager --since "@${BOOT_TIME}" 2>/dev/null)
    fi
    ADMIN_PATH=$(printf '%s' "${_JOURNAL}" | grep -oE "/[0-9a-f]{16}/(dash/)?login" | tail -1 | cut -d'/' -f2)
    if [ -z "${ADMIN_PATH}" ]; then
        ADMIN_PATH=$(printf '%s' "${_JOURNAL}" | grep -oE "/[0-9a-f]{16}/(dash|ui)/" | tail -1 | cut -d'/' -f2)
    fi
    PANEL_PORT_LIVE=$(printf '%s' "${_JOURNAL}" | grep -oE "Dashboard : https://0\.0\.0\.0:[0-9]+/" | grep -oE "[0-9]+" | tail -1)
    if [ -z "${ADMIN_PATH}" ] && [ -f "${INSTALL_DIR}/admin-path.txt" ]; then
        ADMIN_PATH=$(head -n 1 "${INSTALL_DIR}/admin-path.txt" 2>/dev/null | tr -d '[:space:]')
        case "${ADMIN_PATH}" in *[!0-9a-f]*|"") ADMIN_PATH="" ;; esac
        [ "${#ADMIN_PATH}" -eq 16 ] || ADMIN_PATH=""
    fi
    if { [ -z "${ADMIN_PATH}" ] || [ -z "${PANEL_PORT_LIVE}" ]; } \
        && [ -S /run/whiteprivatedns/control.sock ] \
        && command -v python3 >/dev/null 2>&1; then
        _settings=$(python3 - <<'PYEOF' 2>/dev/null
import json, socket
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
try:
    sock.connect("/run/whiteprivatedns/control.sock")
    sock.sendall(b"GET /v1/settings HTTP/1.1\r\nHost: localhost\r\n"
                 b"X-WhitePrivateDns-Control-Version: v1\r\n"
                 b"Content-Length: 0\r\nConnection: close\r\n\r\n")
    data = b""
    while True:
        chunk = sock.recv(65536)
        if not chunk:
            break
        data += chunk
except OSError:
    raise SystemExit(0)
head, _, payload = data.partition(b"\r\n\r\n")
if b" 200" not in head.split(b"\r\n", 1)[0]:
    raise SystemExit(0)
try:
    settings = json.loads(payload)
    port = int(settings.get("web_port") or 0)
    admin = str(settings.get("admin_path") or "")
except Exception:
    raise SystemExit(0)
if not (1 <= port <= 65535):
    port = ""
if len(admin) != 16 or any(c not in "0123456789abcdef" for c in admin):
    admin = ""
print("%s %s" % (port, admin))
PYEOF
)
        _ctrl_port="${_settings%% *}"
        _ctrl_admin="${_settings#* }"
        [ -z "${PANEL_PORT_LIVE}" ] && [ -n "${_ctrl_port}" ] && PANEL_PORT_LIVE="${_ctrl_port}"
        if [ -z "${ADMIN_PATH}" ] && [ "${_ctrl_admin}" != "${_settings}" ]; then
            ADMIN_PATH="${_ctrl_admin}"
        fi
    fi
    [ -n "$ADMIN_PATH" ] && [ -n "$PANEL_PORT_LIVE" ] && break
    if systemctl is-failed --quiet whiteprivatedns 2>/dev/null; then
        break
    fi
    _journal_wait=$((_journal_wait + 1))
    case "${_journal_wait}" in
        3)  spinner_msg "Requesting a certificate for ${USER_DOMAIN:-the panel} (Let's Encrypt)..." ;;
        10) spinner_msg "Completing the HTTP-01 challenge and validating the domain..." ;;
        25) spinner_msg "Still issuing the certificate — Let's Encrypt can take up to 5 minutes..." ;;
    esac
    # Once the port is known from config and the admin path from
    # admin-path.txt, the identity probe below is the real gate;
    # do not burn the whole deadline waiting for a journal line
    # that may be rotated away.
    if [ -n "${ADMIN_PATH}" ] && [ "${_journal_wait}" -ge 10 ]; then
        break
    fi
    sleep 1
done
spinner_stop
if [ -z "$PANEL_PORT_LIVE" ]; then
    PANEL_PORT_LIVE=$(python3 -c "import json;print(json.load(open('${INSTALL_DIR}/config.json'))['server'].get('web_port',''))" 2>/dev/null || true)
fi
[ -n "$PANEL_PORT_LIVE" ] && [ -n "${PANEL_PORT:-}" ] && PANEL_PORT="${PANEL_PORT_LIVE}"

# End-to-end health gate: unit active + identity endpoint
# (/<admin>/api/v2/version) answering 200 with this binary's
# version + listener owned by the unit, several consecutive
# probes — plus, in HTTPS mode, the trusted-cert asset probes.
# Missing admin path or port is a FAILURE, never a skip.
HEALTH_OK=true
HEALTH_DETAIL=""
EXPECTED_VERSION="$(timeout 5 "${INSTALL_DIR}/whiteprivatedns" -version 2>/dev/null \
    | grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+' | head -n 1 || true)"
identity_probe() {
    # $1 = base URL (no trailing slash), extra curl args in "$@"
    local base="$1"; shift
    local out code body version
    out=$(curl -gs "$@" --connect-timeout 4 --max-time 8 \
        -w '\n%{http_code}' \
        "${base}/${ADMIN_PATH}/api/v2/version" 2>/dev/null || true)
    code=$(printf '%s' "${out}" | tail -n 1)
    [ "${code}" = "200" ] || return 1
    body=$(printf '%s' "${out}" | sed '$d')
    case "${body}" in
        *'"api":"v2"'*|*'"api": "v2"'*) : ;;
        *) return 1 ;;
    esac
    version=$(printf '%s' "${body}" \
        | grep -oE '"version":\{"version":"[^"]+"' | head -n 1 \
        | sed -n 's/.*:"\([^"]*\)"$/\1/p')
    if [ -z "${version}" ]; then
        version=$(printf '%s' "${body}" \
            | grep -oE '"version":"[0-9]+\.[0-9]+\.[0-9]+[^"]*"' \
            | head -n 1 | sed -n 's/.*:"\([^"]*\)"$/\1/p')
    fi
    case "${version}" in [0-9]*.[0-9]*.[0-9]*) : ;; *) return 1 ;; esac
    if [ -n "${EXPECTED_VERSION}" ]; then
        local want="${EXPECTED_VERSION#v}" got="${version#v}"
        want="${want%%-*}"; got="${got%%-*}"
        [ "${got}" = "${want}" ] || return 1
    fi
    return 0
}
listener_owner_ok() {
    command -v ss >/dev/null 2>&1 || return 0
    local main_pid line pid
    main_pid=$(systemctl show whiteprivatedns --property=MainPID --value 2>/dev/null || true)
    case "${main_pid}" in ''|*[!0-9]*|0) return 0 ;; esac
    line=$(ss -tlnp 2>/dev/null | grep -E "[:.]${PANEL_PORT_LIVE}[[:space:]]" | head -n 1 || true)
    [ -n "${line}" ] || return 0
    pid=$(printf '%s' "${line}" | grep -oE 'pid=[0-9]+' | head -n 1 | cut -d= -f2 || true)
    [ -n "${pid}" ] || return 0
    [ "${pid}" = "${main_pid}" ]
}
if [ -z "${ADMIN_PATH}" ] || [ -z "${PANEL_PORT_LIVE}" ]; then
    HEALTH_OK=false
    HEALTH_DETAIL="admin path or panel port could not be determined (admin_path='${ADMIN_PATH:-missing}' port='${PANEL_PORT_LIVE:-missing}')"
else
    # Identity: 3 consecutive probes, same MainPID, shared deadline.
    _consecutive=0
    _last_pid=""
    spinner_start "Verifying the panel identity endpoint on port ${PANEL_PORT_LIVE}..."
    while [ "$(date +%s)" -lt "${HEALTH_DEADLINE}" ]; do
        if systemctl is-active --quiet whiteprivatedns 2>/dev/null; then
            _main_pid=$(systemctl show whiteprivatedns --property=MainPID --value 2>/dev/null || true)
            _probe_ok=0
            if [ "$IS_HTTPS" = true ] && [ -n "$USER_DOMAIN" ]; then
                if identity_probe "https://${USER_DOMAIN}:${PANEL_PORT_LIVE}" \
                        --resolve "${USER_DOMAIN}:${PANEL_PORT_LIVE}:127.0.0.1" \
                    && listener_owner_ok; then
                    _probe_ok=1
                fi
            else
                if { identity_probe "https://127.0.0.1:${PANEL_PORT_LIVE}" -k \
                        || identity_probe "http://127.0.0.1:${PANEL_PORT_LIVE}"; } \
                    && listener_owner_ok; then
                    _probe_ok=1
                fi
            fi
            if [ "${_probe_ok}" = "1" ]; then
                if [ -n "${_main_pid}" ] && [ "${_main_pid}" != "0" ] \
                    && [ -n "${_last_pid}" ] && [ "${_main_pid}" != "${_last_pid}" ]; then
                    _consecutive=0
                fi
                _last_pid="${_main_pid}"
                _consecutive=$((_consecutive + 1))
                [ "${_consecutive}" -ge 3 ] && break
                sleep 1
                continue
            fi
            _consecutive=0; _last_pid=""
        else
            _consecutive=0; _last_pid=""
        fi
        if systemctl is-failed --quiet whiteprivatedns 2>/dev/null; then
            break
        fi
        sleep 2
    done
    spinner_stop
    if [ "${_consecutive}" -ge 3 ]; then
        echo -e "  ${GREEN}✓ Panel identity endpoint verified on port ${PANEL_PORT_LIVE} (version ${EXPECTED_VERSION:-unknown}).${NC}"
    else
        echo -e "  ${RED}✕ Panel identity endpoint did not answer correctly on port ${PANEL_PORT_LIVE}.${NC}"
        HEALTH_OK=false
        HEALTH_DETAIL="identity endpoint /${ADMIN_PATH}/api/v2/version on port ${PANEL_PORT_LIVE}"
    fi
fi
if [ "${HEALTH_OK}" = true ] && [ "$IS_HTTPS" = true ] && [ -n "$USER_DOMAIN" ]; then
    _resolve="--resolve ${USER_DOMAIN}:${PANEL_PORT_LIVE}:127.0.0.1"
    for _probe in "ui:${ADMIN_PATH}/ui/" "login:${ADMIN_PATH}/login" "css:css/portal.css"; do
        _name="${_probe%%:*}"
        _path="${_probe#*:}"
        _code=000
        spinner_start "Verifying the HTTPS endpoint: ${_name} (https://${USER_DOMAIN}:${PANEL_PORT_LIVE}/${_path})"
        while [ "$(date +%s)" -lt "${HEALTH_DEADLINE}" ]; do
            _code=$(curl -sS ${_resolve} --connect-timeout 4 --max-time 8 -o /dev/null -w '%{http_code}' "https://${USER_DOMAIN}:${PANEL_PORT_LIVE}/${_path}" 2>/dev/null || true)
            [ -n "${_code}" ] || _code=000
            [ "${_code}" = "200" ] && break
            case "${_code}" in
                000) spinner_msg "Waiting for the HTTPS listener (the certificate is being issued for ${USER_DOMAIN})..." ;;
                *)   spinner_msg "Endpoint returned ${_code}, expected 200 — re-checking..." ;;
            esac
            sleep 3
        done
        spinner_stop
        if [ "${_code}" = "200" ]; then
            echo -e "  ${GREEN}✓ HTTPS ${_name} endpoint verified on port ${PANEL_PORT_LIVE} (200, trusted certificate).${NC}"
        else
            echo -e "  ${RED}✕ HTTPS ${_name} endpoint returned ${_code} (expected 200, port ${PANEL_PORT_LIVE}).${NC}"
            HEALTH_OK=false
            HEALTH_DETAIL="https://${USER_DOMAIN}:${PANEL_PORT_LIVE}/${_path}"
        fi
    done
fi

if [ "${HEALTH_OK}" != true ]; then
    echo ""
    echo -e "${RED}${BOLD}  ✕ HEALTH CHECK FAILED — the install is NOT complete.${NC}"
    echo -e "${YELLOW}  Failing probe: ${HEALTH_DETAIL:-see above}${NC}"
    echo -e "${YELLOW}  Inspect:  journalctl -u whiteprivatedns -n 80 --no-pager${NC}"
    echo -e "${YELLOW}  The most likely cause is a DNS record that has not reached this server yet:${NC}"
    echo -e "${YELLOW}  the daemon issues its own certificate at first start and retries daily.${NC}"
    echo -e "${YELLOW}  Verify the A record for ${USER_DOMAIN} points at ${PUBLIC_IP} and that port 80${NC}"
    echo -e "${YELLOW}  is open to the internet, then:  systemctl restart whiteprivatedns${NC}"
    exit 1
fi

echo ""
echo -e "${GREEN}${BOLD}══════════════════════════════════════════════════════════════════════${NC}"
echo -e "${GREEN}${BOLD}       🎉 WHITEPRIVATEDNS OFFLINE INSTALLATION COMPLETED SUCCESSFULLY!       ${NC}"
echo -e "${GREEN}${BOLD}══════════════════════════════════════════════════════════════════════${NC}"
echo ""

if [ "$IS_HTTPS" = true ] && [ -n "$USER_DOMAIN" ]; then
    if [ -n "$ADMIN_PATH" ]; then
        echo -e "  ${BOLD}?? Web Dashboard (HTTPS):${NC}  ${CYAN}https://${USER_DOMAIN}:${PANEL_PORT:-8443}/${ADMIN_PATH}/ui/${NC}"
        echo -e "  ${BOLD}?? Hidden admin path:${NC}      ${YELLOW}${ADMIN_PATH}${NC}  ${YELLOW}(recovered: journalctl -u whiteprivatedns | grep 'admin panel path')${NC}"
    else
        echo -e "  ${BOLD}?? Web Dashboard (HTTPS):${NC}  ${CYAN}https://${USER_DOMAIN}:${PANEL_PORT:-8443}/<admin-path>/ui/${NC}"
        echo -e "  ${BOLD}?? Hidden admin path:${NC}      read it with: ${YELLOW}journalctl -u whiteprivatedns | grep 'admin panel path'${NC}"
    fi
    echo -e "  ${BOLD}?? Private DNS (DoT):${NC}      ${CYAN}${USER_DOMAIN}:853${NC}"
    echo -e "  ${BOLD}?? DNS-over-HTTPS (DoH):${NC}   ${CYAN}https://${USER_DOMAIN}:8443/dns-query${NC}"
else
    _display_port="${PANEL_PORT:-8080}"
    echo -e "  ${BOLD}?? Web Dashboard:${NC}          ${CYAN}bound to 127.0.0.1:${_display_port} ONLY (no domain configured)${NC}"
    echo -e "  ${BOLD}?? Reach it via tunnel:${NC}    ${CYAN}ssh -L ${_display_port}:127.0.0.1:${_display_port} root@${PUBLIC_IP}${NC} then open http://127.0.0.1:${_display_port}/<admin-path>/ui/"
    echo -e "${YELLOW}  ??  Panel is NOT exposed publicly without a domain+HTTPS - by design.${NC}"
fi

echo ""
echo -e "  ${BOLD}👤 Default Username:${NC}       ${YELLOW}admin${NC}"
if [ -n "${GENERATED_ADMIN_PASSWORD:-}" ]; then
    echo -e "  ${BOLD}🔑 Generated Password:${NC}     ${YELLOW}${GENERATED_ADMIN_PASSWORD}${NC}"
    echo -e "${YELLOW}     ⚠️  Shown once only — save it now, then change it in the Web UI.${NC}"
    if [ -n "${GENERATED_API_KEY:-}" ]; then
        echo -e "  ${BOLD}🗝️  Master API Key:${NC}        ${YELLOW}${GENERATED_API_KEY}${NC}"
    fi
else
    echo -e "  ${BOLD}🔑 Password:${NC}               ${YELLOW}(unchanged — your existing password)${NC}"
fi
echo ""
echo -e "  ${BOLD}🎮 Dedicated Primary DNS IP:${NC} ${CYAN}${PUBLIC_IP}${NC}"
echo -e "  ${BOLD}🖥️  Terminal console:${NC}       run ${PURPLE}wpdns${NC} anytime — it talks to the running service over its control socket (live telemetry, stop/start/uninstall included); ${PURPLE}wpdns status${NC} and ${PURPLE}wpdns flush${NC} also work beside the daemon"
echo -e "  ${BOLD}📂 Config File Location:${NC}   ${YELLOW}/opt/whiteprivatedns/config.json${NC}"
echo ""
echo -e "${GREEN}${BOLD}══════════════════════════════════════════════════════════════════════${NC}"
echo ""
