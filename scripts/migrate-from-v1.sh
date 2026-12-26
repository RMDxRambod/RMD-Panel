#!/usr/bin/env bash
# ==============================================================================
# HyperDNS v1 → v2.2.0 MIGRATION SCRIPT
#
# Run this on a server that still carries an old HyperDNS 1.x install.
# It removes EVERY trace of the old install, then hands over to the v2.2.0
# offline installer sitting in the same directory as this script.
#
#   bash migrate-from-v1.sh [-y] [--no-backup]
#
#   -y            skip the typed confirmation (still safe: v1 data is
#                 archived to /root before anything is deleted, and an
#                 archive failure aborts the run)
#   --no-backup   do not archive the old install to /root (faster, and
#                 irreversible — the old database is NOT v2-compatible)
#
# What v1.x touched (swept here, learned from the v1.2 installers):
#   - systemd unit: /etc/systemd/system/hyperdns.service (+ any copy in
#     /usr/lib/systemd/system)
#   - systemd-resolved drop-in: /etc/systemd/resolved.conf.d/hyperdns.conf
#   - CLI: /usr/local/bin/hdns (+ /usr/bin/hdns, /usr/local/bin/hyperdns,
#     /usr/bin/hyperdns)
#   - install tree: /opt/hyperdns (binary, config.json, certs, backups, logs)
#   - extras a hand-run v1 may have left: /etc/hyperdns, /var/log/hyperdns,
#     cron lines mentioning hyperdns, still-running processes
#
# What it does NOT do:
#   - it does not migrate v1 data. v1's database format is not v2-compatible
#     (v2 is BoltDB with AES-256-GCM field sealing); subscribers must be
#     re-provisioned. The archive in /root is the only copy of the old data.
#   - it does not delete firewall rules (it prints any it finds, you decide).
# ==============================================================================

set -u

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'
say()  { printf "%b\n" "$1"; }
ok()   { printf "  ${GREEN}✓${NC} %b\n" "$1"; }
warn() { printf "  ${YELLOW}!${NC} %b\n" "$1"; }
step() { printf "\n${CYAN}${BOLD}[%s] %s${NC}\n" "$1" "$2"; }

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

ASSUME_YES=0
NO_BACKUP=0
for arg in "$@"; do
    case "$arg" in
        -y|--yes)      ASSUME_YES=1 ;;
        --no-backup)   NO_BACKUP=1 ;;
        *) say "${RED}unknown argument: $arg${NC}"; exit 1 ;;
    esac
done

if [ "$(id -u)" -ne 0 ]; then
    say "${RED}Error: run as root (or with sudo).${NC}"
    exit 1
fi

# One migration at a time: concurrent runs must not interleave
# archive/delete/install.
if ! command -v flock >/dev/null 2>&1; then
    say "${RED}Error: flock is unavailable and the migration lock cannot be taken; nothing was touched. Install util-linux and re-run.${NC}"
    exit 1
fi
if ! secure_lock_open 9 /run/lock/whiteprivatedns-install.lock root; then
    say "${RED}Error: the install lock file is unsafe (symlink, wrong owner/permissions or unwritable); refusing to continue without a lock. Nothing was touched.${NC}"
    exit 1
fi
if ! flock -n 9; then
    say "${RED}Error: another migration/install is already running; nothing was touched.${NC}"
    exit 1
fi


# --- Legacy process / cron / wants sweep helpers (round 15) ---
# Kill ONLY the legacy service's processes: `pkill -x hyperdns`
# killed every same-named process on the box, including an
# unrelated user's. A process counts as legacy only when its
# executable is one of the known v1 paths.
legacy_exe_path() {
    case "$1" in
        /opt/hyperdns/hyperdns|/usr/local/bin/hyperdns|\
        /usr/bin/hyperdns|/usr/local/bin/hdns|/usr/bin/hdns|\
        "/opt/hyperdns/hyperdns (deleted)"|\
        "/usr/local/bin/hyperdns (deleted)"|\
        "/usr/bin/hyperdns (deleted)"|\
        "/usr/local/bin/hdns (deleted)"|\
        "/usr/bin/hdns (deleted)")
            return 0 ;;
    esac
    return 1
}
# legacy_pids: PIDs whose /proc/<pid>/exe is a v1 path.
legacy_pids() {
    local pid exe
    for pid in $(pgrep -x hyperdns 2>/dev/null) $(pgrep -x hdns 2>/dev/null); do
        exe="$(readlink "/proc/${pid}/exe" 2>/dev/null || true)"
        if legacy_exe_path "${exe}"; then
            printf '%s\n' "${pid}"
        fi
    done
}
# foreign_hyperdns_pids: same-named processes that are NOT the
# legacy install; never signalled, only reported.
foreign_hyperdns_pids() {
    local pid exe
    for pid in $(pgrep -x hyperdns 2>/dev/null); do
        exe="$(readlink "/proc/${pid}/exe" 2>/dev/null || true)"
        if ! legacy_exe_path "${exe}"; then
            printf '%s\n' "${pid}"
        fi
    done
}
# kill_legacy_processes <signal>: cgroup kill for the unit,
# then signal only verified legacy PIDs. Returns 0 when at
# least one legacy process was signalled.
kill_legacy_processes() {
    local sig="${1:-TERM}" pid killed=1
    systemctl kill --kill-who=all --signal="${sig}" hyperdns \
        >/dev/null 2>&1 || true
    for pid in $(legacy_pids); do
        if kill -s "${sig}" "${pid}" 2>/dev/null; then
            killed=0
        fi
    done
    return "${killed}"
}
# collect_cron_files: every cron file mentioning hyperdns --
# /etc/crontab, /etc/cron.d/*, /var/spool/cron/* and
# /var/spool/cron/crontabs/* -- into CRON_FILES (the old fixed
# three-file list left other users' crontabs behind while
# claiming no trace was left).
CRON_FILES=()
collect_cron_files() {
    CRON_FILES=()
    local f
    for f in /etc/crontab /etc/cron.d/* /var/spool/cron/* \
             /var/spool/cron/crontabs/*; do
        [ -f "$f" ] || [ -L "$f" ] || continue
        [ -d "$f" ] && continue
        if grep -qs hyperdns "$f" 2>/dev/null; then
            CRON_FILES+=("$f")
        fi
    done
}
# collect_wants_links: enable links for the legacy unit in
# *.wants/*.requires (systemctl disable removes only the
# links it knows; hand-made ones resurrected the unit).
WANTS_LINKS=()
collect_wants_links() {
    WANTS_LINKS=()
    local link
    while IFS= read -r link; do
        [ -n "${link}" ] && WANTS_LINKS+=("${link}")
    done <<EOF_WANTS
$(find /etc/systemd/system /usr/lib/systemd/system -maxdepth 2 \
    \( -path '*.wants/hyperdns.service' \
       -o -path '*.requires/hyperdns.service' \) \
    \( -type l -o -type f \) 2>/dev/null)
EOF_WANTS
}

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Round 8: prove the replacement BEFORE anything legacy is
# stopped or deleted -- host architecture, ELF machine, exact
# version.json agreement and a mandatory checksum. The old
# script picked the amd64 binary first on any host, verified a
# checksum only if a sums file happened to exist, and let the
# offline installer discover a wrong-arch/wrong-version binary
# only after v1 was already deleted.
case "$(uname -m)" in
    x86_64|amd64)   MIGRATE_ARCH="amd64"; MIGRATE_MACHINE="3e00" ;;
    aarch64|arm64)  MIGRATE_ARCH="arm64"; MIGRATE_MACHINE="b700" ;;
    *) say "${RED}Error: unsupported architecture $(uname -m) (amd64/arm64 only); nothing was touched.${NC}"; exit 1 ;;
esac
MIGRATE_BIN=""
for candidate in "${SCRIPT_DIR}/rmd-panel-linux-${MIGRATE_ARCH}" \
                 "${SCRIPT_DIR}/whiteprivatedns"; do
    if [ -f "${candidate}" ] && [ ! -L "${candidate}" ] && [ -s "${candidate}" ]; then
        MIGRATE_BIN="${candidate}"
        break
    fi
done
if [ ! -f "${SCRIPT_DIR}/install.sh" ] || [ -z "${MIGRATE_BIN}" ]; then
    say "${RED}Error: install.sh and the ${MIGRATE_ARCH} WhitePrivateDns binary must sit next to this script.${NC}"
    say "Put this file inside the offline bundle directory and run it from there."
    exit 1
fi
bash -n "${SCRIPT_DIR}/install.sh" || {
    say "${RED}Error: install.sh next to this script is not valid bash; nothing was touched.${NC}"
    exit 1
}
ELF_MAGIC="$(od -An -N4 -tx1 "${MIGRATE_BIN}" | tr -d ' \n')"
ELF_MACHINE="$(od -An -j 18 -N 2 -tx1 "${MIGRATE_BIN}" | tr -d ' \n')"
if [ "${ELF_MAGIC}" != "7f454c46" ] || [ "${ELF_MACHINE}" != "${MIGRATE_MACHINE}" ]; then
    say "${RED}Error: $(basename "${MIGRATE_BIN}") is not a ${MIGRATE_ARCH} ELF binary (magic=${ELF_MAGIC} machine=${ELF_MACHINE}); nothing was touched.${NC}"
    exit 1
fi
ok "binary architecture verified (${MIGRATE_ARCH} ELF)"
# version.json is mandatory and must agree exactly with the
# binary's own -version line (same contract as install-offline).
if [ ! -f "${SCRIPT_DIR}/version.json" ] || [ -L "${SCRIPT_DIR}/version.json" ]; then
    say "${RED}Error: version.json missing from the offline bundle; nothing was touched.${NC}"
    exit 1
fi
META_VERSION="$(sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "${SCRIPT_DIR}/version.json" | head -n 1)"
META_CHANNEL="$(sed -n 's/.*"channel"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "${SCRIPT_DIR}/version.json" | head -n 1)"
META_CODENAME="$(sed -n 's/.*"codename"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "${SCRIPT_DIR}/version.json" | head -n 1)"
case "${META_VERSION}" in
    [0-9]*.[0-9]*.[0-9]*) : ;;
    *) say "${RED}Error: invalid version.json in the offline bundle; nothing was touched.${NC}"; exit 1 ;;
esac
case "${META_CODENAME}" in
    ""|*[!A-Za-z0-9\ _-]*) say "${RED}Error: invalid version.json codename; nothing was touched.${NC}"; exit 1 ;;
esac
META_REF="v${META_VERSION}"
[ -n "${META_CHANNEL}" ] && META_REF="${META_REF}-${META_CHANNEL}"
META_HASH="$(printf '{"channel":"%s","codename":"%s","version":"%s"}' "${META_CHANNEL}" "${META_CODENAME}" "${META_VERSION}" | sha256sum | cut -c 1-8)"
# Round 9: checksum BEFORE chmod/executing the bundle
# binary; an unverified binary must never run as root.
# Checksum is mandatory and pinned by the bundle's sums file:
# no sums file, no entry, or a mismatch all abort before the
# old install is stopped or deleted.
SUMS_FILE=""
for sums in "${SCRIPT_DIR}/SHA256SUMS.txt" "${SCRIPT_DIR}/checksums.txt"; do
    if [ -f "${sums}" ] && [ ! -L "${sums}" ]; then
        SUMS_FILE="${sums}"
        break
    fi
done
if [ -z "${SUMS_FILE}" ]; then
    say "${RED}Error: SHA256SUMS.txt missing from the offline bundle; refusing to delete the old install for an unverified binary. Nothing was touched.${NC}"
    exit 1
fi
EXPECTED_SHA="$(awk -v b="$(basename "${MIGRATE_BIN}")" \
    '{ f=$2; sub(/^\*/, "", f); sub(/^\.\//, "", f); if (f == b) print $1 }' "${SUMS_FILE}" | head -n 1)"
ACTUAL_SHA="$(sha256sum "${MIGRATE_BIN}" | awk '{print $1}')"
case "${EXPECTED_SHA}" in
    *[!0-9a-fA-F]*|"")
        say "${RED}Error: no checksum for $(basename "${MIGRATE_BIN}") in ${SUMS_FILE}; nothing was touched.${NC}"
        exit 1 ;;
esac
if [ "${#EXPECTED_SHA}" -ne 64 ] \
    || [ "$(printf '%s' "${EXPECTED_SHA}" | tr 'A-F' 'a-f')" != "${ACTUAL_SHA}" ]; then
    say "${RED}Error: binary checksum mismatch against ${SUMS_FILE}; nothing was touched.${NC}"
    exit 1
fi
ok "binary checksum verified (${SUMS_FILE})"
chmod +x "${MIGRATE_BIN}" 2>/dev/null || true
if ! command -v timeout >/dev/null 2>&1; then
    say "${RED}Error: timeout is unavailable; the replacement binary cannot be probed safely. Install coreutils and re-run; nothing was touched.${NC}"
    exit 1
fi
BIN_VERSION_OUT="$(timeout 5 "${MIGRATE_BIN}" -version 2>/dev/null | head -n 1 || true)"
case "${BIN_VERSION_OUT}" in
    "WhitePrivateDns ${META_REF} (hash:${META_HASH})"*) : ;;
    *)
        say "${RED}Error: binary reports '${BIN_VERSION_OUT}', expected WhitePrivateDns ${META_REF} (hash:${META_HASH}); nothing was touched.${NC}"
        exit 1 ;;
esac
ok "binary version verified (${BIN_VERSION_OUT})"
# Never migrate over a current RMD panel install.
if [ -f /opt/rmd-panel/config.json ] || systemctl is-active --quiet rmd-panel 2>/dev/null; then
    say "${RED}Error: a current RMD PANEL install exists on this server; migration refused and nothing was touched.${NC}"
    exit 1
fi


# --- Pre-deletion gate (rounds 6+7+16) -----------------------
# Everything the installer would only discover AFTER the legacy
# install was deleted is checked here, before the confirmation
# prompt: symlinked roots (archive/rm would only touch the
# link, orphaning the target while claiming success),
# destination conflicts (an existing v2/RMD install or unit,
# a foreign wpdns), invalid env domain/email, and required
# ports held by a foreign service. Gate failure deletes and
# stops nothing.
# Fixed empty in production; tests extract the gate and
# point it at a fake root.
MIGRATE_PREFIX=""
migrate_gate_fail() {
    say "${RED}Error: $1 Migration refused; nothing was deleted or stopped.${NC}"
    exit 1
}
migrate_validate_domain() {
    local d="$1" label
    d="$(printf '%s' "$d" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')"
    d="${d%.}"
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
    case "$d" in *[!0-9.]*) : ;; *) return 1 ;; esac
    local IFS=.
    for label in $d; do
        case "$label" in ""|-*|*-) return 1 ;; esac
        [ "${#label}" -le 63 ] || return 1
    done
    case "${d##*.}" in *[!0-9]*) : ;; *) return 1 ;; esac
    [ "${#d}" -le 253 ]
}
migrate_preflight_gate() {
    local root
    for root in /opt/hyperdns /etc/hyperdns /var/log/hyperdns \
            /opt/whiteprivatedns /opt/rmd-panel; do
        if [ -L "${MIGRATE_PREFIX}${root}" ] \
            || { [ -e "${MIGRATE_PREFIX}${root}" ] \
                 && [ ! -d "${MIGRATE_PREFIX}${root}" ]; }; then
            migrate_gate_fail "${root} is a symlink or not a real directory; its target data would survive the sweep while success was claimed. Replace the link with the real directory or handle the target manually."
        fi
    done
    # Destination conflicts: an existing v2 install (data or a
    # live/enabled/masked unit) must not be wiped by a v1
    # migration, and a current RMD panel is never migrated over.
    if [ -d "${MIGRATE_PREFIX}/opt/whiteprivatedns" ] \
        && [ -n "$(ls -A "${MIGRATE_PREFIX}/opt/whiteprivatedns" 2>/dev/null)" ]; then
        migrate_gate_fail "/opt/whiteprivatedns already exists and is not empty (an existing v2 install); migration would destroy it."
    fi
    if [ -e "${MIGRATE_PREFIX}/etc/systemd/system/whiteprivatedns.service" ] \
        || systemctl is-active --quiet whiteprivatedns 2>/dev/null \
        || systemctl is-enabled --quiet whiteprivatedns 2>/dev/null; then
        migrate_gate_fail "a whiteprivatedns service already exists on this server."
    fi
    if [ -d "${MIGRATE_PREFIX}/opt/rmd-panel" ] \
        && [ -n "$(ls -A "${MIGRATE_PREFIX}/opt/rmd-panel" 2>/dev/null)" ]; then
        migrate_gate_fail "/opt/rmd-panel already exists and is not empty (a current RMD PANEL install)."
    fi
    if [ -e "${MIGRATE_PREFIX}/etc/systemd/system/rmd-panel.service" ] \
        || systemctl is-active --quiet rmd-panel 2>/dev/null \
        || systemctl is-enabled --quiet rmd-panel 2>/dev/null; then
        migrate_gate_fail "an rmd-panel service already exists on this server."
    fi
    # A foreign wpdns would be overwritten by the installer.
    local wpdns="${MIGRATE_PREFIX}/usr/local/bin/wpdns"
    if [ -e "$wpdns" ] || [ -L "$wpdns" ]; then
        if [ ! -L "$wpdns" ] \
            || [ "$(readlink "$wpdns" 2>/dev/null)" != "/opt/whiteprivatedns/whiteprivatedns" ]; then
            migrate_gate_fail "/usr/local/bin/wpdns already exists and is not this install's link; the installer would overwrite it."
        fi
    fi
    # Env domain/email are validated by the installer only
    # after deletion; validate them here with the same grammar.
    if [ -n "${WHITEPRIVATEDNS_DOMAIN:-}" ] \
        && ! migrate_validate_domain "${WHITEPRIVATEDNS_DOMAIN}"; then
        migrate_gate_fail "WHITEPRIVATEDNS_DOMAIN='${WHITEPRIVATEDNS_DOMAIN}' is not a valid hostname."
    fi
    if [ -n "${WHITEPRIVATEDNS_EMAIL:-}" ]; then
        case "${WHITEPRIVATEDNS_EMAIL}" in
            *[!A-Za-z0-9@._%+-]*|*@*@*|@*|*@|*..*)
                migrate_gate_fail "WHITEPRIVATEDNS_EMAIL is not a valid email address." ;;
            *@*.*) : ;;
            *) migrate_gate_fail "WHITEPRIVATEDNS_EMAIL is not a valid email address." ;;
        esac
    fi
    # Required ports held by a foreign service: the installer
    # would fail deep in, after v1 was deleted. Legacy hyperdns
    # listeners (stopped by the migration) and systemd-resolved
    # on 53 (the installer frees it) are allowed.
    if command -v ss >/dev/null 2>&1; then
        local port line pid exe
        for port in 53 80 443 853 8443 2099 5222 5223 8393; do
            while IFS= read -r line; do
                [ -n "$line" ] || continue
                pid="$(printf '%s' "$line" \
                    | sed -n 's/.*pid=\([0-9]*\).*/\1/p' | head -n 1)"
                if [ -z "$pid" ]; then
                    migrate_gate_fail "port ${port} is already held by another service (owner unknown)."
                fi
                exe="$(readlink "/proc/${pid}/exe" 2>/dev/null || true)"
                if legacy_exe_path "$exe"; then
                    continue
                fi
                if [ "$port" = "53" ]; then
                    case "$exe" in
                        */systemd-resolved) continue ;;
                    esac
                fi
                migrate_gate_fail "port ${port} is already held by another service (${exe:-pid $pid}); stop it or free the port first."
            done <<EOF_PORTS
$(ss -tulnp 2>/dev/null | awk -v p=":${port}" '$5 ~ p"$" {print}')
EOF_PORTS
        done
    else
        # Round 18 fail-closed: without ss the port gate cannot
        # prove the required ports are free, and the installer
        # would only discover a foreign listener AFTER the legacy
        # install was deleted. Refuse before touching anything.
        migrate_gate_fail "ss is unavailable; required-port occupation cannot be verified before deletion. Install iproute2 and re-run."
    fi
    ok "pre-deletion gate passed (roots, destination, domain/email, ports)"
}
migrate_preflight_gate

# ── What did this server actually carry? ─────────────────────────────────────
step "1/8" "Detecting the old install"

FOOTPRINT=()
systemctl list-unit-files 2>/dev/null | grep -qi '^hyperdns' \
    && FOOTPRINT+=("systemd unit: $(systemctl list-unit-files | grep -i '^hyperdns' | awk '{print $1}' | tr '\n' ' ')")
[ -f /etc/systemd/system/hyperdns.service ] && FOOTPRINT+=("/etc/systemd/system/hyperdns.service")
[ -f /usr/lib/systemd/system/hyperdns.service ] && FOOTPRINT+=("/usr/lib/systemd/system/hyperdns.service")
[ -f /etc/systemd/resolved.conf.d/hyperdns.conf ] && FOOTPRINT+=("systemd-resolved drop-in")
[ -d /opt/hyperdns ] && FOOTPRINT+=("/opt/hyperdns")
for cli in /usr/local/bin/hdns /usr/bin/hdns /usr/local/bin/hyperdns /usr/bin/hyperdns; do
    [ -e "$cli" ] && FOOTPRINT+=("$cli")
done
[ -d /etc/hyperdns ] && FOOTPRINT+=("/etc/hyperdns")
[ -d /var/log/hyperdns ] && FOOTPRINT+=("/var/log/hyperdns")
collect_cron_files
for f in "${CRON_FILES[@]}"; do
    FOOTPRINT+=("cron: $f")
done
collect_wants_links
for f in "${WANTS_LINKS[@]}"; do
    FOOTPRINT+=("systemd enable link: $f")
done
OLD_VERSION="$(old_binary_version /opt/hyperdns/hyperdns)"
[ -n "${OLD_VERSION}" ] || OLD_VERSION="unknown"

if [ "${#FOOTPRINT[@]}" -eq 0 ]; then
    say "${YELLOW}No HyperDNS v1 footprint found on this server. Nothing to remove.${NC}"
    say "Jumping straight to the v2.2.0 installer."
else
    say "Found ${BOLD}${#FOOTPRINT[@]}${NC} traces of an old install (version: ${OLD_VERSION}):"
    for item in "${FOOTPRINT[@]}"; do say "  - $item"; done
fi

if [ -n "$(legacy_pids)" ]; then
    warn "a legacy hyperdns process is RUNNING right now:"
    for pid in $(legacy_pids); do
        ps -o pid=,args= -p "${pid}" 2>/dev/null | sed 's/^/    /'
    done
fi
if [ -n "$(foreign_hyperdns_pids)" ]; then
    warn "same-named hyperdns processes that are NOT the legacy install are running (PIDs: $(foreign_hyperdns_pids | tr '\n' ' ')); they will not be touched."
fi

# ── Confirmation + archive ───────────────────────────────────────────────────
if [ "$ASSUME_YES" -ne 1 ]; then
    say ""
    say "${RED}${BOLD}This will DELETE every legacy trace listed above and install WhitePrivateDns v2.2.0.${NC}"
    say "The old database is NOT compatible with v2 — subscribers start from scratch."
    printf "%b" "${YELLOW}Type MIGRATE to continue: ${NC}"
    read -r CONFIRM
    [ "$CONFIRM" = "MIGRATE" ] || { say "${YELLOW}Cancelled. Nothing was modified.${NC}"; exit 0; }
fi

WAS_ACTIVE=0
systemctl is-active --quiet hyperdns 2>/dev/null && WAS_ACTIVE=1
# On archive failure the old service must come back: it was
# stopped for a consistent archive, and leaving it stopped (with
# a partial archive in /root) turned a failed migration into an
# outage. The partial archive is removed too — it must never be
# mistaken for a complete copy.
archive_failed() {
    rm -f "$ARCHIVE"
    say "${RED}ARCHIVE FAILED — the partial archive was removed (is /root full?).${NC}"
    say "${RED}The old install was NOT deleted.${NC}"
    if [ "$WAS_ACTIVE" -eq 1 ]; then
        if systemctl start hyperdns 2>/dev/null; then
            say "${YELLOW}The hyperdns service was restarted; the old install is running again.${NC}"
        else
            say "${RED}The hyperdns service could not be restarted; check: systemctl status hyperdns${NC}"
        fi
    fi
    exit 1
}
if [ "$NO_BACKUP" -ne 1 ]; then
    step "2/8" "Archiving the old install to /root"
    # Archive EVERYTHING this script is about to delete — the
    # full deletion set: install tree, /etc + logs, BOTH unit
    # locations, the resolved drop-in, every CLI link and every
    # cron file it rewrites. The old list missed the /usr/lib
    # unit, the CLI links and cron, so those deletions were
    # irreversible despite the archive contract.
    ARCHIVE_MEMBERS=""
    for member in opt/hyperdns etc/hyperdns var/log/hyperdns \
                  etc/systemd/system/hyperdns.service \
                  usr/lib/systemd/system/hyperdns.service \
                  etc/systemd/resolved.conf.d/hyperdns.conf \
                  usr/local/bin/hdns usr/bin/hdns \
                  usr/local/bin/hyperdns usr/bin/hyperdns \
                  etc/cron.d/hyperdns \
                  var/spool/cron/root var/spool/cron/crontabs/root; do
        [ -e "/${member}" ] || [ -L "/${member}" ] \
            && ARCHIVE_MEMBERS="${ARCHIVE_MEMBERS} ${member}"
    done
    # Every cron file mentioning hyperdns and every enable
    # link is archived too: both are deleted/rewritten below.
    collect_cron_files
    collect_wants_links
    for f in "${CRON_FILES[@]}" "${WANTS_LINKS[@]}"; do
        case " ${ARCHIVE_MEMBERS} " in
            *" ${f#/} "*) : ;;
            *) ARCHIVE_MEMBERS="${ARCHIVE_MEMBERS} ${f#/}" ;;
        esac
    done
    if [ -z "${ARCHIVE_MEMBERS}" ]; then
        # No v1 footprint at all: nothing to archive or delete.
        ok "no legacy files to archive"
    else
        # Required space + the archive file itself (mktemp, 0600)
        # BEFORE stopping the old service: a full /root must be
        # discovered while v1 is still running.
        NEED_KB=16384
        for member in ${ARCHIVE_MEMBERS}; do
            member_kb="$(du -sk "/${member}" 2>/dev/null | awk '{print $1}')"
            case "${member_kb}" in ''|*[!0-9]*) member_kb=0 ;; esac
            NEED_KB=$((NEED_KB + member_kb))
        done
        FREE_KB="$(df -Pk /root 2>/dev/null | awk 'NR==2 {print $4}')"
        case "${FREE_KB}" in
            ''|*[!0-9]*) warn "free space in /root could not be read; continuing" ;;
            *)
                if [ "${FREE_KB}" -lt "${NEED_KB}" ]; then
                    say "${RED}Error: not enough free space in /root for the archive (need about ${NEED_KB} KB, have ${FREE_KB} KB); the old service was not stopped and nothing was touched.${NC}"
                    exit 1
                fi ;;
        esac
        ARCHIVE="$(mktemp --suffix=.tar.gz "/root/hyperdns-v1-remnant-$(date +%Y%m%d_%H%M%S).XXXXXX")" || {
            say "${RED}Error: archive file could not be created in /root; the old service was not stopped and nothing was touched.${NC}"
            exit 1
        }
        chmod 600 "$ARCHIVE"
        # Stop the daemon first: data.db is a BoltDB file the
        # running service writes continuously, and a tar taken
        # mid-commit is not a consistent copy.
        systemctl stop hyperdns 2>/dev/null && ok "hyperdns service stopped for a consistent archive"
        kill_legacy_processes TERM && warn "leftover legacy hyperdns processes killed" || true
        sleep 1
    fi
    if [ -z "${ARCHIVE_MEMBERS}" ]; then
        :
    # shellcheck disable=SC2086
    elif tar czf "$ARCHIVE" -C / ${ARCHIVE_MEMBERS} 2>/dev/null \
        && [ -s "$ARCHIVE" ] && tar tzf "$ARCHIVE" >/dev/null 2>&1 \
        && fsync_archive "$ARCHIVE"; then
        ok "archive sha256: $(sha256sum "$ARCHIVE" | awk '{print $1}')"
        ok "archived to ${ARCHIVE} (keep it until the new install is verified)"
    else
        archive_failed
    fi
else
    systemctl stop hyperdns 2>/dev/null || true
    kill_legacy_processes TERM || true
fi

# ── Stop everything ──────────────────────────────────────────────────────────
step "3/8" "Stopping services and processes"
systemctl stop hyperdns 2>/dev/null    && ok "hyperdns service stopped"
systemctl disable hyperdns 2>/dev/null && ok "hyperdns service disabled"
kill_legacy_processes TERM && ok "leftover legacy hyperdns processes killed" || true
sleep 1
if [ -n "$(legacy_pids)" ]; then
    kill_legacy_processes KILL || true
    warn "had to force-kill legacy hyperdns processes"
else
    ok "no legacy hyperdns process left"
fi
sleep 1
if [ -n "$(legacy_pids)" ]; then
    say "${RED}Error: a legacy hyperdns process is still running; refusing to delete files under it. Nothing was deleted.${NC}"
    exit 1
fi
if [ -n "$(foreign_hyperdns_pids)" ]; then
    warn "same-named foreign hyperdns processes (PIDs: $(foreign_hyperdns_pids | tr '\n' ' ')) were left running; they are not the legacy install."
fi

# ── Units ────────────────────────────────────────────────────────────────────
step "4/8" "Removing systemd units"
collect_wants_links
for link in "${WANTS_LINKS[@]}"; do
    rm -f "${link}" && ok "enable link removed: ${link}"
done
rm -f /etc/systemd/system/hyperdns.service
rm -f /usr/lib/systemd/system/hyperdns.service
systemctl daemon-reload 2>/dev/null || true
systemctl reset-failed hyperdns 2>/dev/null || true
ok "units removed, daemon reloaded"

# ── Resolver ─────────────────────────────────────────────────────────────────
step "5/8" "Restoring the system DNS resolver"
rm -f /etc/systemd/resolved.conf.d/hyperdns.conf
if systemctl is-active --quiet systemd-resolved 2>/dev/null; then
    systemctl restart systemd-resolved 2>/dev/null || true
    ok "systemd-resolved restarted on port 53"
else
    warn "systemd-resolved not active — if port 53 is still held, that is another resolver, check: ss -ulnp | grep :53"
fi

# ── Files ────────────────────────────────────────────────────────────────────
step "6/8" "Removing binaries, CLI links, configs and logs"
rm -rf /opt/hyperdns                 && ok "/opt/hyperdns removed"
rm -rf /etc/hyperdns 2>/dev/null     && ok "/etc/hyperdns removed"
rm -rf /var/log/hyperdns 2>/dev/null && ok "/var/log/hyperdns removed"
for cli in /usr/local/bin/hdns /usr/bin/hdns /usr/local/bin/hyperdns /usr/bin/hyperdns; do
    rm -f "$cli"
done
ok "hdns / hyperdns CLI links removed"

# cron lines that reference hyperdns, in EVERY cron file that
# mentions it (v1 never installed any, but a hand-run may have)
collect_cron_files
for f in "${CRON_FILES[@]}"; do
    # Never edit through a symlink, and replace atomically: a
    # crash mid-edit must not leave a truncated crontab. A
    # symlinked cron file is reported by verification below.
    if [ -L "$f" ]; then
        warn "$f is a symlink mentioning hyperdns; not edited through the link -- remove its hyperdns lines manually"
    elif [ -f "$f" ] && grep -q hyperdns "$f" 2>/dev/null; then
        cron_tmp="$(mktemp "$(dirname "$f")/.hyperdns-cron.XXXXXX" 2>/dev/null || true)"
        if [ -n "${cron_tmp}" ] \
            && { grep -v hyperdns "$f" > "${cron_tmp}" || [ "$?" -eq 1 ]; }; then
            chmod --reference="$f" "${cron_tmp}" 2>/dev/null || chmod 0600 "${cron_tmp}"
            chown --reference="$f" "${cron_tmp}" 2>/dev/null || true
            mv -f "${cron_tmp}" "$f" \
                && ok "hyperdns cron lines removed from $f"
        else
            rm -f "${cron_tmp}"
            warn "could not rewrite $f; remove its hyperdns lines manually"
        fi
    fi
done

# ── Verification ─────────────────────────────────────────────────────────────
step "7/8" "Verifying the sweep"
LEFT=0
systemctl is-active --quiet hyperdns 2>/dev/null && { warn "hyperdns service STILL ACTIVE"; LEFT=1; }
[ -d /opt/hyperdns ] && { warn "/opt/hyperdns still present"; LEFT=1; }
[ -d /etc/hyperdns ] && { warn "/etc/hyperdns still present"; LEFT=1; }
[ -d /var/log/hyperdns ] && { warn "/var/log/hyperdns still present"; LEFT=1; }
[ -e /etc/systemd/system/hyperdns.service ] && { warn "hyperdns unit still present"; LEFT=1; }
[ -e /usr/lib/systemd/system/hyperdns.service ] && { warn "hyperdns /usr/lib unit still present"; LEFT=1; }
[ -e /etc/systemd/resolved.conf.d/hyperdns.conf ] && { warn "resolved drop-in still present"; LEFT=1; }
for cli in /usr/local/bin/hdns /usr/bin/hdns /usr/local/bin/hyperdns /usr/bin/hyperdns; do
    [ -e "$cli" ] && { warn "$cli still present"; LEFT=1; }
done
[ -n "$(legacy_pids)" ] && { warn "a legacy hyperdns process is still alive"; LEFT=1; }
collect_cron_files
for f in "${CRON_FILES[@]}"; do
    warn "cron file still mentions hyperdns: $f"
    LEFT=1
done
collect_wants_links
for link in "${WANTS_LINKS[@]}"; do
    warn "systemd enable link still present: $link"
    LEFT=1
done
if [ -n "$(foreign_hyperdns_pids)" ]; then
    warn "same-named foreign hyperdns processes remain (PIDs: $(foreign_hyperdns_pids | tr '\n' ' ')); not legacy traces and not touched."
fi
if [ "$LEFT" -eq 0 ]; then
    ok "no hyperdns trace left on the system"
else
    # A surviving trace (above all a still-active service holding
    # 53/80/443) must stop the migration: installing over it
    # fails deep in the installer or, worse, half-works beside
    # the old daemon. The archive in /root is the way back.
    say "${RED}Error: legacy traces remain (see above); migration stopped before installing. Remove them by hand and re-run.${NC}"
    exit 1
fi

# Firewall rules are printed, not deleted — the operator decides.
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qiE 'active'; then
    RULES="$(ufw status 2>/dev/null | grep -E '^(53|80|443|853|8443)(/tcp)? ' || true)"
    [ -n "$RULES" ] && { say ""; warn "ufw rules for the HyperDNS ports (left in place, remove by hand if unwanted):"; echo "$RULES" | sed 's/^/    /'; }
fi

# ── Install v2.2.0 ───────────────────────────────────────────────────────────
step "8/8" "Installing WhitePrivateDns v2.2.0"
cd "$SCRIPT_DIR" || exit 1
chmod +x install.sh "${MIGRATE_BIN}" 2>/dev/null || true
say "Handing over to the v2.2.0 installer (it asks for the panel domain —"
say "HTTPS is mandatory and the daemon issues its own certificate)."
say ""
exec env WHITEPRIVATEDNS_BINARY="${MIGRATE_BIN}" RMD_LEGACY_LOCK_HELD=1 bash ./install.sh
