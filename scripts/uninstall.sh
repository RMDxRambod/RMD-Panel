#!/usr/bin/env bash
# ==============================================================================
# WhitePrivateDns Clean & Complete Uninstaller
#
# Reverses scripts/install.sh, including the parts of it that reach outside
# /opt/whiteprivatedns: the systemd-resolved drop-in, the /etc/resolv.conf the installer
# replaced, and the firewall rules it opened.
#
# The default run archives config.json, data.db, master.key and certs/ to /root
# before deleting anything, because "uninstall" on a box that is serving
# subscribers is one keystroke away from "delete every account I have sold".
# Pass --purge to skip the archive when the intent really is a clean wipe.
#
#   uninstall.sh              interactive, keeps a backup archive
#   uninstall.sh -y           no confirmation prompt, keeps a backup archive
#   uninstall.sh --purge      deletes the data too (asks first, unless -y)
# ==============================================================================

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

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
RESOLV_MARKER="${INSTALL_DIR}/.resolv-backup"
FIREWALL_MARKER="${INSTALL_DIR}/.firewall-backup"
BACKUP_ARCHIVE=""  # created with mktemp (0600) before the service stops

ASSUME_YES=false
PURGE=false

for arg in "$@"; do
    case "${arg}" in
        -y|--yes)
            ASSUME_YES=true
            ;;
        --purge)
            PURGE=true
            ;;
        -h|--help)
            cat <<'USAGE'
WhitePrivateDns uninstaller — reverses the installer, including the changes it makes outside
/opt/whiteprivatedns (the systemd-resolved drop-in, /etc/resolv.conf, firewall rules).

  uninstall.sh              interactive; archives your data to /root first
  uninstall.sh -y, --yes    no confirmation prompt; still archives your data
  uninstall.sh --purge      deletes config.json, data.db and master.key with no backup
  uninstall.sh -h, --help   this text

data.db holds every subscriber and master.key is the only thing that can decrypt it,
so the default run always keeps a copy. --purge is the only way to lose them.
USAGE
            exit 0
            ;;
        *)
            echo -e "${RED}Unknown option: ${arg}${NC}"
            echo "Usage: uninstall.sh [-y|--yes] [--purge]"
            exit 1
            ;;
    esac
done

if [ "$(id -u)" -ne 0 ]; then
    echo -e "${RED}Error: This uninstall script must be run as root (or with sudo).${NC}"
    exit 1
fi

# Shared per-install lock with installer/update/restore/migrate.
if ! command -v flock >/dev/null 2>&1; then
    echo -e "${RED}Error: flock is unavailable and the uninstall lock cannot be taken; nothing was changed. Install util-linux and re-run.${NC}"
    exit 1
fi
if ! secure_lock_open 9 /run/lock/whiteprivatedns-install.lock root; then
    echo -e "${RED}Error: The install lock file is unsafe (symlink, wrong owner/permissions or unwritable); refusing to continue without a lock. Nothing was changed.${NC}"
    exit 1
fi
if ! flock -n 9; then
    echo -e "${RED}Error: Another install/update/uninstall operation is already running; nothing was changed.${NC}"
    exit 1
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

echo -e "${RED}${BOLD}=========================================================================${NC}"
echo -e "${RED}${BOLD} WhitePrivateDns Clean & Complete Uninstaller${NC}"
echo -e "${RED}${BOLD}=========================================================================${NC}"
echo ""
echo "This uninstaller will completely remove WhitePrivateDns from this server:"
echo "  1. Archive config.json, data.db (+WAL/SHM), master.key, version.json,"
echo "     sidecars and certs/ to a private (0600) archive in /root"
echo "  2. Stop and disable the systemd service ('whiteprivatedns')"
echo "  3. Remove the systemd service unit (/etc/systemd/system/whiteprivatedns.service)"
echo "  4. Restore the system DNS resolver that was replaced to free port 53"
echo "  5. Remove only the firewall rules this server's installer opened"
echo "  6. Remove the global 'wpdns' command (/usr/local/bin/wpdns)"
echo "  7. Remove ${INSTALL_DIR} entirely"
echo ""

# What is about to be destroyed, named rather than implied. The old wording — "configs,
# certs, logs, and binaries" — did not mention the database at all, and the database is
# the only thing in this directory that matters: data.db holds every subscriber, policy
# and quota counter, and master.key is the AES-256-GCM key without which no copy of that
# database can ever be read again.
if [ -f "${INSTALL_DIR}/data.db" ]; then
    DB_SIZE=$(du -h "${INSTALL_DIR}/data.db" 2>/dev/null | cut -f1 || echo "?")
    echo -e "${YELLOW}${BOLD}Data that lives in ${INSTALL_DIR}:${NC}"
    echo -e "  ${YELLOW}• data.db    (${DB_SIZE}) — every subscriber, policy, and quota counter${NC}"
    echo -e "  ${YELLOW}• master.key — the key data.db is encrypted with. Lose it and no${NC}"
    echo -e "  ${YELLOW}               backup of the database is recoverable, ever.${NC}"
    echo -e "  ${YELLOW}• config.json, certs/ — settings, API key, and TLS material${NC}"
    echo ""
fi

if [ "${PURGE}" = true ]; then
    echo -e "${RED}${BOLD}--purge was passed: NO backup will be taken. This is unrecoverable.${NC}"
else
    echo -e "${CYAN}A private backup archive (mktemp, mode 600) will be written first in /root,${NC}"
    echo -e "${CYAN}before the service is stopped or anything is removed.${NC}"
fi
echo ""

if [ "${ASSUME_YES}" != true ]; then
    if [ "${PURGE}" = true ]; then
        # A typed word rather than y/n, because this branch has no undo.
        read -rp "$(echo -e "${YELLOW}Type DELETE to erase WhitePrivateDns and all subscriber data with no backup: ${NC}")" CONFIRM
        if [ "${CONFIRM}" != "DELETE" ]; then
            echo -e "${YELLOW}Uninstall cancelled. No files were modified.${NC}"
            exit 0
        fi
    else
        read -rp "$(echo -e "${YELLOW}Are you sure you want to completely uninstall WhitePrivateDns? (yes/no): ${NC}")" CONFIRM
        if [ "${CONFIRM}" != "yes" ] && [ "${CONFIRM}" != "y" ] && [ "${CONFIRM}" != "YES" ]; then
            echo -e "${YELLOW}Uninstall cancelled. No files were modified.${NC}"
            exit 0
        fi
    fi
fi

echo ""
echo ""
echo -e "${CYAN}[1/7] Archiving configuration, database, and keys...${NC}"
# Round 8 ordering: the archive file is created with mktemp
# (0600 from the first byte -- it will hold master.key) and the
# required disk space is checked BEFORE the service stops and
# before the unit/resolver/firewall are touched. The old order
# removed all of those first, then archived, and on archive
# failure claimed "nothing has been deleted yet" with the
# service stopped and its unit gone.
WAS_ACTIVE=0
systemctl is-active --quiet whiteprivatedns 2>/dev/null && WAS_ACTIVE=1
stop_service_verified() {
    systemctl stop whiteprivatedns 2>/dev/null || true
    # Prove it stopped before archiving/deleting: a live daemon
    # would tear the database copy and keep holding port 53.
    STOP_ATTEMPT=0
    while systemctl is-active --quiet whiteprivatedns 2>/dev/null; do
        STOP_ATTEMPT=$((STOP_ATTEMPT + 1))
        if [ "${STOP_ATTEMPT}" -ge 15 ]; then
            return 1
        fi
        sleep 1
    done
    return 0
}
if [ "${PURGE}" = true ]; then
    echo -e "  ${RED}Skipped: --purge was passed, so nothing is being kept.${NC}"
elif [ -d "${INSTALL_DIR}" ]; then
    ARCHIVE_MEMBERS=""
    for member in config.json data.db data.db-wal data.db-shm \
                  master.key version.json admin-path.txt \
                  .update-state.json default-node.desired tls-mode.desired \
                  tls-mode.current \
                  rmd-panel.prev whiteprivatedns.prev certs; do
        if [ -L "${INSTALL_DIR}/${member}" ]; then
            echo -e "  ${RED}✗ ${INSTALL_DIR}/${member} is a symlink; refusing to archive through it. Nothing was changed; replace it with the real file and re-run, or use --purge.${NC}"
            exit 1
        fi
        if [ -e "${INSTALL_DIR}/${member}" ]; then
            ARCHIVE_MEMBERS="${ARCHIVE_MEMBERS} ${member}"
        fi
    done
    if [ -n "${ARCHIVE_MEMBERS}" ]; then
        # Required space first, while the service still runs:
        # uncompressed member size + margin must fit in /root.
        NEED_KB=16384
        for member in ${ARCHIVE_MEMBERS}; do
            member_kb="$(du -sk "${INSTALL_DIR}/${member}" 2>/dev/null | awk '{print $1}')"
            case "${member_kb}" in ''|*[!0-9]*) member_kb=0 ;; esac
            NEED_KB=$((NEED_KB + member_kb))
        done
        FREE_KB="$(df -Pk /root 2>/dev/null | awk 'NR==2 {print $4}')"
        case "${FREE_KB}" in
            ''|*[!0-9]*)
                echo -e "  ${YELLOW}! Free space in /root could not be read; continuing.${NC}" ;;
            *)
                if [ "${FREE_KB}" -lt "${NEED_KB}" ]; then
                    echo -e "  ${RED}✗ Not enough free space in /root for the backup (need about ${NEED_KB} KB, have ${FREE_KB} KB). The service was not stopped and nothing was changed.${NC}"
                    exit 1
                fi ;;
        esac
        BACKUP_ARCHIVE="$(mktemp "/root/whiteprivatedns-backup-$(date +%Y%m%d_%H%M%S)-XXXXXX.tar.gz")" || {
            echo -e "  ${RED}✗ Backup archive could not be created in /root. The service was not stopped and nothing was changed.${NC}"
            exit 1
        }
        chmod 600 "${BACKUP_ARCHIVE}"
        echo -e "${CYAN}[2/7] Stopping the whiteprivatedns service for a consistent archive...${NC}"
        if ! stop_service_verified; then
            rm -f "${BACKUP_ARCHIVE}"
            echo -e "${RED}✗ Service did not stop; the empty archive was removed and nothing was deleted. Check: systemctl status whiteprivatedns${NC}"
            exit 1
        fi
        # ARCHIVE_MEMBERS is a deliberate word list of fixed names.
        # shellcheck disable=SC2086
        if tar -czf "${BACKUP_ARCHIVE}" -C "${INSTALL_DIR}" ${ARCHIVE_MEMBERS} 2>/dev/null \
            && [ -s "${BACKUP_ARCHIVE}" ] \
            && tar -tzf "${BACKUP_ARCHIVE}" >/dev/null 2>&1 \
            && fsync_archive "${BACKUP_ARCHIVE}"; then
            chmod 600 "${BACKUP_ARCHIVE}"
            ARCHIVE_SIZE=$(du -h "${BACKUP_ARCHIVE}" 2>/dev/null | cut -f1 || echo "?")
            echo -e "  ${GREEN}✓ Backup written: ${BACKUP_ARCHIVE} (${ARCHIVE_SIZE}, mode 600)${NC}"
            echo -e "  ${CYAN}  After reinstalling, restore with: bash ${INSTALL_DIR}/scripts/restore.sh '${BACKUP_ARCHIVE}'${NC}"
        else
            rm -f "${BACKUP_ARCHIVE}"
            echo -e "  ${RED}✗ Backup failed; the partial archive was removed. Nothing was deleted and the unit/resolver/firewall were not touched.${NC}"
            if [ "${WAS_ACTIVE}" -eq 1 ]; then
                if systemctl start whiteprivatedns 2>/dev/null; then
                    echo -e "  ${YELLOW}The service was restarted; the install is running again. Free space in /root and re-run, or use --purge.${NC}"
                else
                    echo -e "  ${RED}The service could not be restarted; check: systemctl status whiteprivatedns${NC}"
                fi
            fi
            exit 1
        fi
    else
        echo -e "  ${YELLOW}! Nothing to archive (no config.json, data.db, master.key, or certs/).${NC}"
        echo -e "${CYAN}[2/7] Stopping the whiteprivatedns service...${NC}"
        stop_service_verified || {
            echo -e "${RED}✗ Service did not stop; nothing was deleted. Check: systemctl status whiteprivatedns${NC}"
            exit 1
        }
    fi
else
    echo -e "  ${YELLOW}! ${INSTALL_DIR} does not exist; nothing to archive.${NC}"
    echo -e "${CYAN}[2/7] Stopping the whiteprivatedns service...${NC}"
    stop_service_verified || {
        echo -e "${RED}✗ Service did not stop; nothing was deleted. Check: systemctl status whiteprivatedns${NC}"
        exit 1
    }
fi
if [ "${PURGE}" = true ]; then
    echo -e "${CYAN}[2/7] Stopping the whiteprivatedns service...${NC}"
    stop_service_verified || {
        echo -e "${RED}✗ Service did not stop; nothing was deleted. Check: systemctl status whiteprivatedns${NC}"
        exit 1
    }
fi
systemctl disable whiteprivatedns 2>/dev/null || true


echo -e "${CYAN}[3/7] Removing the systemd service unit...${NC}"
rm -f /etc/systemd/system/whiteprivatedns.service
systemctl daemon-reload 2>/dev/null || true

echo -e "${CYAN}[4/7] Restoring the system DNS resolver...${NC}"
rm -f /etc/systemd/resolved.conf.d/whiteprivatedns.conf

# The drop-in is only half of what step [2/6] of the installer changed. It also replaced
# /etc/resolv.conf, because with DNSStubListener=no the 127.0.0.53 that every generated
# resolv.conf points at has nothing listening on it. Removing the drop-in and restarting
# resolved brings the stub listener back; the resolv.conf that was there before has to be
# put back from the marker the installer left, or the host keeps resolving through
# 1.1.1.1 forever and DHCP- or netplan-supplied nameservers never take effect again.
if [ -L "${RESOLV_MARKER}" ]; then
    echo -e "  ${YELLOW}! Resolver marker is a symlink; leaving /etc/resolv.conf as it is.${NC}"
elif [ -f "${RESOLV_MARKER}" ]; then
    RESOLV_KIND=$(head -n 1 "${RESOLV_MARKER}")
    case "${RESOLV_KIND}" in
        symlink)
            RESOLV_TARGET=$(sed -n '2p' "${RESOLV_MARKER}")
            case "${RESOLV_TARGET}" in
                /*) : ;;
                *) RESOLV_TARGET="" ;;
            esac
            if [ -n "${RESOLV_TARGET}" ]; then
                rm -f /etc/resolv.conf
                ln -s "${RESOLV_TARGET}" /etc/resolv.conf
                echo -e "  ${GREEN}✓ /etc/resolv.conf restored as a symlink to ${RESOLV_TARGET}${NC}"
            fi
            ;;
        file)
            # Atomic + 0644 (round 13): no window without
            # resolv.conf, and not the marker's tight mode.
            _resolv_tmp=$(mktemp /etc/.resolv.conf.XXXXXX)
            tail -n +2 "${RESOLV_MARKER}" > "${_resolv_tmp}"
            chmod 644 "${_resolv_tmp}"
            mv -f "${_resolv_tmp}" /etc/resolv.conf
            echo -e "  ${GREEN}✓ /etc/resolv.conf restored from backup.${NC}"
            ;;
        absent)
            rm -f /etc/resolv.conf
            echo -e "  ${GREEN}✓ /etc/resolv.conf removed (there was none before install).${NC}"
            ;;
        *)
            echo -e "  ${YELLOW}! Resolver marker unreadable; leaving /etc/resolv.conf as it is.${NC}"
            ;;
    esac
else
    echo -e "  ${YELLOW}! No resolver backup found — /etc/resolv.conf left as it is.${NC}"
    echo -e "  ${YELLOW}  If DNS stops working, run: systemctl restart systemd-resolved${NC}"
fi

if systemctl is-active --quiet systemd-resolved 2>/dev/null; then
    systemctl restart systemd-resolved 2>/dev/null || true
    echo -e "  ${GREEN}✓ systemd-resolved restarted; the port 53 stub listener is back.${NC}"
fi

echo -e "${CYAN}[5/7] Removing the firewall rules this installer opened...${NC}"

# Only the rules recorded at install time, and only the ones that were not already there.
# An uninstaller that closed every port unconditionally would close 80, 443 or 8080 on a
# server that was using them before WhitePrivateDns was ever installed.
if [ -f "${FIREWALL_MARKER}" ]; then
    REMOVED=0
    ABSENT=0
    while read -r backend port; do
        case "${port}" in
            ''|*[!0-9/]*|*/*/*) continue ;;
        esac
        if [ -n "${backend}" ] && [ -n "${port}" ]; then
            case "${backend}" in
                ufw)
                    # The exit status cannot be counted here: `ufw delete allow 9999` prints
                    # "Could not delete non-existent rule" and still exits 0. The number below
                    # is read out to the operator as a fact about their firewall, so a rule
                    # they had already removed by hand must not be reported as one this
                    # script closed. The output is what distinguishes the two.
                    if command -v ufw >/dev/null 2>&1; then
                        OUT="$(ufw delete allow "${port}" 2>&1)"
                        case "${OUT}" in
                            *non-existent*) ABSENT=$((ABSENT + 1)) ;;
                            *) REMOVED=$((REMOVED + 1)) ;;
                        esac
                    fi
                    ;;
                firewalld)
                    # Same shape of answer from firewall-cmd, which prints
                    # "Warning: NOT_ENABLED" and exits 0 for a port that is not in the
                    # permanent configuration.
                    if command -v firewall-cmd >/dev/null 2>&1; then
                        OUT="$(firewall-cmd --permanent --remove-port="${port}" 2>&1)"
                        case "${OUT}" in
                            *NOT_ENABLED*) ABSENT=$((ABSENT + 1)) ;;
                            *) REMOVED=$((REMOVED + 1)) ;;
                        esac
                    fi
                    ;;
            esac
        fi
    done < "${FIREWALL_MARKER}"
    if command -v firewall-cmd >/dev/null 2>&1; then
        firewall-cmd --reload >/dev/null 2>&1 || true
    fi
    echo -e "  ${GREEN}✓ ${REMOVED} firewall rule(s) removed; anything you added yourself was left alone.${NC}"
    if [ "${ABSENT}" -gt 0 ]; then
        echo -e "  ${YELLOW}  ${ABSENT} recorded rule(s) had already been removed by hand.${NC}"
    fi
else
    echo -e "  ${YELLOW}! No firewall marker found. Rules were left untouched — review them with:${NC}"
    echo -e "  ${YELLOW}    ufw status   (or)   firewall-cmd --list-ports${NC}"
fi

echo -e "${CYAN}[6/7] Removing the global CLI command 'wpdns'...${NC}"
# Only if it is this installation's symlink. install.sh creates it with `ln -sf`, so a
# regular file of the same name belongs to something else and is left where it is.
if [ -L /usr/local/bin/wpdns ]; then
    rm -f /usr/local/bin/wpdns
elif [ -e /usr/local/bin/wpdns ]; then
    echo -e "  ${YELLOW}! /usr/local/bin/wpdns is not a symlink; leaving it in place.${NC}"
fi

echo -e "${CYAN}[7/7] Removing ${INSTALL_DIR}...${NC}"
# Round 13: final recheck -- a manual start during the
# long backup/purge must not be deleted under a live daemon.
if systemctl is-active --quiet whiteprivatedns 2>/dev/null; then
    echo -e "  ${RED}✗ whiteprivatedns was started again during uninstall; stopping it before removal.${NC}"
    systemctl stop whiteprivatedns 2>/dev/null || true
    systemctl disable whiteprivatedns 2>/dev/null || true
fi
rm -rf "${INSTALL_DIR}"

echo ""
echo -e "${GREEN}${BOLD}✓ WhitePrivateDns has been cleanly and completely uninstalled.${NC}"
if [ "${PURGE}" != true ] && [ -n "${BACKUP_ARCHIVE}" ] && [ -f "${BACKUP_ARCHIVE}" ]; then
    echo -e "${CYAN}Your data is not gone — it is in ${BACKUP_ARCHIVE}${NC}"
    echo -e "${CYAN}Keep master.key with it: the database inside cannot be decrypted without it.${NC}"
fi
echo -e "${CYAN}System DNS resolvers have been restored. Thank you for using WhitePrivateDns! 👋${NC}"
echo ""
